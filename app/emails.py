"""Email candidate salvate (task C) e loro validazione (sintassi, MX, probe SMTP - task 6).

Ogni email e' collegata a una persona di un job (`job_people`). Lo stato e' deciso dall'utente:
candidate -> confirmed | discarded (si puo' sempre ripristinare).
"""
from __future__ import annotations

import os
import sqlite3

from . import emailgen, emailscore, validator
from .db import connect
from .sources import gravatar

STATES = ("candidate", "confirmed", "discarded")
STATE_LABEL = {"candidate": "da valutare", "confirmed": "confermata", "discarded": "scartata"}
SMTP_LABEL = {"": "-", "checking": "in verifica...", "valid": "valida", "invalid": "inesistente",
              "catch-all": "catch-all (incerta)", "unverifiable": "non verificabile"}


class EmailError(ValueError):
    """Richiesta non valida."""


def generate_for_job(job_id: int, person_ids: list[int], formats: list[str], check_mx: bool,
                     variants: bool = False) -> int:
    """Genera e salva le email delle persone scelte; ritorna quante sono nuove.

    Le email pubbliche gia' collegate a una persona (fonti GitHub, sito, Hunter...) vengono aggiunte con
    formato `public`.
    """
    with connect() as c:
        job = c.execute("SELECT j.id, co.domain FROM jobs j JOIN companies co ON co.id = j.company_id"
                        " WHERE j.id=?", (job_id,)).fetchone()
        if job is None:
            raise EmailError("Job non trovato")
        marks = ",".join("?" * len(person_ids)) or "NULL"
        people = c.execute(f"SELECT * FROM job_people WHERE job_id=? AND excluded=0 AND id IN ({marks})",
                           (job_id, *person_ids)).fetchall()
    if not people:
        raise EmailError("Seleziona almeno una persona")
    unknown = [f for f in formats if f not in emailgen.PATTERNS]
    if unknown or not formats:
        raise EmailError(f"Formati non validi: {', '.join(unknown) or 'nessuno selezionato'}")
    domain = job["domain"]
    rows = []
    for p in people:
        if p["email"]:
            rows.append((p["id"], p["email"].lower(), "public", int(validator.valid_syntax(p["email"]))))
        gen = emailgen.generate_with_variants if variants else emailgen.generate
        for fmt, addr in gen(p["first"], p["last"], domain, formats).items():
            rows.append((p["id"], addr, fmt, int(validator.valid_syntax(addr))))
    mx = int(validator.has_mx(domain)) if check_mx else None
    with connect() as c:
        before = c.total_changes
        c.executemany("INSERT OR IGNORE INTO emails (person_id, address, pattern, syntax_ok) VALUES (?, ?, ?, ?)",
                      rows)
        new = c.total_changes - before
        if mx is not None:
            c.execute("UPDATE emails SET mx=? WHERE person_id IN (SELECT id FROM job_people WHERE job_id=?)",
                      (mx, job_id))
    return new


def job_emails(job_id: int) -> list[sqlite3.Row]:
    with connect() as c:
        return c.execute(
            "SELECT e.*, p.first, p.last, p.role, p.job_id, p.excluded AS person_excluded FROM emails e JOIN job_people p ON p.id = e.person_id"
            " WHERE p.job_id=? ORDER BY p.last, p.first, e.pattern != 'public', e.address", (job_id,)).fetchall()


def get_email(email_id: int) -> sqlite3.Row | None:
    with connect() as c:
        return c.execute("SELECT e.*, p.job_id FROM emails e JOIN job_people p ON p.id = e.person_id"
                         " WHERE e.id=?", (email_id,)).fetchone()


def set_state(email_id: int, state: str) -> bool:
    if state not in STATES:
        raise EmailError(f"Stato non valido: {state!r}")
    with connect() as c:
        return c.execute("UPDATE emails SET state=? WHERE id=?", (state, email_id)).rowcount > 0


def checking(job_id: int) -> bool:
    return any(e["smtp"] == "checking" for e in job_emails(job_id))


def smtp_max() -> int:
    return int(os.environ.get("OSINT_SMTP_MAX", "50"))


def start_smtp_check(job_id: int) -> list[int]:
    """Marca come 'in verifica' le email da controllare (non scartate, sintassi ok); ritorna gli id."""
    todo = [e for e in job_emails(job_id) if e["state"] != "discarded" and e["syntax_ok"]
            and not e["person_excluded"] and e["smtp"] != "checking"][: smtp_max()]
    ids = [e["id"] for e in todo]
    if not ids:
        raise EmailError("Nessuna email da verificare")
    with connect() as c:
        c.executemany("UPDATE emails SET smtp='checking', smtp_detail='' WHERE id=?", [(i,) for i in ids])
    return ids


def run_smtp_check(job_id: int, ids: list[int], probe=validator.smtp_probe) -> None:
    """Esegue il probe (bloccante, da lanciare in background) e salva gli esiti."""
    rows = [e for e in job_emails(job_id) if e["id"] in set(ids)]
    try:
        by_domain: dict[str, list[sqlite3.Row]] = {}
        for e in rows:
            by_domain.setdefault(e["address"].rpartition("@")[2], []).append(e)
        results = {}
        for domain, group in by_domain.items():
            results.update(probe(domain, list(dict.fromkeys(e["address"] for e in group))))
    except Exception as exc:  # noqa: BLE001 - nessuna email deve restare "in verifica" per sempre
        results = {e["address"]: validator.ProbeResult("unverifiable", f"errore: {type(exc).__name__}")
                   for e in rows}
    with connect() as c:
        for e in rows:
            r = results.get(e["address"], validator.ProbeResult("unverifiable", "non verificata"))
            c.execute("UPDATE emails SET smtp=?, smtp_detail=?, checked_at=datetime('now') WHERE id=?",
                      (r.status, r.detail, e["id"]))


def recover_interrupted() -> int:
    """All'avvio: le verifiche rimaste a meta' dopo un riavvio tornano 'non verificate'."""
    with connect() as c:
        n = c.execute("UPDATE emails SET smtp='', smtp_detail='verifica interrotta da un riavvio'"
                      " WHERE smtp='checking'").rowcount
        n += c.execute("UPDATE emails SET gravatar=NULL WHERE gravatar=-1").rowcount  # check Gravatar interrotto
        return n


# ---- segnale passivo Gravatar (opt-in) ------------------------------------------------------------

def gravatar_max() -> int:
    return int(os.environ.get("OSINT_GRAVATAR_MAX", "50"))


def grav_checking(job_id: int) -> bool:
    return any(e["gravatar"] == -1 for e in job_emails(job_id))


def start_gravatar_check(job_id: int) -> list[int]:
    """Marca gli indirizzi da controllare su Gravatar (non scartati, sintassi ok, mai verificati); ritorna gli id."""
    todo = [e for e in job_emails(job_id) if e["state"] != "discarded" and e["syntax_ok"]
            and not e["person_excluded"] and e["gravatar"] is None][: gravatar_max()]
    ids = [e["id"] for e in todo]
    if not ids:
        raise EmailError("Nessun indirizzo nuovo da controllare su Gravatar")
    with connect() as c:
        c.executemany("UPDATE emails SET gravatar=-1 WHERE id=?", [(i,) for i in ids])
    return ids


def run_gravatar_check(job_id: int, ids: list[int], check=gravatar.exists) -> None:
    """Interroga Gravatar per gli indirizzi scelti (passivo: nessun contatto coi server dell'azienda)."""
    rows = [e for e in job_emails(job_id) if e["id"] in set(ids)]
    with connect() as c:
        for e in rows:
            try:
                hit = check(e["address"])
            except Exception:  # noqa: BLE001 - nessun indirizzo deve restare 'in verifica'
                hit = None
            c.execute("UPDATE emails SET gravatar=? WHERE id=?", (1 if hit else 0, e["id"]))


# ---- corroborazione: affidabilita' per indirizzo, da piu' prove indipendenti ----------------------

def reliability(job_id: int) -> dict[int, emailscore.EmailScore]:
    """{email_id: EmailScore} combinando SMTP, formato dedotto, indirizzi trovati pubblici e Gravatar."""
    rows = job_emails(job_id)
    pairs = [(e["first"], e["last"], e["address"]) for e in rows if e["pattern"] == "public"]
    inferred = emailgen.infer_pattern(pairs)
    inferred_pattern = inferred.pattern if inferred else None
    public_addrs = {e["address"].lower() for e in rows if e["pattern"] == "public"}
    out: dict[int, emailscore.EmailScore] = {}
    for e in rows:
        ev = emailscore.EmailEvidence(
            syntax_ok=bool(e["syntax_ok"]),
            mx=None if e["mx"] is None else bool(e["mx"]),
            smtp=e["smtp"],
            pattern=e["pattern"],
            inferred_pattern=inferred_pattern,
            found_public=e["address"].lower() in public_addrs,
            gravatar=True if e["gravatar"] == 1 else None,
        )
        out[e["id"]] = emailscore.score(ev)
    return out
