"""Job di ricerca: creazione, esecuzione, annullamento, storico.

Stati: pending -> running -> done | failed | cancelled.
L'esecuzione avviene in un thread (BackgroundTasks di FastAPI). Il progresso in tempo reale (SSE)
e' il task B della roadmap: per ora la UI fa polling.
"""
from __future__ import annotations

import sqlite3
from dataclasses import replace

from . import companies, dedupe, emailgen
from .db import connect
from .sources import REGISTRY, Person, Target

ACTIVE = ("pending", "running")
STATUS_LABEL = {
    "pending": "in attesa", "running": "in corso", "done": "completato",
    "failed": "fallito", "cancelled": "annullato",
}


class JobError(ValueError):
    """Richiesta di job non valida."""


def create_job(company_id: int, sources: list[str]) -> int:
    company = companies.get_company(company_id)
    if company is None:
        raise JobError("Profilo azienda non trovato")
    if not company["authorized"]:
        raise PermissionError("Il profilo non risulta autorizzato")
    names = list(dict.fromkeys(sources))  # senza duplicati, ordine mantenuto
    unknown = [n for n in names if n not in REGISTRY]
    if not names or unknown:
        raise JobError(f"Fonti non valide: {', '.join(unknown) or 'nessuna selezionata'}")
    with connect() as c:
        return c.execute(
            "INSERT INTO jobs (company_id, sources) VALUES (?, ?)", (company_id, ",".join(names))
        ).lastrowid


def get_job(job_id: int) -> sqlite3.Row | None:
    with connect() as c:
        return c.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()


def list_jobs(company_id: int) -> list[sqlite3.Row]:
    with connect() as c:
        return c.execute(
            "SELECT * FROM jobs WHERE company_id = ? ORDER BY id DESC", (company_id,)
        ).fetchall()


def job_people(job_id: int) -> list[sqlite3.Row]:
    with connect() as c:
        return c.execute("SELECT * FROM job_people WHERE job_id = ? ORDER BY last, first",
                         (job_id,)).fetchall()


def request_cancel(job_id: int) -> bool:
    """Annulla subito un job in attesa; per uno in corso segnala l'annullamento (tra una fonte e l'altra).

    Ritorna True se il job era ancora attivo.
    """
    with connect() as c:
        pending = c.execute(
            "UPDATE jobs SET status='cancelled', cancel_requested=1, finished_at=datetime('now')"
            " WHERE id=? AND status='pending'", (job_id,)).rowcount
        running = c.execute(
            "UPDATE jobs SET cancel_requested=1 WHERE id=? AND status='running'", (job_id,)).rowcount
        return bool(pending or running)


def _cancel_requested(job_id: int) -> bool:
    with connect() as c:
        row = c.execute("SELECT cancel_requested FROM jobs WHERE id=?", (job_id,)).fetchone()
        return bool(row and row["cancel_requested"])


def run_job(job_id: int) -> None:
    """Esegue il job (bloccante). Ogni fonte che fallisce viene registrata senza fermare le altre."""
    with connect() as c:
        started = c.execute(
            "UPDATE jobs SET status='running', started_at=datetime('now')"
            " WHERE id=? AND status='pending'", (job_id,)).rowcount
    if not started:  # annullato prima dell'avvio, o gia' preso in carico
        return
    job = get_job(job_id)
    company = companies.get_company(job["company_id"])
    if company is None:  # profilo eliminato nel frattempo
        _finish(job_id, "failed", "Profilo eliminato")
        return
    target = Target(company["name"], company["domain"], website=company["website"],
                    github_org=company["github_org"])
    errors: list[str] = []
    ok_sources = 0
    found = 0
    raw: list[Person] = []  # risultati grezzi di tutte le fonti: in DB va la versione deduplicata
    names = job["sources"].split(",")
    for name in names:
        if _cancel_requested(job_id):
            _finish(job_id, "cancelled", "; ".join(errors), found)
            return
        try:
            people = REGISTRY[name].search(target)
        except Exception as e:  # noqa: BLE001 - una fonte rotta non deve fermare le altre
            errors.append(f"{name}: {type(e).__name__}: {e}")
            continue
        ok_sources += 1
        raw += [p if p.source else replace(p, source=name) for p in people]
        found = _store_people(job_id, raw)
    status = "done" if ok_sources else "failed"
    if ok_sources:
        infer_email_pattern(job_id, company["id"], target.options.get("pattern_hint"))
    _finish(job_id, status, "; ".join(errors), found)


def infer_email_pattern(job_id: int, company_id: int, hint: str | None = None) -> str:
    """Deduce il formato email dalle email pubbliche trovate dal job e lo salva nel profilo.

    Ritorna la nota mostrata nella pagina del job ('' se non c'erano elementi sufficienti).
    """
    pairs = [(p["first"], p["last"], p["email"]) for p in job_people(job_id) if p["email"]]
    result = emailgen.infer_pattern(pairs)
    if result:
        pattern, note = result.pattern, f"formato dedotto: {result.label}"
    elif hint:
        pattern, note = hint, f"formato indicato da Hunter.io: {hint}"
    else:
        return ""
    if not companies.save_inferred_pattern(company_id, pattern):
        note += " (non applicato: il profilo ha un formato scelto a mano)"
    with connect() as c:
        c.execute("UPDATE jobs SET pattern_note=? WHERE id=?", (note, job_id))
    return note


def _store_people(job_id: int, raw: list[Person]) -> int:
    """Sostituisce le persone del job con la versione deduplicata di `raw`; ritorna quante sono."""
    merged = dedupe.merge(raw)
    with connect() as c:
        c.execute("DELETE FROM job_people WHERE job_id=?", (job_id,))
        c.executemany(
            "INSERT INTO job_people (job_id, first, last, role, source, url, confidence, email)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [(job_id, p.first, p.last, p.role, p.source, p.url, p.confidence, p.email) for p in merged])
        c.execute("UPDATE jobs SET found=? WHERE id=?", (len(merged), job_id))
    return len(merged)


def _finish(job_id: int, status: str, error: str = "", found: int | None = None) -> None:
    with connect() as c:
        c.execute(
            "UPDATE jobs SET status=?, error=?, finished_at=datetime('now'),"
            " found=COALESCE(?, found) WHERE id=?", (status, error, found, job_id))


def rerun(job_id: int) -> int:
    job = get_job(job_id)
    if job is None:
        raise JobError("Job non trovato")
    return create_job(job["company_id"], job["sources"].split(","))


def recover_interrupted() -> int:
    """Da chiamare all'avvio: i job rimasti attivi dopo un riavvio non finiranno mai."""
    with connect() as c:
        return c.execute(
            "UPDATE jobs SET status='failed', error='Interrotto da un riavvio dell''app',"
            " finished_at=datetime('now') WHERE status IN ('pending', 'running')").rowcount
