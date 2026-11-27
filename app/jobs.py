"""Job di ricerca: creazione, esecuzione, annullamento, storico, progresso per fonte.

Stati del job: pending -> running -> done | failed | cancelled.
Stati di ogni fonte (`job_sources`): pending -> running -> done | failed | cancelled | skipped.

L'esecuzione avviene in un thread (BackgroundTasks di FastAPI); ogni fonte gira a sua volta in un thread
separato, cosi' l'annullamento e' immediato anche a meta' di una fonte lenta:
- le fonti controllano `target.check_cancel()` tra una richiesta e l'altra e si fermano da sole;
- se una fonte e' bloccata (es. una richiesta lunga) il job viene comunque chiuso come `cancelled`
  e il suo risultato tardivo viene scartato.
La UI riceve gli aggiornamenti via Server-Sent Events (`GET /jobs/{id}/events`, vedi `main.py`).
"""
from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import replace

from . import companies, dedupe, emailgen, roles
from .db import connect
from .sources import REGISTRY, Cancelled, Person, Target

ACTIVE = ("pending", "running")
STATUS_LABEL = {
    "pending": "in attesa", "running": "in corso", "done": "completato",
    "failed": "fallito", "cancelled": "annullato", "skipped": "saltata",
}
SEVERITY_LABEL = {"high": "alta", "medium": "media", "low": "bassa", "info": "info"}
FINDING_KIND = {
    "mail_provider": "Posta", "spf": "SPF", "dmarc": "DMARC", "dkim": "DKIM", "mta_sts": "MTA-STS",
    "saas": "Servizio usato", "dns_hosting": "DNS", "typosquat": "Dominio simile", "subdomain": "Sottodominio",
    "technology": "Tecnologia", "office": "Sede", "phone": "Telefono", "exif": "Metadati immagine",
    "username": "Username", "roles": "Ruoli", "exposed_file": "File esposto", "open_service": "Servizi esposti",
    "vuln": "Vulnerabilita' note", "domain_reg": "Dominio", "network": "Rete", "web_header": "Sicurezza web",
    "security_txt": "security.txt", "code_secret": "Codice su GitHub", "cloud_bucket": "Storage cloud",
    "breach": "Violazione di dati",
}
# Finding che riguardano file/documenti pubblicati (per il filtro della pagina del job: categoria "File").
# Tutto il resto e' classificato come "Organizzazione".
FILE_KINDS = frozenset({"exif", "username", "exposed_file", "code_secret"})
POLL = 0.2  # secondi tra un controllo e l'altro mentre una fonte lavora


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
        job_id = c.execute(
            "INSERT INTO jobs (company_id, sources) VALUES (?, ?)", (company_id, ",".join(names))
        ).lastrowid
        c.executemany("INSERT INTO job_sources (job_id, position, source) VALUES (?, ?, ?)",
                      [(job_id, i, n) for i, n in enumerate(names)])
        return job_id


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


def job_sources(job_id: int) -> list[sqlite3.Row]:
    with connect() as c:
        return c.execute("SELECT * FROM job_sources WHERE job_id = ? ORDER BY position", (job_id,)).fetchall()


def snapshot(job_id: int) -> tuple:
    """Firma economica dello stato del job: lo stream SSE invia un aggiornamento solo quando cambia."""
    with connect() as c:
        j = c.execute("SELECT status, found, error, pattern_note, finished_at FROM jobs WHERE id=?",
                      (job_id,)).fetchone()
        s = c.execute("SELECT source, status, found, note, error FROM job_sources WHERE job_id=?"
                      " ORDER BY position", (job_id,)).fetchall()
    return (tuple(j) if j else None, tuple(tuple(r) for r in s))


def request_cancel(job_id: int) -> bool:
    """Annulla subito un job in attesa; per uno in corso segnala l'annullamento, che arriva entro ~POLL secondi.

    Ritorna True se il job era ancora attivo.
    """
    with connect() as c:
        pending = c.execute(
            "UPDATE jobs SET status='cancelled', cancel_requested=1, finished_at=datetime('now')"
            " WHERE id=? AND status='pending'", (job_id,)).rowcount
        if pending:
            c.execute("UPDATE job_sources SET status='skipped' WHERE job_id=? AND status='pending'", (job_id,))
        running = c.execute(
            "UPDATE jobs SET cancel_requested=1 WHERE id=? AND status='running'", (job_id,)).rowcount
        return bool(pending or running)


def _cancel_requested(job_id: int) -> bool:
    with connect() as c:
        row = c.execute("SELECT cancel_requested FROM jobs WHERE id=?", (job_id,)).fetchone()
        return bool(row and row["cancel_requested"])


def _set_source(job_id: int, source: str, status: str, **fields) -> None:
    sets = ["status=?"] + [f"{k}=?" for k in fields]
    if status == "running":
        sets.append("started_at=datetime('now')")
    elif status != "pending":
        sets.append("finished_at=datetime('now')")
    with connect() as c:
        c.execute(f"UPDATE job_sources SET {', '.join(sets)} WHERE job_id=? AND source=?",
                  (status, *fields.values(), job_id, source))


def _progress(job_id: int, source: str):
    def report(note: str) -> None:
        with connect() as c:  # solo finche' la fonte e' in corso: una fonte abbandonata non scrive piu'
            c.execute("UPDATE job_sources SET note=? WHERE job_id=? AND source=? AND status='running'",
                      (note[:200], job_id, source))
    return report


def _run_source(job_id: int, name: str, target: Target) -> tuple[str, list[Person] | Exception | None]:
    """Esegue una fonte in un thread. Ritorna ('ok', persone) | ('error', eccezione) | ('cancelled', None)."""
    box: dict = {}

    def work() -> None:
        try:
            box["people"] = REGISTRY[name].search(target)
        except Exception as e:  # noqa: BLE001 - riportato al chiamante
            box["error"] = e

    t = threading.Thread(target=work, name=f"job{job_id}-{name}", daemon=True)
    t.start()
    while t.is_alive():
        t.join(POLL)
        if t.is_alive() and _cancel_requested(job_id):
            return "cancelled", None  # il thread finira' da solo; il risultato verra' ignorato
    if isinstance(box.get("error"), Cancelled):
        return "cancelled", None
    if "error" in box:
        return "error", box["error"]
    return "ok", box.get("people", [])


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
    errors: list[str] = []
    ok_sources = 0
    found = 0
    raw: list[Person] = []  # risultati grezzi di tutte le fonti: in DB va la versione deduplicata
    hint: str | None = None
    for name in job["sources"].split(","):
        if _cancel_requested(job_id):
            _cancel(job_id, errors, found)
            return
        target = Target(company["name"], company["domain"], website=company["website"],
                        github_org=company["github_org"],
                        cancelled=lambda: _cancel_requested(job_id), progress=_progress(job_id, name))
        _set_source(job_id, name, "running")
        outcome, result = _run_source(job_id, name, target)
        hint = hint or target.options.get("pattern_hint")
        if outcome == "cancelled":
            _set_source(job_id, name, "cancelled")
            _cancel(job_id, errors, found)
            return
        if outcome == "error":
            msg = f"{type(result).__name__}: {result}"
            errors.append(f"{name}: {msg}")
            _set_source(job_id, name, "failed", error=msg[:500])
            continue
        ok_sources += 1
        raw += [p if p.source else replace(p, source=name) for p in result]
        found = _store_people(job_id, raw)
        _store_findings(job_id, name, target.findings)
        extra = {"note": f"{len(target.findings)} informazioni sull'organizzazione"} if target.findings else {}
        _set_source(job_id, name, "done", found=len(result), **extra)  # senza: resta l'ultimo avanzamento
    status = "done" if ok_sources else "failed"
    if ok_sources:
        infer_email_pattern(job_id, company["id"], hint)
        analyze(job_id)
    _finish(job_id, status, "; ".join(errors), found)


def _cancel(job_id: int, errors: list[str], found: int) -> None:
    with connect() as c:
        c.execute("UPDATE job_sources SET status='skipped' WHERE job_id=? AND status='pending'", (job_id,))
    _finish(job_id, "cancelled", "; ".join(errors), found)


def _store_people(job_id: int, raw: list[Person]) -> int:
    """Sostituisce le persone del job con la versione deduplicata di `raw`; ritorna quante sono."""
    merged = dedupe.merge(raw)
    with connect() as c:
        c.execute("DELETE FROM job_people WHERE job_id=?", (job_id,))
        c.executemany(
            "INSERT INTO job_people (job_id, first, last, role, source, url, confidence, email, department, seniority,"
            " reasons) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(job_id, p.first, p.last, p.role, p.source, p.url, p.confidence, p.email, *roles.classify(p.role),
              "\n".join(p.reasons))
             for p in merged])
        c.execute("UPDATE jobs SET found=? WHERE id=?", (len(merged), job_id))
    return len(merged)


SEVERITY_ORDER = "CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END"


def _store_findings(job_id: int, source: str, findings: list) -> None:
    if not findings:
        return
    with connect() as c:
        c.executemany(
            "INSERT INTO job_findings (job_id, source, kind, title, detail, severity, url, data)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [(job_id, source, f.kind, f.title[:300], f.detail[:2000], f.severity, f.url[:500],
              json.dumps(f.data, ensure_ascii=False, default=str)[:20000]) for f in findings])


def job_findings(job_id: int) -> list[sqlite3.Row]:
    with connect() as c:
        return c.execute(f"SELECT * FROM job_findings WHERE job_id=? ORDER BY {SEVERITY_ORDER}, kind, id",
                         (job_id,)).fetchall()


def analyze(job_id: int) -> None:
    """Analisi locale a fine job, sui dati gia' raccolti: esposizione per ruolo e convenzione degli username."""
    from .sources import Finding

    people = job_people(job_id)
    found: list[Finding] = []
    summary = roles.exposure_summary([p["role"] for p in people])
    if summary:
        sev, detail, counts = summary
        n = sum(counts.values())
        found.append(Finding("roles", f"{n} persone con ruolo pubblico", detail, sev, data={"per_area": counts}))
    with connect() as c:
        rows = c.execute("SELECT data FROM job_findings WHERE job_id=? AND kind='username'", (job_id,)).fetchall()
    usernames = [u for r in rows for u in json.loads(r["data"] or "{}").get("usernames", [])]
    if usernames:
        inference = emailgen.infer_username_pattern(usernames, [(p["first"], p["last"]) for p in people])
        if inference:
            found.append(Finding(
                "username", f"Convenzione degli account: {inference.pattern}",
                f"{inference.support} username su {inference.total} riconducibili a una persona seguono lo schema "
                f"{emailgen.PATTERNS[inference.pattern]}: e' probabilmente anche il formato degli account interni "
                "(e spesso delle email).", "low", data={"ranking": dict(inference.ranking)}))
    _store_findings(job_id, "analisi", found)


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


def _finish(job_id: int, status: str, error: str = "", found: int | None = None) -> None:
    from . import audit, retention  # import locale: retention importa engines, che ai job non serve

    with connect() as c:
        c.execute(
            "UPDATE jobs SET status=?, error=?, finished_at=datetime('now'),"
            " found=COALESCE(?, found) WHERE id=?", (status, error, found, job_id))
        row = c.execute("SELECT j.found, co.id, co.domain FROM jobs j LEFT JOIN companies co ON co.id = j.company_id"
                        " WHERE j.id=?", (job_id,)).fetchone()
    company = {"id": row["id"], "domain": row["domain"]} if row and row["id"] is not None else None
    audit.log("job_finished", company, f"job {job_id}: {STATUS_LABEL.get(status, status)}, "
                                       f"{row['found'] if row else 0} persone")
    retention.purge("fine job")


def rerun(job_id: int) -> int:
    job = get_job(job_id)
    if job is None:
        raise JobError("Job non trovato")
    return create_job(job["company_id"], job["sources"].split(","))


def recover_interrupted() -> int:
    """Da chiamare all'avvio: i job rimasti attivi dopo un riavvio non finiranno mai."""
    with connect() as c:
        c.execute("UPDATE job_sources SET status='failed', error='Interrotto da un riavvio dell''app',"
                  " finished_at=datetime('now') WHERE status='running'")
        c.execute("UPDATE job_sources SET status='skipped' WHERE status='pending'")
        return c.execute(
            "UPDATE jobs SET status='failed', error='Interrotto da un riavvio dell''app',"
            " finished_at=datetime('now') WHERE status IN ('pending', 'running')").rowcount
