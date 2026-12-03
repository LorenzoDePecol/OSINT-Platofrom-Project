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
import os
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from . import companies, dedupe, emailgen, roles, sourcesets
from .db import connect
from .names import person_key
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
    "username": "Username", "roles": "Ruoli", "excluded": "Profili scartati", "exposed_file": "File esposto", "open_service": "Servizi esposti",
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


def lane_plan(names: list[str], workers: int) -> list[list[str]]:
    """Raggruppa le fonti in corsie da eseguire in parallelo, ciascuna in ordine.

    Le fonti che usano la stessa risorsa (motore di ricerca, sito dell'azienda, DNS e certificati, servizi di
    terzi) stanno nella stessa corsia, cosi' non si martella lo stesso servizio. Con `workers` <= 1 e' una sola
    corsia nell'ordine scelto dall'utente (comportamento sequenziale). Le fonti senza corsia stanno insieme.
    """
    if workers <= 1:
        return [list(names)]
    lanes: dict[str, list[str]] = {}
    for n in names:
        lanes.setdefault(sourcesets.LANES.get(n, "other"), []).append(n)
    return list(lanes.values())


def lane_workers() -> int:
    """Corsie eseguibili insieme (OSINT_JOB_LANES, default 6; 1 = tutto in sequenza)."""
    try:
        return max(1, int(os.environ.get("OSINT_JOB_LANES", "6")))
    except ValueError:
        return 6


class _Run:
    """Stato condiviso tra le corsie di un job: risultati per fonte, in ordine di fonte, e blocco per il DB."""

    def __init__(self, job_id: int, names: list[str]):
        self.job_id, self.names = job_id, names
        self.lock = threading.Lock()
        self.people: dict[str, list[Person]] = {}
        self.errors: dict[str, str] = {}
        self.hints: dict[str, str | None] = {}
        self.ok: set[str] = set()
        self.found = 0
        self.cancelled = False
        self.gone = False  # job eliminato mentre girava

    def raw(self) -> list[Person]:
        """Risultati di tutte le fonti finite, nell'ordine delle fonti (non in quello di completamento)."""
        return [p if p.source else replace(p, source=n) for n in self.names for p in self.people.get(n, [])]


def _run_lane(run: _Run, company, lane: list[str]) -> None:
    job_id = run.job_id
    for i, name in enumerate(lane):
        if run.cancelled or _cancel_requested(job_id):
            run.cancelled = True
            return
        if get_job(job_id) is None:
            run.gone = True
            return
        target = Target(company["name"], company["domain"], website=company["website"],
                        github_org=company["github_org"],
                        cancelled=lambda: _cancel_requested(job_id), progress=_progress(job_id, name))
        _set_source(job_id, name, "running")
        outcome, result = _run_source(job_id, name, target)
        if outcome == "cancelled":
            _set_source(job_id, name, "cancelled")
            run.cancelled = True
            return
        if outcome == "error":
            msg = f"{type(result).__name__}: {result}"
            with run.lock:
                run.errors[name] = f"{name}: {msg}"
            _set_source(job_id, name, "failed", error=msg[:500])
            continue
        try:
            with run.lock:  # DB e deduplicazione: una corsia alla volta
                run.people[name] = result
                run.ok.add(name)
                run.hints[name] = target.options.get("pattern_hint")
                run.found = _store_people(job_id, run.raw())
                _store_findings(job_id, name, target.findings)
                _store_files(job_id, name, target.files)
            extra = {"note": f"{len(target.findings)} informazioni sull'organizzazione"} if target.findings else {}
            _set_source(job_id, name, "done", found=len(result), **extra)  # senza: resta l'ultimo avanzamento
        except sqlite3.IntegrityError:  # il job e' stato eliminato nel frattempo: niente da salvare
            run.gone = True
            return


def run_job(job_id: int) -> None:
    """Esegue il job (bloccante). Ogni fonte che fallisce viene registrata senza fermare le altre.

    Le fonti girano in corsie parallele (vedi `lane_plan`); i risultati si uniscono nell'ordine delle fonti.
    """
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
    names = job["sources"].split(",")
    run = _Run(job_id, names)
    lanes = lane_plan(names, lane_workers())
    if len(lanes) == 1:
        _run_lane(run, company, lanes[0])
    else:
        with ThreadPoolExecutor(max_workers=min(len(lanes), lane_workers()), thread_name_prefix=f"job{job_id}-lane") as pool:
            for future in [pool.submit(_run_lane, run, company, lane) for lane in lanes]:
                future.result()
    if run.gone:
        return
    errors = [run.errors[n] for n in names if n in run.errors]
    if run.cancelled or _cancel_requested(job_id):
        _cancel(job_id, errors, run.found)
        return
    hint = next((run.hints[n] for n in names if run.hints.get(n)), None)
    status = "done" if run.ok else "failed"
    if run.ok:
        infer_email_pattern(job_id, company["id"], hint)
        analyze(job_id)
    _finish(job_id, status, "; ".join(errors), run.found)


def _cancel(job_id: int, errors: list[str], found: int) -> None:
    with connect() as c:
        c.execute("UPDATE job_sources SET status='skipped' WHERE job_id=? AND status='pending'", (job_id,))
    _finish(job_id, "cancelled", "; ".join(errors), found)


_SAME_COMPANY = "SELECT id FROM jobs WHERE company_id = (SELECT company_id FROM jobs WHERE id=?)"


def _excluded_people(c: sqlite3.Connection, job_id: int) -> dict:
    """{chiave persona: motivo} delle persone escluse in una ricerca della stessa azienda di `job_id`."""
    rows = c.execute(f"SELECT first, last, excluded_reason FROM job_people WHERE excluded=1"
                     f" AND job_id IN ({_SAME_COMPANY})", (job_id,)).fetchall()
    return {person_key(r["first"], r["last"]): r["excluded_reason"] for r in rows}


def get_person(person_id: int) -> sqlite3.Row | None:
    with connect() as c:
        return c.execute("SELECT * FROM job_people WHERE id=?", (person_id,)).fetchone()


def set_person_excluded(person_id: int, excluded: bool, reason: str = "") -> None:
    """Esclude (o riammette) una persona in tutte le ricerche della stessa azienda."""
    person = get_person(person_id)
    if person is None:
        return
    key = person_key(person["first"], person["last"])
    reason = reason.strip()[:200] if excluded else ""
    with connect() as c:
        rows = c.execute(f"SELECT id, first, last FROM job_people WHERE job_id IN ({_SAME_COMPANY})",
                         (person["job_id"],)).fetchall()
        c.executemany("UPDATE job_people SET excluded=?, excluded_reason=? WHERE id=?",
                      [(int(excluded), reason, r["id"]) for r in rows if person_key(r["first"], r["last"]) == key])


def _store_people(job_id: int, raw: list[Person]) -> int:
    """Sostituisce le persone del job con la versione deduplicata di `raw`; ritorna quante sono."""
    merged = dedupe.merge(raw)
    with connect() as c:
        excluded = _excluded_people(c, job_id)  # letto prima di sostituire le righe di questo job
        c.execute("DELETE FROM job_people WHERE job_id=?", (job_id,))
        c.executemany(
            "INSERT INTO job_people (job_id, first, last, role, source, url, confidence, email, department, seniority,"
            " reasons) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(job_id, p.first, p.last, p.role, p.source, p.url, p.confidence, p.email, *roles.classify(p.role),
              "\n".join(p.reasons))
             for p in merged])
        # una persona gia' esclusa dall'analista resta esclusa quando una ricerca la ritrova
        for row in c.execute("SELECT id, first, last FROM job_people WHERE job_id=?", (job_id,)).fetchall():
            key = person_key(row["first"], row["last"])
            if key in excluded:
                c.execute("UPDATE job_people SET excluded=1, excluded_reason=? WHERE id=?", (excluded[key], row["id"]))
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
        # un'informazione gia' esclusa dal report resta esclusa quando una nuova ricerca la ritrova
        match = (" FROM job_findings o JOIN jobs oj ON oj.id = o.job_id"
                 " WHERE o.excluded=1 AND o.kind = job_findings.kind AND o.title = job_findings.title"
                 " AND oj.company_id = (SELECT company_id FROM jobs WHERE id=?)")
        c.execute(f"UPDATE job_findings SET excluded=1, excluded_reason=COALESCE((SELECT o.excluded_reason{match}"
                  f" LIMIT 1), '') WHERE job_id=? AND EXISTS (SELECT 1{match})", (job_id, job_id, job_id))


def get_finding(finding_id: int) -> sqlite3.Row | None:
    with connect() as c:
        return c.execute("SELECT * FROM job_findings WHERE id=?", (finding_id,)).fetchone()


def set_finding_excluded(finding_id: int, excluded: bool, reason: str = "") -> None:
    """Esclude (o riammette) un'informazione dal report, in tutte le ricerche della stessa azienda."""
    reason = reason.strip()[:200] if excluded else ""
    with connect() as c:
        c.execute(
            "UPDATE job_findings SET excluded=?, excluded_reason=? WHERE (kind, title) ="
            " (SELECT kind, title FROM job_findings WHERE id=?) AND job_id IN"
            " (SELECT id FROM jobs WHERE company_id = (SELECT j.company_id FROM job_findings f"
            " JOIN jobs j ON j.id = f.job_id WHERE f.id=?))", (int(excluded), reason, finding_id, finding_id))


def _store_files(job_id: int, source: str, files: list) -> None:
    if not files:
        return
    with connect() as c:
        c.executemany("INSERT OR IGNORE INTO job_files (job_id, source, url, title, category, severity)"
                      " VALUES (?, ?, ?, ?, ?, ?)",
                      [(job_id, source, f.url, f.title, f.category, f.severity) for f in files])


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
