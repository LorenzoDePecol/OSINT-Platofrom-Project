"""Conservazione dei dati (GDPR art. 5.1.e, limitazione della conservazione): soglie di cancellazione.

I dati raccolti (persone, email, risultati delle ricerche) servono solo per la durata dell'incarico. Soglie
configurabili da Impostazioni, con default da variabili d'ambiente; 0 = nessun limite per quella soglia.

| Soglia                  | Default | Cosa cancella                                                            |
|-------------------------|---------|---------------------------------------------------------------------------|
| retention.job_days      | 90      | job terminati da piu' di N giorni, con persone, email e stato delle fonti |
| retention.keep_jobs     | 0       | per ogni profilo tiene solo gli ultimi N job                              |
| retention.audit_days    | 365     | righe del registro delle attivita' piu' vecchie di N giorni               |
| (cache delle ricerche)  | -       | risposte dei motori scadute (OSINT_CACHE_HOURS): contengono nomi e snippet |

I job in corso non vengono mai toccati. La pulizia gira all'avvio, ogni ora e alla fine di ogni job; con
`PRAGMA secure_delete` i dati cancellati vengono sovrascritti nel file, poi il WAL viene svuotato.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from . import audit, engines, files, settings
from .db import connect

ACTIVE = ("pending", "running")


@dataclass(frozen=True)
class Threshold:
    key: str
    env: str
    default: int
    label: str
    unit: str


THRESHOLDS: tuple[Threshold, ...] = (
    Threshold("retention.job_days", "OSINT_RETENTION_DAYS", 90,
              "Cancella i job terminati da piu' di", "giorni"),
    Threshold("retention.keep_jobs", "OSINT_RETENTION_KEEP_JOBS", 0,
              "Per ogni profilo tieni solo gli ultimi", "job"),
    Threshold("retention.audit_days", "OSINT_AUDIT_DAYS", 365,
              "Cancella le righe del registro piu' vecchie di", "giorni"),
)
BY_KEY = {t.key: t for t in THRESHOLDS}
MAX_VALUE = 3650


class RetentionError(ValueError):
    pass


def value(key: str) -> int:
    """Soglia corrente: valore salvato da UI, altrimenti variabile d'ambiente, altrimenti default."""
    t = BY_KEY[key]
    raw = settings.get(t.key) or os.environ.get(t.env) or str(t.default)
    try:
        return max(0, min(MAX_VALUE, int(raw)))
    except ValueError:
        return t.default


def current() -> dict[str, int]:
    return {t.key: value(t.key) for t in THRESHOLDS}


def save(values: dict[str, str]) -> dict[str, int]:
    """Salva le soglie inviate dal form; restituisce le soglie cambiate."""
    changed = {}
    for t in THRESHOLDS:
        raw = str(values.get(t.key, "")).strip()
        if raw == "":
            continue
        if not raw.isdigit() or int(raw) > MAX_VALUE:
            raise RetentionError(f"{t.label}: un numero intero da 0 a {MAX_VALUE} (0 = nessun limite)")
        if int(raw) != value(t.key):
            settings.set_value(t.key, str(int(raw)))
            changed[t.key] = int(raw)
    if changed:
        audit.log("retention_changed", detail=", ".join(f"{k.split('.')[1]}={v}" for k, v in changed.items()))
    return changed


# ---- selezione di cio' che va cancellato ---------------------------------------------------------------

def _old_jobs_sql(days: int) -> tuple[str, tuple]:
    sql = (f"SELECT id FROM jobs WHERE status NOT IN {ACTIVE}"
           " AND COALESCE(finished_at, created_at) < datetime('now', ?)")
    return sql, (f"-{days} days",)


def _extra_jobs_sql(keep: int) -> tuple[str, tuple]:
    sql = ("SELECT id FROM (SELECT id, status, ROW_NUMBER() OVER (PARTITION BY company_id ORDER BY id DESC) AS rn"
           f" FROM jobs) WHERE rn > ? AND status NOT IN {ACTIVE}")
    return sql, (keep,)


def _expired_cache_sql() -> tuple[str, tuple]:
    hours = engines.cache_hours()
    if hours <= 0:  # cache disattivata: qualunque riga rimasta e' da buttare
        return "SELECT rowid FROM search_cache", ()
    return "SELECT rowid FROM search_cache WHERE created_at < datetime('now', ?)", (f"-{hours} hours",)


def _targets() -> dict[str, tuple[str, tuple]]:
    t = current()
    out = {"cache": _expired_cache_sql()}
    if t["retention.job_days"]:
        out["jobs_old"] = _old_jobs_sql(t["retention.job_days"])
    if t["retention.keep_jobs"]:
        out["jobs_extra"] = _extra_jobs_sql(t["retention.keep_jobs"])
    if t["retention.audit_days"]:
        out["audit"] = ("SELECT id FROM audit_log WHERE at < datetime('now', ?)",
                        (f"-{t['retention.audit_days']} days",))
    return out


def preview() -> dict[str, int]:
    """Quanto verrebbe cancellato adesso, senza cancellare nulla."""
    with connect() as c:
        targets = _targets()
        jobs = set()
        for k in ("jobs_old", "jobs_extra"):
            if k in targets:
                jobs |= {r[0] for r in c.execute(*targets[k])}
        people = 0
        if jobs:
            marks = ",".join("?" * len(jobs))
            people = c.execute(f"SELECT COUNT(*) FROM job_people WHERE job_id IN ({marks})", tuple(jobs)).fetchone()[0]
        return {
            "jobs": len(jobs),
            "people": people,
            "cache": len(c.execute(*targets["cache"]).fetchall()),
            "audit": len(c.execute(*targets["audit"]).fetchall()) if "audit" in targets else 0,
        }


def purge(trigger: str = "automatica") -> dict[str, int]:
    """Applica le soglie. Scrive una riga nel registro solo se ha cancellato qualcosa."""
    counts = preview()
    if not any(counts.values()):
        return counts
    with connect() as c:
        targets = _targets()
        for k in ("jobs_old", "jobs_extra"):
            if k in targets:  # ON DELETE CASCADE: job_people -> emails, job_sources, job_files
                files.remove_job_files(r[0] for r in c.execute(targets[k][0], targets[k][1]).fetchall())
                c.execute(f"DELETE FROM jobs WHERE id IN ({targets[k][0]})", targets[k][1])
        c.execute(f"DELETE FROM search_cache WHERE rowid IN ({targets['cache'][0]})", targets["cache"][1])
        if "audit" in targets:
            c.execute(f"DELETE FROM audit_log WHERE id IN ({targets['audit'][0]})", targets["audit"][1])
    checkpoint()
    audit.log("purge", detail=f"{trigger}: {counts['jobs']} job, {counts['people']} persone, "
                              f"{counts['cache']} ricerche in cache, {counts['audit']} righe di registro")
    return counts


def checkpoint() -> None:
    """Svuota il WAL: le pagine con i dati cancellati non restano nel file -wal."""
    with connect() as c:
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")


# ---- cancellazioni manuali -------------------------------------------------------------------------------

def delete_job(job_id: int, force: bool = False) -> bool:
    """Elimina un job. Con `force` elimina anche uno ancora attivo (o rimasto bloccato): ne chiede l'annullamento,
    il thread eventuale smette alla prossima verifica e i suoi ultimi salvataggi non trovano piu' il job."""
    with connect() as c:
        row = c.execute("SELECT j.status, co.id, co.domain FROM jobs j JOIN companies co ON co.id = j.company_id"
                        " WHERE j.id = ?", (job_id,)).fetchone()
        if row is None:
            return False
        if row["status"] in ACTIVE:
            if not force:
                raise RetentionError("Il job e' in corso: annullalo prima di eliminarlo")
            c.execute("UPDATE jobs SET cancel_requested=1 WHERE id=?", (job_id,))
        people = c.execute("SELECT COUNT(*) FROM job_people WHERE job_id=?", (job_id,)).fetchone()[0]
        files.remove_job_files([job_id])  # le copie dei file scaricati vanno sovrascritte e tolte dal disco
        c.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
    checkpoint()
    audit.log("job_deleted", {"id": row["id"], "domain": row["domain"]}, f"job {job_id}, {people} persone")
    return True


def delete_company_data(company_id: int) -> int:
    """Elimina tutti i job (persone, email) di un profilo, tenendo il profilo. Restituisce i job eliminati."""
    with connect() as c:
        co = c.execute("SELECT id, domain FROM companies WHERE id=?", (company_id,)).fetchone()
        if co is None:
            return 0
        if c.execute(f"SELECT 1 FROM jobs WHERE company_id=? AND status IN {ACTIVE}", (company_id,)).fetchone():
            raise RetentionError("C'e' un job in corso: annullalo prima di eliminare i dati")
        people = c.execute("SELECT COUNT(*) FROM job_people p JOIN jobs j ON j.id = p.job_id WHERE j.company_id=?",
                           (company_id,)).fetchone()[0]
        files.remove_job_files(r[0] for r in c.execute("SELECT id FROM jobs WHERE company_id=?", (company_id,)))
        n = c.execute("DELETE FROM jobs WHERE company_id=?", (company_id,)).rowcount
    checkpoint()
    audit.log("company_data_deleted", co, f"{n} job, {people} persone")
    return n


def delete_company(company_id: int, force: bool = False) -> bool:
    """Elimina il profilo con tutti i job, persone ed email. Con job attivi serve `force` (li annulla)."""
    with connect() as c:
        co = c.execute("SELECT id, domain FROM companies WHERE id=?", (company_id,)).fetchone()
        if co is None:
            return False
        active = c.execute(f"SELECT COUNT(*) FROM jobs WHERE company_id=? AND status IN {ACTIVE}",
                           (company_id,)).fetchone()[0]
        if active and not force:
            raise RetentionError("C'e' un job in corso: annullalo prima di eliminare il profilo")
        n_jobs = c.execute("SELECT COUNT(*) FROM jobs WHERE company_id=?", (company_id,)).fetchone()[0]
        c.execute("UPDATE jobs SET cancel_requested=1 WHERE company_id=?", (company_id,))
        files.remove_job_files(r[0] for r in c.execute("SELECT id FROM jobs WHERE company_id=?", (company_id,)))
        c.execute("DELETE FROM companies WHERE id=?", (company_id,))
    checkpoint()
    audit.log("company_deleted", co, f"con {n_jobs} job")
    return True
