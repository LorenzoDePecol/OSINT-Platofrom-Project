"""Dati riassuntivi per le sezioni del menù (home, aziende, ricerche): sola lettura sul database locale."""
from __future__ import annotations

from . import sourcesets
from .db import connect

_JOBS = ("SELECT j.*, c.name AS company_name, c.domain AS company_domain FROM jobs j"
         " JOIN companies c ON c.id = j.company_id")


def search_kind(sources: str) -> str:
    """Descrizione breve di una ricerca in base alle fonti usate."""
    names = [n for n in sources.split(",") if n]
    groups = {sourcesets.group_of(n) for n in names}
    if groups == {"test"}:
        return "Dimostrativa"
    return "Visita il sito" if "active" in groups else "Discreta"


def all_jobs(limit: int | None = None) -> list[dict]:
    """Ricerche di tutte le aziende, dalla più recente."""
    with connect() as c:
        rows = c.execute(f"{_JOBS} ORDER BY j.id DESC LIMIT ?", (limit if limit else -1,)).fetchall()
    return [{**dict(r), "kind": search_kind(r["sources"])} for r in rows]


def latest_job_with(table: str) -> int | None:
    """La ricerca più recente che ha risultati in una delle tabelle note; None se nessuna."""
    queries = {
        "people": "SELECT MAX(job_id) FROM job_people",
        "exposure": "SELECT MAX(job_id) FROM (SELECT job_id FROM job_findings UNION ALL"
                    " SELECT job_id FROM job_files)",
    }
    with connect() as c:
        return c.execute(queries[table]).fetchone()[0]


def totals() -> dict:
    with connect() as c:
        one = lambda sql: c.execute(sql).fetchone()[0]
        return {
            "companies": one("SELECT COUNT(*) FROM companies"),
            "jobs": one("SELECT COUNT(*) FROM jobs"),
            "finished": one("SELECT COUNT(*) FROM jobs WHERE status = 'done'"),
            "people": one("SELECT COUNT(*) FROM (SELECT DISTINCT j.company_id, lower(p.first), lower(p.last)"
                          " FROM job_people p JOIN jobs j ON j.id = p.job_id WHERE p.excluded = 0)"),
            "confirmed": one("SELECT COUNT(*) FROM emails WHERE state = 'confirmed'"),
            "serious": one("SELECT COUNT(*) FROM (SELECT DISTINCT j.company_id, f.kind, f.title"
                           " FROM job_findings f JOIN jobs j ON j.id = f.job_id WHERE f.severity = 'high' AND f.excluded = 0)"),
        }


def company_stats() -> dict[int, dict]:
    """Per ogni azienda: numero di ricerche, persone distinte e problemi gravi."""
    out: dict[int, dict] = {}
    queries = {
        "jobs": "SELECT company_id, COUNT(*) FROM jobs GROUP BY company_id",
        "people": "SELECT company_id, COUNT(*) FROM (SELECT DISTINCT j.company_id, lower(p.first), lower(p.last)"
                  " FROM job_people p JOIN jobs j ON j.id = p.job_id WHERE p.excluded = 0) GROUP BY company_id",
        "serious": "SELECT company_id, COUNT(*) FROM (SELECT DISTINCT j.company_id, f.kind, f.title"
                   " FROM job_findings f JOIN jobs j ON j.id = f.job_id WHERE f.severity = 'high'"
                   " AND f.excluded = 0) GROUP BY company_id",
    }
    with connect() as c:
        for key, sql in queries.items():
            for company_id, n in c.execute(sql).fetchall():
                out.setdefault(company_id, {"jobs": 0, "people": 0, "serious": 0})[key] = n
    return out
