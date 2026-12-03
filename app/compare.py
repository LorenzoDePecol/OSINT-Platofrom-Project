"""Confronto tra due ricerche della stessa azienda: cosa e' nuovo e cosa non e' stato ritrovato."""
from __future__ import annotations

from .db import connect
from .names import person_key


def others(job_id: int) -> list[dict]:
    """Le altre ricerche concluse della stessa azienda, dalla piu' recente."""
    with connect() as c:
        rows = c.execute(
            "SELECT * FROM jobs WHERE company_id = (SELECT company_id FROM jobs WHERE id=?) AND id != ?"
            " AND status NOT IN ('pending', 'running') ORDER BY id DESC", (job_id, job_id)).fetchall()
    return [dict(r) for r in rows]


def _items(job_id: int) -> dict[str, dict]:
    """{categoria: {chiave di confronto: (id, etichetta, esclusa)}}."""
    with connect() as c:
        people = c.execute("SELECT * FROM job_people WHERE job_id=?", (job_id,)).fetchall()
        findings = c.execute("SELECT * FROM job_findings WHERE job_id=?", (job_id,)).fetchall()
        files = c.execute("SELECT * FROM job_files WHERE job_id=?", (job_id,)).fetchall()
    return {
        "people": {person_key(p["first"], p["last"]): (p["id"], f"{p['first']} {p['last']}", p["excluded"])
                   for p in people},
        "findings": {(f["kind"], f["title"]): (f["id"], f["title"], f["excluded"]) for f in findings},
        "files": {f["url"]: (f["id"], f["title"] or f["url"], 0) for f in files},
    }


def build(job, other_id: int | None = None) -> dict | None:
    """Confronto di `job` con `other_id`; senza indicazione, con la ricerca conclusa precedente.

    `other_id` = 0 disattiva il confronto. None se non c'e' nulla con cui confrontare.
    """
    candidates = others(job["id"])
    if not candidates:
        return None
    if other_id is None:
        other = next((o for o in candidates if o["id"] < job["id"]), None)
    else:
        other = next((o for o in candidates if o["id"] == other_id), None)
    result = {"candidates": candidates, "other": other, "people": set(), "findings": set(), "files": set(),
              "gone": {}, "different_sources": False}
    if other is None:
        return result
    now, before = _items(job["id"]), _items(other["id"])
    for category in ("people", "findings", "files"):
        result[category] = {v[0] for k, v in now[category].items() if k not in before[category]}
        result["gone"][category] = sorted(v[1] for k, v in before[category].items()
                                          if k not in now[category] and not v[2])
    result["different_sources"] = set(job["sources"].split(",")) != set(other["sources"].split(","))
    return result
