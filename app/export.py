"""Export CSV/JSON dei risultati di un job o di un intero profilo azienda.

- JSON: struttura annidata (persone -> email), comoda da rielaborare.
- CSV: una riga per coppia persona/email (persone senza email: una riga con email vuota).
- Le email scartate sono escluse, salvo `include_discarded=True`.
- CSV injection: le celle che iniziano con = + - @ (o tab/CR) vengono prefissate con un apice, cosi' Excel
  e LibreOffice non le eseguono come formule (i dati arrivano da fonti pubbliche non fidate).

Ricordare: l'export contiene dati personali (GDPR). Non committarlo e conservarlo solo per il tempo dell'incarico.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime

from .db import connect

CSV_FIELDS = ("company", "domain", "job_id", "first", "last", "role", "sources", "confidence", "profile_url",
              "public_email", "email", "email_pattern", "syntax_ok", "mx", "smtp", "smtp_detail", "state")
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _people(where: str, args: tuple, include_discarded: bool) -> list[dict]:
    """Persone (con le loro email) dei job che soddisfano `where` (condizione sulla tabella jobs).

    `include_discarded` riporta anche le email scartate e le persone escluse dall'analista.
    """
    keep = "" if include_discarded else " AND p.excluded = 0"
    with connect() as c:
        people = c.execute(
            f"SELECT p.*, j.id AS job FROM job_people p JOIN jobs j ON j.id = p.job_id WHERE j.{where}{keep}"
            " ORDER BY j.id, p.last, p.first", args).fetchall()
        states = ("candidate", "confirmed", "discarded") if include_discarded else ("candidate", "confirmed")
        mails = c.execute(
            f"SELECT e.* FROM emails e JOIN job_people p ON p.id = e.person_id JOIN jobs j ON j.id = p.job_id"
            f" WHERE j.{where} AND e.state IN ({','.join('?' * len(states))}) ORDER BY e.pattern != 'public',"
            " e.address", (*args, *states)).fetchall()
    by_person: dict[int, list[dict]] = {}
    for e in mails:
        by_person.setdefault(e["person_id"], []).append({
            "address": e["address"], "pattern": e["pattern"], "syntax_ok": bool(e["syntax_ok"]),
            "mx": None if e["mx"] is None else bool(e["mx"]), "smtp": e["smtp"],
            "smtp_detail": e["smtp_detail"], "state": e["state"], "checked_at": e["checked_at"],
        })
    return [{
        "job_id": p["job"], "first": p["first"], "last": p["last"], "role": p["role"],
        "sources": [s for s in p["source"].split(",") if s], "confidence": p["confidence"],
        "profile_url": p["url"], "public_email": p["email"], "emails": by_person.get(p["id"], []),
    } for p in people]


def job_data(job_id: int, include_discarded: bool = False) -> list[dict]:
    return _people("id = ?", (job_id,), include_discarded)


def company_data(company_id: int, include_discarded: bool = False) -> list[dict]:
    return _people("company_id = ?", (company_id,), include_discarded)


def findings_data(where: str, args: tuple, include_excluded: bool = False) -> list[dict]:
    """Informazioni sull'organizzazione (non persone) dei job selezionati, senza quelle escluse dal report."""
    keep = "" if include_excluded else " AND f.excluded = 0"
    with connect() as c:
        rows = c.execute(
            f"SELECT f.*, j.id AS job FROM job_findings f JOIN jobs j ON j.id = f.job_id WHERE j.{where}{keep}"
            " ORDER BY f.job_id, f.id", args).fetchall()
    return [{"job": r["job"], "source": r["source"], "kind": r["kind"], "severity": r["severity"],
             "title": r["title"], "detail": r["detail"], "url": r["url"], "data": json.loads(r["data"] or "{}")}
            for r in rows]


def files_data(where: str, args: tuple) -> list[dict]:
    """File trovati (indirizzo e stato: mai il contenuto) dei job selezionati."""
    with connect() as c:
        rows = c.execute(f"SELECT f.* FROM job_files f JOIN jobs j ON j.id = f.job_id WHERE j.{where}"
                         " ORDER BY f.job_id, f.id", args).fetchall()
    return [{"job": r["job_id"], "source": r["source"], "url": r["url"], "title": r["title"],
             "category": r["category"], "severity": r["severity"], "status": r["status"], "size": r["size"],
             "sha256": r["sha256"], "kind": r["kind"]} for r in rows]


def to_json(company: dict, people: list[dict], scope: str, findings: list[dict] | None = None,
            files: list[dict] | None = None) -> str:
    return json.dumps({
        "exported_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "scope": scope,
        "company": {k: company[k] for k in ("name", "domain", "website", "github_org", "email_pattern",
                                            "email_pattern_source", "auth_note")},
        "people": people,
        "findings": findings or [],
        "files": files or [],
    }, ensure_ascii=False, indent=2)


def safe_cell(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def to_csv(company: dict, people: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for p in people:
        base = {"company": company["name"], "domain": company["domain"], "job_id": p["job_id"],
                "first": p["first"], "last": p["last"], "role": p["role"], "sources": ";".join(p["sources"]),
                "confidence": p["confidence"], "profile_url": p["profile_url"], "public_email": p["public_email"]}
        for e in p["emails"] or [{}]:
            row = dict(base, email=e.get("address", ""), email_pattern=e.get("pattern", ""),
                       syntax_ok=e.get("syntax_ok", ""), mx=e.get("mx", ""), smtp=e.get("smtp", ""),
                       smtp_detail=e.get("smtp_detail", ""), state=e.get("state", ""))
            w.writerow({k: safe_cell(v) for k, v in row.items()})
    return buf.getvalue()
