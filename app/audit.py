"""Registro delle attivita' (accountability, art. 5.2 GDPR): cosa e' stato fatto, quando, su quale profilo.

Regola: nel registro non finiscono MAI dati delle persone trovate (nomi, email). Solo azioni, profilo
(id e dominio), fonti, conteggi e riferimento all'autorizzazione. Cosi' il registro puo' restare piu' a lungo
dei dati raccolti (soglia separata, vedi `retention.py`).
"""
from __future__ import annotations

import sqlite3

from .db import connect

ACTIONS = {
    "company_created": "profilo creato",
    "company_updated": "profilo modificato",
    "company_deleted": "profilo eliminato",
    "job_started": "job avviato",
    "job_finished": "job terminato",
    "job_deleted": "job eliminato",
    "company_data_deleted": "dati del profilo eliminati",
    "emails_generated": "email generate",
    "smtp_probe": "verifica SMTP avviata",
    "export": "dati esportati",
    "finding_excluded": "informazione esclusa dal report",
    "finding_included": "informazione riammessa nel report",
    "person_excluded": "persona esclusa dal report",
    "person_included": "persona riammessa nel report",
    "file_fetched": "file scaricato",
    "file_saved": "file salvato sul PC",
    "file_deleted": "copia locale di un file eliminata",
    "purge": "pulizia automatica",
    "retention_changed": "soglie di conservazione modificate",
}
MAX_DETAIL = 500


def log(action: str, company: sqlite3.Row | dict | None = None, detail: str = "") -> None:
    """Aggiunge una riga al registro. `company` e' la riga del profilo (serve id e dominio)."""
    with connect() as c:
        c.execute("INSERT INTO audit_log (action, company_id, company, detail) VALUES (?, ?, ?, ?)",
                  (action, company["id"] if company else None, company["domain"] if company else "",
                   detail[:MAX_DETAIL]))


def entries(limit: int = 200, company_id: int | None = None) -> list[sqlite3.Row]:
    sql = "SELECT * FROM audit_log"
    args: tuple = ()
    if company_id is not None:
        sql += " WHERE company_id = ?"
        args = (company_id,)
    with connect() as c:
        return c.execute(sql + " ORDER BY id DESC LIMIT ?", (*args, limit)).fetchall()
