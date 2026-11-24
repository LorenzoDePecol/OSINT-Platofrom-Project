"""Impostazioni dell'istanza locale (coppie chiave/valore nel DB SQLite).

Le chiavi API sono salvate IN CHIARO nel file del DB: va bene per uno strumento locale usato da una sola
persona, ma il file `data/osint.db` e il volume Docker non vanno mai condivisi ne' committati.
"""
from __future__ import annotations

from .db import connect


def get(key: str, default: str | None = None) -> str | None:
    with connect() as c:
        row = c.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default


def set_value(key: str, value: str) -> None:
    with connect() as c:
        c.execute("INSERT INTO settings (key, value) VALUES (?, ?)"
                  " ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


def delete(key: str) -> None:
    with connect() as c:
        c.execute("DELETE FROM settings WHERE key = ?", (key,))


def delete_prefix(prefix: str) -> None:
    with connect() as c:
        c.execute("DELETE FROM settings WHERE key LIKE ? ESCAPE '\\'",
                  (prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%",))


def items(prefix: str) -> list[tuple[str, str]]:
    """Coppie (chiave, valore) con il prefisso dato, in ordine di chiave."""
    pattern = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    with connect() as c:
        rows = c.execute("SELECT key, value FROM settings WHERE key LIKE ? ESCAPE '\\' ORDER BY key COLLATE NOCASE",
                         (pattern,)).fetchall()
    return [(r["key"], r["value"]) for r in rows]
