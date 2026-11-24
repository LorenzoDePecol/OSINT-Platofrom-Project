"""Connessione SQLite e schema. Il DB e' un file locale (default data/osint.db)."""
from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS companies (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    domain        TEXT NOT NULL UNIQUE,
    website       TEXT NOT NULL DEFAULT '',
    notes         TEXT NOT NULL DEFAULT '',
    authorized    INTEGER NOT NULL DEFAULT 0,
    auth_note     TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
"""
# Prossimi step: tabelle `jobs` (company_id -> companies.id) e `people`/`emails`.


def db_path() -> Path:
    return Path(os.environ.get("OSINT_DB", "data/osint.db"))


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()
