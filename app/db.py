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

CREATE TABLE IF NOT EXISTS jobs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id       INTEGER NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    sources          TEXT NOT NULL,                 -- nomi separati da virgola
    status           TEXT NOT NULL DEFAULT 'pending',
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    found            INTEGER NOT NULL DEFAULT 0,
    error            TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL DEFAULT (datetime('now')),
    started_at       TEXT,
    finished_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_company ON jobs(company_id);

CREATE TABLE IF NOT EXISTS job_people (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id     INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    first      TEXT NOT NULL,
    last       TEXT NOT NULL,
    role       TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT '',
    url        TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0.5
);
CREATE INDEX IF NOT EXISTS idx_job_people_job ON job_people(job_id);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- progresso per fonte di ogni job (task B)
CREATE TABLE IF NOT EXISTS job_sources (
    job_id      INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    position    INTEGER NOT NULL,
    source      TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',   -- pending/running/done/failed/cancelled/skipped
    found       INTEGER NOT NULL DEFAULT 0,
    note        TEXT NOT NULL DEFAULT '',          -- avanzamento testuale ("query 2/3")
    error       TEXT NOT NULL DEFAULT '',
    started_at  TEXT,
    finished_at TEXT,
    PRIMARY KEY (job_id, source)
);

-- email candidate generate per le persone di un job (task C) e risultato della validazione (task 6)
CREATE TABLE IF NOT EXISTS emails (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    person_id   INTEGER NOT NULL REFERENCES job_people(id) ON DELETE CASCADE,
    address     TEXT NOT NULL,
    pattern     TEXT NOT NULL DEFAULT '',          -- formato emailgen, 'public' se trovata gia' pubblica
    syntax_ok   INTEGER NOT NULL DEFAULT 0,
    mx          INTEGER,                           -- NULL = non verificato
    smtp        TEXT NOT NULL DEFAULT '',          -- '' / checking / valid / invalid / catch-all / unverifiable
    smtp_detail TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL DEFAULT 'candidate', -- candidate / confirmed / discarded
    checked_at  TEXT,
    UNIQUE (person_id, address)
);
CREATE INDEX IF NOT EXISTS idx_emails_person ON emails(person_id);

-- informazioni sull'organizzazione che non sono persone (posta, domini simili, sottodomini, tecnologie...)
CREATE TABLE IF NOT EXISTS job_findings (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id   INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    source   TEXT NOT NULL,
    kind     TEXT NOT NULL,
    title    TEXT NOT NULL,
    detail   TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'info',         -- high / medium / low / info
    url      TEXT NOT NULL DEFAULT '',
    data     TEXT NOT NULL DEFAULT '{}'            -- JSON con i valori grezzi
);
CREATE INDEX IF NOT EXISTS idx_job_findings_job ON job_findings(job_id);

-- file trovati durante le ricerche (solo l'indirizzo: il contenuto si scarica a mano, vedi app/files.py)
CREATE TABLE IF NOT EXISTS job_files (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id        INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    source        TEXT NOT NULL,
    url           TEXT NOT NULL,
    title         TEXT NOT NULL DEFAULT '',
    category      TEXT NOT NULL DEFAULT '',
    severity      TEXT NOT NULL DEFAULT 'info',
    status        TEXT NOT NULL DEFAULT 'found',   -- found / downloaded / failed
    size          INTEGER,
    sha256        TEXT NOT NULL DEFAULT '',
    content_type  TEXT NOT NULL DEFAULT '',
    kind          TEXT NOT NULL DEFAULT '',        -- riconosciuto dal contenuto: pdf, docx, text, image, exe...
    error         TEXT NOT NULL DEFAULT '',
    downloaded_at TEXT,
    UNIQUE (job_id, url)
);
CREATE INDEX IF NOT EXISTS idx_job_files_job ON job_files(job_id);

-- registro delle attivita' (GDPR, accountability): chi ha fatto cosa e su quale profilo.
-- Mai dati personali delle persone trovate: solo azioni, profili, fonti e conteggi.
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         TEXT NOT NULL DEFAULT (datetime('now')),
    action     TEXT NOT NULL,
    company_id INTEGER,                            -- senza vincolo: la riga resta anche se il profilo e' eliminato
    company    TEXT NOT NULL DEFAULT '',           -- dominio del profilo al momento dell'azione
    detail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);

-- cache delle ricerche sui motori (risparmia la quota dei piani API)
CREATE TABLE IF NOT EXISTS search_cache (
    engine     TEXT NOT NULL,
    query      TEXT NOT NULL,
    payload    TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (engine, query)
);
"""

# Colonne aggiunte dopo la prima versione: ALTER TABLE idempotenti (tabella, colonna, definizione).
MIGRATIONS: tuple[tuple[str, str, str], ...] = (
    ("companies", "github_org", "TEXT NOT NULL DEFAULT ''"),
    ("companies", "email_pattern", "TEXT NOT NULL DEFAULT ''"),
    ("companies", "email_pattern_source", "TEXT NOT NULL DEFAULT ''"),  # manual / inferred
    ("job_people", "email", "TEXT NOT NULL DEFAULT ''"),  # email pubblica collegata al nome
    ("jobs", "pattern_note", "TEXT NOT NULL DEFAULT ''"),  # formato email dedotto al termine del job
    ("job_people", "department", "TEXT NOT NULL DEFAULT ''"),  # area aziendale dal ruolo (roles.py)
    ("job_people", "seniority", "TEXT NOT NULL DEFAULT ''"),   # livello dal ruolo (roles.py)
    ("job_people", "reasons", "TEXT NOT NULL DEFAULT ''"),     # motivi della confidenza, uno per riga (scoring.py)
    ("emails", "gravatar", "INTEGER"),  # segnale passivo: NULL = non verificato, -1 = in verifica, 0 = assente, 1 = presente
    ("job_findings", "excluded", "INTEGER NOT NULL DEFAULT 0"),  # 1 = fuori dal report (scelta dell'analista)
    ("job_findings", "excluded_reason", "TEXT NOT NULL DEFAULT ''"),
    ("job_people", "excluded", "INTEGER NOT NULL DEFAULT 0"),  # 1 = persona fuori da report ed export
    ("job_people", "excluded_reason", "TEXT NOT NULL DEFAULT ''"),
)
_ready: set[str] = set()  # DB gia' inizializzati in questo processo


def _migrate(conn: sqlite3.Connection) -> None:
    for table, column, ddl in MIGRATIONS:
        cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def db_path() -> Path:
    return Path(os.environ.get("OSINT_DB", "data/osint.db"))


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    # i dati cancellati (persone, email) vengono sovrascritti nel file, non solo segnati come liberi
    conn.execute("PRAGMA secure_delete = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 5000")  # job in background e richieste web scrivono insieme
    key = str(path.resolve())
    if key not in _ready:
        conn.executescript(SCHEMA)
        _migrate(conn)
        conn.commit()
        _ready.add(key)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()
