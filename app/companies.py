"""Profili azienda: normalizzazione input e CRUD."""
from __future__ import annotations

import re
import sqlite3
from urllib.parse import urlparse

from .db import connect

_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class ProfileError(ValueError):
    """Dati del profilo non validi o duplicati."""


def normalize_domain(raw: str) -> str:
    """'https://www.Acme.example/team' -> 'acme.example'."""
    raw = raw.strip().lower()
    host = urlparse(raw if "://" in raw else f"//{raw}").hostname or ""
    host = host.removeprefix("www.")
    if not _DOMAIN.match(host):
        raise ProfileError(f"Dominio non valido: {raw!r}")
    return host


def normalize_website(raw: str, domain: str) -> str:
    raw = raw.strip()
    if not raw:
        return f"https://{domain}"
    if "://" not in raw:
        raw = f"https://{raw}"
    if urlparse(raw).scheme not in ("http", "https"):
        raise ProfileError("Il sito deve usare http o https")
    return raw


def _clean(name: str, domain: str, website: str, notes: str, auth_note: str) -> dict:
    name = name.strip()
    if not name:
        raise ProfileError("Il nome azienda e' obbligatorio")
    d = normalize_domain(domain)
    return {
        "name": name,
        "domain": d,
        "website": normalize_website(website, d),
        "notes": notes.strip(),
        "auth_note": auth_note.strip(),
    }


def list_companies() -> list[sqlite3.Row]:
    with connect() as c:
        return c.execute("SELECT * FROM companies ORDER BY name COLLATE NOCASE").fetchall()


def get_company(company_id: int) -> sqlite3.Row | None:
    with connect() as c:
        return c.execute("SELECT * FROM companies WHERE id = ?", (company_id,)).fetchone()


def create_company(name: str, domain: str, website: str = "", notes: str = "",
                   authorized: bool = False, auth_note: str = "") -> int:
    v = _clean(name, domain, website, notes, auth_note)
    try:
        with connect() as c:
            cur = c.execute(
                "INSERT INTO companies (name, domain, website, notes, authorized, auth_note)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (v["name"], v["domain"], v["website"], v["notes"], int(authorized), v["auth_note"]),
            )
            return cur.lastrowid
    except sqlite3.IntegrityError as e:
        raise ProfileError(f"Esiste gia' un profilo per {v['domain']}") from e


def update_company(company_id: int, name: str, domain: str, website: str = "", notes: str = "",
                   authorized: bool = False, auth_note: str = "") -> bool:
    v = _clean(name, domain, website, notes, auth_note)
    try:
        with connect() as c:
            cur = c.execute(
                "UPDATE companies SET name=?, domain=?, website=?, notes=?, authorized=?, auth_note=?"
                " WHERE id=?",
                (v["name"], v["domain"], v["website"], v["notes"], int(authorized),
                 v["auth_note"], company_id),
            )
            return cur.rowcount > 0
    except sqlite3.IntegrityError as e:
        raise ProfileError(f"Esiste gia' un profilo per {v['domain']}") from e


def delete_company(company_id: int) -> bool:
    with connect() as c:
        return c.execute("DELETE FROM companies WHERE id = ?", (company_id,)).rowcount > 0
