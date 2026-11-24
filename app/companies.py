"""Profili azienda: normalizzazione input e CRUD."""
from __future__ import annotations

import re
import sqlite3
from urllib.parse import urlparse

from .db import connect
from .emailgen import PATTERNS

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


_GITHUB_ORG = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38})$", re.IGNORECASE)


def normalize_github_org(raw: str) -> str:
    """'https://github.com/Acme/' -> 'Acme'; '' se vuoto."""
    raw = raw.strip().rstrip("/")
    if "github.com/" in raw:
        raw = raw.split("github.com/", 1)[1].split("/")[0]
    raw = raw.removeprefix("@")
    if raw and not _GITHUB_ORG.match(raw):
        raise ProfileError(f"Organizzazione GitHub non valida: {raw!r}")
    return raw


def _clean(name: str, domain: str, website: str, notes: str, auth_note: str,
           github_org: str = "", email_pattern: str = "") -> dict:
    name = name.strip()
    if not name:
        raise ProfileError("Il nome azienda e' obbligatorio")
    if email_pattern and email_pattern not in PATTERNS:
        raise ProfileError(f"Formato email sconosciuto: {email_pattern!r}")
    d = normalize_domain(domain)
    return {
        "name": name,
        "domain": d,
        "website": normalize_website(website, d),
        "notes": notes.strip(),
        "auth_note": auth_note.strip(),
        "github_org": normalize_github_org(github_org),
        "email_pattern": email_pattern,
    }


def list_companies() -> list[sqlite3.Row]:
    with connect() as c:
        return c.execute("SELECT * FROM companies ORDER BY name COLLATE NOCASE").fetchall()


def get_company(company_id: int) -> sqlite3.Row | None:
    with connect() as c:
        return c.execute("SELECT * FROM companies WHERE id = ?", (company_id,)).fetchone()


def create_company(name: str, domain: str, website: str = "", notes: str = "",
                   authorized: bool = False, auth_note: str = "", github_org: str = "",
                   email_pattern: str = "") -> int:
    v = _clean(name, domain, website, notes, auth_note, github_org, email_pattern)
    try:
        with connect() as c:
            cur = c.execute(
                "INSERT INTO companies (name, domain, website, notes, authorized, auth_note, github_org,"
                " email_pattern, email_pattern_source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (v["name"], v["domain"], v["website"], v["notes"], int(authorized), v["auth_note"],
                 v["github_org"], v["email_pattern"], "manual" if v["email_pattern"] else ""),
            )
            return cur.lastrowid
    except sqlite3.IntegrityError as e:
        raise ProfileError(f"Esiste gia' un profilo per {v['domain']}") from e


def update_company(company_id: int, name: str, domain: str, website: str = "", notes: str = "",
                   authorized: bool = False, auth_note: str = "", github_org: str = "",
                   email_pattern: str = "") -> bool:
    """`email_pattern` vuoto = automatico: si mantiene un formato dedotto, si toglie uno manuale."""
    v = _clean(name, domain, website, notes, auth_note, github_org, email_pattern)
    try:
        with connect() as c:
            cur = c.execute(
                "UPDATE companies SET name=?, domain=?, website=?, notes=?, authorized=?, auth_note=?,"
                " github_org=? WHERE id=?",
                (v["name"], v["domain"], v["website"], v["notes"], int(authorized),
                 v["auth_note"], v["github_org"], company_id),
            )
            if v["email_pattern"]:
                c.execute("UPDATE companies SET email_pattern=?, email_pattern_source='manual' WHERE id=?",
                          (v["email_pattern"], company_id))
            else:
                c.execute("UPDATE companies SET email_pattern='', email_pattern_source=''"
                          " WHERE id=? AND email_pattern_source='manual'", (company_id,))
            return cur.rowcount > 0
    except sqlite3.IntegrityError as e:
        raise ProfileError(f"Esiste gia' un profilo per {v['domain']}") from e


def delete_company(company_id: int) -> bool:
    with connect() as c:
        return c.execute("DELETE FROM companies WHERE id = ?", (company_id,)).rowcount > 0


def save_inferred_pattern(company_id: int, pattern: str) -> bool:
    """Salva il formato dedotto dalle email pubbliche, senza mai sovrascrivere una scelta manuale."""
    with connect() as c:
        return c.execute(
            "UPDATE companies SET email_pattern=?, email_pattern_source='inferred'"
            " WHERE id=? AND email_pattern_source != 'manual'", (pattern, company_id)).rowcount > 0
