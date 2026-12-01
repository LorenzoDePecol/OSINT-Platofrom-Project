"""Riconoscimento di nomi di persona nel testo libero (titoli, pagine web, email).

Euristiche volutamente semplici e prudenti: meglio perdere un nome che inventarne uno.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

_CREDENTIALS = re.compile(
    r",?\s*\b(ph\.?d\.?|mba|msc|bsc|cissp|ceh|oscp|pmp|dott\.?(ssa)?|ing\.?|prof\.?|dr\.?|mr|ms|avv\.?|"
    r"arch\.?|geom\.?|rag\.?|sig\.?(ra)?)\b\.?", re.IGNORECASE)
_NAME_TOKEN = re.compile(r"^[^\W\d_]+(?:['’\-][^\W\d_]+)*\.?$", re.UNICODE)
# particelle dei cognomi ammesse in minuscolo: "Ludwig van Beethoven", "Maria de Pecol"
PARTICLES = {"de", "di", "da", "del", "della", "dello", "dei", "degli", "van", "von", "der", "den", "la", "le",
             "lo", "dos", "das", "du", "y"}
# parole che sembrano nomi ma non lo sono (intestazioni di siti, citta', forme societarie)
STOPWORDS = {
    "team", "chi", "siamo", "contatti", "contatto", "contact", "contacts", "about", "our", "us", "news", "privacy",
    "policy", "cookie", "home", "servizi", "prodotti", "services", "products", "srl", "spa", "via", "viale",
    "piazza", "corso", "italia", "italy", "milano", "roma", "torino", "napoli", "bologna", "firenze", "venezia",
    "lavora", "con", "noi", "careers", "jobs", "blog", "leggi", "tutto", "scopri", "di", "piu", "più", "read",
    "more", "learn", "the", "and", "management", "board", "leadership", "company", "azienda", "staff",
    "people", "persone", "mission", "vision", "storia", "history", "partner", "partners", "clienti", "customers",
    "group", "gruppo", "holding", "consulting", "solutions", "technologies", "linkedin", "github", "xing",
    "email", "mail", "telefono", "phone", "fax", "sede", "sedi", "office", "uffici", "copyright", "all", "rights",
    "reserved", "diritti", "riservati", "iva", "partita", "capitale", "sociale", "registro", "imprese",
    "lunedi", "lunedì", "venerdi", "venerdì", "orari", "dal", "al", "welcome", "benvenuti", "ceo", "cto",
}
# parole tipiche di un ruolo (pagine "Team"/"Chi siamo")
ROLE_WORDS = re.compile(
    r"\b(ceo|cto|cfo|coo|ciso|cio|cmo|founder|co-founder|cofounder|fondat\w*|president\w*|presidente|direttor\w*|"
    r"director|manager|responsabile|head|lead|engineer|ingegner\w*|developer|sviluppat\w*|analyst|analista|"
    r"consulent\w*|consultant|partner|socio|socia|amministrator\w*|administrator|commercial\w*|sales|marketing|"
    r"hr|risorse umane|recruiter|account|project|product|designer|architett\w*|architect|avvocat\w*|lawyer|"
    r"tecnic\w*|technician|specialist|specialista|officer|segreteria|assistant|assistente|chief|vp|vice|"
    r"owner|titolare|coordinat\w*|research\w*|ricercat\w*|scientist|devops|security|sicurezza|it)\b",
    re.IGNORECASE)


def split_name(raw: str) -> tuple[str, str] | None:
    """'Maria De Pecol, PhD' -> ('Maria', 'De Pecol'); None se non sembra un nome di persona."""
    raw = _CREDENTIALS.sub("", raw)
    raw = re.sub(r"[^\w\s'’\-.]", " ", raw, flags=re.UNICODE)  # emoji e simboli
    tokens = raw.split()
    if not 2 <= len(tokens) <= 4 or not all(_NAME_TOKEN.match(t) for t in tokens):
        return None
    tokens = [t.rstrip(".") for t in tokens]
    if any(len(t) < 2 for t in tokens):
        return None
    return tokens[0], " ".join(tokens[1:])


def looks_like_name(raw: str) -> tuple[str, str] | None:
    """Versione piu' severa per testo libero: iniziali maiuscole e nessuna parola di servizio."""
    raw = raw.strip()
    if len(raw) > 60 or any(ch.isdigit() for ch in raw) or "@" in raw or ROLE_WORDS.search(raw):
        return None
    name = split_name(raw)
    if not name:
        return None
    tokens = f"{name[0]} {name[1]}".split()
    for i, t in enumerate(tokens):
        low = t.lower()
        if low in STOPWORDS:
            return None
        if 0 < i < len(tokens) - 1 and low in PARTICLES:
            continue
        if not t[0].isupper() or t.isupper() and len(t) > 3:  # "ACME" e' un marchio, non un nome
            return None
    return name


def looks_like_role(text: str) -> bool:
    text = text.strip()
    return 2 <= len(text) <= 80 and bool(ROLE_WORDS.search(text))


def name_from_local_part(local: str) -> tuple[str, str] | None:
    """'mario.rossi' -> ('Mario', 'Rossi'). Solo con un separatore esplicito: 'mrossi' resta ambiguo."""
    parts = [p for p in re.split(r"[._\-]", local) if p]
    if len(parts) != 2 or not all(p.isalpha() and len(p) >= 2 for p in parts):
        return None
    return parts[0].capitalize(), parts[1].capitalize()


def person_key(first: str, last: str) -> tuple[str, ...]:
    """Chiave di deduplica: token normalizzati e ordinati ('Rossi Mario' == 'Mario Rossi')."""
    from .emailgen import normalize

    return tuple(sorted(normalize(t) for t in f"{first} {last}".split() if normalize(t)))


@lru_cache(maxsize=1)
def given_names() -> frozenset[str]:
    """Nomi di battesimo comuni (app/data/given_names.txt), normalizzati."""
    from .emailgen import normalize

    text = (Path(__file__).parent / "data" / "given_names.txt").read_text(encoding="utf-8")
    words = (w for line in text.splitlines() if not line.lstrip().startswith("#") for w in line.split())
    return frozenset(normalize(w) for w in words if normalize(w))


def known_first_name(first: str) -> bool:
    """True se almeno un token del nome e' un nome di battesimo noto ("Maria Luisa" -> maria)."""
    from .emailgen import normalize

    return any(normalize(t) in given_names() for t in re.split(r"[\s'\-]+", first) if t)
