"""Fonte "dork": profili LinkedIn indicizzati dai motori di ricerca (stile CrossLinked).

Non si accede a LinkedIn: si interroga un motore di ricerca con `site:linkedin.com/in "Azienda"` e si
estraggono nome e ruolo dai titoli dei risultati ("Nome Cognome - Ruolo - Azienda | LinkedIn").

Limiti noti (da citare nella presentazione):
- vengono trovati solo i profili indicizzati, e solo i primi risultati di ogni query;
- i motori applicano rate limit/CAPTCHA: se compare una sfida la fonte si ferma e lo segnala, senza aggirarla;
- nomi composti ("De Pecol"): il primo token e' il nome, il resto il cognome;
- possono comparire ex dipendenti o omonimi: il punteggio di confidenza e' indicativo.

Il motore (SerpAPI, Brave, Google CSE o DuckDuckGo) si sceglie dalla pagina Impostazioni (`app/engines.py`).
Variabili d'ambiente opzionali:
  OSINT_DORK_DELAY        secondi tra le query con DuckDuckGo (default 4)
  OSINT_DORK_MAX_QUERIES  numero massimo di query per job (default 3)
"""
from __future__ import annotations

import os
import random
import re
import time
from collections.abc import Callable

from .. import engines
from ..engines import EngineError, Hit
from .base import Person, Target

LEGAL_SUFFIXES = re.compile(
    r"\b(s\.?r\.?l\.?s?|s\.?p\.?a\.?|s\.?a\.?s\.?|s\.?n\.?c\.?|inc\.?|llc|ltd\.?|gmbh|ag|sa|plc|co\.?)\b",
    re.IGNORECASE,
)
_LINKEDIN_SUFFIX = re.compile(r"\s*[|\-–—]\s*LinkedIn\s*$", re.IGNORECASE)
_SEPARATORS = re.compile(r"\s+[-–—|]\s+")
_CREDENTIALS = re.compile(
    r",?\s*\b(ph\.?d\.?|mba|msc|bsc|cissp|ceh|oscp|pmp|dott\.?(ssa)?|ing\.?|prof\.?|dr\.?|mr|ms)\b\.?", re.IGNORECASE
)
_NAME_TOKEN = re.compile(r"^[^\W\d_]+(?:['’\-][^\W\d_]+)*\.?$", re.UNICODE)
_LOCATION_HINT = re.compile(r"\b(italy|italia|milan|milano|roma|rome|area|region|regione|provincia|"
                            r"united|germany|france|spain|london|paris|berlin|netherlands)\b", re.IGNORECASE)


DorkError = EngineError  # alias storico


def company_key(name: str) -> str:
    """'Acme S.r.l.' -> 'acme' (per confrontare il nome azienda nei risultati)."""
    return re.sub(r"[^a-z0-9 ]", "", LEGAL_SUFFIXES.sub("", name.lower())).strip()


def _clean_name(raw: str) -> tuple[str, str] | None:
    raw = _CREDENTIALS.sub("", raw)
    raw = re.sub(r"[^\w\s'’\-.]", " ", raw, flags=re.UNICODE)  # emoji e simboli
    tokens = raw.split()
    if not 2 <= len(tokens) <= 4 or not all(_NAME_TOKEN.match(t) for t in tokens):
        return None
    tokens = [t.rstrip(".") for t in tokens]
    return tokens[0], " ".join(tokens[1:])


def parse_result(title: str, snippet: str, url: str, company: str) -> Person | None:
    """Estrae una persona da un risultato di ricerca; None se non e' un profilo credibile dell'azienda."""
    if "linkedin.com/in/" not in url:
        return None
    parts = _SEPARATORS.split(_LINKEDIN_SUFFIX.sub("", title.strip()))
    name = _clean_name(parts[0])
    if not name:
        return None
    key = company_key(company)
    in_title = bool(key) and key in company_key(" ".join(parts[1:]))
    in_snippet = bool(key) and key in company_key(snippet)
    if not (in_title or in_snippet):
        return None  # il profilo non cita l'azienda: probabile falso positivo
    role = ""
    for part in parts[1:]:
        part = part.strip()
        if part and key not in company_key(part) and not _LOCATION_HINT.search(part):
            role = part
            break
    return Person(name[0], name[1], role, source="dorks", url=url, confidence=0.6 if in_title else 0.4)


def build_queries(company: str, max_queries: int) -> list[str]:
    base = f'site:linkedin.com/in "{company}"'
    variants = [
        base,
        f'{base} (manager OR director OR head OR responsabile)',
        f'{base} (engineer OR developer OR analyst OR ingegnere OR sviluppatore)',
        f'{base} (sales OR marketing OR hr OR finance OR amministrazione)',
    ]
    return variants[:max_queries]


class DorkSource:
    name = "dorks"
    label = "Dork su motore di ricerca (LinkedIn indicizzato)"

    def __init__(self, engine=None, sleep: Callable[[float], None] = time.sleep):
        self._engine = engine
        self._sleep = sleep

    def search(self, target: Target) -> list[Person]:
        engine = self._engine or engines.active_engine()
        max_q = int(os.environ.get("OSINT_DORK_MAX_QUERIES", "3"))
        found: dict[tuple[str, str], Person] = {}
        for i, query in enumerate(build_queries(target.company, max_q)):
            if i:
                self._sleep(engine.delay + random.uniform(0, 0.5))
            hit: Hit
            for hit in engine.search(query):
                p = parse_result(hit.title, hit.snippet, hit.url, target.company)
                if p:
                    key = (p.first.lower(), p.last.lower())
                    if key not in found or p.confidence > found[key].confidence:
                        found[key] = p
        return list(found.values())
