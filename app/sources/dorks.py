"""Fonte "dork": profili LinkedIn e Xing indicizzati dai motori di ricerca (stile CrossLinked).

Non si accede a LinkedIn: si interroga un motore di ricerca con `site:linkedin.com/in "Azienda"` e si
estraggono nome e ruolo dai titoli dei risultati ("Nome Cognome - Ruolo - Azienda | LinkedIn").

Limiti noti (da citare nella presentazione):
- vengono trovati solo i profili indicizzati, e solo i primi risultati di ogni query;
- i motori applicano rate limit/CAPTCHA: se compare una sfida la fonte si ferma e lo segnala, senza aggirarla;
- nomi composti ("De Pecol"): il primo token e' il nome, il resto il cognome;
- possono comparire ex dipendenti o omonimi: il punteggio di confidenza e' indicativo.

Il motore (SerpAPI, Brave, Google CSE, SearXNG o DuckDuckGo) si sceglie dalla pagina Impostazioni (`app/engines.py`).
Le risposte restano in cache per OSINT_CACHE_HOURS ore (default 24): rilanciare un job non consuma quota.
Variabili d'ambiente opzionali:
  OSINT_DORK_DELAY        secondi tra le query con DuckDuckGo (default 4)
  OSINT_DORK_MAX_QUERIES  numero massimo di query per job (default 3 con i motori a quota, tutte le varianti
                          con i motori senza quota come SearXNG)
"""
from __future__ import annotations

import os
import random
import re
import time
from collections.abc import Callable

from .. import engines
from ..engines import EngineError, Hit
from ..names import split_name
from .base import Person, Target

LEGAL_SUFFIXES = re.compile(
    r"\b(s\.?r\.?l\.?s?|s\.?p\.?a\.?|s\.?a\.?s\.?|s\.?n\.?c\.?|inc\.?|llc|ltd\.?|gmbh|ag|sa|plc|co\.?)\b",
    re.IGNORECASE,
)
_SITE_SUFFIX = re.compile(r"\s*[|\-–—]\s*(LinkedIn|XING)\s*$", re.IGNORECASE)
PROFILE_URLS = ("linkedin.com/in/", "xing.com/profile/")
_SEPARATORS = re.compile(r"\s+[-–—|]\s+")
_LOCATION_HINT = re.compile(r"\b(italy|italia|milan|milano|roma|rome|area|region|regione|provincia|"
                            r"united|germany|france|spain|london|paris|berlin|netherlands)\b", re.IGNORECASE)


DorkError = EngineError  # alias storico


def company_key(name: str) -> str:
    """'Acme S.r.l.' -> 'acme' (per confrontare il nome azienda nei risultati)."""
    return re.sub(r"[^a-z0-9 ]", "", LEGAL_SUFFIXES.sub("", name.lower())).strip()


def parse_result(title: str, snippet: str, url: str, company: str) -> Person | None:
    """Estrae una persona da un risultato di ricerca; None se non e' un profilo credibile dell'azienda."""
    if not any(p in url for p in PROFILE_URLS):
        return None
    parts = _SEPARATORS.split(_SITE_SUFFIX.sub("", title.strip()))
    name = split_name(parts[0])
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
        f'site:xing.com/profile "{company}"',  # diffuso in area DACH: utile per aziende con sedi li'
        f'{base} (manager OR director OR head OR responsabile)',
        f'{base} (engineer OR developer OR analyst OR ingegnere OR sviluppatore)',
        f'{base} (sales OR marketing OR hr OR finance OR amministrazione)',
        f'{base} (tecnico OR impiegato OR addetto OR specialista OR consulente OR operatore)',
    ]
    return variants[:max_queries]


def max_queries(engine) -> int:
    """Query per job: OSINT_DORK_MAX_QUERIES se impostata; altrimenti tutte le varianti con un motore senza quota
    (SearXNG) e 3 con i motori a quota (SerpAPI, Brave...), per non consumare il piano gratuito."""
    env = os.environ.get("OSINT_DORK_MAX_QUERIES")
    if env:
        return max(1, int(env))
    return len(build_queries("x", 99)) if getattr(engine, "quota_free", False) else 3


class DorkSource:
    name = "dorks"
    label = "Dork su motore di ricerca (LinkedIn indicizzato)"

    def __init__(self, engine=None, sleep: Callable[[float], None] = time.sleep):
        self._engine = engine
        self._sleep = sleep

    def search(self, target: Target) -> list[Person]:
        engine = engines.Cached(self._engine or engines.active_engine())
        max_q = max_queries(engine)
        found: dict[tuple[str, str], Person] = {}
        queries = build_queries(target.company, max_q)
        for i, query in enumerate(queries):
            target.check_cancel()
            if i and not engine.from_cache:  # nessuna attesa dopo una risposta dalla cache
                self._sleep(engine.delay + random.uniform(0, 0.5))
            target.progress(f"query {i + 1}/{len(queries)} su {engine.label}")
            hit: Hit
            for hit in engine.search(query):
                p = parse_result(hit.title, hit.snippet, hit.url, target.company)
                if p:
                    key = (p.first.lower(), p.last.lower())
                    if key not in found or p.confidence > found[key].confidence:
                        found[key] = p
        return list(found.values())
