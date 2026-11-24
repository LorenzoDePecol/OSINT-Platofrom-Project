"""Fonte "dork": profili LinkedIn indicizzati dai motori di ricerca (stile CrossLinked).

Non si accede a LinkedIn: si interroga un motore di ricerca con `site:linkedin.com/in "Azienda"` e si
estraggono nome e ruolo dai titoli dei risultati ("Nome Cognome - Ruolo - Azienda | LinkedIn").

Limiti noti (da citare nella presentazione):
- vengono trovati solo i profili indicizzati, e solo i primi risultati di ogni query;
- i motori applicano rate limit/CAPTCHA: se compare una sfida la fonte si ferma e lo segnala, senza aggirarla;
- nomi composti ("De Pecol"): il primo token e' il nome, il resto il cognome;
- possono comparire ex dipendenti o omonimi: il punteggio di confidenza e' indicativo.

Configurazione (variabili d'ambiente):
  OSINT_DORK_DELAY        secondi tra una query e l'altra (default 4)
  OSINT_DORK_MAX_QUERIES  numero massimo di query per job (default 3)
"""
from __future__ import annotations

import os
import random
import re
import time
from collections.abc import Callable
from urllib.parse import parse_qs, urlparse

import requests
from bs4 import BeautifulSoup

from .base import Person, Target

USER_AGENT = "Mozilla/5.0 (compatible; OSINT-Edu-Project/0.1; +educational use)"
DDG_URL = "https://html.duckduckgo.com/html/"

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


class DorkError(RuntimeError):
    """Il motore di ricerca ha bloccato o rifiutato la richiesta."""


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


def parse_ddg_html(html: str) -> list[tuple[str, str, str]]:
    """Ritorna [(titolo, snippet, url)] dalla pagina HTML di DuckDuckGo. Solleva DorkError se c'e' una sfida."""
    soup = BeautifulSoup(html, "html.parser")
    if soup.select_one("form#challenge-form, .anomaly-modal__modal"):
        raise DorkError("DuckDuckGo ha richiesto una verifica anti-bot: riprova piu' tardi o usa un'API")
    out = []
    for res in soup.select("div.result"):
        a = res.select_one("a.result__a")
        if not a:
            continue
        snip = res.select_one(".result__snippet")
        out.append((a.get_text(" ", strip=True), snip.get_text(" ", strip=True) if snip else "",
                    _real_url(a.get("href", ""))))
    return out


def _real_url(href: str) -> str:
    """DuckDuckGo avvolge i link in //duckduckgo.com/l/?uddg=<url codificato>."""
    q = parse_qs(urlparse(href).query)
    return q["uddg"][0] if "uddg" in q else href


def build_queries(company: str, max_queries: int) -> list[str]:
    base = f'site:linkedin.com/in "{company}"'
    variants = [
        base,
        f'{base} (manager OR director OR head OR responsabile)',
        f'{base} (engineer OR developer OR analyst OR ingegnere OR sviluppatore)',
        f'{base} (sales OR marketing OR hr OR finance OR amministrazione)',
    ]
    return variants[:max_queries]


def _http_fetch(query: str) -> str:
    resp = requests.post(DDG_URL, data={"q": query}, headers={"User-Agent": USER_AGENT}, timeout=15)
    if resp.status_code in (202, 403, 429):
        raise DorkError(f"Il motore ha risposto {resp.status_code} (rate limit/blocco)")
    resp.raise_for_status()
    return resp.text


class DorkSource:
    name = "dorks"
    label = "Dork motore di ricerca (LinkedIn indicizzato)"

    def __init__(self, fetch: Callable[[str], str] | None = None, sleep: Callable[[float], None] = time.sleep):
        self._fetch = fetch or _http_fetch
        self._sleep = sleep

    def search(self, target: Target) -> list[Person]:
        delay = float(os.environ.get("OSINT_DORK_DELAY", "4"))
        max_q = int(os.environ.get("OSINT_DORK_MAX_QUERIES", "3"))
        found: dict[tuple[str, str], Person] = {}
        for i, query in enumerate(build_queries(target.company, max_q)):
            if i:
                self._sleep(delay + random.uniform(0, 1.5))
            for title, snippet, url in parse_ddg_html(self._fetch(query)):
                p = parse_result(title, snippet, url, target.company)
                if p:
                    key = (p.first.lower(), p.last.lower())
                    if key not in found or p.confidence > found[key].confidence:
                        found[key] = p
        return list(found.values())

