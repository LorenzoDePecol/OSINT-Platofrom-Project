"""Fonte "file dork": file riconducibili all'azienda indicizzati dai motori di ricerca.

Passiva: si interroga solo il motore attivo (SearXNG, SerpAPI, Brave, Google CSE) con operatori tipo
`site:dominio ext:sql`. **Nessun file viene scaricato dalla ricerca**: restano URL, titolo e snippet restituiti dal motore (gli URL
sono registrati come file trovati; il contenuto si scarica solo a mano dalla pagina del job, vedi `app/files.py`).
La fonte `documents` legge gli autori dei documenti; questa segnala *quali file non dovrebbero essere pubblici*.

Categorie (gravita' decisa dalla CLASSIFICAZIONE dell'URL trovato, non dalla query: i motori restituiscono
anche risultati fuori tema):
- backup e dump (sql, bak, zip...), configurazioni e chiavi (env, ini, pem...): alta;
- indici di directory ("Index of"), file di log, fogli/documenti marcati riservato/interno, paste: media;
- documenti dell'azienda ospitati su altri siti: bassa.

Minimizzazione: dagli URL si tolgono query string e frammento (spesso contengono token), le persone non
vengono estratte. Variabili: OSINT_FILEDORKS_MAX_QUERIES (default: tutte con SearXNG, 3 con i motori a quota),
OSINT_FILEDORKS_PER_CATEGORY (default 8 risultati per categoria).
"""
from __future__ import annotations

import os
import random
import re
import time
from collections.abc import Callable
from urllib.parse import urlparse

from .. import engines
from .base import Person, Target
from .dorks import company_key

EXT_BACKUP = ("sql", "bak", "backup", "dump", "old", "zip", "tar", "gz", "tgz", "7z", "rar")
EXT_CONFIG = ("env", "ini", "conf", "cfg", "yml", "yaml", "pem", "ppk", "key", "kdbx", "htpasswd", "properties")
EXT_SHEET = ("xls", "xlsx", "csv", "doc", "docx", "ods", "odt")
EXT_DOC = ("pdf", "pptx", "ppt")
INTERNAL_WORDS = re.compile(r"\b(riservat\w*|interno|uso interno|confidential\w*|internal use|password|credenzial\w*"
                            r"|private|privato)\b", re.IGNORECASE)
PASTE_SITES = ("pastebin.com", "ghostbin.com", "paste.ee", "justpaste.it", "controlc.com", "dpaste.org")

# categoria -> (etichetta, gravita', contromisura breve)
CATEGORIES = {
    "config": ("File di configurazione o chiavi", "high",
               "Possibili credenziali: toglierlo dal web, ruotare le chiavi e le password che contiene."),
    "backup": ("Backup o dump", "high",
               "Possibile copia di dati o database: toglierlo dal web e verificare chi vi ha avuto accesso."),
    "listing": ("Indice di directory", "medium",
                "Elenco dei file di una cartella: disattivare il directory listing sul server."),
    "log": ("File di log", "medium", "I log rivelano percorsi, utenti e a volte token: non pubblicarli."),
    "internal": ("Documento riservato o interno", "medium",
                 "Il nome o il titolo indicano un uso interno: verificare e rimuovere se non destinato al pubblico."),
    "paste": ("Menzione su sito di paste", "medium",
              "Il dominio compare su un sito di paste: controllare se e' una fuga di dati o di credenziali."),
    "external": ("Documento dell'azienda su altro sito", "low",
                 "File che parla dell'azienda ospitato altrove: verificare che non contenga dati interni."),
}
# (categoria predominante della query, query). {d}=dominio, {c}=nome azienda
QUERIES = (
    ("config", "site:{d} (" + " OR ".join(f"ext:{e}" for e in EXT_CONFIG[:8]) + ")"),
    ("backup", "site:{d} (" + " OR ".join(f"ext:{e}" for e in EXT_BACKUP[:8]) + ")"),
    ("internal", "site:{d} (" + " OR ".join(f"ext:{e}" for e in EXT_SHEET[:5]) + ")"
                 " (riservato OR \"uso interno\" OR confidential OR password)"),
    ("listing", 'site:{d} intitle:"index of"'),
    ("log", "site:{d} (ext:log OR \"fatal error\" OR \"stack trace\")"),
    ("paste", "(" + " OR ".join(f"site:{s}" for s in PASTE_SITES[:4]) + ') "{d}"'),
    ("external", '"{c}" "{d}" (ext:xlsx OR ext:docx OR ext:pdf) -site:{d}'),
)


def clean_url(url: str) -> str:
    """URL senza query string, frammento e credenziali (spesso contengono token)."""
    p = urlparse(url)
    host = p.hostname or ""
    return f"{p.scheme}://{host}{p.path}" if host else ""


def _ext(path: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    if name in (".env", ".htpasswd"):
        return name[1:]
    return name.rpartition(".")[2] if "." in name else ""


def _in_domain(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def classify(hit: engines.Hit, domain: str, company: str) -> str | None:
    """Categoria del risultato dalla sua URL e dal suo titolo, None se non e' interessante."""
    p = urlparse(hit.url)
    host = (p.hostname or "").lower()
    ext = _ext(p.path)
    text = f"{hit.title} {hit.snippet}"
    if any(host == s or host.endswith("." + s) for s in PASTE_SITES):
        return "paste" if domain in text.lower() else None
    if not _in_domain(host, domain):
        key = company_key(company)
        if ext in EXT_SHEET + EXT_DOC + ("pdf",) and (domain in text.lower() or (key and key in company_key(text))):
            return "external"
        return None
    if ext in EXT_BACKUP:
        return "backup"
    if ext in EXT_CONFIG:
        return "config"
    if hit.title.lower().startswith("index of"):
        return "listing"
    if ext == "log":
        return "log"
    if ext in EXT_SHEET and INTERNAL_WORDS.search(text + " " + p.path):
        return "internal"
    return None


def max_queries(engine) -> int:
    env = os.environ.get("OSINT_FILEDORKS_MAX_QUERIES")
    if env:
        return max(1, int(env))
    return len(QUERIES) if getattr(engine, "quota_free", False) else 3


class FileDorksSource:
    name = "filedorks"
    label = "File dell'azienda indicizzati dai motori (dork su backup, configurazioni, documenti riservati)"

    def __init__(self, engine=None, sleep: Callable[[float], None] = time.sleep):
        self._engine = engine
        self._sleep = sleep

    def search(self, target: Target) -> list[Person]:
        engine = engines.Cached(self._engine or engines.active_engine())
        queries = QUERIES[:max_queries(engine)]
        per_cat = int(os.environ.get("OSINT_FILEDORKS_PER_CATEGORY", "8"))
        found: dict[str, dict[str, engines.Hit]] = {}
        for i, (_, template) in enumerate(queries):
            target.check_cancel()
            if i and not engine.from_cache:
                self._sleep(engine.delay + random.uniform(0, 0.5))
            target.progress(f"query {i + 1}/{len(queries)} su {engine.label}")
            for hit in engine.search(template.format(d=target.domain, c=target.company)):
                url = clean_url(hit.url)
                cat = classify(hit, target.domain, target.company)
                if url and cat:
                    found.setdefault(cat, {}).setdefault(url, hit)
                    target.add_file(url, hit.title or url, cat, CATEGORIES[cat][1])
        total = 0
        for cat, (label, severity, advice) in CATEGORIES.items():
            hits = found.get(cat, {})
            for url, hit in list(hits.items())[:per_cat]:
                title = (hit.title or url).strip()[:120]
                target.add_finding("exposed_file", f"{label}: {title}", f"{url} - {advice} (file non scaricato).",
                                   severity, url=url, category=cat)
            if hits:
                total += len(hits)
                if len(hits) > per_cat:
                    target.add_finding("exposed_file", f"{label}: altri {len(hits) - per_cat} risultati",
                                       "Elenco completo nell'export JSON.", "info", category=cat,
                                       urls=list(hits)[per_cat:])
        target.progress(f"{total} file segnalati")
        return []
