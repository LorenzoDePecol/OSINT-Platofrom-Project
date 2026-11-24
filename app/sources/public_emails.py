"""Fonte "email pubbliche": indirizzi del dominio gia' indicizzati dai motori di ricerca (dork "@dominio").

Servono soprattutto a DEDURRE IL FORMATO degli indirizzi aziendali: se nello stesso risultato compaiono
"Mario Rossi" e "m.rossi@acme.it", il formato e' compatibile con `flast`... e cosi' via (vedi
`emailgen.infer_pattern`). Gli indirizzi generici (info@, sales@, ...) vengono ignorati.

Se un indirizzo ha un separatore ma nessun nome vicino (`mario.rossi@`), la persona viene dedotta
dall'indirizzo con confidenza bassa e SENZA collegare l'email (altrimenti la deduzione del formato
confermerebbe se stessa).

Usa lo stesso motore e la stessa cache della fonte dork. OSINT_EMAIL_MAX_QUERIES (default 2).
Non coperti (da citare): metadati dei PDF, keyserver PGP (keys.openpgp.org cerca solo per indirizzo esatto).
"""
from __future__ import annotations

import os
import random
import re
import time
from collections.abc import Callable

from .. import engines
from ..emailgen import matching_patterns
from ..names import looks_like_name, name_from_local_part
from .base import Person, Target

GENERIC = {
    "info", "sales", "admin", "support", "contact", "contacts", "contatti", "hr", "jobs", "careers", "lavora",
    "privacy", "amministrazione", "segreteria", "ufficio", "office", "press", "stampa", "marketing", "noreply",
    "no-reply", "webmaster", "postmaster", "help", "helpdesk", "billing", "fatture", "fatturazione", "ordini",
    "orders", "commerciale", "direzione", "pec", "legal", "legale", "acquisti", "hello", "ciao", "team",
    "security", "abuse", "dpo", "gdpr", "it", "service", "assistenza", "booking", "eventi", "events", "news",
    "newsletter", "mail", "email", "accounting", "contabilita", "risorse.umane", "recruiting", "candidature",
}
_WORD = re.compile(r"[^\W\d_][\w'’\-]*", re.UNICODE)


def emails_in(text: str, domain: str) -> list[str]:
    pattern = re.compile(r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)*" + re.escape(domain) + r"\b", re.IGNORECASE)
    return list(dict.fromkeys(m.lower().strip(".") for m in pattern.findall(text)))


def is_generic(email: str) -> bool:
    local = email.partition("@")[0]
    return local in GENERIC or local.split(".")[0] in GENERIC


def name_for_email(text: str, email: str) -> tuple[str, str] | None:
    """Cerca nel testo un nome (2-3 parole consecutive) che con un formato noto produce `email`."""
    words = _WORD.findall(text)
    for size in (2, 3):
        for i in range(len(words) - size + 1):
            name = looks_like_name(" ".join(words[i:i + size]))
            if name and matching_patterns(name[0], name[1], email):
                return name
    return None


def people_from_hit(title: str, snippet: str, url: str, domain: str) -> list[Person]:
    text = f"{title} {snippet}"
    out = []
    for email in emails_in(text, domain):
        if is_generic(email):
            continue
        name = name_for_email(text, email)
        if name:
            out.append(Person(name[0], name[1], source="public_emails", url=url, confidence=0.5, email=email))
        elif derived := name_from_local_part(email.partition("@")[0]):
            out.append(Person(derived[0], derived[1], source="public_emails", url=url, confidence=0.3))
    return out


class PublicEmailsSource:
    name = "public_emails"
    label = 'Email pubbliche del dominio (dork "@dominio")'

    def __init__(self, engine=None, sleep: Callable[[float], None] = time.sleep):
        self._engine = engine
        self._sleep = sleep

    def search(self, target: Target) -> list[Person]:
        engine = engines.Cached(self._engine or engines.active_engine())
        d = target.domain
        queries = [f'"@{d}"', f'"@{d}" -site:{d}'][: int(os.environ.get("OSINT_EMAIL_MAX_QUERIES", "2"))]
        found: dict[tuple[str, str], Person] = {}
        for i, query in enumerate(queries):
            target.check_cancel()
            if i and not engine.from_cache:
                self._sleep(engine.delay + random.uniform(0, 0.5))
            target.progress(f"query {i + 1}/{len(queries)} su {engine.label}")
            for hit in engine.search(query):
                for p in people_from_hit(hit.title, hit.snippet, hit.url, d):
                    key = (p.first.lower(), p.last.lower())
                    if key not in found or p.confidence > found[key].confidence:
                        found[key] = p
        return list(found.values())
