"""Fonte Hunter.io (API ufficiale, chiave dell'utente): email pubbliche del dominio con nome e ruolo.

Hunter restituisce anche il formato degli indirizzi del dominio (`pattern`, es. "{first}.{last}"): viene
passato al job in `target.options["pattern_hint"]` e usato se non bastano le email trovate.
La chiave viaggia nell'URL: gli errori passano da `engines.get_json`, che non riporta mai l'URL.
OSINT_HUNTER_LIMIT: risultati richiesti (default 10, il massimo del piano gratuito).
"""
from __future__ import annotations

import os
from collections.abc import Callable

from .. import apikeys, engines
from ..emailgen import pattern_from_template
from .base import Person, SourceError, Target

API = "https://api.hunter.io/v2/domain-search"


class HunterSource:
    name = "hunter"
    label = "Hunter.io (email pubbliche del dominio, serve la chiave)"

    def __init__(self, get_json: Callable = engines.get_json, api_key: str | None = None):
        self._get_json = get_json
        self._key = api_key

    def search(self, target: Target) -> list[Person]:
        key = self._key if self._key is not None else apikeys.get("hunter")
        if not key:
            raise SourceError("Chiave Hunter.io non configurata (vedi Impostazioni)")
        target.progress("domain search")
        try:
            data = self._get_json(API, {"domain": target.domain, "api_key": key,
                                        "limit": int(os.environ.get("OSINT_HUNTER_LIMIT", "10"))})
        except engines.EngineError as e:
            raise SourceError(f"Hunter.io: {e}") from None
        body = data.get("data") or {}
        hint = pattern_from_template(body.get("pattern") or "")
        if hint:
            target.options["pattern_hint"] = hint
        out = []
        for e in body.get("emails") or []:
            first, last, email = e.get("first_name"), e.get("last_name"), e.get("value") or ""
            if not (first and last and email) or e.get("type") == "generic":
                continue
            srcs = e.get("sources") or []
            out.append(Person(first.strip(), last.strip(), (e.get("position") or "").strip(), self.name,
                              srcs[0].get("uri", "") if srcs else "",
                              min(0.9, (e.get("confidence") or 50) / 100), email.lower()))
        return out
