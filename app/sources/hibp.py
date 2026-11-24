"""Fonte "violazioni di dati": indirizzi del dominio presenti in violazioni note (Have I Been Pwned).

Passiva ma con requisiti: serve una API key HIBP con abbonamento alla ricerca per dominio (Impostazioni) e il
dominio deve essere **verificato** nel pannello HIBP da chi lo controlla (token DNS o email): HIBP non lo
permette altrimenti, ed e' giusto cosi' (serve la collaborazione dell'azienda).
Minimizzazione: si salvano solo i NUMERI (indirizzi coinvolti per violazione), mai gli indirizzi.
"""
from __future__ import annotations

from collections.abc import Callable

from .. import apikeys
from ..engines import USER_AGENT
from . import http
from .base import Person, SourceError, Target

API = "https://haveibeenpwned.com/api/v3/breacheddomain/"


def summarize(data: dict) -> tuple[int, dict[str, int]]:
    """(indirizzi coinvolti, {violazione: numero di indirizzi}) dalla risposta {alias: [violazioni]}."""
    per_breach: dict[str, int] = {}
    for breaches in data.values():
        for b in breaches if isinstance(breaches, list) else []:
            per_breach[str(b)] = per_breach.get(str(b), 0) + 1
    return len(data), dict(sorted(per_breach.items(), key=lambda kv: -kv[1]))


class HibpSource:
    name = "hibp"
    label = "Violazioni di dati dei dipendenti (Have I Been Pwned, richiede chiave e dominio verificato)"

    def __init__(self, get: Callable = http.get, key: str | None = None):
        self._get, self._key = get, key

    def search(self, target: Target) -> list[Person]:
        key = self._key if self._key is not None else apikeys.get("hibp")
        if not key:
            raise SourceError("Manca la API key HIBP (Impostazioni)")
        target.progress("ricerca per dominio")
        resp = self._get(API + target.domain, headers={"hibp-api-key": key, "user-agent": USER_AGENT})
        code = resp.status_code
        if code == 401:
            raise SourceError("API key HIBP non valida (HTTP 401)")
        if code == 403:
            raise SourceError("HIBP rifiuta la richiesta (HTTP 403): il dominio deve essere verificato nel "
                              "pannello HIBP e la chiave deve includere la ricerca per dominio")
        if code == 429:
            raise SourceError("HIBP: troppe richieste (HTTP 429), riprova piu' tardi")
        if code == 404:
            target.add_finding("breach", "Nessuna violazione nota per il dominio", "", "info")
            return []
        if code >= 400:
            raise SourceError(f"HIBP ha risposto HTTP {code}")
        try:
            data = resp.json()
        except ValueError:
            raise SourceError("Risposta non valida da HIBP") from None
        n_addr, per_breach = summarize(data if isinstance(data, dict) else {})
        if not n_addr:
            target.add_finding("breach", "Nessuna violazione nota per il dominio", "", "info")
            return []
        target.add_finding("breach", f"{n_addr} indirizzi del dominio in {len(per_breach)} violazioni note",
                           "Le credenziali di quegli account potrebbero essere in circolazione: forzare il cambio "
                           "password e attivare l'MFA. Gli indirizzi non sono riportati.",
                           "high" if n_addr > 2 else "medium", addresses=n_addr, breaches=per_breach)
        for name, n in list(per_breach.items())[:10]:
            target.add_finding("breach", f"Violazione {name}: {n} indirizzi", "", "medium" if n > 2 else "low",
                               breach=name, addresses=n)
        return []
