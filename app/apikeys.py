"""Chiavi API delle fonti (GitHub, Hunter.io), configurabili dalla pagina Impostazioni.

Ordine di lettura: valore salvato da UI (tabella `settings`), poi variabile d'ambiente (`.env`).
Come per i motori di ricerca, i valori non vengono mai rimandati al browser.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from . import settings


@dataclass(frozen=True)
class ApiKey:
    id: str
    label: str
    env: str
    signup_url: str
    note: str


KEYS: tuple[ApiKey, ...] = (
    ApiKey("github", "Token GitHub", "GITHUB_TOKEN", "https://github.com/settings/tokens",
           "Facoltativo per la fonte GitHub (senza token circa 60 richieste/ora), obbligatorio per la ricerca di "
           "segreti nel codice. Basta un token senza permessi (sola lettura dei dati pubblici)."),
    ApiKey("hunter", "API key Hunter.io", "HUNTER_API_KEY", "https://hunter.io/api-keys",
           "Abilita la fonte Hunter.io (email pubbliche e formato del dominio). Piano gratuito limitato."),
    ApiKey("hibp", "API key Have I Been Pwned", "HIBP_API_KEY", "https://haveibeenpwned.com/API/Key",
           "Abilita la fonte delle violazioni di dati. Serve l'abbonamento alla ricerca per dominio e il dominio "
           "verificato nel pannello HIBP."),
)
KEY_BY_ID = {k.id: k for k in KEYS}


def _setting(key_id: str) -> str:
    return f"apikey.{key_id}"


def get(key_id: str) -> str:
    k = KEY_BY_ID[key_id]
    return settings.get(_setting(key_id)) or os.environ.get(k.env, "")


def origin(key_id: str) -> str:
    """'ui', 'env' oppure '' se non configurata."""
    if settings.get(_setting(key_id)):
        return "ui"
    return "env" if os.environ.get(KEY_BY_ID[key_id].env) else ""


def save(key_id: str, value: str) -> None:
    settings.set_value(_setting(key_id), value)


def remove(key_id: str) -> None:
    settings.delete(_setting(key_id))
