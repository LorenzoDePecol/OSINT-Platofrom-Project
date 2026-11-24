"""Scelta delle fonti di un job: gruppi, disponibilita', preset predefiniti e preset salvati dall'utente.

- La fonte `demo` (dati inventati) compare solo per i domini riservati (`.example`, `.test`...) o con
  OSINT_DEMO=1: su un'azienda reale non si devono mescolare persone fittizie.
- Una fonte che richiede una chiave non configurata e' mostrata ma non selezionabile, col motivo.
- I preset dell'utente stanno nella tabella `settings` (`preset.<nome>` -> nomi delle fonti separati da virgola).
"""
from __future__ import annotations

import os

from . import apikeys, settings, validator
from .sources import REGISTRY

GROUPS = (
    ("passive", "Passive: non contattano i server dell'azienda"),
    ("active", "Attive: visitano il sito dell'azienda"),
    ("test", "Test (dati inventati)"),
)
SOURCE_GROUP = {"dorks": "passive", "public_emails": "passive", "github": "passive", "hunter": "passive",
                "wayback": "passive", "commoncrawl": "passive",
                "dns_mail": "passive",  # solo DNS pubblico, nessuna richiesta ai server web
                "typosquat": "passive", "subdomains": "passive",
                "filedorks": "passive", "internetdb": "passive", "rdap": "passive", "github_secrets": "passive",
                "hibp": "passive",
                "webhygiene": "active", "buckets": "active",  # contattano il sito o i provider cloud
                "website": "active", "documents": "active", "demo": "test"}
# Corsie di esecuzione dei job: le fonti che usano la stessa risorsa stanno nella stessa corsia (in sequenza), le
# corsie diverse girano in parallelo. Le fonti non elencate (es. demo) stanno insieme nella corsia "other".
LANES = {
    "dorks": "search", "public_emails": "search", "filedorks": "search",              # stesso motore di ricerca
    "website": "site", "webhygiene": "site", "documents": "site",                      # sito dell'azienda
    "dns_mail": "dns", "rdap": "dns", "typosquat": "dns", "subdomains": "dns", "internetdb": "dns",
    "github": "github", "github_secrets": "github",                                    # API di GitHub
    "wayback": "archive", "commoncrawl": "archive",                                    # archivi web
    "hunter": "saas", "hibp": "saas",                                                  # altre API a chiave
    "buckets": "cloud",                                                                # provider cloud
}
REQUIRED_KEY = {"hunter": "hunter", "github_secrets": "github", "hibp": "hibp"}  # fonte -> chiave in apikeys senza la quale la fonte non funziona
PRESET_PREFIX = "preset."
MAX_PRESETS = 20
MAX_NAME = 40


class PresetError(ValueError):
    pass


def group_of(name: str) -> str:
    return SOURCE_GROUP.get(name, "active")  # una fonte nuova non classificata: per prudenza "attiva"


def demo_allowed(domain: str) -> bool:
    return validator.is_reserved(domain) or os.environ.get("OSINT_DEMO") == "1"


def missing(name: str) -> str:
    """Motivo per cui la fonte non e' utilizzabile ('' se lo e')."""
    key = REQUIRED_KEY.get(name)
    if key and not apikeys.get(key):
        return f"manca la {apikeys.KEY_BY_ID[key].label} (Impostazioni)"
    return ""


def available(domain: str) -> list[dict]:
    """Fonti mostrate per il profilo, nell'ordine dei gruppi."""
    out = []
    for gid, _ in GROUPS:
        for name, src in REGISTRY.items():
            if group_of(name) != gid or (gid == "test" and not demo_allowed(domain)):
                continue
            out.append({"name": name, "label": src.label, "group": gid, "missing": missing(name)})
    return out


def builtin_presets(domain: str) -> list[dict]:
    usable = [s for s in available(domain) if not s["missing"] and s["group"] != "test"]
    presets = [
        {"name": "Tutte", "sources": [s["name"] for s in usable]},
        {"name": "Senza chiavi", "sources": [s["name"] for s in usable if s["name"] not in REQUIRED_KEY]},
        {"name": "Solo passive", "sources": [s["name"] for s in usable if s["group"] == "passive"]},
    ]
    if demo_allowed(domain):
        presets.append({"name": "Demo", "sources": ["demo"]})
    return [p for p in presets if p["sources"]]


def user_presets() -> list[dict]:
    return [{"name": k[len(PRESET_PREFIX):], "sources": [n for n in v.split(",") if n in REGISTRY]}
            for k, v in settings.items(PRESET_PREFIX)]


def save_preset(name: str, sources: list[str]) -> None:
    name = " ".join(name.split())
    if not name or len(name) > MAX_NAME:
        raise PresetError(f"Nome del preset: da 1 a {MAX_NAME} caratteri")
    names = list(dict.fromkeys(sources))
    if not names:
        raise PresetError("Seleziona almeno una fonte prima di salvare il preset")
    unknown = [n for n in names if n not in REGISTRY]
    if unknown:
        raise PresetError(f"Fonti sconosciute: {', '.join(unknown)}")
    exists = settings.get(PRESET_PREFIX + name) is not None
    if not exists and len(user_presets()) >= MAX_PRESETS:
        raise PresetError(f"Massimo {MAX_PRESETS} preset: eliminane qualcuno")
    settings.set_value(PRESET_PREFIX + name, ",".join(names))


def delete_preset(name: str) -> bool:
    if settings.get(PRESET_PREFIX + name) is None:
        return False
    settings.delete(PRESET_PREFIX + name)
    return True


def initial_selection(domain: str, last_job_sources: str | None) -> list[str]:
    """Fonti spuntate all'apertura: quelle dell'ultimo job (ancora disponibili), altrimenti nessuna.

    Nessuna preselezione su un'azienda reale: la scelta delle fonti (e quindi di cosa contattare) resta
    esplicita. Sui domini fittizi senza storico si parte dalla demo.
    """
    usable = {s["name"] for s in available(domain) if not s["missing"]}
    if last_job_sources:
        return [n for n in last_job_sources.split(",") if n in usable]
    return ["demo"] if "demo" in usable else []
