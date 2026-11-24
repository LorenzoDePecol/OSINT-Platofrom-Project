"""Generazione delle email candidate a partire da nome e dominio."""
from __future__ import annotations

import re
import unicodedata

PATTERNS: dict[str, str] = {
    "first.last": "{first}.{last}",
    "flast": "{f}{last}",
    "firstl": "{first}{l}",
    "first": "{first}",
    "last": "{last}",
    "first_last": "{first}_{last}",
    "last.first": "{last}.{first}",
}


def normalize(s: str) -> str:
    """minuscolo, senza accenti/apostrofi/spazi: "D'Angelo" -> "dangelo"."""
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]", "", s.lower())


def generate(first: str, last: str, domain: str, formats: list[str] | None = None) -> dict[str, str]:
    first_n, last_n = normalize(first), normalize(last)
    if not first_n or not last_n:
        return {}
    ctx = {"first": first_n, "last": last_n, "f": first_n[0], "l": last_n[0]}
    return {
        name: f"{PATTERNS[name].format(**ctx)}@{domain.lower().strip()}"
        for name in (formats or list(PATTERNS))
        if name in PATTERNS
    }
