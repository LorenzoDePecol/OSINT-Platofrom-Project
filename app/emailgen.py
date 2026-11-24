"""Generazione delle email candidate a partire da nome e dominio."""
from __future__ import annotations

import re
import unicodedata
from collections import Counter
from dataclasses import dataclass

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


@dataclass(frozen=True)
class Inference:
    pattern: str
    support: int       # email che confermano il formato scelto
    total: int         # email utilizzabili (con nome noto e almeno un formato compatibile)
    ranking: tuple[tuple[str, int], ...]

    @property
    def label(self) -> str:
        return f"{self.pattern} ({self.support}/{self.total} email pubbliche)"


def matching_patterns(first: str, last: str, email: str) -> list[str]:
    """Formati che, applicati al nome, producono esattamente `email`."""
    local, _, domain = email.lower().strip().partition("@")
    if not domain:
        return []
    return [name for name, addr in generate(first, last, domain).items() if addr.partition("@")[0] == local]


def infer_pattern(pairs: list[tuple[str, str, str]]) -> Inference | None:
    """Formato dominante da coppie (nome, cognome, email nota). In parita' vince l'ordine di PATTERNS."""
    votes: Counter[str] = Counter()
    total = 0
    for first, last, email in pairs:
        matches = matching_patterns(first, last, email)
        if matches:
            total += 1
            votes.update(matches)
    if not votes:
        return None
    order = list(PATTERNS)
    ranking = tuple(sorted(votes.items(), key=lambda kv: (-kv[1], order.index(kv[0]))))
    return Inference(ranking[0][0], ranking[0][1], total, ranking)


def pattern_from_template(template: str) -> str | None:
    """'{first}.{last}' (notazione usata anche da Hunter.io) -> 'first.last'."""
    return next((name for name, tpl in PATTERNS.items() if tpl == template), None)
