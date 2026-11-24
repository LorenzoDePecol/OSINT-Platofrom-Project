"""Deduplica tra fonti e punteggio di confidenza.

Due risultati sono la stessa persona se:
- hanno la stessa email pubblica, oppure
- hanno gli stessi token del nome in qualunque ordine ("Rossi Mario" = "Mario Rossi"), oppure
- i token di uno sono contenuti nell'altro, con almeno nome e cognome ("Giulia Bianchi" = "Giulia Maria Bianchi"),
  oppure
- stesso cognome e nome con un solo refuso: lettere adiacenti scambiate o una lettera in piu'/in meno
  ("Guilia" ~ "Giulia", "Giula" ~ "Giulia"), solo per nomi di almeno 5 lettere. Le sostituzioni NON contano:
  "Mario" e "Marco" sono persone diverse.

Confidenza: "noisy-or" sulle fonti distinte, 1 - prod(1 - c_fonte), al massimo 0.99.
Piu' fonti indipendenti concordi -> punteggio piu' alto (0.6 e 0.5 -> 0.8).
"""
from __future__ import annotations

from .emailgen import normalize
from .names import person_key
from .sources.base import Person

MAX_CONFIDENCE = 0.99
MIN_TYPO_LEN = 5


def one_typo(a: str, b: str) -> bool:
    """True se a e b differiscono per una trasposizione adiacente o per una lettera inserita/tolta."""
    if a == b or min(len(a), len(b)) < MIN_TYPO_LEN:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if abs(len(a) - len(b)) != 1:
        return False
    short, long_ = sorted((a, b), key=len)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def same_person(a: Person, b: Person) -> bool:
    if a.email and a.email.lower() == b.email.lower():
        return True
    ka, kb = set(person_key(a.first, a.last)), set(person_key(b.first, b.last))
    if not ka or not kb:
        return False
    if ka == kb or (min(len(ka), len(kb)) >= 2 and (ka <= kb or kb <= ka)):
        return True
    return normalize(a.last) == normalize(b.last) and one_typo(normalize(a.first), normalize(b.first))


def combined_confidence(people: list[Person]) -> float:
    best: dict[str, float] = {}
    for p in people:
        best[p.source] = max(best.get(p.source, 0.0), p.confidence)
    miss = 1.0
    for c in best.values():
        miss *= 1.0 - min(max(c, 0.0), 1.0)
    return round(min(MAX_CONFIDENCE, 1.0 - miss), 2) if len(best) > 1 else round(max(best.values()), 2)


def _merge_group(group: list[Person]) -> Person:
    ranked = sorted(group, key=lambda p: (-p.confidence, -len(p.full_name)))
    head = ranked[0]
    sources = list(dict.fromkeys(s for p in group for s in p.source.split(",") if s))
    return Person(
        first=head.first,
        last=head.last,
        role=next((p.role for p in ranked if p.role), ""),
        source=",".join(sources),
        url=next((p.url for p in ranked if p.url), ""),
        confidence=combined_confidence(group),
        email=next((p.email for p in ranked if p.email), ""),
    )


def merge(people: list[Person]) -> list[Person]:
    """Raggruppa i duplicati (anche transitivi) e restituisce una persona per gruppo, in ordine di scoperta."""
    groups: list[list[Person]] = []
    for p in people:
        hits = [g for g in groups if any(same_person(p, q) for q in g)]
        if not hits:
            groups.append([p])
            continue
        first = hits[0]
        first.append(p)
        for g in hits[1:]:  # p collega due gruppi gia' esistenti
            first.extend(g)
            groups.remove(g)
    return [_merge_group(g) for g in groups]
