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
    # aggiunti dopo: in coda, cosi' a parita' di conferme la deduzione preferisce ancora i formati piu' diffusi
    "f.last": "{f}.{last}",
    "first.l": "{first}.{l}",
    "lastf": "{last}{f}",
    "firstlast": "{first}{last}",
    "lastfirst": "{last}{first}",
    "first-last": "{first}-{last}",
}
# particelle dei cognomi che spesso spariscono negli indirizzi ("De Pecol" -> pecol)
PARTICLES = {"de", "di", "da", "del", "della", "dello", "dei", "degli", "van", "von", "der", "den", "la", "le", "lo",
             "dos", "das", "du"}
# pochi diminutivi molto comuni: negli indirizzi aziendali si usa quasi sempre il nome anagrafico,
# quindi sono solo varianti aggiuntive su richiesta
DIMINUTIVES = {"giuseppe": ("beppe", "peppe"), "francesco": ("franco",), "alessandro": ("alex",),
               "alessandra": ("alex",), "roberto": ("rob",), "giovanni": ("gianni",), "salvatore": ("toto",),
               "antonio": ("toni",), "massimiliano": ("max",), "federico": ("fede",), "elisabetta": ("betta",),
               "william": ("bill",), "robert": ("bob",), "michael": ("mike",), "james": ("jim",)}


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


def name_variants(first: str, last: str, diminutives: bool = True) -> list[tuple[str, str, str]]:
    """Altre letture del nome: (nome, cognome, motivo). La prima voce non c'e': e' il nome cosi' com'e'.

    Le fonti dividono "Maria Luisa Rossi" in nome "Maria" e cognome "Luisa Rossi": qui si provano anche
    nome composto, cognome doppio e cognome senza particella.
    """
    tokens = last.split()
    out: list[tuple[str, str, str]] = []

    def add(f: str, la: str, why: str) -> None:
        key = (normalize(f), normalize(la))
        known = {(normalize(first), normalize(last))} | {(normalize(a), normalize(b)) for a, b, _ in out}
        if all(key) and key not in known:
            out.append((f, la, why))

    if len(tokens) >= 2:
        if tokens[0].lower() in PARTICLES:
            add(first, " ".join(tokens[1:]), "cognome senza particella")
        else:
            add(first, tokens[-1], "secondo nome o cognome doppio: solo l'ultimo")
            add(first, tokens[0], "cognome doppio: solo il primo")
            add(f"{first} {tokens[0]}", " ".join(tokens[1:]), "nome composto")
    if diminutives:
        for short in DIMINUTIVES.get(normalize(first), ()):
            add(short, last, "diminutivo")
    return out


def generate_with_variants(first: str, last: str, domain: str, formats: list[str]) -> dict[str, str]:
    """Come generate(), piu' i formati applicati alle varianti del nome: chiave = "formato (motivo)"."""
    out = dict(generate(first, last, domain, formats))
    seen = set(out.values())
    for f, la, why in name_variants(first, last):
        for fmt, addr in generate(f, la, domain, formats).items():
            if addr not in seen:
                seen.add(addr)
                out[f"{fmt} ({why})"] = addr
    return out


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


USERNAME = re.compile(r"^[a-z][a-z0-9._-]{2,30}$")


def infer_username_pattern(usernames: list[str], people: list[tuple[str, str]]) -> Inference | None:
    """Schema degli account (es. "mrossi" = flast) dagli username trovati nei metadati e dai nomi noti.

    Un username conta solo se corrisponde a una sola persona del job; vince lo schema con piu' conferme.
    """
    votes: Counter[str] = Counter()
    total = 0
    for user in {u.lower().strip() for u in usernames if USERNAME.match(u.lower().strip())}:
        matches: dict[str, set[str]] = {}
        for first, last in people:
            for fmt, addr in generate(first, last, "x").items():
                if addr.partition("@")[0] == user:
                    matches.setdefault(f"{first} {last}", set()).add(fmt)
        if len(matches) == 1:  # ambiguo se corrisponde a piu' persone
            total += 1
            votes.update(next(iter(matches.values())))
    if not votes:
        return None
    order = list(PATTERNS)
    ranking = tuple(sorted(votes.items(), key=lambda kv: (-kv[1], order.index(kv[0]))))
    return Inference(ranking[0][0], ranking[0][1], total, ranking)
