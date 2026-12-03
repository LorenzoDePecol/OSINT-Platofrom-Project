"""Fonte "dork": profili LinkedIn e Xing indicizzati dai motori di ricerca (stile CrossLinked).

Non si accede a LinkedIn: si interroga un motore di ricerca con `site:linkedin.com/in "Azienda"` e si
estraggono nome e ruolo dai titoli dei risultati ("Nome Cognome - Ruolo - Azienda | LinkedIn").

Limiti noti (da citare nella presentazione):
- vengono trovati solo i profili indicizzati, e solo i primi risultati di ogni query;
- i motori applicano rate limit/CAPTCHA: se compare una sfida la fonte si ferma e lo segnala, senza aggirarla;
- nomi composti ("De Pecol"): il primo token e' il nome, il resto il cognome;
- possono comparire ex dipendenti o omonimi: il punteggio di confidenza e' indicativo.

Il motore (SerpAPI, Brave, Google CSE, SearXNG o DuckDuckGo) si sceglie dalla pagina Impostazioni (`app/engines.py`).
Le risposte restano in cache per OSINT_CACHE_HOURS ore (default 24): rilanciare un job non consuma quota.
Variabili d'ambiente opzionali:
  OSINT_DORK_DELAY        secondi tra le query con DuckDuckGo (default 4)
  OSINT_DORK_MAX_QUERIES  numero massimo di query per job (default 3 con i motori a quota, tutte le varianti
                          con i motori senza quota come SearXNG)
"""
from __future__ import annotations

import os
import random
import re
import time
from collections.abc import Callable

from .. import engines
from ..engines import EngineError, Hit
from ..names import split_name
from ..roles import STAFF_AT_SCHOOL, STUDENT
from .base import Person, Target

LEGAL_SUFFIXES = re.compile(
    r"\b(s\.?r\.?l\.?s?|s\.?p\.?a\.?|s\.?a\.?s\.?|s\.?n\.?c\.?|inc\.?|llc|ltd\.?|gmbh|ag|sa|plc|co\.?)\b",
    re.IGNORECASE,
)
_SITE_SUFFIX = re.compile(r"\s*[|\-–—]\s*(LinkedIn|XING)\s*$", re.IGNORECASE)
PROFILE_URLS = ("linkedin.com/in/", "xing.com/profile/")
_SEPARATORS = re.compile(r"\s+[-–—|]\s+")
_LOCATION_HINT = re.compile(r"\b(italy|italia|milan|milano|roma|rome|area|region|regione|provincia|"
                            r"united|germany|france|spain|london|paris|berlin|netherlands)\b", re.IGNORECASE)


DorkError = EngineError  # alias storico


def company_key(name: str) -> str:
    """'Acme S.r.l.' -> 'acme' (per confrontare il nome azienda nei risultati)."""
    return re.sub(r"[^a-z0-9 ]", "", LEGAL_SUFFIXES.sub("", name.lower())).strip()


def mentions(key: str, text: str) -> bool:
    """Il testo cita l'azienda: nome intero, oppure tutte le sue parole (2+) anche con parole in mezzo
    ("ITS Academy Angelo Rizzoli" cita "ITS Angelo Rizzoli")."""
    if not key:
        return False
    hay = company_key(text)
    if key in hay:
        return True
    words = key.split()
    return len(words) >= 2 and set(words) <= set(hay.split())


# ---- valutazione del profilo: che rapporto ha la persona con l'azienda, e dove si trova -------------------

# campi standard dell'anteprima di LinkedIn (in inglese e in italiano): "Experience: X · Education: Y · Location: Z"
_FIELD = re.compile(r"(?i)\b(experience|esperienza|education|formazione|istruzione|location|localit[aà]|luogo)"
                    r"\s*:\s*([^·•|\n]+)")
_FIELD_NAME = {"experience": "experience", "esperienza": "experience", "education": "education",
               "formazione": "education", "istruzione": "education", "location": "location",
               "localita": "location", "località": "location", "luogo": "location"}
FORMER = re.compile(r"(?i)(^|[\s(])(ex|former|gia'|già|previously|past)\b")
_LINKEDIN_CC = re.compile(r"https?://([a-z]{2})\.linkedin\.com/")
# paese dal dominio di primo livello del profilo azienda (i .com/.org non dicono nulla)
TLD_COUNTRY = {"it": "it", "de": "de", "fr": "fr", "es": "es", "uk": "uk", "nl": "nl", "ch": "ch", "at": "at",
               "be": "be", "pt": "pt", "ie": "ie", "pl": "pl", "se": "se", "dk": "dk", "no": "no", "fi": "fi"}
LOCAL_HINTS = {
    "it": ("ital", "lombard", "lazio", "piemont", "piedmont", "veneto", "emilia", "toscan", "tuscany", "campania",
           "sicil", "puglia", "apulia", "liguria", "marche", "abruzzo", "umbria", "calabria", "sardegna",
           "sardinia", "trentino", "friuli", "aosta", "molise", "basilicata", "milan", "roma", "rome", "torino",
           "turin", "napoli", "naples", "bologna", "firenze", "florence", "genova", "genoa", "venezia", "venice",
           "verona", "padova", "padua", "bergamo", "brescia", "monza", "como", "varese", "pavia", "bari",
           "palermo", "catania", "cagliari", "trieste", "parma", "modena", "reggio", "perugia", "ancona",
           "pescara", "trento", "bolzano", "udine", "vicenza", "treviso", "pisa", "livorno", "lecce", "salerno",
           "sesto san giovanni", "rho", "lodi", "cremona", "novara", "alessandria", "piacenza", "rimini"),
}
FOREIGN_HINTS = ("united states", "usa", "canada", "calgary", "toronto", "vancouver", "montreal", "united kingdom",
                 "england", "london", "londra", "germany", "germania", "berlin", "munich", "france", "francia",
                 "paris", "parigi", "spain", "spagna", "madrid", "barcelona", "netherlands", "olanda", "amsterdam",
                 "switzerland", "svizzera", "zurich", "geneva", "india", "bangalore", "mumbai", "delhi", "brazil",
                 "brasile", "australia", "sydney", "melbourne", "dubai", "emirates", "singapore", "new york",
                 "california", "texas", "ireland", "irlanda", "dublin", "poland", "polonia", "romania", "pakistan",
                 "nigeria", "egypt", "philippines", "indonesia", "mexico", "messico", "argentina", "china", "japan",
                 "portugal", "lisbon", "belgium", "brussels", "austria", "vienna", "sweden", "stockholm")


def snippet_fields(snippet: str) -> dict[str, str]:
    """{experience, education, location} dall'anteprima di un profilo; solo i campi presenti."""
    out: dict[str, str] = {}
    for m in _FIELD.finditer(snippet):
        name = _FIELD_NAME.get(m.group(1).lower())
        if name and name not in out:
            out[name] = m.group(2).strip(" .")
    return out


def company_country(domain: str) -> str | None:
    return TLD_COUNTRY.get(domain.lower().rsplit(".", 1)[-1]) if domain else None


def location_matches(location: str, country: str) -> bool | None:
    """True = nel paese dell'azienda, False = chiaramente altrove, None = non si sa."""
    low = location.lower()
    if any(h in low for h in LOCAL_HINTS.get(country, ())):
        return True
    if any(re.search(rf"\b{re.escape(h)}\b", low) for h in FOREIGN_HINTS):
        return False
    return None


def _employer(segment: str) -> str:
    """'Manager at EY' -> 'EY'; '' se il segmento non dichiara un datore di lavoro."""
    m = re.search(r"(?i)\s(?:at|presso|@|c/o)\s+(.+)$", " " + segment)
    return m.group(1).strip() if m else ""


def evaluate(title: str, snippet: str, url: str, company: str, domain: str = "") -> tuple[Person | None, str]:
    """(persona, motivo dello scarto). Scarta chi non ha un rapporto di lavoro credibile con l'azienda (studenti,
    ex studenti) e abbassa la confidenza per gli indizi contrari (ex dipendente, persona in un altro paese).

    Confidenza grezza (calibrata in scoring.py): 0.6 azienda nel titolo / 0.4 solo nell'anteprima, poi 0.27 / 0.22
    con un indizio contrario e 0.15 / 0.12 con due o piu'. I motivi finiscono in Person.reasons ("Indizio: ...").
    """
    if not any(p in url for p in PROFILE_URLS):
        return None, ""
    parts = _SEPARATORS.split(_SITE_SUFFIX.sub("", title.strip()))
    name = split_name(parts[0])
    if not name:
        return None, ""
    key = company_key(company)
    segments = [s.strip() for s in parts[1:] if s.strip()]
    in_title = bool(key) and any(mentions(key, s) for s in segments)
    in_snippet = bool(key) and mentions(key, snippet)
    if not (in_title or in_snippet):
        return None, ""  # il profilo non cita l'azienda: probabile falso positivo

    fields = snippet_fields(snippet)
    in_exp = bool(key) and mentions(key, fields.get("experience", ""))
    in_edu = bool(key) and mentions(key, fields.get("education", ""))
    company_segments = [s for s in segments if mentions(key, s)]
    headline = " ".join(segments)
    # ruolo da personale (docente, tutor...) solo se riferito all'azienda: "Coordinatore presso Retelit" non basta
    staff = in_exp or any(STAFF_AT_SCHOOL.search(s) for s in company_segments)
    if not staff and (any(STUDENT.search(s) for s in company_segments) or STUDENT.search(headline)):
        return None, "studente o allievo (rapporto di studio, non di lavoro)"
    if in_edu and not in_exp and not staff:
        return None, "l'azienda compare solo nella formazione (ex studente), non nell'esperienza"

    evidence: list[str] = []
    others = [org for s in segments for org in [_employer(s)] if org and not mentions(key, org)]
    if others and not in_exp and not company_segments:
        evidence.append(f"Indizio: il titolo indica un altro datore di lavoro ({others[0][:40]})")
    if FORMER.search(headline):
        evidence.append("Indizio: titolo da ex collaboratore (ex / former): potrebbe non lavorarci piu'")
    country = company_country(domain)
    if country:
        cc = _LINKEDIN_CC.match(url)
        loc = fields.get("location", "")
        local = location_matches(loc, country) if loc else None
        if local is False:
            evidence.append(f"Indizio: localita' del profilo \"{loc}\" fuori dal paese dell'azienda")
        elif local is None and cc and cc.group(1) not in (country, "www"):
            evidence.append(f"Indizio: profilo LinkedIn di un altro paese ({cc.group(1)}.linkedin.com)")

    role = ""
    for part in segments:
        role_part = re.split(r"(?i)\s+(?:at|presso|@|c/o|in)\s+", part)[0].strip()
        if mentions(key, part) and role_part != part and role_part:
            role = role_part  # "Docente presso ITS" -> "Docente"
            break
        if not mentions(key, part) and not _LOCATION_HINT.search(part):
            role = part
            break
    levels = (0.6, 0.27, 0.15) if in_title else (0.4, 0.22, 0.12)
    confidence = levels[min(len(evidence), 2)]
    return Person(name[0], name[1], role, source="dorks", url=url, confidence=confidence,
                  reasons=tuple(evidence)), ""


def parse_result(title: str, snippet: str, url: str, company: str, domain: str = "") -> Person | None:
    """Estrae una persona da un risultato di ricerca; None se non e' un profilo credibile dell'azienda."""
    return evaluate(title, snippet, url, company, domain)[0]


def build_queries(company: str, max_queries: int) -> list[str]:
    base = f'site:linkedin.com/in "{company}"'
    variants = [
        base,
        f'site:xing.com/profile "{company}"',  # diffuso in area DACH: utile per aziende con sedi li'
        f'{base} (manager OR director OR head OR responsabile)',
        f'{base} (engineer OR developer OR analyst OR ingegnere OR sviluppatore)',
        f'{base} (sales OR marketing OR hr OR finance OR amministrazione)',
        f'{base} (tecnico OR impiegato OR addetto OR specialista OR consulente OR operatore)',
    ]
    return variants[:max_queries]


def max_queries(engine) -> int:
    """Query per job: OSINT_DORK_MAX_QUERIES se impostata; altrimenti tutte le varianti con un motore senza quota
    (SearXNG) e 3 con i motori a quota (SerpAPI, Brave...), per non consumare il piano gratuito."""
    env = os.environ.get("OSINT_DORK_MAX_QUERIES")
    if env:
        return max(1, int(env))
    return len(build_queries("x", 99)) if getattr(engine, "quota_free", False) else 3


class DorkSource:
    name = "dorks"
    label = "Dork su motore di ricerca (LinkedIn indicizzato)"

    def __init__(self, engine=None, sleep: Callable[[float], None] = time.sleep):
        self._engine = engine
        self._sleep = sleep

    def search(self, target: Target) -> list[Person]:
        engine = engines.Cached(self._engine or engines.active_engine())
        max_q = max_queries(engine)
        found: dict[tuple[str, str], Person] = {}
        excluded: dict[str, set[str]] = {}  # motivo -> URL dei profili scartati
        queries = build_queries(target.company, max_q)
        for i, query in enumerate(queries):
            target.check_cancel()
            if i and not engine.from_cache:  # nessuna attesa dopo una risposta dalla cache
                self._sleep(engine.delay + random.uniform(0, 0.5))
            target.progress(f"query {i + 1}/{len(queries)} su {engine.label}")
            hit: Hit
            for hit in engine.search(query):
                p, why = evaluate(hit.title, hit.snippet, hit.url, target.company, target.domain)
                if why:
                    excluded.setdefault(why, set()).add(hit.url)
                if p:
                    key = (p.first.lower(), p.last.lower())
                    if key not in found or p.confidence > found[key].confidence:
                        found[key] = p
        if excluded:
            total = sum(len(v) for v in excluded.values())
            target.add_finding("excluded", f"{total} profili scartati perche' non dipendenti",
                               "; ".join(f"{len(v)}: {why}" for why, v in excluded.items()), "info",
                               excluded={why: sorted(v) for why, v in excluded.items()})
        return list(found.values())
