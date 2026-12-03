"""Punteggio di affidabilita' delle persone trovate.

Cosa misura: la probabilita' che la persona esista e sia (o sia stata) collegata all'azienda, NON la certezza
che oggi ci lavori. Il punteggio di ogni fonte e' un numero grezzo scelto da chi ha scritto la fonte; qui lo si
**calibra** in base a quanto quel tipo di prova e' davvero affidabile, e lo si combina nel modo giusto:

1. Calibrazione per fonte e tipo di prova (`CALIBRATION`): un profilo LinkedIn indicizzato che cita l'azienda nel
   titolo vale 0.80, non 0.60; un nome dedotto da un indirizzo email vale meno di un nome con ruolo nella pagina
   team. Ogni riga ha il motivo, mostrato all'utente.
2. Fonti **indipendenti** (`FAMILIES`): sito aziendale, Wayback Machine e Common Crawl leggono lo stesso sito;
   dork e email pubbliche passano dallo stesso motore. Dentro una famiglia conta la prova migliore, non la somma:
   altrimenti due copie dello stesso contenuto sembrerebbero una conferma.
3. Tra famiglie diverse si combina con la regola "noisy-or": 1 - prodotto(1 - p). Due prove indipendenti da 0.8
   danno 0.96.
4. Tetto a 0.97: nessuna fonte pubblica da' certezza assoluta.

Il risultato porta con se' le ragioni (`reasons`) e un livello leggibile (alta / media / bassa).
"""
from __future__ import annotations

from collections.abc import Iterable

from .names import known_first_name

MAX_CONFIDENCE = 0.97
EVIDENCE = "Indizio: "  # prefisso dei motivi forniti dalle fonti (Person.reasons), riportati nel punteggio finale
UNKNOWN_NAME_FACTOR = 0.7
HIGH, MEDIUM = 0.8, 0.55
TOLERANCE = 0.06  # distanza massima tra il valore grezzo e la riga della tabella

FAMILIES = {
    "dorks": "motore di ricerca", "public_emails": "motore di ricerca", "filedorks": "motore di ricerca",
    "website": "sito aziendale", "wayback": "sito aziendale", "commoncrawl": "sito aziendale",
    "documents": "documenti pubblicati", "github": "GitHub", "hunter": "Hunter.io",
    "subdomains": "certificati pubblici", "demo": "dati di prova",
}
# fonte -> [(valore grezzo, valore calibrato, motivo)]
CALIBRATION: dict[str, list[tuple[float, float, str]]] = {
    "dorks": [(0.6, 0.80, "profilo professionale indicizzato con l'azienda nel titolo"),
              (0.4, 0.62, "profilo professionale indicizzato che cita l'azienda solo nell'anteprima"),
              (0.27, 0.45, "profilo con l'azienda nel titolo, ma con un indizio contrario"),
              (0.22, 0.35, "profilo che cita l'azienda solo nell'anteprima, con un indizio contrario"),
              (0.15, 0.25, "profilo con l'azienda nel titolo, ma con piu' indizi contrari"),
              (0.12, 0.18, "profilo che cita l'azienda solo nell'anteprima, con piu' indizi contrari")],
    "website": [(0.7, 0.88, "nome e ruolo nella pagina team del sito aziendale"),
                (0.5, 0.72, "nome e ruolo sul sito aziendale"),
                (0.35, 0.45, "nome riconosciuto nel testo del sito aziendale"),
                (0.3, 0.40, "nome dedotto da un indirizzo email del sito")],
    "github": [(0.7, 0.85, "autore di commit con email del dominio aziendale"),
               (0.6, 0.80, "membro pubblico dell'organizzazione GitHub")],
    "public_emails": [(0.5, 0.75, "email pubblica del dominio con nome riconoscibile"),
                      (0.3, 0.40, "nome dedotto dall'indirizzo email")],
    "documents": [(0.8, 0.85, "autore ripetuto in molti documenti dell'azienda"),
                  (0.7, 0.75, "autore ripetuto in piu' documenti dell'azienda"),
                  (0.6, 0.65, "autore di piu' documenti dell'azienda"),
                  (0.5, 0.55, "autore di un documento pubblicato dall'azienda"),
                  (0.3, 0.35, "nome ricavato dall'account di un documento")],
    "subdomains": [(0.4, 0.40, "indirizzo email presente in un certificato pubblico")],
}


def calibrate(source: str, raw: float) -> tuple[float, str]:
    """(probabilita' calibrata, motivo) per un punteggio grezzo di una fonte."""
    raw = min(max(raw, 0.0), 1.0)
    rows = CALIBRATION.get(source)
    if rows:
        value, cal, why = min(rows, key=lambda r: abs(r[0] - raw))
        if abs(value - raw) <= TOLERANCE:
            return cal, why
    if source in ("wayback", "commoncrawl"):
        return round(raw ** 0.9, 2), "trovato in una pagina archiviata del sito (puo' essere datata)"
    if source == "hunter":
        return raw, f"indicato da Hunter.io (punteggio del servizio: {round(raw * 100)}%)"
    if source == "demo":
        return raw, "dato di prova"
    return raw, "punteggio indicato dalla fonte"


def level(confidence: float) -> str:
    return "alta" if confidence >= HIGH else "media" if confidence >= MEDIUM else "bassa"


def score(people: Iterable) -> tuple[float, list[str]]:
    """(confidenza, motivi) per le versioni dello stesso soggetto trovate dalle varie fonti.

    Ogni elemento ha `source` (anche piu' fonti separate da virgola) e `confidence` grezza.
    """
    people = list(people)  # puo' essere un generatore: serve scorrerlo piu' volte
    best: dict[str, tuple[float, str, str]] = {}  # famiglia -> (probabilita', motivo, fonte)
    members: dict[str, set[str]] = {}
    for p in people:
        for src in [s for s in p.source.split(",") if s] or ["?"]:
            fam = FAMILIES.get(src, src)
            cal, why = calibrate(src, p.confidence)
            members.setdefault(fam, set()).add(src)
            if fam not in best or cal > best[fam][0]:
                best[fam] = (cal, why, src)
    miss = 1.0
    reasons = []
    for fam, (cal, why, src) in sorted(best.items(), key=lambda kv: -kv[1][0]):
        miss *= 1.0 - cal
        reasons.append(f"{src}: {why} ({round(cal * 100)}%)")
    conf = round(min(MAX_CONFIDENCE, 1.0 - miss), 2) if best else 0.0
    # indizi della fonte (es. dork: "persona all'estero", "ex dipendente"): gia' scontati nel punteggio grezzo
    evidence = list(dict.fromkeys(r for p in people for r in getattr(p, "reasons", ()) if r.startswith(EVIDENCE)))
    firsts = [getattr(p, "first", "") for p in people if getattr(p, "first", "")]
    if firsts and not any(known_first_name(f) for f in firsts):
        conf = round(conf * UNKNOWN_NAME_FACTOR, 2)
        evidence.append(f"{EVIDENCE}nome di battesimo non riconosciuto ({firsts[0]}): potrebbe non essere una "
                        f"persona reale, o essere un nome straniero o raro (x{UNKNOWN_NAME_FACTOR})")
    if len(best) > 1:
        reasons.append(f"Confermato da {len(best)} fonti indipendenti: {', '.join(sorted(best))}")
    same_origin = [sorted(m) for m in members.values() if len(m) > 1]
    for group in same_origin:
        reasons.append(f"{', '.join(group)} leggono la stessa origine: contano come una sola conferma")
    return conf, reasons + evidence
