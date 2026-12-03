"""Classificazione locale dei ruoli: area aziendale e livello, per capire chi e' piu' esposto.

Nessun servizio esterno: parole chiave (italiano e inglese) sul testo del ruolo gia' estratto dalle fonti.
Serve al lato difensivo: direzione e finanza sono i bersagli tipici delle frodi via email (BEC, "truffa del CEO"),
l'IT delle credenziali privilegiate, le risorse umane dei finti curriculum con allegati malevoli.
"""
from __future__ import annotations

import re

DEPARTMENTS: tuple[tuple[str, str], ...] = (  # (area, regex) - l'ordine conta: vince la prima che corrisponde
    ("Direzione", (r"\b(ceo|amministrat\w+ delegat\w+|founder|co-?founder|fondat\w+|president\w*|direttore generale|"
                  r"general manager|managing director|titolare|owner|board)\b")),
    ("IT e sicurezza", (r"\b(it|ict|cto|cio|ciso|sistemist\w*|developer|sviluppat\w+|engineer|ingegner\w+ software|"
                       r"devops|sre|security|sicurezza informatica|cyber\w*|network|rete|software|data|cloud|"
                       r"help ?desk|informatic\w+|architect\w*|programmat\w+)\b")),
    ("Finanza e amministrazione", (r"\b(cfo|finance|financial|finanz\w+|contabil\w+|accounting|accountant|"
                                  r"amministrazione|amministrativ\w+|controller|controlling|tesorer\w+|treasury|"
                                  r"payroll|paghe|acquisti|procurement|purchasing|credit\w*)\b")),
    ("Risorse umane", r"\b(hr|risorse umane|human resources|recruit\w*|talent|personale|people)\b"),
    ("Legale e compliance", r"\b(legal\w*|legale|avvocat\w+|lawyer|compliance|privacy|dpo|counsel)\b"),
    ("Commerciale e marketing", (r"\b(sales|vendit\w+|commercial\w*|account manager|marketing|comunicazione|"
                                r"communication|business development|customer|cmo|brand)\b")),
    ("Operations e produzione", (r"\b(operations|coo|produzione|production|logistic\w+|supply chain|qualit\w+|"
                                r"quality|plant|stabiliment\w+|magazzino|warehouse|manutenzione)\b")),
)
LEVELS: tuple[tuple[str, str], ...] = (
    ("Vertice", (r"\b(ceo|cfo|cto|cio|ciso|coo|cmo|chief|president\w*|amministrat\w+ delegat\w+|founder|"
                r"co-?founder|fondat\w+|titolare|owner|managing director|general manager|direttore generale)\b")),
    ("Direttore", r"\b(direttor\w+|director|head|vp|vice president)\b"),
    ("Responsabile", r"\b(responsabile|manager|lead|coordinat\w+|supervisor|capo)\b"),
)
# rapporto di studio, non di lavoro (studenti, allievi, diplomati): non sono personale dell'azienda
STUDENT = re.compile(r"(?i)\b(student\w*|studente|studentessa|studenti|allievo|allieva|alunno|alunna|"
                     r"corsista|laureand\w*|diplomand\w*|alumn\w*|graduate\w*|diplomato|diplomata|diploma\w*|"
                     r"formato|formata|frequentat[oaie]|degree)\b")
# chi insegna o lavora in una scuola: per una scuola sono il personale anche se il testo cita gli studenti
STAFF_AT_SCHOOL = re.compile(r"(?i)\b(docente|teacher|professor\w*|tutor|formator\w*|trainer|coordinat\w*|"
                             r"segreteria|direttor\w*|responsabile|lecturer|instructor)\b")


def is_student(role: str) -> bool:
    """Il ruolo descrive uno studente o un ex allievo (e non un docente o tutor)."""
    return bool(role and STUDENT.search(role) and not STAFF_AT_SCHOOL.search(role))


# aree e livelli che rendono una persona un bersaglio privilegiato (per il riepilogo)
HIGH_VALUE = {"Direzione", "Finanza e amministrazione"}


def classify(role: str) -> tuple[str, str]:
    """(area, livello) del ruolo; ('', '') se il ruolo e' vuoto; area 'Altro' se non riconosciuta."""
    text = (role or "").lower()
    if not text.strip():
        return "", ""
    area = next((name for name, rx in DEPARTMENTS if re.search(rx, text)), "Altro")
    level = next((name for name, rx in LEVELS if re.search(rx, text)), "Staff")
    return area, level


def exposure_summary(roles: list[str]) -> tuple[str, str, dict[str, int]] | None:
    """(gravita', dettaglio, conteggi per area) per le persone con ruolo noto; None se nessun ruolo."""
    counts: dict[str, int] = {}
    top = 0
    for role in roles:
        area, level = classify(role)
        if not area:
            continue
        counts[area] = counts.get(area, 0) + 1
        top += area in HIGH_VALUE or level == "Vertice"
    if not counts:
        return None
    parts = ", ".join(f"{a}: {n}" for a, n in sorted(counts.items(), key=lambda kv: -kv[1]))
    if top:
        return ("medium", (f"{parts}. {top} persone di direzione o finanza con ruolo pubblico: bersagli tipici delle "
                          "frodi via email (BEC, \"truffa del CEO\"). Contromisure: procedure di verifica fuori banda "
                          "per pagamenti e cambi IBAN, formazione mirata."), counts)
    return ("info", parts + ".", counts)
