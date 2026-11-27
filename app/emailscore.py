"""Affidabilita' di una singola email candidata, per corroborazione tra piu' prove indipendenti.

A differenza di `scoring.py` (che valuta quanto e' affidabile una *persona*), qui si stima quanto e' probabile
che un *indirizzo* sia davvero usato da quella persona. Nessuna fonte pubblica da' certezza assoluta: come per le
persone il punteggio e' limitato a 0.97.

Prove combinate (ognuna indipendente, regola "noisy-or" 1 - prod(1 - p), come scoring.py):
- esito del probe SMTP: `valid` = la casella e' accettata dal server (prova forte); `invalid` = rifiutata
  (verdetto negativo che annulla tutto); `catch-all` = il server accetta tutto (nessuna informazione);
- indirizzo **trovato pubblicato** (non solo generato): qualcuno lo ha gia' reso pubblico;
- il formato dell'indirizzo **coincide col formato aziendale dedotto** dalle email pubbliche confermate;
- esistenza di un **profilo Gravatar** per l'indirizzo (segnale passivo: la casella e' stata usata per registrarsi).

Il punteggio di violazioni (HIBP) NON entra qui di proposito: la fonte scarta gli indirizzi per minimizzazione
(GDPR), quindi a livello di singolo indirizzo il dato non e' disponibile.
"""
from __future__ import annotations

from dataclasses import dataclass, field

MAX_CONFIDENCE = 0.97
HIGH, MEDIUM = 0.8, 0.55

# prova -> (probabilita', motivo)
P_SMTP_VALID = 0.90
P_FOUND_PUBLIC = 0.85
P_GRAVATAR = 0.70
P_MATCHES_FORMAT = 0.60
P_BASE_SYNTAX_MX = 0.15  # sintassi valida + dominio con MX, senza nessuna conferma specifica


@dataclass(frozen=True)
class EmailEvidence:
    syntax_ok: bool = False
    mx: bool | None = None            # None = non verificato
    smtp: str = ""                    # '' / valid / invalid / catch-all / unverifiable
    pattern: str = ""                 # formato emailgen, 'public' se l'indirizzo e' stato trovato pubblicato
    inferred_pattern: str | None = None  # formato dominante dedotto per il dominio ('' / None se sconosciuto)
    found_public: bool = False        # l'indirizzo compare come email pubblica (trovato, non solo generato)
    gravatar: bool | None = None      # None = non verificato


@dataclass(frozen=True)
class EmailScore:
    confidence: float
    level: str                        # alta / media / bassa
    reasons: tuple[str, ...] = field(default_factory=tuple)


def level(confidence: float) -> str:
    return "alta" if confidence >= HIGH else "media" if confidence >= MEDIUM else "bassa"


def score(ev: EmailEvidence) -> EmailScore:
    if ev.smtp == "invalid":
        return EmailScore(0.0, "bassa", ("il server di posta rifiuta l'indirizzo (RCPT TO negativo)",))

    signals: list[tuple[float, str]] = []
    if ev.smtp == "valid":
        signals.append((P_SMTP_VALID, "casella accettata dal server SMTP (RCPT TO positivo, non catch-all)"))
    if ev.found_public or ev.pattern == "public":
        signals.append((P_FOUND_PUBLIC, "indirizzo trovato pubblicato (non solo generato)"))
    if ev.gravatar:
        signals.append((P_GRAVATAR, "profilo Gravatar esistente per l'indirizzo"))
    if (ev.inferred_pattern and ev.pattern and ev.pattern != "public"
            and ev.pattern == ev.inferred_pattern):
        signals.append((P_MATCHES_FORMAT, f"segue il formato aziendale dedotto ({ev.inferred_pattern})"))

    reasons: list[str] = []
    if signals:
        miss = 1.0
        for p, why in sorted(signals, key=lambda s: -s[0]):
            miss *= 1.0 - p
            reasons.append(f"{why} ({round(p * 100)}%)")
        conf = min(MAX_CONFIDENCE, 1.0 - miss)
    elif ev.syntax_ok and ev.mx:
        conf = P_BASE_SYNTAX_MX
        reasons.append("sintassi valida e dominio con MX, ma nessuna conferma specifica")
    else:
        conf = 0.0
        reasons.append("nessuna prova a favore")

    if ev.smtp == "catch-all":
        reasons.append("il server e' catch-all: l'esito SMTP non distingue gli indirizzi")
    conf = round(conf, 2)
    return EmailScore(conf, level(conf), tuple(reasons))
