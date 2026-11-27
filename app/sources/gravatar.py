"""Segnale passivo di esistenza: profilo Gravatar associato a un indirizzo email.

Gravatar e' un servizio pubblico che mappa un hash dell'email a un'immagine di profilo. Molti servizi (GitHub,
WordPress, Stack Overflow...) lo usano, quindi l'esistenza di un avatar e' un indizio che quell'indirizzo e'
reale ed e' stato usato per registrarsi da qualche parte. E' una verifica **passiva** e non invasiva: una sola
richiesta HTTP a Gravatar, nessun contatto con i server dell'azienda e nessun messaggio inviato.

Si interroga con `d=404`, cosi' Gravatar risponde 404 quando non esiste un avatar e 200 quando esiste: non si
scarica nessuna immagine. L'assenza di avatar NON prova che l'indirizzo sia inesistente (molti non usano
Gravatar), quindi vale solo come conferma in positivo.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable

from . import http

AVATAR = "https://www.gravatar.com/avatar/{}?d=404"


def email_hash(email: str) -> str:
    """Hash Gravatar dell'indirizzo: MD5 dell'email normalizzata (minuscolo, senza spazi ai bordi). E' lo schema
    storico usato da GitHub/WordPress ecc.; non e' un uso crittografico (usedforsecurity=False)."""
    return hashlib.md5(email.strip().lower().encode("utf-8"), usedforsecurity=False).hexdigest()


def exists(email: str, get: Callable = http.get) -> bool | None:
    """True/False se l'avatar esiste, None se la verifica non e' stata possibile (rete, risposta inattesa)."""
    try:
        resp = get(AVATAR.format(email_hash(email)))
    except Exception:  # noqa: BLE001 - qualunque errore di rete: esito sconosciuto, non un verdetto
        return None
    code = getattr(resp, "status_code", 0)
    if code == 200:
        return True
    if code == 404:
        return False
    return None
