"""Riconoscimento dei nomi con un modello NER locale (spaCy), FACOLTATIVO.

Le regole di `names.py` riconoscono i nomi isolati ("Mario Rossi" su una riga, nei titoli, nei link mailto);
un modello NER trova anche quelli dentro frasi libere ("il nostro CTO Mario Rossi guida..."). Gira tutto in
locale: nessun testo esce dal PC.

Installazione (non nelle dipendenze base, per non appesantire CI e immagine Docker):
    pip install -r requirements-ner.txt
    python -m spacy download it_core_news_sm        # oppure it_core_news_lg, piu' preciso
Variabili: OSINT_NER_MODEL (default it_core_news_sm), OSINT_NER=0 per disattivarlo anche se installato.
Se spaCy o il modello mancano, `persons()` restituisce [] e l'app funziona come prima.
"""
from __future__ import annotations

import os
import threading

_lock = threading.Lock()
_nlp = None
_error = ""
MAX_CHARS = 100_000  # testo massimo per pagina: le pagine team sono molto piu' corte


def _load():
    global _nlp, _error
    with _lock:
        if _nlp is not None or _error:
            return _nlp
        try:
            import spacy

            model = os.environ.get("OSINT_NER_MODEL", "it_core_news_sm")
            # serve solo il NER: il resto della pipeline rallenta e basta
            _nlp = spacy.load(model, exclude=["parser", "lemmatizer", "tagger", "morphologizer",
                                              "attribute_ruler", "senter"])
        except Exception as e:  # noqa: BLE001 - spaCy o modello assenti: funzione disattivata
            _error = f"{type(e).__name__}: {e}"[:200]
        return _nlp


def enabled() -> bool:
    return os.environ.get("OSINT_NER", "1") != "0" and _load() is not None


def status() -> str:
    """Per la pagina Impostazioni."""
    if os.environ.get("OSINT_NER", "1") == "0":
        return "disattivato (OSINT_NER=0)"
    if _load() is not None:
        return f"attivo ({os.environ.get('OSINT_NER_MODEL', 'it_core_news_sm')})"
    return "non installato (facoltativo: vedi requirements-ner.txt)"


def persons(text: str) -> list[str]:
    """Nomi di persona riconosciuti dal modello (etichette PER/PERSON), senza duplicati, nell'ordine."""
    if not enabled() or not text.strip():
        return []
    doc = _nlp(text[:MAX_CHARS])
    return list(dict.fromkeys(e.text.strip() for e in doc.ents if e.label_ in ("PER", "PERSON")))
