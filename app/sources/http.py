"""HTTP per le fonti: timeout, User-Agent dichiarato ed errori SENZA URL (che possono contenere chiavi)."""
from __future__ import annotations

from urllib.parse import urlparse

import requests

from ..engines import USER_AGENT
from .base import SourceError

TIMEOUT = 15


def get(url: str, *, params: dict | None = None, headers: dict | None = None,
        timeout: float = TIMEOUT) -> requests.Response:
    try:
        return requests.get(url, params=params, headers={"User-Agent": USER_AGENT, **(headers or {})},
                            timeout=timeout)
    except requests.RequestException as e:  # il messaggio di e contiene l'URL completo: non propagarlo
        host = urlparse(url).hostname or "?"
        raise SourceError(f"Errore di rete verso {host} ({type(e).__name__})") from None
