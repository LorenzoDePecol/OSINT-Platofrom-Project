"""Fonte "sicurezza del sito": header di sicurezza, reindirizzamento a HTTPS, flag dei cookie, security.txt.

ATTIVA ma leggera: 3 richieste GET (home in HTTPS, home in HTTP, /.well-known/security.txt), le stesse che
farebbe un browser. Nessun tentativo di sfruttare nulla.
Gravita': HSTS e reindirizzamento a HTTPS mancanti = media; gli altri header = bassa.
"""
from __future__ import annotations

from collections.abc import Callable
from urllib.parse import urlparse

from . import http
from .base import Person, SourceError, Target

# header -> (descrizione, gravita' se manca)
HEADERS = {
    "strict-transport-security": ("HSTS (forza HTTPS)", "medium"),
    "content-security-policy": ("Content-Security-Policy (limita script esterni)", "low"),
    "x-content-type-options": ("X-Content-Type-Options", "low"),
    "referrer-policy": ("Referrer-Policy", "low"),
}


def missing_headers(headers: dict) -> list[tuple[str, str]]:
    h = {k.lower(): v for k, v in headers.items()}
    out = [(desc, sev) for key, (desc, sev) in HEADERS.items() if key not in h]
    csp = h.get("content-security-policy", "")
    if "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
        out.append(("X-Frame-Options / frame-ancestors (anti-clickjacking)", "low"))
    return out


def cookie_problems(set_cookies: list[str]) -> list[str]:
    out = []
    for raw in set_cookies:
        low = raw.lower()
        name = raw.split("=", 1)[0].strip()[:40]
        missing = [f for f in ("secure", "httponly", "samesite") if f not in low]
        if missing:
            out.append(f"{name}: senza {', '.join(missing)}")
    return out


def _set_cookies(resp) -> list[str]:
    raw = getattr(getattr(resp, "raw", None), "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return raw.getlist("Set-Cookie")
    value = resp.headers.get("Set-Cookie")
    return [value] if value else []


class WebHygieneSource:
    name = "webhygiene"
    label = "Sicurezza del sito: header, HTTPS, cookie, security.txt"

    def __init__(self, get: Callable = http.get):
        self._get = get

    def search(self, target: Target) -> list[Person]:
        base = (target.website or f"https://{target.domain}").rstrip("/")
        host = urlparse(base).hostname or target.domain
        target.progress("home in HTTPS")
        resp = self._get(f"https://{host}/")
        if resp.status_code >= 500:
            raise SourceError(f"Il sito ha risposto HTTP {resp.status_code}")
        missing = missing_headers(dict(resp.headers))
        if missing:
            worst = "medium" if any(s == "medium" for _, s in missing) else "low"
            target.add_finding("web_header", f"{len(missing)} header di sicurezza mancanti",
                               "Mancano: " + "; ".join(d for d, _ in missing) + ".", worst,
                               url=f"https://{host}/", missing=[d for d, _ in missing])
        cookies = cookie_problems(_set_cookies(resp))
        if cookies:
            target.add_finding("web_header", f"{len(cookies)} cookie senza flag di sicurezza",
                               "; ".join(cookies[:5]) + ".", "low", cookies=cookies)
        target.check_cancel()
        target.progress("reindirizzamento HTTP -> HTTPS")
        try:
            plain = self._get(f"http://{host}/")
            if not str(plain.url).startswith("https://"):
                target.add_finding("web_header", "Il sito risponde anche in HTTP senza reindirizzare a HTTPS",
                                   "Un attaccante sulla rete puo' leggere o modificare il traffico.", "medium",
                                   url=f"http://{host}/")
        except SourceError:
            pass  # porta 80 chiusa: va bene
        target.check_cancel()
        target.progress("security.txt")
        sec = self._get(f"https://{host}/.well-known/security.txt")
        has = sec.status_code == 200 and "contact:" in sec.text.lower()
        if has:
            target.add_finding("security_txt", "security.txt presente",
                               "I ricercatori sanno a chi segnalare una vulnerabilita'.", "info",
                               url=f"https://{host}/.well-known/security.txt")
        else:
            target.add_finding("security_txt", "security.txt assente",
                               "Nessun contatto pubblico per segnalare vulnerabilita' (RFC 9116).", "low")
        return []
