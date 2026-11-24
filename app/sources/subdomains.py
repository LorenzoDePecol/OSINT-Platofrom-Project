"""Fonte "sottodomini": nomi trovati nei log pubblici dei certificati (Certificate Transparency, via crt.sh).

Ogni certificato HTTPS emesso finisce in log pubblici: i nomi che contiene rivelano la superficie esposta
(VPN, webmail, single sign-on, ambienti di test, pannelli di amministrazione). Passiva: si interroga crt.sh
(gratuito, senza chiave) e il DNS pubblico, mai i server dell'azienda.
- I sottodomini vengono verificati via DNS (A/AAAA/CNAME): "attivo" = risolve ancora oggi.
- Sono evidenziati solo quelli sensibili (parole chiave nel nome) piu' un riepilogo con l'elenco completo
  (nei dati dell'export JSON), per non riempire la pagina con centinaia di righe.
- Indirizzi email del dominio presenti nei certificati (es. certificati S/MIME) diventano persone solo se il nome
  e' ricavabile dall'indirizzo (mario.rossi@).
Limiti: OSINT_SUBDOMAINS_RESOLVE sottodomini verificati via DNS (default 200), timeout 60 s su crt.sh con un
solo nuovo tentativo (il servizio e' spesso lento o in errore).
"""
from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from ..names import name_from_local_part
from . import http
from .base import Person, SourceError, Target
from .typosquat import lookup

CRT_SH = "https://crt.sh/"
# parola chiave -> (categoria, gravita' se attivo)
SENSITIVE = {
    "vpn": ("accesso remoto", "medium"), "remote": ("accesso remoto", "medium"), "citrix": ("accesso remoto", "medium"),
    "gateway": ("accesso remoto", "medium"), "rdweb": ("accesso remoto", "medium"), "rdp": ("accesso remoto", "medium"),
    "owa": ("webmail", "medium"), "webmail": ("webmail", "medium"), "exchange": ("webmail", "medium"),
    "sso": ("accesso unico (SSO)", "medium"), "adfs": ("accesso unico (SSO)", "medium"),
    "login": ("pagina di accesso", "medium"), "auth": ("pagina di accesso", "medium"),
    "portal": ("portale", "low"), "intranet": ("intranet", "medium"), "extranet": ("extranet", "medium"),
    "admin": ("amministrazione", "high"), "phpmyadmin": ("amministrazione database", "high"),
    "jenkins": ("strumento di sviluppo", "high"), "gitlab": ("strumento di sviluppo", "medium"),
    "git": ("strumento di sviluppo", "medium"), "jira": ("strumento di sviluppo", "low"),
    "confluence": ("wiki interna", "low"), "wiki": ("wiki interna", "low"),
    "grafana": ("monitoraggio", "high"), "kibana": ("monitoraggio", "high"),
    "dev": ("ambiente di sviluppo/test", "medium"), "test": ("ambiente di sviluppo/test", "medium"),
    "staging": ("ambiente di sviluppo/test", "medium"), "stage": ("ambiente di sviluppo/test", "medium"),
    "uat": ("ambiente di sviluppo/test", "medium"), "qa": ("ambiente di sviluppo/test", "medium"),
    "beta": ("ambiente di sviluppo/test", "low"), "demo": ("ambiente di sviluppo/test", "low"),
    "backup": ("backup", "high"), "ftp": ("trasferimento file", "medium"), "sftp": ("trasferimento file", "medium"),
    "db": ("database", "high"), "sql": ("database", "high"),
    "crm": ("gestionale", "low"), "erp": ("gestionale", "low"), "hr": ("risorse umane", "low"),
    "payroll": ("risorse umane", "medium"),
}
_LABEL_SPLIT = re.compile(r"[.\-_0-9]+")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def parse_crtsh(text: str, domain: str) -> tuple[list[str], list[str]]:
    """(sottodomini, email del dominio) dalla risposta JSON di crt.sh."""
    try:
        rows = json.loads(text) if text.strip() else []
    except ValueError:
        raise SourceError("Risposta non valida da crt.sh") from None
    names, emails = set(), set()
    for row in rows if isinstance(rows, list) else []:
        for value in str(row.get("name_value", "")).lower().split("\n"):
            value = value.strip().removeprefix("*.")
            if "@" in value:
                if _EMAIL.match(value) and value.rpartition("@")[2] == domain:
                    emails.add(value)
            elif value.endswith("." + domain) and " " not in value:
                names.add(value)
    return sorted(names), sorted(emails)


def sensitivity(name: str, domain: str) -> tuple[str, str] | None:
    """(categoria, gravita') se un'etichetta del sottodominio e' una parola chiave sensibile."""
    labels = _LABEL_SPLIT.split(name[: -len(domain) - 1])
    for label in labels:
        if label in SENSITIVE:
            return SENSITIVE[label]
    return None


class SubdomainsSource:
    name = "subdomains"
    label = "Sottodomini dai certificati pubblici (crt.sh)"

    def __init__(self, get: Callable = http.get, resolver: Callable[[str, str], list[str] | None] = lookup,
                 sleep: Callable[[float], None] = time.sleep):
        self._get, self._lookup, self._sleep = get, resolver, sleep

    def _crtsh(self, domain: str) -> str:
        for attempt in (1, 2):
            try:
                resp = self._get(CRT_SH, params={"q": f"%.{domain}", "output": "json"}, timeout=60)
            except SourceError:
                if attempt == 2:
                    raise
                self._sleep(5)
                continue
            if resp.status_code in (429, 502, 503, 504) and attempt == 1:
                self._sleep(5)
                continue
            if resp.status_code >= 400:
                raise SourceError(f"crt.sh ha risposto HTTP {resp.status_code}: riprova piu' tardi")
            return resp.text
        raise AssertionError("non raggiungibile")

    def _alive(self, name: str) -> bool:
        return bool(self._lookup(name, "A") or self._lookup(name, "AAAA") or self._lookup(name, "CNAME"))

    def search(self, target: Target) -> list[Person]:
        d = target.domain
        target.progress("log dei certificati (crt.sh)")
        names, emails = parse_crtsh(self._crtsh(d), d)
        limit = int(os.environ.get("OSINT_SUBDOMAINS_RESOLVE", "200"))
        # prima i sensibili: sono quelli per cui conta sapere se sono attivi
        ordered = sorted(names, key=lambda n: (sensitivity(n, d) is None, n))[:limit]
        target.check_cancel()
        target.progress(f"verifica DNS di {len(ordered)} sottodomini su {len(names)}")
        with ThreadPoolExecutor(max_workers=16) as pool:
            alive = dict(zip(ordered, pool.map(self._alive, ordered), strict=True))
        for name in ordered:
            s = sensitivity(name, d)
            if not s:
                continue
            category, sev = s
            up = alive[name]
            target.add_finding("subdomain", name, f"{category.capitalize()}: "
                               + ("risponde ancora nel DNS." if up else "non risolve piu' (certificato vecchio)."),
                               sev if up else "info", url=f"https://{name}" if up else "", category=category, alive=up)
        n_alive = sum(alive.values())
        target.add_finding("subdomain", f"{len(names)} sottodomini nei certificati pubblici",
                           f"{n_alive} attivi su {len(ordered)} verificati via DNS. Contromisure: togliere i nomi non "
                           "piu' usati, non esporre ambienti di test e pannelli di amministrazione, certificati "
                           "jolly (*.dominio) per i servizi interni.", "info",
                           subdomains=names, alive=[n for n, up in alive.items() if up])
        people = []
        for email in emails:
            name = name_from_local_part(email.partition("@")[0])
            if name:
                people.append(Person(name[0], name[1], "", self.name, f"https://crt.sh/?q={email}", 0.4, email))
        target.progress(f"{len(names)} sottodomini, {n_alive} attivi")
        return people
