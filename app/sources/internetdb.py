"""Fonte "servizi esposti": porte e vulnerabilita' note degli IP dell'azienda, da Shodan InternetDB.

Passiva: Shodan ha gia' scansionato Internet, noi leggiamo il suo archivio (`internetdb.shodan.io/{ip}`, senza
chiave; l'uso gratuito e' per scopi non commerciali) e **non contattiamo mai i server dell'azienda**.
Gli IP vengono dal DNS pubblico: dominio, www, i server di posta (MX) e qualche nome comune (mail, vpn...).
Gli indirizzi privati e quelli non pubblici vengono scartati. Le CVE di InternetDB sono *potenziali*: si
deducono dal banner del servizio e vanno verificate. Limite: OSINT_INTERNETDB_MAX_IPS (default 15).
"""
from __future__ import annotations

import ipaddress
import os
import time
from collections.abc import Callable

from . import http
from .base import Person, SourceError, Target
from .typosquat import lookup

API = "https://internetdb.shodan.io/"
COMMON_NAMES = ("", "www.", "mail.", "vpn.", "remote.", "webmail.", "portal.")
# porta -> (servizio, gravita' se esposta a Internet)
RISKY_PORTS = {
    21: ("FTP", "medium"), 23: ("Telnet", "high"), 25: ("SMTP", "info"), 135: ("RPC Windows", "high"),
    139: ("NetBIOS", "high"), 445: ("SMB", "high"), 1433: ("SQL Server", "high"), 1521: ("Oracle DB", "high"),
    3306: ("MySQL", "high"), 3389: ("Desktop remoto (RDP)", "high"), 5432: ("PostgreSQL", "high"),
    5900: ("VNC", "high"), 6379: ("Redis", "high"), 9200: ("Elasticsearch", "high"), 11211: ("Memcached", "high"),
    27017: ("MongoDB", "high"), 22: ("SSH", "low"), 8080: ("HTTP alternativo", "info"),
    8443: ("HTTPS alternativo", "info"),
}
_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


# porte che Cloudflare tiene aperte su tutti i suoi IP: chi le vede sta guardando Cloudflare, non l'azienda
CLOUDFLARE_PORTS = {2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8880}
THIRD_PARTY_NAMES = ("google.com", "googlemail.com", ".goog", "googleusercontent.com", "cloudflare",
                     "amazonaws.com", "cloudfront.net", "azure", "outlook.com", "akamai", "fastly", "office365")


def third_party(info: dict) -> str:
    """Nome del fornitore se l'IP e' infrastruttura condivisa (CDN, posta di grandi provider), altrimenti ''."""
    names = " ".join(info.get("hostnames") or []).lower()
    tags = {t.lower() for t in info.get("tags") or []}
    ports = {p for p in info.get("ports") or [] if isinstance(p, int)}
    if CLOUDFLARE_PORTS <= ports or "cloudflare" in names:
        return "Cloudflare"
    if any(n in names for n in ("google.com", "googlemail.com", ".goog", "googleusercontent.com")):
        return "Google"
    if "outlook.com" in names or "office365" in names:
        return "Microsoft"
    if "cdn" in tags or any(n in names for n in THIRD_PARTY_NAMES):
        return "CDN o cloud provider"
    return ""


def public_ips(addresses: list[str]) -> list[str]:
    out = []
    for a in addresses:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if ip.is_global and ip.version == 4:
            out.append(str(ip))
    return list(dict.fromkeys(out))


def port_findings(ports: list[int]) -> tuple[str, list[str]]:
    """(gravita' massima, descrizioni delle porte rischiose)."""
    worst, notes = "info", []
    for p in sorted(ports):
        svc, sev = RISKY_PORTS.get(p, ("", "info"))
        if sev in ("high", "medium"):
            notes.append(f"{p} ({svc})")
        if _RANK[sev] < _RANK[worst]:
            worst = sev
    return worst, notes


class InternetDbSource:
    name = "internetdb"
    label = "Servizi esposti e vulnerabilita' note (Shodan InternetDB)"

    def __init__(self, get: Callable = http.get, resolver: Callable[[str, str], list[str] | None] = lookup,
                 sleep: Callable[[float], None] = time.sleep):
        self._get, self._lookup, self._sleep = get, resolver, sleep

    def _addresses(self, domain: str) -> list[str]:
        hosts = [n + domain for n in COMMON_NAMES]
        hosts += self._lookup(domain, "MX") or []
        out: list[str] = []
        for h in hosts:
            out += self._lookup(h, "A") or []
        return public_ips(out)

    def _info(self, ip: str) -> dict | None:
        resp = self._get(API + ip)
        if resp.status_code == 404:
            return None  # IP mai visto da Shodan
        if resp.status_code == 429:
            raise SourceError("InternetDB: troppe richieste (HTTP 429), riprova piu' tardi")
        if resp.status_code >= 400:
            raise SourceError(f"InternetDB ha risposto HTTP {resp.status_code}")
        try:
            return resp.json()
        except ValueError:
            raise SourceError("Risposta non valida da InternetDB") from None

    def search(self, target: Target) -> list[Person]:
        ips = self._addresses(target.domain)[:int(os.environ.get("OSINT_INTERNETDB_MAX_IPS", "15"))]
        if not ips:
            target.add_finding("open_service", "Nessun indirizzo IP pubblico trovato per il dominio", "", "info")
            return []
        seen = 0
        shared: dict[str, list[str]] = {}
        for i, ip in enumerate(ips):
            target.check_cancel()
            target.progress(f"IP {i + 1}/{len(ips)}")
            if i:
                self._sleep(0.3)
            info = self._info(ip)
            if not info:
                continue
            seen += 1
            provider = third_party(info)
            if provider:  # porte e CVE di un CDN o di Gmail non descrivono l'azienda
                shared.setdefault(provider, []).append(ip)
                continue
            ports = [p for p in info.get("ports", []) if isinstance(p, int)]
            worst, notes = port_findings(ports)
            names = ", ".join((info.get("hostnames") or [])[:3])
            detail = f"Porte aperte: {', '.join(map(str, sorted(ports))) or 'nessuna'}."
            if notes:
                detail += f" Da non esporre a Internet: {', '.join(notes)}."
            if names:
                detail += f" Nomi: {names}."
            target.add_finding("open_service", f"{ip}: {len(ports)} porte esposte", detail, worst,
                               ip=ip, ports=ports, tags=info.get("tags", []), cpes=info.get("cpes", []))
            vulns = [v for v in info.get("vulns", []) if isinstance(v, str)]
            if vulns:
                target.add_finding("vuln", f"{ip}: {len(vulns)} vulnerabilita' note (potenziali)",
                                   "CVE dedotte dal banner dei servizi: " + ", ".join(sorted(vulns)[:10])
                                   + ". Vanno verificate: il banner puo' essere vecchio o mascherato.",
                                   "medium", ip=ip, cves=sorted(vulns))
        for provider, addrs in shared.items():
            target.add_finding("open_service", f"{len(addrs)} indirizzi di {provider} (infrastruttura condivisa)",
                               f"{', '.join(addrs)}: sono server del fornitore (CDN o posta), usati da molti "
                               "clienti. Le loro porte aperte non sono servizi dell'azienda e non vengono valutate.",
                               "info", ips=addrs, provider=provider)
        target.progress(f"{seen} IP noti a Shodan su {len(ips)}")
        return []
