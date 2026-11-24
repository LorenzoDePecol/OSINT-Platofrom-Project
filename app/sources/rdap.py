"""Fonte "registrazione del dominio": RDAP (il successore del WHOIS) e rete degli IP.

Passiva e senza chiave: `rdap.org` inoltra la richiesta al registro giusto (il registro del TLD per i domini, il
registro regionale per gli IP). Si ricavano registrar, date di registrazione e scadenza, blocchi di trasferimento,
e per gli IP il nome della rete e il blocco assegnato (cioe' chi ospita l'azienda).
Dati personali: i campi del titolare (spesso oscurati dal GDPR) NON vengono letti ne' salvati.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Callable
from datetime import UTC, datetime

from . import http
from .base import Person, SourceError, Target
from .typosquat import lookup

RDAP = "https://rdap.org/"
EXPIRY_WARN_DAYS = 30
TRANSFER_LOCKS = {"client transfer prohibited", "server transfer prohibited"}


def _date(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value).astimezone(UTC)
    except (ValueError, AttributeError):
        return None


def parse_domain(data: dict) -> dict:
    events = {e.get("eventAction"): _date(e.get("eventDate", "")) for e in data.get("events", [])}
    registrar = ""
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = str(item[3])
    return {"registered": events.get("registration"), "expires": events.get("expiration"),
            "registrar": registrar, "status": [str(s).lower() for s in data.get("status", [])],
            "nameservers": sorted(str(n.get("ldhName", "")).lower() for n in data.get("nameservers", []))}


def parse_network(data: dict) -> dict:
    cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in data.get("cidr0_cidrs", [])]
    return {"name": data.get("name", ""), "country": data.get("country", ""), "cidrs": cidrs,
            "range": f"{data.get('startAddress', '')} - {data.get('endAddress', '')}"}


class RdapSource:
    name = "rdap"
    label = "Registrazione del dominio e rete di hosting (RDAP)"

    def __init__(self, get: Callable = http.get, resolver: Callable[[str, str], list[str] | None] = lookup,
                 now: Callable[[], datetime] = lambda: datetime.now(UTC)):
        self._get, self._lookup, self._now = get, resolver, now

    def _json(self, path: str) -> dict | None:
        resp = self._get(RDAP + path)
        if resp.status_code == 404:
            return None
        if resp.status_code == 429:
            raise SourceError("RDAP: troppe richieste (HTTP 429), riprova piu' tardi")
        if resp.status_code >= 400:
            raise SourceError(f"RDAP ha risposto HTTP {resp.status_code}")
        try:
            return resp.json()
        except ValueError:
            raise SourceError("Risposta non valida da RDAP") from None

    def search(self, target: Target) -> list[Person]:
        target.progress("registro del dominio")
        data = self._json(f"domain/{target.domain}")
        if data is None:
            target.add_finding("domain_reg", "Registrazione non disponibile via RDAP",
                               "Il registro del TLD non pubblica RDAP o il dominio non e' registrato.", "info")
        else:
            self._domain_findings(target, parse_domain(data))
        target.check_cancel()
        target.progress("rete di hosting")
        ips = [ip for ip in (self._lookup(target.domain, "A") or []) if _is_public(ip)][:3]
        nets: dict[str, dict] = {}
        for ip in ips:
            net = self._json(f"ip/{ip}")
            if net:
                info = parse_network(net)
                nets.setdefault(info["name"] or ip, {**info, "ips": []})["ips"].append(ip)
        for name, info in nets.items():
            target.add_finding("network", f"Rete di hosting: {name}",
                               f"{', '.join(info['ips'])} nel blocco {info['range']}"
                               + (f" ({', '.join(info['cidrs'])})" if info["cidrs"] else "")
                               + (f", paese {info['country']}" if info["country"] else "") + ".",
                               "info", **info)
        return []

    def _domain_findings(self, target: Target, d: dict) -> None:
        now = self._now()
        fmt = lambda x: x.strftime("%Y-%m-%d") if x else "n/d"
        target.add_finding("domain_reg", f"Registrar: {d['registrar'] or 'non indicato'}",
                           f"Registrato il {fmt(d['registered'])}, scade il {fmt(d['expires'])}. "
                           f"Name server: {', '.join(d['nameservers']) or 'n/d'}.", "info",
                           **{k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in d.items()})
        if d["expires"]:
            days = (d["expires"] - now).days
            if days < 0:
                target.add_finding("domain_reg", "Dominio scaduto", f"Scaduto da {-days} giorni: puo' essere "
                                   "registrato da altri (furto del dominio, phishing).", "high")
            elif days <= EXPIRY_WARN_DAYS:
                target.add_finding("domain_reg", f"Dominio in scadenza tra {days} giorni",
                                   "Attivare il rinnovo automatico.", "medium")
        if d["status"] and not TRANSFER_LOCKS & set(d["status"]):
            target.add_finding("domain_reg", "Nessun blocco di trasferimento del dominio",
                               "Il registro non mostra clientTransferProhibited: chiedere al registrar il "
                               "blocco, riduce il rischio di furto del dominio.", "low", status=d["status"])


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False
