"""Fonte "domini simili" (typosquatting): domini registrati che assomigliano a quello dell'azienda.

Lato difensivo puro (CTI): un dominio simile registrato da altri, soprattutto se riceve posta (MX), e' il
mezzo tipico per email di phishing e false pagine di accesso. Le varianti si generano in locale (nessuna API),
poi si verificano con il DNS pubblico:
1. NS: se il nome non esiste (NXDOMAIN) la variante non e' registrata e ci si ferma (una sola interrogazione);
2. per le varianti registrate: A e MX.
Gravita': MX -> alta (puo' ricevere e inviare email), A -> media (sito attivo), solo NS -> bassa (registrato,
parcheggiato). Se la variante usa gli stessi MX o NS dell'azienda, e' probabilmente una registrazione difensiva
dell'azienda stessa -> info.

Limiti: OSINT_TYPOSQUAT_MAX varianti (default 400), OSINT_TYPOSQUAT_WORKERS interrogazioni in parallelo
(default 16). Solo caratteri ASCII: gli omoglifi Unicode (IDN, punycode) non sono generati.
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver

from .base import Person, SourceError, Target

TIMEOUT = 4.0
# suffissi a due livelli piu' comuni: per "acme.co.uk" l'etichetta e' "acme"
TWO_LEVEL = ("co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "com.br", "co.jp", "co.nz", "co.za",
             "com.mx", "com.ar", "com.tr", "com.cn", "co.in", "com.sg")
OTHER_TLDS = ("com", "net", "org", "it", "eu", "info", "biz", "co", "io", "online", "shop", "site", "app")
WORDS = ("login", "secure", "support", "mail", "portal", "hr", "online", "account", "verify")
KEYBOARD = {  # tasti vicini sulla tastiera QWERTY (vale anche per quella italiana, per le lettere)
    "q": "wa", "w": "qeas", "e": "wrds", "r": "etdf", "t": "ryfg", "y": "tugh", "u": "yihj", "i": "uojk",
    "o": "ipkl", "p": "ol", "a": "qwsz", "s": "awedxz", "d": "serfcx", "f": "drtgvc", "g": "ftyhbv",
    "h": "gyujnb", "j": "huikmn", "k": "jiolm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb",
    "b": "vghn", "n": "bhjm", "m": "njk", "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t",
    "6": "57y", "7": "68u", "8": "79i", "9": "80o", "0": "9p",
}
HOMOGLYPHS = (("o", "0"), ("0", "o"), ("l", "1"), ("l", "i"), ("i", "l"), ("i", "1"), ("1", "l"), ("m", "rn"),
              ("rn", "m"), ("w", "vv"), ("vv", "w"), ("e", "3"), ("a", "4"), ("s", "5"), ("g", "q"),
              ("q", "g"), ("d", "cl"), ("cl", "d"), ("b", "6"), ("u", "v"), ("v", "u"))
# MX di parcheggio o di inoltro dei registrar: dominio in vendita che accetta posta, non infrastruttura di phishing
PARKING_MX = ("above.com", "sedoparking.com", "parkingcrew.net", "bodis.com", "registrar-servers.com",
              "dan.com", "afternic.com", "parklogic.com", "namebrightmail.com", "hugedomains.com", "parking")
TECHNIQUES = {"omission": "lettera mancante", "repetition": "lettera ripetuta", "transposition": "lettere scambiate",
              "replacement": "tasto vicino", "insertion": "tasto vicino in piu'", "homoglyph": "carattere simile",
              "hyphenation": "trattino", "tld": "altro dominio di primo livello", "addition": "parola aggiunta"}


def split_domain(domain: str) -> tuple[str, str]:
    """'acme.co.uk' -> ('acme', 'co.uk'); 'shop.acme.it' -> ('shop.acme', 'it')."""
    domain = domain.lower().strip(".")
    for suffix in TWO_LEVEL:
        if domain.endswith("." + suffix):
            return domain[: -len(suffix) - 1], suffix
    label, _, tld = domain.rpartition(".")
    return label, tld


def _valid(label: str) -> bool:
    return (0 < len(label) <= 63 and not label.startswith("-") and not label.endswith("-")
            and all(ch.isalnum() and ch.isascii() or ch == "-" for ch in label))


def variants(domain: str) -> dict[str, str]:
    """Varianti -> tecnica. Ordine: dalle tecniche piu' usate negli attacchi reali."""
    label, tld = split_domain(domain)
    base = label.rsplit(".", 1)[-1]  # "shop.acme.it": chi attacca registra varianti di "acme.it", non del sottodominio
    out: dict[str, str] = {}

    def add(new_base: str, technique: str, new_tld: str = tld) -> None:
        if new_base != base and _valid(new_base):
            out.setdefault(f"{new_base}.{new_tld}", technique)

    for a, b in HOMOGLYPHS:
        start = base.find(a)
        while start != -1:
            add(base[:start] + b + base[start + len(a):], "homoglyph")
            start = base.find(a, start + 1)
    for i in range(len(base)):
        add(base[:i] + base[i + 1:], "omission")
        add(base[:i] + base[i] + base[i:], "repetition")
        if i < len(base) - 1:
            add(base[:i] + base[i + 1] + base[i] + base[i + 2:], "transposition")
        for k in KEYBOARD.get(base[i], ""):
            add(base[:i] + k + base[i + 1:], "replacement")
            add(base[:i] + k + base[i:], "insertion")
        if 0 < i:
            add(base[:i] + "-" + base[i:], "hyphenation")
    for t in OTHER_TLDS:
        if t != tld:
            out.setdefault(f"{base}.{t}", "tld")
    for w in WORDS:
        add(f"{base}-{w}", "addition")
        add(f"{w}-{base}", "addition")
    out.pop(f"{base}.{tld}", None)
    return out


def real_mx(mx: list[str]) -> list[str]:
    """Solo i server di posta veri: niente MX nullo (RFC 7505, "." = non accetto posta) ne' valori non validi."""
    hosts = (h.strip(".") for h in mx)
    return [h for h in hosts if "." in h and re.fullmatch(r"[a-z0-9.-]+", h)]


def provider_default_mx(host: str, domain: str) -> bool:
    """MX "mx.<dominio>" o "mail.<dominio>": casella predefinita creata dal provider con il dominio."""
    return host in (f"mx.{domain}", f"mail.{domain}", f"mx1.{domain}", f"mx2.{domain}")


def parked(mx: list[str]) -> bool:
    return bool(mx) and all(any(p in h for p in PARKING_MX) for h in mx)


def lookup(name: str, rtype: str) -> list[str] | None:
    """Record come testo; [] se il nome esiste ma non ha quel record; None se il nome non esiste (NXDOMAIN)."""
    try:
        answer = dns.resolver.resolve(name, rtype, lifetime=TIMEOUT)
    except dns.resolver.NXDOMAIN:
        return None
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout, dns.name.EmptyLabel):
        return []
    if rtype == "MX":
        return [str(r.exchange).rstrip(".").lower() for r in answer]
    return [r.to_text().rstrip(".").lower() for r in answer]


class TyposquatSource:
    name = "typosquat"
    label = "Domini simili registrati (typosquatting, rischio phishing)"

    def __init__(self, resolver: Callable[[str, str], list[str] | None] = lookup):
        self._lookup = resolver

    def _check(self, name: str) -> dict | None:
        ns = self._lookup(name, "NS")
        if ns is None:
            return None  # non registrato
        a = self._lookup(name, "A") or []
        mx = real_mx(self._lookup(name, "MX") or [])
        if not (ns or a or mx):
            return None
        return {"ns": ns, "a": a, "mx": mx}

    def search(self, target: Target) -> list[Person]:
        limit = int(os.environ.get("OSINT_TYPOSQUAT_MAX", "400"))
        workers = max(1, int(os.environ.get("OSINT_TYPOSQUAT_WORKERS", "16")))
        candidates = list(variants(target.domain).items())[:limit]
        if not candidates:
            raise SourceError("Nessuna variante generabile per questo dominio")
        own = self._check(target.domain) or {"ns": [], "a": [], "mx": []}
        target.progress(f"controllo di {len(candidates)} varianti")
        registered: list[tuple[str, str, dict]] = []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [(name, tech, pool.submit(self._check, name)) for name, tech in candidates]
            for i, (name, tech, fut) in enumerate(futures, 1):
                if i % 50 == 0:
                    target.check_cancel()
                    target.progress(f"varianti controllate: {i}/{len(candidates)}")
                info = fut.result()
                if info:
                    registered.append((name, tech, info))
        # varianti con gli stessi name server: registrate insieme dallo stesso soggetto (tipico di chi protegge
        # il proprio marchio registrando in blocco .net/.org/.info presso il proprio provider)
        by_ns: dict[frozenset, int] = {}
        for _, _, info in registered:
            if info["ns"]:
                by_ns[frozenset(info["ns"])] = by_ns.get(frozenset(info["ns"]), 0) + 1
        for name, tech, info in registered:
            shared = set(info["mx"]) & set(own["mx"]) or set(info["ns"]) & set(own["ns"])
            bulk = by_ns.get(frozenset(info["ns"]), 0) >= 2
            default_mail = bool(info["mx"]) and all(provider_default_mx(h, name) for h in info["mx"])
            if shared:
                sev, why = "info", "stessi server dell'azienda: probabilmente una registrazione difensiva"
            elif bulk:
                sev, why = "low", ("registrato insieme ad altre varianti presso lo stesso provider (stessi name "
                                   "server): probabile registrazione difensiva in blocco. Da verificare con "
                                   "l'azienda (whois/RDAP)")
            elif info["mx"] and parked(info["mx"]):
                sev, why = "medium", ("parcheggiato con inoltro email del registrar: puo' raccogliere email inviate "
                                      "per errore, ed essere acquistato da chiunque")
            elif default_mail:
                sev, why = "medium", ("posta predefinita del provider di hosting (mx." + name + "): puo' ricevere "
                                      "email, ma non c'e' un servizio configurato apposta")
            elif info["mx"]:
                sev, why = "high", "posta configurata su un servizio dedicato: puo' ricevere e inviare email (phishing)"
            elif info["a"]:
                sev, why = "medium", "sito attivo"
            else:
                sev, why = "low", "registrato ma senza sito ne' posta (parcheggiato)"
            detail = f"Tecnica: {TECHNIQUES[tech]}. {why.capitalize()}." + (
                f" MX: {', '.join(info['mx'][:3])}." if info["mx"] else "") + (
                f" IP: {', '.join(info['a'][:3])}." if info["a"] else "")
            target.add_finding("typosquat", name, detail, sev, technique=tech, **info)
        target.add_finding("typosquat", f"{len(registered)} domini simili registrati su {len(candidates)} varianti",
                           "Varianti generate in locale e verificate via DNS. Contromisure: registrare le varianti "
                           "piu' pericolose, monitorarle, formare il personale a controllare il mittente.",
                           "info", checked=len(candidates), registered=len(registered))
        target.progress(f"{len(registered)} registrati su {len(candidates)}")
        return []
