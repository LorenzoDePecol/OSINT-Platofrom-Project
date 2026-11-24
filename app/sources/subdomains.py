"""Fonte "sottodomini": nomi trovati nei log pubblici dei certificati e nel DNS passivo, anche in modo ricorsivo.

Ogni certificato HTTPS emesso finisce in log pubblici: i nomi che contiene rivelano la superficie esposta
(VPN, webmail, single sign-on, ambienti di test, pannelli di amministrazione). Passiva: si interrogano fonti
pubbliche gratuite e il DNS pubblico, mai i server dell'azienda.
- Fonti: crt.sh e Cert Spotter (log dei certificati, con i sottodomini di qualsiasi profondita') e HackerTarget
  (DNS passivo, 50 richieste al giorno per IP, solo sul dominio principale). Se una fonte fallisce si va avanti
  con le altre; la fonte fallisce solo se non risponde nessuna.
- Ricorsione: ogni sottodominio attivo (prima i sensibili) viene a sua volta interrogato come radice
  (`%.vpn.acme.it`), per far emergere i livelli piu' profondi e oltre i limiti di risultati delle fonti.
  OSINT_SUBDOMAINS_DEPTH livelli (default 2, 0 = spenta), al massimo OSINT_SUBDOMAINS_RECURSE_MAX interrogazioni
  (default 10) con 1 s di pausa; solo crt.sh e Cert Spotter (HackerTarget ha una quota giornaliera).
- I sottodomini vengono verificati via DNS (A/AAAA/CNAME): "attivo" = risolve ancora oggi.
- Sono evidenziati solo quelli sensibili (parole chiave nel nome) piu' un riepilogo con l'elenco completo
  (nei dati dell'export JSON), per non riempire la pagina con centinaia di righe.
- Indirizzi email del dominio presenti nei certificati (es. certificati S/MIME) diventano persone solo se il nome
  e' ricavabile dall'indirizzo (mario.rossi@).
Limiti: OSINT_SUBDOMAINS_RESOLVE sottodomini verificati via DNS (default 200), OSINT_SUBDOMAINS_CT_PAGES pagine
di Cert Spotter (default 3), timeout 60 s su crt.sh con un solo nuovo tentativo (servizio spesso lento).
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
CERTSPOTTER = "https://api.certspotter.com/v1/issuances"
HACKERTARGET = "https://api.hackertarget.com/hostsearch/"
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
_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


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


def _clean_names(values, scope: str) -> list[str]:
    """Nomi validi e distinti che stanno sotto `scope` (non `scope` stesso), senza '*.'."""
    out = set()
    for v in values:
        v = str(v).strip().lower().removeprefix("*.")
        if v.endswith("." + scope) and _HOST.match(v):
            out.add(v)
    return sorted(out)


def parse_certspotter(text: str, scope: str) -> tuple[list[str], str | None]:
    """(nomi, id dell'ultima emissione per la pagina successiva) dalla risposta JSON di Cert Spotter."""
    try:
        rows = json.loads(text) if text.strip() else []
    except ValueError:
        raise SourceError("Risposta non valida da Cert Spotter") from None
    rows = rows if isinstance(rows, list) else []
    names = [n for r in rows if isinstance(r, dict) for n in r.get("dns_names") or []]
    last = rows[-1].get("id") if rows and isinstance(rows[-1], dict) else None
    return _clean_names(names, scope), (str(last) if last else None)


def parse_hackertarget(text: str, scope: str) -> list[str]:
    """Nomi dalla risposta `host,ip` per riga di HackerTarget; gli errori sono testo libero."""
    low = text.strip().lower()
    if low.startswith("error") or "api count exceeded" in low:
        raise SourceError("HackerTarget: quota giornaliera esaurita o richiesta rifiutata")
    return _clean_names((line.partition(",")[0] for line in text.splitlines()), scope)


def depth_below(name: str, domain: str) -> int:
    """Numero di etichette sotto il dominio: 'a.b.acme.it' -> 2."""
    return name[: -len(domain) - 1].count(".") + 1


def sensitivity(name: str, domain: str) -> tuple[str, str] | None:
    """(categoria, gravita') se un'etichetta del sottodominio e' una parola chiave sensibile."""
    labels = _LABEL_SPLIT.split(name[: -len(domain) - 1])
    for label in labels:
        if label in SENSITIVE:
            return SENSITIVE[label]
    return None


class SubdomainsSource:
    name = "subdomains"
    label = "Sottodomini da certificati e DNS passivo (crt.sh, Cert Spotter, HackerTarget), anche ricorsivi"

    def __init__(self, get: Callable = http.get, resolver: Callable[[str, str], list[str] | None] = lookup,
                 sleep: Callable[[float], None] = time.sleep):
        self._get, self._lookup, self._sleep = get, resolver, sleep

    # ---- fonti ----------------------------------------------------------------------------------
    def _crtsh(self, scope: str) -> str:
        for attempt in (1, 2):
            try:
                resp = self._get(CRT_SH, params={"q": f"%.{scope}", "output": "json"}, timeout=60)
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

    def _from_crtsh(self, scope: str) -> tuple[list[str], list[str]]:
        return parse_crtsh(self._crtsh(scope), scope)

    def _from_certspotter(self, scope: str) -> list[str]:
        names: set[str] = set()
        after = None
        for _ in range(int(os.environ.get("OSINT_SUBDOMAINS_CT_PAGES", "3"))):
            params = {"domain": scope, "include_subdomains": "true", "expand": "dns_names"}
            if after:
                params["after"] = after
            resp = self._get(CERTSPOTTER, params=params, timeout=30)
            if resp.status_code == 429:
                raise SourceError("Cert Spotter: limite di richieste raggiunto (HTTP 429)")
            if resp.status_code >= 400:
                raise SourceError(f"Cert Spotter ha risposto HTTP {resp.status_code}")
            page, after = parse_certspotter(resp.text, scope)
            names.update(page)
            if not page or not after:
                break
        return sorted(names)

    def _from_hackertarget(self, scope: str) -> list[str]:
        resp = self._get(HACKERTARGET, params={"q": scope}, timeout=30)
        if resp.status_code == 429:
            raise SourceError("HackerTarget: troppe richieste (HTTP 429)")
        if resp.status_code >= 400:
            raise SourceError(f"HackerTarget ha risposto HTTP {resp.status_code}")
        return parse_hackertarget(resp.text, scope)

    def _discover(self, scope: str, providers: tuple[str, ...], stats: dict,
                  errors: dict) -> tuple[set[str], list[str]]:
        """Nomi sotto `scope` da tutte le fonti indicate; l'errore di una fonte non ferma le altre."""
        calls = {"crt.sh": self._from_crtsh, "Cert Spotter": self._from_certspotter,
                 "HackerTarget": self._from_hackertarget}
        found: set[str] = set()
        emails: list[str] = []
        for prov in providers:
            try:
                res = calls[prov](scope)
            except SourceError as e:
                errors.setdefault(prov, str(e))
                continue
            names, extra = res if isinstance(res, tuple) else (res, [])
            found.update(names)
            emails += extra
            stats[prov] = stats.get(prov, 0) + len(names)
        return found, emails

    # ---- DNS ------------------------------------------------------------------------------------
    def _alive(self, name: str) -> bool:
        return bool(self._lookup(name, "A") or self._lookup(name, "AAAA") or self._lookup(name, "CNAME"))

    def _resolve(self, names: list[str], alive: dict[str, bool]) -> None:
        todo = [n for n in names if n not in alive]
        with ThreadPoolExecutor(max_workers=16) as pool:
            alive.update(zip(todo, pool.map(self._alive, todo), strict=True))

    # ---- ricorsione -----------------------------------------------------------------------------
    def _recurse(self, target: Target, names: set[str], alive: dict[str, bool], stats: dict, errors: dict) -> int:
        """Interroga i sottodomini attivi come radici; ritorna quanti nomi nuovi sono emersi."""
        d = target.domain
        max_depth = int(os.environ.get("OSINT_SUBDOMAINS_DEPTH", "2"))
        budget = int(os.environ.get("OSINT_SUBDOMAINS_RECURSE_MAX", "10"))
        queried: set[str] = set()
        before = len(names)
        silent = 0  # interrogazioni consecutive in cui nessuna fonte ha risposto
        for level in range(1, max_depth + 1):
            candidates = sorted((n for n in names if depth_below(n, d) == level and n not in queried
                                 and not n.startswith("www.")), key=lambda n: (sensitivity(n, d) is None, n))
            self._resolve(candidates[:budget * 3], alive)  # una radice morta sarebbe una query sprecata
            for parent in [n for n in candidates if alive.get(n)][:budget]:
                if budget <= 0 or silent >= 3:
                    return len(names) - before
                target.check_cancel()
                target.progress(f"ricorsione: {parent}")
                self._sleep(1)
                budget -= 1
                queried.add(parent)
                local_errors: dict = {}
                new, _ = self._discover(parent, ("crt.sh", "Cert Spotter"), stats, local_errors)
                silent = silent + 1 if len(local_errors) == 2 else 0
                names |= new
        return len(names) - before

    # ---- ricerca --------------------------------------------------------------------------------
    def search(self, target: Target) -> list[Person]:
        d = target.domain
        target.progress("log dei certificati e DNS passivo")
        stats: dict[str, int] = {}
        errors: dict[str, str] = {}
        found, emails_raw = self._discover(d, ("crt.sh", "Cert Spotter", "HackerTarget"), stats, errors)
        if len(errors) == 3:
            raise SourceError(next(iter(errors.values())))  # nessuna fonte ha risposto: il primo errore e' crt.sh
        names = set(found)
        first_level = len(names)
        alive: dict[str, bool] = {}
        recursed = 0
        if names and int(os.environ.get("OSINT_SUBDOMAINS_DEPTH", "2")) > 0:
            recursed = self._recurse(target, names, alive, stats, errors)
        limit = int(os.environ.get("OSINT_SUBDOMAINS_RESOLVE", "200"))
        # prima i sensibili: sono quelli per cui conta sapere se sono attivi
        ordered = sorted(names, key=lambda n: (sensitivity(n, d) is None, n))[:limit]
        target.check_cancel()
        target.progress(f"verifica DNS di {len(ordered)} sottodomini su {len(names)}")
        self._resolve(ordered, alive)
        for name in ordered:
            s = sensitivity(name, d)
            if not s:
                continue
            category, sev = s
            up = alive[name]
            target.add_finding("subdomain", name, f"{category.capitalize()}: "
                               + ("risponde ancora nel DNS." if up else "non risolve piu' (certificato vecchio)."),
                               sev if up else "info", url=f"https://{name}" if up else "", category=category, alive=up)
        n_alive = sum(alive[n] for n in ordered)
        note = f" La ricorsione ha trovato {recursed} nomi in piu'." if recursed else ""
        if errors:
            note += " Fonti non disponibili: " + "; ".join(errors.values()) + "."
        target.add_finding("subdomain", f"{len(names)} sottodomini trovati da fonti pubbliche",
                           f"{n_alive} attivi su {len(ordered)} verificati via DNS.{note} Contromisure: togliere "
                           "i nomi non piu' usati, non esporre ambienti di test e pannelli di amministrazione, "
                           "certificati jolly (*.dominio) per i servizi interni.", "info",
                           subdomains=sorted(names), alive=[n for n in ordered if alive[n]], by_source=stats,
                           first_level=first_level, recursion_new=recursed, unavailable=list(errors))
        people = []
        for email in sorted(set(emails_raw)):
            name = name_from_local_part(email.partition("@")[0])
            if name:
                people.append(Person(name[0], name[1], "", self.name, f"https://crt.sh/?q={email}", 0.4, email))
        target.progress(f"{len(names)} sottodomini, {n_alive} attivi")
        return people
