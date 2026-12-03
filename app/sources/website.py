"""Fonte "sito aziendale": pagine Team / Chi siamo / Contatti del sito indicato nel profilo.

Cosa estrae, in ordine di affidabilita':
1. dati strutturati schema.org `Person` (JSON-LD e microdata): nome, ruolo, email;
2. link `mailto:` del dominio aziendale col nome nel testo del link;
3. coppie "Nome Cognome" + riga successiva con un ruolo ("CTO", "Responsabile vendite", ...),
   oppure "Nome Cognome - Ruolo" sulla stessa riga.
Gli indirizzi senza nome ma con separatore (`mario.rossi@`) danno una persona a bassa confidenza.

Regole: si rispetta `robots.txt`, si visitano solo pagine dello stesso sito (al massimo OSINT_WEBSITE_MAX_PAGES,
default 8) con una pausa di OSINT_WEBSITE_DELAY secondi (default 1) tra le richieste.
"""
from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable, Iterator
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

from bs4 import BeautifulSoup

from .. import ner, sitefacts
from ..engines import USER_AGENT
from ..names import (
    known_first_name,
    looks_like_name,
    looks_like_role,
    name_from_local_part,
    person_key,
)
from ..roles import is_student
from . import http
from .base import Person, SourceError, Target

KEYWORDS = ("team", "chi-siamo", "chisiamo", "chi_siamo", "about", "persone", "people", "staff", "management",
            "leadership", "organigramma", "contatti", "contact", "azienda", "company", "who-we-are",
            "board", "governance", "founders", "soci", "squadra", "struttura", "direzione")
# "dicono di noi" non c'e' di proposito: testimonianze di clienti e studenti, non personale
# pagine da non visitare: allegati, feed, archivi per tag/categoria di WordPress (spesso solo commenti spam)
SKIP_PATH = re.compile(r"(?i)/(attachment|feed|tag|category|wp-json|wp-content|xmlrpc\.php)(/|$)|[?&]attachment_id=")
# sezioni commenti e risposte: lo spam li riempie di "nomi" inventati
COMMENT_AREAS = '[id*="comment"], [class*="comment"], #respond, [class*="reply"], [id*="disqus"]'


def keyword_hits(text: str) -> int:
    """Parole chiave presenti come parole intere: "soci" in /chi-siamo/soci/, non in /social-media/."""
    norm = "-" + "-".join(re.findall(r"[a-z]+", text.lower())) + "-"  # anche /team2/ -> team
    # chi-siamo e chi_siamo sono la stessa parola chiave: si conta una volta
    return sum(f"-{k}-" in norm for k in {k.replace("_", "-") for k in KEYWORDS})


def skip_page(url: str) -> bool:
    return bool(SKIP_PATH.search(urlparse(url).path + ("?" + urlparse(url).query if urlparse(url).query else "")))
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SPLIT = re.compile(r"\s+[-–—|,:]\s+|,\s+")
MAX_EMAIL_LEN = 254


def _in_domain(email: str, domain: str) -> bool:
    host = email.lower().rpartition("@")[2]
    return host == domain or host.endswith("." + domain)


def same_site(url: str, base: str, domain: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    base_host = (urlparse(base).hostname or "").lower()
    return urlparse(url).scheme in ("http", "https") and (
        host == base_host or host == domain or host.endswith("." + domain))


def _score(url: str, text: str) -> int:
    return 0 if skip_page(url) else keyword_hits(f"{urlparse(url).path} {text}")


def candidate_links(html: str, page_url: str, domain: str) -> list[str]:
    """Link interni che sembrano pagine team/contatti, dal piu' promettente."""
    soup = BeautifulSoup(html, "html.parser")
    scored: dict[str, int] = {}
    for a in soup.find_all("a", href=True):
        url = urljoin(page_url, a["href"]).split("#")[0]
        if not same_site(url, page_url, domain) or url.rstrip("/") == page_url.rstrip("/"):
            continue
        s = _score(url, a.get_text(" ", strip=True))
        if s:
            scored[url] = max(scored.get(url, 0), s)
    return sorted(scored, key=lambda u: -scored[u])


def sitemap_links(xml: str, base: str, domain: str) -> list[str]:
    urls = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml)
    return [u for u in urls if same_site(u, base, domain) and _score(u, "")]


# ---- estrazione ------------------------------------------------------------------------------

def _walk_json(obj) -> Iterator[dict]:
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _walk_json(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_json(v)


def _is_person(d: dict) -> bool:
    t = d.get("@type")
    return t == "Person" or (isinstance(t, list) and "Person" in t)


def _structured(soup: BeautifulSoup) -> Iterator[tuple[str, str, str]]:
    """(nome, ruolo, email) da JSON-LD e microdata schema.org."""
    for script in soup.find_all("script", type="application/ld+json"):
        try:
            data = json.loads(script.string or "")
        except ValueError:
            continue
        for d in _walk_json(data):
            if _is_person(d) and isinstance(d.get("name"), str):
                yield d["name"], str(d.get("jobTitle") or ""), str(d.get("email") or "").removeprefix("mailto:")
    for el in soup.select('[itemtype*="schema.org/Person"]'):
        yield _prop(el, "name"), _prop(el, "jobTitle"), _prop(el, "email")


def _prop(el, name: str) -> str:
    p = el.select_one(f'[itemprop="{name}"]')
    if not p:
        return ""
    return (p.get("content") or p.get("href") or p.get_text(" ", strip=True)).removeprefix("mailto:")


def extract_people(html: str, url: str, domain: str) -> list[Person]:
    """Persone di una pagina. Dati strutturati e mailto sono affidabili; per le regole sul testo libero
    (nome + ruolo, nome dall'indirizzo email, NER) il nome deve iniziare con un nome di battesimo noto:
    altrimenti titoli di corsi e professioni ("Sviluppo Software", "Growth Hacker") passano per persone.
    Studenti e allievi (testimonianze) non sono personale e vengono scartati."""
    if skip_page(url):
        return []
    soup = BeautifulSoup(html, "html.parser")
    for el in soup.select(COMMENT_AREAS):
        el.decompose()
    out: list[Person] = []

    def add(name: tuple[str, str] | None, role: str = "", email: str = "", confidence: float = 0.5,
            strict: bool = False):
        if name and strict and not known_first_name(name[0]):
            return
        if name and is_student(role):
            return
        if name:
            email = email.strip().lower()
            ok_email = email if _EMAIL.fullmatch(email or "-") and _in_domain(email, domain) else ""
            out.append(Person(name[0], name[1], role.strip()[:80], "website", url, confidence, ok_email))

    for name, role, email in _structured(soup):
        add(looks_like_name(name), role, email, 0.7)

    mail_named: set[str] = set()
    for a in soup.select('a[href^="mailto:"]'):
        email = a["href"][7:].split("?")[0].strip().lower()
        if len(email) > MAX_EMAIL_LEN or not _in_domain(email, domain):
            continue
        name = looks_like_name(a.get_text(" ", strip=True)) or looks_like_name(a.get("title", ""))
        if name:
            add(name, "", email, 0.6)
            mail_named.add(email)

    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    lines = [ln.strip() for ln in soup.get_text("\n").splitlines() if ln.strip()]
    for i, line in enumerate(lines):
        parts = _SPLIT.split(line, maxsplit=1)
        if len(parts) == 2 and looks_like_role(parts[1]):
            add(looks_like_name(parts[0]), parts[1], confidence=0.5, strict=True)
            continue
        name = looks_like_name(line)
        if name and i + 1 < len(lines) and looks_like_role(lines[i + 1]) and not looks_like_name(lines[i + 1]):
            add(name, lines[i + 1], confidence=0.5, strict=True)

    for email in {m.lower() for m in _EMAIL.findall(soup.get_text(" "))} - mail_named:
        if _in_domain(email, domain):
            add(name_from_local_part(email.partition("@")[0]), confidence=0.3, strict=True)
    # NER locale facoltativo (spaCy): nomi dentro frasi libere che le regole non vedono. Stesso filtro severo
    # (looks_like_name) e confidenza piu' bassa; i duplicati si fondono in merge_same_source.
    for text in ner.persons("\n".join(lines)):
        add(looks_like_name(text), confidence=0.35, strict=True)
    return out


def merge_same_source(people: list[Person]) -> list[Person]:
    """Stessa persona trovata piu' volte sul sito: tiene i dati piu' completi."""
    best: dict[tuple[str, ...], Person] = {}
    for p in people:
        k = person_key(p.first, p.last)
        cur = best.get(k)
        if cur is None:
            best[k] = p
            continue
        best[k] = Person(cur.first, cur.last, cur.role or p.role, cur.source, cur.url,
                         max(cur.confidence, p.confidence), cur.email or p.email)
    return list(best.values())


def add_site_findings(target: Target, home: str, headers: dict, pages: list[tuple[str, str]], base: str) -> None:
    """Tecnologie (home + intestazioni), sedi e numeri aziendali dalle pagine gia' scaricate."""
    for t in sitefacts.technologies(home, headers):
        target.add_finding("technology", t["name"] + (f" {t['version']}" if t["version"] else ""), t["detail"],
                           t["severity"], base, name=t["name"], version=t["version"], source=t["source"])
    seen_offices: set[str] = set()
    numbers: dict[str, str] = {}
    for url, html in pages:
        for addr in sitefacts.offices(html):
            if addr not in seen_offices:
                seen_offices.add(addr)
                target.add_finding("office", addr, "Sede pubblicata sul sito (schema.org): pretesto per accessi "
                                   "fisici, finte consegne, telefonate credibili.", "info", url)
        for number in sitefacts.phones(html):
            numbers.setdefault(number, url)
    for number, url in list(numbers.items())[:10]:
        target.add_finding("phone", number, "Numero aziendale pubblicato (fisso o numero verde): pretesto per "
                           "telefonate di vishing. I cellulari non vengono raccolti.", "low", url)


def load_robots(get: Callable, base: str) -> RobotFileParser:
    """robots.txt del sito `base` (condiviso con la fonte documenti)."""
    rp = RobotFileParser()
    try:
        resp = get(urljoin(base, "/robots.txt"))
    except SourceError:
        resp = None
    if resp is not None and resp.status_code in (401, 403):
        rp.disallow_all = True  # come fa urllib: robots.txt protetto = niente crawling
    elif resp is not None and resp.status_code < 400:
        rp.parse(resp.text.splitlines())
    else:
        rp.allow_all = True
    return rp


class WebsiteSource:
    name = "website"
    label = "Sito aziendale (team, chi siamo, contatti)"

    def __init__(self, get: Callable = http.get, sleep: Callable[[float], None] = time.sleep):
        self._get = get
        self._sleep = sleep

    def _fetch_full(self, url: str) -> tuple[str | None, dict]:
        """(testo, intestazioni): le intestazioni servono a riconoscere le tecnologie (Server, X-Powered-By)."""
        resp = self._get(url)
        headers = dict(getattr(resp, "headers", {}) or {})
        ctype = headers.get("Content-Type", "text/html")
        if resp.status_code >= 400 or not any(t in ctype for t in ("html", "xml", "text")):
            return None, headers
        return resp.text, headers

    def _fetch(self, url: str) -> str | None:
        return self._fetch_full(url)[0]

    def _robots(self, base: str) -> RobotFileParser:
        return load_robots(self._get, base)

    def search(self, target: Target) -> list[Person]:
        base = target.website or f"https://{target.domain}"
        max_pages = int(os.environ.get("OSINT_WEBSITE_MAX_PAGES", "8"))
        delay = float(os.environ.get("OSINT_WEBSITE_DELAY", "1"))
        robots = self._robots(base)
        if not robots.can_fetch(USER_AGENT, base):
            raise SourceError("robots.txt non consente di visitare il sito")
        target.progress("home page")
        home, home_headers = self._fetch_full(base)
        if home is None:
            raise SourceError("Sito non raggiungibile o risposta non HTML")
        queue = candidate_links(home, base, target.domain)
        if robots.can_fetch(USER_AGENT, urljoin(base, "/sitemap.xml")):
            sm = self._fetch(urljoin(base, "/sitemap.xml"))
            if sm:
                queue += [u for u in sitemap_links(sm, base, target.domain) if u not in queue]
        people = extract_people(home, base, target.domain)
        pages = [(base, home)]
        visited = 0
        for url in queue:
            if visited >= max_pages:
                break
            if not robots.can_fetch(USER_AGENT, url):
                continue
            target.check_cancel()
            self._sleep(delay)
            visited += 1
            target.progress(f"pagina {visited}/{min(len(queue), max_pages)}: {urlparse(url).path or '/'}")
            html = self._fetch(url)
            if html:
                people += extract_people(html, url, target.domain)
                pages.append((url, html))
        add_site_findings(target, home, home_headers, pages, base)
        return merge_same_source(people)
