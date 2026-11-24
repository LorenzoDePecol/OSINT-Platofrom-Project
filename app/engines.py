"""Motori di ricerca per le fonti "dork".

Ogni motore espone `search(query) -> list[Hit]`. Le chiavi API si configurano dalla pagina
Impostazioni e vengono salvate nel DB locale (vedi `settings.py`).

SICUREZZA: le chiavi viaggiano nei parametri/header delle richieste, quindi i messaggi d'errore di
`requests` (che contengono l'URL completo) NON vanno mai mostrati o salvati: `get_json` li sostituisce
con messaggi neutri.
"""
from __future__ import annotations

import json
import os
import random
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from urllib.parse import parse_qs, urlparse

import requests
from bs4 import BeautifulSoup

from . import settings

USER_AGENT = "Mozilla/5.0 (compatible; OSINT-Edu-Project/0.1; +educational use)"
TIMEOUT = 15


class EngineError(RuntimeError):
    """Errore del motore di ricerca (blocco, quota, credenziali). Il messaggio non contiene mai chiavi."""


@dataclass(frozen=True)
class Hit:
    title: str
    snippet: str
    url: str


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    secret: bool = True
    env: str = ""  # variabile d'ambiente letta se il campo non e' stato salvato da UI (es. URL di SearXNG in Docker)


# ---- parser delle risposte (funzioni pure, testabili senza rete) -------------------------

def parse_serpapi(data: dict) -> list[Hit]:
    return [Hit(r.get("title", ""), r.get("snippet", ""), r.get("link", ""))
            for r in data.get("organic_results", [])]


def parse_brave(data: dict) -> list[Hit]:
    return [Hit(r.get("title", ""), r.get("description", ""), r.get("url", ""))
            for r in data.get("web", {}).get("results", [])]


def parse_google_cse(data: dict) -> list[Hit]:
    return [Hit(r.get("title", ""), r.get("snippet", ""), r.get("link", ""))
            for r in data.get("items", [])]


def parse_searxng(data: dict) -> list[Hit]:
    return [Hit(r.get("title", ""), r.get("content", ""), r.get("url", ""))
            for r in data.get("results", []) if r.get("url")]


def parse_ddg_html(html: str) -> list[Hit]:
    """Pagina HTML di DuckDuckGo. Solleva EngineError se c'e' una sfida anti-bot."""
    soup = BeautifulSoup(html, "html.parser")
    if soup.select_one("form#challenge-form, .anomaly-modal__modal"):
        raise EngineError("DuckDuckGo ha richiesto una verifica anti-bot: usa un motore con API")
    out = []
    for res in soup.select("div.result"):
        a = res.select_one("a.result__a")
        if not a:
            continue
        snip = res.select_one(".result__snippet")
        out.append(Hit(a.get_text(" ", strip=True), snip.get_text(" ", strip=True) if snip else "",
                       _real_url(a.get("href", ""))))
    return out


def _real_url(href: str) -> str:
    """DuckDuckGo avvolge i link in //duckduckgo.com/l/?uddg=<url codificato>."""
    q = parse_qs(urlparse(href).query)
    return q["uddg"][0] if "uddg" in q else href


# ---- HTTP -----------------------------------------------------------------------------------

def _check(resp: requests.Response) -> None:
    code = resp.status_code
    if code in (401, 403):
        raise EngineError(f"Credenziali rifiutate dal servizio (HTTP {code}): controlla la chiave")
    if code == 429:
        raise EngineError("Quota o rate limit esauriti (HTTP 429)")
    if code >= 400:
        raise EngineError(f"Il servizio ha risposto HTTP {code}")


def get_json(url: str, params: dict | None = None, headers: dict | None = None) -> dict:
    try:
        resp = requests.get(url, params=params, headers=headers, timeout=TIMEOUT)
    except requests.RequestException as e:  # il messaggio di e contiene l'URL con la chiave: non propagarlo
        raise EngineError(f"Errore di rete ({type(e).__name__})") from None
    _check(resp)
    try:
        return resp.json()
    except ValueError:
        raise EngineError("Risposta non valida dal servizio") from None


_get_json = get_json  # nome storico


# ---- motori ----------------------------------------------------------------------------------

class SerpApi:
    id, label, delay = "serpapi", "SerpAPI (Google)", 0.5

    def __init__(self, api_key: str):
        self.api_key = api_key

    def search(self, query: str) -> list[Hit]:
        data = get_json("https://serpapi.com/search.json",
                         {"engine": "google", "q": query, "api_key": self.api_key, "num": 20})
        if data.get("error"):
            raise EngineError("SerpAPI ha restituito un errore (chiave o quota)")
        return parse_serpapi(data)


class Brave:
    id, label, delay = "brave", "Brave Search API", 1.1  # il piano gratuito limita le richieste al secondo

    def __init__(self, api_key: str):
        self.api_key = api_key

    def search(self, query: str) -> list[Hit]:
        data = get_json("https://api.search.brave.com/res/v1/web/search",
                         {"q": query, "count": 20},
                         {"X-Subscription-Token": self.api_key, "Accept": "application/json"})
        return parse_brave(data)


class GoogleCse:
    id, label, delay = "google_cse", "Google Programmable Search", 0.5

    def __init__(self, api_key: str, cx: str):
        self.api_key, self.cx = api_key, cx

    def search(self, query: str) -> list[Hit]:
        data = get_json("https://www.googleapis.com/customsearch/v1",
                         {"key": self.api_key, "cx": self.cx, "q": query, "num": 10})
        return parse_google_cse(data)


class SearXng:
    """Istanza SearXNG self-hosted (container `searxng` in docker-compose): nessuna chiave, nessun account.

    SearXNG interroga a sua volta Google, DuckDuckGo, Bing...: con troppe richieste ravvicinate i motori a monte
    bloccano, quindi la pausa tra le query e' piu' lunga che con le API (`OSINT_SEARXNG_DELAY`, default 3 s).

    I motori a monte sono indicati esplicitamente (`OSINT_SEARXNG_ENGINES`): cosi' l'app sa quali ha interrogato e
    distingue "nessun risultato" (almeno un motore ha risposto) da "tutti i motori bloccati" (errore).
    Default scelto provando l'istanza (11/2026): `google cse` e `yahoo` rispettano `site:`; `bing` lo ignora ma i
    risultati fuori tema vengono scartati dal parser dei dork; `duckduckgo` e' spesso bloccato ma su altre reti va.
    """

    id, label = "searxng", "SearXNG (self-hosted, senza chiave)"
    DEFAULT_ENGINES = "google cse,yahoo,bing,duckduckgo"
    quota_free = True  # nessuna quota: la fonte dork puo' usare tutte le varianti di query

    def __init__(self, url: str, sleep: Callable[[float], None] = time.sleep):
        url = url.strip().rstrip("/")
        if urlparse(url).scheme not in ("http", "https") or not urlparse(url).netloc:
            raise EngineError("SearXNG: l'URL dell'istanza deve iniziare con http:// o https://")
        self.url = url
        self._sleep = sleep

    @property
    def delay(self) -> float:
        return float(os.environ.get("OSINT_SEARXNG_DELAY", "3"))

    @property
    def pages(self) -> int:
        """Pagine di risultati lette per ogni query (OSINT_SEARXNG_PAGES, default 3, minimo 1)."""
        return max(1, int(os.environ.get("OSINT_SEARXNG_PAGES", "3")))

    @property
    def upstream(self) -> list[str]:
        raw = os.environ.get("OSINT_SEARXNG_ENGINES") or self.DEFAULT_ENGINES
        return [e.strip() for e in raw.split(",") if e.strip()]

    def search(self, query: str) -> list[Hit]:
        """Legge fino a `pages` pagine; si ferma alla prima che non porta URL nuovi.

        Un errore sulla prima pagina viene sollevato; sulle successive si tengono i risultati gia' raccolti
        (i motori a monte tendono a bloccare proprio quando le richieste aumentano).
        """
        hits: list[Hit] = []
        seen: set[str] = set()
        for page in range(1, self.pages + 1):
            if page > 1:
                self._sleep(self.delay + random.uniform(0, 0.5))
            try:
                page_hits = self._page(query, page)
            except EngineError:
                if page == 1:
                    raise
                break
            new = [h for h in page_hits if h.url not in seen]
            if not new:
                break
            seen.update(h.url for h in new)
            hits += new
        return hits

    def _page(self, query: str, page: int) -> list[Hit]:
        upstream = self.upstream
        try:
            resp = requests.get(f"{self.url}/search",
                                params={"q": query, "format": "json", "pageno": page, "safesearch": 0,
                                        "engines": ",".join(upstream)},
                                headers={"Accept": "application/json", "User-Agent": USER_AGENT}, timeout=TIMEOUT)
        except requests.RequestException as e:
            raise EngineError(f"SearXNG non raggiungibile su {self.url}: il container e' avviato? "
                              f"({type(e).__name__})") from None
        if resp.status_code == 403:
            raise EngineError("SearXNG rifiuta il formato JSON: aggiungi 'json' a search.formats in settings.yml")
        if resp.status_code == 429:
            raise EngineError("SearXNG ha limitato le richieste: disattiva il limiter (server.limiter: false)")
        _check(resp)
        try:
            data = resp.json()
        except ValueError:
            raise EngineError("Risposta non valida da SearXNG (e' davvero un'istanza SearXNG?)") from None
        hits = parse_searxng(data)
        down = {str(e[0]): str(e[1]) for e in data.get("unresponsive_engines") or []
                if isinstance(e, (list, tuple)) and len(e) >= 2}
        if not hits and down and all(name in down for name in upstream):
            # tutti i motori interrogati hanno bloccato o sono andati in timeout: non e' un vero "0 risultati"
            detail = ", ".join(f"{n} ({r})" for n, r in list(down.items())[:4])
            raise EngineError(f"SearXNG: tutti i motori a monte sono bloccati o non rispondono: {detail}. "
                              "Riprova piu' tardi o cambia OSINT_SEARXNG_ENGINES")
        return hits


class Ddg:
    """Senza chiave, ma DuckDuckGo blocca spesso le richieste scriptate (HTTP 202). Solo come ripiego."""

    id, label = "ddg", "DuckDuckGo (senza chiave, inaffidabile)"

    @property
    def delay(self) -> float:
        return float(os.environ.get("OSINT_DORK_DELAY", "4"))

    def search(self, query: str) -> list[Hit]:
        try:
            resp = requests.post("https://html.duckduckgo.com/html/", data={"q": query},
                                 headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
        except requests.RequestException as e:
            raise EngineError(f"Errore di rete ({type(e).__name__})") from None
        if resp.status_code in (202, 403, 429):
            raise EngineError(f"DuckDuckGo ha bloccato la richiesta (HTTP {resp.status_code})")
        _check(resp)
        return parse_ddg_html(resp.text)


# ---- catalogo per la pagina Impostazioni -----------------------------------------------------

@dataclass(frozen=True)
class EngineSpec:
    id: str
    label: str
    fields: tuple[Field, ...]
    signup_url: str
    note: str
    build: type = field(compare=False, default=object)
    link_label: str = "Ottieni la chiave"


SPECS: tuple[EngineSpec, ...] = (
    EngineSpec("serpapi", "SerpAPI (Google)", (Field("api_key", "API key"),),
               "https://serpapi.com/manage-api-key",
               "Risultati Google. Piano gratuito con poche ricerche al mese: verifica i limiti sul sito.", SerpApi),
    EngineSpec("brave", "Brave Search API", (Field("api_key", "API key"),),
               "https://api-dashboard.search.brave.com/",
               "Indice indipendente. Richiede registrazione; verifica piani e limiti sul sito.", Brave),
    EngineSpec("google_cse", "Google Programmable Search",
               (Field("api_key", "API key"), Field("cx", "ID motore di ricerca (cx)", secret=False)),
               "https://programmablesearchengine.google.com/",
               "Serve una chiave API Google e un motore configurato per cercare su tutto il web. "
               "Quota giornaliera limitata.", GoogleCse),
    EngineSpec("searxng", SearXng.label,
               (Field("url", "URL dell'istanza", secret=False, env="OSINT_SEARXNG_URL"),),
               "https://docs.searxng.org/admin/installation-docker.html",
               "Metamotore open source avviato in locale (servizio searxng di docker-compose): nessuna chiave, "
               "nessuna quota. Con Docker l'URL e' gia' impostato; fuori da Docker usa http://127.0.0.1:8888. "
               "Interroga a sua volta Google, DuckDuckGo e altri, che possono bloccarlo se le richieste sono troppe.",
               SearXng, link_label="Guida all'installazione"),
)
SPEC_BY_ID = {s.id: s for s in SPECS}


def setting_key(engine_id: str, field_name: str) -> str:
    return f"engine.{engine_id}.{field_name}"


def credentials(spec: EngineSpec) -> dict[str, str]:
    """Valori dei campi: prima quelli salvati da UI, poi l'eventuale variabile d'ambiente del campo."""
    return {f.name: settings.get(setting_key(spec.id, f.name)) or (os.environ.get(f.env, "") if f.env else "")
            for f in spec.fields}


def is_configured(spec: EngineSpec) -> bool:
    return all(credentials(spec).values())


def build(engine_id: str):
    """Istanzia un motore dalle credenziali salvate. Solleva EngineError se non configurato."""
    if engine_id == "ddg":
        return Ddg()
    spec = SPEC_BY_ID.get(engine_id)
    if spec is None:
        raise EngineError(f"Motore sconosciuto: {engine_id}")
    creds = credentials(spec)
    if not all(creds.values()):
        raise EngineError(f"{spec.label}: chiavi non configurate (vedi Impostazioni)")
    return spec.build(**creds)


def active_engine_id() -> str:
    """Motore scelto dall'utente; altrimenti il primo configurato; altrimenti DuckDuckGo."""
    chosen = settings.get("dork.engine")
    if chosen == "ddg" or (chosen in SPEC_BY_ID and is_configured(SPEC_BY_ID[chosen])):
        return chosen
    return next((s.id for s in SPECS if is_configured(s)), "ddg")


def active_engine():
    return build(active_engine_id())


# ---- cache delle ricerche -------------------------------------------------------------------

def cache_hours() -> float:
    """Validita' della cache in ore (OSINT_CACHE_HOURS, default 24; 0 = disattivata)."""
    return float(os.environ.get("OSINT_CACHE_HOURS", "24"))


class Cached:
    """Avvolge un motore: la stessa query entro `cache_hours()` non consuma la quota del piano.

    `from_cache` indica se l'ultima ricerca e' stata servita dalla cache (la fonte salta la pausa).
    """

    def __init__(self, engine):
        self.engine = engine
        self.id = getattr(engine, "id", type(engine).__name__)
        self.label = getattr(engine, "label", self.id)
        self.quota_free = getattr(engine, "quota_free", False)
        self.from_cache = False

    @property
    def delay(self) -> float:
        return self.engine.delay

    def search(self, query: str) -> list[Hit]:
        from .db import connect

        hours = cache_hours()
        if hours > 0:
            with connect() as c:
                row = c.execute(
                    "SELECT payload FROM search_cache WHERE engine=? AND query=?"
                    " AND created_at >= datetime('now', ?)", (self.id, query, f"-{hours} hours")).fetchone()
            if row:
                self.from_cache = True
                return [Hit(**h) for h in json.loads(row["payload"])]
        self.from_cache = False
        hits = self.engine.search(query)
        if hours > 0:
            with connect() as c:
                c.execute("INSERT INTO search_cache (engine, query, payload) VALUES (?, ?, ?)"
                          " ON CONFLICT(engine, query) DO UPDATE SET payload=excluded.payload,"
                          " created_at=datetime('now')",
                          (self.id, query, json.dumps([asdict(h) for h in hits])))
        return hits


def cache_size() -> int:
    from .db import connect

    with connect() as c:
        return c.execute("SELECT COUNT(*) FROM search_cache").fetchone()[0]


def clear_cache() -> int:
    from .db import connect

    with connect() as c:
        return c.execute("DELETE FROM search_cache").rowcount
