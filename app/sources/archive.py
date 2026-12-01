"""Fonti "archivi del web": pagine team / chi siamo / contatti archiviate da Wayback Machine e Common Crawl.

Sono fonti passive: si interrogano gli archivi pubblici, non il sito dell'azienda. Servono a recuperare
- pagine che oggi non sono piu' collegate dalla home (o non esistono piu');
- versioni vecchie delle pagine team, con persone che nel frattempo sono uscite dal sito (ex dipendenti:
  confidenza piu' bassa man mano che lo snapshot invecchia).
Le pagine vengono analizzate con lo stesso estrattore della fonte "sito aziendale" (`website.extract_people`).

Wayback Machine (`wayback`):
  1. indice CDX: URL del dominio (prefisso dominio/*, con www; sottodomini solo con OSINT_ARCHIVE_SUBDOMAINS=1)
     con status 200, HTML e una parola chiave nel percorso;
  2. per ogni pagina scelta, uno snapshot per anno; se ne leggono fino a OSINT_ARCHIVE_SNAPSHOTS (default 3):
     il piu' recente, il piu' vecchio e quelli in mezzo;
  3. snapshot scaricato con `id_` (HTML originale, senza la barra di Wayback).
Common Crawl (`commoncrawl`):
  1. ultimi OSINT_COMMONCRAWL_CRAWLS crawl (default 2) da collinfo.json;
  2. indice CDX di ogni crawl con gli stessi filtri;
  3. record WARC scaricato con una richiesta Range su data.commoncrawl.org e decompresso.

Limiti comuni: al massimo OSINT_ARCHIVE_MAX_PAGES pagine (default 5), pausa di OSINT_ARCHIVE_DELAY secondi
(default 1.5) tra le richieste agli archivi; un solo nuovo tentativo su 502/503/504 o timeout (pausa x4).
"""
from __future__ import annotations

import gzip
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import date
from urllib.parse import urlparse

from . import http
from .base import Person, SourceError, Target
from .website import KEYWORDS, extract_people, keyword_hits, merge_same_source, skip_page

WAYBACK_CDX = "https://web.archive.org/cdx/search/cdx"
WAYBACK_RAW = "https://web.archive.org/web/{ts}id_/{url}"
CC_COLLINFO = "https://index.commoncrawl.org/collinfo.json"
CC_DATA = "https://data.commoncrawl.org/"
MAX_WARC_BYTES = 5 * 1024 * 1024
# parola chiave nel percorso (prima di "?"): i parametri tipo ?utm_source=team non contano
PATH_FILTER = r"[^?]*(" + "|".join(re.escape(k) for k in KEYWORDS) + r")[^?]*(\?.*)?"


# ---- scelta delle pagine ----------------------------------------------------------------------------------

def page_key(url: str) -> str:
    """Stessa pagina a prescindere da schema, porta, www, parametri e "/" finale."""
    p = urlparse(url)
    host = (p.hostname or "").lower().removeprefix("www.")
    return f"{host}{p.path.rstrip('/').lower() or '/'}"


def path_score(url: str) -> int:
    return 0 if skip_page(url) else keyword_hits(urlparse(url).path)


def in_domain(url: str, domain: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host == domain or host.endswith("." + domain)


def pick_pages(urls: list[tuple[str, str]], domain: str, limit: int) -> list[tuple[str, str]]:
    """(timestamp, url) -> le `limit` pagine piu' promettenti, una per pagina (lo snapshot piu' recente)."""
    best: dict[str, tuple[str, str]] = {}
    for ts, url in urls:
        if not in_domain(url, domain) or not path_score(url):
            continue
        k = page_key(url)
        if k not in best or ts > best[k][0]:
            best[k] = (ts, url)
    ranked = sorted(best.values(), key=lambda t: (-path_score(t[1]), len(urlparse(t[1]).path), t[1]))
    return ranked[:limit]


def spread(items: list, n: int) -> list:
    """Al massimo n elementi distribuiti (primo, ultimo e in mezzo), nell'ordine originale."""
    if len(items) <= n:
        return list(items)
    if n == 1:
        return [items[-1]]
    idx = sorted({round(i * (len(items) - 1) / (n - 1)) for i in range(n)})
    return [items[i] for i in idx]


def age_factor(timestamp: str, today: date | None = None) -> float:
    """Uno snapshot vecchio descrive l'azienda di allora: la persona potrebbe essere uscita."""
    years = (today or date.today()).year - int(timestamp[:4])
    return 1.0 if years <= 1 else 0.8 if years <= 3 else 0.6


def people_from_snapshot(html: str, original: str, snapshot_url: str, timestamp: str, domain: str,
                         source: str, today: date | None = None) -> list[Person]:
    f = age_factor(timestamp, today)
    return [replace(p, source=source, url=snapshot_url, confidence=round(p.confidence * f, 2))
            for p in extract_people(html, original, domain)]


# ---- risposte degli archivi (funzioni pure) ---------------------------------------------------------------

def parse_wayback_rows(text: str) -> list[list[str]]:
    """CDX in JSON: prima riga = intestazione. Risposta vuota = nessuna cattura."""
    try:
        rows = json.loads(text) if text.strip() else []
    except ValueError:
        raise SourceError("Risposta non valida dall'indice di Wayback Machine") from None
    return [r for r in rows[1:] if isinstance(r, list)]


def parse_cc_lines(text: str) -> list[dict]:
    """CDX di Common Crawl: un oggetto JSON per riga."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def warc_html(gz: bytes) -> str | None:
    """HTML di un record WARC compresso (gzip): None se non e' una risposta HTTP 200 in HTML."""
    try:
        raw = gzip.decompress(gz)
    except (OSError, EOFError):
        return None
    if len(raw) > MAX_WARC_BYTES:
        return None
    parts = raw.split(b"\r\n\r\n", 2)
    if len(parts) < 3 or not parts[0].startswith(b"WARC/"):
        return None
    status_line, _, headers = parts[1].partition(b"\r\n")
    if b" 200" not in status_line:
        return None
    ctype = re.search(rb"(?im)^content-type:\s*([^\r\n]+)", headers)
    if ctype and b"html" not in ctype.group(1).lower():
        return None
    charset = re.search(rb"charset=([\w-]+)", ctype.group(1)) if ctype else None
    try:
        return parts[2].decode(charset.group(1).decode() if charset else "utf-8", "replace")
    except LookupError:
        return parts[2].decode("utf-8", "replace")


# ---- fonti ------------------------------------------------------------------------------------------------

class _ArchiveSource:
    name = label = archive = ""

    def __init__(self, get: Callable = http.get, sleep: Callable[[float], None] = time.sleep,
                 today: date | None = None):
        self._get, self._sleep, self._today = get, sleep, today
        self._calls = 0

    @staticmethod
    def _limits() -> tuple[int, float]:
        return (max(1, int(os.environ.get("OSINT_ARCHIVE_MAX_PAGES", "5"))),
                float(os.environ.get("OSINT_ARCHIVE_DELAY", "1.5")))

    def _request(self, url: str, *, params: dict | None = None, headers: dict | None = None, ok=(200,)):
        """GET verso l'archivio con pausa tra le richieste ed errori comprensibili.

        Gli archivi sono spesso sovraccarichi: su 502/503/504 o errore di rete (timeout) si riprova una volta
        dopo una pausa piu' lunga. Su 429 (troppe richieste) ci si ferma subito.
        """
        delay = self._limits()[1]
        for attempt in (1, 2):
            if self._calls:
                self._sleep(delay if attempt == 1 else delay * 4)
            self._calls += 1
            try:
                resp = self._get(url, params=params, headers=headers, timeout=60)
            except SourceError:
                if attempt == 2:
                    raise
                continue
            if resp.status_code in (502, 503, 504) and attempt == 1:
                continue
            if resp.status_code in (429, 503):
                raise SourceError(f"{self.archive} ha limitato le richieste (HTTP {resp.status_code}): "
                                  "riprova piu' tardi")
            if resp.status_code not in ok:
                raise SourceError(f"{self.archive} ha risposto HTTP {resp.status_code}")
            return resp
        raise AssertionError("non raggiungibile")

    @staticmethod
    def _scope(domain: str) -> dict:
        """Di default solo l'host principale (prefisso dominio/*, comprende www): con tutti i sottodomini
        (OSINT_ARCHIVE_SUBDOMAINS=1) gli indici di domini grandi diventano lentissimi."""
        if os.environ.get("OSINT_ARCHIVE_SUBDOMAINS") == "1":
            return {"url": domain, "matchType": "domain"}
        return {"url": f"{domain}/*"}


class WaybackSource(_ArchiveSource):
    name = "wayback"
    label = "Wayback Machine (pagine team archiviate, anche vecchie)"
    archive = "Wayback Machine"

    def search(self, target: Target) -> list[Person]:
        max_pages, _ = self._limits()
        snapshots = max(1, int(os.environ.get("OSINT_ARCHIVE_SNAPSHOTS", "3")))
        self._calls = 0
        target.progress("indice di Wayback Machine")
        rows = parse_wayback_rows(self._request(WAYBACK_CDX, params={
            **self._scope(target.domain), "output": "json", "fl": "timestamp,original",
            "filter": ["statuscode:200", "mimetype:text/html", f"original:{PATH_FILTER}"],
            "collapse": "urlkey", "limit": 1000}).text)
        pages = pick_pages([(r[0], r[1]) for r in rows if len(r) >= 2], target.domain, max_pages)
        people: list[Person] = []
        for i, (_, url) in enumerate(pages):
            target.check_cancel()
            target.progress(f"pagina {i + 1}/{len(pages)}: {urlparse(url).path or '/'} (anni disponibili)")
            years = parse_wayback_rows(self._request(WAYBACK_CDX, params={
                "url": url.split("?")[0], "output": "json", "fl": "timestamp,original",
                "filter": ["statuscode:200", "mimetype:text/html"], "collapse": "timestamp:4"}).text)
            for ts, original in reversed(spread([(r[0], r[1]) for r in years if len(r) >= 2], snapshots)):
                target.check_cancel()
                target.progress(f"pagina {i + 1}/{len(pages)}: {urlparse(original).path or '/'} ({ts[:4]})")
                snap = WAYBACK_RAW.format(ts=ts, url=original)
                try:
                    resp = self._request(snap)
                except SourceError:
                    continue  # uno snapshot mancante non ferma la fonte
                people += people_from_snapshot(resp.text, original, f"https://web.archive.org/web/{ts}/{original}",
                                               ts, target.domain, self.name, self._today)
        return merge_same_source(people)  # snapshot dal piu' recente: resta l'URL piu' recente


class CommonCrawlSource(_ArchiveSource):
    name = "commoncrawl"
    label = "Common Crawl (pagine team degli ultimi crawl)"
    archive = "Common Crawl"

    def search(self, target: Target) -> list[Person]:
        max_pages, _ = self._limits()
        n_crawls = max(1, int(os.environ.get("OSINT_COMMONCRAWL_CRAWLS", "2")))
        self._calls = 0
        target.progress("elenco dei crawl")
        try:
            crawls = self._request(CC_COLLINFO).json()[:n_crawls]
        except ValueError:
            raise SourceError("Risposta non valida da Common Crawl (collinfo)") from None
        records: dict[str, dict] = {}
        failed: list[str] = []
        for c in crawls:
            target.check_cancel()
            target.progress(f"indice {c.get('id', '?')}")
            try:
                # 404 = "No Captures found": il dominio non e' in quel crawl
                resp = self._request(c["cdx-api"], ok=(200, 404), params={
                    **self._scope(target.domain), "output": "json",
                    "fl": "url,timestamp,filename,offset,length",
                    "filter": ["=status:200", "~mime:text/html", f"~url:{PATH_FILTER}"], "limit": 1000})
            except SourceError as e:
                failed.append(f"{c.get('id', '?')}: {e}")  # un indice giu' non ferma gli altri
                continue
            for rec in parse_cc_lines(resp.text) if resp.status_code == 200 else []:
                records.setdefault(rec.get("timestamp", "") + rec.get("url", ""), rec)
        if crawls and len(failed) == len(crawls):
            raise SourceError("Indici di Common Crawl non disponibili: " + "; ".join(failed))
        recs = list(records.values())
        pages = pick_pages([(r.get("timestamp", ""), r.get("url", "")) for r in recs], target.domain, max_pages)
        by_page = {(r.get("timestamp", ""), r.get("url", "")): r for r in recs}
        people: list[Person] = []
        for i, (ts, url) in enumerate(pages):
            target.check_cancel()
            target.progress(f"pagina {i + 1}/{len(pages)}: {urlparse(url).path or '/'}")
            rec = by_page[(ts, url)]
            try:
                off, length = int(rec["offset"]), int(rec["length"])
            except (KeyError, ValueError):
                continue
            if length > MAX_WARC_BYTES:
                continue
            try:
                resp = self._request(CC_DATA + rec["filename"], ok=(200, 206),
                                     headers={"Range": f"bytes={off}-{off + length - 1}"})
            except (SourceError, KeyError):
                continue
            html = warc_html(resp.content)
            if html:
                people += people_from_snapshot(html, url, url, ts, target.domain, self.name, self._today)
        return merge_same_source(people)
