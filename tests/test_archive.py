"""Fonti Wayback Machine e Common Crawl: test senza rete (indici CDX finti, record WARC veri in memoria)."""
import gzip
import json
import re
from datetime import date

import pytest

from app import sourcesets
from app.sources import REGISTRY, Target
from app.sources import archive as a
from app.sources.base import Cancelled, SourceError

TODAY = date(2026, 11, 24)

TEAM_2026 = """<html><body><h2>Il team</h2>
<div><h3>Mario Rossi</h3><p>Chief Technology Officer</p></div></body></html>"""
TEAM_2019 = """<html><body><h2>Il team</h2>
<div><h3>Mario Rossi</h3><p>Sviluppatore</p></div>
<div><h3>Anna Verdi</h3><p>Responsabile Marketing</p></div></body></html>"""


class Resp:
    def __init__(self, text="", status=200, content=b"", data=None):
        self.text, self.status_code, self.content, self._data = text, status, content, data
        self.headers = {}

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data


def router(routes, calls):
    """routes: funzione (url, params, headers) -> Resp."""
    def get(url, params=None, headers=None, timeout=None):
        calls.append((url, params or {}, headers or {}))
        return routes(url, params or {}, headers or {})
    return get


def target(**kw):
    return Target("Acme S.r.l.", "acme.example", **kw)


# ---- funzioni pure ----------------------------------------------------------------------------------------

def test_page_selection_helpers():
    assert a.page_key("http://www.acme.example:80/Chi-Siamo/?x=1") == a.page_key("https://acme.example/chi-siamo")
    assert a.path_score("https://acme.example/?utm_source=team") == 0  # parola chiave solo nei parametri
    assert a.path_score("https://acme.example/azienda/team") == 2      # "azienda" e "team"
    pages = a.pick_pages([
        ("20190101000000", "http://www.acme.example:80/chi-siamo/"),
        ("20260101000000", "https://acme.example/chi-siamo"),           # stessa pagina, piu' recente
        ("20250101000000", "https://blog.acme.example/team"),
        ("20250101000000", "https://altro.example/team"),               # altro dominio
        ("20250101000000", "https://acme.example/prodotti"),            # nessuna parola chiave
        ("20250101000000", "https://acme.example/?utm_source=team"),
    ], "acme.example", 5)
    assert pages == [("20250101000000", "https://blog.acme.example/team"),
                     ("20260101000000", "https://acme.example/chi-siamo")]
    assert len(a.pick_pages([("1", f"https://acme.example/team{i}") for i in range(9)], "acme.example", 3)) == 3


def test_path_filter_is_a_valid_full_match_regex():
    rx = re.compile(a.PATH_FILTER)
    assert rx.fullmatch("https://acme.example/chi-siamo/")
    assert rx.fullmatch("https://acme.example/en/team?lang=en")
    assert not rx.fullmatch("https://acme.example/prodotti?utm_source=team")


def test_spread_and_age():
    assert a.spread([1, 2, 3, 4, 5, 6, 7], 3) == [1, 4, 7]
    assert a.spread([1, 2], 3) == [1, 2] and a.spread([1, 2, 3], 1) == [3]
    assert a.age_factor("20260301000000", TODAY) == 1.0
    assert a.age_factor("20240301000000", TODAY) == 0.8
    assert a.age_factor("20190301000000", TODAY) == 0.6


def test_parsers():
    assert a.parse_wayback_rows("") == []
    assert a.parse_wayback_rows('[["timestamp","original"],["2026","u"]]') == [["2026", "u"]]
    with pytest.raises(SourceError):
        a.parse_wayback_rows("<html>errore</html>")
    assert a.parse_cc_lines('{"url": "u"}\nrumore\n{rotto\n{"url": "v"}') == [{"url": "u"}, {"url": "v"}]


def warc(body: str, status="200 OK", ctype="text/html; charset=utf-8", encoding="utf-8") -> bytes:
    http = f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n\r\n".encode() + body.encode(encoding)
    record = (b"WARC/1.0\r\nWARC-Type: response\r\nContent-Length: " + str(len(http)).encode() + b"\r\n\r\n"
              + http + b"\r\n\r\n")
    return gzip.compress(record)


def test_warc_html():
    assert "Mario Rossi" in a.warc_html(warc(TEAM_2026))
    assert "Niccolò" in a.warc_html(warc("<p>Niccolò</p>", ctype="text/html; charset=iso-8859-1",
                                         encoding="latin-1"))
    assert a.warc_html(warc(TEAM_2026, status="404 Not Found")) is None
    assert a.warc_html(warc("{}", ctype="application/json")) is None
    assert a.warc_html(b"non gzip") is None
    assert a.warc_html(gzip.compress(b"HTTP/1.1 200 OK\r\n\r\nsenza WARC")) is None


# ---- Wayback Machine --------------------------------------------------------------------------------------

def wayback_routes(snapshot_status=200):
    def routes(url, params, headers):
        if url == a.WAYBACK_CDX and (params.get("url", "").endswith("/*") or params.get("matchType")):
            return Resp(json.dumps([["timestamp", "original"],
                                    ["20190505000000", "http://www.acme.example:80/chi-siamo/"],
                                    ["20240101000000", "https://acme.example/prodotti"]]))
        if url == a.WAYBACK_CDX:  # anni della pagina
            return Resp(json.dumps([["timestamp", "original"],
                                    ["20190505000000", "http://www.acme.example:80/chi-siamo/"],
                                    ["20220101000000", "https://acme.example/chi-siamo/"],
                                    ["20260202000000", "https://acme.example/chi-siamo/"]]))
        if "20260202000000id_" in url:
            return Resp(TEAM_2026, status=snapshot_status)
        if "20190505000000id_" in url:
            return Resp(TEAM_2019)
        return Resp("<html></html>")
    return routes


def test_wayback_finds_current_and_former_people():
    calls, sleeps, notes = [], [], []
    src = a.WaybackSource(get=router(wayback_routes(), calls), sleep=sleeps.append, today=TODAY)
    people = {p.full_name: p for p in src.search(target(progress=notes.append))}
    assert set(people) == {"Mario Rossi", "Anna Verdi"}
    mario, anna = people["Mario Rossi"], people["Anna Verdi"]
    assert mario.role == "Chief Technology Officer" and mario.confidence == 0.5  # snapshot 2026
    assert mario.url == "https://web.archive.org/web/20260202000000/https://acme.example/chi-siamo/"
    assert anna.confidence == 0.3 and "2019" in anna.url and anna.source == "wayback"  # snapshot vecchio
    first = calls[0][1]
    assert first["url"] == "acme.example/*" and "matchType" not in first  # solo l'host principale (con www)
    assert f"original:{a.PATH_FILTER}" in first["filter"]
    snapshots = [c[0] for c in calls if "id_/" in c[0]]
    assert len(snapshots) == 3 and snapshots[0].startswith("https://web.archive.org/web/20260202000000id_/")
    assert len(sleeps) == len(calls) - 1 and all(s == 1.5 for s in sleeps)
    assert any("(2019)" in n for n in notes)


def test_wayback_limits_and_missing_snapshot(monkeypatch):
    monkeypatch.setenv("OSINT_ARCHIVE_SNAPSHOTS", "1")
    calls = []
    src = a.WaybackSource(get=router(wayback_routes(snapshot_status=404), calls), sleep=lambda s: None,
                          today=TODAY)
    assert src.search(target()) == []  # unico snapshot (il piu' recente) non disponibile: nessun errore
    assert len([c for c in calls if "id_/" in c[0]]) == 1


def test_wayback_rate_limited():
    src = a.WaybackSource(get=router(lambda u, p, h: Resp(status=429), []), sleep=lambda s: None)
    with pytest.raises(SourceError, match="Wayback Machine ha limitato"):
        src.search(target())


def test_wayback_cancel():
    src = a.WaybackSource(get=router(wayback_routes(), []), sleep=lambda s: None, today=TODAY)
    with pytest.raises(Cancelled):
        src.search(target(cancelled=lambda: True))


# ---- Common Crawl -----------------------------------------------------------------------------------------

def cc_routes(url, params, headers):
    if url == a.CC_COLLINFO:
        return Resp(data=[{"id": "CC-MAIN-2026-47", "cdx-api": "https://index.example/2026-47"},
                          {"id": "CC-MAIN-2026-43", "cdx-api": "https://index.example/2026-43"},
                          {"id": "CC-MAIN-2026-39", "cdx-api": "https://index.example/2026-39"}])
    if url == "https://index.example/2026-47":
        return Resp("\n".join(json.dumps(r) for r in [
            {"url": "https://acme.example/chi-siamo", "timestamp": "20261115000000",
             "filename": "crawl/a.warc.gz", "offset": "100", "length": "50"},
            {"url": "https://acme.example/en/team", "timestamp": "20261116000000",
             "filename": "crawl/b.warc.gz", "offset": "7", "length": "99999999"}]))  # troppo grande
    if url == "https://index.example/2026-43":
        return Resp("No Captures found", status=404)
    if url == a.CC_DATA + "crawl/a.warc.gz":
        return Resp(status=206, content=warc(TEAM_2026))
    return Resp(status=500)


def test_commoncrawl_end_to_end(monkeypatch):
    calls = []
    src = a.CommonCrawlSource(get=router(cc_routes, calls), sleep=lambda s: None, today=TODAY)
    people = src.search(target())
    assert [(p.full_name, p.role, p.source, p.url) for p in people] == [
        ("Mario Rossi", "Chief Technology Officer", "commoncrawl", "https://acme.example/chi-siamo")]
    urls = [c[0] for c in calls]
    assert "https://index.example/2026-39" not in urls  # solo gli ultimi 2 crawl (default)
    data = [c for c in calls if c[0].startswith(a.CC_DATA)]
    assert len(data) == 1 and data[0][2]["Range"] == "bytes=100-149"
    index = next(c for c in calls if c[0] == "https://index.example/2026-47")[1]
    assert index["url"] == "acme.example/*" and f"~url:{a.PATH_FILTER}" in index["filter"]


def test_commoncrawl_errors():
    src = a.CommonCrawlSource(get=router(lambda u, p, h: Resp(status=503), []), sleep=lambda s: None)
    with pytest.raises(SourceError, match="Common Crawl ha limitato"):
        src.search(target())
    src = a.CommonCrawlSource(get=router(lambda u, p, h: Resp("non json"), []), sleep=lambda s: None)
    with pytest.raises(SourceError, match="collinfo"):
        src.search(target())


def test_registered_as_passive():
    assert {"wayback", "commoncrawl"} <= set(REGISTRY)
    assert sourcesets.group_of("wayback") == sourcesets.group_of("commoncrawl") == "passive"


# ---- robustezza: sottodomini, nuovi tentativi, indici giu' ---------------------------------------------------

def test_subdomains_only_on_request(monkeypatch):
    assert a.WaybackSource._scope("acme.example") == {"url": "acme.example/*"}
    monkeypatch.setenv("OSINT_ARCHIVE_SUBDOMAINS", "1")
    assert a.WaybackSource._scope("acme.example") == {"url": "acme.example", "matchType": "domain"}


def test_retry_once_on_overload_then_success():
    answers = iter([Resp(status=502), Resp('[["timestamp","original"]]')])
    sleeps = []
    src = a.WaybackSource(get=router(lambda u, p, h: next(answers), []), sleep=sleeps.append)
    assert src.search(target()) == []
    assert sleeps == [6.0]  # pausa x4 prima del nuovo tentativo


def test_retry_once_on_network_error_then_give_up():
    calls = []

    def get(url, params=None, headers=None, timeout=None):
        calls.append(url)
        raise SourceError("Errore di rete verso web.archive.org (ReadTimeout)")

    with pytest.raises(SourceError, match="ReadTimeout"):
        a.WaybackSource(get=get, sleep=lambda s: None).search(target())
    assert len(calls) == 2


def test_commoncrawl_one_index_down_others_used():
    def routes(url, params, headers):
        if url == "https://index.example/2026-47":
            return Resp(status=502)  # giu' anche al secondo tentativo
        if url == "https://index.example/2026-43":
            return Resp(json.dumps({"url": "https://acme.example/chi-siamo", "timestamp": "20261020000000",
                                    "filename": "crawl/a.warc.gz", "offset": "100", "length": "50"}))
        return cc_routes(url, params, headers)

    people = a.CommonCrawlSource(get=router(routes, []), sleep=lambda s: None, today=TODAY).search(target())
    assert [p.full_name for p in people] == ["Mario Rossi"]


def test_commoncrawl_all_indexes_down():
    def routes(url, params, headers):
        return Resp(status=502) if url.startswith("https://index.example/") else cc_routes(url, params, headers)

    with pytest.raises(SourceError, match="Indici di Common Crawl non disponibili.*CC-MAIN-2026-47"):
        a.CommonCrawlSource(get=router(routes, []), sleep=lambda s: None).search(target())
