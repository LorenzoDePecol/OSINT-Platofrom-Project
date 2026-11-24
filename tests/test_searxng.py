"""Motore SearXNG: test senza rete (requests.get simulato)."""
import pytest
import requests

from app import engines, settings
from app.engines import EngineError

# forma reale di una risposta JSON di SearXNG (campi ridotti)
SAMPLE = {
    "query": 'site:linkedin.com/in "Acme"',
    "results": [
        {"title": "Mario Rossi - Sviluppatore - Acme | LinkedIn", "content": "Acme · Milano",
         "url": "https://it.linkedin.com/in/mario-rossi", "engines": ["google", "duckduckgo"]},
        {"title": "senza url", "content": "x", "url": ""},
    ],
    "unresponsive_engines": [],
}


def sx(url: str) -> engines.SearXng:
    """Motore con pausa finta: con la paginazione i test non devono aspettare OSINT_SEARXNG_DELAY."""
    return engines.SearXng(url, sleep=lambda s: None)


class Resp:
    def __init__(self, status=200, data=None, bad_json=False):
        self.status_code, self._data, self._bad = status, data if data is not None else {}, bad_json

    def json(self):
        if self._bad:
            raise ValueError("no json")
        return self._data


def fake_get(resp=None, exc=None, calls=None):
    def _get(url, params=None, headers=None, timeout=None):
        if calls is not None:
            calls.append((url, params, headers))
        if exc:
            raise exc
        return resp

    return _get


def test_parser_skips_results_without_url():
    assert engines.parse_searxng(SAMPLE) == [
        engines.Hit("Mario Rossi - Sviluppatore - Acme | LinkedIn", "Acme · Milano",
                    "https://it.linkedin.com/in/mario-rossi")]
    assert engines.parse_searxng({}) == []


def test_request_uses_json_format_and_normalized_url(monkeypatch):
    calls = []
    monkeypatch.setattr(requests, "get", fake_get(Resp(data=SAMPLE), calls=calls))
    hits = sx(" http://searxng:8080/ ").search('site:linkedin.com/in "Acme"')
    url, params, _ = calls[-1]
    assert url == "http://searxng:8080/search"
    assert params["format"] == "json" and params["q"] == 'site:linkedin.com/in "Acme"'
    assert len(hits) == 1


@pytest.mark.parametrize("bad", ["", "searxng:8080", "ftp://host", "http://"])
def test_invalid_url(bad):
    with pytest.raises(EngineError, match="http"):
        sx(bad)


@pytest.mark.parametrize("status,fragment", [(403, "json"), (429, "limiter"), (500, "HTTP 500")])
def test_http_errors_explain_the_fix(monkeypatch, status, fragment):
    monkeypatch.setattr(requests, "get", fake_get(Resp(status)))
    with pytest.raises(EngineError, match=fragment):
        sx("http://127.0.0.1:8888").search("q")


def test_unreachable_and_not_json(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(exc=requests.ConnectionError("refused")))
    with pytest.raises(EngineError, match="non raggiungibile"):
        sx("http://127.0.0.1:8888").search("q")
    monkeypatch.setattr(requests, "get", fake_get(Resp(bad_json=True)))
    with pytest.raises(EngineError, match="non valida"):
        sx("http://127.0.0.1:8888").search("q")


def test_all_upstream_engines_blocked_is_an_error(monkeypatch):
    monkeypatch.setenv("OSINT_SEARXNG_ENGINES", "google cse, duckduckgo")
    data = {"results": [], "unresponsive_engines": [["google cse", "CAPTCHA"], ["duckduckgo", "access denied"]]}
    monkeypatch.setattr(requests, "get", fake_get(Resp(data=data)))
    with pytest.raises(EngineError, match=r"tutti i motori.*google cse \(CAPTCHA\), duckduckgo"):
        sx("http://127.0.0.1:8888").search("q")


def test_partial_block_with_zero_results_is_a_valid_empty_answer(monkeypatch):
    # caso reale: azienda senza profili indicizzati, DuckDuckGo bloccato ma Google CSE ha risposto (0 risultati)
    monkeypatch.setenv("OSINT_SEARXNG_ENGINES", "google cse,duckduckgo")
    data = {"results": [], "unresponsive_engines": [["duckduckgo", "Suspended: access denied"]]}
    monkeypatch.setattr(requests, "get", fake_get(Resp(data=data)))
    assert sx("http://127.0.0.1:8888").search("q") == []
    monkeypatch.setattr(requests, "get", fake_get(Resp(data={"results": [], "unresponsive_engines": []})))
    assert sx("http://127.0.0.1:8888").search("q") == []


def test_upstream_engines_sent_explicitly(monkeypatch):
    calls = []
    monkeypatch.setattr(requests, "get", fake_get(Resp(data=SAMPLE), calls=calls))
    sx("http://x").search("q")
    assert calls[-1][1]["engines"] == engines.SearXng.DEFAULT_ENGINES
    monkeypatch.setenv("OSINT_SEARXNG_ENGINES", " yahoo , bing ,")
    sx("http://x").search("q")
    assert calls[-1][1]["engines"] == "yahoo,bing"


def test_delay_from_env(monkeypatch):
    assert sx("http://x").delay == 3
    monkeypatch.setenv("OSINT_SEARXNG_DELAY", "0.5")
    assert sx("http://x").delay == 0.5


def test_configured_from_env_and_ui_wins(monkeypatch):
    spec = engines.SPEC_BY_ID["searxng"]
    monkeypatch.delenv("OSINT_SEARXNG_URL", raising=False)
    assert not engines.is_configured(spec)
    assert engines.active_engine_id() == "ddg"
    monkeypatch.setenv("OSINT_SEARXNG_URL", "http://searxng:8080")
    assert engines.is_configured(spec)
    assert engines.active_engine_id() == "searxng"  # in Docker e' il motore predefinito
    assert engines.build("searxng").url == "http://searxng:8080"
    settings.set_value("engine.searxng.url", "http://127.0.0.1:8888")
    assert engines.build("searxng").url == "http://127.0.0.1:8888"  # il valore salvato da UI ha la precedenza


def test_api_engine_still_preferred_when_configured(monkeypatch):
    monkeypatch.setenv("OSINT_SEARXNG_URL", "http://searxng:8080")
    settings.set_value("engine.serpapi.api_key", "k")
    assert engines.active_engine_id() == "serpapi"  # il primo configurato in SPECS
    settings.set_value("dork.engine", "searxng")
    assert engines.active_engine_id() == "searxng"  # scelta esplicita dell'utente


# ---- paginazione ----------------------------------------------------------------------------------------------

def hit(n: int) -> dict:
    return {"title": f"t{n}", "content": "", "url": f"https://example.org/{n}"}


def paged_get(pages: dict, calls: list):
    """pages: numero di pagina -> Resp; le pagine mancanti sono vuote."""
    def _get(url, params=None, headers=None, timeout=None):
        calls.append(params["pageno"])
        return pages.get(params["pageno"], Resp(data={"results": [], "unresponsive_engines": []}))
    return _get


def test_reads_pages_until_no_new_results(monkeypatch):
    calls, sleeps = [], []
    monkeypatch.setattr(requests, "get", paged_get({
        1: Resp(data={"results": [hit(1), hit(2), hit(3)]}),
        2: Resp(data={"results": [hit(3), hit(4), hit(5)]}),   # 3 gia' visto
        3: Resp(data={"results": [hit(4)]}),                   # niente di nuovo: stop
    }, calls))
    hits = engines.SearXng("http://x", sleep=sleeps.append).search("q")
    assert [h.url for h in hits] == [f"https://example.org/{n}" for n in (1, 2, 3, 4, 5)]
    assert calls == [1, 2, 3] and len(sleeps) == 2 and all(s >= 3 for s in sleeps)


def test_pages_setting_and_early_stop(monkeypatch):
    calls = []
    monkeypatch.setattr(requests, "get", paged_get({1: Resp(data={"results": [hit(1)]}),
                                                    2: Resp(data={"results": [hit(1)]})}, calls))
    sx("http://x").search("q")
    assert calls == [1, 2]  # la pagina 2 ripete la 1: inutile chiedere la 3
    calls.clear()
    monkeypatch.setenv("OSINT_SEARXNG_PAGES", "1")
    sx("http://x").search("q")
    assert calls == [1]
    monkeypatch.setenv("OSINT_SEARXNG_PAGES", "0")
    assert sx("http://x").pages == 1


@pytest.mark.parametrize("page2", [
    Resp(500),
    Resp(data={"results": [], "unresponsive_engines": [[e, "CAPTCHA"] for e in engines.SearXng.DEFAULT_ENGINES.split(",")]}),
])
def test_error_after_first_page_keeps_results(monkeypatch, page2):
    calls = []
    monkeypatch.setattr(requests, "get", paged_get({1: Resp(data={"results": [hit(1), hit(2)]}), 2: page2}, calls))
    assert len(sx("http://x").search("q")) == 2 and calls == [1, 2]


def test_dork_query_count_depends_on_quota(monkeypatch):
    from app.sources.dorks import build_queries, max_queries

    every = len(build_queries("Acme", 99))
    assert every == 6
    assert max_queries(engines.Cached(sx("http://x"))) == every  # SearXNG: nessuna quota
    assert max_queries(engines.Cached(engines.SerpApi("k"))) == 3  # API: protegge il piano gratuito
    monkeypatch.setenv("OSINT_DORK_MAX_QUERIES", "2")
    assert max_queries(engines.Cached(sx("http://x"))) == 2
