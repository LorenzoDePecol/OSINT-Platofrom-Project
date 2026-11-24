import pytest
import requests

from app import engines, settings
from app.engines import EngineError

SECRET = "sk-SEGRETO-123"


class Resp:
    def __init__(self, status=200, data=None, bad_json=False):
        self.status_code, self._data, self._bad = status, data or {}, bad_json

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


def test_parsers():
    assert engines.parse_serpapi({"organic_results": [{"title": "t", "snippet": "s", "link": "l"}]}) == [
        engines.Hit("t", "s", "l")]
    assert engines.parse_brave({"web": {"results": [{"title": "t", "description": "d", "url": "u"}]}}) == [
        engines.Hit("t", "d", "u")]
    assert engines.parse_google_cse({"items": [{"title": "t", "snippet": "s", "link": "l"}]}) == [
        engines.Hit("t", "s", "l")]
    assert engines.parse_serpapi({}) == engines.parse_brave({}) == engines.parse_google_cse({}) == []


def test_engines_build_requests(monkeypatch):
    calls = []
    monkeypatch.setattr(requests, "get", fake_get(Resp(data={"organic_results": []}), calls=calls))
    engines.SerpApi("K").search("q")
    assert calls[-1][1]["api_key"] == "K" and calls[-1][1]["q"] == "q"
    monkeypatch.setattr(requests, "get", fake_get(Resp(data={}), calls=calls))
    engines.Brave("B").search("q")
    assert calls[-1][2]["X-Subscription-Token"] == "B"
    engines.GoogleCse("G", "CX").search("q")
    assert calls[-1][1]["key"] == "G" and calls[-1][1]["cx"] == "CX"


@pytest.mark.parametrize("status,fragment", [
    (401, "Credenziali"), (403, "Credenziali"), (429, "Quota"), (500, "HTTP 500")])
def test_http_errors_are_neutral(monkeypatch, status, fragment):
    monkeypatch.setattr(requests, "get", fake_get(Resp(status)))
    with pytest.raises(EngineError, match=fragment):
        engines.SerpApi(SECRET).search("q")


def test_network_error_does_not_leak_key(monkeypatch):
    # il messaggio reale di requests contiene l'URL completo, chiave inclusa
    exc = requests.ConnectionError(f"HTTPSConnectionPool: /search.json?api_key={SECRET}")
    monkeypatch.setattr(requests, "get", fake_get(exc=exc))
    with pytest.raises(EngineError) as e:
        engines.SerpApi(SECRET).search("q")
    assert SECRET not in str(e.value) and SECRET not in repr(e.value.__cause__)


def test_invalid_json_and_serpapi_error(monkeypatch):
    monkeypatch.setattr(requests, "get", fake_get(Resp(bad_json=True)))
    with pytest.raises(EngineError):
        engines.Brave("k").search("q")
    monkeypatch.setattr(requests, "get", fake_get(Resp(data={"error": f"Invalid API key {SECRET}"})))
    with pytest.raises(EngineError) as e:
        engines.SerpApi(SECRET).search("q")
    assert SECRET not in str(e.value)


def test_selection_logic():
    assert engines.active_engine_id() == "ddg"  # nulla configurato
    settings.set_value("engine.brave.api_key", "k")
    assert engines.active_engine_id() == "brave"  # primo configurato
    settings.set_value("engine.google_cse.api_key", "k")
    settings.set_value("engine.google_cse.cx", "cx")
    settings.set_value("dork.engine", "google_cse")
    assert engines.active_engine_id() == "google_cse"
    settings.delete_prefix("engine.google_cse.")
    assert engines.active_engine_id() == "brave"  # la scelta non è più valida
    with pytest.raises(EngineError):
        engines.build("serpapi")  # non configurato
    with pytest.raises(EngineError):
        engines.build("boh")
    assert isinstance(engines.build("brave"), engines.Brave)


def test_google_needs_both_fields():
    settings.set_value("engine.google_cse.api_key", "k")
    assert not engines.is_configured(engines.SPEC_BY_ID["google_cse"])
