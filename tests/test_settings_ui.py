from fastapi.testclient import TestClient

from app import engines, settings
from app.main import app

client = TestClient(app)
SECRET = "sk-SEGRETO-123"


def test_page_renders_without_keys():
    r = client.get("/settings")
    assert r.status_code == 200 and "SerpAPI" in r.text and "non configurato" in r.text


def test_save_never_echoes_secret():
    r = client.post("/settings/engine/serpapi", data={"api_key": SECRET})
    assert r.headers["HX-Refresh"] == "true"
    page = client.get("/settings").text
    assert SECRET not in page and "mantenerla" in page
    assert settings.get("engine.serpapi.api_key") == SECRET


def test_blank_keeps_existing_value_and_cx_is_shown():
    client.post("/settings/engine/google_cse", data={"api_key": SECRET, "cx": "abc123"})
    client.post("/settings/engine/google_cse", data={"api_key": "", "cx": "abc999"})
    assert settings.get("engine.google_cse.api_key") == SECRET
    page = client.get("/settings").text
    assert "abc999" in page and SECRET not in page  # cx non è un segreto


def test_unknown_engine_and_long_value():
    assert client.post("/settings/engine/boh", data={"api_key": "x"}).status_code == 404
    assert client.post("/settings/engine/brave", data={"api_key": "x" * 501}).status_code == 400


def test_set_active_requires_configured():
    assert client.post("/settings/active", data={"engine": "brave"}).status_code == 400
    assert client.post("/settings/active", data={"engine": "nope"}).status_code == 400
    client.post("/settings/engine/brave", data={"api_key": "k"})
    assert client.post("/settings/active", data={"engine": "brave"}).status_code == 200
    assert engines.active_engine_id() == "brave"
    assert client.post("/settings/active", data={"engine": "ddg"}).status_code == 200


def test_delete_clears_keys_and_active_choice():
    client.post("/settings/engine/brave", data={"api_key": "k"})
    client.post("/settings/active", data={"engine": "brave"})
    client.post("/settings/engine/brave/delete")
    assert settings.get("engine.brave.api_key") is None and settings.get("dork.engine") is None


def test_test_endpoint_not_configured_and_error_has_no_key(monkeypatch):
    r = client.post("/settings/engine/brave/test")
    assert r.status_code == 400 and "non configurate" in r.text

    def boom(self, query):
        raise engines.EngineError("Quota o rate limit esauriti (HTTP 429)")

    client.post("/settings/engine/serpapi", data={"api_key": SECRET})
    monkeypatch.setattr(engines.SerpApi, "search", boom)
    r = client.post("/settings/engine/serpapi/test")
    assert r.status_code == 400 and "429" in r.text and SECRET not in r.text
    monkeypatch.setattr(engines.SerpApi, "search", lambda self, q: [engines.Hit("a", "b", "c")])
    assert "1 risultati" in client.post("/settings/engine/serpapi/test").text
    assert client.post("/settings/engine/boh/test").status_code == 404


def test_company_page_shows_active_engine():
    resp = client.post("/companies", data={"name": "A", "domain": "a.example", "authorized": "1"})
    cid = resp.headers["HX-Redirect"].rsplit("/", 1)[1]
    assert "DuckDuckGo" in client.get(f"/companies/{cid}/search").text
    client.post("/settings/engine/brave", data={"api_key": "k"})
    assert "Brave Search API" in client.get(f"/companies/{cid}/search").text


def test_source_api_keys_never_echoed(monkeypatch):
    from app import apikeys

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setenv("HUNTER_API_KEY", "dal-env")
    assert apikeys.origin("github") == "" and apikeys.origin("hunter") == "env"
    assert client.post("/settings/apikey/github", data={"value": SECRET}).headers["HX-Refresh"] == "true"
    page = client.get("/settings").text
    assert SECRET not in page and "dal-env" not in page and "da .env" in page
    assert apikeys.get("github") == SECRET and apikeys.get("hunter") == "dal-env"
    client.post("/settings/apikey/github", data={"value": ""})  # vuoto = mantieni
    assert apikeys.get("github") == SECRET
    client.post("/settings/apikey/github/delete")
    assert apikeys.get("github") == ""
    assert client.post("/settings/apikey/boh", data={"value": "x"}).status_code == 404
    assert client.post("/settings/apikey/github", data={"value": "x" * 501}).status_code == 400


def test_migrations_are_idempotent(tmp_path, monkeypatch):
    import sqlite3

    from app import db

    path = tmp_path / "old.db"
    old = sqlite3.connect(path)  # schema della prima versione, senza le colonne nuove
    old.execute("CREATE TABLE companies (id INTEGER PRIMARY KEY, name TEXT, domain TEXT UNIQUE)")
    old.commit()
    old.close()
    monkeypatch.setenv("OSINT_DB", str(path))
    for _ in range(2):
        db._ready.discard(str(path.resolve()))
        with db.connect() as c:
            cols = {r["name"] for r in c.execute("PRAGMA table_info(companies)")}
    assert {"github_org", "email_pattern", "email_pattern_source"} <= cols


def test_cache_section_and_clear():
    assert "Cache delle ricerche" in client.get("/settings").text
    r = client.post("/settings/cache/clear")
    assert r.status_code == 200 and "Cache svuotata (0" in r.text
