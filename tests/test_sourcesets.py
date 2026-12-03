"""Scelta delle fonti: gruppi, demo solo su domini fittizi, preset, ultima selezione."""
from fastapi.testclient import TestClient

from app import settings, sourcesets
from app.main import app

client = TestClient(app)


def _company(domain="acme.example"):
    r = client.post("/companies", data={"name": "Acme", "domain": domain, "authorized": "on", "auth_note": "test"})
    return r.headers["HX-Redirect"].rsplit("/", 1)[1]


def test_demo_only_on_reserved_domains(monkeypatch):
    assert "demo" in [s["name"] for s in sourcesets.available("acme.example")]
    assert "demo" not in [s["name"] for s in sourcesets.available("acme.it")]
    monkeypatch.setenv("OSINT_DEMO", "1")
    assert "demo" in [s["name"] for s in sourcesets.available("acme.it")]


def test_groups_and_missing_key():
    by = {s["name"]: s for s in sourcesets.available("acme.it")}
    assert by["dorks"]["group"] == "passive" and by["website"]["group"] == "active"
    assert "Hunter" in by["hunter"]["missing"]
    settings.set_value("apikey.hunter", "k")
    assert sourcesets.missing("hunter") == ""
    assert sourcesets.group_of("nuova_fonte") == "active"


def test_builtin_presets():
    p = {x["name"]: x["sources"] for x in sourcesets.builtin_presets("acme.it")}
    assert "demo" not in p["Tutte"] and "hunter" not in p["Tutte"]  # hunter senza chiave
    assert set(p["Solo passive"]) <= {n for n, g in sourcesets.SOURCE_GROUP.items() if g == "passive"}
    assert "website" not in p["Solo passive"] and "Demo" not in p
    assert {x["name"] for x in sourcesets.builtin_presets("acme.example")} >= {"Demo"}


def test_user_presets_crud():
    sourcesets.save_preset("  Veloce   ", ["dorks", "github", "dorks"])
    assert sourcesets.user_presets() == [{"name": "Veloce", "sources": ["dorks", "github"]}]
    sourcesets.save_preset("Veloce", ["website"])  # sovrascrive
    assert sourcesets.user_presets()[0]["sources"] == ["website"]
    for name, sources in (("", ["dorks"]), ("x" * 41, ["dorks"]), ("ok", []), ("ok", ["boh"])):
        try:
            sourcesets.save_preset(name, sources)
            raise AssertionError((name, sources))
        except sourcesets.PresetError:
            pass
    assert sourcesets.delete_preset("Veloce") and not sourcesets.delete_preset("Veloce")


def test_preset_limit(monkeypatch):
    monkeypatch.setattr(sourcesets, "MAX_PRESETS", 2)
    sourcesets.save_preset("a", ["dorks"])
    sourcesets.save_preset("b", ["dorks"])
    sourcesets.save_preset("a", ["github"])  # aggiornare un preset esistente e' sempre possibile
    try:
        sourcesets.save_preset("c", ["dorks"])
        raise AssertionError
    except sourcesets.PresetError:
        pass


def test_initial_selection():
    assert sourcesets.initial_selection("acme.example", None) == ["demo"]
    assert sourcesets.initial_selection("acme.it", None) == []
    assert sourcesets.initial_selection("acme.it", "dorks,demo,hunter,sparita") == ["dorks"]


def test_page_and_routes():
    cid = _company("acme.it")
    page = client.get(f"/companies/{cid}/search").text
    assert "Seleziona tutte" in page and "Solo passive" in page and 'value="demo"' not in page
    r = client.post(f"/companies/{cid}/jobs", data={"sources": ["demo"]})
    assert r.status_code == 400 and "fittizi" in r.text
    assert client.post("/source-presets", data={"preset_name": "Mio", "sources": ["dorks"]}).status_code == 200
    assert "Mio" in client.get(f"/companies/{cid}/search").text
    assert client.post("/source-presets", data={"preset_name": "Vuoto"}).status_code == 400
    assert client.post("/source-presets/delete", data={"preset_name": "Mio"}).status_code == 200
    assert client.post("/source-presets/delete", data={"preset_name": "Mio"}).status_code == 404


def test_last_job_selection_is_restored():
    cid = _company("acme.example")
    client.post(f"/companies/{cid}/jobs", data={"sources": ["demo", "github"]})
    page = client.get(f"/companies/{cid}/search").text
    assert '["demo", "github"]' in page or '[&#34;demo&#34;' in page or '"demo", "github"' in page
