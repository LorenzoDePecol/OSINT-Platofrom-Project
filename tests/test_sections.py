"""Sezioni del menù laterale: pagine, voce attiva, stati vuoti e scorciatoie ai risultati."""
from fastapi.testclient import TestClient

from app import companies, jobs
from app.main import app

client = TestClient(app)
PAGES = {"/": "home", "/companies": "companies", "/companies/new": "companies", "/searches": "searches",
         "/searches/new": "searches", "/reports": "reports", "/audit": "audit", "/settings": "settings"}


def _active(page: str) -> str:
    """Indirizzo della voce di menù evidenziata."""
    before = page.split('aria-current="page"')[0]
    return before.rsplit('href="', 1)[1].split('"')[0]


def _done_job() -> tuple[int, int]:
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["demo"])
    jobs.run_job(jid)
    return cid, jid


def test_every_section_renders_and_highlights_its_menu_entry():
    _done_job()
    for url, key in PAGES.items():
        r = client.get(url)
        assert r.status_code == 200, url
        assert _active(r.text) == ("/" if key == "home" else f"/{key}"), url


def test_empty_results_sections():
    for url in ("/people", "/exposure"):
        r = client.get(url)
        assert r.status_code == 200 and "Ancora nessun risultato" in r.text
    assert "Prima serve" in client.get("/searches/new").text


def test_people_section_opens_latest_results():
    _, jid = _done_job()
    r = client.get("/people", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"/jobs/{jid}?view=persone"
    page = client.get(r.headers["location"]).text
    assert _active(page) == "/people" and 'data-initial="persone"' in page
    assert 'data-initial="all"' in client.get(f"/jobs/{jid}?view=boh").text


def test_search_history_and_bulk_delete():
    cid, jid = _done_job()
    assert f"/jobs/{jid}" in client.get("/searches").text
    assert f"/jobs/{jid}" in client.get("/").text
    r = client.post("/searches/delete", data={"job_ids": [jid, 999]}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/searches?msg=")
    assert jobs.list_jobs(cid) == []


def test_search_page_for_unauthorized_company():
    cid = companies.create_company("Beta", "beta.example", authorized=False)
    assert "autorizzazione mancante" in client.get(f"/companies/{cid}/search").text
    assert client.get("/companies/999/search").status_code == 404
