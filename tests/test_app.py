from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_index():
    r = client.get("/")
    assert r.status_code == 200 and "OSINT Platform" in r.text


def test_service_worker():
    assert client.get("/sw.js").status_code == 200


def test_search_requires_authorization():
    r = client.post("/search", data={"company": "A", "domain": "a.it", "sources": ["demo"]})
    assert r.status_code == 400


def test_search_and_emails():
    r = client.post(
        "/search", data={"company": "A", "domain": "a.it", "sources": ["demo"], "authorized": "1"}
    )
    assert r.status_code == 200 and "Rossi" in r.text
    r = client.post("/emails", data={"domain": "a.it", "names": ["Mario|Rossi"], "formats": ["first.last"]})
    assert "mario.rossi@a.it" in r.text
