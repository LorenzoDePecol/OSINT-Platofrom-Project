"""Conservazione dei dati (soglie di cancellazione) e registro delle attivita'."""
import json

import pytest
from fastapi.testclient import TestClient

from app import audit, companies, emails, jobs, retention, settings
from app.db import connect
from app.main import app

client = TestClient(app)
DEMO_NAMES = ("Mario", "Rossi", "Giulia", "Bianchi")  # la fonte demo restituisce questi nomi


@pytest.fixture
def company():
    return companies.create_company("Acme", "acme.example", authorized=True, auth_note="contratto 42")


def done_job(company_id: int, days_ago: int = 0) -> int:
    jid = jobs.create_job(company_id, ["demo"])
    jobs.run_job(jid)
    with connect() as c:
        c.execute("UPDATE jobs SET finished_at = datetime('now', ?), created_at = datetime('now', ?) WHERE id=?",
                  (f"-{days_ago} days", f"-{days_ago} days", jid))
    return jid


def count(table: str) -> int:
    with connect() as c:
        return c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


# ---- soglie -----------------------------------------------------------------------------------------------

def test_thresholds_defaults_env_and_ui(monkeypatch):
    assert retention.current() == {"retention.job_days": 90, "retention.keep_jobs": 0, "retention.audit_days": 365}
    monkeypatch.setenv("OSINT_RETENTION_DAYS", "30")
    assert retention.value("retention.job_days") == 30
    assert retention.save({"retention.job_days": "7", "retention.keep_jobs": ""}) == {"retention.job_days": 7}
    assert retention.value("retention.job_days") == 7  # il valore da UI vince sulla variabile
    assert audit.entries()[0]["action"] == "retention_changed"
    for bad in ("-1", "abc", "99999"):
        with pytest.raises(retention.RetentionError):
            retention.save({"retention.job_days": bad})


# ---- pulizia ----------------------------------------------------------------------------------------------

def test_purge_old_jobs_with_people_and_emails(company):
    settings.set_value("retention.job_days", "0")  # la pulizia a fine job cancellerebbe subito il job vecchio
    old, new = done_job(company, days_ago=120), done_job(company, days_ago=1)
    emails.generate_for_job(old, [p["id"] for p in jobs.job_people(old)], ["first.last"], False)
    assert count("emails") == 5
    settings.delete("retention.job_days")  # torna al default (90 giorni)
    assert retention.preview() == {"jobs": 1, "people": 5, "cache": 0, "audit": 0}
    n = retention.purge("test")
    assert n["jobs"] == 1 and jobs.get_job(old) is None and jobs.get_job(new) is not None
    assert count("emails") == 0 and count("job_people") == 5 and count("job_sources") == 1  # cascata
    last = audit.entries()[0]
    assert last["action"] == "purge" and "1 job, 5 persone" in last["detail"]


def test_active_jobs_are_never_purged(company):
    jid = jobs.create_job(company, ["demo"])  # pending
    with connect() as c:
        c.execute("UPDATE jobs SET created_at = datetime('now', '-400 days') WHERE id=?", (jid,))
    retention.purge()
    assert jobs.get_job(jid) is not None


def test_keep_last_n_jobs_per_company(company):
    other = companies.create_company("Beta", "beta.example", authorized=True)
    a = [done_job(company) for _ in range(3)]
    b = done_job(other)
    settings.set_value("retention.keep_jobs", "1")
    retention.purge()
    assert [jobs.get_job(j) is not None for j in a] == [False, False, True]
    assert jobs.get_job(b) is not None


def test_zero_means_no_limit(company):
    old = done_job(company, days_ago=3000)
    settings.set_value("retention.job_days", "0")
    retention.purge()
    assert jobs.get_job(old) is not None


def test_expired_search_cache_is_deleted(monkeypatch):
    with connect() as c:
        c.execute("INSERT INTO search_cache (engine, query, payload, created_at)"
                  " VALUES ('e', 'vecchia', '[]', datetime('now', '-3 days'))")
        c.execute("INSERT INTO search_cache (engine, query, payload) VALUES ('e', 'nuova', '[]')")
    retention.purge()
    with connect() as c:
        assert [r[0] for r in c.execute("SELECT query FROM search_cache")] == ["nuova"]
    monkeypatch.setenv("OSINT_CACHE_HOURS", "0")  # cache disattivata: via tutto
    retention.purge()
    assert count("search_cache") == 0


def test_old_audit_rows_and_quiet_when_nothing_to_do():
    audit.log("export", detail="vecchia")
    with connect() as c:
        c.execute("UPDATE audit_log SET at = datetime('now', '-400 days')")
    audit.log("export", detail="recente")
    retention.purge()
    details = [e["detail"] for e in audit.entries()]
    assert "vecchia" not in details and "recente" in details
    before = count("audit_log")
    assert not any(retention.purge().values()) and count("audit_log") == before  # niente riga se non cancella


def test_secure_delete_is_on():
    with connect() as c:
        assert c.execute("PRAGMA secure_delete").fetchone()[0] == 1


# ---- cancellazioni manuali --------------------------------------------------------------------------------

def test_delete_job_and_company_data(company):
    j1, j2 = done_job(company), done_job(company)
    assert retention.delete_job(j1) and jobs.get_job(j1) is None
    assert audit.entries()[0]["action"] == "job_deleted"
    running = jobs.create_job(company, ["demo"])
    with pytest.raises(retention.RetentionError):
        retention.delete_job(running)
    with pytest.raises(retention.RetentionError):
        retention.delete_company_data(company)  # c'e' un job in corso
    with connect() as c:
        c.execute("UPDATE jobs SET status='done' WHERE id=?", (running,))
    assert retention.delete_company_data(company) == 2
    assert jobs.list_jobs(company) == [] and companies.get_company(company) is not None
    assert jobs.get_job(j2) is None


# ---- registro e rotte -------------------------------------------------------------------------------------

def test_audit_trail_of_a_session_without_personal_data():
    r = client.post("/companies", data={"name": "Acme", "domain": "acme.example", "authorized": "on",
                                        "auth_note": "contratto 42"})
    cid = int(r.headers["HX-Redirect"].rsplit("/", 1)[1])
    r = client.post(f"/companies/{cid}/jobs", data={"sources": ["demo"]})
    jid = int(r.headers["HX-Redirect"].rsplit("/", 1)[1])
    client.get(f"/jobs/{jid}/export.csv")
    client.post(f"/companies/{cid}/edit", data={"name": "Acme", "domain": "acme.example", "auth_note": "scaduto"})
    actions = [e["action"] for e in audit.entries()][::-1]
    assert actions[:5] == ["company_created", "job_started", "job_finished", "export", "company_updated"]
    started = next(e for e in audit.entries() if e["action"] == "job_started")
    assert "demo" in started["detail"] and "contratto 42" in started["detail"]
    updated = next(e for e in audit.entries() if e["action"] == "company_updated")
    assert "NON confermata" in updated["detail"]
    page = client.get("/audit").text
    assert "job avviato" in page and "acme.example" in page
    everything = page + json.dumps([dict(e) for e in audit.entries()])
    assert not any(n in everything for n in DEMO_NAMES)  # mai nomi delle persone trovate


def test_delete_routes_and_settings(company):
    jid = done_job(company)
    r = client.post(f"/jobs/{jid}/delete", follow_redirects=False)
    assert r.status_code == 303 and jobs.get_job(jid) is None
    done_job(company)
    r = client.post(f"/companies/{company}/data/delete", follow_redirects=False)
    assert r.status_code == 303 and jobs.list_jobs(company) == []
    assert client.post("/jobs/9999/delete").status_code == 404
    assert "Conservazione dei dati" in client.get("/settings").text
    assert client.post("/settings/retention", data={"retention.job_days": "abc"}).status_code == 400
    assert client.post("/settings/retention", data={"retention.job_days": "10"}).status_code == 200
    assert retention.value("retention.job_days") == 10
    assert "Cancellati 0 job" in client.post("/settings/retention/purge").text
    client.post(f"/companies/{company}/delete")
    assert audit.entries()[0]["action"] == "company_deleted"
    assert audit.entries()[0]["company"] == "acme.example"  # la riga resta anche senza profilo
