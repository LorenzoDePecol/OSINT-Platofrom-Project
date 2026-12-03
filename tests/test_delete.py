"""Eliminazione di job e profili: singola, multipla dalla dashboard, job in corso o bloccati."""
from fastapi.testclient import TestClient

from app import audit, companies, jobs, retention
from app.main import app
from app.sources import Finding, Person

client = TestClient(app)


def company(domain="acme.example"):
    return companies.create_company("Acme " + domain, domain, authorized=True)


def make_job(cid, status="done"):
    jid = jobs.create_job(cid, ["demo"])
    with jobs.connect() as c:
        c.execute("UPDATE jobs SET status=? WHERE id=?", (status, jid))
    return jid


def exists(jid):
    return jobs.get_job(jid) is not None


def test_dashboard_has_checkboxes_and_bulk_form():
    a = company()
    page = client.get("/companies").text
    assert 'action="/companies/delete"' in page and f'name="company_ids" value="{a}"' in page


def test_bulk_delete_companies_with_message_and_audit():
    a, b, keep = company("a.example"), company("b.example"), company("k.example")
    make_job(a)
    r = client.post("/companies/delete", data={"company_ids": [a, b]}, follow_redirects=False)
    assert r.status_code == 303 and "msg=" in r.headers["location"]
    assert [c["id"] for c in companies.list_companies()] == [keep]
    page = client.get(r.headers["location"]).text
    assert "Eliminati: 2" in page
    assert [x["action"] for x in audit.entries() if x["action"] == "company_deleted"] == ["company_deleted"] * 2


def test_active_jobs_block_deletion_unless_forced():
    cid = company()
    running = make_job(cid, "running")
    r = client.post("/companies/delete", data={"company_ids": [cid]}, follow_redirects=True)
    assert "Non eliminati" in r.text and companies.get_company(cid) is not None
    assert client.post(f"/companies/{cid}/delete").status_code == 409
    client.post("/companies/delete", data={"company_ids": [cid], "force": "1"})
    assert companies.get_company(cid) is None and not exists(running)


def test_bulk_delete_jobs_only_of_that_company():
    a, b = company("a.example"), company("b.example")
    j1, j2, other = make_job(a), make_job(a), make_job(b)
    r = client.post(f"/companies/{a}/jobs/delete", data={"job_ids": [j1, other]}, follow_redirects=True)
    assert "Eliminati: 1" in r.text
    assert not exists(j1) and exists(j2) and exists(other)  # il job di un altro profilo non si tocca


def test_bulk_delete_jobs_skips_active_and_force_removes_stuck_ones():
    cid = company()
    done, stuck = make_job(cid), make_job(cid, "running")
    r = client.post(f"/companies/{cid}/jobs/delete", data={"job_ids": [done, stuck]}, follow_redirects=True)
    assert "Eliminati: 1" in r.text and "Non eliminati" in r.text and exists(stuck)
    client.post(f"/companies/{cid}/jobs/delete", data={"job_ids": [stuck], "force": "1"})
    assert not exists(stuck)


def test_single_job_delete_of_running_job_needs_force():
    cid = company()
    jid = make_job(cid, "pending")
    assert client.post(f"/jobs/{jid}/delete").status_code == 409
    r = client.post(f"/jobs/{jid}/delete", data={"force": "1"}, follow_redirects=False)
    assert r.status_code == 303 and not exists(jid)
    page = client.get(f"/jobs/{make_job(cid, 'running')}").text
    assert "annullandola" in page and 'name="force"' in page


def test_deleting_removes_people_emails_and_findings():
    cid = company()
    jid = make_job(cid)
    jobs._store_people(jid, [Person("Mario", "Rossi", "CEO")])
    jobs._store_findings(jid, "x", [Finding("spf", "SPF", "", "low")])
    assert retention.delete_company(cid) is True
    with jobs.connect() as c:
        for table in ("jobs", "job_people", "job_findings", "job_sources"):
            assert c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
    assert retention.delete_company(cid) is False  # gia' eliminato


def test_unknown_ids_are_ignored():
    r = client.post("/companies/delete", data={"company_ids": [999]}, follow_redirects=True)
    assert r.status_code == 200 and "Eliminati: 0" in r.text
    assert client.post("/companies/999/jobs/delete", data={"job_ids": [1]}).status_code == 404
