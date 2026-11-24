import csv
import io
import json

from fastapi.testclient import TestClient

from app import companies, emails, export, jobs
from app.main import app

client = TestClient(app)


def _setup():
    cid = companies.create_company("Acme", "acme.example", authorized=True, auth_note="azienda fittizia")
    jid = jobs.create_job(cid, ["demo"])
    jobs.run_job(jid)
    pid = next(p["id"] for p in jobs.job_people(jid) if p["last"] == "Rossi")
    emails.generate_for_job(jid, [pid], ["first.last", "flast"], False)
    flast = next(e["id"] for e in emails.job_emails(jid) if e["pattern"] == "flast")
    emails.set_state(flast, "discarded")
    return cid, jid


def test_safe_cell():
    assert export.safe_cell("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")"
    assert export.safe_cell("-1+1") == "'-1+1" and export.safe_cell("Mario") == "Mario"
    assert export.safe_cell(None) == ""


def test_job_json_excludes_discarded():
    _, jid = _setup()
    r = client.get(f"/jobs/{jid}/export.json")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    data = json.loads(r.text)
    assert data["company"]["domain"] == "acme.example" and len(data["people"]) == 5
    rossi = next(p for p in data["people"] if p["last"] == "Rossi")
    assert [e["address"] for e in rossi["emails"]] == ["mario.rossi@acme.example"]  # pubblica + first.last
    assert rossi["emails"][0]["pattern"] == "public" and rossi["sources"] == ["demo"]
    everything = json.loads(client.get(f"/jobs/{jid}/export.json?all=1").text)
    assert len(next(p for p in everything["people"] if p["last"] == "Rossi")["emails"]) == 2


def test_csv_one_row_per_email_and_company_scope():
    cid, jid = _setup()
    r = client.get(f"/jobs/{jid}/export.csv")
    assert r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text.lstrip("﻿"))))
    assert len(rows) == 5 and {row["email"] for row in rows} >= {"mario.rossi@acme.example", ""}
    jobs.run_job(jobs.create_job(cid, ["demo"]))  # secondo job dello stesso profilo
    data = json.loads(client.get(f"/companies/{cid}/export.json").text)
    assert len(data["people"]) == 10 and data["scope"] == "profilo completo"
    assert client.get(f"/jobs/{jid}/export.xml").status_code == 404
    assert client.get("/jobs/999/export.csv").status_code == 404
