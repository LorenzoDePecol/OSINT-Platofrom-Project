"""Esclusione delle persone, motivo dell'esclusione e confronto tra due ricerche."""
import json
from urllib.parse import quote

from fastapi.testclient import TestClient

from app import audit, companies, compare, emails, jobs, overview, report
from app.main import app
from app.sources import REGISTRY, Finding, Person

client = TestClient(app)


class Staff:
    name, label = "review_test", "Fonte di prova"

    def __init__(self, people, findings):
        self.people, self.findings = people, findings

    def search(self, target):
        target.findings.extend(Finding(k, t, "dettaglio", s) for k, t, s in self.findings)
        return [Person(first, last, role) for first, last, role in self.people]


MARIO, ANNA, LUCA = ("Mario", "Rossi", "CEO"), ("Anna", "Verdi", "Developer"), ("Luca", "Neri", "Sales")


def _run(cid, monkeypatch, people, findings=()):
    monkeypatch.setitem(REGISTRY, "review_test", Staff(people, list(findings)))
    jid = jobs.create_job(cid, ["review_test"])
    jobs.run_job(jid)
    return jid


def _person(jid, last):
    return next(p for p in jobs.job_people(jid) if p["last"] == last)


def test_excluded_person_leaves_report_export_and_emails(monkeypatch):
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = _run(cid, monkeypatch, [MARIO, ANNA])
    mario = _person(jid, "Rossi")
    emails.generate_for_job(jid, [p["id"] for p in jobs.job_people(jid)], ["first.last"], False)

    r = client.post(f"/people/{mario['id']}/exclude", data={"excluded": "1"},
                    headers={"HX-Prompt": quote("non lavora piu' qui"), "HX-Prompt-URI-AutoEncoded": "true"})
    assert r.status_code == 200 and r.text.lstrip().startswith("<tr") and "non lavora" in r.text
    built = report.build(cid, include_names=True)
    assert built["people_count"] == 1 and built["excluded_people"] == 1 and built["high_value"] == 0
    assert built["emails"]["total"] == 1
    assert "Mario" not in client.get(f"/companies/{cid}/report?nomi=1").text
    exported = json.loads(client.get(f"/jobs/{jid}/export.json").text)["people"]
    assert [p["last"] for p in exported] == ["Verdi"]
    assert len(json.loads(client.get(f"/jobs/{jid}/export.json?all=1").text)["people"]) == 2
    assert overview.totals()["people"] == 1 and overview.company_stats()[cid]["people"] == 1
    assert "persona esclusa" in client.get(f"/jobs/{jid}").text
    assert len(emails.start_smtp_check(jid)) == 1  # nessuna verifica sugli indirizzi di chi e' escluso

    again = _run(cid, monkeypatch, [MARIO, ANNA])  # ritrovata: resta esclusa, col motivo
    assert _person(again, "Rossi")["excluded"] == 1 and "non lavora" in _person(again, "Rossi")["excluded_reason"]
    client.post(f"/people/{mario['id']}/exclude", data={"excluded": "0"})
    assert not _person(again, "Rossi")["excluded"] and report.build(cid)["people_count"] == 2
    details = [e["detail"] for e in audit.entries() if e["action"].startswith("person_")]
    assert len(details) == 2 and not any("Mario" in d or "lavora" in d for d in details)
    assert client.post("/people/999/exclude", data={"excluded": "1"}).status_code == 404


def test_finding_reason_is_shown_and_inherited(monkeypatch):
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    found = [("dmarc", "DMARC assente", "high")]
    jid = _run(cid, monkeypatch, [], found)
    fid = jobs.job_findings(jid)[0]["id"]
    r = client.post(f"/findings/{fid}/exclude", data={"excluded": "1"}, headers={"HX-Prompt": "falso positivo"})
    assert "Motivo dell'esclusione" in r.text.replace("&#39;", "'") and "falso positivo" in r.text
    assert jobs.job_findings(_run(cid, monkeypatch, [], found))[0]["excluded_reason"] == "falso positivo"


def test_compare_two_searches(monkeypatch):
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    first = _run(cid, monkeypatch, [MARIO, ANNA], [("spf", "SPF assente", "medium")])
    assert compare.build(jobs.get_job(first)) is None
    second = _run(cid, monkeypatch, [MARIO, LUCA], [("dmarc", "DMARC assente", "high")])
    diff = compare.build(jobs.get_job(second))
    assert diff["other"]["id"] == first and diff["people"] == {_person(second, "Neri")["id"]}
    assert diff["gone"]["people"] == ["Anna Verdi"] and diff["gone"]["findings"] == ["SPF assente"]
    page = client.get(f"/jobs/{second}").text
    assert 'id="compare-select"' in page and 'data-new="1"' in page and "Anna Verdi" in page
    assert 'data-new="1"' not in client.get(f"/jobs/{second}?compare=0").text
    older = client.get(f"/jobs/{first}?compare={second}").text
    assert 'data-new="1"' in older and "Luca Neri" in older
    # i frammenti richiesti da htmx rispettano la ricerca scelta nella pagina
    r = client.post(f"/people/{_person(second, 'Neri')['id']}/exclude", data={"excluded": "1"},
                    headers={"HX-Current-URL": f"http://testserver/jobs/{second}?compare=0"})
    assert 'data-new="1"' not in r.text
