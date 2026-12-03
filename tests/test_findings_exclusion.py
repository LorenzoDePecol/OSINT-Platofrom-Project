"""Esclusione di un'informazione dal report: pagina, report, export, conteggi e ricerche successive."""
import json

from fastapi.testclient import TestClient

from app import audit, companies, jobs, overview, report
from app.main import app
from app.sources import REGISTRY, Finding

client = TestClient(app)
TITLE = "DMARC assente per Mario"


class Posture:
    name, label = "posture_test", "Fonte di prova"

    def search(self, target):
        target.findings.append(Finding("dmarc", TITLE, "dettaglio", "high"))
        return []


def _run(cid: int) -> int:
    jid = jobs.create_job(cid, ["posture_test"])
    jobs.run_job(jid)
    return jid


def test_exclude_and_include_again(monkeypatch):
    monkeypatch.setitem(REGISTRY, "posture_test", Posture())
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    other = companies.create_company("Beta", "beta.example", authorized=True)
    jid, other_jid = _run(cid), _run(other)
    fid = jobs.job_findings(jid)[0]["id"]

    r = client.post(f"/findings/{fid}/exclude", data={"excluded": "1"})
    assert r.status_code == 200 and "Rimetti nel report" in r.text and "fuori dal report" in r.text
    assert "fuori dal report" in client.get(f"/jobs/{jid}").text  # resta visibile nella ricerca
    built = report.build(cid)
    assert built["excluded_count"] == 1 and built["top"] == [] and built["risk"] == "Basso"
    assert built["recommendations"] == []
    page = client.get(f"/companies/{cid}/report").text
    assert TITLE not in page and "escluse dall'analista" in page
    assert json.loads(client.get(f"/companies/{cid}/export.json").text)["findings"] == []
    assert json.loads(client.get(f"/jobs/{jid}/export.json?all=1").text)["findings"]
    assert overview.company_stats()[cid]["serious"] == 0
    assert overview.company_stats()[other]["serious"] == 1  # le altre aziende non cambiano
    assert not jobs.job_findings(other_jid)[0]["excluded"]

    again = _run(cid)  # una nuova ricerca ritrova l'informazione: resta esclusa
    assert jobs.job_findings(again)[0]["excluded"] == 1

    r = client.post(f"/findings/{fid}/exclude", data={"excluded": "0"})
    assert "Escludi dal report" in r.text
    assert report.build(cid)["excluded_count"] == 0 and not jobs.job_findings(again)[0]["excluded"]
    entries = [dict(e) for e in audit.entries() if e["action"].startswith("finding_")]
    assert [e["action"] for e in entries] == ["finding_included", "finding_excluded"]
    assert all("Mario" not in e["detail"] for e in entries)


def test_unknown_finding():
    assert client.post("/findings/999/exclude", data={"excluded": "1"}).status_code == 404
