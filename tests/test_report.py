"""Report di esposizione: costruzione dai dati salvati, minimizzazione dei nomi, rotte e registro. Nessuna rete."""
from fastapi.testclient import TestClient

from app import audit, companies, jobs, ner, report
from app.main import app
from app.sources import Finding, Person

client = TestClient(app)


def make_job(findings=(), people=(), sources=("dns_mail",), status="done", domain="acme.example", company=None):
    cid = company or companies.create_company("Acme", domain, authorized=True, auth_note="contratto 42")
    jid = jobs.create_job(cid, list(sources))
    jobs._store_findings(jid, sources[0], list(findings))
    jobs._store_people(jid, list(people))
    jobs._finish(jid, status)
    return cid, jid


def test_unknown_company_is_none_and_404():
    assert report.build(999) is None
    assert client.get("/companies/999/report").status_code == 404
    assert client.get("/jobs/999/report").status_code == 404


def test_empty_company_report():
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    r = report.build(cid)
    assert r["risk"] == "Basso" and r["top"] == [] and r["sections"] == [] and r["recommendations"] == []
    assert r["people_count"] == 0 and r["emails"]["total"] == 0 and r["scope"] == "0 job del profilo"
    page = client.get(f"/companies/{cid}/report")
    assert page.status_code == 200 and "Nessuna persona identificata" in page.text
    assert "Nessuna contromisura specifica" in page.text


def test_risk_is_worst_severity_and_findings_sorted():
    cid, _ = make_job([Finding("spf", "SPF assente", "nessun record", "high"),
                       Finding("subdomain", "vpn.acme.example", "", "low"),
                       Finding("dmarc", "DMARC p=none", "solo monitoraggio", "medium")])
    r = report.build(cid)
    assert r["risk"] == "Alto"
    assert [f["title"] for f in r["top"]] == ["SPF assente", "DMARC p=none"]  # solo high/medium, per gravita'
    assert [s["title"] for s in r["sections"]] == ["Posta elettronica e spoofing",
                                                   "Superficie esposta: sottodomini e tecnologie"]
    assert dict(r["severity_counts"]) == {"high": 1, "medium": 1, "low": 1}


def test_info_only_is_low_risk_without_recommendations():
    cid, _ = make_job([Finding("mail_provider", "Google Workspace", "", "info")])
    r = report.build(cid)
    assert r["risk"] == "Basso" and r["recommendations"] == []


def test_recommendations_follow_findings_in_fixed_order_without_duplicates():
    cid, _ = make_job([Finding("dmarc", "DMARC p=none", "", "medium"), Finding("spf", "SPF debole", "", "low"),
                       Finding("spf", "SPF multiplo", "", "medium"), Finding("mail_provider", "M365", "", "info")])
    recs = report.build(cid)["recommendations"]
    assert recs == [report.RECOMMENDATIONS["spf"], report.RECOMMENDATIONS["dmarc"]]


def test_latest_finding_per_kind_and_title_wins():
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    _, j1 = make_job([Finding("spf", "SPF debole", "vecchio", "medium")], company=cid)
    make_job([Finding("spf", "SPF debole", "nuovo", "low")], company=cid)
    r = report.build(cid)
    assert len(r["sections"][0]["entries"]) == 1 and r["sections"][0]["entries"][0]["detail"] == "nuovo"
    assert r["scope"] == "2 job del profilo"
    assert report.build(cid, j1)["sections"][0]["entries"][0]["detail"] == "vecchio"  # un solo job: i suoi dati


def test_unfinished_jobs_are_ignored_in_company_report_but_not_in_job_report():
    cid, jid = make_job([Finding("spf", "SPF assente", "", "high")], status="running")
    assert report.build(cid)["sections"] == []
    r = report.build(cid, jid)
    assert r["risk"] == "Alto" and r["scope"] == f"job {jid}"


def test_job_of_another_company_is_not_reported():
    _, jid = make_job([Finding("spf", "SPF assente", "", "high")])
    other = companies.create_company("Beta", "beta.example", authorized=True)
    assert report.build(other, jid)["sections"] == []


def test_people_aggregated_by_area_and_source():
    people = [Person("Mario", "Rossi", "CFO", source="website"),
              Person("Giulia", "Bianchi", "Sviluppatrice", source="dorks"),
              Person("Anna", "Verdi", "", source="website")]
    cid, _ = make_job(people=people)
    r = report.build(cid)
    assert r["people_count"] == 3 and r["high_value"] == 1  # CFO: area finanza e livello Vertice
    assert dict(r["by_area"]) == {"Finanza e amministrazione": 1, "IT e sicurezza": 1, "Ruolo non pubblico": 1}
    assert dict(r["by_source"]) == {"website": 2, "dorks": 1}
    assert r["risk"] == "Medio"  # ruoli di direzione/finanza pubblici alzano almeno a Medio
    assert report.RECOMMENDATIONS["people"] in r["recommendations"]


def test_high_value_does_not_lower_a_high_risk():
    cid, _ = make_job([Finding("spf", "SPF assente", "", "high")], [Person("Mario", "Rossi", "CEO")])
    assert report.build(cid)["risk"] == "Alto"


def test_same_person_from_several_jobs_counts_once():
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    make_job(people=[Person("Mario", "Rossi", "CFO")], company=cid)
    make_job(people=[Person("Mario", "ROSSI", "CFO")], company=cid)
    assert report.build(cid)["people_count"] == 1


def test_email_counters():
    cid, jid = make_job(people=[Person("Mario", "Rossi", "CFO", email="m.rossi@acme.example"),
                                Person("Giulia", "Bianchi", "")])
    pid = [p["id"] for p in jobs.job_people(jid)]
    with jobs.connect() as c:
        c.executemany("INSERT INTO emails (person_id, address, pattern, state, smtp) VALUES (?, ?, ?, ?, ?)",
                      [(pid[0], "m.rossi@acme.example", "public", "confirmed", ""),
                       (pid[0], "mario.rossi@acme.example", "first.last", "candidate", "valid"),
                       (pid[1], "g.bianchi@acme.example", "f.last", "discarded", "")])
    r = report.build(cid)
    assert r["emails"] == {"total": 3, "public": 1, "valid": 1, "confirmed": 1}
    assert report.RECOMMENDATIONS["smtp"] in r["recommendations"]


def test_documents_source_adds_metadata_recommendation():
    cid, _ = make_job(people=[Person("Mario", "Rossi", "", source="documents")])
    assert report.RECOMMENDATIONS["documents"] in report.build(cid)["recommendations"]


# ---- pagina e minimizzazione -----------------------------------------------------------------------------

def test_page_has_no_names_by_default_and_appendix_on_request():
    cid, jid = make_job([Finding("spf", "SPF assente", "nessun record", "high")],
                        [Person("Mario", "Rossi", "CFO", email="m.rossi@acme.example")])
    page = client.get(f"/companies/{cid}/report")
    assert page.status_code == 200
    assert "Mario" not in page.text and "m.rossi@acme.example" not in page.text and "Appendice" not in page.text
    assert "SPF assente" in page.text and "contratto 42" in page.text and "Alto" in page.text
    full = client.get(f"/companies/{cid}/report?nomi=1").text
    assert "Appendice: elenco nominativo" in full and "Mario Rossi" in full and "m.rossi@acme.example" in full
    assert "Mario" not in client.get(f"/jobs/{jid}/report").text
    assert "Mario Rossi" in client.get(f"/jobs/{jid}/report?nomi=1").text


def test_page_escapes_html_from_findings():
    cid, _ = make_job([Finding("spf", "<script>alert(1)</script>", "<img src=x>", "high")])
    page = client.get(f"/companies/{cid}/report").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page and "<img src=x>" not in page


def test_report_is_logged_without_personal_data():
    cid, jid = make_job(people=[Person("Mario", "Rossi", "CFO")])
    client.get(f"/companies/{cid}/report")
    client.get(f"/jobs/{jid}/report?nomi=1")
    rows = [r for r in audit.entries() if r["action"] == "export"]
    assert len(rows) == 2
    assert "con elenco nominativo" in rows[0]["detail"] and "con elenco nominativo" not in rows[1]["detail"]
    assert all("Rossi" not in r["detail"] for r in rows)


def test_report_makes_no_network_calls(monkeypatch):
    import socket

    def boom(*a, **k):
        raise AssertionError("il report non deve usare la rete")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    cid, _ = make_job([Finding("spf", "SPF assente", "", "high")])
    assert client.get(f"/companies/{cid}/report").status_code == 200


def test_links_to_report_from_company_and_job_pages():
    cid, jid = make_job([Finding("spf", "SPF assente", "", "high")])
    assert f"/companies/{cid}/report" in client.get(f"/companies/{cid}").text
    assert f"/jobs/{jid}/report" in client.get(f"/jobs/{jid}").text


def test_ner_disabled_returns_nothing(monkeypatch):
    monkeypatch.setenv("OSINT_NER", "0")
    assert ner.persons("Il nostro CTO Mario Rossi guida il team.") == []


def test_report_uses_the_app_layout_and_print_styles():
    cid, _ = make_job([Finding("spf", "SPF assente", "nessun record", "high"),
                       Finding("dmarc", "DMARC p=none", "", "medium")])
    page = client.get(f"/companies/{cid}/report").text
    assert 'class="sidebar"' in page and 'href="/reports" aria-current="page"' in page  # menu' della GUI
    assert 'class="report-risk risk-Alto"' in page and ">Alta</span>" in page and ">Media</span>" in page
    assert page.count('class="row noprint"') == 1  # pulsanti nascosti in stampa
    css = client.get("/static/style.css").text
    assert ".report-risk.risk-Alto" in css and "@page{size:A4" in css and ".noprint{display:none" in css
