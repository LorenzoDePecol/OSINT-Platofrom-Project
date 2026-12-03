from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def _create(domain="acme.example", authorized=True, **extra):
    data = {"name": "Acme", "domain": domain, **extra}
    if authorized:
        data["authorized"] = "1"
    return client.post("/companies", data=data)


def test_health_and_sw():
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/sw.js").status_code == 200


def test_empty_index():
    r = client.get("/companies")
    assert r.status_code == 200 and "Nessun profilo" in r.text


def test_create_and_list():
    r = _create("https://www.Acme.example/team")
    assert r.status_code == 200 and r.headers["HX-Redirect"].startswith("/companies/")
    page = client.get("/companies")
    assert "acme.example" in page.text and "Acme" in page.text


def test_create_duplicate_and_invalid():
    _create()
    assert _create().status_code == 400
    r = _create("<script>alert(1)</script>")
    assert r.status_code == 400 and "<script>" not in r.text


def test_detail_edit_delete():
    cid = _create().headers["HX-Redirect"].rsplit("/", 1)[1]
    assert "Acme" in client.get(f"/companies/{cid}").text
    r = client.post(f"/companies/{cid}/edit", data={"name": "Acme 2", "domain": "acme.example"})
    assert r.status_code == 200
    page = client.get(f"/companies/{cid}").text
    assert "Acme 2" in page and "non confermata" in page
    assert client.post(f"/companies/{cid}/delete", follow_redirects=False).status_code == 303
    assert client.get(f"/companies/{cid}").status_code == 404


def test_job_requires_authorized_profile():
    cid = _create(authorized=False).headers["HX-Redirect"].rsplit("/", 1)[1]
    assert client.post(f"/companies/{cid}/jobs", data={"sources": ["demo"]}).status_code == 403


def test_job_invalid_sources():
    cid = _create().headers["HX-Redirect"].rsplit("/", 1)[1]
    assert client.post(f"/companies/{cid}/jobs", data={"sources": ["x"]}).status_code == 400
    assert client.post(f"/companies/{cid}/jobs").status_code == 400


def test_job_flow_in_app():
    cid = _create().headers["HX-Redirect"].rsplit("/", 1)[1]
    r = client.post(f"/companies/{cid}/jobs", data={"sources": ["demo"]})
    jid = r.headers["HX-Redirect"].rsplit("/", 1)[1]  # il job e' gia' finito (BackgroundTasks)
    page = client.get(f"/jobs/{jid}").text
    assert "completata" in page and "Rossi" in page and "hx-trigger" not in page
    assert f"/jobs/{jid}" in client.get(f"/companies/{cid}").text  # storico
    r = client.post(f"/jobs/{jid}/rerun", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] != f"/jobs/{jid}"
    r = client.post(f"/jobs/{jid}/cancel", follow_redirects=False)  # gia' terminato: nessun errore
    assert r.status_code == 303
    assert client.get("/jobs/999").status_code == 404


def _done_job():
    cid = _create().headers["HX-Redirect"].rsplit("/", 1)[1]
    return client.post(f"/companies/{cid}/jobs", data={"sources": ["demo"]}).headers["HX-Redirect"].rsplit("/", 1)[1]


def test_email_flow_generate_confirm_discard_verify():
    from app import emails, jobs

    jid = _done_job()
    people = jobs.job_people(int(jid))
    rossi = next(p["id"] for p in people if p["last"] == "Rossi")
    r = client.post(f"/jobs/{jid}/emails", data={"person_ids": [rossi], "formats": ["first.last", "flast"],
                                                  "check_mx": "1"})
    assert r.status_code == 200 and "mario.rossi@acme.example" in r.text and "mrossi@acme.example" in r.text
    assert "simulati" in r.text  # dominio .example
    rows = {e["address"]: e for e in emails.job_emails(int(jid))}
    assert len(rows) == 2 and rows["mario.rossi@acme.example"]["mx"] == 1
    # rigenerare non duplica
    client.post(f"/jobs/{jid}/emails", data={"person_ids": [rossi], "formats": ["first.last"]})
    assert len(emails.job_emails(int(jid))) == 2

    flast = rows["mrossi@acme.example"]["id"]
    assert client.post(f"/emails/{flast}/state", data={"state": "discarded"}).status_code == 200
    assert client.post(f"/emails/{flast}/state", data={"state": "boh"}).status_code == 400
    assert client.post("/emails/999/state", data={"state": "confirmed"}).status_code == 404

    r = client.post(f"/jobs/{jid}/emails/verify")  # demo: probe simulato, eseguito in background
    assert "Verifica SMTP avviata su 1" in r.text
    after = {e["address"]: e for e in emails.job_emails(int(jid))}
    assert after["mario.rossi@acme.example"]["smtp"] == "valid"
    assert after["mrossi@acme.example"]["smtp"] == ""          # scartata: non verificata
    page = client.get(f"/jobs/{jid}").text
    assert "mario.rossi@acme.example" in page and "valida" in page


def test_job_page_has_category_filter_and_split_findings():
    from app.db import connect

    jid = int(_done_job())
    with connect() as c:
        for kind, sev in [("exif", "low"), ("username", "low"), ("dns_hosting", "info"), ("spf", "medium")]:
            c.execute("INSERT INTO job_findings (job_id, source, kind, title, severity) VALUES (?,?,?,?,?)",
                      (jid, "demo", kind, f"t-{kind}", sev))
    page = client.get(f"/jobs/{jid}").text
    # barra filtri con tutte le categorie
    assert 'id="job-filter"' in page
    for cat in ("persone", "file", "email", "org"):
        assert f'data-filter="{cat}"' in page
    # persone ed email avvolte in blocchi filtrabili
    assert 'class="job-cat" data-cat="persone"' in page
    assert 'id="emails" class="job-cat" data-cat="email"' in page
    # i finding sono divisi: exif/username -> File, dns/spf -> Organizzazione
    assert 'data-cat="file"' in page and "File e metadati" in page
    assert 'data-cat="org"' in page and "informazioni sull'organizzazione" in page


def test_email_generation_errors():
    jid = _done_job()
    assert client.post(f"/jobs/{jid}/emails", data={"formats": ["flast"]}).status_code == 400
    from app import jobs
    pid = jobs.job_people(int(jid))[0]["id"]
    assert client.post(f"/jobs/{jid}/emails", data={"person_ids": [pid], "formats": ["x"]}).status_code == 400
    assert client.post(f"/jobs/{jid}/emails/verify").status_code == 400  # nessuna email
    assert client.post("/jobs/999/emails", data={"person_ids": [1]}).status_code == 404


def test_ui_works_offline():
    """htmx e alpine sono serviti in locale: nessuna CDN nelle pagine."""
    page = client.get("/").text
    assert "unpkg.com" not in page and "/static/vendor/htmx-2.0.4.min.js" in page
    for f in ("htmx-2.0.4.min.js", "alpinejs-3.14.8.min.js"):
        assert client.get(f"/static/vendor/{f}").status_code == 200


def test_job_events_stream():
    cid = _create().headers["HX-Redirect"].rsplit("/", 1)[1]
    jid = client.post(f"/companies/{cid}/jobs", data={"sources": ["demo"]}).headers["HX-Redirect"].rsplit("/", 1)[1]
    with client.stream("GET", f"/jobs/{jid}/events") as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        text = r.read().decode()
    assert text.startswith("event: body\ndata: ") and "Rossi" in text
    assert text.rstrip().endswith("event: end\ndata:")
    page = client.get(f"/jobs/{jid}").text
    assert "data-sse" not in page and "Demo (dati fittizi)" in page   # finito: nessuno stream
    assert client.get("/jobs/999/events").status_code == 404


def test_sse_format():
    from app.main import _sse
    assert _sse("body", "a\nb") == "event: body\ndata: a\ndata: b\n\n"
