"""Indirizzi dei file trovati: cliccabili solo se http/https, senza scaricare nulla."""
from fastapi.testclient import TestClient

from app import companies, jobs
from app.db import connect
from app.main import app

client = TestClient(app)


def test_only_web_addresses_are_clickable():
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["demo"])
    jobs.run_job(jid)
    urls = ("https://acme.example/doc/listino.xlsx", "javascript:alert(1)")
    with connect() as c:
        ids = [c.execute("INSERT INTO job_files (job_id, source, url) VALUES (?, 'demo', ?)", (jid, u)).lastrowid
               for u in urls]
    page = client.get(f"/jobs/{jid}").text
    assert f'href="{urls[0]}" target="_blank" rel="noopener noreferrer"' in page
    assert 'href="javascript:' not in page and "javascript:alert(1)" in page
    assert f'href="{urls[0]}"' in client.get(f"/files/{ids[0]}").text
    assert 'href="javascript:' not in client.get(f"/files/{ids[1]}").text
