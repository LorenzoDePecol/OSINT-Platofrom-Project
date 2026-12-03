"""Riga di comando (./osint): ricerca, risultati in stile Sherlock, export, autorizzazione obbligatoria."""
import json

import pytest

from app import audit, cli, companies, jobs


def run(capsys, *argv):
    code = cli.main(["--no-color", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_scan_requires_written_authorization(capsys):
    code, _, err = run(capsys, "scan", "acme.example")
    assert code == 2 and "--auth" in err and companies.list_companies() == []


def test_scan_demo_prints_results_and_exports(capsys, tmp_path):
    txt, js, csv = tmp_path / "r.txt", tmp_path / "r.json", tmp_path / "r.csv"
    code, out, _ = run(capsys, "scan", "acme.example", "--auth", "contratto 42", "-c", "Acme S.r.l.", "-p", "demo",
                       "-q", "-o", str(txt), "--json", str(js), "--csv", str(csv))
    assert code == 0
    assert "[*] Obiettivo: Acme S.r.l. (acme.example)" in out and "contratto 42" in out
    assert "[+] Demo (dati fittizi): 5 persone" in out
    assert "=== Persone (5) ===" in out and "[+] Mario Rossi" in out and "mario.rossi@acme.example" in out
    assert "[!] MEDIA" in out and "Job #1 done: 5 persone" in out
    assert "OSINT" not in out.split("[*] Obiettivo")[0]  # -q: niente banner
    assert "=== Persone (5) ===" in txt.read_text(encoding="utf-8")
    data = json.loads(js.read_text(encoding="utf-8"))
    assert len(data["people"]) == 5 and data["company"]["auth_note"] == "contratto 42"
    assert "Rossi" in csv.read_text(encoding="utf-8")
    actions = [e["action"] for e in audit.entries()]
    assert {"company_created", "job_started", "job_finished", "export"} <= set(actions)


def test_existing_profile_gets_authorization_from_cli(capsys):
    cid = companies.create_company("Acme", "acme.example")  # non autorizzato
    code, _, _ = run(capsys, "scan", "acme.example", "--auth", "email del 3/12", "-p", "demo", "-q")
    c = companies.get_company(cid)
    assert code == 0 and c["authorized"] and c["auth_note"] == "email del 3/12"
    assert len(companies.list_companies()) == 1


def test_show_jobs_sources_and_filters(capsys):
    run(capsys, "scan", "acme.example", "--auth", "prova", "-p", "demo", "-q")
    code, out, _ = run(capsys, "jobs")
    assert code == 0 and "#1" in out and "acme.example" in out and "5 persone" in out
    code, out, _ = run(capsys, "show", "1", "--min-confidence", "0.99", "--no-info")
    assert "=== Persone (0, 5 sotto il 99%) ===" in out and "[i] info" not in out and "[!] MEDIA" in out
    code, out, _ = run(capsys, "sources", "acme.example")
    assert "dorks" in out and "demo" in out and "Preset:" in out
    with pytest.raises(SystemExit):
        cli.main(["show", "999"])


def test_source_selection():
    assert cli.choose_sources("acme.example", "dns_mail, typosquat", "passive") == ["dns_mail", "typosquat"]
    assert cli.choose_sources("acme.example", None, "demo") == ["demo"]
    assert "website" not in cli.choose_sources("acme.it", None, "passive")
    with pytest.raises(SystemExit, match="sconosciute"):
        cli.choose_sources("acme.it", "inventata", "passive")
    with pytest.raises(SystemExit, match="Preset sconosciuto"):
        cli.choose_sources("acme.it", None, "boh")


def test_colors(monkeypatch):
    assert cli.Style(True).green("x") == "\033[1;32mx\033[0m" and cli.Style(False).green("x") == "x"
    monkeypatch.setenv("NO_COLOR", "1")
    assert not cli.use_color(False)


def test_failed_source_is_reported(capsys, monkeypatch):
    from app.sources import REGISTRY

    class Boom:
        name, label = "boom", "Fonte rotta"

        def search(self, target):
            raise RuntimeError("rete assente")

    monkeypatch.setitem(REGISTRY, "boom", Boom())
    code, out, _ = run(capsys, "scan", "acme.example", "--auth", "prova", "-s", "boom", "-q")
    assert code == 1 and "[-] Fonte rotta: RuntimeError: rete assente" in out
    assert jobs.get_job(1)["status"] == "failed"
