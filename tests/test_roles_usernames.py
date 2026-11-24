"""Ruoli (area e livello), formati e varianti dei nomi, convenzione degli username: test senza rete."""
import pytest
from fastapi.testclient import TestClient

from app import companies, emailgen, emails, jobs, roles
from app.main import app
from app.sources import REGISTRY, Person
from app.sources.documents import account_names

client = TestClient(app)


@pytest.mark.parametrize("role,area,level", [
    ("CEO", "Direzione", "Vertice"),
    ("Amministratore Delegato", "Direzione", "Vertice"),
    ("Chief Financial Officer", "Finanza e amministrazione", "Vertice"),
    ("Responsabile Amministrazione", "Finanza e amministrazione", "Responsabile"),
    ("Head of IT", "IT e sicurezza", "Direttore"),
    ("Sviluppatore Python", "IT e sicurezza", "Staff"),
    ("HR Manager", "Risorse umane", "Responsabile"),
    ("Avvocato", "Legale e compliance", "Staff"),
    ("Key Account Manager", "Commerciale e marketing", "Responsabile"),
    ("Responsabile Qualità", "Operations e produzione", "Responsabile"),
    ("Giardiniere", "Altro", "Staff"),
    ("", "", ""),
])
def test_classify(role, area, level):
    assert roles.classify(role) == (area, level)


def test_exposure_summary():
    sev, detail, counts = roles.exposure_summary(["CEO", "Contabile", "Sviluppatore", "", "Sviluppatrice"])
    assert sev == "medium" and "BEC" in detail and counts == {"Direzione": 1, "Finanza e amministrazione": 1,
                                                              "IT e sicurezza": 2}
    assert roles.exposure_summary(["Sviluppatore"])[0] == "info"
    assert roles.exposure_summary(["", ""]) is None


# ---- formati e varianti -----------------------------------------------------------------------------------

def test_new_formats_keep_inference_order():
    order = list(emailgen.PATTERNS)
    assert order[:7] == ["first.last", "flast", "firstl", "first", "last", "first_last", "last.first"]
    g = emailgen.generate("Mario", "Rossi", "acme.it")
    assert g["f.last"] == "m.rossi@acme.it" and g["lastf"] == "rossim@acme.it" and g["first-last"] == "mario-rossi@acme.it"
    # i formati nuovi stanno in coda: la deduzione su un indirizzo classico non cambia
    assert emailgen.infer_pattern([("Mario", "Rossi", "mario.rossi@acme.it")]).pattern == "first.last"
    assert emailgen.infer_pattern([("Mario", "Rossi", "m.rossi@acme.it")]).pattern == "f.last"


def test_name_variants():
    assert emailgen.name_variants("Maria", "Luisa Rossi") == [
        ("Maria", "Rossi", "secondo nome o cognome doppio: solo l'ultimo"),
        ("Maria", "Luisa", "cognome doppio: solo il primo"),
        ("Maria Luisa", "Rossi", "nome composto")]
    assert emailgen.name_variants("Maria", "De Pecol") == [("Maria", "Pecol", "cognome senza particella")]
    assert [v[0] for v in emailgen.name_variants("Giuseppe", "Verdi")] == ["beppe", "peppe"]
    assert emailgen.name_variants("Giuseppe", "Verdi", diminutives=False) == []
    assert emailgen.name_variants("Mario", "Rossi") == []
    out = emailgen.generate_with_variants("Maria Luisa", "De Pecol", "acme.it", ["first.last"])
    assert out["first.last"] == "marialuisa.depecol@acme.it"
    assert out["first.last (cognome senza particella)"] == "marialuisa.pecol@acme.it"


def test_username_convention():
    people = [("Mario", "Rossi"), ("Giulia", "Bianchi"), ("Anna", "Verdi"), ("Andrea", "Verdi")]
    inf = emailgen.infer_username_pattern(["mrossi", "GBIANCHI", "averdi", "admin", "x"], people)
    assert inf.pattern == "flast" and inf.support == 2 and inf.total == 2  # averdi ambiguo: Anna o Andrea
    assert emailgen.infer_username_pattern(["sconosciuto"], people) is None
    assert account_names("MROSSI; gbianchi", "Acme Srl") == ["mrossi", "gbianchi"]
    assert account_names("Administrator", "Acme") == [] and account_names("acme-pc", "Acme") == []
    assert account_names("Mario Rossi", "Acme") == []


# ---- integrazione: analisi a fine job, varianti nella generazione delle email -----------------------------

class Staff:
    name, label = "staff_test", "Fonte di prova"

    def search(self, target):
        target.add_finding("username", "2 account", usernames=["mrossi", "gbianchi"])
        return [Person("Mario", "Rossi", "CFO", url="https://acme.example/team"),
                Person("Giulia", "Bianchi", "Sviluppatrice"),
                Person("Maria", "De Pecol", "")]


def test_job_analysis_and_email_variants(monkeypatch):
    monkeypatch.setitem(REGISTRY, "staff_test", Staff())
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["staff_test"])
    jobs.run_job(jid)
    people = {f"{p['first']} {p['last']}": p for p in jobs.job_people(jid)}
    assert (people["Mario Rossi"]["department"], people["Mario Rossi"]["seniority"]) == (
        "Finanza e amministrazione", "Vertice")
    assert people["Maria De Pecol"]["department"] == ""
    found = {f["kind"]: f for f in jobs.job_findings(jid) if f["source"] == "analisi"}
    assert found["roles"]["severity"] == "medium" and found["roles"]["title"] == "2 persone con ruolo pubblico"
    assert found["username"]["title"] == "Convenzione degli account: flast"
    page = client.get(f"/jobs/{jid}").text
    assert "Finanza e amministrazione" in page and "Anche varianti del nome" in page

    maria = people["Maria De Pecol"]["id"]
    assert emails.generate_for_job(jid, [maria], ["first.last"], False) == 1
    assert emails.generate_for_job(jid, [maria], ["first.last"], False, variants=True) == 1  # + depecol -> pecol
    with jobs.connect() as c:
        rows = {r["address"]: r["pattern"] for r in c.execute("SELECT address, pattern FROM emails")}
    assert rows == {"maria.depecol@acme.example": "first.last",
                    "maria.pecol@acme.example": "first.last (cognome senza particella)"}
    r = client.post(f"/jobs/{jid}/emails", data={"person_ids": [people["Giulia Bianchi"]["id"]],
                                                  "formats": ["f.last"], "variants": "1"})
    assert r.status_code == 200 and "g.bianchi@acme.example" in r.text
