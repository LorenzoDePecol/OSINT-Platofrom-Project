from app import companies, emailgen, jobs
from app.emailgen import infer_pattern, matching_patterns, pattern_from_template
from app.sources import REGISTRY, Target
from app.sources.hunter import HunterSource
from app.sources.public_emails import PublicEmailsSource, emails_in, is_generic, people_from_hit


def test_matching_and_inference():
    assert matching_patterns("Mario", "Rossi", "m.rossi@acme.example") == ["f.last"]  # formato aggiunto dopo
    assert matching_patterns("Mario", "Rossi", "rossi.m@acme.example") == []
    assert matching_patterns("Mario", "Rossi", "mrossi@acme.example") == ["flast"]
    assert matching_patterns("Luca", "D'Angelo", "luca.dangelo@acme.example") == ["first.last"]
    r = infer_pattern([("Mario", "Rossi", "mrossi@a.it"), ("Giulia", "Bianchi", "gbianchi@a.it"),
                       ("Anna", "Verdi", "anna.verdi@a.it"), ("X", "Y", "boh@a.it")])
    assert (r.pattern, r.support, r.total) == ("flast", 2, 3) and "2/3" in r.label
    assert infer_pattern([]) is None and infer_pattern([("A", "B", "zzz@a.it")]) is None
    assert pattern_from_template("{first}.{last}") == "first.last" and pattern_from_template("?") is None


def test_public_email_extraction():
    assert emails_in("scrivi a Mario.Rossi@acme.example o x@notacme.example.", "acme.example") == [
        "mario.rossi@acme.example"]
    assert is_generic("info@acme.example") and is_generic("info.milano@acme.example")
    ps = people_from_hit("Contatti - Acme", "Referente: Giulia Bianchi (gbianchi@acme.example). "
                         "Ordini: ordini@acme.example. Scrivi a paolo.neri@acme.example", "https://x", "acme.example")
    by = {p.full_name: p for p in ps}
    assert by["Giulia Bianchi"].email == "gbianchi@acme.example" and by["Giulia Bianchi"].confidence == 0.5
    assert by["Paolo Neri"].email == "" and by["Paolo Neri"].confidence == 0.3   # dedotto: email non collegata
    assert len(ps) == 2


class OneHit:
    id, label, delay = "fake", "Fake", 0

    def search(self, query):
        from app.engines import Hit
        return [Hit("Team Acme", "Giulia Bianchi gbianchi@acme.example", "https://x")]


def test_public_emails_source():
    people = PublicEmailsSource(engine=OneHit(), sleep=lambda s: None).search(Target("Acme", "acme.example"))
    assert [p.email for p in people] == ["gbianchi@acme.example"]
    assert "public_emails" in REGISTRY and "hunter" in REGISTRY


def test_hunter_source():
    calls = []

    def get_json(url, params=None, headers=None):
        calls.append(params)
        return {"data": {"pattern": "{f}{last}", "emails": [
            {"value": "mrossi@acme.example", "first_name": "Mario", "last_name": "Rossi", "position": "CTO",
             "confidence": 95, "type": "personal", "sources": [{"uri": "https://acme.example/team"}]},
            {"value": "info@acme.example", "type": "generic", "first_name": None, "last_name": None},
        ]}}

    t = Target("Acme", "acme.example")
    (p,) = HunterSource(get_json=get_json, api_key="k").search(t)
    assert (p.full_name, p.role, p.email, p.confidence) == ("Mario Rossi", "CTO", "mrossi@acme.example", 0.9)
    assert t.options["pattern_hint"] == "flast" and calls[0]["domain"] == "acme.example"


def test_hunter_without_key(monkeypatch):
    import pytest

    from app.sources.base import SourceError
    monkeypatch.delenv("HUNTER_API_KEY", raising=False)
    with pytest.raises(SourceError, match="non configurata"):
        HunterSource().search(Target("Acme", "acme.example"))


def test_job_infers_and_saves_pattern():
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["demo"])
    jobs.run_job(jid)
    assert companies.get_company(cid)["email_pattern"] == "first.last"
    assert "first.last (2/2" in jobs.get_job(jid)["pattern_note"]
    manual = companies.create_company("B", "b.example", authorized=True, email_pattern="flast")
    jid = jobs.create_job(manual, ["demo"])
    jobs.run_job(jid)
    assert companies.get_company(manual)["email_pattern"] == "flast"
    assert "non applicato" in jobs.get_job(jid)["pattern_note"]
    assert emailgen.PATTERNS  # import usato
