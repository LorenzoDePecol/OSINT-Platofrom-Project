from app.dedupe import combined_confidence, merge, same_person
from app.sources import Person


def P(first, last, source="dorks", conf=0.6, **kw):
    return Person(first, last, source=source, confidence=conf, **kw)


def test_same_person_rules():
    assert same_person(P("Mario", "Rossi"), P("Rossi", "Mario"))
    assert same_person(P("Giulia", "Bianchi"), P("Giulia", "Maria Bianchi"))
    assert same_person(P("Giulia", "Bianchi"), P("Guilia", "Bianchi"))          # refuso
    assert same_person(P("Luca", "D'Angelo"), P("Luca", "Dangelo"))              # normalizzazione
    assert same_person(P("M", "X", email="a@b.it"), P("Q", "Y", email="A@b.it"))
    assert not same_person(P("Mario", "Rossi"), P("Maria", "Rossetti"))
    assert not same_person(P("Marco", "Rossi"), P("Mario", "Rossi"))             # omonimi diversi


def test_confidence_is_calibrated_and_independent_sources_combine():
    assert combined_confidence([P("Anna", "Bianchi", "dorks", 0.6)]) == 0.8                      # profilo con azienda nel titolo
    assert combined_confidence([P("Anna", "Bianchi", "dorks", 0.4)]) == 0.62                     # solo nell'anteprima
    assert combined_confidence([P("Anna", "Bianchi", "dorks", 0.6), P("Anna", "Bianchi", "website", 0.5)]) == 0.94  # 1-0.2*0.28
    assert combined_confidence([P("Anna", "Bianchi", "dorks", 0.6), P("Anna", "Bianchi", "dorks", 0.4)]) == 0.8   # stessa fonte
    assert combined_confidence([P("Anna", "Bianchi", "demo", 1.0), P("Anna", "Bianchi", "x", 0.5)]) == 0.97        # tetto


def test_merge_keeps_best_fields_and_sources():
    people = [
        P("Mario", "Rossi", "dorks", 0.6, role="CTO", url="https://linkedin.com/in/m"),
        P("Rossi", "Mario", "website", 0.5),
        P("Mario", "Rossi", "github", 0.7, email="mario.rossi@acme.example"),
        P("Anna", "Verdi", "dorks", 0.4),
    ]
    out = merge(people)
    assert len(out) == 2
    m = out[0]
    assert (m.first, m.last, m.role, m.email) == ("Mario", "Rossi", "CTO", "mario.rossi@acme.example")
    assert m.source == "dorks,website,github" and m.url == "https://linkedin.com/in/m"
    assert m.confidence == 0.97  # tre famiglie indipendenti: tetto
    assert any("Confermato da 3 fonti indipendenti" in r for r in m.reasons)


def test_merge_is_transitive():
    a, b = P("Giulia", "Bianchi", email="gb@a.it"), P("Giulia", "Maria Bianchi", "website")
    c = P("Gx", "Zz", "github", email="gb@a.it")  # collegato ad a solo tramite email
    assert len(merge([b, c, a])) == 1


def test_one_typo():
    from app.dedupe import one_typo
    assert one_typo("giulia", "guilia") and one_typo("giulia", "giula") and one_typo("andrea", "andreea")
    assert not one_typo("mario", "marco") and not one_typo("maria", "mario") and not one_typo("luca", "luka")


def test_same_origin_sources_do_not_inflate_confidence():
    from app import scoring
    one, _ = scoring.score([P("Anna", "Bianchi", "website", 0.7)])
    both, reasons = scoring.score([P("Anna", "Bianchi", "website", 0.7), P("Anna", "Bianchi", "wayback", 0.7),
                                   P("Anna", "Bianchi", "commoncrawl", 0.7)])
    assert one == 0.88 and both == 0.88          # sito + due archivi dello stesso sito = una sola conferma
    assert any("stessa origine" in r for r in reasons)
    assert scoring.score([P("Anna", "Bianchi", "dorks", 0.6), P("Anna", "Bianchi", "public_emails", 0.5)])[0] == 0.8


def test_reasons_and_levels():
    from app import scoring
    conf, reasons = scoring.score([P("Anna", "Bianchi", "dorks", 0.4)])
    assert conf == 0.62 and "anteprima" in reasons[0] and "62%" in reasons[0]
    assert [scoring.level(x) for x in (0.9, 0.8, 0.6, 0.3)] == ["alta", "alta", "media", "bassa"]
    # una fonte sconosciuta o un valore fuori tabella: nessuna invenzione, si tiene il valore grezzo
    assert scoring.calibrate("nuova", 0.33) == (0.33, "punteggio indicato dalla fonte")
    assert scoring.calibrate("github", 0.5)[0] == 0.5
    assert scoring.score([])[0] == 0.0


def test_reasons_are_stored_and_shown(monkeypatch):
    from fastapi.testclient import TestClient

    from app import companies, jobs
    from app.main import app
    from app.sources import REGISTRY

    class Linkedin:
        name, label = "dorks", "Dork"

        def search(self, target):
            return [Person("Mario", "Rossi", "CTO", source="dorks", confidence=0.6)]

    monkeypatch.setitem(REGISTRY, "dorks", Linkedin())
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["dorks"])
    jobs.run_job(jid)
    (row,) = jobs.job_people(jid)
    assert row["confidence"] == 0.8 and "titolo" in row["reasons"]
    page = TestClient(app).get(f"/jobs/{jid}").text
    assert "conf-alta" in page and "80%" in page and "profilo professionale indicizzato" in page
