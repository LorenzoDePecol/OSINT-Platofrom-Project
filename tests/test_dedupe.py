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


def test_confidence_noisy_or():
    assert combined_confidence([P("a", "b", "dorks", 0.6), P("a", "b", "github", 0.5)]) == 0.8
    assert combined_confidence([P("a", "b", "dorks", 0.6), P("a", "b", "dorks", 0.4)]) == 0.6  # stessa fonte
    assert combined_confidence([P("a", "b", "demo", 1.0), P("a", "b", "x", 0.5)]) == 0.99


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
    assert m.confidence == round(1 - 0.4 * 0.5 * 0.3, 2)


def test_merge_is_transitive():
    a, b = P("Giulia", "Bianchi", email="gb@a.it"), P("Giulia", "Maria Bianchi", "website")
    c = P("Gx", "Zz", "github", email="gb@a.it")  # collegato ad a solo tramite email
    assert len(merge([b, c, a])) == 1


def test_one_typo():
    from app.dedupe import one_typo
    assert one_typo("giulia", "guilia") and one_typo("giulia", "giula") and one_typo("andrea", "andreea")
    assert not one_typo("mario", "marco") and not one_typo("maria", "mario") and not one_typo("luca", "luka")
