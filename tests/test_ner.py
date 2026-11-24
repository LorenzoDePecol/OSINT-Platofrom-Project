"""NER locale facoltativo: test con un modello finto (spaCy non e' richiesto)."""
from app import ner
from app.sources.website import extract_people

TEXT = "<p>Il nostro CTO Mario Rossi guida il team insieme a Giulia Bianchi, a Milano presso Acme S.r.l.</p>"


class Ent:
    def __init__(self, text, label):
        self.text, self.label_ = text, label


class Doc:
    def __init__(self, ents):
        self.ents = ents


class FakeNlp:
    def __call__(self, text):
        return Doc([Ent("Mario Rossi", "PER"), Ent("Giulia Bianchi", "PER"), Ent("Milano", "LOC"),
                    Ent("Acme S.r.l", "LOC"), Ent("chi siamo", "PER"), Ent("Mario Rossi", "PER")])


def test_disabled_by_default_in_tests():
    assert ner.persons("Mario Rossi") == [] and "disattivato" in ner.status()
    assert extract_people(TEXT, "https://acme.example/", "acme.example") == []


def test_persons_with_model(monkeypatch):
    monkeypatch.setenv("OSINT_NER", "1")
    monkeypatch.setattr(ner, "_nlp", FakeNlp())
    assert ner.persons("testo") == ["Mario Rossi", "Giulia Bianchi", "chi siamo"]
    assert ner.status().startswith("attivo")
    people = extract_people(TEXT, "https://acme.example/", "acme.example")
    # "chi siamo" scartato dal filtro severo (minuscole, parole di servizio); confidenza bassa per il NER
    assert [(p.full_name, p.confidence) for p in people] == [("Mario Rossi", 0.35), ("Giulia Bianchi", 0.35)]


def test_missing_spacy_is_not_an_error(monkeypatch):
    monkeypatch.setenv("OSINT_NER", "1")
    monkeypatch.setattr(ner, "_nlp", None)
    monkeypatch.setattr(ner, "_error", "ModuleNotFoundError: spacy")
    assert ner.persons("Mario Rossi") == [] and "non installato" in ner.status()
