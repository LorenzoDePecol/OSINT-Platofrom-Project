import pytest


@pytest.fixture(autouse=True)
def tmp_db(tmp_path, monkeypatch):
    """Ogni test usa un DB SQLite temporaneo e parte senza motori configurati dall'ambiente."""
    monkeypatch.setenv("OSINT_DB", str(tmp_path / "test.db"))
    monkeypatch.delenv("OSINT_SEARXNG_URL", raising=False)
    monkeypatch.setenv("OSINT_NER", "0")  # NER facoltativo: i test non dipendono da spaCy installato o no
