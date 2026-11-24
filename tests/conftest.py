import pytest


@pytest.fixture(autouse=True)
def tmp_db(tmp_path, monkeypatch):
    """Ogni test usa un DB SQLite temporaneo."""
    monkeypatch.setenv("OSINT_DB", str(tmp_path / "test.db"))
