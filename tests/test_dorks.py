import pytest

from app.engines import EngineError, parse_ddg_html
from app.sources import REGISTRY, Target
from app.sources.dorks import DorkSource, build_queries, company_key, parse_result

LI = "https://it.linkedin.com/in/mario-rossi-123"


def test_company_key():
    assert company_key("Acme S.r.l.") == "acme"
    assert company_key("Acme Inc.") == "acme"


@pytest.mark.parametrize("title,expected", [
    ("Mario Rossi - CTO - Acme | LinkedIn", ("Mario", "Rossi", "CTO")),
    ("Mario Rossi – Software Engineer – Acme S.r.l. - LinkedIn", ("Mario", "Rossi", "Software Engineer")),
    ("Luca D'Angelo - Security Engineer - Acme", ("Luca", "D'Angelo", "Security Engineer")),
    ("Maria De Pecol, PhD - Head of Data - Acme | LinkedIn", ("Maria", "De Pecol", "Head of Data")),
    ("José Núñez 🚀 - Sales - Acme | LinkedIn", ("José", "Núñez", "Sales")),
    ("Anna Verdi - Milan, Italy - Acme | LinkedIn", ("Anna", "Verdi", "")),
])
def test_parse_titles(title, expected):
    p = parse_result(title, "", LI, "Acme S.r.l.")
    assert p and (p.first, p.last, p.role) == expected
    assert p.confidence == 0.6 and p.source == "dorks"


def test_snippet_only_has_lower_confidence():
    p = parse_result("Mario Rossi - CTO | LinkedIn", "CTO presso Acme. Milano", LI, "Acme")
    assert p and p.confidence == 0.4


@pytest.mark.parametrize("title,snippet,url", [
    ("Mario Rossi - CTO - Altra | LinkedIn", "lavora altrove", LI),           # azienda diversa
    ("Acme - Company | LinkedIn", "", "https://www.linkedin.com/company/acme"),  # non un profilo
    ("Rossi - Acme | LinkedIn", "", LI),                                        # un solo token
    ("Top 10 consigli per Acme | LinkedIn", "Acme", LI),                        # non e' un nome
    ("Mario Rossi - Acme", "", "https://example.com/mario"),                    # non LinkedIn
])
def test_rejects_false_positives(title, snippet, url):
    assert parse_result(title, snippet, url, "Acme") is None


DDG_HTML = """
<div class="result"><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fit.linkedin.com%2Fin%2Fmario-rossi-123&rut=x">Mario Rossi - CTO - Acme | LinkedIn</a>
<a class="result__snippet">Milano - CTO presso Acme</a></div>
<div class="result"><a class="result__a" href="https://it.linkedin.com/in/giulia-bianchi">Giulia Bianchi - CEO - Acme | LinkedIn</a></div>
<div class="result"><a class="result__a" href="https://it.linkedin.com/in/x">Qualcuno - Altra Spa | LinkedIn</a></div>
"""


def test_parse_ddg_html_unwraps_redirect():
    rows = parse_ddg_html(DDG_HTML)
    assert len(rows) == 3 and rows[0].url == "https://it.linkedin.com/in/mario-rossi-123"


def test_challenge_page_raises():
    with pytest.raises(EngineError):
        parse_ddg_html('<form id="challenge-form"></form>')


def test_build_queries_limit():
    qs = build_queries("Acme", 2)
    assert len(qs) == 2 and qs[0] == 'site:linkedin.com/in "Acme"'


class FakeEngine:
    id, label, delay = "fake", "Fake", 0

    def __init__(self, html=DDG_HTML):
        self.queries, self.html = [], html

    def search(self, query):
        self.queries.append(query)
        return parse_ddg_html(self.html)


def test_search_dedupes_across_queries_and_sleeps_between(monkeypatch):
    monkeypatch.setenv("OSINT_DORK_MAX_QUERIES", "3")
    pauses, eng = [], FakeEngine()
    people = DorkSource(engine=eng, sleep=pauses.append).search(Target("Acme", "acme.example"))
    assert len(eng.queries) == 3 and len(pauses) == 2  # attesa tra le query, non prima della prima
    assert sorted(p.last for p in people) == ["Bianchi", "Rossi"]  # deduplicati, "Altra Spa" scartata


def test_search_propagates_block():
    class Blocked:
        id, label, delay = "b", "B", 0

        def search(self, query):
            raise EngineError("429")

    with pytest.raises(EngineError):
        DorkSource(engine=Blocked()).search(Target("Acme", "acme.example"))


def test_search_uses_active_engine(monkeypatch):
    eng = FakeEngine()
    monkeypatch.setattr("app.engines.active_engine", lambda: eng)
    monkeypatch.setenv("OSINT_DORK_MAX_QUERIES", "1")
    assert DorkSource().search(Target("Acme", "acme.example")) and eng.queries


def test_registered():
    assert "dorks" in REGISTRY


def test_xing_profiles():
    p = parse_result("Hans Müller - Software Engineer - Acme GmbH | XING", "",
                     "https://www.xing.com/profile/Hans_Mueller", "Acme GmbH")
    assert p and (p.first, p.last, p.role) == ("Hans", "Müller", "Software Engineer")
    assert 'site:xing.com/profile "Acme"' in build_queries("Acme", 3)


def test_cache_saves_quota_and_skips_pause(monkeypatch):
    monkeypatch.setenv("OSINT_DORK_MAX_QUERIES", "2")
    eng, pauses = FakeEngine(), []
    first = DorkSource(engine=eng, sleep=pauses.append).search(Target("Acme", "acme.example"))
    again = DorkSource(engine=eng, sleep=pauses.append).search(Target("Acme", "acme.example"))
    assert len(eng.queries) == 2 and len(pauses) == 1       # seconda esecuzione tutta dalla cache
    assert sorted(p.last for p in again) == sorted(p.last for p in first)

    from app import engines
    assert engines.cache_size() == 2 and engines.clear_cache() == 2
    monkeypatch.setenv("OSINT_CACHE_HOURS", "0")             # cache disattivata
    DorkSource(engine=eng, sleep=pauses.append).search(Target("Acme", "acme.example"))
    assert len(eng.queries) == 4 and engines.cache_size() == 0
