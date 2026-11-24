import pytest

from app.names import looks_like_name, looks_like_role, name_from_local_part
from app.sources import REGISTRY, Target
from app.sources.base import SourceError
from app.sources.website import WebsiteSource, candidate_links, extract_people

HOME = """<html><body>
<nav><a href="/chi-siamo">Chi siamo</a> <a href="/prodotti">Prodotti</a>
<a href="https://altro.example/team">team esterno</a> <a href="/privato/team">Team riservato</a></nav>
<p>Scrivici a info@acme.example</p>
</body></html>"""

TEAM = """<html><head>
<script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization",
 "employee":[{"@type":"Person","name":"Mario Rossi","jobTitle":"CEO","email":"mailto:mario.rossi@acme.example"}]}
</script></head><body>
<h2>Il nostro team</h2>
<div><h3>Giulia Bianchi</h3><p>Chief Technology Officer</p></div>
<div><h3>Luca D'Angelo</h3><p>Responsabile Sicurezza</p></div>
<p>Anna Verdi - Head of Sales</p>
<p><a href="mailto:paolo.neri@acme.example">Paolo Neri</a></p>
<p>Chi Siamo</p><p>Manager di progetto</p>
<p>contatti: chiara.esposito@acme.example, ufficio@gmail.com</p>
</body></html>"""


class Resp:
    def __init__(self, text="", status=200, ctype="text/html"):
        self.text, self.status_code, self.headers = text, status, {"Content-Type": ctype}


def fake_site(pages: dict):
    visited = []

    def get(url, **_):
        visited.append(url)
        return pages.get(url, Resp(status=404))

    get.visited = visited
    return get


def test_name_heuristics():
    assert looks_like_name("Maria de Pecol") == ("Maria", "de Pecol")
    for bad in ("Chi Siamo", "Our Team", "ACME SRL", "Via Roma 12", "mario rossi", "Lavora con noi"):
        assert looks_like_name(bad) is None, bad
    assert looks_like_role("Responsabile Sicurezza") and not looks_like_role("Benvenuti")
    assert name_from_local_part("mario.rossi") == ("Mario", "Rossi")
    assert name_from_local_part("mrossi") is None and name_from_local_part("info") is None


def test_extract_people():
    by = {p.full_name: p for p in extract_people(TEAM, "https://acme.example/chi-siamo", "acme.example")}
    assert by["Mario Rossi"].role == "CEO" and by["Mario Rossi"].email == "mario.rossi@acme.example"
    assert by["Mario Rossi"].confidence == 0.7
    assert by["Giulia Bianchi"].role == "Chief Technology Officer"
    assert by["Luca D'Angelo"].role == "Responsabile Sicurezza"
    assert by["Anna Verdi"].role == "Head of Sales"
    assert by["Paolo Neri"].email == "paolo.neri@acme.example"
    assert by["Chiara Esposito"].confidence == 0.3   # dedotta dall'indirizzo
    assert "Chi Siamo" not in by and not any("gmail" in p.email for p in by.values())


def test_candidate_links_stay_on_site():
    links = candidate_links(HOME, "https://acme.example/", "acme.example")
    assert links[0] == "https://acme.example/chi-siamo"
    assert not any("altro.example" in u or "prodotti" in u for u in links)


def test_crawl_respects_robots_and_limits(monkeypatch):
    monkeypatch.setenv("OSINT_WEBSITE_MAX_PAGES", "5")
    get = fake_site({
        "https://acme.example/robots.txt": Resp("User-agent: *\nDisallow: /privato/\n", ctype="text/plain"),
        "https://acme.example": Resp(HOME),
        "https://acme.example/sitemap.xml": Resp("<urlset><url><loc>https://acme.example/contatti</loc></url>"
                                                 "</urlset>", ctype="application/xml"),
        "https://acme.example/chi-siamo": Resp(TEAM),
    })
    sleeps = []
    people = WebsiteSource(get=get, sleep=sleeps.append).search(Target("Acme", "acme.example"))
    assert "https://acme.example/privato/team" not in get.visited
    assert "https://acme.example/contatti" in get.visited     # dalla sitemap
    assert len(people) == 6 and len(sleeps) == 2            # una pausa per pagina visitata
    assert sum(p.full_name == "Mario Rossi" for p in people) == 1


def test_robots_disallow_all_and_unreachable():
    get = fake_site({"https://acme.example/robots.txt": Resp("User-agent: *\nDisallow: /\n", ctype="text/plain")})
    with pytest.raises(SourceError, match="robots"):
        WebsiteSource(get=get, sleep=lambda s: None).search(Target("Acme", "acme.example"))
    with pytest.raises(SourceError, match="non raggiungibile"):
        WebsiteSource(get=fake_site({}), sleep=lambda s: None).search(Target("Acme", "acme.example"))


def test_registered():
    assert "website" in REGISTRY


def test_microdata():
    html = ('<div itemscope itemtype="https://schema.org/Person"><span itemprop="name">Sara Gialli</span>'
            '<span itemprop="jobTitle">CFO</span><a itemprop="email" href="mailto:s.gialli@acme.example">x</a></div>')
    (p,) = [p for p in extract_people(html, "u", "acme.example") if p.confidence == 0.7]
    assert (p.full_name, p.role, p.email) == ("Sara Gialli", "CFO", "s.gialli@acme.example")
