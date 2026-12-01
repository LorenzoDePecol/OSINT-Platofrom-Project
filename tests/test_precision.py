"""Precisione e accuratezza: casi reali (nomi inventati, stessa struttura) che prima davano risultati sbagliati."""
import pytest

from app import scoring, sitefacts
from app.names import known_first_name
from app.roles import is_student
from app.sources import Person, Target
from app.sources.dorks import DorkSource, evaluate, mentions, snippet_fields
from app.sources.internetdb import InternetDbSource, third_party
from app.sources.typosquat import TyposquatSource, provider_default_mx
from app.sources.website import extract_people, keyword_hits, skip_page

CO, DOM = "Scuola Alfa Beta", "scuolaalfa.it"


def ev(title, snippet="", url="https://it.linkedin.com/in/x-1", company=CO, domain=DOM):
    return evaluate(title, snippet, url, company, domain)


# ---- dork: rapporto con l'azienda --------------------------------------------------------------------------

def test_students_and_alumni_are_not_employees():
    p, why = ev("Luca Verdi - Student at Scuola Alfa Beta | LinkedIn",
                "Student at Scuola Alfa Beta · Education: Scuola Alfa Beta · Location: Calgary")
    assert p is None and "studente" in why
    p, why = ev("Anna Neri - Studentessa presso Scuola Alfa Beta | LinkedIn")
    assert p is None
    p, why = ev("Marco Blu - Formato presso Scuola Alfa Beta | LinkedIn")
    assert p is None
    # ex allievo che oggi lavora altrove: la scuola compare solo nella formazione
    p, why = ev("Paolo Gialli - Cloud Engineer | LinkedIn",
                "Experience: Retelit · Education: Scuola Alfa Beta · Location: Milano")
    assert p is None and "solo nella formazione" in why


def test_school_staff_is_kept_even_if_they_mention_students():
    p, why = ev("Giulia Rossi - Tutor studenti presso Scuola Alfa Beta | LinkedIn",
                "Experience: Scuola Alfa Beta · Location: Milano")
    assert p and not why and p.role == "Tutor studenti" and p.confidence == 0.6
    p, _ = ev("Sara Bianchi - Docente di Marketing | LinkedIn", "Experience: Scuola Alfa Beta")
    assert p and p.reasons == ()
    p, _ = ev("Mario Rossi - Coordinatore NOC presso Retelit | LinkedIn",
              "Experience: Retelit · Education: Scuola Alfa Beta")
    assert p is None  # "coordinatore" ma presso un'altra azienda


def test_contrary_evidence_lowers_confidence():
    p, _ = ev("Carlo Verdi - Manager at EY | LinkedIn", "Scuola Alfa Beta")
    assert p.confidence == 0.22 and "altro datore di lavoro (EY)" in p.reasons[0]
    p, _ = ev("Ivo Neri - Head of Security at Moresi.com | LinkedIn", "Scuola Alfa Beta",
              url="https://ch.linkedin.com/in/ivo")
    assert p.confidence == 0.12 and len(p.reasons) == 2  # altro datore e altro paese
    p, _ = ev("Lia Bruni - Ex docente presso Scuola Alfa Beta | LinkedIn")
    assert p.confidence == 0.27 and "ex collaboratore" in p.reasons[0]
    p, _ = ev("Eva Riva - Docente presso Scuola Alfa Beta | LinkedIn", "Location: Toronto, Canada")
    assert p.confidence == 0.27 and "Toronto" in p.reasons[0]
    p, _ = ev("Eva Riva - Docente presso Scuola Alfa Beta | LinkedIn", "Location: Milano, Lombardia, Italia",
              url="https://ca.linkedin.com/in/eva")
    assert p.confidence == 0.6  # la localita' in Italia vale piu' del sottodominio


def test_company_name_variants_and_fields():
    assert mentions("its angelo rizzoli", "Direttore ITS Academy Angelo Rizzoli")
    assert not mentions("its angelo rizzoli", "ITS Lombardia")
    assert snippet_fields("Esperienza: Acme · Formazione: Politecnico · Località: Milano") == {
        "experience": "Acme", "education": "Politecnico", "location": "Milano"}


class Engine:
    id, label, delay, quota_free = "e", "Motore", 0, False

    def __init__(self, hits):
        self.hits = hits

    def search(self, query):
        return self.hits


def test_dork_source_reports_excluded_profiles():
    from app.engines import Hit
    hits = [Hit("Luca Verdi - Student at Scuola Alfa Beta | LinkedIn", "", "https://it.linkedin.com/in/a"),
            Hit("Giulia Rossi - Docente presso Scuola Alfa Beta | LinkedIn", "", "https://it.linkedin.com/in/b")]
    t = Target(CO, DOM)
    people = DorkSource(engine=Engine(hits), sleep=lambda s: None).search(t)
    assert [p.full_name for p in people] == ["Giulia Rossi"]
    excluded = next(f for f in t.findings if f.kind == "excluded")
    assert excluded.title.startswith("1 profili scartati")


# ---- punteggio: nome plausibile e indizi ---------------------------------------------------------------------

def test_unknown_first_name_and_evidence_in_score():
    assert known_first_name("Niccolò") and known_first_name("Maria Luisa") and not known_first_name("Mugged")
    conf, reasons = scoring.score([Person("Mugged", "Man", source="dorks", confidence=0.6)])
    assert conf == 0.56 and "non riconosciuto" in reasons[-1]
    conf, reasons = scoring.score([Person("Carlo", "Verdi", source="dorks", confidence=0.27,
                                          reasons=("Indizio: profilo di un altro paese",))])
    assert conf == 0.45 and "Indizio: profilo di un altro paese" in reasons


# ---- sito e archivi ---------------------------------------------------------------------------------------

COURSES = """<html><body><h2>I nostri corsi</h2>
<h3>Sviluppo Software</h3><p>Software Architect</p>
<h3>Business Intelligence</h3><p>Data &amp; Analytics Engineer</p>
<h3>Growth Hacker</h3><p>Advertising Specialist</p>
<h3>Giulia Rossi</h3><p>Responsabile Marketing</p>
<p>Anna Neri - Studentessa del corso Packaging</p>
<div id="comments"><div class="comment"><b>Junk Car Removal</b><p>Marketing Manager</p></div></div>
</body></html>"""


def test_website_ignores_course_titles_spam_and_testimonials():
    people = extract_people(COURSES, "https://scuolaalfa.it/chi-siamo", DOM)
    assert [(p.full_name, p.role) for p in people] == [("Giulia Rossi", "Responsabile Marketing")]
    assert extract_people(COURSES, "https://scuolaalfa.it/soci/attachment/cefriel/", DOM) == []


def test_keywords_are_whole_words():
    assert keyword_hits("/scopri/corsi/social-media-manager/") == 0  # "soci" non e' in "social"
    assert keyword_hits("/chi-siamo/soci/") == 2 and keyword_hits("/team2/") == 1
    assert keyword_hits("/dicono-di-noi/") == 0  # testimonianze, non personale
    assert skip_page("/chi-siamo/soci/attachment/x/") and skip_page("/?attachment_id=12")
    assert is_student("Studentessa ITS Packaging") and not is_student("Tutor studenti")


# ---- informazioni sull'organizzazione ----------------------------------------------------------------------

def test_technologies_are_accurate():
    html = ('<meta name="generator" content="WordPress 6.8.3"><meta name="generator" content="Site Kit by Google '
            '1.160.0"><meta name="generator" content="Elementor 3.31.2; features: x">'
            '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>')
    techs = {t["name"]: t["version"] for t in sitefacts.technologies(html, {"Server": "cloudflare", "CF-RAY": "1"})}
    assert techs == {"WordPress": "6.8.3", "Site Kit by Google": "1.160.0", "Elementor": "3.31.2",
                     "jQuery": "3.7.1", "Cloudflare": ""}
    only_files = sitefacts.technologies('<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>')
    assert {t["name"]: t["version"] for t in only_files}["WordPress"] == ""  # nessuna versione inventata


def test_international_prefix_is_the_same_number():
    assert sitefacts.phones('<a href="tel:00390236680400">x</a><p>Tel. 02 36680400</p>') == ["02 36680400"]
    assert sitefacts.phones('<a href="tel:00390236680400">x</a>') == ["+390236680400"]


DNS = {
    "scuolaalfa.it": {"NS": ["a.ns.cloudflare.com"], "A": ["192.0.2.1"], "MX": ["aspmx.l.google.com"]},
    # tre varianti registrate insieme presso lo stesso provider, con la posta predefinita
    "scuolaalfa.net": {"NS": ["dns.provider.example", "dns2.provider.example"], "A": ["198.51.100.1"],
                       "MX": ["mx.scuolaalfa.net"]},
    "scuolaalfa.org": {"NS": ["dns2.provider.example", "dns.provider.example"], "A": ["198.51.100.2"],
                       "MX": ["mx.scuolaalfa.org"]},
    # variante isolata con posta predefinita del provider
    "scuolaalfa.info": {"NS": ["ns.altro.example"], "A": ["203.0.113.7"], "MX": ["mx.scuolaalfa.info"]},
    # variante isolata con un servizio di posta dedicato
    "scuolalfa.it": {"NS": ["ns.evil.example"], "A": ["203.0.113.9"], "MX": ["mail.evil-host.example"]},
}


def lookup(name, rtype):
    return None if name not in DNS else DNS[name].get(rtype, [])


def test_typosquat_bulk_and_default_mail():
    assert provider_default_mx("mx.scuolaalfa.net", "scuolaalfa.net")
    t = Target(CO, DOM)
    TyposquatSource(lookup).search(t)
    by = {f.title: f for f in t.findings}
    assert by["scuolaalfa.net"].severity == by["scuolaalfa.org"].severity == "low"
    assert "in blocco" in by["scuolaalfa.net"].detail
    assert by["scuolaalfa.info"].severity == "medium" and "predefinita" in by["scuolaalfa.info"].detail
    assert by["scuolalfa.it"].severity == "high" and "dedicato" in by["scuolalfa.it"].detail


class Resp:
    def __init__(self, data=None, status=200):
        self._data, self.status_code = data, status

    def json(self):
        return self._data


def test_internetdb_skips_shared_infrastructure():
    assert third_party({"ports": [80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880]}) == \
        "Cloudflare"
    assert third_party({"ports": [25], "hostnames": ["alt1.aspmx.l.google.com"]}) == "Google"
    assert third_party({"ports": [22, 443], "hostnames": ["vpn.scuolaalfa.it"]}) == ""
    data = {"104.21.1.1": {"ports": [80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8880],
                           "vulns": ["CVE-2023-0001"]},
            "5.9.10.11": {"ports": [443, 3389], "hostnames": ["vpn.scuolaalfa.it"]}}
    resolver = {"scuolaalfa.it": ["104.21.1.1"], "vpn.scuolaalfa.it": ["5.9.10.11"]}
    t = Target(CO, DOM)
    InternetDbSource(lambda url, **k: Resp(data.get(url.rsplit("/", 1)[-1]), 200 if url.rsplit("/", 1)[-1] in data
                                           else 404),
                     lambda n, r: resolver.get(n) if r == "A" else None, lambda s: None).search(t)
    titles = [f.title for f in t.findings]
    assert "1 indirizzi di Cloudflare (infrastruttura condivisa)" in titles
    assert any(x.startswith("5.9.10.11") for x in titles)
    assert not any(f.kind == "vuln" for f in t.findings)  # niente CVE attribuite all'azienda per un IP Cloudflare


@pytest.mark.parametrize("name", ["Mugged", "Growth", "Junk", "Business"])
def test_non_names_are_not_known_first_names(name):
    assert not known_first_name(name)
