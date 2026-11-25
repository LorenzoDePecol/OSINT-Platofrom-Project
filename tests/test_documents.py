"""Fonte metadati dei documenti: test senza rete, con PDF e DOCX veri generati in memoria."""
import io
import zipfile

import pytest
import requests
from pypdf import PdfWriter

from app.engines import EngineError, Hit
from app.sources import REGISTRY, Target
from app.sources import documents as d
from app.sources.base import Cancelled, SourceError


def make_pdf(author: str | None = None) -> bytes:
    w = PdfWriter()
    w.add_blank_page(72, 72)
    if author is not None:
        w.add_metadata({"/Author": author, "/Producer": "Microsoft Word"})
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue()


def make_office(creator: str = "", modified_by: str = "", core: str | None = None) -> bytes:
    xml = core or (
        '<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties '
        'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:title>Listino</dc:title><dc:creator>{creator}</dc:creator>"
        f"<cp:lastModifiedBy>{modified_by}</cp:lastModifiedBy></cp:coreProperties>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("docProps/core.xml", xml)
    return buf.getvalue()


# ---- metadati ---------------------------------------------------------------------------------------------

def test_pdf_and_office_metadata():
    assert d.extract_metadata(make_pdf("Mario Rossi")) == [("Mario Rossi", "autore")]
    assert d.extract_metadata(make_pdf()) == []
    assert d.extract_metadata(make_office("ROSSI Giulia", "Anna Verdi")) == [
        ("ROSSI Giulia", "autore"), ("Anna Verdi", "ultima modifica")]
    assert d.extract_metadata(make_office("Luca D&apos;Angelo")) == [("Luca D'Angelo", "autore")]


@pytest.mark.parametrize("data", [
    b"", b"<html>404</html>", b"%PDF-1.7 troncato", make_pdf("Mario Rossi")[:200], b"PK\x03\x04rotto",
])
def test_broken_or_unknown_files_give_no_metadata(data):
    assert d.extract_metadata(data) == []


def make_office_with_app(creator: str = "", manager: str = "", company: str = "") -> bytes:
    core = ('<cp:coreProperties xmlns:cp="x" xmlns:dc="http://purl.org/dc/elements/1.1/">'
            f"<dc:creator>{creator}</dc:creator></cp:coreProperties>")
    app = ('<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
           f"<Company>{company}</Company><Manager>{manager}</Manager></Properties>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("docProps/core.xml", core)
        z.writestr("docProps/app.xml", app)
    return buf.getvalue()


def make_odf(creator: str = "", initial: str = "") -> bytes:
    meta = ('<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" '
            'xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0"><office:meta>'
            f"<meta:initial-creator>{initial}</meta:initial-creator>"
            f"<dc:creator>{creator}</dc:creator></office:meta></office:document-meta>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("mimetype", "application/vnd.oasis.opendocument.text")
        z.writestr("meta.xml", meta)
    return buf.getvalue()


def make_rtf(author: str = "", operator: str = "") -> bytes:
    info = ""
    if author:
        info += "{\\author " + author + "}"
    if operator:
        info += "{\\operator " + operator + "}"
    return ("{\\rtf1\\ansi{\\info" + info + "}Testo}").encode("latin-1")


def test_office_app_xml_manager():
    # il responsabile (Manager) e' una persona; Company e' l'azienda e viene ignorata come autore
    assert d.extract_metadata(make_office_with_app(creator="Mario Rossi", manager="Anna Verdi",
                                                   company="Acme S.r.l.")) == [
        ("Mario Rossi", "autore"), ("Anna Verdi", "manager")]


def test_odf_metadata():
    assert d.extract_metadata(make_odf(creator="Giulia Bianchi", initial="Luca Neri")) == [
        ("Giulia Bianchi", "autore"), ("Luca Neri", "creato da")]


def test_rtf_metadata():
    assert d.extract_metadata(make_rtf(author="Mario Rossi", operator="Anna Verdi")) == [
        ("Mario Rossi", "autore"), ("Anna Verdi", "ultima modifica")]
    assert d.extract_metadata(make_rtf()) == []


def test_embedded_usernames_from_user_paths():
    # path Windows in un RTF e in un PDF, path Unix: ne ricava gli username (schema account interni)
    rtf = ("{\\rtf1 {\\*\\template C:\\\\Users\\\\m.rossi\\\\Modelli\\\\x.dotx}}").encode("latin-1")
    assert d.embedded_usernames(rtf) == ["m.rossi"]
    pdf = make_pdf("Mario Rossi") + b"\n% /home/gbianchi/report.tex"
    assert d.embedded_usernames(pdf) == ["gbianchi"]
    # nei file Office il path sta nei componenti XML dell'archivio
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("docProps/core.xml", "<cp/>")
        z.writestr("word/_rels/document.xml.rels", '<r Target="C:\\Users\\a.neri\\doc.docx"/>')
    assert d.embedded_usernames(buf.getvalue()) == ["a.neri"]
    # valori generici scartati
    assert d.embedded_usernames(b"/home/administrator/x /Users/Default/y") == []


def test_office_without_core_or_with_oversized_core():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", "<w/>")
    assert d.extract_metadata(buf.getvalue()) == []
    huge = make_office(core="<dc:creator>Mario Rossi</dc:creator>" + " " * (d.MAX_CORE_XML + 1))
    assert d.extract_metadata(huge) == []


# ---- dai metadati alle persone ----------------------------------------------------------------------------

def names(value: str, company: str = "Acme S.r.l.") -> list[tuple[str, str, float, str]]:
    return [(p.first, p.last, p.confidence, p.email)
            for p in d.authors_to_people(value, company, "acme.example", "https://acme.example/a.pdf")]


def test_author_formats():
    assert names("Mario Rossi") == [("Mario", "Rossi", 0.5, "")]
    assert names("Rossi, Mario") == [("Mario", "Rossi", 0.5, "")]
    assert names("ROSSI Mario") == [("Mario", "Rossi", 0.5, "")]
    assert names("DE PECOL Maria") == [("Maria", "De Pecol", 0.5, "")]
    assert names("mario rossi") == [("Mario", "Rossi", 0.5, "")]
    assert names("Mario Rossi; Anna Verdi") == [("Mario", "Rossi", 0.5, ""), ("Anna", "Verdi", 0.5, "")]
    assert names("mario.rossi") == [("Mario", "Rossi", 0.3, "")]
    assert names("Mario Rossi <mario.rossi@acme.example>") == [("Mario", "Rossi", 0.5, "mario.rossi@acme.example")]
    assert names("giulia.bianchi@acme.example") == [("Giulia", "Bianchi", 0.4, "giulia.bianchi@acme.example")]


@pytest.mark.parametrize("value", [
    "Administrator", "Microsoft Office User", "Utente Windows", "mrossi", "HP Inc.", "Acme S.r.l.",
    "ACME", "Ufficio Marketing", "mrossi@gmail.com", "", "x" * 300,
])
def test_generic_authors_are_discarded(value):
    assert names(value) == []


def test_same_author_in_more_documents_is_more_reliable():
    people = (d.authors_to_people("Mario Rossi", "Acme", "acme.example", "https://acme.example/1.pdf")
              + d.authors_to_people("ROSSI Mario", "Acme", "acme.example", "https://acme.example/2.docx")
              + d.authors_to_people("Anna Verdi", "Acme", "acme.example", "https://acme.example/2.docx"))
    by = {p.full_name: p for p in d.boost_repeated(people)}
    assert by["Mario Rossi"].confidence == pytest.approx(0.6) and by["Anna Verdi"].confidence == 0.5


# ---- ricerca dei documenti --------------------------------------------------------------------------------

HOME = """<html><body>
<a href="/area-download">Area download</a> <a href="/chi-siamo">Chi siamo</a>
<a href="/files/brochure.pdf">Brochure</a> <a href="https://cdn.altro.example/x.pdf">CDN esterno</a>
<a href="https://docs.acme.example/listino.xlsx">Listino</a> <a href="/privato/riservato.pdf">riservato</a>
<a href="/immagine.png">logo</a>
</body></html>"""
DOWNLOAD = '<html><a href="/files/bilancio.pdf">Bilancio</a> <a href="/files/brochure.pdf">Brochure</a></html>'
SITEMAP = "<urlset><url><loc>https://acme.example/files/modulo.docx</loc></url></urlset>"


def test_links():
    assert d.document_links(HOME, "https://acme.example/", "acme.example") == [
        "https://acme.example/files/brochure.pdf", "https://docs.acme.example/listino.xlsx",
        "https://acme.example/privato/riservato.pdf"]
    assert d.listing_pages(HOME, "https://acme.example/", "acme.example") == ["https://acme.example/area-download"]
    assert d.search_query("acme.example") == (
        "site:acme.example (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx OR filetype:odt "
        "OR filetype:ods OR filetype:odp OR filetype:rtf)")


class Resp:
    def __init__(self, text="", status=200, ctype="text/html"):
        self.text, self.status_code, self.headers = text, status, {"Content-Type": ctype}


class FakeEngine:
    id, label, delay = "fake", "Motore finto", 0

    def __init__(self, hits=None, error=None):
        self.hits, self.error, self.queries = hits or [], error, []

    def search(self, query):
        self.queries.append(query)
        if self.error:
            raise EngineError(self.error)
        return self.hits


FILES = {
    "https://acme.example/files/brochure.pdf": make_pdf("Mario Rossi"),
    "https://acme.example/files/bilancio.pdf": make_pdf("ROSSI Mario"),
    "https://docs.acme.example/listino.xlsx": make_office("Giulia Bianchi", "Microsoft Office User"),
    "https://acme.example/files/modulo.docx": make_office("Administrator", "anna.verdi"),
    "https://acme.example/files/da-motore.pdf": make_pdf("Luca Neri"),
    "https://acme.example/privato/riservato.pdf": make_pdf("Segreto Assoluto"),
}


def fake_get(pages):
    def get(url, **_):
        return pages.get(url, Resp(status=404))
    return get


def site(home=HOME):
    return {
        "https://acme.example": Resp(home),
        "https://acme.example/robots.txt": Resp("User-agent: *\nDisallow: /privato/", ctype="text/plain"),
        "https://acme.example/sitemap.xml": Resp(SITEMAP, ctype="application/xml"),
        "https://acme.example/area-download": Resp(DOWNLOAD),
    }


def source(pages=None, engine=None, downloaded=None):
    def download(url, max_bytes):
        if downloaded is not None:
            downloaded.append(url)
        return FILES.get(url)
    return d.DocumentsSource(get=fake_get(site() if pages is None else pages), download=download,
                             engine=engine or FakeEngine(), sleep=lambda s: None)


def test_end_to_end_with_site_sitemap_and_engine():
    engine = FakeEngine([Hit("Bilancio", "", "https://acme.example/files/da-motore.pdf"),
                         Hit("Altro sito", "", "https://altro.example/doc.pdf"),
                         Hit("Pagina", "", "https://acme.example/news")])
    downloaded, notes = [], []
    target = Target("Acme S.r.l.", "acme.example", progress=notes.append)
    people = source(engine=engine, downloaded=downloaded).search(target)
    by = {p.full_name: p for p in people}
    assert set(by) == {"Mario Rossi", "Giulia Bianchi", "Anna Verdi", "Luca Neri"}
    assert by["Mario Rossi"].confidence == pytest.approx(0.6)  # brochure + bilancio
    assert by["Anna Verdi"].confidence == 0.3 and by["Mario Rossi"].source == "documents"
    assert "https://acme.example/privato/riservato.pdf" not in downloaded  # robots.txt
    assert "https://altro.example/doc.pdf" not in downloaded
    assert engine.queries == [d.search_query("acme.example")]
    assert notes[-1].startswith("5 documenti letti")


def test_limits_and_search_switch(monkeypatch):
    monkeypatch.setenv("OSINT_DOCS_MAX", "1")
    monkeypatch.setenv("OSINT_DOCS_SEARCH", "0")
    engine, downloaded = FakeEngine(), []
    source(engine=engine, downloaded=downloaded).search(Target("Acme", "acme.example"))
    assert downloaded == ["https://acme.example/files/brochure.pdf"] and engine.queries == []


def test_site_down_engine_ok():
    engine = FakeEngine([Hit("x", "", "https://acme.example/files/da-motore.pdf")])
    people = source(pages={}, engine=engine).search(Target("Acme", "acme.example"))
    assert [p.full_name for p in people] == ["Luca Neri"]


def test_site_and_engine_down():
    # test separato: le risposte del motore finiscono nella cache delle ricerche (DB del singolo test)
    with pytest.raises(SourceError, match="sito.*motore: bloccato"):
        source(pages={}, engine=FakeEngine(error="bloccato")).search(Target("Acme", "acme.example"))
    # nessun documento ma nessun errore: risultato vuoto, non un errore
    assert source(pages={"https://acme.example": Resp("<p>vuoto</p>")}).search(Target("Acme", "acme.example")) == []


def test_cancel_between_downloads():
    calls = {"n": 0}

    def cancelled():
        calls["n"] += 1
        return calls["n"] > 3

    with pytest.raises(Cancelled):
        source().search(Target("Acme", "acme.example", cancelled=cancelled))


def test_registered():
    assert "documents" in REGISTRY


# ---- download limitato ------------------------------------------------------------------------------------

class Stream:
    def __init__(self, chunks, status=200, ctype="application/pdf", length=""):
        self.chunks, self.status_code = chunks, status
        self.headers = {"Content-Type": ctype, "Content-Length": length}

    def iter_content(self, size):
        yield from self.chunks

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.mark.parametrize("resp,expected", [
    (Stream([b"%PDF", b"-1.7"]), b"%PDF-1.7"),
    (Stream([b"x" * 6, b"x" * 6]), None),                 # supera il limite durante il download
    (Stream([b"x"], length="999999"), None),              # Content-Length troppo grande
    (Stream([b"<html>"], ctype="text/html"), None),       # pagina di login o errore al posto del file
    (Stream([b"x"], status=404), None),
])
def test_download_capped(monkeypatch, resp, expected):
    monkeypatch.setattr(requests, "get", lambda *a, **k: resp)
    assert d.download_capped("https://acme.example/a.pdf", 10) == expected


def test_download_network_error(monkeypatch):
    def boom(*a, **k):
        raise requests.ConnectionError("down")
    monkeypatch.setattr(requests, "get", boom)
    assert d.download_capped("https://acme.example/a.pdf", 10) is None
