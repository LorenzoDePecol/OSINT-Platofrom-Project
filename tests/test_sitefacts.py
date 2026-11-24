"""Tecnologie, sedi, numeri aziendali (sito) e metadati EXIF delle immagini: test senza rete."""
import io

import pytest
from PIL import Image

from app import sitefacts as sf
from app.sources import Target
from app.sources import documents as d
from app.sources.website import WebsiteSource

PAGE = """<html><head><meta name="generator" content="WordPress 6.4.2">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.4.1"></script>
<script src="https://www.googletagmanager.com/gtm.js?id=GTM-X"></script>
<script type="application/ld+json">{"@type": "Organization", "address": {"@type": "PostalAddress",
 "streetAddress": "Via Roma 1", "postalCode": "20100", "addressLocality": "Milano", "addressCountry": "IT"}}</script>
</head><body>
<p>Centralino 02 1234 5678 - Numero verde 800 123 456 - Mario (cell.) 333 1234567 - P.IVA 01234567890</p>
<a href="tel:+39 06 98765432">Roma</a> <a href="tel:+393331234567">cellulare</a> <a href="tel:+44 20 7946 0000">UK</a>
<div itemscope itemtype="https://schema.org/PostalAddress"><span itemprop="streetAddress">Corso Italia 5</span>
<span itemprop="addressLocality">Torino</span></div>
</body></html>"""


def test_technologies_and_severity():
    techs = {t["name"]: t for t in sf.technologies(PAGE, {"Server": "Apache/2.4.41 (Ubuntu)",
                                                          "X-Powered-By": "PHP/7.4.3", "CF-RAY": "abc"})}
    assert techs["WordPress"]["version"] == "6.4.2" and techs["WordPress"]["severity"] == "info"
    assert techs["jQuery"]["version"] == "3.4.1" and techs["jQuery"]["severity"] == "medium"
    assert techs["PHP"]["severity"] == "medium" and "8.1" in techs["PHP"]["detail"]
    assert techs["Apache"]["severity"] == "low" and "intestazione server" in techs["Apache"]["detail"]
    assert "Google Tag Manager" in techs and "Cloudflare" in techs
    assert sf.technologies("<html></html>", {"X-Powered-By": "PHP/8.3.1"})[0]["severity"] == "low"
    assert sf.technologies("<html></html>") == []


def test_version_helpers():
    assert sf.version_tuple("3.4.1-beta") == (3, 4, 1) and sf._older("8.1.9", "8.2")
    assert not sf._older("10.0", "10.0") and not sf._older("", "1.0")


def test_offices_and_phones():
    assert sf.offices(PAGE) == ["Via Roma 1, 20100 Milano, IT", "Corso Italia 5, Torino"]
    nums = sf.phones(PAGE)
    assert "+39 06 98765432" in nums and "02 1234 5678" in nums and "800 123 456" in nums
    assert "+44 20 7946 0000" in nums
    assert not any("333" in n for n in nums)  # cellulari esclusi
    assert not any("01234567890" in n.replace(" ", "") for n in nums)  # partita IVA non e' un numero
    assert sf.is_personal_mobile("+39 333 1234567") and not sf.is_personal_mobile("02 1234 5678")


# ---- fonte sito aziendale ---------------------------------------------------------------------------------

class Resp:
    def __init__(self, text="", status=200, headers=None):
        self.text, self.status_code = text, status
        self.headers = {"Content-Type": "text/html", **(headers or {})}


def test_website_source_adds_findings():
    pages = {"https://acme.example": Resp(PAGE.replace("</body>", '<a href="/contatti">Contatti</a></body>'),
                                          headers={"X-Powered-By": "PHP/7.4.3"}),
             "https://acme.example/contatti": Resp('<p>Ufficio di Bologna: 051 123456</p>')}
    t = Target("Acme", "acme.example")
    WebsiteSource(get=lambda url, **_: pages.get(url, Resp(status=404)), sleep=lambda s: None).search(t)
    kinds = {}
    for f in t.findings:
        kinds.setdefault(f.kind, []).append(f)
    assert {f.title for f in kinds["technology"]} >= {"PHP 7.4.3", "WordPress 6.4.2", "jQuery 3.4.1"}
    assert [f.title for f in kinds["office"]] == ["Via Roma 1, 20100 Milano, IT", "Corso Italia 5, Torino"]
    phones = {f.title for f in kinds["phone"]}
    assert "051 123456" in phones and all(f.severity == "low" for f in kinds["phone"])


# ---- EXIF -------------------------------------------------------------------------------------------------

def jpeg(artist=None, software=None, gps=False, xp_author=None) -> bytes:
    img = Image.new("RGB", (8, 8))
    exif = Image.Exif()
    if artist:
        exif[d.EXIF_ARTIST] = artist
    if software:
        exif[d.EXIF_SOFTWARE] = software
    if xp_author:
        exif[d.EXIF_XPAUTHOR] = xp_author.encode("utf-16-le") + b"\x00\x00"
    if gps:
        exif[d.EXIF_GPS] = {1: "N", 2: (45.0, 28.0, 0.0)}
    buf = io.BytesIO()
    img.save(buf, "JPEG", exif=exif)
    return buf.getvalue()


def test_exif_metadata():
    assert d.exif_metadata(jpeg("Mario Rossi", "Adobe Photoshop 25.0", gps=True)) == {
        "authors": ["Mario Rossi"], "software": "Adobe Photoshop 25.0", "gps": True}
    assert d.exif_metadata(jpeg(xp_author="Anna Verdi"))["authors"] == ["Anna Verdi"]
    assert d.exif_metadata(jpeg()) == {"authors": [], "software": "", "gps": False}


@pytest.mark.parametrize("data", [b"", b"\xff\xd8\xff rotto", b"%PDF-1.7"])
def test_exif_broken_files(data):
    assert d.exif_metadata(data) == {"authors": [], "software": "", "gps": False}


def test_image_links():
    html = ('<img src="/foto/team.jpg"> <img src="logo.png"> <img src="https://cdn.altro.example/a.jpg">'
            '<a href="/scarica/ufficio.JPEG">foto</a> <img src="/x.tif#top">')
    assert d.image_links(html, "https://acme.example/", "acme.example") == [
        "https://acme.example/foto/team.jpg", "https://acme.example/x.tif", "https://acme.example/scarica/ufficio.JPEG"]


def test_documents_source_reads_images(monkeypatch):
    monkeypatch.setenv("OSINT_DOCS_SEARCH", "0")
    home = '<img src="/a.jpg"><img src="/b.jpg"><img src="/c.jpg"><a href="/listino.pdf">pdf</a>'
    files = {"https://acme.example/a.jpg": jpeg("Studio Foto Srl", "Lightroom", gps=True),
             "https://acme.example/b.jpg": jpeg("Studio Foto Srl", "Lightroom"),
             "https://acme.example/c.jpg": jpeg(gps=True)}
    src = d.DocumentsSource(get=lambda url, **_: Resp(home) if url == "https://acme.example" else Resp(status=404),
                            download=lambda url, n: files.get(url), sleep=lambda s: None)
    notes = []
    t = Target("Acme", "acme.example", progress=notes.append)
    assert src.search(t) == []  # autori delle foto: informazioni, non persone
    by = {f.title: f for f in t.findings}
    assert len(by["Autore nelle foto: Studio Foto Srl"].data["images"]) == 2
    gps = by["2 immagini con coordinate GPS"]
    assert gps.severity == "low" and "45" not in str(gps.data) and "non salvata" in gps.detail
    assert "Software nelle foto: Lightroom" in by
    assert notes[-1].endswith("3 immagini lette")
