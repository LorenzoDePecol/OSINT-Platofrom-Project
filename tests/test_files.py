"""File trovati: registrazione, scarico su richiesta (limiti, SSRF), anteprima sicura, download, cancellazione."""
import hashlib
import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from app import audit, companies, files, jobs, retention
from app.engines import Hit
from app.main import app
from app.sources import FileRef, Finding, Target
from app.sources.filedorks import FileDorksSource
from app.sources.github_secrets import raw_url

client = TestClient(app)
PUBLIC = lambda host: ["93.184.216.34"]
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32


class Resp:
    def __init__(self, status=200, body=b"", headers=None, chunk=64):
        self.status_code, self.body, self.headers, self.chunk = status, body, headers or {}, chunk

    def iter_content(self, size):
        for i in range(0, len(self.body), self.chunk):
            yield self.body[i:i + self.chunk]

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def job():
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["demo"])
    jobs._finish(jid, "done")
    return jid


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    monkeypatch.setattr(files, "resolve_ips", PUBLIC)


def add(job, url="https://acme.example/docs/a.txt", title="a", category="document", severity="info"):
    jobs._store_files(job, "filedorks", [FileRef(url, title, category, severity)])
    return next(f["id"] for f in files.list_files(job) if f["url"] == url)


def serve(monkeypatch, resp_or_fn):
    calls = []

    def opener(url):
        calls.append(url)
        return resp_or_fn(url) if callable(resp_or_fn) else resp_or_fn
    monkeypatch.setattr(files, "_open", opener)
    return calls


# ---- registrazione ----------------------------------------------------------------------------------------

def test_target_add_file_dedupes_validates_and_caps():
    t = Target("Acme", "acme.example")
    t.add_file("https://acme.example/a.pdf", "A", "document", "high")
    t.add_file("https://acme.example/a.pdf")
    t.add_file("ftp://acme.example/b")
    t.add_file("javascript:alert(1)")
    t.add_file("https://acme.example/c", severity="boh")
    assert [(f.url, f.severity) for f in t.files] == [("https://acme.example/a.pdf", "high"),
                                                      ("https://acme.example/c", "info")]
    for i in range(400):
        t.add_file(f"https://acme.example/{i}")
    assert len(t.files) == 300


def test_stored_files_are_unique_per_job_and_sorted_by_severity(job):
    jobs._store_files(job, "filedorks", [FileRef("https://acme.example/a", "a", "x", "low"),
                                         FileRef("https://acme.example/b", "b", "x", "high"),
                                         FileRef("https://acme.example/a", "dup", "x", "low")])
    assert [f["title"] for f in files.list_files(job)] == ["b", "a"]


def test_filedorks_registers_files_without_downloading(monkeypatch):
    monkeypatch.setenv("OSINT_CACHE_HOURS", "0")

    class Eng:
        id, label, delay, quota_free = "e", "E", 0, True

        def search(self, q):
            return [Hit("dump", "", "https://acme.example/db.sql?token=SEGRETO")]

    t = Target("Acme", "acme.example")
    FileDorksSource(Eng(), sleep=lambda s: None).search(t)
    assert [(f.url, f.category, f.severity) for f in t.files] == [("https://acme.example/db.sql", "backup", "high")]
    assert raw_url("https://github.com/acme/infra/blob/main/.env") == \
        "https://raw.githubusercontent.com/acme/infra/main/.env"
    assert raw_url("https://altro.example/x") == "https://altro.example/x"
    assert isinstance(Finding("a", "b"), Finding)


def test_job_run_stores_files_from_sources(monkeypatch):
    class Src:
        name, label = "staff_test", "S"

        def search(self, target):
            target.add_file("https://acme.example/x.pdf", "x", "document")
            return []

    from app.sources import REGISTRY
    monkeypatch.setitem(REGISTRY, "staff_test", Src())
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["staff_test"])
    jobs.run_job(jid)
    assert [f["url"] for f in files.list_files(jid)] == ["https://acme.example/x.pdf"]
    assert files.list_files(jid)[0]["status"] == "found"          # registrato, NON scaricato
    assert not files.files_dir().exists() or not list(files.files_dir().rglob("*.bin"))


# ---- URL e percorsi ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("url,ips,msg", [
    ("ftp://acme.example/a", ["93.184.216.34"], "http o https"),
    ("file:///etc/passwd", ["93.184.216.34"], "http o https"),
    ("https://user:pw@acme.example/a", ["93.184.216.34"], "credenziali"),
    ("http://localhost/a", ["127.0.0.1"], "non pubblico"),
    ("http://intranet.acme.example/a", ["10.0.0.5"], "non pubblico"),
    ("http://metadata.acme.example/a", ["169.254.169.254"], "non pubblico"),
    ("http://mix.acme.example/a", ["93.184.216.34", "192.168.1.1"], "non pubblico"),
    ("http://v6.acme.example/a", ["::1"], "non pubblico"),
    ("http://nope.acme.example/a", [], "non risolve"),
])
def test_check_url_blocks_unsafe_targets(url, ips, msg):
    with pytest.raises(files.FileError, match=msg):
        files.check_url(url, lambda host: ips)


def test_check_url_accepts_public():
    assert files.check_url("https://acme.example/a.pdf", PUBLIC) == "https://acme.example/a.pdf"


def test_disk_path_never_uses_remote_name(job):
    fid = add(job, "https://acme.example/../../etc/passwd")
    p = files.path_for(job, fid)
    assert p.name == f"{fid}.bin" and p.parent.name == f"job{job}"
    assert files.files_dir() in p.parents
    row = files.get_file(fid)
    assert "/" not in files.display_name(row) and ".." not in files.display_name(row).replace("passwd", "")


def test_sniff_by_content_not_by_name():
    assert files.sniff(b"%PDF-1.7", "x.txt") == "pdf"
    assert files.sniff(PNG, "x.pdf") == "png"
    assert files.sniff(b"\xff\xd8\xff\xe0", "a") == "jpeg" and files.sniff(b"GIF89a....", "a") == "gif"
    assert files.sniff(b"RIFF\0\0\0\0WEBPVP8 ", "a") == "webp"
    assert files.sniff(b"PK\x03\x04", "r.docx") == "docx" and files.sniff(b"PK\x03\x04", "r.bin") == "zip"
    assert files.sniff(b"MZ\x90\0", "doc.pdf") == "exe" and files.sniff(b"\x7fELF", "a") == "exe"
    assert files.sniff("ciao, è un testo".encode(), "a") == "text" and files.sniff(b"\0\1\2", "a") == "binary"
    assert files.sniff(b"<svg onload=alert(1)>", "a.svg") == "text"     # SVG non e' un'immagine per noi


# ---- scarico ----------------------------------------------------------------------------------------------

def test_fetch_saves_file_with_hash_kind_and_audit(job, monkeypatch):
    fid = add(job)
    body = b"Credenziali: <b>admin</b>"
    serve(monkeypatch, Resp(200, body, {"Content-Type": "text/html", "Content-Length": str(len(body))}))
    row = files.fetch(fid)
    assert row["status"] == "downloaded" and row["size"] == len(body) and row["kind"] == "text"
    assert row["sha256"] == hashlib.sha256(body).hexdigest() and row["content_type"] == "text/html"
    assert files.path_for(job, fid).read_bytes() == body
    log = next(r for r in audit.entries() if r["action"] == "file_fetched")
    assert "acme.example" in log["detail"] and row["sha256"][:16] in log["detail"] and "docs/a.txt" not in log["detail"]
    with pytest.raises(files.FileError, match="gia' scaricato"):
        files.fetch(fid)


def test_fetch_follows_redirects_but_rechecks_each_hop(job, monkeypatch):
    fid = add(job)

    def dns(host):
        return ["10.0.0.9"] if host == "interno.example" else ["93.184.216.34"]
    monkeypatch.setattr(files, "resolve_ips", dns)
    serve(monkeypatch, lambda url: Resp(302, b"", {"Location": "http://interno.example/secret"})
          if "acme" in url else Resp(200, b"segreto"))
    with pytest.raises(files.FileError, match="non pubblico"):
        files.fetch(fid)
    row = files.get_file(fid)
    assert row["status"] == "failed" and "non pubblico" in row["error"] and not files.path_for(job, fid).exists()


def test_fetch_follows_a_safe_redirect_and_limits_the_chain(job, monkeypatch):
    fid = add(job)
    serve(monkeypatch, lambda url: Resp(301, b"", {"Location": "/b"}) if url.endswith("a.txt") else Resp(200, b"ok"))
    assert files.fetch(fid)["size"] == 2
    loop = add(job, "https://acme.example/loop")
    serve(monkeypatch, Resp(302, b"", {"Location": "/loop"}))
    with pytest.raises(files.FileError, match="reindirizzamenti"):
        files.fetch(loop)


def test_fetch_size_limits(job, monkeypatch):
    monkeypatch.setenv("OSINT_FILES_MAX_MB", "0.001")      # ~1 KB
    big = add(job, "https://acme.example/big")
    serve(monkeypatch, Resp(200, b"x" * 5000, {"Content-Length": "5000"}))
    with pytest.raises(files.FileError, match="troppo grande"):
        files.fetch(big)
    liar = add(job, "https://acme.example/liar")            # Content-Length mente: si ferma durante il flusso
    serve(monkeypatch, Resp(200, b"x" * 5000, {"Content-Length": "10"}))
    with pytest.raises(files.FileError, match="troppo grande"):
        files.fetch(liar)
    assert not files.path_for(job, liar).exists() and not files.path_for(job, liar).with_suffix(".part").exists()
    assert files.get_file(liar)["status"] == "failed"


def test_job_quota_and_retry_after_failure(job, monkeypatch):
    monkeypatch.setenv("OSINT_FILES_MAX_JOB_MB", "0.001")
    a, b = add(job, "https://acme.example/a"), add(job, "https://acme.example/b")
    serve(monkeypatch, Resp(200, b"x" * 900))
    files.fetch(a)
    with pytest.raises(files.FileError):
        files.fetch(b)                                       # oltre lo spazio rimasto del job
    monkeypatch.setenv("OSINT_FILES_MAX_JOB_MB", "10")
    serve(monkeypatch, Resp(404))
    with pytest.raises(files.FileError, match="HTTP 404"):
        files.fetch(b)
    assert files.get_file(b)["status"] == "failed"
    serve(monkeypatch, Resp(200, b"adesso si"))
    assert files.fetch(b)["status"] == "downloaded"          # un fallimento si puo' ritentare


def test_network_error_is_reported_without_url(job, monkeypatch):
    import requests
    fid = add(job, "https://acme.example/a?token=SEGRETO")

    def boom(url):
        raise requests.ConnectionError(f"timeout su {url}")
    monkeypatch.setattr(files, "_open", boom)
    with pytest.raises(files.FileError) as e:
        files.fetch(fid)
    assert "SEGRETO" not in str(e.value) and "ConnectionError" in str(e.value)


# ---- anteprima --------------------------------------------------------------------------------------------

def zipped(members: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in members.items():
            z.writestr(name, text)
    return buf.getvalue()


def download(job, monkeypatch, url, body):
    fid = add(job, url)
    serve(monkeypatch, Resp(200, body))
    files.fetch(fid)
    return files.get_file(fid)


def test_preview_text_is_plain_and_truncated(job, monkeypatch):
    row = download(job, monkeypatch, "https://acme.example/n.txt", b"A" * 150_000)
    p = files.preview(row)
    assert p["kind"] == "text" and len(p["text"]) == files.PREVIEW_CHARS and p["truncated"]


def test_preview_office_documents(job, monkeypatch):
    docx = zipped({"word/document.xml": "<w:p><w:r><w:t>Ciao</w:t></w:r><w:r><w:t xml:space=\"preserve\"> mondo &amp; co</w:t>"
                                        "</w:r></w:p><w:p><w:r><w:t>Seconda riga</w:t></w:r></w:p>"})
    assert files.preview(download(job, monkeypatch, "https://acme.example/r.docx", docx))["text"] == \
        "Ciao  mondo & co\nSeconda riga"
    xlsx = zipped({"xl/sharedStrings.xml": "<sst><si><t>Stipendio</t></si><si><t>Mario</t></si></sst>"})
    assert "Stipendio Mario" in files.preview(download(job, monkeypatch, "https://acme.example/r.xlsx", xlsx))["text"]
    pptx = zipped({"ppt/slides/slide1.xml": "<a:t>Titolo</a:t>", "ppt/slides/slide2.xml": "<a:t>Dopo</a:t>"})
    out = files.preview(download(job, monkeypatch, "https://acme.example/r.pptx", pptx))["text"]
    assert "[diapositiva 1] Titolo" in out and "[diapositiva 2] Dopo" in out


def test_preview_zip_lists_without_extracting(job, monkeypatch):
    row = download(job, monkeypatch, "https://acme.example/a.zip", zipped({"a.txt": "x" * 10, "dir/b.sql": "y"}))
    p = files.preview(row)
    assert p["kind"] == "zip" and p["entries"] == ["a.txt  (10 byte)", "dir/b.sql  (1 byte)"] and not p["text"]
    assert "non viene estratto" in p["info"][0]
    assert not any(files.files_dir().rglob("a.txt"))


def test_preview_pdf(job, monkeypatch):
    from pypdf import PdfWriter
    w = PdfWriter()
    w.add_blank_page(100, 100)
    w.add_metadata({"/Author": "Mario Rossi"})
    buf = io.BytesIO()
    w.write(buf)
    p = files.preview(download(job, monkeypatch, "https://acme.example/a.pdf", buf.getvalue()))
    assert p["kind"] == "pdf" and "pagine: 1" in p["info"] and any("Mario Rossi" in i for i in p["info"])


def test_preview_executable_and_binary_show_hexdump_with_warning(job, monkeypatch):
    p = files.preview(download(job, monkeypatch, "https://acme.example/setup.exe", b"MZ\x90\0" + b"\1" * 600))
    assert p["kind"] == "exe" and "non aprirlo" in p["warning"] and p["text"].startswith("000000  4d 5a")
    assert "Dump esadecimale" in p["info"][-1]
    script = files.preview(download(job, monkeypatch, "https://acme.example/run.sh", b"rm -rf /\n"))
    assert "non aprirlo" in script["warning"] and script["text"] == "rm -rf /\n"      # testo: si legge, non si esegue


def test_broken_documents_do_not_break_the_preview(job, monkeypatch):
    p = files.preview(download(job, monkeypatch, "https://acme.example/rotto.pdf", b"%PDF-1.4 non e' un pdf"))
    assert any("Anteprima non disponibile" in i for i in p["info"]) and p["text"]
    assert files.preview(download(job, monkeypatch, "https://acme.example/x.docx", b"PK\x03\x04rotto"))["text"]


# ---- rotte ------------------------------------------------------------------------------------------------

def test_routes_fetch_view_escape_download_and_delete(job, monkeypatch):
    fid = add(job, "https://acme.example/note.txt", "Note", "document", "medium")
    page = client.get(f"/jobs/{job}").text
    assert "File trovati (1)" in page and "solo indirizzo" in page and "Scarica" in page
    serve(monkeypatch, Resp(200, b"<script>alert(1)</script> password=1234"))
    frag = client.post(f"/files/{fid}/fetch").text
    assert frag.startswith('<div id="files">') and "scaricato" in frag and "Visualizza" in frag
    view = client.get(f"/files/{fid}").text
    assert "<script>alert(1)</script>" not in view and "&lt;script&gt;alert(1)&lt;/script&gt;" in view
    dl = client.get(f"/files/{fid}/download")
    assert dl.status_code == 200 and dl.headers["content-type"] == "application/octet-stream"
    assert "attachment" in dl.headers["content-disposition"] and dl.headers["x-content-type-options"] == "nosniff"
    assert dl.content == b"<script>alert(1)</script> password=1234"
    assert client.get(f"/files/{fid}/raw").status_code == 404          # non e' un'immagine
    assert [r["action"] for r in audit.entries() if r["action"] in ("file_fetched", "file_saved")] == \
        ["file_saved", "file_fetched"]
    gone = client.post(f"/files/{fid}/delete").text
    assert "Copia locale eliminata" in gone and not files.path_for(job, fid).exists()
    assert files.get_file(fid)["status"] == "found" and client.get(f"/files/{fid}/download").status_code == 404


def test_image_is_served_with_safe_headers_only_if_really_an_image(job, monkeypatch):
    img = download(job, monkeypatch, "https://acme.example/foto.svg", PNG)      # nome SVG, contenuto PNG
    r = client.get(f"/files/{img['id']}/raw")
    assert r.status_code == 200 and r.headers["content-type"] == "image/png"
    assert "sandbox" in r.headers["content-security-policy"] and r.headers["x-content-type-options"] == "nosniff"
    assert f'src="/files/{img["id"]}/raw"' in client.get(f"/files/{img['id']}").text
    fake = download(job, monkeypatch, "https://acme.example/finta.png", b"<svg onload=alert(1)>")
    assert client.get(f"/files/{fake['id']}/raw").status_code == 404           # nome PNG, contenuto SVG/testo


def test_fetch_route_reports_errors_in_the_row(job, monkeypatch):
    fid = add(job, "http://localhost/admin")
    monkeypatch.setattr(files, "resolve_ips", lambda h: ["127.0.0.1"])
    frag = client.post(f"/files/{fid}/fetch").text
    assert "non pubblico" in frag and files.get_file(fid)["status"] == "failed"


def test_bulk_fetch_limits_and_skips_foreign_files(job, monkeypatch):
    ids = [add(job, f"https://acme.example/f{i}") for i in range(23)]
    other = add(_other_job(), "https://acme.example/altro")
    serve(monkeypatch, Resp(200, b"ok"))
    frag = client.post(f"/jobs/{job}/files/fetch", data={"file_ids": [*ids, other]}).text
    assert "Scaricati: 20" in frag and "limitata a 20" in frag
    assert files.get_file(other)["status"] == "found"                  # file di un altro job: ignorato
    assert sum(1 for f in files.list_files(job) if f["status"] == "downloaded") == 20


def _other_job():
    cid = companies.create_company("Beta", "beta.example", authorized=True)
    return jobs.create_job(cid, ["demo"])


def test_unknown_file_is_404_everywhere():
    for method, path in (("get", "/files/9"), ("get", "/files/9/raw"), ("get", "/files/9/download"),
                         ("post", "/files/9/fetch"), ("post", "/files/9/delete")):
        assert getattr(client, method)(path).status_code == 404


# ---- cancellazione ----------------------------------------------------------------------------------------

def test_deleting_job_removes_files_from_disk(job, monkeypatch):
    fid = add(job)
    serve(monkeypatch, Resp(200, b"riservato"))
    files.fetch(fid)
    path = files.path_for(job, fid)
    assert path.exists()
    assert retention.delete_job(job) is True
    assert not path.exists() and not path.parent.exists()
    with jobs.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM job_files").fetchone()[0] == 0


def test_deleting_company_and_company_data_and_purge_remove_files(monkeypatch):
    def with_file(domain):
        cid = companies.create_company(domain, domain, authorized=True)
        jid = jobs.create_job(cid, ["demo"])
        jobs._finish(jid, "done")
        fid = add(jid, f"https://{domain}/a.txt")
        serve(monkeypatch, Resp(200, b"x"))
        files.fetch(fid)
        return cid, jid, files.path_for(jid, fid)

    cid, jid, p1 = with_file("uno.example")
    retention.delete_company(cid)
    assert not p1.exists()
    cid, jid, p2 = with_file("due.example")
    retention.delete_company_data(cid)
    assert not p2.exists()
    cid, jid, p3 = with_file("tre.example")
    with jobs.connect() as c:
        c.execute("UPDATE jobs SET finished_at=datetime('now', '-400 days') WHERE id=?", (jid,))
    retention.purge()
    assert not p3.exists() and jobs.get_job(jid) is None


def test_json_export_lists_files_without_content(job, monkeypatch):
    fid = add(job)
    serve(monkeypatch, Resp(200, b"segretissimo"))
    files.fetch(fid)
    data = json.loads(client.get(f"/jobs/{job}/export.json").text)
    (f,) = data["files"]
    assert f["url"] == "https://acme.example/docs/a.txt" and f["status"] == "downloaded" and f["sha256"]
    assert "segretissimo" not in json.dumps(data)
