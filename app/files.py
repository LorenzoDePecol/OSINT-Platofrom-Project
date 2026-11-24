"""File trovati durante le ricerche: scarico su richiesta, anteprima sicura, cancellazione.

Le fonti registrano solo l'INDIRIZZO dei file (`job_files`). Il contenuto si scarica solo quando l'utente lo
chiede, file per file, dalla pagina del job: l'app non scarica mai niente da sola. Un file trovato puo' contenere
dati personali o credenziali, e potrebbe essere malevolo: per questo

Scarico
- solo http/https, senza credenziali nell'URL; l'indirizzo deve risolvere SOLO a IP pubblici (niente rete locale,
  loopback, metadati cloud: protezione SSRF); ogni reindirizzamento (al massimo 3) viene ricontrollato;
- limite per file (OSINT_FILES_MAX_MB, default 25) e per job (OSINT_FILES_MAX_JOB_MB, default 200), timeout;
- il file va in una cartella dell'app (OSINT_FILES_DIR, default accanto al DB) con nome ricavato dall'id: il nome
  remoto non tocca mai il percorso su disco; si calcola lo SHA-256; non viene mai aperto ne' eseguito.

Anteprima (mai il file "vivo"): il contenuto e' sempre mostrato come testo escapato dalla nostra pagina.
Testo e codice, PDF e Office (testo estratto), archivio zip (solo l'elenco, mai estratto), immagini (servite con
tipo ricavato dai primi byte, `nosniff` e CSP `sandbox`), altro (dump esadecimale). HTML e SVG non vengono mai
interpretati. Il "Salva sul PC" e' sempre un download generico (`application/octet-stream`, attachment).

Cancellazione: i file vengono sovrascritti e rimossi insieme al job/profilo (retention.py) o a mano.
"""
from __future__ import annotations

import hashlib
import io
import ipaddress
import os
import re
import socket
import zipfile
from collections.abc import Callable
from html import unescape
from pathlib import Path
from urllib.parse import unquote, urljoin, urlparse

import requests

from . import audit
from .db import connect, db_path
from .engines import USER_AGENT

MAX_REDIRECTS = 3
TIMEOUT = (8, 30)
PREVIEW_CHARS = 100_000
ZIP_ENTRIES = 200
OFFICE_MEMBER_CAP = 8 * 1024 * 1024  # byte letti da un file interno di un documento Office
EXECUTABLE_EXT = {"exe", "dll", "msi", "scr", "bat", "cmd", "ps1", "vbs", "js", "jar", "lnk", "sh", "apk", "com",
                  "hta", "wsf", "reg", "iso", "dmg", "app"}
IMAGE_TYPES = {"png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp"}
FETCHABLE = ("found", "failed")


class FileError(ValueError):
    """Errore mostrabile all'utente (messaggio senza URL completi con token)."""


# ---- percorsi -------------------------------------------------------------------------------------------

def files_dir() -> Path:
    return Path(os.environ.get("OSINT_FILES_DIR") or db_path().parent / "files")


def path_for(job_id: int, file_id: int) -> Path:
    """Percorso su disco: ricavato SOLO da id numerici, mai dal nome remoto."""
    return files_dir() / f"job{int(job_id)}" / f"{int(file_id)}.bin"


def max_file_bytes() -> int:
    return int(float(os.environ.get("OSINT_FILES_MAX_MB", "25")) * 1024 * 1024)


def max_job_bytes() -> int:
    return int(float(os.environ.get("OSINT_FILES_MAX_JOB_MB", "200")) * 1024 * 1024)


# ---- elenco -----------------------------------------------------------------------------------------------

def list_files(job_id: int) -> list:
    with connect() as c:
        return c.execute("SELECT * FROM job_files WHERE job_id=? ORDER BY CASE severity WHEN 'high' THEN 0"
                         " WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END, id", (job_id,)).fetchall()


def get_file(file_id: int):
    with connect() as c:
        return c.execute("SELECT f.*, j.company_id FROM job_files f JOIN jobs j ON j.id = f.job_id"
                         " WHERE f.id=?", (file_id,)).fetchone()


def display_name(row) -> str:
    name = unquote(urlparse(row["url"]).path.rsplit("/", 1)[-1]) or urlparse(row["url"]).hostname or "file"
    return re.sub(r"[^\w.\- ]+", "_", name)[:80] or "file"


def extension(name: str) -> str:
    return name.rpartition(".")[2].lower() if "." in name else ""


# ---- URL sicuri -------------------------------------------------------------------------------------------

def resolve_ips(host: str) -> list[str]:
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})
    except OSError:
        return []


def check_url(url: str, resolver: Callable[[str], list[str]] | None = None) -> str:
    """Solleva FileError se l'URL non e' scaricabile in sicurezza; ritorna l'URL.

    Limite noto: tra il controllo e la connessione il DNS potrebbe cambiare risposta (DNS rebinding); il rischio
    e' accettato perche' lo scarico e' manuale, locale e su indirizzi gia' trovati dalle ricerche.
    """
    resolver = resolver or resolve_ips
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise FileError("Solo indirizzi http o https")
    if p.username or p.password:
        raise FileError("Indirizzo con credenziali: non scaricato")
    ips = resolver(p.hostname)
    if not ips:
        raise FileError(f"Il nome {p.hostname} non risolve")
    for ip in ips:
        try:
            public = ipaddress.ip_address(ip).is_global
        except ValueError:
            raise FileError(f"{p.hostname}: indirizzo non valido") from None
        if not public:
            raise FileError(f"{p.hostname} punta a un indirizzo non pubblico: non scaricato")
    return url


def _open(url: str):
    return requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT, stream=True, allow_redirects=False)


def _job_usage(job_id: int) -> int:
    with connect() as c:
        return c.execute("SELECT COALESCE(SUM(size), 0) FROM job_files WHERE job_id=? AND status='downloaded'",
                         (job_id,)).fetchone()[0]


# ---- riconoscimento del tipo ------------------------------------------------------------------------------

def sniff(head: bytes, name: str) -> str:
    """Tipo dal CONTENUTO (primi byte), non dal nome ne' dal Content-Type dichiarato dal server."""
    ext = extension(name)
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head.startswith(b"PK\x03\x04"):
        return ext if ext in ("docx", "xlsx", "pptx") else "zip"
    if head.startswith((b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe")):
        return "exe"
    if head.startswith((b"\x1f\x8b", b"7z\xbc\xaf", b"Rar!")):
        return "archive"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "office-legacy"
    if b"\x00" not in head:
        try:
            head.decode("utf-8")
        except UnicodeDecodeError:
            try:
                head[:-3].decode("utf-8")  # taglio a meta' di un carattere multibyte
            except UnicodeDecodeError:
                return "binary"
        return "text"
    return "binary"


def is_image(kind: str) -> bool:
    return kind in IMAGE_TYPES


# ---- scarico ----------------------------------------------------------------------------------------------

def fetch(file_id: int, opener: Callable | None = None, resolver: Callable[[str], list[str]] | None = None) -> dict:
    """Scarica un file registrato. Ritorna la riga aggiornata; solleva FileError per i rifiuti (limiti, URL)."""
    opener = opener or _open
    row = get_file(file_id)
    if row is None:
        raise FileError("File non trovato")
    if row["status"] == "downloaded":
        raise FileError("File gia' scaricato")
    job_id = row["job_id"]
    url = row["url"]
    limit = max_file_bytes()
    room = max_job_bytes() - _job_usage(job_id)
    if room <= 0:
        raise FileError("Spazio per i file di questo job esaurito (OSINT_FILES_MAX_JOB_MB)")
    limit = min(limit, room)
    dest = path_for(job_id, file_id)
    tmp = dest.with_suffix(".part")
    try:
        resp = None
        for _ in range(MAX_REDIRECTS + 1):
            check_url(url, resolver)
            resp = opener(url)
            if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                url = urljoin(url, resp.headers["Location"])
                resp.close()
                resp = None
                continue
            break
        if resp is None:
            raise FileError("Troppi reindirizzamenti")
        with resp:
            if resp.status_code >= 400:
                raise FileError(f"Il server ha risposto HTTP {resp.status_code}")
            length = resp.headers.get("Content-Length", "")
            if length.isdigit() and int(length) > limit:
                raise FileError(f"File troppo grande ({int(length) // 1024} KB, limite {limit // 1024} KB)")
            dest.parent.mkdir(parents=True, exist_ok=True)
            digest, size, head = hashlib.sha256(), 0, b""
            with open(tmp, "wb") as out:
                for chunk in resp.iter_content(64 * 1024):
                    size += len(chunk)
                    if size > limit:
                        raise FileError(f"File troppo grande (oltre {limit // 1024} KB)")
                    if len(head) < 4096:
                        head += chunk[: 4096 - len(head)]
                    digest.update(chunk)
                    out.write(chunk)
            ctype = resp.headers.get("Content-Type", "")[:100]
        tmp.replace(dest)
    except FileError as e:
        _discard(tmp)
        _mark(file_id, "failed", error=str(e))
        raise
    except (requests.RequestException, OSError) as e:
        _discard(tmp)
        msg = f"Errore di rete o di scrittura ({type(e).__name__})"
        _mark(file_id, "failed", error=msg)
        raise FileError(msg) from None
    kind = sniff(head, display_name(row))
    _mark(file_id, "downloaded", size=size, sha256=digest.hexdigest(), content_type=ctype, kind=kind, error="")
    company = _company(row["company_id"])
    audit.log("file_fetched", company, f"job {job_id}, file {file_id}, {urlparse(row['url']).hostname}, "
                                       f"{size} byte, tipo {kind}, sha256 {digest.hexdigest()[:16]}")
    return dict(get_file(file_id))


def _company(company_id: int):
    with connect() as c:
        return c.execute("SELECT id, domain FROM companies WHERE id=?", (company_id,)).fetchone()


def _mark(file_id: int, status: str, **fields) -> None:
    sets = ["status=?"] + [f"{k}=?" for k in fields]
    if status == "downloaded":
        sets.append("downloaded_at=datetime('now')")
    with connect() as c:
        c.execute(f"UPDATE job_files SET {', '.join(sets)} WHERE id=?", (status, *fields.values(), file_id))


# ---- cancellazione ----------------------------------------------------------------------------------------

def _discard(path: Path) -> None:
    """Sovrascrive con zeri (al meglio possibile) e rimuove il file."""
    try:
        if path.exists():
            size = path.stat().st_size
            with open(path, "r+b") as f:
                f.write(b"\0" * size)
                f.flush()
                os.fsync(f.fileno())
            path.unlink()
    except OSError:
        path.unlink(missing_ok=True)


def delete_file(file_id: int) -> bool:
    """Toglie la copia locale (l'indirizzo resta registrato). True se c'era una copia."""
    row = get_file(file_id)
    if row is None:
        return False
    had = row["status"] == "downloaded"
    _discard(path_for(row["job_id"], file_id))
    _mark(file_id, "found", size=None, sha256="", content_type="", kind="", error="")
    if had:
        audit.log("file_deleted", _company(row["company_id"]), f"job {row['job_id']}, file {file_id}")
    return had


def remove_job_files(job_ids) -> int:
    """Rimuove dal disco tutte le copie dei job indicati (prima di cancellare le righe)."""
    n = 0
    base = files_dir()
    for jid in {int(j) for j in job_ids}:
        folder = base / f"job{jid}"
        if folder.is_dir():
            for f in folder.iterdir():
                _discard(f)
                n += 1
            try:
                folder.rmdir()
            except OSError:
                pass
    return n


# ---- anteprima --------------------------------------------------------------------------------------------

def _hexdump(data: bytes, width: int = 16) -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:06x}  {' '.join(f'{b:02x}' for b in chunk):<{width * 3}} {text}")
    return "\n".join(lines)


def _xml_text(xml: str, tag: str) -> str:
    parts = re.findall(rf"<{tag}(?:\s[^>]*)?>([^<]*)</{tag}>", xml)
    return " ".join(unescape(p) for p in parts)


def _member(zf: zipfile.ZipFile, name: str) -> str:
    try:
        info = zf.getinfo(name)
    except KeyError:
        return ""
    if info.file_size > OFFICE_MEMBER_CAP * 4:  # dichiarato enorme: possibile zip bomb, non si legge
        return ""
    with zf.open(info) as f:
        return f.read(OFFICE_MEMBER_CAP).decode("utf-8", "replace")


def office_text(data: bytes, kind: str) -> str:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return ""
    with zf:
        if kind == "docx":
            xml = _member(zf, "word/document.xml")
            paras = (" ".join(unescape(t) for t in re.findall(r"<w:t(?:\s[^>]*)?>([^<]*)</w:t>", p))
                     for p in xml.split("</w:p>"))
            return "\n".join(p.strip() for p in paras if p.strip())
        if kind == "xlsx":
            return _xml_text(_member(zf, "xl/sharedStrings.xml"), "t")
        if kind == "pptx":
            slides = sorted(n for n in zf.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n))
            return "\n\n".join(f"[diapositiva {i + 1}] " + _xml_text(_member(zf, n), "a:t")
                               for i, n in enumerate(slides[:50]))
    return ""


def pdf_text(data: bytes) -> tuple[str, list[str]]:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    info = [f"{k.lstrip('/')}: {v}" for k, v in (reader.metadata or {}).items()][:12]
    text = "\n".join((page.extract_text() or "") for page in reader.pages[:10])
    return text, [f"pagine: {len(reader.pages)}", *info]


def preview(row) -> dict:
    """Anteprima di un file scaricato: sempre testo da escapare (o il tipo immagine per la rotta /raw)."""
    path = path_for(row["job_id"], row["id"])
    out = {"kind": row["kind"], "text": "", "truncated": False, "info": [], "entries": [], "image": False,
           "warning": ""}
    if row["status"] != "downloaded" or not path.exists():
        return out
    kind = row["kind"]
    ext = extension(display_name(row))
    if kind == "exe" or ext in EXECUTABLE_EXT:
        out["warning"] = "File eseguibile o script: non aprirlo. Qui si vede solo un dump dei primi byte."
    if is_image(kind):
        out["image"] = True
        return out
    size = path.stat().st_size
    with open(path, "rb") as f:
        data = f.read(min(size, 20 * 1024 * 1024))
    try:
        if kind == "pdf":
            text, info = pdf_text(data)
            out.update(text=text, info=info)
        elif kind in ("docx", "xlsx", "pptx"):
            out["text"] = office_text(data, kind)
        elif kind == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                out["entries"] = [f"{i.filename}  ({i.file_size} byte)" for i in infos[:ZIP_ENTRIES]]
                out["info"] = [f"{len(infos)} voci; l'archivio non viene estratto"]
        elif kind == "text":
            out["text"] = data.decode("utf-8", "replace")
        elif kind == "archive":
            out["info"] = ["Archivio compresso: non viene aperto"]
        elif kind == "office-legacy":
            out["info"] = ["Documento Office vecchio formato (OLE): scarica e aprilo in un ambiente isolato"]
    except Exception as e:  # noqa: BLE001 - file malformato: l'anteprima non deve mai rompere la pagina
        out["info"].append(f"Anteprima non disponibile ({type(e).__name__})")
    if not out["text"] and not out["entries"] and not out["image"]:
        out["text"] = _hexdump(data[:512])
        out["info"].append("Dump esadecimale dei primi 512 byte")
    if len(out["text"]) > PREVIEW_CHARS:
        out["text"], out["truncated"] = out["text"][:PREVIEW_CHARS], True
    return out
