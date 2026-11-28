"""Fonte "metadati dei documenti": autore dei PDF e dei file Office pubblicati dall'azienda.

Brochure, bilanci, listini e moduli vengono spesso pubblicati cosi' come escono dal PC di chi li ha scritti:
nei metadati restano il nome dell'autore e di chi li ha modificati per ultimo. Tecnica OSINT classica
(MITRE ATT&CK T1593 / T1589.003): si leggono solo i metadati, il contenuto dei documenti non viene analizzato.

Dove cerca i documenti (solo PDF, DOCX, XLSX, PPTX del dominio aziendale):
1. link della home e della sitemap, piu' al massimo OSINT_DOCS_MAX_PAGES pagine "documenti / download / press..."
   (default 5), rispettando robots.txt;
2. una ricerca `site:dominio filetype:pdf ...` sul motore attivo (SearXNG, SerpAPI...), con la cache dei dork;
   disattivabile con OSINT_DOCS_SEARCH=0.

Limiti: al massimo OSINT_DOCS_MAX documenti (default 15), ognuno al massimo OSINT_DOCS_MAX_MB MB (default 10),
pausa di OSINT_DOCS_DELAY secondi (default 1) tra i download. I file non vengono salvati: restano in memoria
il tempo di leggere i metadati.

Cosa estrae: campi autore (`/Author` e XMP `dc:creator` dei PDF, `dc:creator` dei file Office) e ultimo
modificatore (`cp:lastModifiedBy`). Scarta i valori generici ("Microsoft Office User", "Administrator", nome
dell'azienda), riordina "ROSSI Mario" e "Rossi, Mario", ricava il nome da account come "mario.rossi".
"""
from __future__ import annotations

import html
import io
import os
import re
import time
import zipfile
from collections.abc import Callable
from urllib.parse import unquote, urljoin, urlparse
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup

from .. import engines
from ..emailgen import USERNAME
from ..engines import USER_AGENT, EngineError
from ..names import looks_like_name, name_from_local_part, person_key
from . import http
from .base import Person, SourceError, Target
from .dorks import company_key
from .website import load_robots, merge_same_source, same_site

DOC_EXTENSIONS = (".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".rtf")
IMAGE_EXTENSIONS = (".jpg", ".jpeg", ".tif", ".tiff")  # formati con EXIF (PNG e WebP di solito ne sono privi)
# pagine che di solito elencano documenti scaricabili
PAGE_KEYWORDS = ("download", "document", "documenti", "media", "press", "stampa", "brochure", "catalog",
                 "bilanc", "report", "trasparenza", "investor", "pubblicazion", "publication", "risorse",
                 "resources", "whitepaper", "certificazion", "modulistic", "listin", "schede", "datasheet")
# valori dei metadati che non sono persone (software, account predefiniti, ruoli generici)
GENERIC = {
    "user", "users", "utente", "utenti", "admin", "administrator", "amministratore", "owner", "proprietario",
    "author", "autore", "unknown", "sconosciuto", "guest", "ospite", "microsoft", "office", "windows", "word",
    "excel", "powerpoint", "adobe", "acrobat", "indesign", "libreoffice", "openoffice", "pc", "hp", "dell",
    "lenovo", "asus", "apple", "test", "default", "standard", "none", "nessuno", "info", "ufficio", "segreteria",
    "marketing", "comunicazione", "ced", "staff", "reception", "amministrazione", "tecnico", "grafica",
    "studio", "agenzia", "agency", "creative", "design",
}
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SPLIT_AUTHORS = re.compile(r"\s*(?:;|,|/|&|\band\b|\be\b)\s*", re.IGNORECASE)
_LAST_FIRST = re.compile(r"\s*([^\W\d_][\w'’-]+)\s*,\s*([^\W\d_][\w'’-]+)\s*")
_OFFICE_FIELDS = (("creator", "autore"), ("lastModifiedBy", "ultima modifica"))
_APP_FIELDS = (("Manager", "manager"),)  # docProps/app.xml: responsabile indicato nel documento (Company = azienda, saltato)
_ODF_FIELDS = (("creator", "autore"), ("initial-creator", "creato da"))  # meta.xml di OpenDocument (LibreOffice)
_RTF_FIELDS = (("author", "autore"), ("operator", "ultima modifica"))
MAX_CORE_XML = 512 * 1024
# path del profilo utente lasciati nei metadati (template, link, percorsi): "C:\\Users\\m.rossi", "/home/mrossi"...
_USER_PATH = re.compile(
    r"(?:[A-Za-z]:[\\/]+Users[\\/]+|[\\/]+Documents and Settings[\\/]+|/home/|/Users/)([A-Za-z][\w.\-]{1,30})",
    re.IGNORECASE)
MAX_SCAN_ENTRIES = 24       # quante voci del archivio zip scandire per i path utente
MAX_SCAN_BYTES = 2 * 1024 * 1024  # byte decompressi totali letti per la scansione (anti zip-bomb)


# ---- ricerca dei documenti --------------------------------------------------------------------------------

def is_document(url: str) -> bool:
    return urlparse(url).path.lower().endswith(DOC_EXTENSIONS)


def _in_domain(host: str, domain: str) -> bool:
    host = host.lower()
    return host == domain or host.endswith("." + domain)


def document_links(page_html: str, page_url: str, domain: str) -> list[str]:
    """Link a documenti dello stesso sito o del dominio aziendale."""
    soup = BeautifulSoup(page_html, "html.parser")
    out: dict[str, None] = {}
    for a in soup.find_all("a", href=True):
        url = urljoin(page_url, a["href"]).split("#")[0]
        if is_document(url) and same_site(url, page_url, domain):
            out[url] = None
    return list(out)


def image_links(page_html: str, page_url: str, domain: str) -> list[str]:
    """Immagini JPEG/TIFF dello stesso sito (tag img e link diretti)."""
    soup = BeautifulSoup(page_html, "html.parser")
    out: dict[str, None] = {}
    for tag, attr in (("img", "src"), ("a", "href")):
        for el in soup.find_all(tag, **{attr: True}):
            url = urljoin(page_url, el[attr]).split("#")[0]
            if urlparse(url).path.lower().endswith(IMAGE_EXTENSIONS) and same_site(url, page_url, domain):
                out[url] = None
    return list(out)


def listing_pages(page_html: str, page_url: str, domain: str) -> list[str]:
    """Pagine interne che probabilmente elencano documenti (download, press, bilanci...)."""
    soup = BeautifulSoup(page_html, "html.parser")
    out: dict[str, None] = {}
    for a in soup.find_all("a", href=True):
        url = urljoin(page_url, a["href"]).split("#")[0]
        if is_document(url) or not same_site(url, page_url, domain) or url.rstrip("/") == page_url.rstrip("/"):
            continue
        hay = f"{urlparse(url).path} {a.get_text(' ', strip=True)}".lower()
        if any(k in hay for k in PAGE_KEYWORDS):
            out[url] = None
    return list(out)


def search_query(domain: str) -> str:
    return f"site:{domain} (" + " OR ".join(f"filetype:{e[1:]}" for e in DOC_EXTENSIONS) + ")"


# ---- metadati ---------------------------------------------------------------------------------------------

def pdf_metadata(data: bytes) -> list[tuple[str, str]]:
    """(valore, campo) dai metadati di un PDF: /Author e XMP dc:creator. PDF rovinati o cifrati: lista vuota."""
    from pypdf import PdfReader

    out: list[tuple[str, str]] = []
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted and not reader.decrypt(""):
            return []
        info = reader.metadata
        if info and info.author:
            out.append((str(info.author), "autore"))
        xmp = reader.xmp_metadata
        for creator in (xmp.dc_creator or []) if xmp else []:
            out.append((str(creator), "autore (XMP)"))
    except Exception:  # noqa: BLE001 - file non fidato: qualunque errore di parsing = nessun metadato
        return []
    return out


def _zip_text(z: zipfile.ZipFile, name: str, max_bytes: int = MAX_CORE_XML) -> str:
    """Testo di una voce dello zip, '' se assente o piu' grande di `max_bytes` (dimensione dichiarata: anti zip-bomb)."""
    try:
        info = z.getinfo(name)
    except KeyError:
        return ""
    if info.file_size > max_bytes:
        return ""
    try:
        return z.read(info).decode("utf-8", "replace")
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile):
        return ""


def _xml_fields(xml: str, fields: tuple[tuple[str, str], ...]) -> list[tuple[str, str]]:
    """(valore, etichetta) per i tag richiesti. Regex invece di un parser XML: il file non e' fidato e servono
    solo pochi campi di testo; `(?:\\w+:)?` ignora il prefisso di namespace (cp:, dc:, meta:...)."""
    out = []
    for tag, label in fields:
        for m in re.finditer(rf"<(?:\w+:)?{tag}(?:\s[^>]*)?>(.*?)</(?:\w+:)?{tag}>", xml, re.DOTALL):
            value = html.unescape(m.group(1)).strip()
            if value:
                out.append((value, label))
    return out


def office_metadata(data: bytes) -> list[tuple[str, str]]:
    """(valore, campo) dai metadati di DOCX/XLSX/PPTX (OOXML) e ODT/ODS/ODP (OpenDocument), tutti archivi zip:
    core.xml (autore, ultima modifica), app.xml (responsabile), meta.xml (autore, creato da)."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            out = _xml_fields(_zip_text(z, "docProps/core.xml"), _OFFICE_FIELDS)
            out += _xml_fields(_zip_text(z, "docProps/app.xml"), _APP_FIELDS)
            out += _xml_fields(_zip_text(z, "meta.xml"), _ODF_FIELDS)
            return out
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return []


def rtf_metadata(data: bytes) -> list[tuple[str, str]]:
    """(valore, campo) dal gruppo \\info di un RTF: {\\author ...}, {\\operator ...}."""
    text = data[:MAX_CORE_XML].decode("latin-1", "ignore")
    out = []
    for key, label in _RTF_FIELDS:
        m = re.search(r"\{\\" + key + r"\s+([^{}]{1,200})\}", text)
        if m:
            value = m.group(1).strip()
            if value:
                out.append((value, label))
    return out


def usernames_from_paths(texts: list[str]) -> list[str]:
    """Username ricavati dai path del profilo utente ("C:\\Users\\m.rossi", "/home/mrossi") lasciati nei metadati:
    rivelano lo schema degli account interni anche quando il nome completo non c'e'."""
    out: dict[str, None] = {}
    for text in texts:
        for m in _USER_PATH.finditer(text):
            user = m.group(1).lower().strip(". ")
            if USERNAME.match(user) and user not in GENERIC:
                out[user] = None
    return list(out)


def embedded_usernames(data: bytes) -> list[str]:
    """Username nei path utente dentro il file: nei zip (OOXML/ODF) si scandiscono le voci XML/rels, altrove
    (PDF, RTF) il testo grezzo. Limitato per non decomprimere archivi enormi."""
    if data.startswith(b"PK\x03\x04"):
        texts: list[str] = []
        budget = MAX_SCAN_BYTES
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for name in z.namelist()[:MAX_SCAN_ENTRIES]:
                    if budget <= 0:
                        break
                    if not name.lower().endswith((".xml", ".rels")):
                        continue
                    chunk = _zip_text(z, name, max_bytes=budget)
                    budget -= len(chunk)
                    texts.append(chunk)
        except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
            return []
        return usernames_from_paths(texts)
    return usernames_from_paths([data[:MAX_SCAN_BYTES].decode("latin-1", "ignore")])


EXIF_ARTIST, EXIF_COPYRIGHT, EXIF_SOFTWARE, EXIF_XPAUTHOR, EXIF_GPS = 0x013B, 0x8298, 0x0131, 0x9C9D, 0x8825


def exif_metadata(data: bytes) -> dict:
    """{authors, software, gps} dai dati EXIF di un JPEG/TIFF. Le coordinate GPS NON vengono lette: si registra
    solo che ci sono (privacy: potrebbero indicare dove vive o si trova un dipendente)."""
    from PIL import Image

    out = {"authors": [], "software": "", "gps": False}
    try:
        with Image.open(io.BytesIO(data)) as img:  # apertura pigra: i pixel non vengono decodificati
            exif = img.getexif()
            for tag in (EXIF_ARTIST, EXIF_COPYRIGHT):
                value = exif.get(tag)
                if isinstance(value, str) and value.strip(" \0"):
                    out["authors"].append(value.strip(" \0"))
            xp = exif.get(EXIF_XPAUTHOR)
            if isinstance(xp, (bytes, tuple)):
                raw = bytes(xp) if isinstance(xp, tuple) else xp
                value = raw.decode("utf-16-le", "ignore").strip(" \0")
                if value:
                    out["authors"].append(value)
            software = exif.get(EXIF_SOFTWARE)
            out["software"] = software.strip(" \0") if isinstance(software, str) else ""
            out["gps"] = bool(exif.get_ifd(EXIF_GPS))
    except Exception:  # noqa: BLE001 - file non fidato: qualunque errore = nessun metadato
        return {"authors": [], "software": "", "gps": False}
    out["authors"] = list(dict.fromkeys(out["authors"]))
    return out


def extract_metadata(data: bytes) -> list[tuple[str, str]]:
    """Riconosce il formato dai primi byte (non dall'estensione) e legge i metadati."""
    if data.startswith(b"%PDF"):
        return pdf_metadata(data)
    if data.startswith(b"PK\x03\x04"):
        return office_metadata(data)
    if data.startswith(b"{\\rtf"):
        return rtf_metadata(data)
    return []


# ---- dai metadati alle persone ----------------------------------------------------------------------------

def _to_name(part: str, company: str) -> tuple[str, str] | None:
    part = part.strip().strip("\"'<>()[]")
    tokens = part.split()
    if not tokens or any(t.lower().strip(".") in GENERIC for t in tokens):
        return None
    key = company_key(company)
    if key and key in company_key(part):
        return None  # il nome dell'azienda come autore
    if len(tokens) == 1:
        return name_from_local_part(part)  # account tipo "mario.rossi"; "mrossi" resta ambiguo
    upper = [t for t in tokens if t.isupper() and len(t) > 1]
    if upper and len(upper) < len(tokens):
        # "ROSSI Mario" / "DE PECOL Maria": il cognome in maiuscolo va in fondo
        rest = [t for t in tokens if t not in upper]
        part = " ".join(rest + [t.title() for t in upper])
    elif part.islower() or part.isupper():
        part = part.title()
    return looks_like_name(part)


def authors_to_people(value: str, company: str, domain: str, url: str) -> list[Person]:
    """Un campo autore puo' contenere piu' persone, un'email o la forma "Cognome, Nome"."""
    value = html.unescape(value).strip()
    if not value or len(value) > 200:
        return []
    emails = [e.lower() for e in _EMAIL.findall(value) if _in_domain(e.rpartition("@")[2], domain)]
    text = _EMAIL.sub(" ", value)
    m = _LAST_FIRST.fullmatch(text)
    parts = [f"{m.group(2)} {m.group(1)}"] if m else [p for p in _SPLIT_AUTHORS.split(text) if p.strip()]
    out = []
    for part in parts:
        name = _to_name(part, company)
        if name:
            single = len(part.split()) == 1
            out.append(Person(name[0], name[1], "", "documents", url, 0.3 if single else 0.5,
                              emails[0] if len(parts) == 1 and emails else ""))
    if not out and emails:  # solo l'indirizzo: "mario.rossi@acme.it"
        name = name_from_local_part(emails[0].partition("@")[0])
        if name:
            out.append(Person(name[0], name[1], "", "documents", url, 0.4, emails[0]))
    return out


def account_names(value: str, company: str) -> list[str]:
    """Valori che sembrano account ("mrossi", "rossi.m", "MROSSI") e non sono nomi: utili per la convenzione degli
    username (analisi a fine job), anche se da soli non identificano una persona."""
    out = []
    for part in _SPLIT_AUTHORS.split(_EMAIL.sub(" ", html.unescape(value))):
        part = part.strip().strip("\"'<>()[]").lower()
        if (" " not in part and USERNAME.match(part) and part not in GENERIC
                and not (company_key(company) and company_key(company).replace(" ", "") in part)):
            out.append(part)
    return out


def boost_repeated(people: list[Person]) -> list[Person]:
    """Lo stesso autore in piu' documenti e' piu' affidabile: +0.1 per documento in piu' (max 0.8)."""
    docs: dict[tuple[str, ...], set[str]] = {}
    for p in people:
        docs.setdefault(person_key(p.first, p.last), set()).add(p.url)
    out = []
    for p in merge_same_source(people):
        n = len(docs.get(person_key(p.first, p.last), ()))
        out.append(Person(p.first, p.last, p.role, p.source, p.url,
                          min(0.8, p.confidence + 0.1 * (n - 1)), p.email))
    return out


# ---- download ---------------------------------------------------------------------------------------------

def download_capped(url: str, max_bytes: int) -> bytes | None:
    """Scarica al massimo `max_bytes`; None se errore, file troppo grande o pagina HTML al posto del file."""
    try:
        with requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=http.TIMEOUT, stream=True) as r:
            if r.status_code >= 400 or "html" in r.headers.get("Content-Type", "").lower():
                return None
            length = r.headers.get("Content-Length", "")
            if length.isdigit() and int(length) > max_bytes:
                return None
            buf = bytearray()
            for chunk in r.iter_content(64 * 1024):
                buf += chunk
                if len(buf) > max_bytes:
                    return None
            return bytes(buf)
    except requests.RequestException:
        return None


class DocumentsSource:
    name = "documents"
    label = "Metadati dei documenti pubblici (autori di PDF e Office)"

    def __init__(self, get: Callable = http.get, download: Callable[[str, int], bytes | None] = download_capped,
                 engine=None, sleep: Callable[[float], None] = time.sleep):
        self._get, self._download, self._engine, self._sleep = get, download, engine, sleep
        self._robots: dict[str, RobotFileParser] = {}

    def _allowed(self, url: str) -> bool:
        p = urlparse(url)
        origin = f"{p.scheme}://{p.netloc}"
        if origin not in self._robots:
            self._robots[origin] = load_robots(self._get, origin)
        return self._robots[origin].can_fetch(USER_AGENT, url)

    def _html(self, url: str) -> str | None:
        if not self._allowed(url):
            return None
        resp = self._get(url)
        if resp.status_code >= 400 or not any(t in resp.headers.get("Content-Type", "text/html")
                                              for t in ("html", "xml", "text")):
            return None
        return resp.text

    def _from_site(self, target: Target, delay: float, images: list[str]) -> list[str]:
        base = target.website or f"https://{target.domain}"
        target.progress("home page")
        home = self._html(base)
        if home is None:
            raise SourceError("Sito non raggiungibile, risposta non HTML o bloccato da robots.txt")
        docs = document_links(home, base, target.domain)
        images += image_links(home, base, target.domain)
        pages = listing_pages(home, base, target.domain)
        sitemap = self._html(urljoin(base, "/sitemap.xml"))
        if sitemap:
            for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sitemap):
                if not same_site(loc, base, target.domain):
                    continue
                if is_document(loc):
                    docs.append(loc)
                elif any(k in urlparse(loc).path.lower() for k in PAGE_KEYWORDS):
                    pages.append(loc)
        max_pages = int(os.environ.get("OSINT_DOCS_MAX_PAGES", "5"))
        for i, page in enumerate(list(dict.fromkeys(pages))[:max_pages]):
            target.check_cancel()
            self._sleep(delay)
            target.progress(f"pagina {i + 1}: {urlparse(page).path or '/'}")
            page_html = self._html(page)
            if page_html:
                docs += document_links(page_html, page, target.domain)
                images += image_links(page_html, page, target.domain)
        return docs

    def _from_engine(self, target: Target) -> list[str]:
        engine = engines.Cached(self._engine or engines.active_engine())
        target.progress(f"ricerca documenti su {engine.label}")
        return [h.url for h in engine.search(search_query(target.domain))
                if is_document(h.url) and _in_domain(urlparse(h.url).hostname or "", target.domain)]

    def search(self, target: Target) -> list[Person]:
        delay = float(os.environ.get("OSINT_DOCS_DELAY", "1"))
        max_docs = int(os.environ.get("OSINT_DOCS_MAX", "15"))
        max_bytes = int(float(os.environ.get("OSINT_DOCS_MAX_MB", "10")) * 1024 * 1024)
        errors: list[str] = []
        docs: list[str] = []
        images: list[str] = []
        try:
            docs += self._from_site(target, delay, images)
        except SourceError as e:
            errors.append(f"sito: {e}")
        if os.environ.get("OSINT_DOCS_SEARCH", "1") != "0":
            target.check_cancel()
            try:
                docs += self._from_engine(target)
            except EngineError as e:
                errors.append(f"motore: {e}")
        docs = list(dict.fromkeys(docs))
        if not docs and not images and errors:
            raise SourceError("Nessun documento trovato: " + "; ".join(errors))

        people: list[Person] = []
        accounts: dict[str, None] = {}
        read = 0
        todo = docs[:max_docs]
        for i, url in enumerate(todo):
            target.check_cancel()
            if not self._allowed(url):
                continue
            if i:
                self._sleep(delay)
            target.progress(f"documento {i + 1}/{len(todo)}: {unquote(urlparse(url).path.rsplit('/', 1)[-1])}")
            target.add_file(url, unquote(urlparse(url).path.rsplit("/", 1)[-1]), "document")
            data = self._download(url, max_bytes)
            if not data:
                continue
            read += 1
            for value, _field in extract_metadata(data):
                found = authors_to_people(value, target.company, target.domain, url)
                people += found
                if not found:
                    accounts.update(dict.fromkeys(account_names(value, target.company)))
            # username lasciati nei path del profilo utente ("C:\\Users\\m.rossi"): schema degli account interni
            accounts.update(dict.fromkeys(embedded_usernames(data)))
        result = boost_repeated(people)
        if accounts:
            target.add_finding("username", f"{len(accounts)} account nei metadati dei documenti",
                               "Valori come \"mrossi\" nei campi autore: rivelano lo schema degli account interni "
                               "(vedi \"Convenzione degli account\" se riconducibili alle persone trovate).", "low",
                               usernames=list(accounts))
        n_images = self._images(target, list(dict.fromkeys(images)), delay, max_bytes)
        target.progress(f"{read} documenti letti su {len(docs)} trovati, {len(result)} autori, "
                        f"{n_images} immagini lette")
        return result

    def _images(self, target: Target, images: list[str], delay: float, max_bytes: int) -> int:
        """EXIF delle immagini: autori e software come informazioni (non persone: spesso sono fotografi esterni
        o agenzie), e quante immagini hanno coordinate GPS, senza salvarle."""
        todo = images[: int(os.environ.get("OSINT_DOCS_MAX_IMAGES", "10"))]
        authors: dict[str, list[str]] = {}
        software: dict[str, int] = {}
        with_gps: list[str] = []
        read = 0
        for i, url in enumerate(todo):
            target.check_cancel()
            if not self._allowed(url):
                continue
            self._sleep(delay)
            target.progress(f"immagine {i + 1}/{len(todo)}: {unquote(urlparse(url).path.rsplit('/', 1)[-1])}")
            target.add_file(url, unquote(urlparse(url).path.rsplit("/", 1)[-1]), "image")
            data = self._download(url, max_bytes)
            if not data:
                continue
            read += 1
            meta = exif_metadata(data)
            for a in meta["authors"]:
                authors.setdefault(a, []).append(url)
            if meta["software"]:
                software[meta["software"]] = software.get(meta["software"], 0) + 1
            if meta["gps"]:
                with_gps.append(url)
        for author, urls in authors.items():
            target.add_finding("exif", f"Autore nelle foto: {author}", f"Campo autore/copyright EXIF in {len(urls)} "
                               "immagini del sito (puo' essere un dipendente o un fotografo esterno).", "info", urls[0],
                               images=urls)
        if with_gps:
            target.add_finding("exif", f"{len(with_gps)} immagini con coordinate GPS",
                               "Le foto pubblicate contengono la posizione di scatto (non salvata da questo strumento). "
                               "Correzione: rimuovere i metadati prima di pubblicare (es. exiftool -all=).", "low",
                               with_gps[0], images=with_gps)
        for name, n in software.items():
            target.add_finding("exif", f"Software nelle foto: {name}", f"{n} immagini.", "info")
        return read
