"""Informazioni sull'organizzazione dalle pagine del sito gia' scaricate: tecnologie, sedi, numeri aziendali.

Funzioni pure (HTML e intestazioni in ingresso), usate dalla fonte "sito aziendale": nessuna richiesta in piu'.
- Tecnologie: CMS, librerie, servizi di terze parti e versioni esposte (meta generator, percorsi tipici,
  intestazioni Server / X-Powered-By). Gravita' solo per cio' che aiuta davvero un attaccante: versione esposta
  nelle intestazioni (bassa), versione non piu' supportata (media).
- Sedi: indirizzi schema.org PostalAddress (JSON-LD e microdata).
- Numeri: solo fissi e numeri verdi (link tel: e testo). I cellulari italiani (+39 3...) sono esclusi apposta:
  sulle pagine "team" sono spesso numeri personali dei dipendenti.
"""
from __future__ import annotations

import json
import re

from bs4 import BeautifulSoup


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def _older(v: str, than: str) -> bool:
    return bool(version_tuple(v)) and version_tuple(v) < version_tuple(than)


# (nome, regex sull'HTML, gruppo con la versione o None)
HTML_SIGNATURES = (
    # la versione di WordPress viene solo dal meta generator: il ?ver= dei file in wp-includes e' spesso
    # quello di jQuery o di un plugin (es. jquery.min.js?ver=3.7.1 non e' WordPress 3.7.1)
    ("WordPress", r"/wp-(?:content|includes)/", None),
    ("WooCommerce", r"woocommerce", None),
    ("Elementor", r"elementor", None),
    ("Joomla", r"/media/(?:jui|system)/|/components/com_", None),
    ("Drupal", r"/sites/default/files/|drupal-settings-json|Drupal\.settings", None),
    ("PrestaShop", r"prestashop", None),
    ("Magento", r"Mage\.Cookies|/static/version\d+/", None),
    ("Shopify", r"cdn\.shopify\.com", None),
    ("Wix", r"static\.wixstatic\.com", None),
    ("Squarespace", r"static1\.squarespace\.com", None),
    ("Webflow", r"assets\.website-files\.com|data-wf-site", None),
    ("Next.js", r"__NEXT_DATA__", None),
    ("Nuxt", r"__NUXT__", None),
    ("jQuery", r"jquery", r"jquery[.-]?(\d+\.\d+\.\d+)(?:\.min|\.slim)?\.js|jquery(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)"),
    ("Bootstrap", r"bootstrap", r"bootstrap@(\d+\.\d+\.\d+)|bootstrap[.-](\d+\.\d+\.\d+)"),
    ("Google Tag Manager", r"googletagmanager\.com/gtm\.js", None),
    ("Google Analytics", r"google-analytics\.com|googletagmanager\.com/gtag/js", None),
    ("Matomo", r"matomo\.js|piwik\.js", None),
    ("Hotjar", r"static\.hotjar\.com", None),
    ("Meta Pixel", r"connect\.facebook\.net/[^\"']+/fbevents\.js", None),
    ("LinkedIn Insight Tag", r"snap\.licdn\.com", None),
    ("HubSpot", r"js\.hs-scripts\.com|js\.hsforms\.net", None),
    ("iubenda (cookie)", r"iubenda\.com", None),
    ("Cookiebot (cookie)", r"consent\.cookiebot\.com", None),
    ("OneTrust (cookie)", r"cdn\.cookielaw\.org", None),
    ("Google reCAPTCHA", r"google\.com/recaptcha|recaptcha/api\.js", None),
)
# versioni oltre il supporto (aggiornare nel tempo): nome -> (versione minima supportata, motivo)
UNSUPPORTED = {
    "PHP": ("8.2", "PHP 8.1 e precedenti non ricevono piu' aggiornamenti di sicurezza"),
    "Microsoft-IIS": ("10.0", "IIS 8.5 e precedenti girano su versioni di Windows Server fuori supporto"),
    "Apache": ("2.4", "Apache 2.2 non e' piu' supportato dal 2018"),
    "jQuery": ("3.5.0", "jQuery prima della 3.5.0 ha vulnerabilita' XSS note (CVE-2020-11022, CVE-2020-11023)"),
}


def _generators(soup: BeautifulSoup) -> list[tuple[str, str]]:
    """(nome, versione) di tutti i meta generator: WordPress ne pubblica piu' d'uno (core, plugin)."""
    out = []
    for meta in soup.find_all("meta", attrs={"name": re.compile("^generator$", re.IGNORECASE)}):
        content = " ".join((meta.get("content") or "").split())
        if not content:
            continue
        m = re.search(r"\s+v?(\d+(?:\.\d+)+)\b", content)
        name = (content[: m.start()] if m else content).split(" - ")[0].split(";")[0].strip(" !-")
        out.append((name or content, m.group(1) if m else ""))
    return out


def technologies(html: str, headers: dict | None = None) -> list[dict]:
    """[{name, version, source, severity, detail}] dall'HTML della home e dalle intestazioni HTTP."""
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    soup = BeautifulSoup(html, "html.parser")
    found: dict[str, dict] = {}

    def add(name: str, version: str = "", source: str = "pagina") -> None:
        key = name.lower()  # "cloudflare" (header Server) e "Cloudflare" sono la stessa tecnologia
        cur = found.get(key)
        if cur is None or (version and not cur["version"]):
            found[key] = {"name": cur["name"] if cur and cur["name"][:1].isupper() else name,
                          "version": version, "source": source}
        elif name[:1].isupper() and not cur["name"][:1].isupper():
            cur["name"] = name  # preferisce la forma con la maiuscola

    for name, version in _generators(soup):
        add(name, version, "meta generator")
    for name, pattern, ver_pattern in HTML_SIGNATURES:
        if re.search(pattern, html, re.IGNORECASE):
            version = ""
            if ver_pattern:
                vm = re.search(ver_pattern, html, re.IGNORECASE)
                version = next((g for g in vm.groups() if g), "") if vm else ""
            add(name, version)
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = headers.get(header, "")
        for prod, ver in re.findall(r"([A-Za-z][\w.-]*?)/(\d+(?:\.\d+)*)", value) or ([(value, "")] if value else []):
            add(prod.strip(), ver, f"intestazione {header}")
        if header == "x-aspnet-version" and value:
            add("ASP.NET", value, "intestazione x-aspnet-version")
    if "cf-ray" in headers or headers.get("server", "").lower() == "cloudflare":
        add("Cloudflare", "", "intestazioni")

    out = []
    for t in found.values():
        severity, detail = "info", "Tecnologia riconosciuta" + (f", versione {t['version']}" if t["version"] else "")
        support = UNSUPPORTED.get(t["name"])
        if t["version"] and support and _older(t["version"], support[0]):
            severity, detail = "medium", f"Versione {t['version']}: {support[1]}."
        elif t["version"] and t["source"].startswith("intestazione"):
            severity, detail = "low", (f"Versione {t['version']} esposta nell'{t['source']}: facilita la ricerca di "
                                       "vulnerabilita' note. Correzione: nascondere la versione nella configurazione.")
        out.append({**t, "severity": severity, "detail": detail + f" (da {t['source']})"})
    return sorted(out, key=lambda t: ({"medium": 0, "low": 1}.get(t["severity"], 2), t["name"].lower()))


# ---- sedi e numeri ----------------------------------------------------------------------------------------

def _walk(obj):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk(v)


def _format_address(a: dict) -> str:
    country = a.get("addressCountry")
    if isinstance(country, dict):
        country = country.get("name", "")
    parts = [a.get("streetAddress"), " ".join(p for p in (a.get("postalCode"), a.get("addressLocality")) if p),
             a.get("addressRegion"), country]
    return ", ".join(str(p).strip() for p in parts if p and str(p).strip())


def offices(html: str) -> list[str]:
    soup = BeautifulSoup(html, "html.parser")
    out: list[str] = []
    for script in soup.find_all("script", type="application/ld+json"):
        try:
            data = json.loads(script.string or "")
        except ValueError:
            continue
        for d in _walk(data):
            t = d.get("@type")
            if t == "PostalAddress" or (isinstance(t, list) and "PostalAddress" in t) or (
                    "streetAddress" in d and "addressLocality" in d):
                addr = _format_address(d)
                if addr and addr not in out:
                    out.append(addr)
    for el in soup.select('[itemtype*="schema.org/PostalAddress"]'):
        def prop(name, el=el):
            p = el.select_one(f'[itemprop="{name}"]')
            return p.get("content") or p.get_text(" ", strip=True) if p else ""
        addr = _format_address({k: prop(k) for k in ("streetAddress", "postalCode", "addressLocality",
                                                     "addressRegion", "addressCountry")})
        if addr and addr not in out:
            out.append(addr)
    return out


_IT_FIXED = re.compile(r"(?<![\d+])(?:\+39[\s.]?)?(0\d{1,3}[\s./-]?\d{2,4}[\s./-]?\d{2,4}(?:[\s./-]?\d{1,4})?)(?!\d)")
# codici che sembrano numeri fissi: partita IVA, codice fiscale, REA, capitale sociale
_NOT_PHONE_BEFORE = re.compile(r"(?i)(p\.?\s?iva|partita\s+iva|c\.?\s?f\.?|codice\s+fiscale|rea|cap(\.|itale)\s*soc\w*"
                               r"|vat|iban)\W{0,6}$")
_IT_TOLLFREE = re.compile(r"(?<!\d)(80[03][\s./-]?\d{3}[\s./-]?\d{3})(?!\d)")


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def is_personal_mobile(number: str) -> bool:
    d = _digits(number)
    d = d[2:] if d.startswith("39") and len(d) > 10 else d
    return d.startswith("3") and len(d) in (9, 10)


def phones(html: str) -> list[str]:
    """Numeri aziendali (fissi, numeri verdi, link tel: non mobili), normalizzati e senza duplicati."""
    soup = BeautifulSoup(html, "html.parser")
    out: dict[str, str] = {}

    def add(raw: str) -> None:
        raw = raw.strip()
        d = _digits(raw)
        d = d.removeprefix("00")  # 0039 02... = +39 02...
        if 6 <= len(d) <= 15 and not is_personal_mobile(raw):
            key = d[2:] if d.startswith("39") and len(d) > 9 else d
            shown = re.sub(r"\s+", " ", raw)
            if re.fullmatch(r"(00|\+)\d{8,15}", shown):  # solo se scritto tutto attaccato
                shown = "+" + d  # 00390236680400 -> +390236680400, leggibile come numero internazionale
            if key not in out or (" " in shown and " " not in out[key]):
                out[key] = shown  # preferisce la forma scritta con gli spazi, piu' leggibile

    for a in soup.select('a[href^="tel:"]'):
        add(a["href"][4:])
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = soup.get_text(" ")
    for m in _IT_FIXED.finditer(text):
        raw = m.group(0)
        if _NOT_PHONE_BEFORE.search(text[max(0, m.start() - 25):m.start()]):
            continue
        if re.fullmatch(r"\d{11}", raw):  # 11 cifre senza separatori ne' prefisso: e' una partita IVA
            continue
        add(raw)
    for m in _IT_TOLLFREE.finditer(text):
        add(m.group(0))
    return list(out.values())
