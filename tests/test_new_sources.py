"""Fonti: file dork, InternetDB, RDAP, sicurezza del sito, segreti su GitHub, storage cloud, HIBP. Nessuna rete."""
from datetime import UTC, datetime

import pytest

from app import sourcesets
from app.engines import Hit
from app.sources import REGISTRY, SourceError, Target
from app.sources.buckets import BucketsSource, candidates, classify_gcs, classify_s3
from app.sources.filedorks import FileDorksSource, classify, clean_url
from app.sources.github_secrets import GithubSecretsSource, severity_for
from app.sources.hibp import HibpSource, summarize
from app.sources.internetdb import InternetDbSource, port_findings, public_ips
from app.sources.rdap import RdapSource, parse_domain
from app.sources.webhygiene import WebHygieneSource, cookie_problems, missing_headers


class Resp:
    def __init__(self, status=200, data=None, text="", headers=None, url=""):
        self.status_code, self._data, self.text = status, data, text
        self.headers, self.url = headers or {}, url

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data


def target(**kw):
    return Target("Acme Srl", "acme.example", **kw)


def by_kind(t, kind):
    return [f for f in t.findings if f.kind == kind]


# ---- file dork --------------------------------------------------------------------------------------------

def test_clean_url_drops_query_fragment_and_credentials():
    assert clean_url("https://u:p@acme.example/a/b.sql?token=SEGRETO#x") == "https://acme.example/a/b.sql"
    assert clean_url("non un url") == ""


@pytest.mark.parametrize("url,title,cat", [
    ("https://acme.example/backup/db.sql", "", "backup"),
    ("https://www.acme.example/.env", "", "config"),
    ("https://acme.example/files/", "Index of /files", "listing"),
    ("https://acme.example/app.log", "", "log"),
    ("https://acme.example/listino.xlsx", "Listino riservato", "internal"),
    ("https://acme.example/listino.xlsx", "Listino 2025", None),
    ("https://acme.example/brochure.pdf", "Brochure", None),
    ("https://altro.example/db.sql", "acme.example", None),  # fuori dominio e non un documento
    ("https://altro.example/report.pdf", "Report su Acme", "external"),
    ("https://pastebin.com/abc", "dump acme.example", "paste"),
    ("https://pastebin.com/abc", "altro", None),
])
def test_classify(url, title, cat):
    assert classify(Hit(title, "", url), "acme.example", "Acme Srl") == cat


class FakeEngine:
    id, label, delay, quota_free = "fake", "Fake", 0, True

    def __init__(self, hits):
        self.hits, self.queries = hits, []

    def search(self, query):
        self.queries.append(query)
        return self.hits


def test_filedorks_findings_and_no_download(monkeypatch):
    monkeypatch.setenv("OSINT_CACHE_HOURS", "0")
    eng = FakeEngine([Hit("dump", "", "https://acme.example/db.sql?token=ABC"),
                      Hit("Index of /x", "", "https://acme.example/x/"),
                      Hit("rumore", "", "https://acme.example/index.html")])
    t = target()
    assert FileDorksSource(eng, sleep=lambda s: None).search(t) == []
    sev = {f.title.split(":")[0]: f.severity for f in t.findings}
    assert sev == {"Backup o dump": "high", "Indice di directory": "medium"}
    assert all("ABC" not in f.url and "ABC" not in f.detail for f in t.findings)
    assert all(q.startswith(("site:", "(", '"')) for q in eng.queries) and len(eng.queries) == 7


def test_filedorks_caps_results_per_category(monkeypatch):
    monkeypatch.setenv("OSINT_CACHE_HOURS", "0")
    monkeypatch.setenv("OSINT_FILEDORKS_PER_CATEGORY", "2")
    eng = FakeEngine([Hit("d", "", f"https://acme.example/{i}.sql") for i in range(5)])
    t = target()
    FileDorksSource(eng, sleep=lambda s: None).search(t)
    assert len(t.findings) == 3 and "altri 3" in t.findings[-1].title


# ---- InternetDB -------------------------------------------------------------------------------------------

def test_public_ips_and_port_severity():
    assert public_ips(["10.0.0.1", "8.8.8.8", "8.8.8.8", "x", "2001:db8::1"]) == ["8.8.8.8"]
    assert port_findings([80, 443]) == ("info", [])
    assert port_findings([22, 3389, 80]) == ("high", ["3389 (Desktop remoto (RDP))"])


def test_internetdb_findings():
    db = {"93.184.216.34": {"ports": [80, 3389], "vulns": ["CVE-2020-0796"], "hostnames": ["x.acme.example"]},
          "8.8.4.4": None}

    def get(url, **kw):
        info = db.get(url.rsplit("/", 1)[-1])
        return Resp(404) if info is None else Resp(200, info)

    def resolver(name, rtype):
        return {("acme.example", "A"): ["93.184.216.34", "10.0.0.5"], ("www.acme.example", "A"): ["8.8.4.4"]}.get(
            (name, rtype))

    t = target()
    InternetDbSource(get, resolver, lambda s: None).search(t)
    svc, vuln = by_kind(t, "open_service"), by_kind(t, "vuln")
    assert len(svc) == 1 and svc[0].severity == "high" and "3389" in svc[0].detail
    assert len(vuln) == 1 and vuln[0].severity == "medium" and "potenziali" in vuln[0].title


def test_internetdb_errors_and_no_ip():
    t = target()
    InternetDbSource(lambda *a, **k: Resp(), lambda n, r: None, lambda s: None).search(t)
    assert "Nessun indirizzo IP" in t.findings[0].title
    with pytest.raises(SourceError, match="429"):
        InternetDbSource(lambda *a, **k: Resp(429), lambda n, r: ["8.8.8.8"], lambda s: None).search(target())


# ---- RDAP -------------------------------------------------------------------------------------------------

DOMAIN_RDAP = {
    "events": [{"eventAction": "registration", "eventDate": "2015-01-10T00:00:00Z"},
               {"eventAction": "expiration", "eventDate": "2026-12-01T00:00:00Z"}],
    "status": ["active"], "nameservers": [{"ldhName": "NS1.EXAMPLE.NET"}],
    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrar SpA"]]]},
                 {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Mario Rossi"]]]}],
}


def test_parse_domain_ignores_registrant():
    d = parse_domain(DOMAIN_RDAP)
    assert d["registrar"] == "Registrar SpA" and d["nameservers"] == ["ns1.example.net"]
    assert "Mario" not in str(d)


def test_rdap_expiry_and_missing_lock():
    def get(url, **kw):
        return Resp(200, DOMAIN_RDAP) if "/domain/" in url else Resp(200, {
            "name": "NET-1", "country": "IT", "startAddress": "93.184.216.0", "endAddress": "93.184.216.255",
            "cidr0_cidrs": [{"v4prefix": "93.184.216.0", "length": 24}]})

    t = target()
    now = datetime(2026, 11, 20, tzinfo=UTC)
    RdapSource(get, lambda n, r: ["93.184.216.34"], lambda: now).search(t)
    titles = [f.title for f in by_kind(t, "domain_reg")]
    assert "Registrar: Registrar SpA" in titles and any("scadenza tra 11 giorni" in x for x in titles)
    assert any("Nessun blocco" in x for x in titles)
    assert by_kind(t, "network")[0].title == "Rete di hosting: NET-1" and "93.184.216.0/24" in by_kind(t, "network")[0].detail
    assert all("Mario" not in f.detail and "Mario" not in str(f.data) for f in t.findings)


def test_rdap_expired_domain_is_high_and_unknown_tld_is_info():
    t = target()
    RdapSource(lambda *a, **k: Resp(200, DOMAIN_RDAP), lambda n, r: [], lambda: datetime(2027, 3, 1, tzinfo=UTC)
               ).search(t)
    assert any(f.title == "Dominio scaduto" and f.severity == "high" for f in t.findings)
    t2 = target()
    RdapSource(lambda *a, **k: Resp(404), lambda n, r: []).search(t2)
    assert t2.findings[0].title.startswith("Registrazione non disponibile")


# ---- sicurezza del sito -----------------------------------------------------------------------------------

def test_missing_headers_and_cookies():
    assert missing_headers({"Strict-Transport-Security": "x", "Content-Security-Policy": "frame-ancestors 'none'",
                            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}) == []
    miss = missing_headers({})
    assert ("HSTS (forza HTTPS)", "medium") in miss and len(miss) == 5
    assert cookie_problems(["sid=1; Secure; HttpOnly; SameSite=Lax", "a=1"]) == ["a: senza secure, httponly, samesite"]


def test_webhygiene_findings():
    def get(url, **kw):
        if url.endswith("security.txt"):
            return Resp(404)
        if url.startswith("http://"):
            return Resp(200, url="http://acme.example/")  # nessun redirect
        return Resp(200, headers={"Server": "x"}, url=url)

    t = target()
    WebHygieneSource(get).search(t)
    assert {f.kind for f in t.findings} == {"web_header", "security_txt"}
    assert any(f.severity == "medium" and "HTTP senza" in f.title for f in t.findings)
    assert by_kind(t, "security_txt")[0].title == "security.txt assente"


def test_webhygiene_secure_site_and_security_txt():
    def get(url, **kw):
        if url.endswith("security.txt"):
            return Resp(200, text="Contact: mailto:sec@acme.example")
        h = {"Strict-Transport-Security": "1", "Content-Security-Policy": "frame-ancestors 'none'",
             "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}
        return Resp(200, headers=h, url="https://acme.example/")

    t = target()
    WebHygieneSource(get).search(t)
    assert [f.kind for f in t.findings] == ["security_txt"] and t.findings[0].severity == "info"


# ---- GitHub: segreti --------------------------------------------------------------------------------------

def test_severity_for_paths():
    assert severity_for("deploy/.env") == "high" and severity_for("conf/app.yml") == "medium"
    assert severity_for("README.md") == "low"


def test_github_secrets_requires_token():
    with pytest.raises(SourceError, match="token"):
        GithubSecretsSource(lambda *a, **k: Resp(), token="", sleep=lambda s: None).search(target())


def test_github_secrets_findings_do_not_read_content(monkeypatch):
    monkeypatch.setenv("OSINT_GHSECRETS_MAX_QUERIES", "1")
    calls = []

    def get(url, **kw):
        calls.append((url, kw))
        return Resp(200, {"items": [
            {"html_url": "https://github.com/acme/infra/blob/main/.env", "path": ".env",
             "repository": {"full_name": "acme/infra"}},
            {"html_url": "https://github.com/mario/test/blob/main/.env", "path": ".env",
             "repository": {"full_name": "mario/test"}}]})

    t = target()
    GithubSecretsSource(get, token="tok", sleep=lambda s: None).search(t)
    own, other = by_kind(t, "code_secret")
    assert (own.severity, own.data["own_repo"]) == ("high", True)
    assert (other.severity, other.data["own_repo"]) == ("medium", False)  # terzi: un livello in meno
    assert len(calls) == 1 and calls[0][0].endswith("/search/code")
    assert calls[0][1]["headers"]["Authorization"] == "Bearer tok"


def test_github_secrets_rate_limit_is_an_error():
    with pytest.raises(SourceError, match="429"):
        GithubSecretsSource(lambda *a, **k: Resp(429), token="t", sleep=lambda s: None).search(target())


# ---- storage cloud ----------------------------------------------------------------------------------------

def test_candidates_and_classifiers():
    names = candidates("Acme Srl", "acme.example", 40)
    assert names[0] == "acme" and "acme-backup" in names and len(names) <= 40
    assert classify_s3(200, "<ListBucketResult>") == "public" and classify_s3(403, "") == "private"
    assert classify_s3(404, "NoSuchBucket") is None
    assert classify_gcs(200, "<ListBucketResult>") == "public" and classify_gcs(404, "") is None


def test_buckets_findings():
    def get(url, **kw):
        if url.startswith("https://acme-backup.s3"):
            return Resp(200, text="<ListBucketResult><Key>segreto.sql</Key></ListBucketResult>")
        if url.startswith("https://acme.s3"):
            return Resp(403)
        return Resp(404)

    t = target()
    BucketsSource(get, lambda n, r: ["1.2.3.4"] if n == "acme.blob.core.windows.net" else None,
                  lambda s: None).search(t)
    f = by_kind(t, "cloud_bucket")
    assert [x.severity for x in f] == ["high", "info", "info"]
    assert f[0].data["bucket"] == "acme-backup" and "segreto" not in f[0].detail + str(f[0].data)
    assert {x.data["provider"] for x in f[1:]} == {"Amazon S3", "Azure Blob Storage"}


# ---- HIBP -------------------------------------------------------------------------------------------------

def test_summarize_counts_only():
    n, per = summarize({"mario": ["Adobe", "LinkedIn"], "anna": ["Adobe"], "x": []})
    assert n == 3 and per == {"Adobe": 2, "LinkedIn": 1}


def test_hibp_findings_without_addresses():
    t = target()
    HibpSource(lambda *a, **k: Resp(200, {"mario": ["Adobe"], "anna": ["Adobe"], "luca": ["Adobe", "X"]}),
               key="k").search(t)
    assert t.findings[0].severity == "high" and t.findings[0].data["addresses"] == 3
    assert all("mario" not in (f.title + f.detail + str(f.data)) for f in t.findings)


@pytest.mark.parametrize("status,msg", [(401, "non valida"), (403, "verificato"), (429, "429"), (500, "500")])
def test_hibp_errors(status, msg):
    with pytest.raises(SourceError, match=msg):
        HibpSource(lambda *a, **k: Resp(status), key="k").search(target())


def test_hibp_no_breach_and_missing_key():
    t = target()
    HibpSource(lambda *a, **k: Resp(404), key="k").search(t)
    assert t.findings[0].severity == "info"
    with pytest.raises(SourceError, match="Manca"):
        HibpSource(lambda *a, **k: Resp(), key="").search(target())


# ---- registrazione ----------------------------------------------------------------------------------------

def test_sources_registered_grouped_and_key_requirements():
    for name, group in {"filedorks": "passive", "internetdb": "passive", "rdap": "passive",
                        "github_secrets": "passive", "hibp": "passive", "webhygiene": "active",
                        "buckets": "active"}.items():
        assert name in REGISTRY and sourcesets.group_of(name) == group
    assert sourcesets.missing("hibp") and sourcesets.missing("github_secrets")
    names = {s["name"] for s in sourcesets.available("acme.com")}
    assert {"filedorks", "buckets", "hibp"} <= names
