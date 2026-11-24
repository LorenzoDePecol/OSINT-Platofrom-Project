"""Domini simili (typosquatting) e sottodomini dai certificati: test senza rete."""
import json

import pytest

from app import sourcesets
from app.sources import REGISTRY, Target
from app.sources import subdomains as sd
from app.sources import typosquat as ts
from app.sources.base import SourceError

# ---- varianti ---------------------------------------------------------------------------------------------


def test_split_domain():
    assert ts.split_domain("acme.it") == ("acme", "it")
    assert ts.split_domain("acme.co.uk") == ("acme", "co.uk")
    assert ts.split_domain("Shop.Acme.IT.") == ("shop.acme", "it")


def test_variants_cover_the_classic_techniques():
    v = ts.variants("acme.it")
    expected = {"acrne.it": "homoglyph", "acm3.it": "homoglyph", "cme.it": "omission", "aacme.it": "repetition",
                "came.it": "transposition", "scme.it": "replacement", "a-cme.it": "hyphenation",
                "acme.com": "tld", "acme-login.it": "addition"}
    for name, technique in expected.items():
        assert v[name] == technique, name
    assert "acme.it" not in v
    assert all(ts._valid(n.rsplit(".", 1)[0]) for n in v)
    assert set(ts.variants("shop.acme.it")) == set(v)  # varianti del dominio registrabile, non del sottodominio
    assert "acme.co.com" not in ts.variants("acme.co.uk") and "acme.com" in ts.variants("acme.co.uk")


def test_mx_helpers():
    assert ts.real_mx(["", ".", "~.", "mx.acme.it.", "MX con spazi"]) == ["mx.acme.it"]
    assert ts.parked(["park-mx.above.com"]) and ts.parked(["eforward1.registrar-servers.com"])
    assert not ts.parked(["mx.acme.it", "park-mx.above.com"]) and not ts.parked([])


# ---- fonte typosquat --------------------------------------------------------------------------------------

DNS = {
    "acme.it": {"NS": ["ns1.acme-dns.it"], "A": ["192.0.2.1"], "MX": ["mx.acme.it"]},
    "acrne.it": {"NS": ["ns.evil.example"], "A": ["198.51.100.7"], "MX": ["mail.evil.example"]},  # phishing
    "acme.com": {"NS": ["ns1.acme-dns.it"], "A": ["192.0.2.1"], "MX": ["mx.acme.it"]},  # difensivo
    "cme.it": {"NS": ["ns.parking.example"], "A": ["203.0.113.5"], "MX": ["park-mx.above.com"]},  # parcheggiato
    "acm3.it": {"NS": ["ns.x.example"], "A": ["203.0.113.9"], "MX": ["."]},  # sito, MX nullo
    "acme.net": {"NS": ["ns.y.example"], "A": [], "MX": []},  # solo registrato
}


def fake_lookup(name, rtype):
    if name not in DNS:
        return None  # NXDOMAIN
    return DNS[name].get(rtype, [])


def test_typosquat_source(monkeypatch):
    calls = []

    def counting(name, rtype):
        calls.append((name, rtype))
        return fake_lookup(name, rtype)

    t = Target("Acme", "acme.it")
    assert ts.TyposquatSource(counting).search(t) == []
    by = {f.title: f for f in t.findings}
    assert by["acrne.it"].severity == "high" and "mail.evil.example" in by["acrne.it"].detail
    assert by["acme.com"].severity == "info" and "difensiva" in by["acme.com"].detail
    assert by["cme.it"].severity == "medium" and "Parcheggiato" in by["cme.it"].detail
    assert by["acm3.it"].severity == "medium" and by["acm3.it"].data["mx"] == []
    assert by["acme.net"].severity == "low"
    summary = next(f for f in t.findings if "domini simili registrati" in f.title)
    assert summary.data["registered"] == 5
    not_registered = {n for n, r in calls if n not in DNS}
    assert all((n, "A") not in calls for n in not_registered)  # una sola interrogazione per i non registrati


def test_typosquat_limit(monkeypatch):
    monkeypatch.setenv("OSINT_TYPOSQUAT_MAX", "5")
    t = Target("Acme", "acme.it")
    ts.TyposquatSource(fake_lookup).search(t)
    assert t.findings[-1].data["checked"] == 5


# ---- sottodomini ------------------------------------------------------------------------------------------

CRT = json.dumps([
    {"name_value": "vpn.acme.it\nwww.acme.it"},
    {"name_value": "*.dev.acme.it"},
    {"name_value": "staging-old.acme.it"},
    {"name_value": "phpmyadmin.acme.it"},
    {"name_value": "mario.rossi@acme.it"},
    {"name_value": "info@acme.it\naltro@gmail.com"},
    {"name_value": "acme.it.evil.example"},
    {"name_value": "shop.acme.it"},
])


def test_parse_and_sensitivity():
    names, emails = sd.parse_crtsh(CRT, "acme.it")
    assert names == ["dev.acme.it", "phpmyadmin.acme.it", "shop.acme.it", "staging-old.acme.it", "vpn.acme.it",
                     "www.acme.it"]
    assert emails == ["info@acme.it", "mario.rossi@acme.it"]
    assert sd.sensitivity("vpn.acme.it", "acme.it") == ("accesso remoto", "medium")
    assert sd.sensitivity("staging-old.acme.it", "acme.it")[0] == "ambiente di sviluppo/test"
    assert sd.sensitivity("api.wiki.acme.it", "acme.it")[0] == "wiki interna"
    assert sd.sensitivity("www.acme.it", "acme.it") is None
    assert sd.sensitivity("development.acme.it", "acme.it") is None  # parola intera, non sottostringa
    assert sd.parse_crtsh("", "acme.it") == ([], [])
    with pytest.raises(SourceError):
        sd.parse_crtsh("<html>502</html>", "acme.it")


class Resp:
    def __init__(self, text="", status=200):
        self.text, self.status_code = text, status


ALIVE = {"vpn.acme.it", "phpmyadmin.acme.it", "www.acme.it"}


def alive_lookup(name, rtype):
    return ["192.0.2.10"] if name in ALIVE and rtype == "A" else None


def test_subdomains_source():
    t = Target("Acme", "acme.it")
    people = sd.SubdomainsSource(get=lambda *a, **k: Resp(CRT), resolver=alive_lookup,
                                 sleep=lambda s: None).search(t)
    by = {f.title: f for f in t.findings}
    assert by["phpmyadmin.acme.it"].severity == "high" and by["phpmyadmin.acme.it"].url == "https://phpmyadmin.acme.it"
    assert by["vpn.acme.it"].severity == "medium"
    assert by["dev.acme.it"].severity == "info" and "non risolve" in by["dev.acme.it"].detail
    assert "www.acme.it" not in by and "shop.acme.it" not in by  # non sensibili: solo nel riepilogo
    summary = by["6 sottodomini nei certificati pubblici"]
    assert set(summary.data["alive"]) == ALIVE and len(summary.data["subdomains"]) == 6
    assert [(p.full_name, p.email) for p in people] == [("Mario Rossi", "mario.rossi@acme.it")]  # info@: niente nome


def test_crtsh_retry_and_errors():
    answers = iter([Resp(status=502), Resp("[]")])
    sleeps = []
    t = Target("Acme", "acme.it")
    sd.SubdomainsSource(get=lambda *a, **k: next(answers), resolver=alive_lookup, sleep=sleeps.append).search(t)
    assert sleeps == [5] and "0 sottodomini" in t.findings[-1].title
    with pytest.raises(SourceError, match="crt.sh ha risposto HTTP 503"):
        sd.SubdomainsSource(get=lambda *a, **k: Resp(status=503), resolver=alive_lookup,
                            sleep=lambda s: None).search(Target("Acme", "acme.it"))


def test_registered_as_passive():
    for name in ("typosquat", "subdomains"):
        assert name in REGISTRY and sourcesets.group_of(name) == "passive"
