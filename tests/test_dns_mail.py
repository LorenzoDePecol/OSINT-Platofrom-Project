"""Informazioni sull'organizzazione (Finding) e fonte DNS/posta: test senza rete (resolver finto)."""
import json

import pytest
from fastapi.testclient import TestClient

from app import companies, jobs, retention
from app.main import app
from app.sources import REGISTRY, Target
from app.sources import dns_mail as d
from app.sources.base import SourceError

client = TestClient(app)

ZONE = {
    ("acme.example", "MX"): ["10 acme-example.mail.protection.outlook.com"],
    ("acme.example", "NS"): ["ns1.cloudflare.com", "ns2.cloudflare.com"],
    ("acme.example", "TXT"): ["v=spf1 include:spf.protection.outlook.com include:servers.mcsv.net ~all",
                              "MS=ms12345678", "atlassian-domain-verification=abc",
                              "google-site-verification=xyz"],
    ("_dmarc.acme.example", "TXT"): ["v=DMARC1; p=none; rua=mailto:dmarc@acme.example"],
    ("selector1._domainkey.acme.example", "TXT"): ["v=DKIM1; k=rsa; p=MIGf"],
}


def fake(zone, timeouts=()):
    def resolve(name, rtype):
        if (name, rtype) in timeouts:
            raise d.DnsTimeout(name)
        return zone.get((name, rtype), [])
    return resolve


def run(zone, **kw):
    t = Target("Acme", "acme.example")
    assert d.DnsMailSource(fake(zone, **kw)).search(t) == []  # nessuna persona
    return {f.kind: f for f in t.findings}, t.findings


# ---- funzioni pure ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("txts,has_mx,severity", [
    ([], True, "high"),
    ([], False, "medium"),
    (["v=spf1 a -all", "v=spf1 mx -all"], True, "medium"),
    (["v=spf1 +all"], True, "high"),
    (["v=spf1 include:x.com"], True, "medium"),
    (["v=spf1 include:x.com ?all"], True, "medium"),
    (["v=spf1 include:x.com ~all"], True, "low"),
    (["v=spf1 include:x.com -all"], True, "info"),
    (["altro", "V=SPF1 -ALL"], True, "info"),
])
def test_spf(txts, has_mx, severity):
    assert d.analyze_spf(txts, has_mx)[0] == severity


@pytest.mark.parametrize("txts,severity,fragment", [
    ([], "high", "Nessun record DMARC"),
    (["v=DMARC1; p=none"], "medium", "p=none"),
    (["v=DMARC1; p=quarantine; pct=50; rua=mailto:a@b"], "low", "50%"),
    (["v=DMARC1; p=reject"], "info", "p=reject"),
    (["v=DMARC1; p=reject; sp=none"], "low", "sp=none"),
])
def test_dmarc(txts, severity, fragment):
    sev, title, detail, _ = d.analyze_dmarc(txts)
    assert sev == severity and fragment in title + detail


def test_provider_and_service_detection():
    assert d.mail_provider(["10 acme.mail.protection.outlook.com"]) == "Microsoft 365 (Exchange Online)"
    assert d.mail_provider(["1 aspmx.l.google.com"]) == "Google Workspace"
    assert d.mail_provider(["10 mx1.sconosciuto.example"]) is None
    assert d.txt_services(["MS=ms1", "docusign=abc", "MS=ms2"]) == ["Microsoft 365", "DocuSign"]
    assert d.spf_services("v=spf1 include:_spf.google.com include:sendgrid.net -all") == ["Google Workspace",
                                                                                         "SendGrid"]
    assert d.dns_host(["dns1.p01.nsone.net"]) == "NS1"


# ---- fonte ------------------------------------------------------------------------------------------------

def test_source_findings():
    by, findings = run(ZONE)
    assert by["mail_provider"].title == "Posta gestita da Microsoft 365 (Exchange Online)"
    assert by["spf"].severity == "low" and by["dmarc"].severity == "medium"
    assert by["dkim"].data["selectors"] == ["selector1"]
    assert by["dns_hosting"].title == "DNS ospitato da Cloudflare"
    services = {f.title for f in findings if f.kind == "saas"}
    assert services == {"Microsoft 365", "Atlassian (Jira, Confluence)", "Google (Search Console / Workspace)",
                        "Mailchimp"}
    assert any(f.kind == "mta_sts" and f.severity == "low" for f in findings)  # MTA-STS assente


def test_domain_without_mail():
    by, _ = run({("acme.example", "A"): ["192.0.2.1"]})
    assert by["mail_provider"].title == "Nessun record MX"
    assert by["spf"].severity == "medium" and by["dmarc"].severity == "high"
    assert "dkim" not in by and "mta_sts" not in by


def test_errors():
    with pytest.raises(SourceError, match="non risulta nel DNS"):
        run({})
    timeouts = {("acme.example", t) for t in ("MX", "NS", "TXT")}
    with pytest.raises(SourceError, match="timeout"):
        run(ZONE, timeouts=timeouts)


def test_registered_as_passive():
    from app import sourcesets
    assert "dns_mail" in REGISTRY and sourcesets.group_of("dns_mail") == "passive"


# ---- Finding nei job: salvataggio, pagina, export, cancellazione ------------------------------------------

def test_findings_stored_shown_exported_and_purged(monkeypatch):
    monkeypatch.setattr(REGISTRY["dns_mail"], "_resolve", fake(ZONE))
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["dns_mail"])
    jobs.run_job(jid)
    rows = jobs.job_findings(jid)
    assert [r["severity"] for r in rows][:2] == ["medium", "low"]  # ordinate per gravita'
    src = jobs.job_sources(jid)[0]
    assert src["status"] == "done" and "informazioni sull'organizzazione" in src["note"]
    page = client.get(f"/jobs/{jid}").text
    assert "Altre informazioni sull" in page and "DMARC solo monitoraggio" in page and "sev-medium" in page
    data = json.loads(client.get(f"/jobs/{jid}/export.json").text)
    assert any(f["kind"] == "dkim" and f["data"]["selectors"] == ["selector1"] for f in data["findings"])
    assert json.loads(client.get(f"/companies/{cid}/export.json").text)["findings"]
    retention.delete_job(jid)
    assert jobs.job_findings(jid) == []


def test_bad_severity_rejected():
    with pytest.raises(ValueError):
        Target("a", "a.example").add_finding("x", "t", severity="critica")


def test_dkim_revoked_keys_and_wildcards():
    assert d.dkim_key("v=DKIM1; k=rsa; p=MIGfMA0")
    assert not d.dkim_key("v=DKIM1; p=") and not d.dkim_key("v=DKIM1; p= ; t=y") and not d.dkim_key("altro")

    class Wild(dict):
        def get(self, key, default=None):
            name, rtype = key
            if name.endswith("._domainkey.acme.example") and rtype == "TXT":
                return ["v=DKIM1; p="]  # come example.com: jolly con chiave revocata
            return super().get(key, default)

    by, _ = run(Wild(ZONE))
    assert by["dkim"].title == "DKIM: record jolly su _domainkey (chiave revocata)"
