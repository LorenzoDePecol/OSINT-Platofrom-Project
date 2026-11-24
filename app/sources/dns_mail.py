"""Fonte "DNS e sicurezza della posta": cosa rivela il DNS pubblico del dominio, senza toccare i server web.

Solo interrogazioni DNS (dnspython, resolver del sistema). Non restituisce persone ma informazioni
sull'organizzazione (`Finding`), con una gravita' che indica quanto aiutano un attaccante:
- MX: chi gestisce la posta (Microsoft 365, Google Workspace, gateway di sicurezza...);
- SPF, DMARC: quanto e' facile inviare email false a nome del dominio (spoofing, la base del phishing);
- DKIM (selettori comuni), MTA-STS, TLS-RPT: protezioni aggiuntive;
- record TXT di verifica e include SPF: servizi cloud usati (pretesti credibili per il phishing);
- NS: chi ospita il DNS.
E' anche la parte piu' utile per il lato difensivo: ogni risultato ha una correzione concreta.
"""
from __future__ import annotations

import re
import secrets
from collections.abc import Callable

import dns.exception
import dns.resolver

from .base import Person, SourceError, Target

TIMEOUT = 5.0


class DnsTimeout(Exception):
    pass


def resolve(name: str, rtype: str) -> list[str]:
    """Record come testo; [] se il nome o il record non esistono. Solleva DnsTimeout."""
    try:
        answer = dns.resolver.resolve(name, rtype, lifetime=TIMEOUT)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.name.EmptyLabel):
        return []
    except dns.exception.Timeout:
        raise DnsTimeout(name) from None
    out = []
    for r in answer:
        if rtype == "TXT":
            out.append(b"".join(r.strings).decode("utf-8", "replace"))
        elif rtype == "MX":
            out.append(f"{r.preference} {str(r.exchange).rstrip('.').lower()}")
        else:
            out.append(r.to_text().rstrip(".").lower())
    return out


# ---- riconoscimento dei fornitori -------------------------------------------------------------------------

MAIL_PROVIDERS = (
    (r"mail\.protection\.outlook\.com$", "Microsoft 365 (Exchange Online)"),
    (r"(^|\.)google(mail)?\.com$|googlemail\.com$|aspmx", "Google Workspace"),
    (r"pphosted\.com$|ppe-hosted\.com$", "Proofpoint"),
    (r"mimecast", "Mimecast"),
    (r"barracudanetworks\.com$", "Barracuda"),
    (r"iphmx\.com$", "Cisco Secure Email (IronPort)"),
    (r"messagelabs\.com$", "Broadcom Email Security (Symantec)"),
    (r"trendmicro", "Trend Micro"),
    (r"zoho\.(com|eu)$", "Zoho Mail"),
    (r"secureserver\.net$", "GoDaddy"),
    (r"aruba\.it$", "Aruba"),
    (r"register\.it$", "Register.it"),
    (r"ovh\.net$", "OVHcloud"),
    (r"(^|\.)icloud\.com$", "iCloud"),
    (r"protonmail\.ch$", "Proton Mail"),
)
# token dei record TXT di verifica -> servizio
TXT_SERVICES = (
    ("ms=ms", "Microsoft 365"),
    ("google-site-verification", "Google (Search Console / Workspace)"),
    ("atlassian-domain-verification", "Atlassian (Jira, Confluence)"),
    ("facebook-domain-verification", "Meta (Facebook Business)"),
    ("apple-domain-verification", "Apple"),
    ("docusign=", "DocuSign"),
    ("adobe-idp-site-verification", "Adobe (single sign-on)"),
    ("adobe-sign-verification", "Adobe Sign"),
    ("zoom_verify", "Zoom"),
    ("slack-domain-verification", "Slack"),
    ("dropbox-domain-verification", "Dropbox"),
    ("stripe-verification", "Stripe"),
    ("hubspot-developer-verification", "HubSpot"),
    ("cisco-ci-domain-verification", "Cisco Webex"),
    ("webexdomainverification", "Cisco Webex"),
    ("mailru-verification", "Mail.ru"),
    ("yandex-verification", "Yandex"),
    ("globalsign-domain-verification", "GlobalSign (certificati)"),
    ("_globalsign-domain-verification", "GlobalSign (certificati)"),
    ("knowbe4-site-verification", "KnowBe4 (formazione anti-phishing)"),
    ("have-i-been-pwned-verification", "Have I Been Pwned (monitoraggio violazioni)"),
    ("onetrust-domain-verification", "OneTrust"),
    ("miro-verification", "Miro"),
    ("notion-domain-verification", "Notion"),
    ("canva-site-verification", "Canva"),
    ("salesforce", "Salesforce"),
    ("amazonses", "Amazon SES"),
    ("teamviewer-sso-verification", "TeamViewer"),
    ("citrix-verification-code", "Citrix"),
    ("logmein-verification-code", "LogMeIn / GoTo"),
    ("airtable-verification", "Airtable"),
    ("brevo-code", "Brevo (email marketing)"),
)
# include SPF -> servizio che invia email per conto del dominio
SPF_SERVICES = (
    ("spf.protection.outlook.com", "Microsoft 365"),
    ("_spf.google.com", "Google Workspace"),
    ("sendgrid.net", "SendGrid"),
    ("servers.mcsv.net", "Mailchimp"),
    ("mailgun.org", "Mailgun"),
    ("amazonses.com", "Amazon SES"),
    ("spf.mandrillapp.com", "Mandrill (Mailchimp)"),
    ("_spf.salesforce.com", "Salesforce"),
    ("spf.mailjet.com", "Mailjet"),
    ("sendinblue.com", "Brevo (Sendinblue)"),
    ("spf.brevo.com", "Brevo"),
    ("zendesk.com", "Zendesk"),
    ("freshdesk.com", "Freshdesk"),
    ("hubspotemail.net", "HubSpot"),
    ("pphosted.com", "Proofpoint"),
    ("mimecast", "Mimecast"),
    ("aruba.it", "Aruba"),
)
DNS_HOSTS = (
    ("cloudflare.com", "Cloudflare"), ("awsdns", "Amazon Route 53"), ("azure-dns", "Microsoft Azure DNS"),
    ("googledomains.com", "Google Domains"), ("google.com", "Google Cloud DNS"), ("aruba.it", "Aruba"),
    ("register.it", "Register.it"), ("ovh.net", "OVHcloud"), ("domaincontrol.com", "GoDaddy"),
    ("nsone.net", "NS1"), ("ultradns", "UltraDNS"), ("akam.net", "Akamai"), ("dnsmadeeasy.com", "DNS Made Easy"),
)
DKIM_SELECTORS = ("selector1", "selector2", "google", "default", "dkim", "mail", "k1", "k2", "s1", "s2",
                  "mandrill", "smtp", "mxvault", "everlytickey1", "zoho", "protonmail", "sendinblue", "mailjet",
                  "pm", "mta", "key1", "dkim1", "sig1")


def dkim_key(txt: str) -> bool:
    """Record DKIM con una chiave pubblica vera: "p=" vuoto significa chiave revocata (RFC 6376, 3.6.1)."""
    m = re.search(r"(?i)(?:^|;)\s*p\s*=\s*([^;\s]*)", txt)
    return bool(m and m.group(1))


def mail_provider(mx: list[str]) -> str | None:
    for record in mx:
        host = record.split()[-1]
        for pattern, name in MAIL_PROVIDERS:
            if re.search(pattern, host):
                return name
    return None


def txt_services(txts: list[str]) -> list[str]:
    found = []
    for txt in txts:
        low = txt.lower()
        for token, name in TXT_SERVICES:
            if token in low and name not in found:
                found.append(name)
    return found


def spf_services(spf: str) -> list[str]:
    low = spf.lower()
    return list(dict.fromkeys(name for token, name in SPF_SERVICES if token in low))


def dns_host(ns: list[str]) -> str | None:
    for host in ns:
        for token, name in DNS_HOSTS:
            if token in host:
                return name
    return None


# ---- valutazione di SPF e DMARC (funzioni pure) -----------------------------------------------------------

def analyze_spf(txts: list[str], has_mx: bool) -> tuple[str, str, str, str]:
    """(gravita', titolo, dettaglio, record) per i record TXT della radice del dominio."""
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spf:
        if not has_mx:
            return ("medium", "Nessun record SPF (il dominio non riceve posta)",
                    ("Anche un dominio che non invia email dovrebbe pubblicare \"v=spf1 -all\": senza, si possono "
                    "inviare email false a suo nome."), "")
        return ("high", "Nessun record SPF",
                ("Nessuna lista dei server autorizzati a inviare email per il dominio: le email false a suo nome "
                "sono piu' credibili. Correzione: pubblicare un record v=spf1 che termina con -all."), "")
    if len(spf) > 1:
        return ("medium", "Piu' record SPF",
                "Con piu' record SPF la verifica fallisce (permerror) e viene ignorata: va tenuto un solo record.",
                " | ".join(spf))
    record = spf[0]
    qualifier = re.search(r"(?i)\s([+?~-]?)all\b", " " + record)
    if not qualifier:
        return ("medium", "SPF senza regola finale \"all\"",
                "Il record non dice cosa fare con i server non elencati: equivale a \"?all\" (neutro).", record)
    q = qualifier.group(1) or "+"
    if q == "+":
        return ("high", "SPF con \"+all\": qualunque server e' autorizzato",
                "Il record autorizza tutto Internet a inviare email per il dominio.", record)
    if q == "?":
        return ("medium", "SPF neutro (\"?all\")", "I server non elencati non vengono respinti ne' marcati.", record)
    if q == "~":
        return ("low", "SPF softfail (\"~all\")",
                "Le email da server non autorizzati vengono solo marcate: la protezione vera la da' DMARC.", record)
    return ("info", "SPF restrittivo (\"-all\")", "I server non elencati vengono respinti.", record)


def _tag(record: str, tag: str) -> str:
    m = re.search(rf"(?i)(?:^|;)\s*{tag}\s*=\s*([^;]+)", record)
    return m.group(1).strip() if m else ""


def analyze_dmarc(txts: list[str]) -> tuple[str, str, str, str]:
    dmarc = [t for t in txts if t.lower().replace(" ", "").startswith("v=dmarc1")]
    if not dmarc:
        return ("high", "Nessun record DMARC",
                ("I destinatari non sanno cosa fare delle email che falliscono SPF/DKIM: lo spoofing del dominio "
                "nel campo \"Da:\" visibile all'utente e' possibile. Correzione: _dmarc con p=quarantine o "
                "p=reject (si puo' partire da p=none con rua= per raccogliere i rapporti)."), "")
    record = dmarc[0]
    policy = _tag(record, "p").lower()
    pct = _tag(record, "pct")
    rua = _tag(record, "rua")
    extra = (f" Applicata solo al {pct}% dei messaggi." if pct and pct != "100" else "") + \
            (" Rapporti aggregati attivi (rua)." if rua else " Nessun indirizzo per i rapporti (rua).")
    if policy == "reject":
        sp = _tag(record, "sp").lower()
        if sp == "none":
            return ("low", "DMARC p=reject ma sottodomini senza protezione (sp=none)",
                    "Le email false da sottodomini inventati non vengono respinte." + extra, record)
        return ("info", "DMARC p=reject", "Le email false a nome del dominio vengono respinte." + extra, record)
    if policy == "quarantine":
        return ("low", "DMARC p=quarantine", "Le email false finiscono nello spam, non vengono respinte." + extra,
                record)
    return ("medium", "DMARC solo monitoraggio (p=none)",
            "Il record esiste ma non chiede di bloccare nulla: lo spoofing e' ancora possibile." + extra, record)


# ---- fonte ------------------------------------------------------------------------------------------------

class DnsMailSource:
    name = "dns_mail"
    label = "DNS e sicurezza della posta (MX, SPF, DMARC, DKIM, servizi cloud)"

    def __init__(self, resolver: Callable[[str, str], list[str]] = resolve):
        self._resolve = resolver
        self._timeouts = 0

    def _q(self, name: str, rtype: str) -> list[str]:
        try:
            return self._resolve(name, rtype)
        except DnsTimeout:
            self._timeouts += 1
            return []

    def search(self, target: Target) -> list[Person]:
        d = target.domain
        self._timeouts = 0
        target.progress("MX, NS e TXT")
        mx, ns, txt = self._q(d, "MX"), self._q(d, "NS"), self._q(d, "TXT")
        if self._timeouts == 3:
            raise SourceError("DNS non raggiungibile (timeout): controlla la connessione o il resolver")
        if not (mx or ns or txt) and not self._q(d, "A"):
            raise SourceError(f"Il dominio {d} non risulta nel DNS")

        provider = mail_provider(mx)
        hosts = ", ".join(r.split()[-1] for r in sorted(mx, key=lambda r: int(r.split()[0]))) if mx else ""
        if mx:
            target.add_finding("mail_provider", f"Posta gestita da {provider or 'server non riconosciuto'}",
                               f"Server MX: {hosts}. Indica quali finte pagine di accesso sarebbero credibili.",
                               "info", records=mx, provider=provider)
        else:
            target.add_finding("mail_provider", "Nessun record MX", "Il dominio non riceve posta.", "info")

        sev, title, detail, record = analyze_spf(txt, bool(mx))
        target.add_finding("spf", title, detail, sev, record=record)

        target.check_cancel()
        target.progress("DMARC, MTA-STS, TLS-RPT")
        dmarc = self._q(f"_dmarc.{d}", "TXT")
        sev, title, detail, record = analyze_dmarc(dmarc)
        target.add_finding("dmarc", title, detail, sev, record=record)
        if any(t.lower().startswith("v=stsv1") for t in self._q(f"_mta-sts.{d}", "TXT")):
            target.add_finding("mta_sts", "MTA-STS attivo", "La consegna della posta in arrivo richiede TLS.", "info")
        elif mx:
            target.add_finding("mta_sts", "MTA-STS assente",
                               "La posta in arrivo puo' essere declassata a connessioni senza TLS da chi sta in "
                               "mezzo alla rete (protezione avanzata, consigliata).", "low")
        tlsrpt = any(t.lower().startswith("v=tlsrptv1") for t in self._q(f"_smtp._tls.{d}", "TXT"))
        if tlsrpt:
            target.add_finding("mta_sts", "TLS-RPT attivo", "Rapporti sui problemi TLS della posta in arrivo.", "info")

        target.check_cancel()
        target.progress("DKIM (selettori comuni)")
        probe = self._q(f"osint-{secrets.token_hex(4)}._domainkey.{d}", "TXT")  # selettore inventato
        if probe:
            # record jolly *._domainkey: qualunque selettore "esiste", l'elenco non direbbe nulla
            revoked = not any(dkim_key(t) for t in probe)
            target.add_finding("dkim", "DKIM: record jolly su _domainkey" + (" (chiave revocata)" if revoked else ""),
                               ("Ogni selettore risponde con una chiave vuota: il dominio dichiara di non firmare email "
                                "(tipico dei domini che non inviano posta)." if revoked else
                                "Ogni selettore risponde con la stessa chiave: configurazione insolita."), "info")
            selectors = []
        else:
            selectors = [s for s in DKIM_SELECTORS
                         if any(dkim_key(t) for t in self._q(f"{s}._domainkey.{d}", "TXT"))]
        if selectors:
            target.add_finding("dkim", f"DKIM: selettori trovati ({', '.join(selectors)})",
                               "Le email firmate con queste chiavi sono verificabili dai destinatari.", "info",
                               selectors=selectors)
        elif mx and not probe:
            target.add_finding("dkim", "DKIM: nessun selettore comune trovato",
                               "Non significa che DKIM manchi (il selettore puo' avere un nome diverso): da verificare "
                               "nelle intestazioni di un'email reale.", "info")

        spf_record = next((t for t in txt if t.lower().startswith("v=spf1")), "")
        services = list(dict.fromkeys(txt_services(txt) + spf_services(spf_record)))
        for s in services:
            target.add_finding("saas", s, "Dai record TXT di verifica o dall'SPF: un servizio usato dall'azienda, "
                               "quindi un pretesto credibile per email di phishing (\"accedi a ...\").", "low")
        host = dns_host(ns)
        if ns:
            target.add_finding("dns_hosting", f"DNS ospitato da {host or 'fornitore non riconosciuto'}",
                               "Name server: " + ", ".join(sorted(ns)), "info", records=ns)
        target.progress(f"{len(target.findings)} informazioni")
        return []
