"""Report finale per l'azienda: esposizione, problemi trovati, contromisure. Pagina stampabile (-> PDF dal browser).

Pensato per chi ha commissionato l'analisi (lato difensivo), con minimizzazione dei dati: le persone compaiono
aggregate per area e fonte; l'elenco nominativo e' un'appendice solo su richiesta esplicita (?nomi=1).
Il report si costruisce dai job gia' salvati: nessuna richiesta esterna.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime

from . import roles
from .db import connect
from .names import person_key

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
RISK_LABEL = {"high": "Alto", "medium": "Medio", "low": "Basso", "info": "Basso"}
SECTIONS = (  # (titolo, tipi di informazione)
    ("Posta elettronica e spoofing", ("mail_provider", "spf", "dmarc", "dkim", "mta_sts")),
    ("Domini simili (phishing)", ("typosquat",)),
    ("Superficie esposta: sottodomini e tecnologie", ("subdomain", "technology")),
    ("Servizi cloud dichiarati", ("saas", "dns_hosting")),
    ("File esposti e codice pubblico", ("exposed_file", "code_secret")),
    ("Servizi esposti e vulnerabilita' note", ("open_service", "vuln")),
    ("Storage cloud", ("cloud_bucket",)),
    ("Violazioni di dati", ("breach",)),
    ("Dominio e rete di hosting", ("domain_reg", "network")),
    ("Sicurezza del sito web", ("web_header", "security_txt")),
    ("Persone, ruoli e account", ("roles", "username")),
    ("Sedi, numeri e metadati", ("office", "phone", "exif")),
)
RECOMMENDATIONS = {
    "spf": "Pubblicare un solo record SPF che termina con -all (eventualmente ~all durante la transizione).",
    "dmarc": "Portare DMARC a p=quarantine e poi a p=reject, con rua= per ricevere i rapporti aggregati.",
    "dkim": "Firmare con DKIM tutta la posta in uscita, anche quella inviata da servizi esterni per conto "
            "dell'azienda.",
    "mta_sts": "Pubblicare MTA-STS e TLS-RPT per proteggere la posta in arrivo dal declassamento a connessioni "
               "senza TLS.",
    "saas": "Togliere i record TXT di verifica dei servizi non piu' usati; formare il personale a riconoscere le "
            "false pagine di accesso dei servizi in uso.",
    "typosquat": "Registrare le varianti piu' pericolose del dominio, monitorare le nuove registrazioni e segnalare "
                 "per abuso i domini simili con posta attiva.",
    "subdomain": "Togliere dal DNS i sottodomini non usati; non esporre su Internet ambienti di test e pannelli di "
                 "amministrazione; usare certificati jolly per i servizi interni.",
    "technology": "Aggiornare le componenti fuori supporto e nascondere le versioni nelle intestazioni Server e "
                  "X-Powered-By.",
    "roles": "Introdurre la verifica fuori banda (telefonata a un numero noto) per pagamenti e cambi IBAN; formazione "
             "mirata per direzione e amministrazione.",
    "username": "Usare MFA su tutti gli accessi esterni: la convenzione degli account e' ricostruibile dall'esterno.",
    "phone": "Procedure di verifica dell'identita' per le richieste telefoniche (vishing).",
    "office": "Procedure di verifica per accessi fisici e consegne non annunciate.",
    "exif": "Rimuovere i metadati dalle immagini prima della pubblicazione.",
    "exposed_file": "Rimuovere dal web i file segnalati, chiedere la rimozione dall'indice ai motori di ricerca "
                    "(Search Console) e ruotare le credenziali eventualmente contenute; bloccare il directory "
                    "listing e l'indicizzazione delle cartelle riservate.",
    "code_secret": "Rimuovere i segreti dai repository, ruotarli (vanno considerati compromessi) e attivare la "
                   "scansione dei segreti (secret scanning, pre-commit).",
    "open_service": "Chiudere o mettere dietro VPN le porte di amministrazione e database esposte a Internet; "
                    "limitare i servizi pubblici a quelli necessari.",
    "vuln": "Verificare e aggiornare i servizi con CVE note; pianificare patch periodiche dei sistemi esposti.",
    "cloud_bucket": "Attivare il blocco dell'accesso pubblico sui bucket, controllare i contenuti e registrare i "
                    "nomi dei bucket usati dall'azienda per evitare scambi con terzi.",
    "breach": "Forzare il cambio password degli account coinvolti, attivare l'MFA e vietare il riuso delle "
              "password aziendali sui servizi esterni.",
    "domain_reg": "Attivare il rinnovo automatico e il blocco di trasferimento del dominio presso il registrar.",
    "web_header": "Aggiungere gli header di sicurezza (HSTS, CSP, X-Content-Type-Options), reindirizzare tutto "
                  "il traffico a HTTPS e impostare i flag Secure/HttpOnly/SameSite sui cookie.",
    "security_txt": "Pubblicare /.well-known/security.txt con un contatto per le segnalazioni di vulnerabilita'.",
    "documents": "Ripulire i metadati (autore, ultima modifica) dei documenti prima della pubblicazione.",
    "people": "Formazione anti-phishing per il personale esposto e linee guida sull'esposizione del ruolo sui "
              "social professionali.",
    "smtp": "Rendere uniformi le risposte SMTP agli indirizzi inesistenti, per impedire l'enumerazione degli utenti.",
}


def _jobs(company_id: int, job_id: int | None) -> list:
    with connect() as c:
        if job_id is not None:
            return c.execute("SELECT * FROM jobs WHERE id=? AND company_id=?", (job_id, company_id)).fetchall()
        return c.execute("SELECT * FROM jobs WHERE company_id=? AND status NOT IN ('pending', 'running')"
                         " ORDER BY id", (company_id,)).fetchall()


def build(company_id: int, job_id: int | None = None, include_names: bool = False) -> dict | None:
    with connect() as c:
        company = c.execute("SELECT * FROM companies WHERE id=?", (company_id,)).fetchone()
    if company is None:
        return None
    job_rows = _jobs(company_id, job_id)
    ids = [j["id"] for j in job_rows]
    marks = ",".join("?" * len(ids)) or "NULL"
    with connect() as c:
        people_rows = c.execute(f"SELECT * FROM job_people WHERE job_id IN ({marks}) ORDER BY job_id", ids).fetchall()
        finding_rows = c.execute(f"SELECT * FROM job_findings WHERE job_id IN ({marks}) ORDER BY job_id",
                                 ids).fetchall()
        email_rows = c.execute(f"SELECT e.* FROM emails e JOIN job_people p ON p.id = e.person_id"
                               f" WHERE p.job_id IN ({marks})", ids).fetchall()

    # persone: una per nome (la piu' recente), aggregate per area e fonte
    left_out = {person_key(p["first"], p["last"]) for p in people_rows if p["excluded"]}
    left_out_ids = {p["id"] for p in people_rows if person_key(p["first"], p["last"]) in left_out}
    email_rows = [e for e in email_rows if e["person_id"] not in left_out_ids]
    people: dict[tuple, dict] = {}
    for p in people_rows:
        if p["id"] not in left_out_ids:
            people[person_key(p["first"], p["last"])] = dict(p)
    plist = sorted(people.values(), key=lambda p: (p["department"] or "zz", p["last"], p["first"]))
    by_area = Counter(p["department"] or "Ruolo non pubblico" for p in plist)
    by_source = Counter(s for p in plist for s in p["source"].split(",") if s)
    high_value = sum(1 for p in plist if p["department"] in roles.HIGH_VALUE or p["seniority"] == "Vertice")

    # informazioni: una per (tipo, titolo), la piu' recente
    findings: dict[tuple, dict] = {}
    excluded = {(f["kind"], f["title"]) for f in finding_rows if f["excluded"]}
    for f in finding_rows:
        if (f["kind"], f["title"]) in excluded:
            continue
        findings[(f["kind"], f["title"])] = {**dict(f), "data": json.loads(f["data"] or "{}")}
    if left_out:  # il riepilogo dei ruoli va rifatto senza le persone escluse
        stale = [k for k in findings if k[0] == "roles"]
        for k in stale:
            del findings[k]
        summary = roles.exposure_summary([p["role"] for p in plist]) if stale else None
        if summary:
            severity, detail, counts = summary
            title = f"{sum(counts.values())} persone con ruolo pubblico"
            findings[("roles", title)] = {"kind": "roles", "title": title, "detail": detail, "severity": severity,
                                          "url": "", "data": {"per_area": counts}}
    flist = sorted(findings.values(), key=lambda f: (SEVERITY_RANK.get(f["severity"], 3), f["kind"], f["title"]))
    sections = []
    for title, kinds in SECTIONS:
        items = [f for f in flist if f["kind"] in kinds]
        if items:
            sections.append({"title": title, "entries": items})

    emails = {"total": len(email_rows),
              "public": sum(1 for e in email_rows if e["pattern"] == "public"),
              "valid": sum(1 for e in email_rows if e["smtp"] == "valid"),
              "confirmed": sum(1 for e in email_rows if e["state"] == "confirmed")}

    worst = min((SEVERITY_RANK.get(f["severity"], 3) for f in flist), default=3)
    if high_value and worst > SEVERITY_RANK["medium"]:
        worst = SEVERITY_RANK["medium"]
    risk = RISK_LABEL[next(k for k, v in SEVERITY_RANK.items() if v == worst)]
    top = [f for f in flist if f["severity"] in ("high", "medium")][:10]

    kinds_needing_action = {f["kind"] for f in flist if f["severity"] in ("high", "medium", "low")}
    recs = [RECOMMENDATIONS[k] for k in RECOMMENDATIONS if k in kinds_needing_action]
    if "documents" in by_source:
        recs.append(RECOMMENDATIONS["documents"])
    if plist:
        recs.append(RECOMMENDATIONS["people"])
    if emails["valid"]:
        recs.append(RECOMMENDATIONS["smtp"])

    sources = sorted({s for j in job_rows for s in j["sources"].split(",") if s})
    return {
        "company": dict(company), "jobs": [dict(j) for j in job_rows], "sources": sources,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "scope": f"job {job_id}" if job_id is not None else f"{len(job_rows)} job del profilo",
        "risk": risk, "top": top, "sections": sections, "recommendations": list(dict.fromkeys(recs)),
        "people_count": len(plist), "high_value": high_value,
        "by_area": by_area.most_common(), "by_source": by_source.most_common(),
        "emails": emails, "include_names": include_names, "people": plist if include_names else [],
        "severity_counts": Counter(f["severity"] for f in flist),
        "excluded_count": len(excluded), "excluded_people": len(left_out),
    }
