---
marp: true
title: OSINT Platform - enumerazione dipendenti e email
paginate: true
---

# OSINT Platform
### Dai nomi dei dipendenti alle email valide, da fonti pubbliche

Progetto didattico CTI - ITS
*Solo su target propri, fittizi o con autorizzazione scritta*

---

## Il problema
- Phishing e password spraying partono da una **lista di utenti validi**
- Fase di **Reconnaissance** di MITRE ATT&CK:
  - T1589.002 *Gather Victim Identity Information: Email Addresses*
  - T1589.003 *Employee Names*
  - T1593 *Search Open Websites/Domains*, T1594 *Search Victim-Owned Websites*
- Obiettivo: misurare quanto un'azienda e' esposta, **prima** che lo faccia un attaccante

---

## Pipeline
1. **Profilo azienda**: dominio, sito, org GitHub, autorizzazione
2. **Fonti**: dork LinkedIn/Xing, sito aziendale, GitHub, email pubbliche, Hunter.io
3. **Deduplica** + confidenza
4. **Formato email** dedotto dalle email pubbliche
5. **Generazione** e **validazione**: sintassi -> MX -> SMTP `RCPT TO`
6. **Export** CSV/JSON

---

## Architettura
```
Browser (HTMX + Alpine, PWA) <--HTTP/SSE--> FastAPI --> sources/ + emailgen + validator
                                              |
                                           SQLite (profili, job, persone, email, cache)
```
- Docker Compose, porta pubblicata solo su 127.0.0.1
- Job in background, progresso in tempo reale (Server-Sent Events), annullamento immediato
- Una fonte = un file: lavoro in parallelo senza conflitti

---

## Fonti
| Fonte | Metodo | Limiti |
|---|---|---|
| Dork | `site:linkedin.com/in "Azienda"`, `site:xing.com/profile` | solo profili indicizzati, CAPTCHA -> API + cache |
| Sito | team/chi siamo/contatti, schema.org, `mailto:` | rispetta robots.txt, max 8 pagine |
| GitHub | membri pubblici, autori dei commit | 60 req/h senza token |
| Email pubbliche | dork `"@dominio"` | scarta info@, sales@... |
| Hunter.io | domain-search | chiave personale, piano limitato |

---

## Deduplica e confidenza
- Stessa persona se: stessa email, stessi token in qualunque ordine, nome contenuto nell'altro, un refuso
  (trasposizione o lettera in piu'/meno: "Guilia" = "Giulia", ma "Mario" != "Marco")
- Confidenza **noisy-or** sulle fonti indipendenti: 0.6 e 0.5 -> **0.8**

---

## Formato email
- Email pubbliche con nome noto: `Mario Rossi` + `mrossi@acme.it` -> compatibile con `flast`
- Voto a maggioranza tra i 7 formati -> `flast (3/4 email pubbliche)`
- Da 7 candidate a **1** per persona: meno rumore, meno probe

---

## Validazione SMTP
```
EHLO -> MAIL FROM:<> -> RCPT TO:<osint-check-random@dominio>   (catch-all?)
                     -> RCPT TO:<mario.rossi@dominio>  250 = valida / 550 = inesistente
QUIT  (mai DATA: nessun messaggio inviato)
```
- Esiti: valid / invalid / catch-all / non verificabile (greylisting 4xx, porta 25 filtrata)
- Opt-in, limitato e rallentato: e' la fase **piu' rumorosa** per il target

---

## Blue team: rilevare
- **Mail server**: burst di `RCPT TO` con mittente nullo, molti 550 dallo stesso IP, indirizzi `osint-check-*`
- **Sito**: crawling di /team, /contatti, /sitemap.xml in pochi secondi dallo stesso User-Agent
- **GitHub/LinkedIn**: difficile da rilevare (dati gia' pubblici) -> lavorare sulla **riduzione dell'esposizione**

---

## Blue team: mitigare
- Formato email non banale o alias per i ruoli pubblici; niente organigramma nominativo sul sito
- SMTP: rispondere allo stesso modo a utenti esistenti e non (accept-all + bounce dopo DATA), rate limit su RCPT,
  tarpitting, `VRFY`/`EXPN` disabilitati
- GitHub: email `noreply` nei commit, membership dell'org privata
- Awareness: i dipendenti sono la superficie d'attacco (MITRE M1017 *User Training*)

---

## Etica e GDPR
- Autorizzazione obbligatoria per ogni profilo (riportata nell'export)
- Niente login su LinkedIn, niente aggiramento di CAPTCHA, robots.txt rispettato
- Dati personali: minimizzazione, conservazione limitata, mai committati
- Demo solo con azienda fittizia (`acme.example`: MX e SMTP simulati)

---

## Demo
`docker compose up` -> http://localhost:8000

---

## Sviluppi futuri
- Wayback Machine e Common Crawl (pagine team archiviate), keyserver PGP
- Autenticazione per uso multiutente, cifratura delle chiavi API
- Verifica dei risultati con account reali dei motori di ricerca

## Domande?
