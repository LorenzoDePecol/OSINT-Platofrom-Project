# Roadmap e suddivisione del lavoro

Ogni voce diventa una issue GitHub. Le voci marcate **[parallelo]** non si toccano a vicenda e possono andare a persone diverse.

## Modello dati (novita')
Tutto ruota attorno al **profilo azienda**, gestito interamente in-app:

```
Company (profilo) 1 --- N Job (esecuzione di una ricerca) 1 --- N Person --- N Email
```
Il profilo contiene nome, dominio, sito web, note e **stato di autorizzazione** (con riferimento).
Senza autorizzazione confermata non si possono lanciare job.

## Fatto
- [x] Scheletro FastAPI + UI HTMX/Alpine, installabile come PWA
- [x] Generazione email (7 formati, normalizzazione) + test
- [x] Validazione sintassi e MX
- [x] Fonte `demo` (dati fittizi, con due email pubbliche per mostrare l'inferenza del formato)
- [x] Docker Compose, CI, guida contributori
- [x] **Job persistenti** (task A): creazione dal profilo, stati, annullamento, rilancio, storico, recupero dopo riavvio
- [x] **Persistenza SQLite + profili azienda**, volume Docker per i dati
- [x] **B - Progresso in tempo reale (SSE)**: `GET /jobs/{id}/events`, stato/avanzamento/errore per fonte
  (`job_sources`), annullamento immediato anche a meta' fonte (ogni fonte gira in un thread)
- [x] **C - Email salvate**: tabella `emails` collegata a `job_people`, conferma / scarta / ripristina
- [x] **1 - Fonte dork**: motori via API, profili **Xing**, **cache** delle ricerche (`OSINT_CACHE_HOURS`)
- [x] **2 - Fonte sito aziendale** (`app/sources/website.py`): robots.txt, sitemap, schema.org, mailto, nome + ruolo
- [x] **3 - Fonte GitHub** (`app/sources/github.py`): membri pubblici, autori dei commit con email del dominio
- [x] **4 - Email pubbliche + inferenza formato** (`public_emails.py`, `hunter.py`, `emailgen.infer_pattern`),
  formato salvato nel profilo (manuale o dedotto)
- [x] **5 - Deduplica** tra fonti + confidenza noisy-or (`app/dedupe.py`)
- [x] **6 - Probe SMTP** + catch-all (`validator.smtp_probe`), opt-in, simulato sui domini riservati
- [x] **8 - Export** CSV/JSON per job e profilo (`app/export.py`), protezione da CSV injection
- [x] **10 - htmx/alpine vendorizzati** (`app/static/vendor/`), service worker con cache dei soli statici
- [x] **11 - Impostazioni**: token GitHub e chiave Hunter.io, cache delle ricerche
- [x] **12 - Script della demo** (`docs/DEMO.md`) e **slide** (`docs/SLIDES.md`, formato Marp)
- [x] **Ruoli, varianti dei nomi, formati email, convenzione degli username** (`app/roles.py`, `emailgen.py`)
- [x] **Tecnologie, sedi, numeri aziendali** (`app/sitefacts.py`) ed **EXIF delle immagini** (fonte documenti)
- [x] **Domini simili** (`sources/typosquat.py`) e **sottodomini dai certificati** (`sources/subdomains.py`)
- [x] **Informazioni sull'organizzazione** (`Finding`, `job_findings`) e **fonte DNS/posta** (`sources/dns_mail.py`)
- [x] **Conservazione dei dati e registro delle attivita'** (`app/retention.py`, `app/audit.py`): soglie di
  cancellazione, `secure_delete`, cancellazioni manuali, pagina `/audit`
- [x] **Fonti Wayback Machine e Common Crawl** (`app/sources/archive.py`): pagine team archiviate, anche vecchie
- [x] **Fonte metadati dei documenti** (`app/sources/documents.py`): autori di PDF, DOCX, XLSX, PPTX del dominio
- [x] **Motore SearXNG** self-hosted per i dork senza chiavi (`engines.SearXng`, servizio `searxng` in docker-compose)
- [x] **Scelta delle fonti**: gruppi passive/attive, seleziona tutte/nessuna, preset predefiniti e salvabili,
  ultima selezione ricordata per profilo, fonte demo solo sui domini fittizi (`app/sourcesets.py`)
- [x] **NER locale facoltativo** (`app/ner.py`, spaCy) e **report di esposizione** stampabile (`app/report.py`),
  nomi solo con `?nomi=1`, registrato nel registro delle attivita'
- [x] **Fonti file dork, InternetDB, RDAP, sicurezza del sito, segreti GitHub, storage cloud, HIBP**
- [x] **Confidenza calibrata** (`app/scoring.py`): famiglie di fonti indipendenti, motivi visibili
- [x] **Eliminazione multipla** di job e profili, anche in corso o bloccati
- [x] **Job in corsie parallele** (`jobs.lane_plan`, `sourcesets.LANES`, `OSINT_JOB_LANES`)
- [x] **Scarico e anteprima dei file trovati** (`app/files.py`): su richiesta, protezione SSRF, anteprima come testo

## Aperto
| Task | Note |
|---|---|
| Provare i motori API, GitHub e Hunter con account reali | parser e client testati solo con risposte simulate |
| Provare SearXNG dalla rete dell'ITS (quali motori a monte bloccano) | pulsante "Testa" in Impostazioni; eventualmente cambiare `OSINT_SEARXNG_ENGINES` |
| Verificare la porta 25 dalla rete dell'ITS | se bloccata, la demo del probe resta sul dominio fittizio |
| Autenticazione / cifratura delle chiavi | solo se l'app dovesse diventare multiutente |
| Verificare con dati reali la calibrazione della confidenza (`scoring.CALIBRATION`) | oggi e' una stima ragionata |
| Provare InternetDB, RDAP, HIBP, GitHub code search e i bucket con servizi reali | testati solo con risposte simulate |
| Misurare i tempi dei job in parallelo con le fonti vere e rivedere le corsie | oggi provato solo con fonti finte |
| Compilare la tabella "Team" nel README | |

Le fonti ricevono un `Target` costruito dal profilo: `company`, `domain`, `website`, `github_org`, piu'
`check_cancel()` e `progress()` forniti dal job.
