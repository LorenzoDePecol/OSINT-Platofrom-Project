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
- [x] Fonte `demo` (dati fittizi)
- [x] Docker Compose, CI, guida contributori
- [x] **Job persistenti** (task A): creazione dal profilo, stati pending/running/done/failed/cancelled, annullamento, rilancio, storico, persone trovate salvate (`job_people`), polling dalla UI, recupero dei job interrotti da un riavvio
- [x] **Persistenza SQLite + profili azienda** (crea / modifica / elimina, normalizzazione dominio, autorizzazione), volume Docker per i dati

## Da fare
| # | Task | Area / file | Note |
|---|---|---|---|
| B | **Progresso in tempo reale (SSE)** al posto del polling; progresso per fonte; annullamento anche durante una singola fonte | `app/jobs.py`, `app/main.py` | i job girano gia' in un thread, ma l'annullamento agisce solo tra una fonte e l'altra |
| C | Email salvate (tabella `emails` collegata a `job_people`), tabella modificabile (scarta/conferma) | `app/db.py`, template | le persone dei job sono gia' salvate (`job_people`); mancano email e conferma/scarto |
| 1 | Fonte **dork**: parser titoli e deduplica fatti (`app/sources/dorks.py`, motore DuckDuckGo HTML). DuckDuckGo blocca le richieste scriptate (HTTP 202): fatti i motori via **API** (SerpAPI, Brave, Google CSE) configurabili da UI. **Aperto**: provare con un account reale, aggiungere Xing e cache | `app/sources/dorks.py` | parser e motori testati solo con risposte simulate, mai con un account reale |
| 2 | Fonte **sito aziendale** (usa il `website` del profilo; team/contatti, robots.txt) | `app/sources/website.py` | **[parallelo]** |
| 3 | Fonte **GitHub** (membri org, autori commit) | `app/sources/github.py` | **[parallelo]** token in `.env` |
| 4 | Fonte **email pubbliche + inferenza formato** | `app/sources/public_emails.py`, `app/emailgen.py` | dedurre il pattern dominante e salvarlo nel profilo |
| 5 | **Deduplica** tra fonti + punteggio confidenza | `app/dedupe.py` | dipende da almeno 2 fonti |
| 6 | **Probe SMTP** + rilevamento catch-all | `app/validator.py` | verificare che la porta 25 sia raggiungibile dalla rete |
| 8 | **Export** CSV/JSON per profilo/job | `app/export.py` | |
| 10 | Vendorizzare htmx/alpine per demo offline | `app/static/` | |
| 11 | Estendere la pagina Impostazioni (gia' fatta per i motori di ricerca) a token GitHub e Hunter | `app/templates/settings.html` | |
| 12 | Slide e script della demo, scenario con azienda fittizia | `docs/` | |

Le fonti (1-4) ricevono un `Target` costruito dal profilo: `company`, `domain` e, in seguito, `website`.
