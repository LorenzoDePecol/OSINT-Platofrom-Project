# Design del tool

## Requisiti
- R1: lista dipendenti di un'azienda usando LinkedIn come fonte di ricerca.
- R2: lista di email valide per quelle utenze.
- Linguaggio libero (scelta: Python 3). Extra a piacere.

## Fase 1 - Enumerazione dipendenti
Tre approcci possibili:

| Approccio | Pro | Contro |
|---|---|---|
| **A. Search-engine dorking** (stile CrossLinked): query `site:linkedin.com/in "Azienda"` su Bing/Google/DuckDuckGo, parsing di titolo/snippet ("Nome Cognome - Ruolo - Azienda") | Non tocca LinkedIn, niente account, semplice | Risultati parziali, rate-limit/CAPTCHA dei motori, solo profili indicizzati |
| B. Login + Selenium (stile linkedin2username) | Piu' completo | Viola i ToS LinkedIn, rischio ban account, fragile |
| C. API a pagamento (SerpAPI, Bing API, Proxycurl-like) | Stabile | Costo, chiavi API |

**Scelta consigliata: A** come base (piu' difendibile e riproducibile in demo),
con un'interfaccia `Provider` per poter aggiungere C. B sconsigliato.

Parsing tipico del titolo: `Nome Cognome - Ruolo - Azienda | LinkedIn`.
Da gestire: titoli accademici, emoji, nomi composti, duplicati, omonimie, ex dipendenti.

## Fase 2 - Generazione email
Formati comuni: `first.last`, `flast`, `firstl`, `first`, `last`, `first_last`, `last.first`.
Normalizzazione: minuscolo, rimozione accenti e apostrofi (`D'Angelo` -> `dangelo`).
Dominio: dall'utente o dedotto (sito aziendale/MX).
Inferenza del formato: se si conoscono 1-2 email reali pubbliche, dedurre il pattern.

## Fase 3 - Validazione (da piu' economica a piu' invasiva)
1. Sintassi (regex/`email-validator`).
2. Record MX del dominio (`dnspython`); se assente -> dominio non riceve posta.
3. Probe SMTP `RCPT TO` senza inviare messaggi.
   - Catch-all: testare un indirizzo casuale; se accettato, risultato = "incerto".
   - Limiti: server che bloccano/greylistano, porta 25 spesso filtrata da ISP/reti universitarie,
     rischio blacklist dell'IP -> rate limiting e opt-in esplicito.
4. (Opzionale) Fonti esterne: Hunter.io API, breach/pubblico per conferma.
Output con stato: `valid` / `invalid` / `catch-all (unknown)` / `unverifiable`.

## Architettura proposta
```
osint_tool/
  providers/      # bing.py, duckduckgo.py, (serpapi.py)
  parser.py       # estrazione nome/ruolo dai risultati
  emailgen.py     # pattern + normalizzazione
  validator.py    # sintassi, MX, SMTP, catch-all
  cli.py          # argparse: --company --domain --formats --out
  export.py       # CSV / JSON
tests/
```

## Extra possibili
Export CSV/JSON, deduplica, filtro per ruolo/sede, inferenza pattern, report HTML, cache, modalita' dry-run,
disclaimer/consenso a riga di comando, demo con azienda fittizia.

## Note legali/etiche (da citare nella presentazione)
- Lo scraping diretto di LinkedIn viola i ToS; dati personali -> GDPR (finalita', minimizzazione).
- Usare solo con autorizzazione/scope scritto; dati demo su aziende proprie o fittizie.

---
# Aggiornamento v2: fonti multiple + GUI web

## Fonti (plugin `Source`)
LinkedIn diventa una fonte tra le altre. Ogni fonte restituisce `Person(name, role, source, url, confidence)`.

| Fonte | Metodo | Note |
|---|---|---|
| Search dorks | `site:linkedin.com/in "Azienda"`, `site:xing.com/profile`, `"@azienda.it"` (Google/Bing/DDG) | rate-limit e CAPTCHA: delay, cache, opzione API (SerpAPI/Bing/Google CSE) |
| Sito aziendale | pagine "Chi siamo / Team / Contatti", sitemap | parsing HTML, rispettare robots.txt |
| GitHub | membri pubblici dell'organizzazione, autori dei commit (API ufficiale) | nome + email pubbliche nei commit |
| Email gia' pubbliche | dork `"@dominio"`, PDF/documenti (metadati autore), keyserver PGP | utili per **inferire il formato** email |
| Dominio | MX, SPF, WHOIS, certificate transparency (crt.sh) | info di contesto |
| API opzionali | Hunter.io, ecc. | chiavi inserite dall'utente nella GUI/.env |

Deduplica tra fonti (normalizzazione nome + fuzzy match) e punteggio di confidenza
(piu' fonti concordi = piu' alto).

## Architettura web
```
Browser (SPA)  <--HTTP/SSE-->  FastAPI backend  -->  sources/ + emailgen + validator
                                   |
                                SQLite (job, risultati)
```
- **Backend**: Python + FastAPI; job asincroni con progresso in streaming (SSE) mostrato nella GUI.
- **Frontend**: pagina servita dallo stesso backend (HTMX/Alpine o React+Vite). Wizard in 4 passi:
  1. Target (azienda, dominio, checkbox "ho autorizzazione") -> 2. Fonti -> 3. Dipendenti (tabella modificabile)
  -> 4. Email + stato validazione, export CSV/JSON.
- Tutto locale: nessun deploy pubblico.

## PWA vs Docker
Una PWA pura **non basta**: il browser non puo' aprire socket SMTP/DNS, e lo scraping verso i motori e' bloccato da CORS.
Serve quindi un backend; la scelta e' come distribuirlo.

| | Docker Compose | PWA (installabile) |
|---|---|---|
| Avvio per la demo | `docker compose up` e apri `localhost:8000` | richiede comunque backend in esecuzione |
| Dipendenze | solo Docker Desktop | Python + venv a mano |
| Porta 25 in uscita | dipende dalla rete (spesso bloccata) | idem |
| Offline/installabile | no | si' (solo la UI) |

**Decisione proposta: Docker Compose come distribuzione**, con in piu' `manifest.json` + service worker
(poche righe) cosi' la UI e' installabile come PWA: si ottengono entrambe, senza costi aggiuntivi.
Fallback senza Docker: `pip install -r requirements.txt && uvicorn app.main:app`.

## Struttura repo aggiornata
```
app/
  main.py            # FastAPI, route, SSE
  sources/           # base.py, dorks.py, website.py, github.py, ...
  emailgen.py  validator.py  dedupe.py  export.py
  static/            # index.html, js, manifest.json, sw.js
tests/
Dockerfile  docker-compose.yml  requirements.txt
```

---
# Aggiornamento v3: profili azienda e job in-app

Il flusso non e' piu' un form "usa e getta": l'utente crea **profili azienda** (nome, dominio, sito, note,
autorizzazione) e da ogni profilo lancia **job** di ricerca, con storico e risultati persistiti.

- Storage: SQLite (`app/db.py`, file in `OSINT_DB`, default `data/osint.db`; in Docker volume `osint-data`).
  Schema creato all'avvio con `CREATE TABLE IF NOT EXISTS`; per cambi di schema futuri aggiungere
  `ALTER TABLE` idempotenti in `db.py` e documentarli nella PR.
- Dominio: `app/companies.py` normalizza l'input (`https://www.Acme.example/x` -> `acme.example`),
  valida e garantisce un profilo per dominio.
- Autorizzazione: campo del profilo; l'endpoint di ricerca risponde 403 se non confermata.
- Rotte: `/` (elenco), `POST /companies`, `/companies/{id}` (dettaglio), `/companies/{id}/edit|delete|search`.
- Job (`app/jobs.py`): `POST /companies/{id}/jobs` crea il job e lo esegue in background (thread); stati
  `pending -> running -> done | failed | cancelled`. Una fonte che fallisce viene registrata in `jobs.error` senza fermare
  le altre; il job e' `failed` solo se falliscono tutte. L'annullamento e' immediato per un job in attesa e, per uno in corso,
  efficace tra una fonte e l'altra. All'avvio i job rimasti attivi vengono marcati `failed` (`recover_interrupted`).
  Le persone trovate stanno in `job_people`. La pagina `/jobs/{id}` fa polling ogni 2 s finche' il job e' attivo.
- Prossimo: progresso in tempo reale (B), email salvate e conferma/scarto (C): vedi `docs/ROADMAP.md`.

---
# Aggiornamento v4: motori di ricerca configurabili da UI

DuckDuckGo e Google bloccano le richieste scriptate, quindi la fonte dork usa **motori con API**, configurati
da ogni utente con il **proprio account** dalla pagina `/settings` (nessuna chiave nel repository).

| Motore | Campi | Note |
|---|---|---|
| SerpAPI (Google) | API key | piano gratuito limitato |
| Brave Search API | API key | richiede registrazione |
| Google Programmable Search | API key + `cx` | quota giornaliera limitata |
| DuckDuckGo | nessuno | ripiego, spesso bloccato (HTTP 202) |

Verificare sempre i limiti dei piani sui siti dei fornitori: non sono riportati qui perché cambiano.

- Codice: `app/engines.py` (un motore = una classe con `search(query) -> list[Hit]`, più il parser della risposta
  come funzione pura), `app/settings.py` (tabella `settings` chiave/valore), `app/sources/dorks.py` (usa il motore attivo).
- Motore attivo: scelto dall'utente; se non scelto, il primo configurato; altrimenti DuckDuckGo.
- Aggiungere un motore: classe in `engines.py`, voce in `SPECS` con i suoi campi, test con `requests.get` simulato.

## Sicurezza delle chiavi
- Salvate **in chiaro** nel DB locale (`data/osint.db`, volume Docker): accettabile per uno strumento locale
  monoutente; il file non va condiviso né committato (`data/` è in `.gitignore`).
- Mai rimandate al browser: la pagina mostra solo "configurato / non configurato"; campo vuoto = mantieni il valore.
- `requests` include l'URL completo (chiave compresa) nei messaggi d'errore: `engines._get_json` li sostituisce con
  messaggi neutri, quindi non finiscono né in UI né in `jobs.error`. C'è un test dedicato.
- `docker-compose.yml` pubblica la porta solo su `127.0.0.1`: l'istanza non è raggiungibile dalla rete locale.
- Non esiste autenticazione: l'app va usata solo in locale.
