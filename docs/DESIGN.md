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
| SearXNG (self-hosted) | URL istanza (in Docker da `OSINT_SEARXNG_URL`) | nessuna chiave: vedi v6 |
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

---
# Aggiornamento v5: roadmap completata

## Flusso di un job
```
create_job -> job_sources (una riga per fonte, pending)
run_job:  per ogni fonte -> thread separato -> persone grezze -> dedupe.merge -> job_people
          stato/avanzamento in job_sources; annullamento controllato ogni 0.2 s
fine:     inferenza del formato email (email pubbliche con nome) -> profilo azienda
UI:       /jobs/{id}/events (SSE) invia il frammento HTML a ogni cambiamento, poi "end"
```
Un risultato arrivato dopo l'annullamento viene scartato. Le fonti collaborano chiamando `target.check_cancel()`
tra una richiesta e l'altra e `target.progress("...")` per l'avanzamento.

## Fonti aggiunte
| Fonte | File | Note |
|---|---|---|
| Sito aziendale | `sources/website.py` | link della home + sitemap con parole chiave (team, chi-siamo, contatti...); robots.txt; max `OSINT_WEBSITE_MAX_PAGES` pagine, pausa `OSINT_WEBSITE_DELAY`; schema.org `Person`, `mailto:` col nome, righe "Nome Cognome" + ruolo |
| GitHub | `sources/github.py` | org dal profilo o dedotta (accettata solo se blog/email rimandano al dominio); `public_members` + `/users/{login}`; autori dei commit con email del dominio (scarta noreply e altri domini) |
| Email pubbliche | `sources/public_emails.py` | dork `"@dominio"` con motore e cache dei dork; scarta indirizzi generici; collega email e nome solo se un formato lo conferma |
| Hunter.io | `sources/hunter.py` | domain-search, chiave dell'utente; il `pattern` restituito e' un suggerimento se mancano email |
| Dork | `sources/dorks.py` | in piu': Xing e cache (`search_cache`, `OSINT_CACHE_HOURS`) |

Il riconoscimento dei nomi e' in `app/names.py` (condiviso): particelle (`de`, `van`...), titoli (PhD, Ing.),
parole di servizio ("Chi Siamo", "Our Team") e ruoli esclusi.

## Deduplica (`app/dedupe.py`)
Stessa persona se stessa email, stessi token del nome in qualunque ordine, nomi contenuti l'uno nell'altro
(secondo nome), oppure stesso cognome e un solo refuso nel nome (trasposizione o lettera in piu'/meno, nomi di
almeno 5 lettere; le sostituzioni no: Mario/Marco). Confidenza: `1 - prod(1 - c)` sulle fonti distinte, max 0.99.

## Email e validazione
- `app/emails.py`: email candidate salvate per persona (`UNIQUE(person_id, address)`), formato `public` per quelle
  gia' note; stato `candidate / confirmed / discarded`.
- `validator.smtp_probe`: MX in ordine di preferenza, una connessione, `MAIL FROM:<>`, `RCPT TO` casuale per il
  catch-all, poi un `RCPT TO` per indirizzo con pausa `OSINT_SMTP_DELAY`, `RSET` ogni 20; mai `DATA`.
  Massimo `OSINT_SMTP_MAX` indirizzi per verifica, in background, opt-in con conferma.
- Domini riservati RFC 2606 (`.example`, `.test`, `.invalid`, `.localhost`): MX e SMTP simulati (`DemoSmtp`
  accetta solo `nome.cognome`), cosi' la demo mostra tutti gli esiti senza contattare server.

## Export (`app/export.py`)
`/jobs/{id}/export.{csv,json}` e `/companies/{id}/export.{csv,json}`; `?all=1` include le scartate.
Celle CSV che iniziano con `= + - @` prefissate con `'` (CSV/formula injection: i dati arrivano da fonti non fidate).

## Variabili d'ambiente
| Variabile | Default | Uso |
|---|---|---|
| `OSINT_DB` | `data/osint.db` | file SQLite |
| `OSINT_DORK_MAX_QUERIES` / `OSINT_DORK_DELAY` | 3 con le API, tutte (6) con SearXNG / 4 | query dork per job, pausa con DuckDuckGo |
| `OSINT_SEARXNG_PAGES` | 3 | pagine di risultati lette per ogni query SearXNG (stop alla prima senza URL nuovi) |
| `OSINT_EMAIL_MAX_QUERIES` | 2 | query della fonte email pubbliche |
| `OSINT_CACHE_HOURS` | 24 | validita' cache ricerche (0 = off) |
| `OSINT_WEBSITE_MAX_PAGES` / `OSINT_WEBSITE_DELAY` | 8 / 1 | crawling del sito |
| `OSINT_GITHUB_MAX_MEMBERS` / `OSINT_GITHUB_MAX_REPOS` | 30 (100 con token) / 5 | limiti GitHub |
| `OSINT_HUNTER_LIMIT` | 10 | risultati Hunter |
| `OSINT_SMTP_MAX` / `OSINT_SMTP_DELAY` / `OSINT_SMTP_TIMEOUT` | 50 / 1 / 10 | probe SMTP |
| `OSINT_SMTP_HELO` / `OSINT_SMTP_FROM` | FQDN / `<>` | identita' annunciata nel probe |
| `GITHUB_TOKEN` / `HUNTER_API_KEY` | - | alternative alle chiavi da Impostazioni |
| `OSINT_FILEDORKS_MAX_QUERIES` / `_PER_CATEGORY` | tutte o 3 / 8 | query e risultati per categoria della fonte file dork |
| `OSINT_INTERNETDB_MAX_IPS` / `OSINT_BUCKETS_MAX` / `OSINT_GHSECRETS_MAX_QUERIES` | 15 / 40 / 6 | limiti delle fonti InternetDB, storage cloud, segreti GitHub |
| `OSINT_SUBDOMAINS_DEPTH` / `_RECURSE_MAX` / `_CT_PAGES` | 2 / 10 / 3 | ricorsione dei sottodomini e pagine Cert Spotter |
| `OSINT_JOB_LANES` | 6 | corsie di fonti eseguite insieme in un job (1 = in sequenza) |
| `OSINT_FILES_DIR` / `OSINT_FILES_MAX_MB` / `OSINT_FILES_MAX_JOB_MB` | `files/` accanto al DB / 25 / 200 | cartella, limite per file e per job dei file scaricati |
| `HIBP_API_KEY` | - | alternativa alla chiave da Impostazioni |
| `OSINT_NER` / `OSINT_NER_MODEL` | 1 / `it_core_news_sm` | NER locale facoltativo: `0` lo disattiva; modello spaCy |
| `OSINT_SEARXNG_URL` / `OSINT_SEARXNG_DELAY` | in Docker `http://searxng:8080` / 3 | istanza SearXNG, pausa tra le query |
| `OSINT_SEARXNG_ENGINES` | `google cse,yahoo,bing,duckduckgo` | motori a monte interrogati da SearXNG |
| `SEARXNG_SECRET` | casuale a ogni avvio | `secret_key` del container SearXNG |
| `OSINT_DOCS_MAX` / `OSINT_DOCS_MAX_MB` | 15 / 10 | documenti scaricati per job, dimensione massima di ciascuno |
| `OSINT_DOCS_MAX_PAGES` / `OSINT_DOCS_DELAY` | 5 / 1 | pagine "download/press" visitate, pausa tra le richieste |
| `OSINT_DOCS_SEARCH` | 1 | 0 = non cercare documenti col motore dei dork (solo sito) |
| `OSINT_ARCHIVE_MAX_PAGES` / `OSINT_ARCHIVE_DELAY` | 5 / 1.5 | pagine archiviate lette, pausa tra le richieste agli archivi |
| `OSINT_ARCHIVE_SNAPSHOTS` | 3 | snapshot Wayback per pagina (anni diversi) |
| `OSINT_COMMONCRAWL_CRAWLS` | 2 | crawl di Common Crawl interrogati (i piu' recenti) |
| `OSINT_ARCHIVE_SUBDOMAINS` | 0 | 1 = cerca anche nei sottodomini (lento sui domini grandi) |
| `OSINT_DOCS_MAX_IMAGES` | 10 | immagini JPEG/TIFF lette per i metadati EXIF |
| `OSINT_TYPOSQUAT_MAX` / `OSINT_TYPOSQUAT_WORKERS` | 400 / 16 | varianti di dominio controllate, interrogazioni DNS in parallelo |
| `OSINT_SUBDOMAINS_RESOLVE` | 200 | sottodomini dai certificati verificati via DNS |
| `OSINT_RETENTION_DAYS` / `OSINT_RETENTION_KEEP_JOBS` | 90 / 0 | job terminati conservati per N giorni / solo gli ultimi N per profilo (0 = nessun limite; modificabili da Impostazioni) |
| `OSINT_AUDIT_DAYS` | 365 | righe del registro delle attivita' conservate |

## Mappatura ATT&CK e lato difensivo (per la presentazione)
| Passo | Tecnica | Rilevazione | Mitigazione |
|---|---|---|---|
| Dork LinkedIn/Xing, email pubbliche | T1593.001/.002, T1589.003 | quasi impossibile (motori di terze parti) | ridurre l'esposizione, awareness (M1017) |
| Sito aziendale | T1594 | log web: crawling rapido di /team, /contatti, sitemap | niente organigramma nominativo, alias per i contatti |
| GitHub | T1593.003 (code repositories) | - | email `noreply` nei commit, membership privata |
| DNS e sicurezza della posta | T1590.002 (DNS), T1596.001 | nessuna: DNS pubblico | DMARC p=reject, SPF -all, DKIM, MTA-STS; togliere i record TXT di verifica non piu' necessari |
| Tecnologie, sedi, numeri, EXIF | T1592.002 (software), T1591.001 (sedi), T1589 | log web | nascondere le versioni (Server, X-Powered-By), aggiornare le librerie, ripulire i metadati delle immagini |
| Domini simili (typosquatting) | T1583.001 (acquisto domini, lato attaccante) | monitoraggio dei nuovi domini registrati | registrare le varianti piu' pericolose, formazione sul controllo del mittente |
| Sottodomini dai certificati | T1596.003 (certificati digitali) | nessuna: log pubblici | togliere i nomi non usati, certificati jolly per i servizi interni, non esporre test e pannelli admin |
| Wayback Machine, Common Crawl | T1593.002, T1594 (copie d'archivio) | nessuna: non si contatta l'azienda | chiedere la rimozione delle pagine a Internet Archive, `robots.txt` per i crawl futuri, niente organigramma nominativo |
| Metadati dei documenti | T1593.002, T1589.003 | log web: download in serie di PDF/Office | ripulire i metadati prima di pubblicare (Office "Controlla documento", `exiftool -all=`, export PDF senza proprieta') |
| Probe SMTP | T1589.002 | burst di `RCPT TO` con mittente nullo, molti 550, `osint-check-*` | risposte uniformi (accept-all + bounce), rate limit su RCPT, tarpitting |

---
# Aggiornamento v6: motore SearXNG (dork senza chiavi)

Le API dei motori hanno piani gratuiti piccoli (SerpAPI) o richiedono una carta (Brave), e Google Programmable
Search non accetta piu' nuovi clienti. Per avere dork automatici **senza chiavi ne' account** l'app usa
[SearXNG](https://docs.searxng.org/), un metamotore open source che gira come container accanto all'app.

```
fonte dork -> engines.SearXng -> GET {url}/search?q=...&format=json -> SearXNG -> Google, DuckDuckGo, Bing...
```

- **Docker**: `docker compose up` avvia anche il servizio `searxng` (porta solo su `127.0.0.1:8888`); il servizio
  `web` riceve `OSINT_SEARXNG_URL=http://searxng:8080`, quindi SearXNG e' gia' configurato e, se non c'e' un motore
  API configurato o scelto, e' il motore predefinito.
- **Senza Docker**: avviare solo SearXNG (`docker compose up -d searxng`) e impostare `http://127.0.0.1:8888` in
  Impostazioni (oppure `OSINT_SEARXNG_URL` in `.env`). Il valore salvato da UI ha la precedenza sulla variabile.
- **Configurazione** (`searxng/settings.yml`, montato in sola lettura): parte dai default di SearXNG e abilita il
  formato `json` (senza, SearXNG risponde 403), disattiva il limiter (richiederebbe Valkey) e l'image proxy.
  La `secret_key` non e' nel repository: arriva da `SEARXNG_SECRET` (`.env`) o viene generata a ogni avvio
  dall'entrypoint in `docker-compose.yml`; all'app non serve stabile perche' usa solo l'API JSON.
- **Motori a monte espliciti** (`OSINT_SEARXNG_ENGINES`, parametro `engines` di SearXNG): l'app sa quali motori ha
  interrogato. Se **tutti** sono in `unresponsive_engines` (CAPTCHA, accesso negato, timeout) la fonte fallisce con
  un errore chiaro; se almeno uno ha risposto, 0 risultati e' una risposta valida (azienda senza profili indicizzati).
- **Errori chiari** anche per istanza non raggiungibile, JSON non abilitato (403) e limiter attivo (429).
- **Paginazione** (`OSINT_SEARXNG_PAGES`, default 3): ogni query legge piu' pagine, con la pausa
  `OSINT_SEARXNG_DELAY` tra una pagina e l'altra, e si ferma alla prima pagina senza URL nuovi. Un errore dopo
  la prima pagina non fa perdere i risultati gia' raccolti. La cache salva tutte le pagine della query insieme.
  Misura (query neutra `site:github.com osint`): 35 risultati unici con 1 pagina, 81 con 3.
- **Numero di query**: SearXNG non ha quota (`quota_free`), quindi la fonte dork usa tutte le 6 varianti
  (LinkedIn, Xing, ruoli in inglese e in italiano); con le API resta a 3 per non consumare il piano gratuito.
  `OSINT_DORK_MAX_QUERIES` vale per tutti i motori se impostata.
- **Perche' pochi risultati**: dipende dai motori a monte, non da un limite di SearXNG. Misura del 24/11:
  Yahoo 7 risultati per pagina (pagine successive ok), Bing 10 solo in pagina 1 e senza `site:`, Google CSE 20
  ma sospeso da SearXNG per 180 s quando Google rileva "unusual traffic" dalla rete, DuckDuckGo CAPTCHA.
  Piu' pagine e piu' query = piu' richieste dalla stessa rete = piu' blocchi: per questo pause e cache restano.

Prova sull'istanza (SearXNG 2026.11.23, rete di sviluppo, 24/11/2026), query `site:github.com searxng`:

| Motore | Esito | `site:` |
|---|---|---|
| `google cse` | ok | rispettato |
| `yahoo` | ok | rispettato |
| `bing` | ok | ignorato (risultati fuori tema, scartati dal parser dei dork) |
| `brave` | risultati senza URL | inutilizzabile |
| `google`, `qwant`, `duckduckgo` | accesso negato | - |

I blocchi dipendono dalla rete e cambiano nel tempo: va ripetuta dalla rete dell'ITS prima della demo
(pulsante "Testa" in Impostazioni). In SearXNG di default sono attivi solo `duckduckgo` e `google cse`:
`searxng/settings.yml` abilita anche `yahoo` e `bing`.

**Limiti** (da dire in presentazione): SearXNG non aggira i blocchi, interroga gli stessi motori che bloccano le
richieste automatiche. Con pochi job, pausa di `OSINT_SEARXNG_DELAY` secondi tra le query e la cache delle ricerche
funziona; con molte richieste ravvicinate Google e gli altri rispondono con CAPTCHA e i risultati calano.
Nessun aggiramento di CAPTCHA, ne' proxy a rotazione: e' una scelta del progetto (vedi CONTRIBUTING).

---
# Aggiornamento v7: metadati dei documenti pubblici

Brochure, bilanci, listini e moduli vengono pubblicati cosi' come escono dal PC di chi li ha scritti: nei
metadati restano l'autore e chi li ha modificati per ultimo. La fonte `documents` (`app/sources/documents.py`)
li legge **senza analizzare il contenuto** dei file.

```
home + sitemap + pagine "download/press/bilanci" (robots.txt)                                                                   > URL .pdf .docx .xlsx .pptx del dominio
ricerca "site:dominio filetype:pdf ..." sul motore dei dork     /
  -> download limitato (OSINT_DOCS_MAX file, OSINT_DOCS_MAX_MB ciascuno, mai salvati su disco)
  -> metadati: PDF /Author + XMP dc:creator (pypdf); Office docProps/core.xml dc:creator + cp:lastModifiedBy
  -> nomi di persona (names.looks_like_name) -> Person(source="documents", url=documento)
```

- **Formato** riconosciuto dai primi byte (`%PDF`, `PK`), non dall'estensione: una pagina HTML di errore o di
  login servita al posto del file viene scartata (anche dal `Content-Type`).
- **Nomi**: "ROSSI Mario" e "DE PECOL Maria" (cognome maiuscolo) e "Rossi, Mario" vengono riordinati; piu' autori
  separati da `;` `,` `/` "e" "and"; account tipo `mario.rossi` danno una persona a bassa confidenza (0.3),
  `mrossi` resta ambiguo e viene ignorato. Scartati valori generici (Administrator, Microsoft Office User,
  Ufficio Marketing...) e il nome dell'azienda. Email del dominio nel campo autore vengono collegate alla persona.
- **Confidenza**: 0.5 per un nome completo, +0.1 per ogni documento in piu' con lo stesso autore (max 0.8).
- **Sicurezza** (i file non sono fidati): dimensione massima sia da `Content-Length` sia durante il download;
  qualunque errore di pypdf = nessun metadato; per gli Office si legge solo `docProps/core.xml`, se la dimensione
  dichiarata e' sotto 512 KB (zip bomb), con regex e non con un parser XML.
- **Limiti**: i formati binari vecchi (`.doc`, `.xls`, `.ppt`) non sono supportati; i documenti su CDN di terzi
  (altro dominio) sono ignorati; molti siti ripuliscono i metadati, quindi spesso la fonte trova poco.
- **Lato difensivo** (slide): e' una delle esposizioni piu' facili da correggere, basta ripulire i metadati
  prima della pubblicazione. Riga aggiunta alla mappatura ATT&CK.

---
# Aggiornamento v8: Wayback Machine e Common Crawl

Due fonti **passive** (gruppo "Passive" nella scelta delle fonti) in `app/sources/archive.py`: si interrogano gli
archivi pubblici, mai il sito dell'azienda. Le pagine trovate passano dallo stesso estrattore della fonte
"sito aziendale" (`website.extract_people`).

| Fonte | Indice | Pagina | Cosa aggiunge |
|---|---|---|---|
| `wayback` | CDX `web.archive.org/cdx/search/cdx` | snapshot `web/{timestamp}id_/{url}` (HTML originale) | versioni **vecchie** delle pagine team: persone uscite dal sito |
| `commoncrawl` | `collinfo.json` + CDX degli ultimi crawl | record WARC con richiesta `Range` su `data.commoncrawl.org` | pagine recenti non collegate dalla home |

- **Scelta delle pagine**: parola chiave della fonte "sito aziendale" (team, chi-siamo, contatti, about...) nel
  **percorso**, non nei parametri (`?utm_source=team` non conta); una pagina per URL normalizzato (schema, porta,
  www, "/" finale); le piu' promettenti, al massimo `OSINT_ARCHIVE_MAX_PAGES`.
- **Wayback, anni diversi**: per ogni pagina uno snapshot per anno (`collapse=timestamp:4`), poi fino a
  `OSINT_ARCHIVE_SNAPSHOTS` distribuiti (il piu' recente, il piu' vecchio, in mezzo). La confidenza scala con
  l'eta' dello snapshot (x1 fino a 1 anno, x0.8 fino a 3, x0.6 oltre): una persona vista solo nel 2019 potrebbe
  non lavorare piu' li'. L'URL della persona e' lo snapshot (si apre nel browser per verificare).
- **Robustezza** (verificata sugli archivi veri): l'indice per dominio con tutti i sottodomini (`matchType=domain`)
  va in timeout sui domini grandi, quindi di default si usa il prefisso `dominio/*` (comprende www) e i
  sottodomini sono un'opzione (`OSINT_ARCHIVE_SUBDOMAINS=1`). Gli indici di Common Crawl rispondono spesso 502:
  un nuovo tentativo dopo una pausa x4, poi si passa al crawl successivo; errore solo se cadono tutti. Su 429 ci si
  ferma subito. Record WARC oltre 5 MB ignorati.
- **Tempi** (prova su un dominio grande, 3 pagine): Wayback circa 60 s (indice + anni + 3 snapshot per pagina con
  pausa 1.5 s), Common Crawl circa 70 s (gli indici sono lenti). Girano nel job in background.

---
# Aggiornamento v9: conservazione dei dati e registro delle attivita' (GDPR)

Lo strumento raccoglie dati personali (nomi, ruoli, email): vanno tenuti **solo per la durata dell'incarico**
(art. 5.1.e, limitazione della conservazione) e bisogna poter dimostrare cosa e' stato fatto (art. 5.2,
accountability).

**Soglie di cancellazione** (`app/retention.py`, sezione "Conservazione dei dati" in Impostazioni; 0 = nessun limite):

| Soglia | Default | Cosa cancella |
|---|---|---|
| `retention.job_days` | 90 giorni | job terminati, con persone, email e stato delle fonti (cascata) |
| `retention.keep_jobs` | 0 | per ogni profilo tiene solo gli ultimi N job |
| `retention.audit_days` | 365 giorni | righe del registro |
| cache delle ricerche | `OSINT_CACHE_HOURS` | risposte scadute dei motori (contengono nomi e snippet); con la cache disattivata, tutte |

- Quando: all'avvio, ogni ora (task in background nel `lifespan`) e alla fine di ogni job. I job in corso non
  vengono mai toccati. Pulsante "Applica ora" con anteprima di cosa verrebbe cancellato.
- Cancellazione effettiva: `PRAGMA secure_delete = ON` sovrascrive i dati cancellati nel file SQLite e
  `wal_checkpoint(TRUNCATE)` svuota il WAL, cosi' le pagine con i dati non restano nel file `-wal`.
- Cancellazioni manuali: singolo job, "dati raccolti" di un profilo (il profilo resta), profilo intero.

**Registro delle attivita'** (`app/audit.py`, tabella `audit_log`, pagina `/audit`, filtro per profilo):
profilo creato o con autorizzazione modificata, job avviato (fonti e riferimento all'autorizzazione), job
terminato, email generate, verifica SMTP, esportazioni (portano i dati fuori dallo strumento), cancellazioni,
pulizie, soglie modificate. **Mai dati delle persone trovate**: solo azioni, dominio del profilo, fonti e conteggi,
cosi' il registro puo' durare piu' dei dati (e resta anche quando il profilo viene eliminato).

---
# Aggiornamento v10: informazioni sull'organizzazione e fonte DNS/posta

Oltre alle persone, le fonti possono restituire **informazioni sull'organizzazione** (`Finding` in
`sources/base.py`): tipo, titolo, dettaglio, gravita' (`high` / `medium` / `low` / `info`, cioe' quanto aiuta un
attaccante), URL e valori grezzi. Una fonte le aggiunge con `target.add_finding(...)`, come fa gia' con
`target.progress(...)`. Il job le salva in `job_findings` (cancellate a cascata con il job, quindi anche dalla
retention), la pagina del job le mostra ordinate per gravita' e l'export JSON le include (`findings`).

**Fonte `dns_mail`** (gruppo "Passive": solo DNS pubblico, nessuna richiesta ai server web):

| Controllo | Gravita' | Perche' conta |
|---|---|---|
| MX -> fornitore della posta (Microsoft 365, Google, Proofpoint...) | info | quali finte pagine di accesso sarebbero credibili |
| SPF: assente / +all -> alta; piu' record, ?all, senza all -> media; ~all -> bassa; -all -> ok | | chi puo' inviare email a nome del dominio |
| DMARC: assente -> alta; p=none -> media; quarantine o sp=none -> bassa; reject -> ok | | spoofing del mittente visibile all'utente |
| DKIM sui selettori comuni (record jolly e chiavi revocate `p=` vuote riconosciuti) | info | firma verificabile delle email |
| MTA-STS / TLS-RPT | bassa se assenti | declassamento a connessioni senza TLS |
| TXT di verifica e include SPF -> servizi usati (Atlassian, DocuSign, Salesforce...) | bassa | pretesti credibili per il phishing |
| NS -> chi ospita il DNS | info | |

Prova su domini reali neutri: example.com ha un record jolly `*._domainkey` con chiave revocata (senza
riconoscerlo, tutti i 23 selettori risultavano "presenti"); github.com usa Microsoft 365 e 13 servizi cloud
dichiarati nei TXT. Ogni controllo risponde in 1-2 s.

---
# Aggiornamento v11: domini simili e sottodomini

**`typosquat`** (`sources/typosquat.py`, passiva): genera **in locale** le varianti del dominio registrabile
(lettera mancante, ripetuta, scambiata, tasto vicino, tasto in piu', omoglifi ASCII come 0/o, rn/m, vv/w,
trattino, altri TLD, parole aggiunte come `-login`) e le verifica via DNS: prima NS (NXDOMAIN = non registrato,
una sola interrogazione), poi A e MX solo per le registrate.

| Variante registrata | Gravita' |
|---|---|
| stessi MX o NS dell'azienda | info (probabile registrazione difensiva) |
| MX veri (non nulli, non di parcheggio) | alta: puo' ricevere e inviare email |
| MX di parcheggio/inoltro del registrar (above.com, registrar-servers.com...) | media: raccoglie email inviate per errore, in vendita |
| solo sito (A) | media |
| solo registrato (NS) | bassa |

Prova su python.org (100 varianti in 3 s): `pyth0n.org` (zero al posto della o) ha server di posta attivi.
La prova reale ha fatto emergere MX non validi (`~.`) e MX nulli (RFC 7505) da non contare come posta, e
molti domini parcheggiati con inoltro email: prima del filtro le gravita' alte erano 29, dopo 16.

**`subdomains`** (`sources/subdomains.py`, passiva): nomi nei log Certificate Transparency via crt.sh (gratis,
senza chiave; un nuovo tentativo su errore, timeout 60 s), verificati via DNS (A/AAAA/CNAME). Sono mostrati solo
i sensibili (VPN, webmail, SSO, admin, phpmyadmin, jenkins, kibana, dev/test/staging, backup, database...) con
gravita' se rispondono ancora, piu' un riepilogo con l'elenco completo nei dati dell'export. Le email del dominio
presenti nei certificati diventano persone solo se il nome e' ricavabile (`mario.rossi@`). Prova su python.org:
73 sottodomini, 53 attivi, 34 s.

---
# Aggiornamento v12: tecnologie, sedi, numeri aziendali, metadati delle immagini

Nessuna fonte nuova: le fonti attive che gia' scaricano pagine del sito ne ricavano di piu' (`app/sitefacts.py`,
funzioni pure su HTML e intestazioni).

- **`website`, tecnologie** (dalla home e dalle intestazioni HTTP): CMS (WordPress, Joomla, Drupal, Shopify,
  Wix...), librerie (jQuery, Bootstrap), servizi (Tag Manager, Analytics, HubSpot, cookie banner), server
  (Server, X-Powered-By). Gravita': versione **fuori supporto** -> media (PHP < 8.2, IIS < 10, Apache 2.2,
  jQuery < 3.5.0 con CVE-2020-11022/11023; tabella `UNSUPPORTED` da aggiornare nel tempo); versione **esposta**
  nelle intestazioni -> bassa. Prova reale: python.org carica jQuery 1.8.2.
- **`website`, sedi**: indirizzi schema.org `PostalAddress` (JSON-LD e microdata).
- **`website`, numeri aziendali**: link `tel:`, fissi italiani e numeri verdi nel testo. **I cellulari sono
  esclusi apposta** (sulle pagine team sono spesso numeri personali); esclusi anche partita IVA, codice fiscale e
  REA, che hanno la stessa forma di un fisso (falso positivo trovato dai test). Massimo 10 numeri.
- **`documents`, EXIF delle immagini** JPEG/TIFF del sito (al massimo `OSINT_DOCS_MAX_IMAGES`): autore e copyright
  (anche XPAuthor di Windows), software. Gli autori delle foto sono **informazioni, non persone** (spesso fotografi
  esterni o agenzie). Delle coordinate GPS si registra **solo la presenza**, mai i valori: potrebbero indicare dove
  vive un dipendente. Pillow apre l'immagine in modo pigro, senza decodificare i pixel.

---
# Aggiornamento v13: ruoli, varianti dei nomi, formati email, convenzione degli username

Analisi **locali** sui dati gia' raccolti (nessuna richiesta in piu'):

- **Ruoli** (`app/roles.py`): area (Direzione, IT e sicurezza, Finanza e amministrazione, Risorse umane, Legale,
  Commerciale, Operations, Altro) e livello (Vertice, Direttore, Responsabile, Staff) da parole chiave italiane e
  inglesi; salvati per persona (`job_people.department`, `seniority`) e mostrati nella tabella. A fine job un
  riepilogo per area: gravita' media se direzione o finanza hanno ruoli pubblici (bersagli tipici di BEC e
  "truffa del CEO"), con le contromisure.
- **Formati email**: oltre ai 7 iniziali `f.last`, `first.l`, `lastf`, `firstlast`, `lastfirst`, `first-last`, in
  coda all'elenco cosi' la deduzione a parita' di conferme non cambia.
- **Varianti del nome** (casella "Anche varianti del nome" nella generazione delle email): le fonti dividono
  "Maria Luisa Rossi" in nome "Maria" e cognome "Luisa Rossi", quindi si provano anche nome composto, solo
  l'ultimo o solo il primo cognome, cognome senza particella (`De Pecol` -> `pecol`) e pochi diminutivi comuni.
  Ogni email salva come formato anche il motivo della variante.
- **Convenzione degli username**: la fonte documenti raccoglie i valori dei campi autore che sembrano account
  (`mrossi`, `rossi.m`) invece di scartarli; a fine job vengono confrontati con le persone trovate: un account
  conta solo se corrisponde a una sola persona, vince lo schema con piu' conferme (es. `flast`), mostrato come
  "Convenzione degli account".

---
# Aggiornamento v14: NER locale e report di esposizione

## NER locale facoltativo (`app/ner.py`)
Le regole di `names.py` riconoscono i nomi isolati (riga a se', titoli, link `mailto`); un modello NER trova anche
quelli dentro frasi libere ("il nostro CTO Mario Rossi guida..."). Usa spaCy **in locale**: nessun testo lascia il PC.
- Non e' nelle dipendenze base (CI e immagine Docker restano leggere): `pip install -r requirements-ner.txt` e poi
  `python -m spacy download it_core_news_sm` (o `_lg`, piu' preciso).
- Se spaCy o il modello mancano, `persons()` restituisce `[]` e l'app funziona come prima. Lo stato e' mostrato in
  Impostazioni. I test lo disattivano (`OSINT_NER=0` in `conftest.py`) per non dipendere dall'installazione.
- Il sito aziendale (`sources/website.py`) lo usa sul testo delle pagine team, in aggiunta alle regole.

## Report di esposizione (`app/report.py`, `templates/report.html`)
Pagina stampabile (pulsante "Stampa / salva in PDF" del browser) pensata per chi ha commissionato l'analisi, lato
difensivo.
- **Rotte**: `/companies/{id}/report` (tutti i job terminati del profilo) e `/jobs/{id}/report` (un solo job, anche
  se non ancora terminato). Link dalle pagine profilo e job.
- **Nessuna richiesta esterna**: si costruisce dai dati gia' salvati (`job_people`, `job_findings`, `emails`).
- **Contenuto**: livello di esposizione complessivo, contatori, problemi principali (gravita' alta/media, max 10),
  contromisure, persone aggregate, tabelle per area (posta e spoofing, domini simili, superficie esposta, servizi
  cloud, persone e account, sedi/numeri/metadati).
- **Livello di esposizione** = gravita' peggiore tra le informazioni (alta -> Alto, media -> Medio, altrimenti
  Basso). Se ci sono persone con ruoli di direzione o finanza pubblici, il livello non scende sotto Medio (rischio
  BEC / truffa del CEO). Indica quanto un'informazione facilita un attacco, non una vulnerabilita' sfruttata.
- **Dati aggregati**: per ogni (tipo, titolo) conta l'informazione del job piu' recente; una persona vale una volta
  sola anche se compare in piu' job (chiave: nome normalizzato).
- **Contromisure**: tabella `RECOMMENDATIONS` per tipo di informazione, nell'ordine fisso della tabella e senza
  duplicati; compaiono solo per i tipi con gravita' almeno bassa. In piu': pulizia metadati se la fonte documenti ha
  trovato persone, formazione anti-phishing se ci sono persone esposte, risposte SMTP uniformi se il probe ha
  confermato indirizzi.
- **Minimizzazione dei dati (GDPR)**: di default **nessun nome ne' email** nel report, solo conteggi per area e per
  fonte. L'elenco nominativo e' un'appendice solo con `?nomi=1` (link "Includi l'elenco nominativo").
- **Registro delle attivita'**: ogni generazione e' registrata come `export` ("report (...)", con la dicitura "con
  elenco nominativo" se richiesto); il registro non contiene mai nomi o email.
- **Sicurezza**: i testi delle informazioni (arrivano da fonti esterne) sono sempre escapati da Jinja.
- Test: `tests/test_report.py` (aggregazione, livello, contromisure, minimizzazione, escape, registro, assenza di rete).

Per aggiungere una contromisura: voce in `RECOMMENDATIONS` e, se e' un nuovo tipo, la sua sezione in `SECTIONS`.


---
# Aggiornamento v15: nuove fonti, confidenza calibrata, eliminazione multipla

## Nuove fonti
Tutte restituiscono informazioni (`Finding`), non persone, e non salvano dati personali.

| Fonte | Gruppo | Cosa fa | Note |
|---|---|---|---|
| `filedorks` | passiva | dork `site:dominio ext:sql / env / bak...`, `intitle:"index of"`, log, documenti "riservati", paste, documenti dell'azienda su altri siti | Nessun file scaricato; gravita' dalla classificazione dell'URL, non dalla query; dagli URL si tolgono query string e frammento. `OSINT_FILEDORKS_MAX_QUERIES`, `OSINT_FILEDORKS_PER_CATEGORY` |
| `internetdb` | passiva | porte e CVE potenziali degli IP (dominio, www, MX, nomi comuni) da Shodan InternetDB | Senza chiave, uso non commerciale. Solo IP pubblici. `OSINT_INTERNETDB_MAX_IPS` |
| `rdap` | passiva | registrar, date, scadenza, blocco di trasferimento; rete e blocco IP dell'hosting | `rdap.org` inoltra al registro giusto. Il titolare non viene letto |
| `webhygiene` | attiva | HSTS, CSP, X-Content-Type-Options, Referrer-Policy, anti-clickjacking, flag dei cookie, redirect HTTP->HTTPS, `security.txt` | 3 richieste GET come un browser |
| `github_secrets` | passiva | ricerca di codice GitHub: `".dominio" filename:.env`, `.pem`, `credentials`... | Serve il token GitHub. Non legge i file; la gravita' scende di un livello per repository di terzi. `OSINT_GHSECRETS_MAX_QUERIES` |
| `buckets` | attiva | bucket S3 / Google Cloud Storage e account Azure Blob con nomi `acme`, `acme-backup`, `acme-dev`... | Contatta i provider, che registrano le richieste. Solo codice HTTP, nessun oggetto scaricato. `OSINT_BUCKETS_MAX` |
| `hibp` | passiva | indirizzi del dominio presenti in violazioni note | Chiave HIBP con ricerca per dominio e dominio **verificato** nel pannello HIBP; si salvano solo i numeri |

Nel report: nuove sezioni (file esposti, servizi esposti, storage cloud, violazioni, dominio e rete, sicurezza
del sito) e le relative contromisure. `github_secrets` e `hibp` richiedono la chiave: senza, restano non
selezionabili e fuori dal preset "Senza chiavi".

## Confidenza delle persone (`app/scoring.py`)
Problema: i punteggi grezzi delle fonti erano numeri scelti a mano (un profilo LinkedIn indicizzato valeva 0.4 o
0.6) e il noisy-or contava come conferme indipendenti fonti che leggono lo stesso contenuto.
- **Cosa misura**: la probabilita' che la persona esista e sia (o sia stata) collegata all'azienda, non che oggi
  ci lavori.
- **Calibrazione per tipo di prova**: tabella `CALIBRATION` (es. profilo con l'azienda nel titolo 0.80, solo
  nell'anteprima 0.62; nome e ruolo nella pagina team 0.88; nome dedotto da un'email 0.40), ognuna col motivo.
- **Famiglie indipendenti**: sito aziendale + Wayback + Common Crawl contano una volta (la prova migliore);
  dork + email pubbliche passano dallo stesso motore. Tra famiglie diverse: noisy-or.
- **Tetto 0.97**, livello alta (>= 80%) / media (>= 55%) / bassa; la tabella mostra livello, percentuale e
  "perche'" (motivi salvati in `job_people.reasons`).
- I punteggi grezzi nelle fonti non cambiano: la calibrazione e' tutta in un posto, da rivedere quando si
  hanno dati reali (la tabella e' una stima ragionata, non una misura statistica).

## Eliminazione di job e profili
- Dashboard: caselle di selezione + "Elimina i N selezionati" (con "Seleziona tutti"); stesso schema nello
  storico job del profilo. Restano le eliminazioni singole.
- I job **in corso o bloccati** non si eliminano di default (messaggio con il numero dei saltati); con la casella
  "anche in corso" vengono annullati e poi eliminati (`retention.delete_job(force=True)`,
  `retention.delete_company(force=True)`). Cosi' un job rimasto bloccato non impedisce piu' di fare ordine.
- Ogni eliminazione resta nel registro delle attivita' e svuota i dati con `secure_delete`.

## Sottodomini: piu' fonti e ricorsione (aggiornamento v15)
La fonte `subdomains` non dipende piu' da crt.sh soltanto:
- **Fonti**: crt.sh e Cert Spotter (log dei certificati, `include_subdomains` a qualsiasi profondita') e
  HackerTarget (DNS passivo, `hostsearch`; il piano gratuito ha 50 richieste al giorno per IP, quindi solo sul
  dominio principale). L'errore di una fonte non ferma le altre e compare nel riepilogo ("Fonti non
  disponibili"); la fonte fallisce solo se non risponde nessuna. Esito per fonte in `by_source` (export JSON).
- **Ricorsione**: ogni sottodominio **attivo** (prima i sensibili, mai `www.`) e' interrogato come radice
  (`%.vpn.acme.it`) con crt.sh e Cert Spotter, per far emergere i livelli piu' profondi e superare i tetti di
  risultati delle fonti. Una radice che non risolve nel DNS non viene interrogata. Si ferma dopo 3 interrogazioni
  consecutive senza risposta da nessuna fonte, e rispetta l'annullamento del job.
- **Limiti**: `OSINT_SUBDOMAINS_DEPTH` (livelli, default 2, 0 = spenta), `OSINT_SUBDOMAINS_RECURSE_MAX`
  (interrogazioni, default 10, con 1 s di pausa), `OSINT_SUBDOMAINS_CT_PAGES` (pagine Cert Spotter, default 3).
- **Non incluso**: brute force con wordlist (attivo, con rilevamento dei wildcard DNS) e seguire le catene CNAME.
- Test: `tests/test_typosquat_subdomains.py`, con risposte simulate. Cert Spotter senza chiave ha limiti non
  documentati nelle fonti consultate: da provare dal vivo.

## Ricerca tra le persone trovate (aggiornamento v16)
Barra di ricerca sopra la tabella dei dipendenti della pagina del job (`app/static/app.js`, `templates/job.html`).
- Filtra mentre si scrive, **anche durante lo scan**: il campo sta fuori dal contenitore che il server sostituisce a
  ogni evento e il filtro si riapplica a ogni aggiornamento, quindi il testo cercato non si perde.
- Cerca in nome, ruolo, area, fonti ed email; piu' parole = devono esserci tutte; maiuscole e accenti ignorati
  ("nicolo" trova "Nicolo'"); `Esc` svuota. Mostra "N di M persone".
- "Seleziona tutti" agisce solo sulle righe visibili; le caselle gia' spuntate e poi nascoste dal filtro restano
  selezionate per la generazione delle email (il contatore lo ricorda).
- Solo lato browser: nessuna richiesta in piu'. Cache dei file statici rinnovata (`osint-static-v4`).
- Test: `tests/test_people_search.py` (la logica JS gira con Node, se installato, altrimenti viene saltata).

## Job in corsie parallele (aggiornamento v17)
Prima le fonti di un job giravano una dopo l'altra: il tempo era la somma dei tempi. Ora girano in **corsie**
parallele (`jobs.lane_plan`, mappa `sourcesets.LANES`).
- **Corsia = risorsa condivisa.** Le fonti che colpiscono lo stesso servizio stanno nella stessa corsia, in
  sequenza, per non martellarlo e non scatenare rate limit o CAPTCHA: `search` (dorks, public_emails, filedorks:
  stesso motore di ricerca), `site` (website, webhygiene, documents: sito dell'azienda), `dns` (dns_mail, rdap,
  typosquat, subdomains, internetdb), `github`, `archive` (Wayback, Common Crawl), `saas` (Hunter, HIBP), `cloud`
  (buckets). Le fonti non elencate (demo, fonti di prova) stanno insieme in `other`.
- Il job dura circa quanto la corsia piu' lenta, non la somma. Non ho misurato i tempi reali sulle fonti vere.
- **`OSINT_JOB_LANES`**: corsie eseguibili insieme (default 6); `1` = tutto in sequenza nell'ordine scelto
  dall'utente (comportamento precedente).
- **Risultati deterministici**: le persone si uniscono nell'ordine delle fonti del job, non in quello di
  completamento (chi e' il record principale di una persona fusa non dipende da chi finisce prima); gli errori
  sono elencati nello stesso ordine; il suggerimento di formato email viene dalla prima fonte che ne ha uno.
- **Scritture in DB**: salvataggio delle persone e deduplicazione sotto un blocco unico; l'avanzamento di ogni
  fonte scrive per conto suo (SQLite in WAL con `busy_timeout`).
- **Annullamento**: ferma tutte le corsie (le fonti in coda diventano "saltata"); un job eliminato mentre gira
  fa uscire le corsie senza errori.
- Una fonte nuova va aggiunta a `sourcesets.LANES` (un test lo verifica), altrimenti finisce in `other`.
- La pagina del job mostra gia' piu' fonti "in corso" insieme (tabella per fonte, aggiornata in tempo reale).

---
# Aggiornamento v18: scarico e anteprima dei file trovati

Le ricerche (file dork, documenti, segreti GitHub) registrano gli **indirizzi** dei file in `job_files`; il
contenuto non si scarica mai da solo. Nella pagina del job la sezione "File trovati" permette, **file per file o
a gruppi di 20**, di scaricare, vedere e salvare (`app/files.py`).

## Sicurezza dello scarico
- Solo http/https, senza credenziali nell'URL. L'indirizzo deve risolvere **solo a IP pubblici** (niente
  loopback, rete locale, metadati cloud: protezione SSRF); ogni reindirizzamento (max 3) viene ricontrollato.
  Limite noto: DNS rebinding tra controllo e connessione (rischio accettato: scarico manuale e locale).
- Limiti: `OSINT_FILES_MAX_MB` per file (default 25), `OSINT_FILES_MAX_JOB_MB` per job (default 200); il
  Content-Length non basta, si conta anche durante il flusso. Un fallimento si puo' ritentare.
- Su disco in `OSINT_FILES_DIR` (default `files/` accanto al DB), percorso `job<id>/<id>.bin` ricavato **solo da
  id numerici**: il nome remoto non tocca mai il percorso. SHA-256 calcolato. Il file non viene mai aperto ne'
  eseguito dall'app.
- Il tipo si riconosce dai **primi byte**, non dal nome ne' dal Content-Type del server.
- Ogni scarico e' una richiesta al server del file (visibile nei suoi log): per questo avviene solo su richiesta e
  la pagina lo ricorda. Il registro delle attivita' annota `file_fetched` (host, dimensione, tipo, inizio dello
  SHA-256, mai l'URL completo ne' il contenuto), `file_saved` e `file_deleted`.

## Anteprima sicura (`/files/{id}`)
Il contenuto e' sempre mostrato come **testo escapato** dalla nostra pagina, mai interpretato: testo e codice
(100.000 caratteri), PDF (testo e metadati, 10 pagine), DOCX/XLSX/PPTX (testo estratto, con limiti contro le zip
bomb), archivi zip (solo l'elenco, **mai estratti**), altro e file eseguibili (dump esadecimale con avviso). Le
immagini riconosciute dal contenuto (PNG, JPEG, GIF, WebP) passano da `/files/{id}/raw` con `nosniff` e
`Content-Security-Policy: sandbox`; **HTML e SVG non vengono mai interpretati**. "Salva sul PC" e' sempre un
download generico (`application/octet-stream`, attachment).

## Conservazione
I file scaricati contengono dati personali o credenziali: vengono **sovrascritti e rimossi** insieme al job o al
profilo (eliminazione manuale, "elimina i dati", pulizia automatica per soglie) e a mano con "Elimina copia". Il JSON
di export elenca i file (indirizzo, stato, SHA-256) ma mai il contenuto.
Per registrare file da una fonte nuova: `target.add_file(url, titolo, categoria, gravita')`.
Test: `tests/test_files.py`.


---
# Precisione e accuratezza dei risultati

Misurate su un job reale (dominio .it, 14 fonti) e corrette alla causa:

| Problema osservato | Correzione |
|---|---|
| Dork: studenti ed ex studenti contati come dipendenti ("Student at", "Formato presso", azienda solo in *Education*) | `dorks.evaluate` legge i campi dell'anteprima LinkedIn (Experience / Education / Location) e il titolo: studenti ed ex allievi scartati, con un riepilogo "profili scartati"; docenti, tutor e coordinatori dell'azienda restano |
| Dork: confidenza alta per chi oggi lavora altrove o all'estero | indizi contrari (altro datore di lavoro nel titolo, ex/former, localita' o sottodominio LinkedIn di un altro paese) abbassano la confidenza: 0.6/0.4 -> 0.27/0.22 -> 0.15/0.12 prima della calibrazione, con il motivo visibile |
| Nome dell'azienda con parole in piu' ("ITS Academy Angelo Rizzoli") non riconosciuto | `mentions`: basta che compaiano tutte le parole del nome |
| Nomi di corsi e professioni presi per persone ("Sviluppo Software", "Growth Hacker") | per le regole sul testo libero (nome + ruolo, nome da email, NER) il nome deve iniziare con un nome di battesimo noto (`app/data/given_names.txt`); dati strutturati e mailto restano |
| Spam nei commenti delle pagine archiviate ("Junk Car Removal ...") | sezioni commenti rimosse; pagine allegato/feed/tag/categoria WordPress ignorate |
| "soci" trovato in "social-media-manager"; testimonianze "dicono di noi" come pagine team | parole chiave confrontate come parole intere; "dicono" tolta |
| Nome non plausibile con confidenza alta | in `scoring.score` un nome di battesimo non riconosciuto moltiplica la confidenza per 0.7, con il motivo |
| "WordPress 3.7.1" (era la versione di jQuery), "Site" (troncato), Cloudflare due volte | versione di WordPress solo dal meta generator, tutti i meta generator letti per intero, tecnologie senza doppioni maiuscole/minuscole |
| Stesso telefono due volte (0039... e 02 ...) | prefisso 00 normalizzato, preferita la forma con gli spazi |
| Typosquatting "alta - phishing" su varianti registrate insieme presso lo stesso provider con la posta predefinita | stessi name server su piu' varianti -> probabile registrazione difensiva in blocco (bassa); MX `mx.<variante>` -> posta predefinita del provider (media); alta solo con un servizio di posta dedicato |
| InternetDB: "13 porte esposte" e CVE su IP di Cloudflare e dei server di posta Google | infrastruttura condivisa riconosciuta (porte tipiche di Cloudflare, nomi Google/Microsoft, tag cdn) e riassunta in una riga, senza porte ne' CVE attribuite all'azienda |

Effetto sul job di prova: persone dai dork 116 -> 45 (69 studenti ed ex studenti scartati); persone da sito,
Wayback e Common Crawl 8 -> 0 (erano tutte titoli di corsi, una studentessa e spam); tre domini simili da "alta"
a "bassa (registrazione in blocco)"; nessuna porta o CVE di Cloudflare attribuita all'azienda.
