# OSINT Platform Project

Progetto didattico: piattaforma web locale che, partendo da un'azienda,
1. raccoglie i nomi dei dipendenti da fonti pubbliche (LinkedIn indicizzato dai motori di ricerca, Google dorks, sito aziendale, GitHub, ...),
2. genera le email candidate secondo i formati aziendali piu' comuni,
3. valuta quali sono plausibilmente valide (sintassi, MX, probe SMTP con rilevamento catch-all).

> **Uso consentito**: solo su aziende per cui si ha autorizzazione scritta, oppure su
> aziende proprie/fittizie a scopo didattico. Nessun uso per phishing, spam o
> password spraying non autorizzato. Vedi la sezione etica in [CONTRIBUTING.md](CONTRIBUTING.md).

## Avvio rapido

**Con Docker** (consigliato per la demo):
```bash
docker compose up --build
```
**Senza Docker:**
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload
```
Poi aprire http://localhost:8000. La UI e' installabile come PWA dal browser.
Con Docker parte anche **SearXNG** (motore per i dork senza chiavi API, gia' configurato); senza Docker si avvia
da solo con `docker compose up -d searxng` e si imposta `http://127.0.0.1:8888` in Impostazioni.
Con la fonte `demo` e un dominio fittizio si prova tutto il flusso senza toccare servizi esterni.

## Stato
Roadmap completata (vedi [docs/ROADMAP.md](docs/ROADMAP.md)):
- **profili azienda** con autorizzazione obbligatoria, org GitHub, formato email manuale o dedotto;
- **fonti**: demo, dork LinkedIn/Xing (SearXNG self-hosted senza chiavi, SerpAPI, Brave, Google CSE, DuckDuckGo,
  con cache), sito aziendale,
  GitHub, email pubbliche, Hunter.io, **metadati dei documenti** (autori di PDF e file Office),
  **Wayback Machine** e **Common Crawl** (pagine team archiviate);
- **informazioni sull'organizzazione** oltre alle persone, con gravita': **DNS e sicurezza della posta**
  (SPF, DMARC, DKIM, MTA-STS, fornitore della posta, servizi cloud dai record TXT), **domini simili registrati**
  (typosquatting), **sottodomini** dai certificati pubblici, **tecnologie e versioni** del sito, sedi e numeri
  aziendali, **metadati EXIF** delle immagini;
- **job** in background con progresso in tempo reale (SSE) e annullamento immediato;
- **analisi locali**: area e livello dei ruoli, convenzione degli username, varianti dei nomi e 13 formati email;
- **deduplica** tra fonti con punteggio di confidenza e **inferenza del formato** email;
- **email** salvate con conferma/scarto, verifica sintassi, MX e **probe SMTP** (catch-all incluso, opt-in);
- **conservazione dei dati** (GDPR): soglie di cancellazione automatica, cancellazioni manuali e registro
  delle attivita' senza dati personali;
- **export** CSV/JSON; UI utilizzabile offline (librerie vendorizzate).

Demo guidata e slide: [docs/DEMO.md](docs/DEMO.md), [docs/SLIDES.md](docs/SLIDES.md).

## Documentazione
- [docs/DESIGN.md](docs/DESIGN.md): scelte tecniche, fonti, architettura, PWA vs Docker
- [docs/ROADMAP.md](docs/ROADMAP.md): task e suddivisione del lavoro
- [docs/DEMO.md](docs/DEMO.md): script della demo con azienda fittizia
- [docs/SLIDES.md](docs/SLIDES.md): slide (Marp)
- [CONTRIBUTING.md](CONTRIBUTING.md): flusso di lavoro, commit, come aggiungere una fonte

## Struttura
```
app/            backend FastAPI, template HTMX, static (PWA)
app/sources/    una fonte = un file (interfaccia in base.py)
app/static/vendor/  htmx e alpine in locale (UI offline)
tests/          pytest, senza accesso alla rete
docs/           design e roadmap
```

## Team
<!-- aggiungere nome e GitHub di ciascun membro -->
| Nome | GitHub |
|---|---|
| | |
