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
Con la fonte `demo` e un dominio fittizio si prova tutto il flusso senza toccare servizi esterni.

## Stato
Scheletro funzionante: wizard web, fonte demo, generazione email, controllo sintassi/MX.
Le fonti reali e il probe SMTP sono in [docs/ROADMAP.md](docs/ROADMAP.md).

## Documentazione
- [docs/DESIGN.md](docs/DESIGN.md): scelte tecniche, fonti, architettura, PWA vs Docker
- [docs/ROADMAP.md](docs/ROADMAP.md): task e suddivisione del lavoro
- [CONTRIBUTING.md](CONTRIBUTING.md): flusso di lavoro, commit, come aggiungere una fonte

## Struttura
```
app/            backend FastAPI, template HTMX, static (PWA)
app/sources/    una fonte = un file (interfaccia in base.py)
tests/          pytest, senza accesso alla rete
docs/           design e roadmap
```

## Team
<!-- aggiungere nome e GitHub di ciascun membro -->
| Nome | GitHub |
|---|---|
| | |
