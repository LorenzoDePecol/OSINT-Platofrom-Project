# Roadmap e suddivisione del lavoro

Ogni voce diventa una issue GitHub. Le voci marcate **[parallelo]** non si toccano a vicenda e possono andare a persone diverse.

## Fatto
- [x] Scheletro FastAPI + UI HTMX/Alpine, installabile come PWA
- [x] Generazione email (7 formati, normalizzazione) + test
- [x] Validazione sintassi e MX
- [x] Fonte `demo` (dati fittizi)
- [x] Docker Compose, CI, guida contributori

## Da fare
| # | Task | Area / file | Note |
|---|---|---|---|
| 1 | Fonte **dork** su motori di ricerca (LinkedIn indicizzato, Xing) + parser "Nome Cognome - Ruolo - Azienda" | `app/sources/dorks.py` | **[parallelo]** rate limit, cache, opzione API SerpAPI/Bing |
| 2 | Fonte **sito aziendale** (pagine team/contatti, robots.txt) | `app/sources/website.py` | **[parallelo]** |
| 3 | Fonte **GitHub** (membri org, autori commit) | `app/sources/github.py` | **[parallelo]** token in `.env` |
| 4 | Fonte **email pubbliche + inferenza formato** | `app/sources/public_emails.py`, `app/emailgen.py` | dedurre il pattern dominante |
| 5 | **Deduplica** tra fonti + punteggio confidenza | `app/dedupe.py` | dipende da almeno 2 fonti |
| 6 | **Probe SMTP** + rilevamento catch-all | `app/validator.py` | verificare che la porta 25 sia raggiungibile dalla rete |
| 7 | **Job asincroni** + progresso (SSE) nella UI | `app/main.py`, template | evita timeout con fonti lente |
| 8 | **Export** CSV/JSON dalla UI | `app/export.py` | |
| 9 | Persistenza SQLite (storico ricerche) | `app/db.py` | |
| 10 | Vendorizzare htmx/alpine per demo offline | `app/static/` | |
| 11 | Pagina impostazioni (chiavi API) | UI | |
| 12 | Slide e script della demo, scenario con azienda fittizia | `docs/` | |
