# Guida per i collaboratori

Progetto portato avanti da piu' studenti. Regole minime per non pestarci i piedi.

## Setup locale
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload        # http://localhost:8000
pytest && ruff check .               # test e lint, da lanciare prima di ogni push
```
Oppure con Docker: `docker compose up --build`.

## Flusso di lavoro
1. **`main` e' protetta dal buon senso**: niente push diretti (dopo il commit iniziale). Si lavora su branch e si apre una Pull Request.
2. Una issue = un branch = una PR. Prima di iniziare, **assegnatevi la issue** cosi' non si duplica il lavoro.
3. Nome branch: `tipo/breve-descrizione`, es. `feat/source-github`, `fix/email-accenti`, `docs/readme`.
4. PR piccole e focalizzate; almeno **1 review** di un altro membro prima del merge. Il merge lo fa l'autore (squash).
5. Aggiornate il branch con `git pull --rebase origin main` prima di aprire la PR.

## Commit
Formato [Conventional Commits](https://www.conventionalcommits.org/), in italiano o inglese ma coerente nella PR:
```
feat(sources): aggiunge fonte GitHub
fix(emailgen): gestisce apostrofi nei cognomi
docs: aggiorna guida setup
test: copre il rilevamento catch-all
```
Tipi: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`.
Un commit = una modifica logica. Se lavorate in coppia, aggiungete `Co-authored-by: Nome <email>` nel messaggio.

## Aggiungere una nuova fonte (il lavoro piu' parallelizzabile)
1. Creare `app/sources/<nome>.py` con una classe che espone `name`, `label` e `search(target) -> list[Person]` (vedi `app/sources/base.py` e `demo.py`).
2. Registrarla in `app/sources/__init__.py`.
3. Usare `app/sources/http.py` (o `engines.get_json` se la chiave va nell'URL): errori senza URL e senza chiavi,
   sollevati come `SourceError`.
4. Tra una richiesta e l'altra chiamare `target.check_cancel()` (annullamento) e, se utile,
   `target.progress("pagina 2/5")` (avanzamento mostrato in tempo reale). Se la fonte conosce l'email pubblica di
   una persona, metterla in `Person.email`: serve a dedurre il formato degli indirizzi.
5. Scrivere test **senza rete** (funzione `get` iniettata o `requests` simulato) in `tests/`.
6. Documentarla in `docs/DESIGN.md` (limiti, rate limit, chiavi API richieste).

Ogni fonte e' un file separato: due persone su fonti diverse non vanno in conflitto.

## Regole di sicurezza ed etica (vincolanti)
- Mai committare segreti: ogni utente inserisce le **proprie** chiavi API dalla pagina Impostazioni (salvate nel DB locale `data/`, in `.gitignore`). Mai chiavi in codice, test, issue o screenshot. Nei test usate chiavi finte e `requests` simulato.
- Gli errori mostrati o salvati non devono mai contenere URL con chiavi (vedi `app/engines.py`).
- Mai committare dati reali di persone (CSV/JSON di output, screenshot con nomi reali). Per test e demo usate solo la fonte `demo` e domini fittizi (`acme.example`).
- Testare solo su target propri/fittizi o con autorizzazione scritta.
- Rispettare rate limit, `robots.txt` e ToS delle fonti; niente aggiramento di CAPTCHA.

## Stile
`ruff` per lint, type hint dove ragionevole, funzioni piccole. La CI blocca la PR se test o lint falliscono.
