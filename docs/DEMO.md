# Script della demo (scenario con azienda fittizia)

Durata: **10-12 minuti** + domande. Tutto il flusso gira **senza rete** e senza toccare persone reali:
fonte `demo` + dominio riservato `acme.example` (RFC 2606), per cui MX e probe SMTP sono **simulati**.

## Preparazione (prima della presentazione)
1. `docker compose up --build` (oppure `uvicorn app.main:app`), aprire http://localhost:8000.
2. Partire da un DB vuoto: `docker compose down -v` (cancella il volume `osint-data`) oppure cancellare `data/osint.db`.
3. Facoltativo, solo se avete chiavi personali: configurare un motore in **Impostazioni** e preparare un
   profilo della **vostra** azienda/organizzazione con autorizzazione scritta. Non usare aziende reali senza scope.
4. Tenere aperte in un'altra scheda le slide (`docs/SLIDES.md`).

## Scaletta

| Min | Cosa mostrare | Cosa dire |
|---|---|---|
| 0-1 | Home | Obiettivo: dato un nome di azienda, ricostruire la superficie "persone + email" come farebbe un attaccante nella fase di **recon** (MITRE ATT&CK T1589.002/.003). |
| 1-3 | **Nuovo profilo**: `Acme S.r.l.`, dominio `https://www.Acme.example/team` | Il dominio viene normalizzato (`acme.example`). Senza la spunta **autorizzazione** i job sono bloccati (403): lo strumento rende esplicito lo scope. Campi GitHub org e formato email. |
| 3-5 | **Avvia job** con la fonte Demo (e, se c'e' rete, Sito aziendale / GitHub) | Progresso in tempo reale via **SSE**: stato per fonte, avanzamento, errori isolati (una fonte che fallisce non ferma le altre). Pulsante **Annulla** efficace anche a meta' fonte. |
| 5-6 | Tabella dipendenti | Deduplica tra fonti ("Rossi Mario" = "Mario Rossi", refusi), **confidenza** combinata, fonti di provenienza, email pubbliche gia' note. |
| 6-7 | Riga verde "formato dedotto: first.last (2/2)" | Inferenza del formato dalle email pubbliche: e' il passaggio chiave, riduce le candidate da 7 a 1 per persona. Il formato viene salvato nel profilo (mai sopra una scelta manuale). |
| 7-8 | **Genera e salva email** | Normalizzazione (`D'Angelo` -> `dangelo`, `Müller` -> `muller`), sintassi, MX. Conferma / scarta / ripristina. |
| 8-10 | **Verifica SMTP** | `RCPT TO` senza `DATA`, test catch-all con indirizzo casuale, esiti valid / invalid / catch-all / non verificabile. Spiegare perche' e' opt-in: porta 25, blacklist, rumore nei log del target. |
| 10-11 | **Export** CSV/JSON | Email scartate escluse; protezione da CSV injection. Dati personali -> GDPR, conservazione limitata. |
| 11-12 | Slide difesa | Come si rileva e si mitiga ogni passo (vedi slide "Blue team"). |

## Se qualcosa va storto
- **Nessuna rete / proxy dell'aula**: restare sulla fonte Demo, che non fa richieste.
- **Motore bloccato (DuckDuckGo HTTP 202)**: e' un comportamento atteso, mostrarlo come esempio di difesa anti-bot.
  Con un motore API configurato i job rilanciati usano la **cache** (nessuna quota consumata).
- **Porta 25 bloccata** su un dominio reale: l'esito "non verificabile - porta 25 non raggiungibile" e' corretto.

## Domande probabili
- *E' legale?* Solo con autorizzazione scritta: il tool la richiede per ogni profilo e la riporta nell'export.
  Scraping diretto di LinkedIn = violazione dei ToS, per questo usiamo solo risultati indicizzati dai motori.
- *Quanto e' affidabile?* Dipende dalle fonti: la confidenza e' indicativa; i server catch-all rendono il probe SMTP
  inconcludente; molti provider (es. Microsoft 365, Google) accettano o rifiutano in modo non informativo.
- *Perche' non una PWA pura?* Il browser non apre socket SMTP/DNS e CORS blocca le richieste ai motori: serve un
  backend (vedi `docs/DESIGN.md`, "PWA vs Docker").
