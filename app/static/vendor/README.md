# Librerie vendorizzate

Copiate dai pacchetti npm ufficiali, cosi' la UI funziona anche offline (demo senza rete).

| File | Pacchetto | Licenza |
|---|---|---|
| `htmx-2.0.4.min.js` | `htmx.org@2.0.4` (`dist/htmx.min.js`) | 0BSD |
| `alpinejs-3.14.8.min.js` | `alpinejs@3.14.8` (`dist/cdn.min.js`) | MIT |

Per aggiornare: `npm pack <pacchetto>@<versione>`, estrarre il file da `package/dist/`, rinominarlo con la
nuova versione e aggiornare `app/templates/base.html` e `CACHE` in `app/static/sw.js`.
