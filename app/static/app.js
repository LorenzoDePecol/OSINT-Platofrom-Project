// Progresso dei job in tempo reale (Server-Sent Events).
// Un contenitore con data-sse="/jobs/<id>/events" riceve eventi "body" (HTML aggiornato del job)
// finche' il server non invia "end". Senza EventSource si ripiega su un polling ogni 2 secondi.
(function () {
  function swap(container, html) {
    const tpl = document.createElement("template");
    tpl.innerHTML = html.trim();
    const node = tpl.content.firstElementChild;
    if (!node) return;
    container.replaceChildren(node);
    if (window.htmx) window.htmx.process(node);
    if (window.applyPeopleFilter) window.applyPeopleFilter();
    if (window.applyJobFilter) window.applyJobFilter();
  }

  function poll(container, url) {
    const bodyUrl = url.replace(/\/events$/, "/body");
    const timer = setInterval(async () => {
      const r = await fetch(bodyUrl);
      if (!r.ok) return clearInterval(timer);
      const html = await r.text();
      swap(container, html);
      if (!html.includes("aggiornamento in tempo reale")) clearInterval(timer);
    }, 2000);
  }

  function watch(container) {
    const url = container.dataset.sse;
    if (!window.EventSource) return poll(container, url);
    const es = new EventSource(url);
    es.addEventListener("body", (e) => swap(container, e.data));
    es.addEventListener("end", () => es.close());
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("[data-sse]").forEach(watch);
  });
})();

// ---- ricerca tra le persone trovate ---------------------------------------------------------------------
// Il campo sta fuori dal contenitore aggiornato dagli eventi del server: il filtro si riapplica a ogni
// aggiornamento, cosi' il testo cercato resta mentre arrivano nuovi nomi. Parole multiple = tutte presenti;
// maiuscole e accenti ignorati ("fabio" trova "Fabio", "nicolo" trova "Nicolò").
function normalizeText(s) {
  return String(s).normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}
function matchesQuery(text, query) {
  const hay = normalizeText(text);
  return normalizeText(query).split(/\s+/).filter(Boolean).every((w) => hay.includes(w));
}
function applyPeopleFilter() {
  const box = document.getElementById("people-search-box");
  const input = document.getElementById("people-search");
  if (!box || !input) return;
  const rows = [...document.querySelectorAll("#job-body table.people tr")].filter((r) => r.querySelector("td"));
  box.hidden = rows.length === 0;
  const query = input.value;
  let shown = 0;
  for (const row of rows) {
    const ok = matchesQuery([...row.cells].slice(1).map((c) => c.textContent).join(" "), query);
    row.hidden = !ok;
    if (ok) shown += 1;
  }
  const count = document.getElementById("people-search-count");
  if (count) {
    count.textContent = query.trim()
      ? `${shown} di ${rows.length} persone` + (shown < rows.length ? " (le spuntate nascoste restano selezionate)" : "")
      : `${rows.length} persone`;
  }
}
document.addEventListener("DOMContentLoaded", () => {
  const input = document.getElementById("people-search");
  if (!input) return;
  input.addEventListener("input", applyPeopleFilter);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { input.value = ""; applyPeopleFilter(); }
  });
  applyPeopleFilter();
});
// ---- filtro per categoria (Persone / File / Email / Organizzazione) -------------------------------------
// Barra sticky in cima alla pagina del job: mostra solo la categoria scelta, senza scorrere fino in fondo.
// La barra sta fuori dal contenitore aggiornato in tempo reale, quindi il filtro scelto resta mentre
// arrivano nuovi risultati (si riapplica a ogni aggiornamento SSE e dopo ogni swap di HTMX).
let jobFilter = "all";

function countRows(selector) {
  return [...document.querySelectorAll(selector)].filter((r) => r.querySelector("td")).length;
}

function jobCounts() {
  return {
    persone: countRows('.job-cat[data-cat="persone"] table.people tr'),
    file: countRows('.job-cat[data-cat="file"] table.findings tr'),
    org: countRows('.job-cat[data-cat="org"] table.findings tr'),
    email: countRows('#emails table.emails tr'),
  };
}

function applyJobFilter() {
  const bar = document.getElementById("job-filter");
  if (!bar) return;
  const counts = jobCounts();
  const total = counts.persone + counts.file + counts.org + counts.email;
  bar.hidden = total === 0;

  // la categoria filtrata non ha piu' contenuti (es. dopo un aggiornamento): torna a "Tutto"
  if (jobFilter !== "all" && counts[jobFilter] === 0) jobFilter = "all";

  for (const chip of bar.querySelectorAll(".chip")) {
    const cat = chip.dataset.filter;
    if (cat !== "all") {
      chip.hidden = counts[cat] === 0;
      const n = chip.querySelector(".n");
      if (n) n.textContent = counts[cat];
    }
    chip.setAttribute("aria-pressed", cat === jobFilter ? "true" : "false");
    chip.classList.toggle("active", cat === jobFilter);
  }

  for (const block of document.querySelectorAll(".job-cat")) {
    block.hidden = jobFilter !== "all" && block.dataset.cat !== jobFilter;
  }
  // la ricerca tra le persone ha senso solo quando le persone sono visibili (classe separata da `hidden`,
  // che e' gestito da applyPeopleFilter in base al numero di righe)
  const searchBox = document.getElementById("people-search-box");
  if (searchBox) {
    searchBox.classList.toggle("job-filter-hide", jobFilter !== "all" && jobFilter !== "persone");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const bar = document.getElementById("job-filter");
  if (!bar) return;
  bar.addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (!chip) return;
    jobFilter = chip.dataset.filter;
    applyJobFilter();
  });
  applyJobFilter();
});
// dopo ogni aggiornamento di HTMX (es. tabella email) riapplica il filtro corrente
document.addEventListener("htmx:afterSettle", () => { if (window.applyJobFilter) applyJobFilter(); });
window.applyJobFilter = applyJobFilter;

if (typeof module !== "undefined") module.exports = { normalizeText, matchesQuery };
