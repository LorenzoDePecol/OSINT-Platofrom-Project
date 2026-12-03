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

// ---- ricerca e filtri dentro i risultati ----------------------------------------------------------------
// I campi stanno fuori dal contenitore aggiornato dagli eventi del server: il filtro si riapplica a ogni
// aggiornamento, cosi' il testo cercato resta mentre arrivano nuovi risultati. Parole multiple = tutte presenti;
// maiuscole e accenti ignorati ("fabio" trova "Fabio", "nicolo" trova "Nicolò").
function normalizeText(s) {
  return String(s).normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}
function matchesQuery(text, query) {
  const hay = normalizeText(text);
  return normalizeText(query).split(/\s+/).filter(Boolean).every((w) => hay.includes(w));
}
// [categoria dei filtri in alto, elementi cercabili]
const RESULT_GROUPS = [
  ["persone", "#job-body table.people tr"],
  ["email", "#emails table.emails tr"],
  ["org", '.job-cat[data-cat="org"] .finding'],
  ["file", '.job-cat[data-cat="file"] .finding'],
  ["file", "#files table.findings tr"],
];
const LEVELS = { low: 0, medium: 1, high: 2 };

function itemText(item) {
  if (item.dataset && item.dataset.search) return item.dataset.search;
  return [...item.cells].filter((c) => !(c.classList && c.classList.contains("no-search")))
    .map((c) => c.textContent).join(" ");
}
// ricerca per testo, livello (gravita' o affidabilita') e novita' rispetto alla ricerca di confronto
function applyPeopleFilter() {
  const box = document.getElementById("people-search-box");
  const input = document.getElementById("people-search");
  if (!box || !input) return;
  const query = input.value;
  const select = document.getElementById("level-filter");
  const minimum = select && select.value !== "all" ? LEVELS[select.value] : null;
  const onlyNew = document.getElementById("only-new");
  const newBox = document.getElementById("only-new-box");
  if (newBox) newBox.hidden = !document.querySelector("#compare-select[data-active]");
  const newest = Boolean(onlyNew && onlyNew.checked && newBox && !newBox.hidden);
  const filtering = Boolean(query.trim()) || minimum !== null || newest;
  let total = 0;
  let shown = 0;
  let people = 0;
  let present = 0;
  for (const [category, selector] of RESULT_GROUPS) {
    for (const item of document.querySelectorAll(selector)) {
      if (!item.dataset?.search && !item.querySelector("td")) continue; // riga di intestazione
      const data = item.dataset || {};
      const ok = matchesQuery(itemText(item), query)
        && (minimum === null || !data.level || LEVELS[data.level] >= minimum)
        && (!newest || data.new === "1");
      item.hidden = !ok;
      present += 1;
      if (jobFilter !== "all" && jobFilter !== category) continue;
      total += 1;
      if (category === "persone") people += 1;
      if (ok) shown += 1;
    }
  }
  box.hidden = present === 0;
  const count = document.getElementById("people-search-count");
  if (count) {
    const word = people === total ? "persone" : "risultati";
    count.textContent = filtering
      ? `${shown} di ${total} ${word}` + (shown < total && people ? " (le persone spuntate nascoste restano selezionate)" : "")
      : `${total} ${word}`;
  }
}
document.addEventListener("DOMContentLoaded", () => {
  const input = document.getElementById("people-search");
  if (!input) return;
  input.addEventListener("input", applyPeopleFilter);
  for (const id of ["level-filter", "only-new"]) {
    const control = document.getElementById(id);
    if (control) control.addEventListener("change", applyPeopleFilter);
  }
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
let jobFilterWanted = null; // sezione chiesta dal menù (?view=...), finché non ha contenuti

function countRows(selector) {
  return [...document.querySelectorAll(selector)].filter((r) => r.querySelector("td")).length;
}

function jobCounts() {
  return {
    persone: countRows('.job-cat[data-cat="persone"] table.people tr'),
    file: countRows('.job-cat[data-cat="file"] table.findings tr')
      + document.querySelectorAll('.job-cat[data-cat="file"] .finding').length,
    org: document.querySelectorAll('.job-cat[data-cat="org"] .finding').length,
    email: countRows('#emails table.emails tr'),
  };
}

function applyJobFilter() {
  const bar = document.getElementById("job-filter");
  if (!bar) return;
  const counts = jobCounts();
  const total = counts.persone + counts.file + counts.org + counts.email;
  bar.hidden = total === 0;

  // la sezione chiesta dal menù si applica appena ha contenuti (durante una ricerca possono arrivare dopo)
  if (jobFilterWanted && counts[jobFilterWanted] > 0) {
    jobFilter = jobFilterWanted;
    jobFilterWanted = null;
  }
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
  applyPeopleFilter(); // il conteggio dipende dalla categoria scelta
}

document.addEventListener("DOMContentLoaded", () => {
  const bar = document.getElementById("job-filter");
  if (!bar) return;
  bar.addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (!chip) return;
    jobFilter = chip.dataset.filter;
    jobFilterWanted = null;
    applyJobFilter();
  });
  if (bar.dataset.initial && bar.dataset.initial !== "all") jobFilterWanted = bar.dataset.initial;
  applyJobFilter();
});
// dopo ogni aggiornamento di HTMX (es. tabella email) riapplica il filtro corrente
document.addEventListener("htmx:afterSettle", () => { if (window.applyJobFilter) applyJobFilter(); });
window.applyJobFilter = applyJobFilter;

// ---- tema chiaro/scuro, cambio di ricerca, messaggi di errore --------------------------------------------
document.addEventListener("DOMContentLoaded", () => {
  const toggle = document.getElementById("theme-toggle");
  if (toggle) {
    const root = document.documentElement;
    const label = () => {
      toggle.textContent = root.dataset.theme === "dark" ? "Passa al tema chiaro" : "Passa al tema scuro";
    };
    toggle.addEventListener("click", () => {
      root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
      try { localStorage.setItem("theme", root.dataset.theme); } catch (e) { /* preferenza non salvata */ }
      label();
    });
    label();
  }
  const switcher = document.getElementById("job-switcher");
  if (switcher) {
    switcher.addEventListener("change", () => {
      const view = switcher.dataset.view;
      location.href = `/jobs/${switcher.value}` + (view ? `?view=${view}` : "");
    });
  }
});
// dopo "Genera le email" si passa alle email: con il filtro su "Persone" il risultato resterebbe nascosto
document.addEventListener("htmx:afterSettle", (e) => {
  const req = e.detail.requestConfig;
  if (!req || req.verb !== "post" || !/^\/jobs\/\d+\/emails$/.test(req.path) || !e.detail.xhr
      || e.detail.xhr.status !== 200) return;
  if (jobFilter !== "all") jobFilter = "email";
  jobFilterWanted = null;
  applyJobFilter();
  document.getElementById("emails").scrollIntoView({ block: "start" });
});

// confronto tra ricerche (il menu' sta nel contenitore aggiornato: si ascolta sul documento)
document.addEventListener("change", (e) => {
  if (e.target.id !== "compare-select") return;
  const url = new URL(location.href);
  url.searchParams.set("compare", e.target.value);
  location.href = url.toString();
});
// escludere o rimettere una persona cambia anche la tabella delle email
document.addEventListener("htmx:afterSettle", (e) => {
  const req = e.detail.requestConfig;
  if (!req || req.verb !== "post" || !/^\/people\/\d+\/exclude$/.test(req.path)) return;
  const job = location.pathname.match(/^\/jobs\/(\d+)/);
  if (job && document.querySelector("#emails table.emails")) {
    window.htmx.ajax("GET", `/jobs/${job[1]}/emails`, "#emails");
  }
});

// htmx di default ignora le risposte di errore: i messaggi (400, 403, 409) vanno mostrati all'utente
document.addEventListener("htmx:beforeSwap", (e) => {
  if (![400, 403, 409].includes(e.detail.xhr.status)) return;
  if (["emails", "files"].includes(e.detail.target.id)) { // qui lo scambio cancellerebbe la tabella
    const box = document.createElement("div");
    box.innerHTML = e.detail.serverResponse;
    window.alert(box.textContent);
    return;
  }
  e.detail.shouldSwap = true;
  e.detail.isError = false;
});

if (typeof module !== "undefined") module.exports = { normalizeText, matchesQuery };
