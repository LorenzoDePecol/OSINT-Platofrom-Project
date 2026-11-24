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
if (typeof module !== "undefined") module.exports = { normalizeText, matchesQuery };
