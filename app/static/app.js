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
