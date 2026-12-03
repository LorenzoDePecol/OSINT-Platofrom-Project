// Service worker: rende l'app installabile e mette in cache SOLO i file statici (UI offline).
// I dati (profili, job, email) non vengono mai salvati in cache: passano sempre dal backend locale.
const CACHE = "osint-static-v6"; // cambiare a ogni modifica di style.css o app.js, altrimenti resta la versione vecchia
const ASSETS = [
  "/static/style.css",
  "/static/app.js",
  "/static/icon.svg",
  "/static/manifest.json",
  "/static/vendor/htmx-2.0.4.min.js",
  "/static/vendor/alpinejs-3.14.8.min.js",
];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin || !url.pathname.startsWith("/static/")) {
    return; // tutto il resto va in rete normalmente
  }
  e.respondWith(caches.match(e.request).then((hit) => hit || fetch(e.request)));
});
