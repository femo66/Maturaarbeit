// Neueste Version aus dem Netz, ohne Empfang aus dem Zwischenspeicher
const C = 'fahrdaten-1', D = ['./', 'analyse.js', 'app.js', 'manifest.webmanifest', 'icon.png'];
self.addEventListener('install', e => { self.skipWaiting(); e.waitUntil(caches.open(C).then(c => c.addAll(D))); });
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;
  e.respondWith((async () => {
    const c = await caches.open(C), alt = await c.match(e.request, { ignoreSearch: true });
    const neu = fetch(e.request).then(r => { if (r.ok) c.put(e.request, r.clone()); return r; });
    if (!alt) return neu;
    // Bei schwachem Empfang nicht hängen bleiben
    neu.catch(() => {});
    return Promise.race([neu.catch(() => alt), new Promise(ok => setTimeout(ok, 2500, alt))]);
  })());
});
