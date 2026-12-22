// Offline app shell. Only static files are cached; the vault itself lives in IndexedDB, encrypted.
const CACHE = 'pocketvault-v8';
const SHELL = [
  './', 'index.html', 'styles.css', 'manifest.webmanifest', 'icons/icon.svg', 'icons/icon-180.png',
  'icons/icon-512.png', 'js/app.js', 'js/crypto.js', 'js/vault.js', 'js/webauthn.js', 'js/store.js',
  'js/search.js', 'js/config.js', 'js/sync.js', 'js/generator.js', 'js/totp.js', 'js/importers.js', 'js/health.js', 'js/brands.js', 'js/addresses.js',
];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin) return;
  // Network first so updates land quickly; fall back to cache offline.
  e.respondWith(fetch(e.request).then(res => {
    const copy = res.clone();
    caches.open(CACHE).then(c => c.put(e.request, copy));
    return res;
  }).catch(() => caches.match(e.request)));
});
