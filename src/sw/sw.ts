/// <reference lib="webworker" />
/**
 * Filehusk service worker.
 *  - Proxies streamed downloads for browsers without File System Access.
 *  - Makes the app work offline: the build's own files are cached at install
 *    (the list is baked in at build time; empty in development).
 * It never requests anything except those files, from this origin.
 */
import { createDownloadProxy } from './download-proxy';
import { route, scopePath } from './offline';

declare const self: ServiceWorkerGlobalScope;
declare const __PRECACHE__: readonly string[];
declare const __CACHE_VERSION__: string;

const PRECACHE: readonly string[] = typeof __PRECACHE__ === 'undefined' ? [] : __PRECACHE__;
const CACHE = `filehusk-${typeof __CACHE_VERSION__ === 'undefined' ? 'dev' : __CACHE_VERSION__}`;
const precached = new Set(PRECACHE);

const proxy = createDownloadProxy();
const abs = (p: string) => new URL(p, self.registration.scope).href;

self.addEventListener('install', (event) => {
  event.waitUntil(
    (async () => {
      if (PRECACHE.length) {
        const cache = await caches.open(CACHE);
        // 'reload' skips the HTTP cache, so the copies match this build exactly.
        await cache.addAll(PRECACHE.map((p) => new Request(abs(p), { cache: 'reload' })));
      }
      // The first install takes over at once (streamed downloads need it).
      // An update waits until no tab uses the old version, so a running job is never disturbed.
      if (!self.registration.active) await self.skipWaiting();
    })(),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    (async () => {
      for (const key of await caches.keys()) if (key.startsWith('filehusk-') && key !== CACHE) await caches.delete(key);
      await self.clients.claim();
    })(),
  );
});

self.addEventListener('message', (event) => {
  // Receiving the message (a ping or a registration) is what keeps the worker alive.
  proxy.handleMessage(event.data, event.ports);
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);
  const res = proxy.handleFetch(url, self.registration.scope);
  if (res) {
    event.respondWith(res);
    return;
  }
  const r = route(req.method, req.mode, scopePath(url, self.registration.scope), precached);
  if (r === 'pass') return;
  event.respondWith(
    (async () => {
      const cache = await caches.open(CACHE);
      // ignoreVary: the server may send `Vary: Origin`, and the page's module
      // requests carry an Origin header that the install-time requests did not.
      const hit = await cache.match(r === 'app-shell' ? abs('index.html') : req, { ignoreSearch: r === 'app-shell', ignoreVary: true });
      return hit ?? fetch(req);
    })(),
  );
});
