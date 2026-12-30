importScripts("/models.js", "/vm.js");

const CACHE_NAME = "noegesis-pwa-v31";
const CORE_ASSETS = [
  "/",
  "/index.html",
  "/testnet.html",
  "/testnet.css",
  "/testnet.js",
  "/explorer.html",
  "/explorer.js",
  "/explorer.css",
  "/lineage.js",
  "/security.html",
  "/styles.css",
  "/navigation.js",
  "/vm.js",
  "/models.js",
  "/download.html",
  "/download.css",
  "/download.js",
  "/distribution.js",
  "/app.js",
  "/manifest.json",
  "/network.webp",
  "/intelligence.webp",
  "/field.js",
  "/motion.css",
  "/icon.svg"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(CORE_ASSETS)).then(() => self.skipWaiting())
  );
});

// A model can finish downloading under the previous worker while this one installs.
// Carry only published, reverified files forward, never old HTML or arbitrary cache entries.
async function activate() {
  const cache = await caches.open(CACHE_NAME);
  const previous = (await caches.keys()).filter(k => /^noegesis-pwa-v[0-9]+$/.test(k) && k !== CACHE_NAME);
  for (const key of previous) {
    const old = await caches.open(key);
    for (const model of NoegesisModels.models) {
      const path = "/" + model.file;
      const copy = await old.match(path);
      if (!copy || copy.status !== 200 || await cache.match(path)) continue;
      try {
        const bytes = await copy.clone().arrayBuffer();
        if (await NoegesisModels.verify(model, bytes, NoegesisVM)) await cache.put(path, copy);
      } catch {
        // A corrupt or unreadable entry must not strand the new worker.
      }
    }
    await caches.delete(key);
  }
  await self.clients.claim();
}

self.addEventListener("activate", event => event.waitUntil(activate()));

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  // Never intercept live Synapse Pulse SSE streams or edge pulse endpoints
  if (url.pathname.startsWith("/synapse/")) return;

  // Network-first with offline cache fallback for BOTH app shell and /brains/*.noe:
  // /brains/genN.noe filenames are not content-addressed, so serving stale cache-first
  // forever would hide weight updates after a network reset. Client-side app.js also
  // verifies SHA-256 ArchHash + WeightRoot on every load and purges mismatched entries.
  event.respondWith(
    fetch(event.request)
      .then(async (resp) => {
        if (resp.status === 200) {
          const clone = resp.clone();
          const write = caches.open(CACHE_NAME).then(c => c.put(event.request, clone)).catch(() => {});
          event.waitUntil(write);
          // Once the download page shows success, disconnecting must not race the cache write.
          if (url.pathname.startsWith("/brains/")) await write;
        }
        return resp;
      })
      .catch(async () => {
        const cache = await caches.open(CACHE_NAME);
        if (event.request.mode !== "navigate") return cache.match(event.request);
        const path = url.pathname;
        const key = ["/explorer", "/security", "/download", "/testnet"].includes(path) ? path + ".html" : path;
        if (!CORE_ASSETS.includes(key)) return cache.match(event.request);
        const page = await cache.match(key);
        // The host redirects .html URLs to clean paths during precaching.
        // Navigations reject responses that have already followed a redirect.
        if (page?.redirected && page.type === "basic") {
          return new Response(page.body, {
            status: page.status,
            statusText: page.statusText,
            headers: page.headers
          });
        }
        return page;
      })
  );
});
