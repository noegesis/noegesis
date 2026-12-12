const CACHE_NAME = "noegesis-pwa-v26";
const CORE_ASSETS = [
  "/",
  "/index.html",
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

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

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
      .then((resp) => {
        if (resp.ok) {
          const clone = resp.clone();
          caches.open(CACHE_NAME).then((c) => c.put(event.request, clone));
        }
        return resp;
      })
      .catch(async () => {
        if (event.request.mode !== "navigate") return caches.match(event.request);
        const path = url.pathname;
        const key = path === "/explorer" || path === "/security" || path === "/download" ? path + ".html" : path;
        if (!CORE_ASSETS.includes(key)) return caches.match(event.request);
        const page = await caches.match(key);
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
