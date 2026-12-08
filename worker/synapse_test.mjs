import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import worker from "./synapse.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

function makeMemoryKV() {
  const store = new Map();
  return {
    store,
    async get(k) {
      return store.has(k) ? store.get(k) : null;
    },
    async put(k, v) {
      store.set(k, v);
    },
  };
}

function makeMockAssets() {
  return {
    async fetch(req) {
      const url = new URL(req.url);
      if (url.pathname === "/" || url.pathname === "/index.html") {
        return new Response("<!doctype html><html><body>ok</body></html>", {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      if (url.pathname.startsWith("/brains/")) {
        return new Response(new Uint8Array([0x4e, 0x4f, 0x45, 0x31]), {
          status: 200,
          headers: { "Content-Type": "application/octet-stream" },
        });
      }
      return new Response("Not Found", { status: 404 });
    },
  };
}

function assertSecurityHeaders(res, label) {
  const csp = res.headers.get("Content-Security-Policy") || "";
  assert.match(csp, /default-src 'self'/, `${label}: CSP missing default-src`);
  assert.match(csp, /script-src 'self'(?!\s*'unsafe-inline')/, `${label}: CSP must not allow unsafe-inline scripts`);
  assert.match(csp, /object-src 'none'/, `${label}: CSP missing object-src none`);
  assert.match(csp, /frame-ancestors 'none'/, `${label}: CSP missing frame-ancestors none`);
  assert.equal(
    res.headers.get("Strict-Transport-Security"),
    "max-age=31536000; includeSubDomains",
    `${label}: HSTS header mismatch`
  );
  assert.equal(res.headers.get("X-Frame-Options"), "DENY", `${label}: X-Frame-Options mismatch`);
  assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff", `${label}: X-Content-Type-Options mismatch`);
  assert.equal(res.headers.get("Referrer-Policy"), "no-referrer", `${label}: Referrer-Policy mismatch`);
}

test("P0-3: Worker applies strict security headers to static assets, API, well-known, and 404", async () => {
  const env = {
    SYNAPSE_KV: makeMemoryKV(),
    ASSETS: makeMockAssets(),
    SYNAPSE_INGEST_TOKEN: "test-secret-token",
  };

  for (const pathname of ["/", "/brains/gen2.noe", "/.well-known/noegesis-signer.txt", "/synapse/pulse", "/missing"]) {
    const res = await worker.fetch(new Request(`https://noegesis.com${pathname}`), env, {});
    assertSecurityHeaders(res, pathname);
    if (pathname === "/brains/gen2.noe") {
      assert.equal(res.headers.get("Cache-Control"), "public, max-age=300, must-revalidate");
    }
  }

  // Verify site/_headers mirrors all 5 headers for Cloudflare Static Assets direct serving
  const headersFile = fs.readFileSync(path.join(repoRoot, "site", "_headers"), "utf8");
  for (const h of [
    "Content-Security-Policy:",
    "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "X-Frame-Options: DENY",
    "X-Content-Type-Options: nosniff",
    "Referrer-Policy: no-referrer",
  ]) {
    assert.ok(headersFile.includes(h), `site/_headers missing: ${h}`);
  }

  // Verify zero inline <script> blocks across HTML pages so script-src 'self' works cleanly
  for (const page of ["index.html", "explorer.html", "security.html"]) {
    const html = fs.readFileSync(path.join(repoRoot, "site", page), "utf8");
    const inlineScripts = [...html.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>/gi)];
    assert.equal(inlineScripts.length, 0, `${page} must not contain inline <script> tags`);
  }
});

test("P0-1: Ingest records provenance, strips unsafe hrefs, blocks silent genesis switch, and supports explicit reset", async () => {
  const kv = makeMemoryKV();
  const env = {
    SYNAPSE_KV: kv,
    ASSETS: makeMockAssets(),
    SYNAPSE_INGEST_TOKEN: "test-secret-token",
  };

  const makeIngestReq = (payload, extraHeaders = {}) =>
    new Request("https://noegesis.com/synapse/ingest", {
      method: "POST",
      headers: {
        Authorization: "Bearer test-secret-token",
        "Content-Type": "application/json",
        ...extraHeaders,
      },
      body: JSON.stringify(payload),
    });

  // Non-JSON Content-Type rejected (415) and no wildcard CORS on POST
  const badCtRes = await worker.fetch(
    new Request("https://noegesis.com/synapse/ingest", {
      method: "POST",
      headers: { Authorization: "Bearer test-secret-token", "Content-Type": "text/plain" },
      body: "{}",
    }),
    env,
    {}
  );
  assert.equal(badCtRes.status, 415);
  assert.equal(badCtRes.headers.get("Access-Control-Allow-Origin"), null);

  // Initial pulse accepted with provenance & unsafe file stripped
  const r1 = await worker.fetch(
    makeIngestReq({
      active_neurons: 4,
      status: {
        genesis_hash: "aaaa1111bbbb2222",
        genesis_anchor: "noegesis-testnet-anchor-v1",
        node_address: "noe1_publisher_addr",
        client_version: "noegesis-node/0.9.1",
        client_commit: "8021cc0",
        height: 100,
        epoch: 10,
        generation: 2,
        data_dir: "/secret/host/path",
      },
      lineage: [
        { generation: 1, name: "Evil", file: "javascript:alert(1)" },
        { generation: 2, name: "Good", file: "brains/gen2.noe" },
      ],
    }),
    env,
    {}
  );
  assert.equal(r1.status, 200);
  assert.equal(r1.headers.get("Access-Control-Allow-Origin"), null);

  const pulseResp = await worker.fetch(new Request("https://noegesis.com/synapse/pulse"), env, {});
  assert.equal(pulseResp.status, 200);
  const pulse = await pulseResp.json();
  assert.equal(pulse.source_meta.publisher_model, "single_authenticated_relay");
  assert.equal(pulse.source_meta.active_neurons_self_reported, true);
  assert.equal(pulse.source_meta.browser_signature_verified, false);
  assert.equal(pulse.source_meta.source_node_address, "noe1_publisher_addr");
  assert.equal(pulse.source_meta.genesis_anchor, "noegesis-testnet-anchor-v1");
  assert.equal(pulse.status.data_dir, undefined);
  assert.equal(pulse.lineage[0].file, undefined);
  assert.equal(pulse.lineage[1].file, "brains/gen2.noe");

  // Silent genesis switch MUST be rejected with 409 Conflict
  const rSwitchBlocked = await worker.fetch(
    makeIngestReq({
      status: { genesis_hash: "cccc3333dddd4444", height: 1 },
    }),
    env,
    {}
  );
  assert.equal(rSwitchBlocked.status, 409);
  const blockedBody = await rSwitchBlocked.json();
  assert.equal(blockedBody.error, "genesis_hash_changed");

  // Explicit X-Allow-Genesis-Reset: true records reset metadata
  const rSwitchAllowed = await worker.fetch(
    makeIngestReq(
      { status: { genesis_hash: "cccc3333dddd4444", height: 1 } },
      { "X-Allow-Genesis-Reset": "true" }
    ),
    env,
    {}
  );
  assert.equal(rSwitchAllowed.status, 200);
  const resetPulse = await (await worker.fetch(new Request("https://noegesis.com/synapse/pulse"), env, {})).json();
  assert.equal(resetPulse.genesis_reset.previous_genesis_hash, "aaaa1111bbbb2222");
  assert.equal(resetPulse.genesis_reset.new_genesis_hash, "cccc3333dddd4444");

  // Pinned EXPECTED_GENESIS_HASH blocks mismatched ingest even with reset header
  const pinnedEnv = { ...env, EXPECTED_GENESIS_HASH: "eeee5555ffff6666" };
  const rPinnedFail = await worker.fetch(
    makeIngestReq(
      { status: { genesis_hash: "cccc3333dddd4444", height: 2 } },
      { "X-Allow-Genesis-Reset": "true" }
    ),
    pinnedEnv,
    {}
  );
  assert.equal(rPinnedFail.status, 409);
  assert.equal((await rPinnedFail.json()).error, "genesis_hash_mismatch");
});

test("P0-2: Signer channel discloses same-origin trust scope honestly", async () => {
  const env = { SYNAPSE_KV: makeMemoryKV(), ASSETS: makeMockAssets() };
  const res = await worker.fetch(new Request("https://noegesis.com/.well-known/noegesis-signer.txt"), env, {});
  assert.equal(res.status, 200);
  assertSecurityHeaders(res, "noegesis-signer.txt");
  const body = await res.text();
  assert.doesNotMatch(body, /Independent HTTPS Channel/i);
  assert.match(body, /trust_scope=same_origin_website_mirror/);
  assert.match(body, /signer_hex=f8ee8d89bc172ccf27a519d9a61f4862401017c96b9d835cbf454d7c0030b995/);

  const secHtml = fs.readFileSync(path.join(repoRoot, "site", "security.html"), "utf8");
  assert.doesNotMatch(secHtml, /INDEPENDENT TRUST CHANNEL/);
  assert.doesNotMatch(secHtml, /作为独立于 GitHub 仓库的官方校验渠道/);
  assert.match(secHtml, /信任边界矩阵/);
});

test("P1-1 & P1-3: explorer.js esc(), safeHref(), and classifyNodeUrl() defeat XSS and classify non-loopback hosts", async () => {
  // Load real production site/explorer.js in Node (document is undefined -> exports helpers only)
  const explorerSrc = fs.readFileSync(path.join(repoRoot, "site", "explorer.js"), "utf8");
  new Function(explorerSrc)();
  const { esc, safeHref, classifyNodeUrl } = globalThis.__noegesisExplorerHelpers;

  // Attribute & tag injection payloads
  assert.equal(esc('" onmouseover="alert(1)'), "&quot; onmouseover=&quot;alert(1)");
  assert.equal(esc("' onclick='alert(1)"), "&#39; onclick=&#39;alert(1)");
  assert.equal(esc("<img src=x onerror=alert(1)>"), "&lt;img src=x onerror=alert(1)&gt;");
  assert.equal(esc("&<>\"'"), "&amp;&lt;&gt;&quot;&#39;");

  // Scheme / protocol-relative / traversal payloads in href
  for (const bad of [
    "javascript:alert(1)",
    "JAVASCRIPT:alert(1)",
    "  javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "//evil.example/gen1.noe",
    "http://evil.example/gen1.noe",
    "brains/../secrets.txt",
    "brains/gen1.noe\" onclick=\"alert(1)",
  ]) {
    assert.equal(safeHref(bad), "", `safeHref must reject: ${bad}`);
  }

  assert.equal(safeHref("brains/gen2.noe"), "brains/gen2.noe");
  assert.equal(safeHref("/brains/gen2.noe"), "/brains/gen2.noe");
  assert.equal(safeHref("https://huggingface.co/noegesis/gen2"), "https://huggingface.co/noegesis/gen2");

  // Node URL classification
  assert.equal(classifyNodeUrl("http://127.0.0.1:8090").isLoopback, true);
  assert.equal(classifyNodeUrl("http://localhost:8090").isLoopback, true);
  assert.equal(classifyNodeUrl("http://[::1]:8090").isLoopback, true);
  assert.equal(classifyNodeUrl("https://evil.example:8090").isLoopback, false);
  assert.equal(classifyNodeUrl("javascript:alert(1)").ok, false);
});

test("P1-2 & Preserved invariants: SW bumped to v17 network-first and gen0..2 preserved without gen3", () => {
  const sw = fs.readFileSync(path.join(repoRoot, "site", "sw.js"), "utf8");
  assert.match(sw, /CACHE_NAME\s*=\s*"noegesis-pwa-v(1[7-9]|[2-9]\d)"/);
  assert.match(sw, /"\/explorer\.js"/);
  assert.doesNotMatch(sw, /if\s*\(cached\)\s*return\s+cached/);

  const appJs = fs.readFileSync(path.join(repoRoot, "site", "app.js"), "utf8");
  assert.match(appJs, /purgeBrainFromCache/);
  assert.match(appJs, /cache:\s*"reload"/);
  assert.match(appJs, /escSvgText/);

  for (const f of ["gen0.noe", "gen1.noe", "gen2.noe"]) {
    assert.ok(fs.existsSync(path.join(repoRoot, "site", "brains", f)), `missing site/brains/${f}`);
  }
  assert.ok(!fs.existsSync(path.join(repoRoot, "site", "brains", "gen3.noe")), "gen3.noe must not exist");
});

test("SPEC-006 §6.1: site/vm.js WeightRootV2 matches Go/Python golden vectors and decodes V2 site/brains/*.noe", async () => {
  const { createRequire } = await import("node:module");
  const require = createRequire(import.meta.url);
  const vm = require(path.join(repoRoot, "site", "vm.js"));

  const gf = JSON.parse(
    fs.readFileSync(path.join(repoRoot, "evalvm", "testdata", "weight_root_v2_golden_vectors.json"), "utf8")
  );
  const detVals = (seed, count) => {
    const out = new Int32Array(count);
    for (let i = 0; i < count; i++) {
      const u = (Math.imul(seed >>> 0, 2654435761) + Math.imul(i >>> 0, 2246822519)) >>> 0;
      out[i] = u | 0;
    }
    return out;
  };

  const tensors = [];
  for (const spec of gf.tensors) {
    const t = { rows: spec.rows, cols: spec.cols, format: spec.format, values: detVals(spec.seed, spec.rows * spec.cols) };
    const { chunkRoot, tensorLeaf } = await vm.computeTensorLeafV2(spec.index, t);
    assert.equal(vm.toHex(chunkRoot), spec.chunk_root, `${spec.id} ChunkRoot mismatch`);
    assert.equal(vm.toHex(tensorLeaf), spec.tensor_leaf, `${spec.id} TensorLeaf mismatch`);
    tensors.push(t);
  }
  const gotRoot = vm.toHex(await vm.computeWeightRootV2(tensors));
  assert.equal(gotRoot, gf.weight_root_v2, "JS WeightRootV2 mismatch against golden vector");

  // Legacy v1 .noe MUST be rejected with explicit recompile error
  const legacyV1 = new Uint8Array([0x4e, 0x4f, 0x45, 0x42, 0x52, 0x41, 0x49, 0x4e, 0, 0, 0, 1, 0, 0, 0, 1, 0x78]);
  assert.throws(() => vm.decodeBrainNOE(legacyV1.buffer), /v0 \.noe 需要用 noegesis-import 重新编译/);

  // All 3 V2 site/brains/*.noe decode cleanly and match exact expected WeightRootV2
  const expected = {
    "gen0.noe": "f00d96f5b51edbbcb8910860007137c2473e05ae2888cf0957348a9843db88e6",
    "gen1.noe": "83c4a925961127ff14df86bc600db14ce630d8a9057a7be40607ad26b5ba052c",
    "gen2.noe": "52a6f680094ec37fed454e2f5136344632ee170e6efbb2b94fb7a697f2b11e6d",
  };
  for (const [fn, wantWRoot] of Object.entries(expected)) {
    const raw = fs.readFileSync(path.join(repoRoot, "site", "brains", fn));
    const ab = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength);
    const brain = vm.decodeBrainNOE(ab);
    const hashes = await vm.verifyBrainHashes(brain);
    assert.equal(hashes.weightRootHex, wantWRoot, `${fn} JS WeightRootV2 mismatch`);
  }
});
