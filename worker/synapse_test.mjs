import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

import worker from "./synapse.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

function makeMemoryKV() {
  const store = new Map();
  const kv = {
    store,
    getCount: 0,
    putCount: 0,
    async get(k) {
      kv.getCount++;
      return store.has(k) ? store.get(k) : null;
    },
    async put(k, v) {
      kv.putCount++;
      store.set(k, v);
    },
  };
  return kv;
}

function makeMockAssets() {
  const staticSecurityTxt = fs.readFileSync(path.join(repoRoot, "site", ".well-known", "security.txt"), "utf8");
  const staticSignerTxt = fs.readFileSync(path.join(repoRoot, "site", ".well-known", "noegesis-signer.txt"), "utf8");
  return {
    async fetch(req) {
      const url = new URL(req.url);
      if (url.pathname === "/" || url.pathname === "/index.html") {
        return new Response("<!doctype html><html><body>ok</body></html>", {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      if (url.pathname === "/.well-known/security.txt") {
        return new Response(staticSecurityTxt, {
          status: 200,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }
      if (url.pathname === "/.well-known/noegesis-signer.txt") {
        return new Response(staticSignerTxt, {
          status: 200,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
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
  assert.ok(csp.split("; ").includes("script-src 'self'"));
  assert.ok(csp.split("; ").includes(
    "script-src-elem 'self' https://static.cloudflareinsights.com/beacon.min.js https://static.cloudflareinsights.com/beacon.min.js/"
  ));
  assert.equal(csp, fs.readFileSync(path.join(repoRoot, "site", "_headers"), "utf8").split("Content-Security-Policy: ")[1].split("\n")[0]);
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

  for (const pathname of ["/", "/brains/gen2.noe", "/.well-known/noegesis-signer.txt", "/.well-known/security.txt", "/synapse/pulse", "/missing"]) {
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
  assert.equal(pulse.source_meta, undefined);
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
  assert.match(body, /signer_address=noe1lrhgmzduzukv7fa9r8v6v86gvfqpq97fdwwcxh9lg4xhcqpshx2s66zhal/);
  assert.match(body, /signer_hex=f8ee8d89bc172ccf27a519d9a61f4862401017c96b9d835cbf454d7c0030b995/);

  const secTxtRes = await worker.fetch(new Request("https://noegesis.com/.well-known/security.txt"), env, {});
  assert.equal(secTxtRes.status, 200);
  assertSecurityHeaders(secTxtRes, "security.txt");
  const secTxtBody = await secTxtRes.text();
  assert.match(secTxtBody, /^Contact: https:\/\/github\.com\/noegesis\/noegesis\/security\/advisories\/new/m);
  assert.match(secTxtBody, /^Expires: \d{4}-\d{2}-\d{2}T/m);
  assert.match(secTxtBody, /^Canonical: https:\/\/noegesis\.com\/\.well-known\/security\.txt/m);
  assert.match(secTxtBody, /^Policy: https:\/\/github\.com\/noegesis\/noegesis\/blob\/main\/SECURITY\.md/m);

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
    "gen0.noe": "fd56ec725d24483fae6af0a9db4004db6a5815ff18fb28786c9d8874dd2ac651",
    "gen1.noe": "e2023ac5774b8f248ae2044d983277fbed402ee4baad2803a914442586ca36f8",
    "gen2.noe": "589bd61b211025a92eb9a35060d952b817ded441331e524cfff34730d555e252",
  };
  for (const [fn, wantWRoot] of Object.entries(expected)) {
    const raw = fs.readFileSync(path.join(repoRoot, "site", "brains", fn));
    const ab = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength);
    const brain = vm.decodeBrainNOE(ab);
    const hashes = await vm.verifyBrainHashes(brain);
    assert.equal(hashes.weightRootHex, wantWRoot, `${fn} JS WeightRootV2 mismatch`);
  }
});

test("Worker review #1: wrangler.toml and worker/README.md declare bindings without secrets", async () => {
  const tomlPath = path.join(repoRoot, "worker", "wrangler.toml");
  const readmePath = path.join(repoRoot, "worker", "README.md");
  assert.ok(fs.existsSync(tomlPath), "worker/wrangler.toml must exist");
  assert.ok(fs.existsSync(readmePath), "worker/README.md must exist");

  const toml = fs.readFileSync(tomlPath, "utf8");
  assert.match(toml, /main\s*=\s*"synapse\.js"/);
  assert.match(toml, /binding\s*=\s*"SYNAPSE_KV"/);
  assert.match(toml, /binding\s*=\s*"ASSETS"/);
  // Secrets MUST NOT be committed in wrangler.toml
  assert.doesNotMatch(toml, /^\s*SYNAPSE_INGEST_TOKEN\s*=/m);

  const readme = fs.readFileSync(readmePath, "utf8");
  for (const needle of [
    "SYNAPSE_INGEST_TOKEN",
    "EXPECTED_GENESIS_HASH",
    "SYNAPSE_KV",
    "wrangler secret put",
    "wrangler rollback",
  ]) {
    assert.ok(readme.includes(needle), `worker/README.md missing section/term: ${needle}`);
  }
});

test("Worker review #2 & #5: strict schema allowlists strip unknown/XSS keys and bound string lengths", async () => {
  const kv = makeMemoryKV();
  const env = {
    SYNAPSE_KV: kv,
    ASSETS: makeMockAssets(),
    SYNAPSE_INGEST_TOKEN: "test-secret-token",
  };

  const addr32 = Array.from({ length: 32 }, (_, i) => i);
  const payload = {
    active_neurons: 5,
    extra_top_level: "must_be_dropped",
    status: {
      network: "testnet",
      network_id: "noegesis-testnet-1",
      genesis_hash: "aaaa1111bbbb2222",
      height: 42,
      tip_hash: "tip42",
      epoch: 3,
      generation: 2,
      peer_count: 4,
      baseline_name: "G".repeat(300) + "\x00\x07",
      chain_verified: true,
      // Sensitive / unknown fields that blacklist sanitization previously leaked
      private_key_hex: "deadbeef_secret_key",
      wallet_path: "/home/alice/.noegesis/wallet.json",
      peer_ips: ["10.0.0.1:9090"],
      data_dir: "/var/lib/noegesis",
      identity_file: "/etc/noegesis/id.json",
      p2p_addr: "0.0.0.0:19090",
      known_peers: ["1.2.3.4:19090"],
      upgrade: {
        network_id: "noegesis-testnet-1",
        local_protocol_version: 8,
        upgrade_recommended: false,
        evil_upgrade_key: "<script>alert(1)</script>",
      },
    },
    validators: {
      bft_active: true,
      validator_count: 1,
      "<img onerror=alert(1)>": "xss",
      validators: [
        {
          address: "noe1_val1",
          voting_power: 1000,
          stake_noe: 100,
          share_pct: 100,
          "<script>": "injected",
        },
      ],
    },
    storage: {
      live_chunks: 12,
      live_bytes: 4096,
      total_dedup_saved: 512,
      total_gc_chunks: 2,
      total_gc_bytes: 1024,
      das_samples_per_ep: 16,
      "<script>alert(1)</script>": "xss",
    },
    exam_bundle: {
      epoch: 3,
      mode: "layer1-live-feeds",
      exam_bytes: 1536,
      exam_root: "root123",
      "<svg onload=1>": "xss",
      source_bytes: {
        arxiv: 600,
        "github-go": 936,
        "<img src=x>": 999,
      },
    },
    formal_exam: {
      available: true,
      layer: "layer2-zero-oracle-formal",
      epoch: 3,
      task_count: 1,
      evil_formal_key: "drop_me",
      category_counts: {
        arithmetic: 1,
        "<script>": 99,
      },
      sample_tasks: [
        {
          index: 0,
          category: "arithmetic",
          prompt: "P".repeat(2000),
          expected: "42",
          canonical_line: "2+2=4",
          evil_html: "<img onerror=alert(1)>",
        },
      ],
    },
    epochs: [
      {
        Epoch: 2,
        TierName: "Edge",
        Breakthrough: true,
        WinnerAddr: addr32,
        WinnerBrainName: "Gen #2",
        MintedNoets: 12345,
        evil_epoch_key: "<script>",
      },
    ],
    blocks: [
      {
        height: 42,
        round: 0,
        epoch: 3,
        hash: "tip42",
        prev_hash: "tip41",
        tx_count: 2,
        evil_block_key: "<script>",
      },
    ],
    bounties: [
      {
        id: 1,
        title: "ARC mini",
        mode: "exact_match",
        reward_noe: 50,
        status: "open",
        evil_bounty_key: "<script>",
      },
    ],
  };

  const ingestRes = await worker.fetch(
    new Request("https://noegesis.com/synapse/ingest", {
      method: "POST",
      headers: {
        Authorization: "Bearer test-secret-token",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    }),
    env,
    {}
  );
  assert.equal(ingestRes.status, 200);

  const pulseRes = await worker.fetch(new Request("https://noegesis.com/synapse/pulse"), env, {});
  assert.equal(pulseRes.status, 200);
  const rawText = await pulseRes.text();
  for (const forbidden of [
    "private_key_hex",
    "wallet_path",
    "peer_ips",
    "data_dir",
    "identity_file",
    "p2p_addr",
    "known_peers",
    "extra_top_level",
    "<img",
    "<script",
    "<svg",
    "evil_upgrade_key",
    "evil_formal_key",
    "evil_html",
    "evil_epoch_key",
    "evil_block_key",
    "evil_bounty_key",
  ]) {
    assert.ok(!rawText.includes(forbidden), `sanitized pulse must not contain ${forbidden}`);
  }

  const pulse = JSON.parse(rawText);
  assert.equal(pulse.status.network, "testnet");
  assert.equal(pulse.status.baseline_name.length, 128);
  assert.equal(pulse.status.upgrade.local_protocol_version, 8);
  assert.equal(pulse.validators.bft_active, true);
  assert.equal(pulse.validators.validators[0].address, "noe1_val1");
  assert.equal(pulse.storage.live_chunks, 12);
  assert.deepEqual(pulse.exam_bundle.source_bytes, { arxiv: 600, "github-go": 936 });
  assert.deepEqual(pulse.formal_exam.category_counts, { arithmetic: 1 });
  assert.equal(pulse.formal_exam.sample_tasks[0].prompt.length, 1024);
  assert.deepEqual(pulse.epochs[0].WinnerAddr, addr32);
  assert.equal(pulse.blocks[0].hash, "tip42");
  assert.equal(pulse.bounties[0].title, "ARC mini");
});

test("Worker review #3: active_neurons enforces integer type and upper bound, rejecting invalid values with 400", async () => {
  const kv = makeMemoryKV();
  const env = {
    SYNAPSE_KV: kv,
    ASSETS: makeMockAssets(),
    SYNAPSE_INGEST_TOKEN: "test-secret-token",
  };

  const post = (payload) =>
    worker.fetch(
      new Request("https://noegesis.com/synapse/ingest", {
        method: "POST",
        headers: {
          Authorization: "Bearer test-secret-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
      }),
      env,
      {}
    );

  for (const bad of [1e9, 1_000_001, "lots", 0, -5, 2.5, true, {}]) {
    const res = await post({
      active_neurons: bad,
      status: { genesis_hash: "gen1", height: 10, tip_hash: "tip10" },
    });
    assert.equal(res.status, 400, `active_neurons=${JSON.stringify(bad)} must return 400`);
    const body = await res.json();
    assert.equal(body.error, "invalid_active_neurons");
  }
  assert.equal(kv.putCount, 0, "invalid active_neurons must never write to KV");

  const badHeight = await post({
    active_neurons: 3,
    status: { genesis_hash: "gen1", height: "not-a-number", tip_hash: "tip10" },
  });
  assert.equal(badHeight.status, 400);
  assert.equal((await badHeight.json()).error, "invalid_height");

  const okRes = await post({
    active_neurons: 42,
    status: { genesis_hash: "gen1", height: 10, tip_hash: "tip10" },
  });
  assert.equal(okRes.status, 200);
  assert.equal((await okRes.json()).active_neurons, 42);
});

test("Worker review #4: same-height conflicting tip_hash is rejected with 409 while identical tip refreshes cleanly", async () => {
  const kv = makeMemoryKV();
  const env = {
    SYNAPSE_KV: kv,
    ASSETS: makeMockAssets(),
    SYNAPSE_INGEST_TOKEN: "test-secret-token",
  };

  const post = (height, tipHash) =>
    worker.fetch(
      new Request("https://noegesis.com/synapse/ingest", {
        method: "POST",
        headers: {
          Authorization: "Bearer test-secret-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          active_neurons: 3,
          status: { genesis_hash: "gen_replay_test", height, tip_hash: tipHash },
        }),
      }),
      env,
      {}
    );

  assert.equal((await post(100, "aaaa1111")).status, 200);

  // Replaying an old/conflicting tip_hash at the same height MUST be rejected with 409
  const conflict = await post(100, "bbbb2222");
  assert.equal(conflict.status, 409);
  const conflictBody = await conflict.json();
  assert.equal(conflictBody.error, "conflicting_tip_at_same_height");
  assert.equal(conflictBody.expected_tip_hash, "aaaa1111");
  assert.equal(conflictBody.received_tip_hash, "bbbb2222");

  // Stored pulse must still hold original tip_hash
  const stored = await (await worker.fetch(new Request("https://noegesis.com/synapse/pulse"), env, {})).json();
  assert.equal(stored.status.tip_hash, "aaaa1111");

  // Same height + identical tip_hash (heartbeat refresh) succeeds
  assert.equal((await post(100, "aaaa1111")).status, 200);

  // Lower height is still ignored as stale_height
  const stale = await post(99, "cccc3333");
  assert.equal(stale.status, 200);
  assert.equal((await stale.json()).ignored, "stale_height");

  // Higher height advances cleanly
  assert.equal((await post(101, "dddd4444")).status, 200);
  const advanced = await (await worker.fetch(new Request("https://noegesis.com/synapse/pulse"), env, {})).json();
  assert.equal(advanced.status.height, 101);
  assert.equal(advanced.status.tip_hash, "dddd4444");
});

// Strict RFC 9116 §2.5.5 Expires validator:
//   - Case-sensitive "Expires:" field MUST appear strictly once (no duplicates, no lowercase)
//   - Value MUST be strict RFC 3339 with explicit timezone (Z or [+-]HH:MM) and valid calendar date
//   - Must be in the future and at most 365 days (1 year) ahead of nowMs
//   - When enforceRenewalWindow=true (nightly / site-deploy CI only), also requires >= 60 days remaining
function validateRFC9116Expires(txt, nowMs, enforceRenewalWindow = false) {
  const lines = txt.split(/\r?\n/);
  const expiresLines = [];
  for (const line of lines) {
    if (/^expires:/i.test(line)) {
      if (!line.startsWith("Expires:")) {
        return { ok: false, reason: `non-canonical Expires casing: ${line}` };
      }
      expiresLines.push(line.slice("Expires:".length).trim());
    }
  }
  if (expiresLines.length === 0) {
    return { ok: false, reason: "missing Expires field" };
  }
  if (expiresLines.length > 1) {
    return { ok: false, reason: `duplicate Expires fields (${expiresLines.length})` };
  }
  const raw = expiresLines[0];
  const rfc3339Re = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
  const m = raw.match(rfc3339Re);
  if (!m) {
    return { ok: false, reason: `Expires is not strict RFC 3339 with timezone: ${raw}` };
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return { ok: false, reason: `out-of-range RFC 3339 date/time components: ${raw}` };
  }
  const checkDate = new Date(Date.UTC(year, month - 1, day));
  if (checkDate.getUTCFullYear() !== year || checkDate.getUTCMonth() !== month - 1 || checkDate.getUTCDate() !== day) {
    return { ok: false, reason: `invalid calendar date: ${raw}` };
  }
  if (m[7] !== "Z") {
    const tzH = Number(m[7].slice(1, 3));
    const tzM = Number(m[7].slice(4, 6));
    if (tzH > 23 || tzM > 59) {
      return { ok: false, reason: `invalid RFC 3339 timezone offset: ${raw}` };
    }
  }
  const expiresMs = Date.parse(raw);
  if (Number.isNaN(expiresMs)) {
    return { ok: false, reason: `unparseable Expires timestamp: ${raw}` };
  }
  const remainingDays = (expiresMs - nowMs) / (86400 * 1000);
  if (remainingDays <= 0) {
    return { ok: false, reason: `Expires already expired (${remainingDays.toFixed(1)} days)` };
  }
  if (remainingDays > 365) {
    return { ok: false, reason: `Expires exceeds RFC 9116 1-year maximum (${remainingDays.toFixed(1)} days > 365)` };
  }
  if (enforceRenewalWindow && remainingDays < 60) {
    return { ok: false, reason: `Expires is only ${remainingDays.toFixed(1)} days away (< 60 days); renew Expires` };
  }
  return { ok: true, remainingDays };
}

test("Well-known Round-10 P1 #7: single-source fail-closed 503, HEAD 200 parity, non-canonical 404 & strict RFC 9116 Expires", async () => {
  const staticSecurityTxt = fs.readFileSync(path.join(repoRoot, "site", ".well-known", "security.txt"), "utf8");
  const staticSignerTxt = fs.readFileSync(path.join(repoRoot, "site", ".well-known", "noegesis-signer.txt"), "utf8");

  // 1. Serving from static ASSETS returns 200 with exact repo bytes and identical GET/HEAD headers.
  const okEnv = { SYNAPSE_KV: makeMemoryKV(), ASSETS: makeMockAssets() };
  for (const [pathname, expectedBody] of [
    ["/.well-known/security.txt", staticSecurityTxt],
    ["/.well-known/noegesis-signer.txt", staticSignerTxt],
  ]) {
    const getRes = await worker.fetch(new Request(`https://noegesis.com${pathname}`, { method: "GET" }), okEnv, {});
    assert.equal(getRes.status, 200, `GET ${pathname} status`);
    assertSecurityHeaders(getRes, `GET ${pathname}`);
    assert.equal(getRes.headers.get("Content-Type"), "text/plain; charset=utf-8");
    assert.equal(getRes.headers.get("Cache-Control"), "public, max-age=300");
    assert.equal(getRes.headers.get("Access-Control-Allow-Origin"), "*");
    assert.equal(await getRes.text(), expectedBody, `GET ${pathname} drifted from site${pathname}`);

    const headRes = await worker.fetch(new Request(`https://noegesis.com${pathname}`, { method: "HEAD" }), okEnv, {});
    assert.equal(headRes.status, 200, `HEAD ${pathname} status`);
    assert.deepEqual(
      [...headRes.headers].sort((a, b) => a[0].localeCompare(b[0])),
      [...getRes.headers].sort((a, b) => a[0].localeCompare(b[0])),
      `HEAD ${pathname} headers must exactly match GET headers`
    );
    assert.equal(await headRes.text(), "", `HEAD ${pathname} must have empty body`);
  }

  // 2. Fail-closed (AuditR10H): when ASSETS fails (500, 304, throws, or absent),
  //    Worker MUST return 5xx (503) and NEVER silently fall back to an embedded copy!
  const failingEnvs = [
    ["assets500", { SYNAPSE_KV: makeMemoryKV(), ASSETS: { async fetch() { return new Response("boom", { status: 500 }); } } }],
    ["assets304", { SYNAPSE_KV: makeMemoryKV(), ASSETS: { async fetch() { return new Response(null, { status: 304 }); } } }],
    ["assetsThrow", { SYNAPSE_KV: makeMemoryKV(), ASSETS: { async fetch() { throw new Error("assets down"); } } }],
    ["assetsMissing", { SYNAPSE_KV: makeMemoryKV() }],
  ];
  for (const [label, env] of failingEnvs) {
    for (const pathname of ["/.well-known/security.txt", "/.well-known/noegesis-signer.txt"]) {
      const g = await worker.fetch(new Request(`https://noegesis.com${pathname}`, { method: "GET" }), env, {});
      assert.equal(g.status, 503, `${label} GET ${pathname} must fail closed with 503 (got ${g.status})`);
      assertSecurityHeaders(g, `${label} GET ${pathname}`);
      assert.equal(g.headers.get("Cache-Control"), "no-store");
      const h = await worker.fetch(new Request(`https://noegesis.com${pathname}`, { method: "HEAD" }), env, {});
      assert.equal(h.status, 503, `${label} HEAD ${pathname} must fail closed with 503`);
      assert.equal(await h.text(), "", `${label} HEAD ${pathname} must have empty body`);
    }
  }

  // 3. Non-canonical paths MUST return 404 (not matched by well-known handler).
  const nfEnv = { SYNAPSE_KV: makeMemoryKV(), ASSETS: { async fetch() { return new Response("nf", { status: 404 }); } } };
  for (const p of ["/.well-known/security.txt/", "/.well-known/SECURITY.TXT", "/.well-known//security.txt", "/security.txt"]) {
    const r = await worker.fetch(new Request("https://noegesis.com" + p), nfEnv, {});
    assert.equal(r.status, 404, `non-canonical path ${p} must return 404`);
  }

  // 4. site/_headers MUST also declare /.well-known/* headers for direct Cloudflare Static Assets serving.
  const headersFile = fs.readFileSync(path.join(repoRoot, "site", "_headers"), "utf8");
  assert.match(headersFile, /^\/\.well-known\/\*/m);

  // 5. Strict RFC 9116 Expires validation on repo security.txt + adversarial inputs (AuditR10H).
  const enforceRenewal = process.env.ENFORCE_SECURITY_TXT_EXPIRY === "1";
  const repoCheck = validateRFC9116Expires(staticSecurityTxt, Date.now(), enforceRenewal);
  assert.equal(repoCheck.ok, true, `site/.well-known/security.txt failed RFC 9116 check: ${repoCheck.reason}`);

  const fixedNow = Date.parse("2026-12-10T00:00:00Z");
  const adversarialExpires = {
    tenYears: "Expires: 2036-12-01T00:00:00.000Z\n",
    nonRFC3339: "Expires: June 1, 2027\n",
    dupExpiresFirstFar: "Expires: 2027-06-01T00:00:00Z\nExpires: 2026-12-11T00:00:00Z\n",
    lowercaseField: "expires: 2027-06-01T00:00:00Z\n",
    noTZ: "Expires: 2027-06-01T00:00:00\n",
    invalidCalendarDay: "Expires: 2027-02-30T00:00:00Z\n",
  };
  for (const [name, sample] of Object.entries(adversarialExpires)) {
    const res = validateRFC9116Expires(sample, fixedNow, true);
    assert.equal(res.ok, false, `adversarial Expires case ${name} MUST be rejected`);
  }
  assert.equal(validateRFC9116Expires("Expires: 2027-01-01T00:00:00Z\n", fixedNow, true).ok, false, "<60d must fail when enforceRenewal=true");
  assert.equal(validateRFC9116Expires("Expires: 2027-01-01T00:00:00Z\n", fixedNow, false).ok, true, "<60d must not fail unrelated PRs when enforceRenewal=false");
});

test("Plan 01 (JS): site/vm.js decodeBrainNOE matches shared .noe v2 corpus in default and strict v11 modes", () => {
  const vmSrc = fs.readFileSync(path.join(repoRoot, "site", "vm.js"), "utf8");
  const ctx = {
    window: {},
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Int32Array,
    DataView,
    BigInt,
    Promise,
    Array,
    Math,
    Error,
  };
  vm.runInNewContext(vmSrc, ctx);
  const { decodeBrainNOE } = ctx.window.NoegesisVM;
  assert.equal(typeof decodeBrainNOE, "function");

  const corpusPath = path.join(repoRoot, "evalvm", "testdata", "noe_v2_codec_corpus.json");
  const corpus = JSON.parse(fs.readFileSync(corpusPath, "utf8"));
  assert.ok(Array.isArray(corpus.cases) && corpus.cases.length >= 30, "shared corpus must contain all Plan 01 cases");

  let saw99ByteBOM = false;
  for (const tc of corpus.cases) {
    const raw = Buffer.from(tc.hex, "hex");
    assert.equal(raw.length, tc.byte_len, `${tc.id}: byte_len mismatch`);
    const ab = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength);

    // 1. Default mode (no 2nd arg and explicit false): preserves v10 website behavior.
    if (tc.expect_v10_ok) {
      const def = decodeBrainNOE(ab);
      const defFalse = decodeBrainNOE(ab, false);
      assert.equal(def.name, defFalse.name, `${tc.id}: default vs false name mismatch`);
      if (Object.prototype.hasOwnProperty.call(tc, "js_default_decoded_name")) {
        assert.equal(
          def.name,
          tc.js_default_decoded_name,
          `${tc.id}: JS default mode must preserve TextDecoder BOM stripping (${JSON.stringify(tc.js_default_decoded_name)})`
        );
      }
      if (tc.id === "spec_99b_leading_bom") {
        saw99ByteBOM = true;
        assert.equal(def.name, "foo", "99B BOM vector must still decode to 'foo' in default JS mode");
      }
    } else {
      assert.throws(() => decodeBrainNOE(ab), `${tc.id}: default mode must reject illegal vector`);
      assert.throws(() => decodeBrainNOE(ab, false), `${tc.id}: explicit false mode must reject illegal vector`);
    }

    // 2. Wire v11 strict mode (boolean true and { strictV11: true }): rejects leading BOM and misaligned Q8/Q4 cols.
    if (tc.expect_v11_ok) {
      const s1 = decodeBrainNOE(ab, true);
      const s2 = decodeBrainNOE(ab, { strictV11: true });
      assert.equal(s1.name, s2.name, `${tc.id}: strict boolean vs options object mismatch`);
    } else {
      assert.throws(() => decodeBrainNOE(ab, true), `${tc.id}: strict v11 mode must reject vector`);
      assert.throws(() => decodeBrainNOE(ab, { strictV11: true }), `${tc.id}: strict options mode must reject vector`);
    }
  }
  assert.equal(saw99ByteBOM, true, "shared corpus must include spec_99b_leading_bom");

  // 3. All three existing site/brains/*.noe files must pass both default and strict v11 modes.
  for (const fname of ["gen0.noe", "gen1.noe", "gen2.noe"]) {
    const raw = fs.readFileSync(path.join(repoRoot, "site", "brains", fname));
    const ab = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength);
    const def = decodeBrainNOE(ab);
    const strict = decodeBrainNOE(ab, true);
    assert.equal(strict.name, def.name, `${fname}: strict name mismatch`);
    assert.equal(strict.byteLength, raw.length, `${fname}: byteLength mismatch`);
    assert.equal(strict.tensors.length, def.tensors.length, `${fname}: tensor count mismatch`);
  }
});

test("Empty relay stays offline until an authenticated pulse reaches KV", async () => {
  const env = { SYNAPSE_KV: makeMemoryKV(), SYNAPSE_INGEST_TOKEN: "local-test" };
  const get = () => worker.fetch(new Request("https://noegesis.com/synapse/pulse"), env, {});
  const empty = await get();
  assert.equal(empty.status, 404);
  assert.deepEqual(await empty.json(), { live: false, error: "no_pulse_yet" });
  const abort = new AbortController();
  const stream = await worker.fetch(new Request("https://noegesis.com/synapse/stream", { signal: abort.signal }), env, {});
  const reader = stream.body.getReader();
  try {
    const first = new TextDecoder().decode((await reader.read()).value);
    assert.match(first, /^event: heartbeat/);
    assert.match(first, /"live":false/);
  } finally {
    abort.abort();
    await reader.cancel();
  }
  const push = await worker.fetch(new Request("https://noegesis.com/synapse/ingest", {
    method: "POST",
    headers: { Authorization: "Bearer local-test", "Content-Type": "application/json" },
    body: JSON.stringify({ status: { height: 8, genesis_hash: "a".repeat(64), tip_hash: "b".repeat(64) } }),
  }), env, {});
  assert.equal(push.status, 200);
  const data = await (await get()).json();
  assert.equal(data.live, true);
  assert.equal(data.status.height, 8);
});

test("PWA activation preserves verified models only and keeps unrelated caches separate", async () => {
  const site = (file) => fs.readFileSync(path.join(repoRoot, "site", file));
  const stores = new Map();
  const caches = {
    keys: async () => [...stores.keys()],
    delete: async key => stores.delete(key),
    async open(key) {
      if (!stores.has(key)) {
        const entries = new Map();
        stores.set(key, {
          match: async name => entries.get(name)?.clone(),
          put: async (name, value) => entries.set(name, value),
        });
      }
      return stores.get(key);
    },
  };
  const unrelated = await caches.open("another-app");
  await unrelated.put("/notice", new Response("keep"));
  const old = await caches.open("noegesis-pwa-v28");
  const valid = site("brains/gen1.noe");
  const damaged = site("brains/gen2.noe");
  damaged[damaged.length - 1] ^= 1;
  await old.put("/brains/gen1.noe", new Response(valid));
  await old.put("/brains/gen2.noe", new Response(damaged));
  await old.put("/brains/gen0.noe", new Response(valid));
  await old.put("/download.html", new Response("old page"));
  const events = {};
  const ctx = vm.createContext({
    caches, crypto: globalThis.crypto, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView, URL,
    self: {
      addEventListener: (type, handler) => { events[type] = handler; },
      clients: { claim: async () => {} },
      location: { origin: "https://noegesis.com" },
    },
    importScripts: (...scripts) => scripts.forEach(file => vm.runInContext(site(file).toString(), ctx)),
  });
  vm.runInContext(site("sw.js").toString(), ctx);
  let done;
  events.activate({ waitUntil: promise => { done = promise; } });
  await done;
  const current = await caches.open(vm.runInContext("CACHE_NAME", ctx));
  assert.ok(!stores.has("noegesis-pwa-v28"));
  assert.equal(stores.get("another-app"), unrelated);
  assert.equal(await current.match("/download.html"), undefined);
  assert.equal(await current.match("/brains/gen0.noe"), undefined);
  assert.equal(await current.match("/brains/gen2.noe"), undefined);
  assert.deepEqual(Buffer.from(await (await current.match("/brains/gen1.noe")).arrayBuffer()), valid);
  for (const url of ["https://noegesis.com/synapse/pulse", "https://noegesis.com/synapse/stream", "https://other.example/file"]) {
    events.fetch({ request: new Request(url), respondWith: () => assert.fail("must bypass the service worker") });
  }
});

test("Explorer offline archive includes the displayed tip, parents, settlements and validators", () => {
  const context = { URL };
  vm.runInNewContext(fs.readFileSync(path.join(repoRoot, "site", "explorer.js"), "utf8"), context);
  const { snapshot } = context.__noegesisExplorerHelpers;
  const { status, blocks, epochs, validators, lineage } = snapshot;
  assert.equal(snapshot.live, false);
  assert.equal(snapshot.data_mode, "snapshot");
  assert.equal(Date.parse(snapshot.snapshot_meta.snapshot_at_utc), snapshot.pushed_at_unix * 1000);
  assert.equal(status.network_id, "noegesis-testnet-1");
  assert.equal(blocks.length, 12);
  assert.equal(blocks[0].height, status.height);
  assert.equal(blocks[0].hash, status.tip_hash);
  assert.equal(blocks[0].baseline_arch, status.baseline_arch_hash);
  for (const [i, block] of blocks.entries()) {
    assert.equal(block.height, 295 - i);
    if (i) assert.equal(block.hash, blocks[i - 1].prev_hash);
    assert.ok(block.timestamp <= snapshot.pushed_at_unix);
  }
  assert.equal(epochs.length, 24);
  assert.equal(epochs.at(-1).Epoch, status.epoch - 1);
  for (const model of lineage.slice(1)) {
    const result = epochs.find(row => row.Epoch === model.epoch);
    assert.equal(result.WinnerBrainName, model.name);
    assert.equal(result.BaselineAfterName, model.name);
  }
  assert.equal(validators.validators.length, validators.validator_count);
  assert.equal(validators.validator_count, 4);
});

test("An open explorer distinguishes stale relay data from an empty heartbeat and recovers", async () => {
  const elements = new Map();
  const listeners = {};
  function element(id) {
    if (id === "join-box") return null;
    if (!elements.has(id)) elements.set(id, {
      children: [], append(child) { this.children.push(child); },
      hidden: true, dataset: {}, value: "", classList: { toggle() {} },
      addEventListener() {}, setAttribute() {}, close() {},
    });
    return elements.get(id);
  }
  const context = {
    URL, URLSearchParams, AbortSignal, location: new URL("https://noegesis.com/explorer?gen=1"),
    document: {
      createElement: () => ({ firstChild: {}, lastChild: {} }),
      documentElement: {}, getElementById: element, querySelector: element,
      addEventListener() {}, querySelectorAll: () => [],
    },
    fetch: async () => ({ ok: false }),
    EventSource: class {
      addEventListener(name, fn) { listeners[name] = fn; }
    },
  };
  const site = (name) => fs.readFileSync(path.join(repoRoot, "site", name), "utf8");
  for (const file of ["models.js", "explorer.js"]) vm.runInNewContext(site(file), context);
  await new Promise(resolve => setImmediate(resolve));
  assert.match(element("archive-note").textContent, /^暂无实时上报。.*历史快照/);
  assert.match(element("connect-note").textContent, /暂无可用的公开节点数据/);
  const pulse = { data: JSON.stringify({ status: { network_id: "devnet", height: 42 }, live: true }) };
  listeners.pulse(pulse);
  listeners.heartbeat({ data: JSON.stringify({ live: false, age_seconds: 181 }) });
  assert.match(element("source-pill").textContent, /缓存/);
  assert.equal(element("archive-note").hidden, true);
  assert.equal(element("connect-note").textContent, "");
  listeners.heartbeat({ data: JSON.stringify({ live: false }) });
  assert.equal(element("archive-note").hidden, false);
  assert.match(element("archive-note").textContent, /暂无可用的公开节点数据/);
  assert.match(element("connect-note").textContent, /保留上次显示的记录/);
  assert.match(element("vitals-grid").innerHTML, /#42/);
  listeners.pulse(pulse);
  assert.equal(element("archive-note").hidden, true);
  assert.equal(element("connect-note").textContent, "");
  assert.doesNotMatch(element("source-pill").textContent, /缓存/);
});
