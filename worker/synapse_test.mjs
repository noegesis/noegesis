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

test("Worker review #1: wrangler.toml, worker/README.md, and deploy commit / genesis traceability", async () => {
  const tomlPath = path.join(repoRoot, "worker", "wrangler.toml");
  const readmePath = path.join(repoRoot, "worker", "README.md");
  assert.ok(fs.existsSync(tomlPath), "worker/wrangler.toml must exist");
  assert.ok(fs.existsSync(readmePath), "worker/README.md must exist");

  const toml = fs.readFileSync(tomlPath, "utf8");
  assert.match(toml, /main\s*=\s*"synapse\.js"/);
  assert.match(toml, /binding\s*=\s*"SYNAPSE_KV"/);
  assert.match(toml, /binding\s*=\s*"ASSETS"/);
  assert.match(toml, /WORKER_COMMIT\s*=/);
  assert.match(toml, /\[observability\]/);
  assert.match(toml, /\[observability\.traces\]/);
  // Secrets MUST NOT be committed in wrangler.toml
  assert.doesNotMatch(toml, /^\s*SYNAPSE_INGEST_TOKEN\s*=/m);

  const readme = fs.readFileSync(readmePath, "utf8");
  for (const needle of [
    "SYNAPSE_INGEST_TOKEN",
    "EXPECTED_GENESIS_HASH",
    "SYNAPSE_KV",
    "WORKER_COMMIT",
    "wrangler secret put",
    "wrangler rollback",
    "Rate limiting",
  ]) {
    assert.ok(readme.includes(needle), `worker/README.md missing section/term: ${needle}`);
  }

  const env = {
    SYNAPSE_KV: makeMemoryKV(),
    ASSETS: makeMockAssets(),
    WORKER_COMMIT: "6b978c2dead",
    EXPECTED_GENESIS_HASH: "a1b2c3d4e5f60708",
  };
  const signerRes = await worker.fetch(new Request("https://noegesis.com/.well-known/noegesis-signer.txt"), env, {});
  assert.equal(signerRes.status, 200);
  assert.equal(signerRes.headers.get("X-Worker-Commit"), "6b978c2dead");
  const signerBody = await signerRes.text();
  assert.match(signerBody, /worker_commit=6b978c2dead/);
  assert.match(signerBody, /expected_genesis_hash=a1b2c3d4e5f60708/);

  const homeRes = await worker.fetch(new Request("https://noegesis.com/"), env, {});
  assert.equal(homeRes.headers.get("X-Worker-Commit"), "6b978c2dead");

  // Malformed WORKER_COMMIT must not be reflected in headers
  const badCommitEnv = { ...env, WORKER_COMMIT: "bad\r\nX-Injected: 1" };
  const badRes = await worker.fetch(new Request("https://noegesis.com/"), badCommitEnv, {});
  assert.equal(badRes.headers.get("X-Worker-Commit"), null);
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

test("Worker review #6: short-TTL read cache collapses KV reads across pulse & SSE and invalidates on ingest", async () => {
  const kv = makeMemoryKV();
  // Seed cold KV directly (simulating cold isolate with existing KV record)
  await kv.put(
    "synapse:latest",
    JSON.stringify({
      schema: "noegesis/synapse-pulse/v1",
      pushed_at_unix: Math.floor(Date.now() / 1000),
      active_neurons: 2,
      status: { genesis_hash: "gen_cache", height: 10, tip_hash: "tip10" },
    })
  );
  kv.getCount = 0;

  // Mock Cloudflare caches.default to verify Cache API integration as well
  const edgeStore = new Map();
  let edgePutCount = 0;
  let edgeDeleteCount = 0;
  const origCaches = globalThis.caches;
  globalThis.caches = {
    default: {
      async match(key) {
        const hit = edgeStore.get(String(key));
        return hit ? hit.clone() : undefined;
      },
      async put(key, resp) {
        edgePutCount++;
        edgeStore.set(String(key), resp.clone());
      },
      async delete(key) {
        edgeDeleteCount++;
        return edgeStore.delete(String(key));
      },
    },
  };

  try {
    const env = {
      SYNAPSE_KV: kv,
      ASSETS: makeMockAssets(),
      SYNAPSE_INGEST_TOKEN: "test-secret-token",
    };

    // 10 pulse requests + 2 SSE initial reads within 3s TTL should collapse to 1 KV read total
    for (let i = 0; i < 10; i++) {
      const r = await worker.fetch(new Request("https://noegesis.com/synapse/pulse"), env, {});
      assert.equal(r.status, 200);
      assert.equal((await r.json()).status.height, 10);
    }

    for (let s = 0; s < 2; s++) {
      const ac = new AbortController();
      const sseRes = await worker.fetch(
        new Request("https://noegesis.com/synapse/stream", { signal: ac.signal }),
        env,
        {}
      );
      assert.equal(sseRes.status, 200);
      const reader = sseRes.body.getReader();
      const { value } = await reader.read();
      ac.abort();
      reader.releaseLock();
      const chunk = new TextDecoder().decode(value);
      assert.match(chunk, /event: pulse/);
      assert.match(chunk, /"height":10/);
    }

    assert.equal(kv.getCount, 1, `expected 1 KV.get across 12 public reads within TTL, got ${kv.getCount}`);
    assert.equal(edgePutCount, 1, "caches.default.put should be populated on KV miss");

    // Ingesting height 11 must immediately invalidate/refresh cache so reads see height 11 right away
    const ingestRes = await worker.fetch(
      new Request("https://noegesis.com/synapse/ingest", {
        method: "POST",
        headers: {
          Authorization: "Bearer test-secret-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          active_neurons: 3,
          status: { genesis_hash: "gen_cache", height: 11, tip_hash: "tip11" },
        }),
      }),
      env,
      {}
    );
    assert.equal(ingestRes.status, 200);
    assert.ok(edgeDeleteCount >= 1, "handleIngest must invalidate caches.default");

    const kvGetsBeforeFreshRead = kv.getCount;
    const fresh = await (await worker.fetch(new Request("https://noegesis.com/synapse/pulse"), env, {})).json();
    assert.equal(fresh.status.height, 11);
    assert.equal(fresh.status.tip_hash, "tip11");
    assert.equal(kv.getCount, kvGetsBeforeFreshRead, "primed cache serves fresh height 11 without extra KV read");
  } finally {
    globalThis.caches = origCaches;
  }
});
