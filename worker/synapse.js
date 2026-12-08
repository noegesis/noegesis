// Noegesis Synapse Pulse Edge Worker
// Outbound-pushed, privacy-sanitized Neural Pulses served via HTTPS + SSE (EventSource).
// Security & credibility invariants:
// - Every response (API, well-known, static assets, errors) carries strict security headers.
// - POST /synapse/ingest rejects wildcard CORS, enforces application/json, and blocks silent genesis switching.
// - Single-publisher provenance metadata is attached explicitly for transparent UI disclosure.

const KV_KEY = "synapse:latest";
const MAX_INGEST_BYTES = 512 * 1024;
const LIVE_WINDOW_SECONDS = 180;
const RESET_NOTICE_TTL_SECONDS = 86400;

const READ_CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self' http://127.0.0.1:* http://localhost:* http://[::1]:*",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
].join("; ");

const SECURITY_HEADERS = {
  "Content-Security-Policy": CONTENT_SECURITY_POLICY,
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

function withSecurityHeaders(response, extraHeaders = {}) {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  for (const [k, v] of Object.entries(extraHeaders)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function jsonResponse(obj, status = 200, extraHeaders = {}, allowCors = false) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...SECURITY_HEADERS,
      ...(allowCors ? READ_CORS_HEADERS : {}),
      ...extraHeaders,
    },
  });
}

async function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length === 0 || b.length === 0) {
    return false;
  }
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const va = new Uint8Array(ha);
  const vb = new Uint8Array(hb);
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(va, vb);
  }
  let diff = 0;
  for (let i = 0; i < va.length; i++) diff |= va[i] ^ vb[i];
  return diff === 0;
}

function sanitizeHrefPath(raw) {
  if (typeof raw !== "string") return "";
  const s = raw.trim();
  if (/^brains\/[a-zA-Z0-9._-]+$/.test(s)) return s;
  return "";
}

function sanitizePulse(raw) {
  if (!raw || typeof raw !== "object" || !raw.status || typeof raw.status !== "object") {
    return null;
  }
  const st = { ...raw.status };
  // Defense-in-depth: strip any host filesystem paths or private network addresses
  delete st.data_dir;
  delete st.identity_file;
  delete st.p2p_addr;
  delete st.known_peers;

  const nowUnix = Math.floor(Date.now() / 1000);
  const peerCount = Number(st.peer_count || 0);
  const activeNeurons = Math.max(1, Number(raw.active_neurons || (peerCount + 1)));

  let formalExam = null;
  if (raw.formal_exam && typeof raw.formal_exam === "object") {
    formalExam = {
      ...raw.formal_exam,
      sample_tasks: Array.isArray(raw.formal_exam.sample_tasks)
        ? raw.formal_exam.sample_tasks.slice(0, 14)
        : [],
    };
  }

  const lineage = Array.isArray(raw.lineage)
    ? raw.lineage.slice(-32).map((entry) => {
        if (!entry || typeof entry !== "object") return entry;
        const cleaned = { ...entry };
        if (cleaned.file !== undefined) {
          const safeFile = sanitizeHrefPath(cleaned.file);
          if (safeFile) cleaned.file = safeFile;
          else delete cleaned.file;
        }
        return cleaned;
      })
    : [];

  const sourceMeta = {
    publisher_model: "single_authenticated_relay",
    active_neurons_self_reported: true,
    browser_signature_verified: false,
    source_node_address: typeof st.node_address === "string" ? st.node_address : "",
    source_validator_address: typeof st.validator_address === "string" ? st.validator_address : "",
    genesis_hash: typeof st.genesis_hash === "string" ? st.genesis_hash : "",
    genesis_anchor: typeof st.genesis_anchor === "string" ? st.genesis_anchor : "",
    client_version: typeof st.client_version === "string" ? st.client_version : "",
    client_commit: typeof st.client_commit === "string" ? st.client_commit : "",
  };

  return {
    schema: "noegesis/synapse-pulse/v1",
    pushed_at_unix: nowUnix,
    active_neurons: activeNeurons,
    source_meta: sourceMeta,
    status: st,
    validators: raw.validators || null,
    lineage,
    epochs: Array.isArray(raw.epochs) ? raw.epochs.slice(-24) : [],
    blocks: Array.isArray(raw.blocks) ? raw.blocks.slice(-16) : [],
    bounties: Array.isArray(raw.bounties) ? raw.bounties.slice(-20) : [],
    storage: raw.storage || null,
    exam_bundle: raw.exam_bundle && typeof raw.exam_bundle === "object" ? raw.exam_bundle : null,
    formal_exam: formalExam,
  };
}

function decoratePulse(pulse) {
  const nowUnix = Math.floor(Date.now() / 1000);
  const age = Math.max(0, nowUnix - Number(pulse.pushed_at_unix || 0));
  const st = pulse.status || {};
  const sourceMeta = pulse.source_meta || {
    publisher_model: "single_authenticated_relay",
    active_neurons_self_reported: true,
    browser_signature_verified: false,
    source_node_address: typeof st.node_address === "string" ? st.node_address : "",
    source_validator_address: typeof st.validator_address === "string" ? st.validator_address : "",
    genesis_hash: typeof st.genesis_hash === "string" ? st.genesis_hash : "",
    genesis_anchor: typeof st.genesis_anchor === "string" ? st.genesis_anchor : "",
    client_version: typeof st.client_version === "string" ? st.client_version : "",
    client_commit: typeof st.client_commit === "string" ? st.client_commit : "",
  };
  return {
    ...pulse,
    source_meta: sourceMeta,
    age_seconds: age,
    live: age <= LIVE_WINDOW_SECONDS,
  };
}

async function handleIngest(request, env) {
  const expected = env.SYNAPSE_INGEST_TOKEN || "";
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!(await constantTimeEqual(token, expected))) {
    return jsonResponse({ error: "unauthorized synapse publisher" }, 401);
  }

  const contentType = (request.headers.get("Content-Type") || "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    return jsonResponse({ error: "Content-Type must be application/json" }, 415);
  }

  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > MAX_INGEST_BYTES) {
    return jsonResponse({ error: "pulse payload exceeds 512 KiB limit" }, 413);
  }

  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > MAX_INGEST_BYTES) {
    return jsonResponse({ error: "pulse payload exceeds 512 KiB limit" }, 413);
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return jsonResponse({ error: "invalid JSON pulse payload" }, 400);
  }

  const clean = sanitizePulse(parsed);
  if (!clean) {
    return jsonResponse({ error: "missing status object in pulse" }, 400);
  }

  const incomingGenesis = typeof clean.status.genesis_hash === "string" ? clean.status.genesis_hash.trim() : "";
  const pinnedGenesis = typeof env.EXPECTED_GENESIS_HASH === "string" ? env.EXPECTED_GENESIS_HASH.trim() : "";
  if (pinnedGenesis && incomingGenesis !== pinnedGenesis) {
    return jsonResponse(
      {
        error: "genesis_hash_mismatch",
        expected_genesis_hash: pinnedGenesis,
        received_genesis_hash: incomingGenesis,
      },
      409
    );
  }

  // Enforce monotonic height and block silent genesis_hash switching unless explicitly authorized.
  const prevRaw = await env.SYNAPSE_KV.get(KV_KEY);
  if (prevRaw) {
    try {
      const prev = JSON.parse(prevRaw);
      const prevGenesis = typeof prev?.status?.genesis_hash === "string" ? prev.status.genesis_hash.trim() : "";
      if (prevGenesis && incomingGenesis !== prevGenesis) {
        const allowReset = (request.headers.get("X-Allow-Genesis-Reset") || "").trim().toLowerCase() === "true";
        if (!allowReset) {
          return jsonResponse(
            {
              error: "genesis_hash_changed",
              previous_genesis_hash: prevGenesis,
              received_genesis_hash: incomingGenesis,
              hint: "Silent chain switching is blocked. Pass X-Allow-Genesis-Reset: true to record an explicit network reset.",
            },
            409
          );
        }
        clean.genesis_reset = {
          previous_genesis_hash: prevGenesis,
          new_genesis_hash: incomingGenesis,
          reset_at_unix: clean.pushed_at_unix,
        };
      } else if (
        prevGenesis &&
        prevGenesis === incomingGenesis &&
        Number(clean.status.height || 0) < Number(prev.status.height || 0)
      ) {
        return jsonResponse({ ok: true, ignored: "stale_height", height: prev.status.height }, 200);
      } else if (
        prev?.genesis_reset &&
        clean.pushed_at_unix - Number(prev.genesis_reset.reset_at_unix || 0) < RESET_NOTICE_TTL_SECONDS
      ) {
        clean.genesis_reset = prev.genesis_reset;
      }
    } catch {
      // Ignore corrupt prior record and overwrite cleanly
    }
  }

  await env.SYNAPSE_KV.put(KV_KEY, JSON.stringify(clean), { expirationTtl: 86400 });
  return jsonResponse({
    ok: true,
    height: clean.status.height,
    epoch: clean.status.epoch,
    generation: clean.status.generation,
    active_neurons: clean.active_neurons,
    genesis_hash: incomingGenesis,
    genesis_reset: clean.genesis_reset || null,
    pushed_at_unix: clean.pushed_at_unix,
  });
}

async function handlePulseGet(env) {
  const raw = await env.SYNAPSE_KV.get(KV_KEY);
  if (!raw) {
    return jsonResponse({ live: false, error: "no_pulse_yet" }, 404, {}, true);
  }
  try {
    return jsonResponse(decoratePulse(JSON.parse(raw)), 200, {}, true);
  } catch {
    return jsonResponse({ live: false, error: "corrupt_pulse" }, 500, {}, true);
  }
}

function handleSynapseStream(request, env) {
  const enc = new TextEncoder();
  let closed = false;
  request.signal.addEventListener("abort", () => {
    closed = true;
  });

  const stream = new ReadableStream({
    async start(controller) {
      const sendEvent = (event, dataObj) => {
        if (closed) return;
        const frame = `event: ${event}\ndata: ${JSON.stringify(dataObj)}\n\n`;
        controller.enqueue(enc.encode(frame));
      };

      let lastKey = "";
      // Push initial state immediately, then emit live SSE pulses for up to ~48s
      // (browsers transparently reconnect EventSource after stream rotation).
      for (let tick = 0; tick < 16 && !closed; tick++) {
        try {
          const raw = await env.SYNAPSE_KV.get(KV_KEY);
          if (raw) {
            const p = decoratePulse(JSON.parse(raw));
            const sig = `${p.status?.genesis_hash}:${p.status?.height}:${p.status?.tip_hash}:${p.active_neurons}:${p.pushed_at_unix}`;
            if (tick === 0 || sig !== lastKey) {
              lastKey = sig;
              sendEvent("pulse", p);
            } else if (tick % 4 === 0) {
              sendEvent("heartbeat", { ts: Math.floor(Date.now() / 1000), live: p.live, age_seconds: p.age_seconds });
            }
          } else if (tick === 0) {
            sendEvent("heartbeat", { ts: Math.floor(Date.now() / 1000), live: false });
          }
        } catch {
          // Keep stream alive across transient KV read hiccups
        }
        if (closed || tick === 15) break;
        await new Promise((resolve) => setTimeout(resolve, 3000));
      }
      if (!closed) {
        try {
          controller.close();
        } catch {
          // Already closed
        }
      }
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      ...SECURITY_HEADERS,
      ...READ_CORS_HEADERS,
    },
  });
}

export default {
  async fetch(request, env, _ctx) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS" && (url.pathname === "/synapse/pulse" || url.pathname === "/synapse/stream" || url.pathname === "/.well-known/noegesis-signer.txt")) {
      return new Response(null, {
        status: 204,
        headers: {
          ...SECURITY_HEADERS,
          ...READ_CORS_HEADERS,
        },
      });
    }

    if (url.pathname === "/.well-known/noegesis-signer.txt" && request.method === "GET") {
      const body = [
        "# Noegesis Official Release Signer Fingerprint (Website HTTPS Mirror)",
        "# Trust boundary: served from noegesis.com (shares repository/Cloudflare deployment trust root with the website).",
        "# It is NOT independent of repo/website admin compromise. Cross-verify with GitHub Release SHA256SUMS.txt,",
        "# GitHub OIDC build attestations (gh attestation verify), signed Git tags, and planned DNSSEC DNS TXT.",
        "algorithm=FIPS-204-ML-DSA-65",
        "signer_address=noe1_f8ee8d89bc172ccf27a519d9a61f4862401017c96b9d835cbf454d7c0030b995",
        "signer_hex=f8ee8d89bc172ccf27a519d9a61f4862401017c96b9d835cbf454d7c0030b995",
        "derivation=SHA256(\"noegesis/v0/addr\\0\" || ml_dsa_65_pubkey_1952B)",
        "trust_scope=same_origin_website_mirror",
        "security_page=https://noegesis.com/security.html",
        "",
      ].join("\n");
      return new Response(body, {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=300",
          ...SECURITY_HEADERS,
          ...READ_CORS_HEADERS,
        },
      });
    }

    if (url.pathname === "/synapse/pulse" && request.method === "GET") {
      return handlePulseGet(env);
    }
    if (url.pathname === "/synapse/stream" && request.method === "GET") {
      return handleSynapseStream(request, env);
    }
    if (url.pathname === "/synapse/ingest" && request.method === "POST") {
      return handleIngest(request, env);
    }

    if (env.ASSETS) {
      const assetResp = await env.ASSETS.fetch(request);
      const extra = url.pathname.startsWith("/brains/")
        ? { "Cache-Control": "public, max-age=300, must-revalidate" }
        : {};
      return withSecurityHeaders(assetResp, extra);
    }
    return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
  },
};
