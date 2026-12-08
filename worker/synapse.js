// Noegesis Synapse Pulse Edge Worker
// Outbound-pushed, privacy-sanitized Neural Pulses served via HTTPS + SSE (EventSource).
// Security & credibility invariants:
// - Every response (API, well-known, static assets, errors) carries strict security headers.
// - POST /synapse/ingest rejects wildcard CORS, enforces application/json, validates strict schema allowlists,
//   bounds active_neurons, blocks silent genesis switching, and rejects conflicting tip_hash at the same height.
// - Public read paths (/synapse/pulse, /synapse/stream) read through a short-TTL edge/isolate cache
//   to prevent KV read-cost amplification, invalidated immediately on ingest.

const KV_KEY = "synapse:latest";
const MAX_INGEST_BYTES = 512 * 1024;
const LIVE_WINDOW_SECONDS = 180;
const RESET_NOTICE_TTL_SECONDS = 86400;
const MAX_ACTIVE_NEURONS = 1_000_000;
const PULSE_CACHE_TTL_SECONDS = 3;
const PULSE_CACHE_TTL_MS = PULSE_CACHE_TTL_SECONDS * 1000;
const INTERNAL_CACHE_URL = "https://synapse-cache.noegesis.internal/v1/synapse/latest";

const SAFE_MAP_KEY_RE = /^[a-zA-Z0-9._-]{1,32}$/;
const SAFE_COMMIT_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const SAFE_GENESIS_RE = /^[a-zA-Z0-9._-]{1,128}$/;

// Public read-through cache scoped per KVNamespace instance (never stores per-user/request state).
const isolatePulseCache = new WeakMap();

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

function getWorkerCommit(env) {
  const raw = typeof env?.WORKER_COMMIT === "string" ? env.WORKER_COMMIT.trim() : "";
  return SAFE_COMMIT_RE.test(raw) ? raw : "";
}

function getPinnedGenesis(env) {
  const raw = typeof env?.EXPECTED_GENESIS_HASH === "string" ? env.EXPECTED_GENESIS_HASH.trim() : "";
  return SAFE_GENESIS_RE.test(raw) ? raw : "";
}

function deployTraceHeaders(env) {
  const commit = getWorkerCommit(env);
  return commit ? { "X-Worker-Commit": commit } : {};
}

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

// --- Strict schema allowlist helpers ---

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function sanitizeString(v, maxLen = 256, allowNewlines = false) {
  if (typeof v !== "string") return undefined;
  // Strip control characters (keeping \n and \t only when explicitly allowed for sample tasks)
  const cleaned = allowNewlines
    ? v.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    : v.replace(/[\x00-\x1f\x7f]/g, "");
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

function sanitizeBool(v) {
  return typeof v === "boolean" ? v : undefined;
}

function sanitizeInt(v, min = 0, max = Number.MAX_SAFE_INTEGER) {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max) {
    return undefined;
  }
  return v;
}

function sanitizeNum(v, min = 0, max = 1e15) {
  if (typeof v !== "number" || !Number.isFinite(v) || v < min || v > max) {
    return undefined;
  }
  return v;
}

function sanitizeHrefPath(raw) {
  if (typeof raw !== "string") return "";
  const s = raw.trim();
  if (/^brains\/[a-zA-Z0-9._-]+$/.test(s)) return s;
  return "";
}

function sanitizeAddress(v) {
  if (typeof v === "string") {
    return sanitizeString(v, 128);
  }
  // Go crypto.Address ([32]byte) serializes as a 32-element byte array in encoding/json.
  if (
    Array.isArray(v) &&
    v.length === 32 &&
    v.every((b) => typeof b === "number" && Number.isInteger(b) && b >= 0 && b <= 255)
  ) {
    return v.slice();
  }
  return undefined;
}

function sanitizeSafeCountMap(raw, maxKeys = 32) {
  if (!isPlainObject(raw)) return undefined;
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (count >= maxKeys) break;
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    if (!SAFE_MAP_KEY_RE.test(k)) continue;
    const n = sanitizeInt(v, 0);
    if (n !== undefined) {
      out[k] = n;
      count++;
    }
  }
  return out;
}

function assignDefined(target, key, value) {
  if (value !== undefined) {
    target[key] = value;
  }
}

function sanitizeUpgradeStatus(raw) {
  if (!isPlainObject(raw)) return undefined;
  const out = {};
  assignDefined(out, "network_id", sanitizeString(raw.network_id, 64));
  assignDefined(out, "local_protocol_version", sanitizeInt(raw.local_protocol_version, 0, 1_000_000));
  assignDefined(out, "local_client_version", sanitizeString(raw.local_client_version, 64));
  assignDefined(out, "connected_peers", sanitizeInt(raw.connected_peers, 0, 1_000_000));
  assignDefined(out, "higher_version_peers", sanitizeInt(raw.higher_version_peers, 0, 1_000_000));
  assignDefined(out, "highest_peer_protocol", sanitizeInt(raw.highest_peer_protocol, 0, 1_000_000));
  assignDefined(out, "highest_peer_client", sanitizeString(raw.highest_peer_client, 64));
  assignDefined(out, "upgrade_recommended", sanitizeBool(raw.upgrade_recommended));
  assignDefined(out, "upgrade_required", sanitizeBool(raw.upgrade_required));
  assignDefined(out, "notice", sanitizeString(raw.notice, 256));
  return out;
}

function sanitizeStatus(raw) {
  if (!isPlainObject(raw)) return null;
  const out = {};

  // Strings (explicit allowlist; host paths / peer lists / keys are never copied)
  const stringLimits = {
    network: 64,
    network_id: 64,
    genesis_hash: 128,
    genesis_anchor: 256,
    corpus_root: 128,
    client_version: 64,
    client_commit: 64,
    tip_hash: 128,
    stage: 64,
    baseline_name: 128,
    baseline_arch_hash: 128,
    baseline_weight_root: 128,
    node_address: 128,
    node_address_hex: 128,
    validator_address: 128,
    validator_address_hex: 128,
    sync_warning: 256,
  };
  for (const [k, maxLen] of Object.entries(stringLimits)) {
    assignDefined(out, k, sanitizeString(raw[k], maxLen));
  }

  for (const k of ["zero_premine", "bootstrap_open", "isolated", "chain_verified"]) {
    assignDefined(out, k, sanitizeBool(raw[k]));
  }

  assignDefined(out, "bootstrap_difficulty_bits", sanitizeInt(raw.bootstrap_difficulty_bits, 0, 255));
  for (const k of [
    "free_slots_used",
    "pending_free_slots",
    "free_slots_max",
    "tier_id",
    "min_bond_noets",
    "protocol_version",
    "height",
    "epoch",
    "h_start",
    "h_commit",
    "h_exam",
    "h_reveal",
    "h_final",
    "mempool_count",
    "generation",
    "baseline_gas_per_token",
    "storage_chunks",
    "storage_bytes",
    "peer_count",
  ]) {
    assignDefined(out, k, sanitizeInt(raw[k], 0));
  }

  assignDefined(out, "baseline_loss_micro_nats", sanitizeInt(raw.baseline_loss_micro_nats, -1e15, 1e15));

  for (const k of [
    "baseline_bits_per_byte",
    "baseline_memory_kib",
    "circulating_noe",
    "total_minted_noe",
    "total_burned_noe",
    "remaining_reserve_noe",
  ]) {
    assignDefined(out, k, sanitizeNum(raw[k], 0, 1e15));
  }

  if (raw.upgrade !== undefined) {
    assignDefined(out, "upgrade", sanitizeUpgradeStatus(raw.upgrade));
  }

  return out;
}

function sanitizeValidators(raw) {
  if (!isPlainObject(raw)) return null;
  const out = {};
  assignDefined(out, "bft_active", sanitizeBool(raw.bft_active));
  assignDefined(out, "dynamic_bft_enabled", sanitizeBool(raw.dynamic_bft_enabled));
  assignDefined(out, "validator_count", sanitizeInt(raw.validator_count, 0, 100_000));
  assignDefined(out, "total_stake_noe", sanitizeNum(raw.total_stake_noe, 0, 1e15));
  assignDefined(out, "quorum_power", sanitizeInt(raw.quorum_power, 0));
  assignDefined(out, "min_validator_stake", sanitizeNum(raw.min_validator_stake, 0, 1e15));
  assignDefined(out, "fee_burn_bps", sanitizeInt(raw.fee_burn_bps, 0, 10_000));
  assignDefined(out, "fee_proposer_share_bps", sanitizeInt(raw.fee_proposer_share_bps, 0, 10_000));
  assignDefined(out, "total_proposer_fees", sanitizeNum(raw.total_proposer_fees, 0, 1e15));
  assignDefined(out, "next_proposer", sanitizeString(raw.next_proposer, 128));

  if (Array.isArray(raw.validators)) {
    const list = [];
    for (const item of raw.validators.slice(0, 256)) {
      if (!isPlainObject(item)) continue;
      const v = {};
      assignDefined(v, "address", sanitizeString(item.address, 128));
      assignDefined(v, "voting_power", sanitizeInt(item.voting_power, 0));
      assignDefined(v, "stake_noe", sanitizeNum(item.stake_noe, 0, 1e15));
      assignDefined(v, "onchain_staked_noe", sanitizeNum(item.onchain_staked_noe, 0, 1e15));
      assignDefined(v, "stake_source", sanitizeString(item.stake_source, 64));
      assignDefined(v, "share_pct", sanitizeNum(item.share_pct, 0, 100));
      list.push(v);
    }
    out.validators = list;
  } else if (raw.validators === null) {
    out.validators = null;
  }

  return out;
}

function sanitizeLineage(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const entry of raw.slice(-32)) {
    if (!isPlainObject(entry)) continue;
    const item = {};
    assignDefined(item, "generation", sanitizeInt(entry.generation, 0));
    assignDefined(item, "epoch", sanitizeInt(entry.epoch, 0));
    assignDefined(item, "name", sanitizeString(entry.name, 128));
    assignDefined(item, "winner", sanitizeString(entry.winner, 128));
    assignDefined(item, "incumbent_loss_micro_nats", sanitizeInt(entry.incumbent_loss_micro_nats, -1e15, 1e15));
    assignDefined(item, "incumbent_bits_per_byte", sanitizeNum(entry.incumbent_bits_per_byte, 0, 1e6));
    assignDefined(item, "loss_micro_nats", sanitizeInt(entry.loss_micro_nats, -1e15, 1e15));
    assignDefined(item, "bits_per_byte", sanitizeNum(entry.bits_per_byte, 0, 1e6));
    assignDefined(item, "delta_l_micro_nats", sanitizeInt(entry.delta_l_micro_nats, -1e15, 1e15));
    assignDefined(item, "delta_l_bits_per_byte", sanitizeNum(entry.delta_l_bits_per_byte, -1e6, 1e6));
    assignDefined(item, "gas_per_token", sanitizeInt(entry.gas_per_token, 0));
    assignDefined(item, "memory_kib", sanitizeNum(entry.memory_kib, 0, 1e12));
    assignDefined(item, "arch_hash", sanitizeString(entry.arch_hash, 128));
    assignDefined(item, "weight_root", sanitizeString(entry.weight_root, 128));
    assignDefined(item, "minted_noe", sanitizeNum(entry.minted_noe, 0, 1e15));
    if (entry.file !== undefined) {
      const safeFile = sanitizeHrefPath(entry.file);
      if (safeFile) item.file = safeFile;
    }
    out.push(item);
  }
  return out;
}

function sanitizeChallenge(raw) {
  if (!isPlainObject(raw)) return null;
  const out = {};
  assignDefined(out, "Claimant", sanitizeAddress(raw.Claimant));
  assignDefined(out, "Challenger", sanitizeAddress(raw.Challenger));
  assignDefined(out, "Rounds", sanitizeInt(raw.Rounds, 0, 10_000));
  assignDefined(out, "DisputedStep", sanitizeInt(raw.DisputedStep, 0));
  assignDefined(out, "ClaimantDishonest", sanitizeBool(raw.ClaimantDishonest));
  assignDefined(out, "SlashedAmount", sanitizeInt(raw.SlashedAmount, 0));
  assignDefined(out, "BurnedAmount", sanitizeInt(raw.BurnedAmount, 0));
  assignDefined(out, "ChallengerRewarded", sanitizeInt(raw.ChallengerRewarded, 0));
  assignDefined(out, "Details", sanitizeString(raw.Details, 256));
  return out;
}

function sanitizeEpochs(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const ep of raw.slice(-24)) {
    if (!isPlainObject(ep)) continue;
    const item = {};
    assignDefined(item, "Epoch", sanitizeInt(ep.Epoch, 0));
    assignDefined(item, "TierName", sanitizeString(ep.TierName, 64));
    assignDefined(item, "BaselineBeforeName", sanitizeString(ep.BaselineBeforeName, 128));
    assignDefined(item, "BaselineAfterName", sanitizeString(ep.BaselineAfterName, 128));
    assignDefined(item, "BaselineFullLoss", sanitizeInt(ep.BaselineFullLoss, -1e15, 1e15));
    assignDefined(item, "BaselineCanaryLoss", sanitizeInt(ep.BaselineCanaryLoss, -1e15, 1e15));
    assignDefined(item, "Breakthrough", sanitizeBool(ep.Breakthrough));
    if (ep.WinnerAddr === null) {
      item.WinnerAddr = null;
    } else {
      assignDefined(item, "WinnerAddr", sanitizeAddress(ep.WinnerAddr));
    }
    assignDefined(item, "WinnerBrainName", sanitizeString(ep.WinnerBrainName, 128));
    assignDefined(item, "WinnerFullLoss", sanitizeInt(ep.WinnerFullLoss, -1e15, 1e15));
    assignDefined(item, "DeltaLMicroNats", sanitizeInt(ep.DeltaLMicroNats, -1e15, 1e15));
    assignDefined(item, "WinnerRQ16", sanitizeInt(ep.WinnerRQ16, -1e15, 1e15));
    assignDefined(item, "SignificancePassed", sanitizeBool(ep.SignificancePassed));
    assignDefined(item, "MintedNoets", sanitizeInt(ep.MintedNoets, 0));
    assignDefined(item, "TotalBurnedInEpoch", sanitizeInt(ep.TotalBurnedInEpoch, 0));
    if (Array.isArray(ep.Challenges)) {
      item.Challenges = ep.Challenges.slice(0, 32).map(sanitizeChallenge).filter(Boolean);
    } else if (ep.Challenges === null) {
      item.Challenges = null;
    }
    assignDefined(item, "Ratcheted", sanitizeBool(ep.Ratcheted));
    assignDefined(item, "DedupSavedBytes", sanitizeInt(ep.DedupSavedBytes, 0));
    assignDefined(item, "GCReclaimedChunks", sanitizeInt(ep.GCReclaimedChunks, 0));
    assignDefined(item, "GCReclaimedBytes", sanitizeInt(ep.GCReclaimedBytes, 0));
    if (Array.isArray(ep.SlashedFreeSlotMiners)) {
      item.SlashedFreeSlotMiners = ep.SlashedFreeSlotMiners
        .slice(0, 64)
        .map(sanitizeAddress)
        .filter((a) => a !== undefined);
    } else if (ep.SlashedFreeSlotMiners === null) {
      item.SlashedFreeSlotMiners = null;
    }
    out.push(item);
  }
  return out;
}

function sanitizeBlocks(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const blk of raw.slice(-16)) {
    if (!isPlainObject(blk)) continue;
    const item = {};
    assignDefined(item, "height", sanitizeInt(blk.height, 0));
    assignDefined(item, "round", sanitizeInt(blk.round, 0, 1_000_000));
    assignDefined(item, "epoch", sanitizeInt(blk.epoch, 0));
    assignDefined(item, "hash", sanitizeString(blk.hash, 128));
    assignDefined(item, "prev_hash", sanitizeString(blk.prev_hash, 128));
    assignDefined(item, "exam_root", sanitizeString(blk.exam_root, 128));
    assignDefined(item, "tx_count", sanitizeInt(blk.tx_count, 0, 1_000_000));
    assignDefined(item, "qc_votes", sanitizeInt(blk.qc_votes, 0, 100_000));
    assignDefined(item, "proposer", sanitizeString(blk.proposer, 128));
    assignDefined(item, "timestamp", sanitizeInt(blk.timestamp, 0));
    assignDefined(item, "baseline_arch", sanitizeString(blk.baseline_arch, 128));
    out.push(item);
  }
  return out;
}

function sanitizeBounties(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const b of raw.slice(-20)) {
    if (!isPlainObject(b)) continue;
    const item = {};
    assignDefined(item, "id", sanitizeInt(b.id, 0));
    assignDefined(item, "title", sanitizeString(b.title, 256));
    assignDefined(item, "sponsor", sanitizeString(b.sponsor, 128));
    assignDefined(item, "mode", sanitizeString(b.mode, 64));
    assignDefined(item, "reward_noe", sanitizeNum(b.reward_noe, 0, 1e15));
    assignDefined(item, "max_loss_micro_nats", sanitizeInt(b.max_loss_micro_nats, -1e15, 1e15));
    assignDefined(item, "status", sanitizeString(b.status, 64));
    assignDefined(item, "suite_commitment", sanitizeString(b.suite_commitment, 128));
    assignDefined(item, "winner", sanitizeString(b.winner, 128));
    assignDefined(item, "winner_brain", sanitizeString(b.winner_brain, 128));
    assignDefined(item, "winner_loss", sanitizeInt(b.winner_loss, -1e15, 1e15));
    assignDefined(item, "winner_gas", sanitizeInt(b.winner_gas, 0));
    out.push(item);
  }
  return out;
}

function sanitizeStorage(raw) {
  if (!isPlainObject(raw)) return null;
  const out = {};
  assignDefined(out, "live_chunks", sanitizeInt(raw.live_chunks, 0));
  assignDefined(out, "live_bytes", sanitizeInt(raw.live_bytes, 0));
  assignDefined(out, "total_dedup_saved", sanitizeInt(raw.total_dedup_saved, 0));
  assignDefined(out, "total_gc_chunks", sanitizeInt(raw.total_gc_chunks, 0));
  assignDefined(out, "total_gc_bytes", sanitizeInt(raw.total_gc_bytes, 0));
  assignDefined(out, "das_samples_per_ep", sanitizeInt(raw.das_samples_per_ep, 0, 100_000));
  return out;
}

function sanitizeExamBundle(raw) {
  if (!isPlainObject(raw)) return null;
  const out = {};
  assignDefined(out, "epoch", sanitizeInt(raw.epoch, 0));
  assignDefined(out, "mode", sanitizeString(raw.mode, 64));
  assignDefined(out, "active_epoch_locked", sanitizeBool(raw.active_epoch_locked));
  assignDefined(out, "next_h_exam", sanitizeInt(raw.next_h_exam, 0));
  assignDefined(out, "cutoff_unix", sanitizeInt(raw.cutoff_unix, 0));
  assignDefined(out, "future_block_hash", sanitizeString(raw.future_block_hash, 128));
  assignDefined(out, "exam_root", sanitizeString(raw.exam_root, 128));
  assignDefined(out, "canary_root", sanitizeString(raw.canary_root, 128));
  assignDefined(out, "exam_bytes", sanitizeInt(raw.exam_bytes, 0));
  if (raw.source_bytes !== undefined) {
    assignDefined(out, "source_bytes", sanitizeSafeCountMap(raw.source_bytes, 32));
  }
  return out;
}

function sanitizeFormalExam(raw) {
  if (!isPlainObject(raw)) return null;
  const out = {};
  assignDefined(out, "available", sanitizeBool(raw.available));
  assignDefined(out, "layer", sanitizeString(raw.layer, 64));
  assignDefined(out, "epoch", sanitizeInt(raw.epoch, 0));
  assignDefined(out, "active_epoch", sanitizeInt(raw.active_epoch, 0));
  assignDefined(out, "h_exam_height", sanitizeInt(raw.h_exam_height, 0));
  assignDefined(out, "active_epoch_locked", sanitizeBool(raw.active_epoch_locked));
  assignDefined(out, "next_h_exam", sanitizeInt(raw.next_h_exam, 0));
  assignDefined(out, "future_block_hash", sanitizeString(raw.future_block_hash, 128));
  assignDefined(out, "exam_root", sanitizeString(raw.exam_root, 128));
  assignDefined(out, "task_count", sanitizeInt(raw.task_count, 0, 100_000));
  assignDefined(out, "byte_len", sanitizeInt(raw.byte_len, 0));
  assignDefined(out, "reason", sanitizeString(raw.reason, 256));
  if (raw.category_counts !== undefined) {
    assignDefined(out, "category_counts", sanitizeSafeCountMap(raw.category_counts, 32));
  }
  if (Array.isArray(raw.sample_tasks)) {
    const tasks = [];
    for (const t of raw.sample_tasks.slice(0, 14)) {
      if (!isPlainObject(t)) continue;
      const item = {};
      assignDefined(item, "index", sanitizeInt(t.index, 0, 100_000));
      assignDefined(item, "category", sanitizeString(t.category, 64));
      assignDefined(item, "prompt", sanitizeString(t.prompt, 1024, true));
      assignDefined(item, "expected", sanitizeString(t.expected, 512, true));
      assignDefined(item, "canonical_line", sanitizeString(t.canonical_line, 1024, true));
      tasks.push(item);
    }
    out.sample_tasks = tasks;
  } else {
    out.sample_tasks = [];
  }
  return out;
}

function sanitizePulse(raw) {
  if (!isPlainObject(raw) || !isPlainObject(raw.status)) {
    return { ok: false, status: 400, error: "missing status object in pulse" };
  }

  if (raw.status.height !== undefined) {
    if (sanitizeInt(raw.status.height, 0) === undefined) {
      return { ok: false, status: 400, error: "invalid_height", detail: "status.height must be a non-negative safe integer" };
    }
  }

  const st = sanitizeStatus(raw.status);
  const nowUnix = Math.floor(Date.now() / 1000);

  let activeNeurons;
  if (raw.active_neurons !== undefined && raw.active_neurons !== null) {
    const valid = sanitizeInt(raw.active_neurons, 1, MAX_ACTIVE_NEURONS);
    if (valid === undefined) {
      return {
        ok: false,
        status: 400,
        error: "invalid_active_neurons",
        detail: `active_neurons must be an integer between 1 and ${MAX_ACTIVE_NEURONS}`,
      };
    }
    activeNeurons = valid;
  } else {
    const peerCount = st.peer_count || 0;
    activeNeurons = Math.min(MAX_ACTIVE_NEURONS, Math.max(1, peerCount + 1));
  }

  return {
    ok: true,
    pulse: {
      schema: "noegesis/synapse-pulse/v1",
      pushed_at_unix: nowUnix,
      active_neurons: activeNeurons,
      status: st,
      validators: sanitizeValidators(raw.validators),
      lineage: sanitizeLineage(raw.lineage),
      epochs: sanitizeEpochs(raw.epochs),
      blocks: sanitizeBlocks(raw.blocks),
      bounties: sanitizeBounties(raw.bounties),
      storage: sanitizeStorage(raw.storage),
      exam_bundle: sanitizeExamBundle(raw.exam_bundle),
      formal_exam: sanitizeFormalExam(raw.formal_exam),
    },
  };
}

function decoratePulse(pulse) {
  const nowUnix = Math.floor(Date.now() / 1000);
  const age = Math.max(0, nowUnix - Number(pulse.pushed_at_unix || 0));
  return {
    ...pulse,
    age_seconds: age,
    live: age <= LIVE_WINDOW_SECONDS,
  };
}

// --- Short-TTL edge + isolate read-through cache for KV read amplification defense ---

function getEdgeCache() {
  if (typeof caches !== "undefined" && caches && caches.default) {
    return caches.default;
  }
  return null;
}

async function readLatestPulseRaw(env, ctx) {
  const kv = env.SYNAPSE_KV;
  if (!kv) return null;

  const nowMs = Date.now();
  const memEntry = isolatePulseCache.get(kv);
  if (memEntry && memEntry.expiresAtMs > nowMs) {
    return memEntry.raw;
  }

  const edgeCache = getEdgeCache();
  if (edgeCache) {
    try {
      const cachedResp = await edgeCache.match(INTERNAL_CACHE_URL);
      if (cachedResp) {
        const text = await cachedResp.text();
        const raw = text.length > 0 ? text : null;
        isolatePulseCache.set(kv, { raw, expiresAtMs: nowMs + PULSE_CACHE_TTL_MS });
        return raw;
      }
    } catch {
      // Fall through to KV on transient cache API errors
    }
  }

  const raw = await kv.get(KV_KEY);
  isolatePulseCache.set(kv, { raw: raw ?? null, expiresAtMs: nowMs + PULSE_CACHE_TTL_MS });

  if (edgeCache && raw) {
    const putPromise = edgeCache
      .put(
        INTERNAL_CACHE_URL,
        new Response(raw, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": `public, max-age=${PULSE_CACHE_TTL_SECONDS}`,
          },
        })
      )
      .catch(() => {});
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(putPromise);
    } else {
      await putPromise;
    }
  }

  return raw ?? null;
}

async function primeAndInvalidatePulseCache(env, ctx, serialized) {
  const kv = env.SYNAPSE_KV;
  if (kv) {
    isolatePulseCache.set(kv, {
      raw: serialized,
      expiresAtMs: Date.now() + PULSE_CACHE_TTL_MS,
    });
  }
  const edgeCache = getEdgeCache();
  if (edgeCache) {
    const refreshPromise = edgeCache
      .delete(INTERNAL_CACHE_URL)
      .then(() =>
        edgeCache.put(
          INTERNAL_CACHE_URL,
          new Response(serialized, {
            status: 200,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              "Cache-Control": `public, max-age=${PULSE_CACHE_TTL_SECONDS}`,
            },
          })
        )
      )
      .catch(() => {});
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(refreshPromise);
    } else {
      await refreshPromise;
    }
  }
}

async function handleIngest(request, env, ctx) {
  const traceHeaders = deployTraceHeaders(env);
  const expected = env.SYNAPSE_INGEST_TOKEN || "";
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!(await constantTimeEqual(token, expected))) {
    return jsonResponse({ error: "unauthorized synapse publisher" }, 401, traceHeaders);
  }

  const contentType = (request.headers.get("Content-Type") || "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    return jsonResponse({ error: "Content-Type must be application/json" }, 415, traceHeaders);
  }

  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > MAX_INGEST_BYTES) {
    return jsonResponse({ error: "pulse payload exceeds 512 KiB limit" }, 413, traceHeaders);
  }

  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > MAX_INGEST_BYTES) {
    return jsonResponse({ error: "pulse payload exceeds 512 KiB limit" }, 413, traceHeaders);
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return jsonResponse({ error: "invalid JSON pulse payload" }, 400, traceHeaders);
  }

  const sanitized = sanitizePulse(parsed);
  if (!sanitized.ok) {
    const errBody = sanitized.detail
      ? { error: sanitized.error, detail: sanitized.detail }
      : { error: sanitized.error };
    return jsonResponse(errBody, sanitized.status || 400, traceHeaders);
  }
  const clean = sanitized.pulse;

  const incomingGenesis = typeof clean.status.genesis_hash === "string" ? clean.status.genesis_hash.trim() : "";
  const pinnedGenesis = getPinnedGenesis(env);
  if (pinnedGenesis && incomingGenesis !== pinnedGenesis) {
    return jsonResponse(
      {
        error: "genesis_hash_mismatch",
        expected_genesis_hash: pinnedGenesis,
        received_genesis_hash: incomingGenesis,
      },
      409,
      traceHeaders
    );
  }

  // Enforce monotonic height, same-height tip_hash consistency, and block silent genesis_hash switching.
  // Always read authoritatively from KV (bypassing short-TTL read cache).
  const prevRaw = await env.SYNAPSE_KV.get(KV_KEY);
  if (prevRaw) {
    try {
      const prev = JSON.parse(prevRaw);
      const prevGenesis = typeof prev?.status?.genesis_hash === "string" ? prev.status.genesis_hash.trim() : "";
      const prevHeight = Number(prev?.status?.height || 0);
      const nextHeight = Number(clean.status.height || 0);
      const prevTip = typeof prev?.status?.tip_hash === "string" ? prev.status.tip_hash.trim() : "";
      const nextTip = typeof clean.status.tip_hash === "string" ? clean.status.tip_hash.trim() : "";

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
            409,
            traceHeaders
          );
        }
        clean.genesis_reset = {
          previous_genesis_hash: prevGenesis,
          new_genesis_hash: incomingGenesis,
          reset_at_unix: clean.pushed_at_unix,
        };
      } else if (prevGenesis && prevGenesis === incomingGenesis && nextHeight < prevHeight) {
        return jsonResponse({ ok: true, ignored: "stale_height", height: prevHeight }, 200, traceHeaders);
      } else if (
        prevGenesis &&
        prevGenesis === incomingGenesis &&
        nextHeight === prevHeight &&
        prevTip &&
        nextTip !== prevTip
      ) {
        return jsonResponse(
          {
            error: "conflicting_tip_at_same_height",
            height: prevHeight,
            expected_tip_hash: prevTip,
            received_tip_hash: nextTip,
          },
          409,
          traceHeaders
        );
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

  const serialized = JSON.stringify(clean);
  await env.SYNAPSE_KV.put(KV_KEY, serialized, { expirationTtl: 86400 });
  await primeAndInvalidatePulseCache(env, ctx, serialized);

  return jsonResponse(
    {
      ok: true,
      height: clean.status.height,
      epoch: clean.status.epoch,
      generation: clean.status.generation,
      active_neurons: clean.active_neurons,
      genesis_hash: incomingGenesis,
      genesis_reset: clean.genesis_reset || null,
      pushed_at_unix: clean.pushed_at_unix,
    },
    200,
    traceHeaders
  );
}

async function handlePulseGet(env, ctx) {
  const traceHeaders = deployTraceHeaders(env);
  const raw = await readLatestPulseRaw(env, ctx);
  if (!raw) {
    return jsonResponse({ live: false, error: "no_pulse_yet" }, 404, traceHeaders, true);
  }
  try {
    return jsonResponse(decoratePulse(JSON.parse(raw)), 200, traceHeaders, true);
  } catch {
    return jsonResponse({ live: false, error: "corrupt_pulse" }, 500, traceHeaders, true);
  }
}

function handleSynapseStream(request, env, ctx) {
  const traceHeaders = deployTraceHeaders(env);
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
          const raw = await readLatestPulseRaw(env, ctx);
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
        await new Promise((resolve) => {
          const timer = setTimeout(() => {
            request.signal.removeEventListener("abort", onAbort);
            resolve();
          }, 3000);
          const onAbort = () => {
            clearTimeout(timer);
            resolve();
          };
          if (closed) {
            clearTimeout(timer);
            resolve();
            return;
          }
          request.signal.addEventListener("abort", onAbort, { once: true });
        });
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
      ...traceHeaders,
    },
  });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const traceHeaders = deployTraceHeaders(env);

    if (
      request.method === "OPTIONS" &&
      (url.pathname === "/synapse/pulse" ||
        url.pathname === "/synapse/stream" ||
        url.pathname === "/.well-known/noegesis-signer.txt")
    ) {
      return new Response(null, {
        status: 204,
        headers: {
          ...SECURITY_HEADERS,
          ...READ_CORS_HEADERS,
          ...traceHeaders,
        },
      });
    }

    if (url.pathname === "/.well-known/noegesis-signer.txt" && request.method === "GET") {
      const workerCommit = getWorkerCommit(env) || "unconfigured";
      const pinnedGenesis = getPinnedGenesis(env) || "unpinned";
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
        `worker_commit=${workerCommit}`,
        `expected_genesis_hash=${pinnedGenesis}`,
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
          ...traceHeaders,
        },
      });
    }

    if (url.pathname === "/synapse/pulse" && request.method === "GET") {
      return handlePulseGet(env, ctx);
    }
    if (url.pathname === "/synapse/stream" && request.method === "GET") {
      return handleSynapseStream(request, env, ctx);
    }
    if (url.pathname === "/synapse/ingest" && request.method === "POST") {
      return handleIngest(request, env, ctx);
    }

    if (env.ASSETS) {
      const assetResp = await env.ASSETS.fetch(request);
      const extra = {
        ...traceHeaders,
        ...(url.pathname.startsWith("/brains/")
          ? { "Cache-Control": "public, max-age=300, must-revalidate" }
          : {}),
      };
      return withSecurityHeaders(assetResp, extra);
    }
    return new Response("Not Found", {
      status: 404,
      headers: {
        ...SECURITY_HEADERS,
        ...traceHeaders,
      },
    });
  },
};
