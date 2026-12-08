# Noegesis Synapse Pulse Edge Worker (`worker/`)

Cloudflare Worker serving the static Explorer (`site/` via `ASSETS`) and the outbound-pushed Synapse Pulse telemetry relay (`/synapse/ingest`, `/synapse/pulse`, `/synapse/stream`, `/.well-known/noegesis-signer.txt`).

> **Scope note (`AGENTS.md §1`)**: `worker/` is commodity infrastructure and frozen for new features (bug fixes and security/ops hardening only).

## Bindings, Vars, and Secrets

| Name | Kind | Required | Purpose | Where configured |
| --- | --- | --- | --- | --- |
| `SYNAPSE_KV` | KV Namespace | Yes | Stores latest sanitized pulse under key `synapse:latest` (24h TTL) | `[[kv_namespaces]]` in `worker/wrangler.toml` |
| `ASSETS` | Static Assets | Yes | Serves `../site` with strict security headers applied by `synapse.js` | `[assets]` in `worker/wrangler.toml` |
| `SYNAPSE_INGEST_TOKEN` | **Secret** | Yes (prod) | Bearer token required by `POST /synapse/ingest` (compared via SHA-256 constant-time equality; empty token rejects all writes with `401`) | `wrangler secret put SYNAPSE_INGEST_TOKEN` (**never** in `wrangler.toml` or git) |
| `EXPECTED_GENESIS_HASH` | Var (public) | Recommended (prod) | Pins the accepted `status.genesis_hash`; rejects mismatches with `409 genesis_hash_mismatch` even if `X-Allow-Genesis-Reset: true` is sent | `[vars]` in `worker/wrangler.toml` or `--var EXPECTED_GENESIS_HASH:<hex>` |
| `WORKER_COMMIT` | Var (public) | Recommended (CI) | Git commit SHA exposed in `X-Worker-Commit` response header and `/.well-known/noegesis-signer.txt` for live deployment verification | Passed at deploy time via `--var WORKER_COMMIT:$(git rev-parse --short=12 HEAD)` |

## Local Testing & Development

Run the zero-dependency Node test suite (Node 22+):

```bash
node --test worker/synapse_test.mjs
```

Run locally with Wrangler (uses a local simulated KV store; create a git-ignored `worker/.dev.vars` for local `SYNAPSE_INGEST_TOKEN`):

```bash
cd worker
cat <<'EOF' > .dev.vars
SYNAPSE_INGEST_TOKEN=local-dev-token
EOF
wrangler dev
```

Never commit `worker/.dev.vars`.

## First-Time Production Provisioning

1. Create the KV namespace and copy the returned `id` into `worker/wrangler.toml` (replacing `REPLACE_WITH_PRODUCTION_KV_NAMESPACE_ID`):

   ```bash
   cd worker
   wrangler kv namespace create SYNAPSE_KV
   ```

2. Provision the ingest bearer token as a Cloudflare secret (interactive stdin, never passed as a CLI argument or committed):

   ```bash
   wrangler secret put SYNAPSE_INGEST_TOKEN
   ```

   Note: `wrangler secret put` creates and activates a new Worker version immediately.

3. Validate packaging locally before deploying:

   ```bash
   wrangler deploy --dry-run
   ```

## Deployment & Live Verification

Deploy with the exact Git commit SHA and (for pinned networks) the expected genesis hash:

```bash
cd worker
COMMIT="$(git rev-parse --short=12 HEAD)"
wrangler deploy \
  --var "WORKER_COMMIT:${COMMIT}" \
  --var "EXPECTED_GENESIS_HASH:<64-hex-genesis-hash>"
```

Verify the live deployment directly over HTTPS:

```bash
curl -isS https://noegesis.com/.well-known/noegesis-signer.txt
```

Confirm:
- `X-Worker-Commit: <expected-commit>` is present in the HTTP response headers.
- `worker_commit=<expected-commit>` and `expected_genesis_hash=<expected-genesis-hash>` appear in the response body.
- Security headers (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`) are present.

## Rollback Procedure

List recent Worker deployments and roll back to a known-good version:

```bash
cd worker
wrangler deployments list
wrangler rollback <version-id>
```

**Important limitation**: `wrangler rollback` reverts Worker code and bindings only — it does **not** roll back data already written to `SYNAPSE_KV` (nor does it revert Dashboard WAF/Rate Limiting rules). If a bad pulse was written to `SYNAPSE_KV`, either overwrite it by pushing a valid pulse from an authoritative node or delete the stale key:

```bash
wrangler kv key delete --binding SYNAPSE_KV "synapse:latest"
```

## KV Read Caching & Cloudflare Rate Limiting

To prevent SSE/polling KV read-cost amplification:

1. **In-worker read-through cache**: `handlePulseGet` and `handleSynapseStream` read `synapse:latest` through a 3-second TTL cache (`caches.default` on Cloudflare Edge + per-KV-instance in-isolate cache) that is immediately refreshed/invalidated on `POST /synapse/ingest`. Concurrent SSE listeners on the same edge PoP share cached reads rather than each issuing 16 KV reads per 45s window.
2. **Cloudflare Rate Limiting rules** (configure in Cloudflare Dashboard -> Security -> WAF -> Rate limiting rules for zone `noegesis.com`):
   - **SSE stream flood cap**:
     - Expression: `(http.request.uri.path eq "/synapse/stream")`
     - Limit: `10 requests per 10 seconds` per IP (`cf.connecting_ip`), Action: `Block` (429) for 60s.
   - **Pulse JSON polling cap**:
     - Expression: `(http.request.uri.path eq "/synapse/pulse")`
     - Limit: `60 requests per 10 seconds` per IP, Action: `Block` (429) for 60s.
   - **Ingest endpoint brute-force cap**:
     - Expression: `(http.request.uri.path eq "/synapse/ingest")`
     - Limit: `30 requests per 60 seconds` per IP, Action: `Block` (429) for 300s.
