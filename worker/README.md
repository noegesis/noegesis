# Noegesis Synapse Pulse Edge Worker (`worker/`)

Cloudflare Worker serving the static Explorer (`site/` via `ASSETS`) and the outbound-pushed Synapse Pulse telemetry relay (`/synapse/ingest`, `/synapse/pulse`, `/synapse/stream`, `/.well-known/noegesis-signer.txt`).

> **Scope note (`AGENTS.md §1`)**: `worker/` is frozen for new features (bug fixes only).

## Bindings, Vars, and Secrets

| Name | Kind | Required | Purpose | Where configured |
| --- | --- | --- | --- | --- |
| `SYNAPSE_KV` | KV Namespace | Yes | Stores latest sanitized pulse under key `synapse:latest` (24h TTL) | `[[kv_namespaces]]` in `worker/wrangler.toml` |
| `ASSETS` | Static Assets | Yes | Serves `../site` with strict security headers applied by `synapse.js` | `[assets]` in `worker/wrangler.toml` |
| `SYNAPSE_INGEST_TOKEN` | **Secret** | Yes (prod) | Bearer token required by `POST /synapse/ingest` (SHA-256 constant-time compare; empty rejects all writes with `401`) | `wrangler secret put SYNAPSE_INGEST_TOKEN` (**never** in `wrangler.toml` or git) |
| `EXPECTED_GENESIS_HASH` | Var (public) | Recommended (prod) | Pins accepted `status.genesis_hash`; rejects mismatches with `409` even with `X-Allow-Genesis-Reset: true` | `[vars]` in `worker/wrangler.toml` or `--var EXPECTED_GENESIS_HASH:<hex>` |

## Testing & Deployment

```bash
node --test worker/synapse_test.mjs
cd worker && wrangler secret put SYNAPSE_INGEST_TOKEN
cd worker && wrangler deploy --dry-run
cd worker && wrangler deploy
```

## Rollback

```bash
cd worker && wrangler deployments list
cd worker && wrangler rollback <version-id>
```

Note: `wrangler rollback` reverts Worker code only and does not revert data already written to `SYNAPSE_KV`.
