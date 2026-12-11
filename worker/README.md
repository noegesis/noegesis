# Noegesis Site & Synapse Pulse Edge Worker (`worker/`)

Cloudflare Worker (`noegesis-site`) serving the static site (`site/` via `ASSETS`), `/.well-known/{security.txt,noegesis-signer.txt}`, and the outbound-pushed Synapse Pulse telemetry relay (`/synapse/ingest`, `/synapse/pulse`, `/synapse/stream`).

> **Scope note (`AGENTS.md §1`)**: `worker/` and `site/` are frozen for new features (bug fixes only).

## Bindings, Vars, and Secrets

| Name | Kind | Required | Purpose | Where configured |
| --- | --- | --- | --- | --- |
| `SYNAPSE_KV` | KV Namespace | Yes | Stores latest sanitized pulse under key `synapse:latest` (24h TTL) | `[[kv_namespaces]]` in `worker/wrangler.toml` (`ead8049ec37145e7b6038b13f8ab78e8`) |
| `ASSETS` | Static Assets | Yes | Serves `../site` (with `site/_headers` and `worker/synapse.js` enforcing strict security headers) | `[assets]` in `worker/wrangler.toml` |
| `SYNAPSE_INGEST_TOKEN` | **Secret** | Yes (prod) | Bearer token required by `POST /synapse/ingest` (SHA-256 constant-time compare; empty rejects all writes with `401`) | `wrangler secret put SYNAPSE_INGEST_TOKEN --config worker/wrangler.toml` (**never** in `wrangler.toml` or git) |
| `EXPECTED_GENESIS_HASH` | Var (public) | Recommended (prod) | Pins accepted `status.genesis_hash`; rejects mismatches with `409` even with `X-Allow-Genesis-Reset: true` | `[vars]` in `worker/wrangler.toml` or `--var EXPECTED_GENESIS_HASH:<hex>` |

## Testing & Deployment

### Automated CI Deployment (`.github/workflows/deploy-site.yml`)
Pushes to `main` that modify `site/**` or `worker/**` run `node --test worker/synapse_test.mjs`, deploy `noegesis-site` via Wrangler under the protected `production` GitHub Environment (requiring environment secrets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`), and run the fail-closed post-deploy smoke test [`scripts/ci/smoke_site.sh`](../scripts/ci/smoke_site.sh) verifying `/.well-known/security.txt` (GET/HEAD 200 + exact match), `/.well-known/noegesis-signer.txt` (GET/HEAD 200 + exact match), and all 5 security headers.

### Local Manual Deployment & Smoke Test

```bash
node --test worker/synapse_test.mjs
npm ci --prefix worker --ignore-scripts
./worker/node_modules/.bin/wrangler deploy --dry-run --config worker/wrangler.toml
./worker/node_modules/.bin/wrangler deploy --config worker/wrangler.toml
bash scripts/ci/smoke_site.sh https://noegesis.com
```

Provisioning/rotating the ingest secret:
```bash
./worker/node_modules/.bin/wrangler secret put SYNAPSE_INGEST_TOKEN --config worker/wrangler.toml
```

## Rollback

```bash
./worker/node_modules/.bin/wrangler deployments list --name noegesis-site
./worker/node_modules/.bin/wrangler rollback <version-id> --name noegesis-site
```

Note: `wrangler rollback` reverts Worker code only and does not revert data already written to `SYNAPSE_KV`.
