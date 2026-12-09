#!/usr/bin/env bash
set -euo pipefail

# Shared closed-loop simulator + README Quick Start E2E verification script.
# Invoked identically by `make e2e`, `.github/workflows/ci.yml`, and `.github/workflows/release.yml`.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/noegesis-e2e.XXXXXX")"
NODE_PID=""
TNODE_PID=""

cleanup() {
  local rc=$?
  if [ "${rc}" -ne 0 ]; then
    if [ -f "${TMP_DIR}/qs-node.log" ]; then
      echo "=== devnet node log ===" >&2
      tail -n 60 "${TMP_DIR}/qs-node.log" >&2 || true
    fi
    if [ -f "${TMP_DIR}/qs-tnode.log" ]; then
      echo "=== testnet node log ===" >&2
      tail -n 60 "${TMP_DIR}/qs-tnode.log" >&2 || true
    fi
  fi
  [ -n "${NODE_PID}" ] && kill "${NODE_PID}" 2>/dev/null || true
  [ -n "${TNODE_PID}" ] && kill "${TNODE_PID}" 2>/dev/null || true
  rm -rf "${TMP_DIR}"
  exit "${rc}"
}
trap cleanup EXIT

echo "[e2e] Running Phase 0 closed-loop simulator CLI..."
go run ./cmd/noegesis-sim -mode scenario

echo "[e2e] Building node, wallet, and offline proof verifier..."
go build -o "${TMP_DIR}/noegesis-node" ./cmd/noegesis-node
go build -o "${TMP_DIR}/noegesis-wallet" ./cmd/noegesis-wallet
go build -o "${TMP_DIR}/noegesis-verify-proof" ./cmd/noegesis-verify-proof

echo "[e2e] Starting solo-validator devnet node..."
"${TMP_DIR}/noegesis-node" \
  -network devnet \
  -dev-solo-validator \
  -bft-interval 2s \
  -addr 127.0.0.1:18090 \
  -data-dir "${TMP_DIR}/qs-devnet" >"${TMP_DIR}/qs-node.log" 2>&1 &
NODE_PID=$!

ready=0
for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18090/api/status >/dev/null; then
    ready=1
    break
  fi
  sleep 0.5
done
if [ "${ready}" -ne 1 ]; then
  echo "ERROR: solo-validator devnet node did not become ready on 127.0.0.1:18090" >&2
  exit 1
fi

curl -sf http://127.0.0.1:18090/api/status | grep -q '"network":"devnet"'
"${TMP_DIR}/noegesis-node" healthcheck -url http://127.0.0.1:18090/api/status
"${TMP_DIR}/noegesis-node" version
"${TMP_DIR}/noegesis-wallet" version

echo "[e2e] Verifying Python SDK CLIs, client-signed mining, HF export & offline QC verification..."
for s in noegesis_miner.py train_ssm_miner.py rsi_agent.py hf_to_noe.py export_hf_card.py; do
  python3 "sdk/python/${s}" --help >/dev/null
done
python3 sdk/python/hf_to_noe.py --demo-export "${TMP_DIR}/qs-hf-demo.noe"
"${TMP_DIR}/noegesis-wallet" devnet-key -name Alice -out "${TMP_DIR}/qs-alice.json"
python3 sdk/python/noegesis_miner.py \
  --node http://127.0.0.1:18090 \
  --wallet "${TMP_DIR}/qs-alice.json" \
  --wallet-bin "${TMP_DIR}/noegesis-wallet" \
  --train WHITEPAPER.md \
  --state-file "${TMP_DIR}/qs-pending.json" \
  --wait-timeout 45
python3 sdk/python/export_hf_card.py \
  --node http://127.0.0.1:18090 \
  --out "${TMP_DIR}/qs-hf-bundle"

test -f "${TMP_DIR}/qs-hf-bundle/exam.bin"
grep -q "DEVNET EXPORT" "${TMP_DIR}/qs-hf-bundle/README.md"
# TEMPORARY NEGATIVE TEST (P1 #1): deliberately inject license: mit to prove CI turns RED.
echo "license: mit" >> "${TMP_DIR}/qs-hf-bundle/README.md"
# Note: never use `! grep -q` under `set -e` (bash exempts negated commands from errexit).
if grep -q "^license: mit$" "${TMP_DIR}/qs-hf-bundle/README.md"; then
  echo "ERROR: HF card README.md must not claim 'license: mit' when license is unknown" >&2
  exit 1
fi

python3 - "${TMP_DIR}/qs-hf-bundle/noegesis_proof.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    p = json.load(fh)
assert p["network_id"], "missing network_id"
assert p["genesis_hash"], "missing genesis_hash"
assert p["verification_status"] == "header_hash_verified_qc_unverified", p["verification_status"]
assert p["finalized_qc"] and len(p["finalized_qc"]["votes"]) >= 1, "missing finalized_qc votes"
assert p["license"] == "unknown", p["license"]
PY

"${TMP_DIR}/noegesis-verify-proof" \
  "${TMP_DIR}/qs-hf-bundle/noegesis_proof.json" \
  -bft-committee-seeds devnet-solo-validator
go run ./cmd/noegesis-eval \
  -brain "${TMP_DIR}/qs-hf-bundle/model.noe" \
  -exam-file "${TMP_DIR}/qs-hf-bundle/exam.bin" \
  -tier desktop

echo "[e2e] Running Python SDK unit + single-validator devnet E2E test suite..."
NOEGESIS_TEST_NODE_BIN="${TMP_DIR}/noegesis-node" \
NOEGESIS_TEST_WALLET_BIN="${TMP_DIR}/noegesis-wallet" \
NOEGESIS_TEST_VERIFY_BIN="${TMP_DIR}/noegesis-verify-proof" \
  python3 -m unittest discover -s sdk/python -p "test_*.py" -v

echo "[e2e] Verifying wallet keygen/address/balance and auto-persisted node-identity.json..."
"${TMP_DIR}/noegesis-wallet" keygen -out "${TMP_DIR}/qs-wallet.json"
"${TMP_DIR}/noegesis-wallet" address -wallet "${TMP_DIR}/qs-wallet.json"
"${TMP_DIR}/noegesis-wallet" balance -node http://127.0.0.1:18090 -wallet "${TMP_DIR}/qs-wallet.json"
test -f "${TMP_DIR}/qs-devnet/node-identity.json"
"${TMP_DIR}/noegesis-wallet" address -wallet "${TMP_DIR}/qs-devnet/node-identity.json"
"${TMP_DIR}/noegesis-wallet" balance -node http://127.0.0.1:18090 -wallet "${TMP_DIR}/qs-devnet/node-identity.json"

echo "[e2e] Verifying fair-launch genesis -> verify-genesis -> testnet genesis_anchor..."
"${TMP_DIR}/noegesis-node" genesis \
  -network testnet \
  -anchor "btc:950000:0000000000000000000000000000000000000000000000000000000000000000 | ci-test" \
  -out "${TMP_DIR}/qs-genesis.json"
"${TMP_DIR}/noegesis-node" verify-genesis -file "${TMP_DIR}/qs-genesis.json" | grep -q "file integrity only"
"${TMP_DIR}/noegesis-node" \
  -genesis-file "${TMP_DIR}/qs-genesis.json" \
  -no-default-seeds \
  -addr 127.0.0.1:18091 \
  -data-dir "${TMP_DIR}/qs-testnet" >"${TMP_DIR}/qs-tnode.log" 2>&1 &
TNODE_PID=$!

tready=0
for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18091/api/status >/dev/null; then
    tready=1
    break
  fi
  sleep 0.5
done
if [ "${tready}" -ne 1 ]; then
  echo "ERROR: testnet node did not become ready on 127.0.0.1:18091" >&2
  exit 1
fi
curl -sf http://127.0.0.1:18091/api/status | grep -q '"genesis_anchor":"btc:950000:'

echo "[e2e] PASS: simulator + Quick Start E2E verified."
