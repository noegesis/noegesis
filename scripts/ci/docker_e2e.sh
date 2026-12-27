#!/usr/bin/env bash
set -euo pipefail

# Shared Docker scratch image + 3-node PEX & autonomous BFT Compose E2E script.
# Invoked identically by `make docker-e2e` and `.github/workflows/ci.yml`.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

command -v docker >/dev/null 2>&1 || { echo "docker-e2e requires Docker (you can skip it and run: make ci e2e)" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "docker-e2e requires python3" >&2; exit 2; }

VERSION="$(awk '/BuildVersion[[:space:]]*=[[:space:]]*"/{ match($0, /"[^"]+"/); print substr($0, RSTART+1, RLENGTH-2); exit }' p2p/wire.go)"
if [ -z "${VERSION}" ]; then
  VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo "0.9.1-dev")"
fi
COMMIT="${GITHUB_SHA:-$(git rev-parse HEAD)}"

TMP_CLUSTER="$(mktemp -d)"
export COMPOSE_PROJECT_NAME="noegesis-ci-$$"
export V11_USER="$(id -u):$(id -g)"
export V11_ROOT="$TMP_CLUSTER/network"
ACTIVE_COMPOSE=""
cleanup() {
  local rc=$?
  if [ -n "${ACTIVE_COMPOSE}" ]; then
    if [ "${rc}" -ne 0 ]; then
      docker compose -f "${ACTIVE_COMPOSE}" logs || true
    fi
    docker compose -f "${ACTIVE_COMPOSE}" down -v || true
  fi
  rm -rf "$TMP_CLUSTER"
  exit "${rc}"
}
trap cleanup EXIT

echo "[docker-e2e] Checking Dockerfile builder Go version tag matches go.mod toolchain..."
PINNED_GO="$(awk '$1=="toolchain"{print $2; found=1} END{if(!found) exit 1}' go.mod || awk '$1=="go"{print "go"$2}' go.mod)"
PINNED_VER="${PINNED_GO#go}"
if ! grep -Eq "^FROM golang:${PINNED_VER}-alpine@sha256:[0-9a-f]{64} AS builder$" Dockerfile; then
  echo "ERROR: Dockerfile builder image must pin golang:${PINNED_VER}-alpine@sha256:... matching go.mod (${PINNED_GO})" >&2
  exit 1
fi

echo "[docker-e2e] Building scratch image (VERSION=${VERSION}, COMMIT=${COMMIT})..."
docker build \
  --build-arg "VERSION=${VERSION}" \
  --build-arg "COMMIT=${COMMIT}" \
  -t noegesis:ci-check .

LABELS="$(docker inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}} {{index .Config.Labels "org.opencontainers.image.revision"}} {{index .Config.Labels "org.opencontainers.image.licenses"}}' noegesis:ci-check)"
echo "[docker-e2e] Image OCI labels: ${LABELS}"
if [ "${LABELS}" != "${VERSION} ${COMMIT} MIT" ]; then
  echo "ERROR: expected OCI labels '${VERSION} ${COMMIT} MIT', got '${LABELS}'" >&2
  exit 1
fi
CID="$(docker create noegesis:ci-check)"
TMP_LIC="$(mktemp)"
docker cp "${CID}:/usr/share/doc/noegesis/LICENSE" "${TMP_LIC}"
docker rm -f "${CID}" >/dev/null
if ! cmp -s LICENSE "${TMP_LIC}"; then
  rm -f "${TMP_LIC}"
  echo "ERROR: /usr/share/doc/noegesis/LICENSE inside scratch image does not match repository LICENSE" >&2
  exit 1
fi
rm -f "${TMP_LIC}"
echo "[docker-e2e] Verified /usr/share/doc/noegesis/LICENSE matches repository MIT LICENSE."

go build -o "$TMP_CLUSTER/noegesis-node" ./cmd/noegesis-node
go build -o "$TMP_CLUSTER/noegesis-wallet" ./cmd/noegesis-wallet
python3 scripts/ci/devnet_v11.py "$TMP_CLUSTER" "$V11_ROOT"
export V11_HASH
V11_HASH="$(cat "$V11_ROOT/hash")"
mkdir -m 700 "$V11_ROOT"/observer{1,2,3}

for ACTIVE_COMPOSE in docker-compose.yml docker-compose.bft.yml; do
  docker compose -f "$ACTIVE_COMPOSE" up -d
  python3 - "$ACTIVE_COMPOSE" <<'PY'
import json, os, subprocess, sys, time
compose = sys.argv[1]
bft = compose.endswith(".bft.yml")
deadline = time.monotonic() + 90
while time.monotonic() < deadline:
    try:
        states = []
        for name in ("seed", "peer-b", "peer-c"):
            command = ["docker", "compose", "-f", compose, "exec", "-T", name,
                       "/usr/local/bin/noegesis-node", "healthcheck", "-json"]
            states.append(json.loads(subprocess.check_output(command, timeout=8)))
        assert all(s["protocol_version"] == 11 and s["genesis_hash"] == os.environ["V11_HASH"]
                   and s["network"] == "devnet" and s["chain_verified"] for s in states)
        if all(s["peer_count"] == 2 for s in states) and (not bft or all(
                s["height"] >= 3 and s["bft_active"] and s["validator_count"] == 3
                and s["fee_proposer_share_bps"] == 5000 for s in states)):
            print("Verified", compose, [(s["height"], s["peer_count"], s["tip_hash"]) for s in states])
            break
    except subprocess.SubprocessError as err:
        print(err)
    time.sleep(1)
else:
    raise SystemExit(f"{compose}: timed out: {states}")
PY
  docker compose -f "$ACTIVE_COMPOSE" down -v
done
ACTIVE_COMPOSE=""
