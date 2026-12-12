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

ACTIVE_COMPOSE=""
cleanup() {
  local rc=$?
  if [ -n "${ACTIVE_COMPOSE}" ]; then
    if [ "${rc}" -ne 0 ]; then
      docker compose -f "${ACTIVE_COMPOSE}" logs || true
    fi
    docker compose -f "${ACTIVE_COMPOSE}" down -v || true
  fi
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

echo "[docker-e2e] Verifying 3-node devnet PEX Compose cluster..."
ACTIVE_COMPOSE="docker-compose.yml"
docker compose -f "${ACTIVE_COMPOSE}" up --build -d
python3 - <<'PY'
import json, time, urllib.request
ports = [8090, 8091, 8092]
deadline = time.time() + 25
while time.time() < deadline:
    try:
        states = []
        for p in ports:
            with urllib.request.urlopen(f"http://127.0.0.1:{p}/api/status", timeout=2) as r:
                states.append(json.loads(r.read()))
        if all(s["network"] == "devnet" and s["peer_count"] >= 2 and s["chain_verified"] for s in states):
            assert len({s["genesis_hash"] for s in states}) == 1
            print("DOCKER 3-NODE PEX CLUSTER VERIFIED:", [(s["network_id"], s["peer_count"], s["known_peers"]) for s in states])
            raise SystemExit(0)
    except SystemExit:
        raise
    except Exception:
        pass
    time.sleep(0.5)
raise SystemExit("Timed out waiting for 3-node Docker PEX mesh")
PY
docker compose -f "${ACTIVE_COMPOSE}" down -v
ACTIVE_COMPOSE=""
IMAGES_OUT="$(docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}')"
head -n 5 <<<"${IMAGES_OUT}"

echo "[docker-e2e] Verifying 3-node autonomous Wire v9 Tendermint BFT validator Compose cluster..."
ACTIVE_COMPOSE="docker-compose.bft.yml"
docker compose -f "${ACTIVE_COMPOSE}" up --build -d
python3 - <<'PY'
import json, time, urllib.request
ports = [8090, 8091, 8092]
deadline = time.time() + 35
while time.time() < deadline:
    try:
        states = []
        vals = []
        for p in ports:
            with urllib.request.urlopen(f"http://127.0.0.1:{p}/api/status", timeout=2) as r:
                states.append(json.loads(r.read()))
            with urllib.request.urlopen(f"http://127.0.0.1:{p}/api/validators", timeout=2) as r:
                vals.append(json.loads(r.read()))
        if (
            all(s["height"] >= 3 and s["chain_verified"] and s["network"] == "devnet" for s in states)
            and all(v["bft_active"] and v["validator_count"] == 3 and v["fee_proposer_share_bps"] == 5000 for v in vals)
        ):
            assert len({s["genesis_hash"] for s in states}) == 1
            print("DOCKER 3-NODE AUTONOMOUS BFT CLUSTER VERIFIED:", [(s["height"], s["tip_hash"][:12], v["validator_count"]) for s, v in zip(states, vals)])
            raise SystemExit(0)
    except SystemExit:
        raise
    except Exception:
        pass
    time.sleep(0.5)
raise SystemExit("Timed out waiting for 3-node Docker autonomous BFT cluster")
PY
docker compose -f "${ACTIVE_COMPOSE}" down -v
ACTIVE_COMPOSE=""

echo "[docker-e2e] PASS: Docker scratch image + 3-node PEX & BFT Compose clusters verified."
