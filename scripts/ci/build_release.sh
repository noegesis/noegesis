#!/usr/bin/env bash
set -euo pipefail

# Build release binaries for all supported targets and empirically verify
# two-build reproducibility across distinct source paths and fresh GOCACHEs.
#
# Usage:
#   scripts/ci/build_release.sh <tag> <commit> [out_dir]
# Example:
#   scripts/ci/build_release.sh v0.9.1 "$(git rev-parse HEAD)" dist

TAG="${1:-}"
COMMIT="${2:-}"
OUT_DIR="${3:-dist}"

if [ -z "${TAG}" ] || [ -z "${COMMIT}" ]; then
  echo "Usage: $0 <tag> <commit> [out_dir]" >&2
  exit 2
fi

if [[ ! "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "ERROR: tag '${TAG}' must be a valid SemVer tag (vX.Y.Z)" >&2
  exit 1
fi

if [[ ! "${COMMIT}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "ERROR: commit '${COMMIT}' must be a 40-hex full SHA" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VER="${TAG#v}"
LDFLAGS="-s -w -buildid= -X github.com/noegesis/noegesis/p2p.BuildVersion=${VER} -X github.com/noegesis/noegesis/p2p.BuildCommit=${COMMIT}"

TARGETS=(
  "linux amd64"
  "linux arm64"
  "darwin arm64"
  "darwin amd64"
  "windows amd64"
)
BINS=(
  "noegesis-node"
  "noegesis-wallet"
  "noegesis-verify-proof"
  "noegesis-miner"
  "noegesis-import"
  "noegesis-eval"
)

sha256_list() {
  if command -v sha256sum >/dev/null 2>&1; then
    LC_ALL=C sha256sum noegesis-* LICENSE | sort -k2
  else
    LC_ALL=C shasum -a 256 noegesis-* LICENSE | sort -k2
  fi
}

build_into() {
  local src_dir="$1"
  local dst_dir="$2"
  local cache_dir="$3"
  mkdir -p "${dst_dir}" "${cache_dir}"
  cp "${src_dir}/LICENSE" "${dst_dir}/LICENSE"
  (
    cd "${src_dir}"
    for target in "${TARGETS[@]}"; do
      set -- ${target}
      local goos="$1"
      local goarch="$2"
      local ext=""
      if [ "${goos}" = "windows" ]; then
        ext=".exe"
      fi
      for bin in "${BINS[@]}"; do
        CGO_ENABLED=0 GOCACHE="${cache_dir}" GOOS="${goos}" GOARCH="${goarch}" \
          go build -trimpath -buildvcs=false -ldflags="${LDFLAGS}" \
          -o "${dst_dir}/${bin}-${TAG}-${goos}-${goarch}${ext}" "./cmd/${bin}"
      done
    done
  )
  (cd "${dst_dir}" && sha256_list > SHA256SUMS.txt)
}

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/noegesis-release-repro.XXXXXX")"
trap 'rm -rf "${WORK_TMP}"' EXIT

mkdir -p "${OUT_DIR}"
ABS_OUT="$(cd "${OUT_DIR}" && pwd)"
rm -rf "${ABS_OUT:?}"/*

echo "[1/3] Primary build (${#BINS[@]} binaries x ${#TARGETS[@]} targets) into ${ABS_OUT}..."
build_into "${REPO_ROOT}" "${ABS_OUT}" "${WORK_TMP}/gocache-a"

echo "[2/3] Independent second build from distinct source directory & fresh GOCACHE..."
SRC_B="${WORK_TMP}/distinct-source-tree-for-trimpath-verification"
mkdir -p "${SRC_B}"
tar -C "${REPO_ROOT}" \
  --exclude='./.git' \
  --exclude='./dist' \
  --exclude='./bin' \
  -cf - . | tar -C "${SRC_B}" -xf -

DIST_B="${WORK_TMP}/dist-b"
build_into "${SRC_B}" "${DIST_B}" "${WORK_TMP}/gocache-b"

echo "[3/3] Verifying identical SHA256SUMS.txt across both independent builds..."
if ! diff -u "${ABS_OUT}/SHA256SUMS.txt" "${DIST_B}/SHA256SUMS.txt"; then
  echo "ERROR: two-build reproducibility check FAILED (SHA256SUMS.txt mismatch)!" >&2
  exit 1
fi

echo "Two-build reproducibility check PASSED ($(wc -l < "${ABS_OUT}/SHA256SUMS.txt" | tr -d ' ') release artifacts including LICENSE identical across distinct paths & clean GOCACHEs)."
cat "${ABS_OUT}/SHA256SUMS.txt"
