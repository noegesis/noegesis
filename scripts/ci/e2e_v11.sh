#!/usr/bin/env bash
set -euo pipefail
deps="$(go list -deps ./cmd/noegesis-node ./cmd/noegesis-verify-proof)"
if grep -q '/internal/legacytest/fixture$' <<<"$deps"; then
  echo 'Legacy signer linked into release binaries' >&2
  exit 1
fi
go build -o "$1/noegesis-node" ./cmd/noegesis-node
go build -o "$1/noegesis-wallet" ./cmd/noegesis-wallet
go build -o "$1/noegesis-verify-proof" ./cmd/noegesis-verify-proof
python3 scripts/ci/devnet_v11.py "$1"
go test -count=1 -run '^TestV11_22_NetworkRehearsal$' ./node
