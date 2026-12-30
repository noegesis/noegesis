#!/usr/bin/env bash
# Run both !race TCP fixtures with production deadlines and no competing
# test packages. Only Windows needs a second, non-race invocation here.
set -euo pipefail
if [[ $# != 1 || ( $1 != unix && $1 != windows ) ]]; then
  echo "usage: run_r17.sh unix|windows" >&2
  exit 2
fi
cases=(
  TestAuditR17B1_CommittedNearLimitBlockIsRefusedBySyncForever
  TestAuditR17B1_ProducerLivelockFromUncountedRevealBytes
)
log=$(mktemp)
trap 'rm -f "$log"' EXIT
# shellcheck disable=SC2086
go test ${GOTESTFLAGS:-} -count=1 -v -run '^TestAuditR17B1_' ./p2p | tee "$log"
for name in "${cases[@]}" "${cases[1]}/above-frame" "${cases[1]}/between-15MiB-and-frame"; do
  if ! grep -Eq "^[[:space:]]*--- PASS: $name [(]" "$log"; then
    echo "ERROR: missing R17 pass for $name" >&2
    exit 1
  fi
done
if [[ $1 == windows ]]; then
  # Skip only the two verified top-level cases. Keep the rest of ./... intact.
  skip=$(IFS='|'; echo "^(${cases[*]})$")
  go test -v -count=1 -skip "$skip" ./...
fi
