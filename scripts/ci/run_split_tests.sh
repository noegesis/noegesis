#!/usr/bin/env bash
set -euo pipefail

# Single-source runner for split race vs non-race scale and simulation tests.
# Modes:
#   race         Run `go test -race` skipping manifest tests (-timeout 15m).
#   race-large   Run only the two full-size P2P race cases.
#   race-regular Run the rest of the race suite.
#   scale        Run manifest tests without `-race` and verify every single
#                listed test actually executed and PASSED (0 missing, 0 skipped).
#   stress-race  Run five independent `go test -race -count=1 -timeout 25m` invocations
#                skipping manifest tests.

MODE="${1:-}"
MANIFEST="${SCALE_NONRACE_MANIFEST:-scripts/ci/scale_nonrace_tests.txt}"

if [ -z "$MODE" ]; then
  echo "usage: $0 <race|race-large|race-regular|scale|stress-race>" >&2
  exit 2
fi

if [ ! -f "$MANIFEST" ]; then
  echo "ERROR: manifest not found: $MANIFEST" >&2
  exit 1
fi

# Parse and validate manifest strictly (no duplicates, valid pkg/test syntax).
PARSED="$(python3 - "$MANIFEST" <<'PY'
import re, sys

manifest = sys.argv[1]
seen = set()
entries = []
with open(manifest, "r", encoding="utf-8") as f:
    for lineno, raw in enumerate(f, 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            sys.stderr.write(f"ERROR: {manifest}:{lineno}: expected '<pkg> <TestName>', got {raw.strip()!r}\n")
            sys.exit(1)
        pkg, name = parts
        if not re.fullmatch(r"\./[A-Za-z0-9_./-]+", pkg):
            sys.stderr.write(f"ERROR: {manifest}:{lineno}: invalid package path {pkg!r}\n")
            sys.exit(1)
        if not re.fullmatch(r"Test[A-Za-z0-9_]+", name):
            sys.stderr.write(f"ERROR: {manifest}:{lineno}: invalid test name {name!r}\n")
            sys.exit(1)
        if name in seen:
            sys.stderr.write(f"ERROR: {manifest}:{lineno}: duplicate test name {name!r}\n")
            sys.exit(1)
        seen.add(name)
        entries.append((pkg, name))

if not entries:
    sys.stderr.write(f"ERROR: {manifest}: manifest is empty\n")
    sys.exit(1)

for pkg, name in entries:
    print(f"{pkg} {name}")
PY
)"

SKIP_RE="$(printf '%s\n' "$PARSED" | python3 -c '
import sys
names = [line.split()[1] for line in sys.stdin if line.strip()]
print("^(" + "|".join(names) + ")$")
')"

case "$MODE" in
  race|race-large|race-regular)
    # On darwin/amd64 the full-size proposal and signed history fixtures
    # exhausted the package deadline before the late joiner could connect.
    # Give these two cases a separate race process with the same deadline.
    large_p2p=(TestV11_16_ProposalFrames TestV11_16_LateJoiner)
    large_re="$(IFS='|'; echo "^(${large_p2p[*]})$")"
    # The main ./... invocation runs multiple CPU-heavy race binaries at
    # once. Measure lock waits and stalled-peer latency with no other test
    # package competing on this runner. Keep the original deadlines, real
    # sockets, concurrent workers and race instrumentation in each test.
    latency=(
      TestP0_1_HTTPLatencyAndConsensusLockHoldIndependentOfChainLength
      TestP2PAsyncSend_StalledPeerDoesNotDelayHonestPeer
      TestV11_19_P2PAsyncSend_StalledPeerDoesNotDelayHonestPeer
    )
    latency_re="$(IFS='|'; echo "^(${latency[*]})$")"
    log="$(mktemp)"
    trap 'rm -f "$log"' EXIT
    require_race_passes() {
      local name
      for name in "$@"; do
        if ! grep -Fq -- "--- PASS: $name (" "$log"; then
          echo "ERROR: missing race pass for $name" >&2
          exit 1
        fi
      done
    }

    if [[ "$MODE" != race-regular ]]; then
      # shellcheck disable=SC2086
      go test ${GOTESTFLAGS:-} -race -count=1 -timeout 15m -v -run "$large_re" ./p2p | tee "$log"
      require_race_passes "${large_p2p[@]}"
    fi

    if [[ "$MODE" != race-large ]]; then
      # shellcheck disable=SC2086
      go test ${GOTESTFLAGS:-} -race -p 1 -count=1 -timeout 15m -v -run "$latency_re" ./node ./p2p | tee "$log"
      require_race_passes "${latency[@]}" \
        TestP2PAsyncSend_StalledPeerDoesNotDelayHonestPeer/BroadcastLatencyIsolatedFromStalledPeer \
        TestV11_19_P2PAsyncSend_StalledPeerDoesNotDelayHonestPeer/BroadcastLatencyIsolatedFromStalledPeer

      # Go skips testdata directories when expanding ./...
      # shellcheck disable=SC2086
      go test ${GOTESTFLAGS:-} -race -count=1 -timeout 15m -skip "$SKIP_RE|$large_re|$latency_re" ./... ./spec/testdata
    fi
    ;;

  stress-race)
    # Go applies -timeout to the entire package, including all repetitions.
    # Keep one deadline per full pass and let the CI matrix distribute them.
    case "${STRESS_REPLICA:-all}" in
      all) replicas="1 2 3 4 5" ;;
      [1-5]) replicas="$STRESS_REPLICA" ;;
      *) echo "ERROR: STRESS_REPLICA must be all or 1 through 5" >&2; exit 2 ;;
    esac
    for replica in $replicas; do
      echo "Stress pass $replica of 5"
      # shellcheck disable=SC2086
      go test ${GOTESTFLAGS:-} -race -count=1 -timeout 25m -skip "$SKIP_RE" ./p2p ./sim ./ledger
    done
    ;;

  scale)
    python3 - "$PARSED" <<'PY'
import collections, os, re, shlex, subprocess, sys

entries = [tuple(line.split()) for line in sys.argv[1].splitlines() if line.strip()]
by_pkg = collections.OrderedDict()
for pkg, name in entries:
    by_pkg.setdefault(pkg, []).append(name)

extra_flags = shlex.split(os.environ.get("GOTESTFLAGS", ""))
# Ensure -v is always set so every top-level `--- PASS:` line is emitted for verification.
if "-v" not in extra_flags:
    extra_flags.append("-v")

total_verified = 0
for pkg, names in by_pkg.items():
    run_re = "^(" + "|".join(names) + ")$"
    cmd = ["go", "test"] + extra_flags + ["-count=1", "-timeout", "10m", "-run", run_re, pkg]
    print(f"=== [test-scale] {' '.join(cmd)} ===", flush=True)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = []
    assert proc.stdout is not None
    for line in proc.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
        lines.append(line)
    rc = proc.wait()
    if rc != 0:
        sys.stderr.write(f"ERROR: [test-scale] {pkg} failed with exit code {rc}\n")
        sys.exit(rc)

    passed = set()
    skipped = set()
    for line in lines:
        m_pass = re.match(r"^--- PASS: (Test[A-Za-z0-9_]+) \(", line)
        if m_pass:
            passed.add(m_pass.group(1))
        m_skip = re.match(r"^--- SKIP: (Test[A-Za-z0-9_]+) \(", line)
        if m_skip:
            skipped.add(m_skip.group(1))

    missing = [n for n in names if n not in passed]
    was_skipped = [n for n in names if n in skipped]
    if was_skipped or missing:
        sys.stderr.write(
            f"ERROR: [test-scale] coverage guard failed for {pkg}: "
            f"missing={missing} skipped={was_skipped}\n"
        )
        sys.exit(1)
    total_verified += len(names)

print(f"test-scale coverage guard verified {total_verified}/{len(entries)} manifest tests PASSED (0 missing, 0 skipped).")
PY
    ;;

  *)
    echo "ERROR: unknown mode '$MODE' (expected race, race-large, race-regular, scale, or stress-race)" >&2
    exit 2
    ;;
esac
