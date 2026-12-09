#!/usr/bin/env bash
set -euo pipefail

# Verifies CHANGELOG.md & SECURITY.md protocol version alignment with p2p/wire.go,
# and (when --base <git-ref> is passed on pull requests) enforces that PRs touching
# non-test Go code under consensus, wire protocol, HTTP, or CLI paths also update
# CHANGELOG.md inside the `## [Unreleased]` section.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

BASE_REF=""
while [ $# -gt 0 ]; do
  case "$1" in
    --base)
      shift
      BASE_REF="${1:-}"
      ;;
    *)
      echo "usage: $0 [--base <git-ref>]" >&2
      exit 2
      ;;
  esac
  shift || true
done

PROTO_VER="$(grep -Eo 'CurrentProtocolVersion[[:space:]]+uint32[[:space:]]*=[[:space:]]*[0-9]+' p2p/wire.go | awk '{print $NF}')"
if [ -z "${PROTO_VER}" ]; then
  echo "ERROR: failed to parse p2p.CurrentProtocolVersion from p2p/wire.go" >&2
  exit 1
fi

UNRELEASED_HEADER="$(grep -m1 '^## \[Unreleased\]' CHANGELOG.md || true)"
if [ -z "${UNRELEASED_HEADER}" ]; then
  echo "ERROR: CHANGELOG.md missing '## [Unreleased]' section header" >&2
  exit 1
fi
if ! printf '%s\n' "${UNRELEASED_HEADER}" | grep -q "protocol_version = ${PROTO_VER}"; then
  echo "ERROR: CHANGELOG.md Unreleased header must declare 'protocol_version = ${PROTO_VER}' (found: ${UNRELEASED_HEADER})" >&2
  exit 1
fi

if ! grep -q "Wire \`v${PROTO_VER}\`" SECURITY.md && ! grep -q "Wire v${PROTO_VER}" SECURITY.md; then
  echo "ERROR: SECURITY.md must reference current Wire v${PROTO_VER} matching p2p/wire.go" >&2
  exit 1
fi

if [ -n "${BASE_REF}" ]; then
  CHANGED_FILES="$(git diff --name-only "${BASE_REF}...HEAD")"
  CODE_CHANGED="$(printf '%s\n' "${CHANGED_FILES}" | grep -E '^(ledger|protocol|evalvm|crypto|storage|p2p|node|cmd)/.*\.go$' | grep -v '_test\.go$' || true)"
  if [ -n "${CODE_CHANGED}" ]; then
    if ! printf '%s\n' "${CHANGED_FILES}" | grep -qx 'CHANGELOG.md'; then
      echo "ERROR: PR modifies consensus/wire/HTTP/CLI Go files without updating CHANGELOG.md [Unreleased]:" >&2
      printf '%s\n' "${CODE_CHANGED}" >&2
      exit 1
    fi
    # Verify at least one added line in CHANGELOG.md falls inside the `## [Unreleased]` section
    # (before the first `## [v` version header).
    UNRELEASED_DIFF="$(python3 - "${BASE_REF}" <<'PY'
import subprocess, sys

base = sys.argv[1]
content = open("CHANGELOG.md", encoding="utf-8").read().splitlines()
start_line = None
end_line = len(content) + 1
for i, line in enumerate(content, 1):
    if start_line is None and line.startswith("## [Unreleased]"):
        start_line = i
    elif start_line is not None and line.startswith("## [v"):
        end_line = i
        break

if start_line is None:
    sys.exit(2)

diff = subprocess.check_output(
    ["git", "diff", "-U0", f"{base}...HEAD", "--", "CHANGELOG.md"],
    text=True,
)
touched = False
for line in diff.splitlines():
    if line.startswith("@@ "):
        # Format: @@ -a,b +c,d @@
        plus_part = line.split("+")[1].split(" ")[0]
        if "," in plus_part:
            c_str, d_str = plus_part.split(",", 1)
            c, d = int(c_str), int(d_str)
        else:
            c, d = int(plus_part), 1
        if d > 0:
            hunk_start, hunk_end = c, c + d - 1
            if hunk_start < end_line and hunk_end >= start_line:
                touched = True
                break

print("OK" if touched else "MISS")
PY
)"
    if [ "${UNRELEASED_DIFF}" != "OK" ]; then
      echo "ERROR: CHANGELOG.md was modified, but no lines were added/changed inside '## [Unreleased]'." >&2
      exit 1
    fi
  fi
fi

echo "changelog-check passed (protocol_version=${PROTO_VER}${BASE_REF:+, base=${BASE_REF}})."
