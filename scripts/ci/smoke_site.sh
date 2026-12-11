#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-https://noegesis.com}"
BASE_URL="${BASE_URL%/}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

check_five_security_headers() {
  local label="$1"
  local hdr_file="$2"
  local lower
  lower="$(tr '[:upper:]' '[:lower:]' < "$hdr_file" | tr -d '\r')"

  for needle in \
    "content-security-policy:" \
    "strict-transport-security: max-age=31536000; includesubdomains" \
    "x-frame-options: deny" \
    "x-content-type-options: nosniff" \
    "referrer-policy: no-referrer"; do
    if ! printf '%s\n' "$lower" | grep -qF "$needle"; then
      echo "FAIL [$label]: missing required security header matching '$needle'" >&2
      cat "$hdr_file" >&2
      exit 1
    fi
  done
  echo "OK [$label]: 5/5 security headers present"
}

check_status_200() {
  local label="$1"
  local hdr_file="$2"
  local status_line
  status_line="$(head -n 1 "$hdr_file" | tr -d '\r')"
  if ! printf '%s\n' "$status_line" | grep -qE '^HTTP/[0-9.]+ 200'; then
    echo "FAIL [$label]: expected HTTP 200, got '$status_line'" >&2
    cat "$hdr_file" >&2
    exit 1
  fi
}

echo "=== Smoke testing ${BASE_URL} ==="

# 1. Root page GET + 5 security headers
curl -fsS -D "$TMP_DIR/root.hdr" -o /dev/null --max-time 15 "${BASE_URL}/"
check_status_200 "GET /" "$TMP_DIR/root.hdr"
check_five_security_headers "GET /" "$TMP_DIR/root.hdr"

# 2. /.well-known/security.txt GET + HEAD + byte-for-byte repo parity + 5 security headers
curl -fsS -D "$TMP_DIR/sec_get.hdr" -o "$TMP_DIR/sec_get.body" --max-time 15 "${BASE_URL}/.well-known/security.txt"
check_status_200 "GET /.well-known/security.txt" "$TMP_DIR/sec_get.hdr"
check_five_security_headers "GET /.well-known/security.txt" "$TMP_DIR/sec_get.hdr"
diff -u site/.well-known/security.txt "$TMP_DIR/sec_get.body"
echo "OK [GET /.well-known/security.txt]: exact byte-for-byte match with site/.well-known/security.txt"

curl -fsS -I --max-time 15 "${BASE_URL}/.well-known/security.txt" > "$TMP_DIR/sec_head.hdr"
check_status_200 "HEAD /.well-known/security.txt" "$TMP_DIR/sec_head.hdr"
check_five_security_headers "HEAD /.well-known/security.txt" "$TMP_DIR/sec_head.hdr"

# 3. /.well-known/noegesis-signer.txt GET + HEAD + byte-for-byte repo parity + 5 security headers
curl -fsS -D "$TMP_DIR/sig_get.hdr" -o "$TMP_DIR/sig_get.body" --max-time 15 "${BASE_URL}/.well-known/noegesis-signer.txt"
check_status_200 "GET /.well-known/noegesis-signer.txt" "$TMP_DIR/sig_get.hdr"
check_five_security_headers "GET /.well-known/noegesis-signer.txt" "$TMP_DIR/sig_get.hdr"
diff -u site/.well-known/noegesis-signer.txt "$TMP_DIR/sig_get.body"
echo "OK [GET /.well-known/noegesis-signer.txt]: exact byte-for-byte match with site/.well-known/noegesis-signer.txt"

curl -fsS -I --max-time 15 "${BASE_URL}/.well-known/noegesis-signer.txt" > "$TMP_DIR/sig_head.hdr"
check_status_200 "HEAD /.well-known/noegesis-signer.txt" "$TMP_DIR/sig_head.hdr"
check_five_security_headers "HEAD /.well-known/noegesis-signer.txt" "$TMP_DIR/sig_head.hdr"

echo "=== ALL SITE SMOKE CHECKS PASSED ==="
