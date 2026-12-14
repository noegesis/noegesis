# Noegesis Validator & Full-Node Operator Runbook (T6)

> **Status & Scope (`main` / `v0.9.1-dev`, `protocol_version = 10`)**:
> This runbook documents real, currently implemented operational procedures for `noegesis-node` and `noegesis-wallet` ahead of the technical testnet (`docs/TECH-TESTNET-PLAN.md §3`, T6).
> **The technical testnet and Phase D public testnet are NOT open yet.** Testnet tokens have zero monetary value and networks may be wiped at any time.

---

## 0. Current Capabilities & Honest Gaps (What Exists vs. What Does NOT)

Do not assume features exist unless listed as implemented below:

| Area | Implemented on `main` | Not Yet Implemented (Do Not Assume) |
| --- | --- | --- |
| Keys & Wallet | `noegesis-wallet keygen`, `address`, `balance`, `send`, `stake`, `unstake`; `noegesis-node validator-pubkey`; strict `0600` secret-file permission check | Remote signer / HSM / KMS / threshold signer (e.g. Horcrux); on-chain P2MR WOTS+ spend paths (ledger currently authenticates bare ML-DSA-65 only) |
| Double-Sign Protection | Local `fsync` WAL at `<data-dir>/priv_validator_state.json` (`0600`), fail-closed startup when WAL missing, `init-validator-state` subcommand, fatal stop (`exit 1`) on WAL write failure | External/shared distributed sign-state lock across hosts |
| Sync & Storage | Append-only `<data-dir>/blocks.log` replayed from genesis on startup; `peers.dat` (`NPX3` binary, `0600`); exported `brains/gen-*.noe` | State-sync / fast-sync snapshots; built-in `reset` or `export` CLI subcommands |
| Upgrades | Read-only ML-DSA-65 manifest + SHA-256 verification via `noegesis-node check-update`; `version` subcommand | Automatic binary download/self-update (intentionally never implemented); in-place migration across breaking Wire versions (e.g. v10 -> v11 requires fresh `-data-dir` and genesis) |
| Observability & Logs | `GET /api/status`, `GET /api/validators`, `noegesis-node healthcheck`; plain stdout/stderr logging | Built-in Prometheus `/metrics` endpoint; built-in log rotation or JSON log formatting (use `systemd`/`journald` or `logrotate`) |
| P2P Transport | TCP gossip (`Wire v10`), `GenesisHash` / `PolicyHash` / `NetworkID` handshake checks, PEX `addrman` | Encrypted/authenticated P2P transport (STS + `node_key.json` ships in Wire v11, not active in v10) |

---

## 1. Data Directory Layout & Security Boundaries

A node started with `-data-dir <DATA_DIR>` stores the following files:

| Path | Mode | Sensitivity | Purpose |
| --- | --- | --- | --- |
| `<DATA_DIR>/priv_validator_state.json` | `0600` | **CRITICAL (Safety)** | BFT double-sign protection WAL (`last_height`, `last_round`, `last_step`, locked/valid block, cached signature). **Never delete on an active chain, never restore an older copy, never run two copies simultaneously.** |
| `<DATA_DIR>/node-identity.json` | `0600` | **Secret** | Auto-generated node wallet (separate from `-validator-key`). `noegesis-node` refuses to load secret files with group/other permission bits set (`!= 0600`). |
| `<DATA_DIR>/blocks.log` | `0600`/`0644` | Public chain data | Append-only persisted blocks replayed from genesis on restart. |
| `<DATA_DIR>/peers.dat` | `0600` | Operational | Binary PEX peer address book (`NPX3` with SHA256d trailer). |
| `<DATA_DIR>/brains/gen-*.noe` | `0644` | Public chain data | Exported open-source winning brain binaries. |
| `<DATA_DIR>/exams/` | `0700` | Public chain data | Cached Layer-1 exam bundles (when present). |

Keep your validator keyfile (`validator-wallet.json`, mode `0600`) **outside** `<DATA_DIR>` (for example `/etc/noegesis/validator-wallet.json`) so archiving or resetting chain data cannot accidentally leak or delete the key.

---

## 2. Build or Verify Binaries

Build from source (Go `1.27+`, zero external Go dependencies):

```bash
make build
./bin/noegesis-node version
```

For published releases, verify both SHA-256 and the ML-DSA-65 signed manifest **before** running the binary (see §6).

---

## 3. Validator Key Generation, Public Export & Encrypted Offline Backup

### 3.1 Generate a Dedicated Validator Key (`0600`)

Never pass `-validator-seed` or an inline 64-hex seed on any shared/testnet/mainnet machine (leaks to shell history and `ps`). Always generate a CSPRNG wallet file with `0600` permissions:

```bash
umask 077
mkdir -p ./keys ./data
./bin/noegesis-wallet keygen -out ./keys/validator-wallet.json
chmod 600 ./keys/validator-wallet.json
ls -l ./keys/validator-wallet.json
./bin/noegesis-wallet address -wallet ./keys/validator-wallet.json
```

### 3.2 Export Public-Only Validator Descriptor (For Genesis Ceremony)

Only the JSON printed to **stdout** is shared with peer operators to build `bft-committee.json` (never share `validator-wallet.json` or `master_seed_hex`):

```bash
./bin/noegesis-node validator-pubkey \
  -validator-key ./keys/validator-wallet.json \
  -power-noe 100 > ./val-pub.json
cat ./val-pub.json
```

Combine all genesis validators' descriptors into a JSON array `bft-committee.json`, generate `genesis.json`, and verify its internal consistency offline:

```bash
printf '[\n%s\n]\n' "$(cat ./val-pub.json)" > ./bft-committee.json
./bin/noegesis-node genesis \
  -network testnet \
  -anchor "btc:950000:0000000000000000000000000000000000000000000000000000000000000000 | 2026-12-15T00:00:00Z | Noegesis Testnet" \
  -committee ./bft-committee.json \
  -out ./genesis.json
./bin/noegesis-node verify-genesis -file ./genesis.json
```

> `verify-genesis` checks **internal file hash consistency only** (zero network I/O). Independently verify the Bitcoin anchor height, hash, and timestamp against an external Bitcoin source before trusting a public genesis file (see `docs/PUBLIC-TESTNET.md §2.2`).

### 3.3 Encrypted Offline Key Backup & Restore Drill

Back up **only** `validator-wallet.json` (and `genesis.json`) to encrypted offline storage. **Do NOT back up `priv_validator_state.json` to restore later** — restoring an older `priv_validator_state.json` lets the validator re-sign an already-signed height and get slashed!

Always set `umask 077` at the top of the session (especially in a fresh terminal whose default umask is `0022`) so the temporary decrypted verification copy is created with mode `0600`, never `0644`. Read `BACKUP_PASSPHRASE` interactively with echo disabled so the passphrase never enters shell history, and `unset` it immediately after the drill:

```bash
umask 077

# Read passphrase without echoing or recording in shell history (works in sh/bash/zsh):
stty -echo
printf 'Enter backup passphrase: '
IFS= read -r BACKUP_PASSPHRASE
stty echo
printf '\n'
export BACKUP_PASSPHRASE

# Encrypt validator key with AES-256-CBC + PBKDF2 (use a strong offline passphrase)
openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt \
  -in ./keys/validator-wallet.json \
  -out ./validator-wallet.json.enc \
  -pass env:BACKUP_PASSPHRASE
shasum -a 256 ./validator-wallet.json.enc > ./validator-wallet.json.enc.sha256

# Mandatory restore-verification drill (confirm 0600 perms + byte-for-byte match, then wipe temp file)
shasum -a 256 -c ./validator-wallet.json.enc.sha256
openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
  -in ./validator-wallet.json.enc \
  -out ./validator-wallet.verify.json \
  -pass env:BACKUP_PASSPHRASE
ls -l ./validator-wallet.verify.json
cmp -s ./keys/validator-wallet.json ./validator-wallet.verify.json && echo "BACKUP VERIFIED OK"
rm -f ./validator-wallet.verify.json
unset BACKUP_PASSPHRASE
```

*(On Linux where `shasum` may not be installed, use `sha256sum` in place of `shasum -a 256`.)*

---

## 4. Double-Sign Red Line & `priv_validator_state.json` Initialization

### HARD SAFETY RULE: One Validator Key = At Most One Running Process

**NEVER run the same `validator-wallet.json` on two machines (or two containers/processes) at the same time — not even for 1 second as an "active-active" or "hot standby" failover.**

- Running two instances with the same validator key will sign conflicting proposals/votes for the same `(height, round)`.
- Peers detect equivocation automatically, gossip `EquivocationEvidence`, slash the validator's stake, and remove it from the validator set.
- `priv_validator_state.json` protects a **single** host across restarts; it cannot synchronize two separate hosts.

### First-Time WAL Initialization (Fail-Closed by Default)

Starting a validator with `-validator-key` when `<data-dir>/priv_validator_state.json` does not exist **refuses to start** by design. Initialize it explicitly once before first boot:

- **Brand-new height-0 genesis launch** (`-genesis` allows signing from height 1):

```bash
./bin/noegesis-node init-validator-state \
  -network testnet \
  -data-dir ./data \
  -genesis-file ./genesis.json \
  -genesis
```

- **Joining an already-running chain with a brand-new, NEVER-USED validator key**:

  > **CRITICAL**: `init-validator-state` (without `-genesis`) derives `H` strictly from the **local** `-data-dir/blocks.log` tip (`ChainTip`), NOT from the network. Running it against an empty data directory produces `ChainTip=0, SkipThrough=1` and provides almost no double-sign protection.
  > **If this validator key has EVER signed before on this chain, DO NOT use this flow — follow Host Migration (§5 steps 1–5) or Disaster Recovery (§5 step 6) instead.**

  1. First sync `./data` as a **non-validator full node** (omit `-validator-key` and `NOEGESIS_VALIDATOR_KEY_FILE`) until local `/api/status` `height` matches the live chain tip reported by trusted peers:

  ```bash
  ./bin/noegesis-node run \
    -genesis-file ./genesis.json \
    -node-id val-1-sync \
    -addr 127.0.0.1:8090 \
    -p2p-addr 127.0.0.1:9090 \
    -no-default-seeds \
    -peers <TRUSTED_PEER_HOST:9090> \
    -data-dir ./data >> ./node.log 2>&1 &
  NODE_PID=$!

  # Wait until local height matches the live chain height reported by peers, then stop cleanly:
  curl -sS http://127.0.0.1:8090/api/status
  kill -TERM "${NODE_PID}"
  wait "${NODE_PID}" || true
  ```

  2. With the node stopped, initialize `priv_validator_state.json` against the synced `./data` directory and **verify** the printed `ChainTip` matches the live chain tip `H` (so `SkipThrough = H + 1`):

  ```bash
  ./bin/noegesis-node init-validator-state \
    -network testnet \
    -data-dir ./data \
    -genesis-file ./genesis.json
  ```

Start the validator (prefer `NOEGESIS_VALIDATOR_KEY_FILE` via a `0600` environment file or `-validator-key <path>`; note that on `testnet`/`mainnet`, validators MUST also configure `-reality-feeds <source=https://...>` for `H_exam` assembly or startup refuses with `ErrRealityFeedsRequired`). Redirect stdout/stderr to `./node.log` so §8 log collection captures live logs:

```bash
./bin/noegesis-node run \
  -genesis-file ./genesis.json \
  -node-id val-1 \
  -addr 127.0.0.1:8090 \
  -p2p-addr 127.0.0.1:9090 \
  -no-default-seeds \
  -reality-feeds "arxiv=https://export.arxiv.org/api/query?search_query=cat:cs.AI&max_results=5" \
  -validator-key ./keys/validator-wallet.json \
  -bft-interval 10s \
  -data-dir ./data >> ./node.log 2>&1 &
```

Verify liveness and consensus status:

```bash
./bin/noegesis-node healthcheck -url http://127.0.0.1:8090/api/status
curl -sS http://127.0.0.1:8090/api/status
```

---

## 5. Validator Host Migration (MUST Carry `priv_validator_state.json`)

Follow this exact sequence to move a live validator from **Host A (old)** to **Host B (new)** with zero double-signing risk:

1. **Prepare Host B as a non-validator first**:
   - Install the verified `noegesis-node` binary and verified `genesis.json` on Host B.
   - Create `0700` directories on Host B. **Do NOT copy `validator-wallet.json` onto Host B yet, and do NOT pass `-validator-key` on Host B.**
2. **Stop Host A completely and permanently disable auto-start**:
   - On Linux (`systemd`): `sudo systemctl disable --now noegesis-node`.
   - On macOS (`launchd`): `launchctl bootout` alone is **NOT** enough — if `com.noegesis.node.plist` remains in `~/Library/LaunchAgents/`, macOS will reload it at the next login/reboot and double-sign. Always run `bootout`, then `disable`, and move the plist out of `~/Library/LaunchAgents/`:

```bash
launchctl bootout "gui/$(id -u)/com.noegesis.node"
launchctl disable "gui/$(id -u)/com.noegesis.node"
mkdir -p "$HOME/.noegesis-disabled"
mv ~/Library/LaunchAgents/com.noegesis.node.plist \
  "$HOME/.noegesis-disabled/com.noegesis.node.plist.disabled"
```

   - Confirm zero `noegesis-node` processes remain on Host A (`pgrep -a noegesis-node` returns empty).
3. **Record checksums and copy key + WAL (`priv_validator_state.json`) + chain data from Host A to Host B**:

```bash
# On Host A (after Host A is completely stopped):
shasum -a 256 ./host-a/keys/validator-wallet.json ./host-a/data/priv_validator_state.json > ./migration.sha256

# Copy key, priv_validator_state.json, and blocks.log to Host B with 0600 permissions:
umask 077
mkdir -p ./host-b/keys ./host-b/data
cp -p ./host-a/keys/validator-wallet.json ./host-b/keys/validator-wallet.json
cp -p ./host-a/data/priv_validator_state.json ./host-b/data/priv_validator_state.json
cp -p ./host-a/data/blocks.log ./host-b/data/blocks.log
chmod 600 ./host-b/keys/validator-wallet.json ./host-b/data/priv_validator_state.json

# Verify byte-for-byte identity of both key and WAL on Host B:
cmp -s ./host-a/keys/validator-wallet.json ./host-b/keys/validator-wallet.json && \
cmp -s ./host-a/data/priv_validator_state.json ./host-b/data/priv_validator_state.json && \
echo "MIGRATION CHECKSUMS MATCH"
```

4. **Decommission the key on Host A BEFORE starting Host B**:
   - Remove `validator-wallet.json` from Host A's live path (and remove Host A's service unit) so Host A can never accidentally sign again:

```bash
rm -f ./host-a/keys/validator-wallet.json
```

5. **Start Host B and verify it replays `blocks.log` and resumes from the carried WAL** (writing logs to `./node.log`):

```bash
./bin/noegesis-node run \
  -genesis-file ./genesis.json \
  -node-id val-1 \
  -addr 127.0.0.1:8090 \
  -p2p-addr 127.0.0.1:9090 \
  -no-default-seeds \
  -reality-feeds "arxiv=https://export.arxiv.org/api/query?search_query=cat:cs.AI&max_results=5" \
  -validator-key ./host-b/keys/validator-wallet.json \
  -bft-interval 10s \
  -data-dir ./host-b/data >> ./node.log 2>&1 &
```

6. **Disaster Recovery (Only If Host A Disk Is Irrecoverably Destroyed)**:
   - Confirm Host A is permanently powered off and will never boot again.
   - Sync Host B as a **non-validator full node** until it reaches the live network tip, then stop Host B cleanly.
   - Query at least **two independent trusted nodes** for the live chain height, take the higher value, and add a safety margin (for example `+10`). **Never hardcode `-skip-height`**: `init-validator-state` does not query the network and will silently accept a value lower than the live chain height without error or warning. The computed `SKIP_HEIGHT` **MUST be strictly greater than the live chain height** (**never** use `-genesis` on a live chain):

```bash
NODE1_URL="http://<TRUSTED_NODE_1>:8090/api/status"
NODE2_URL="http://<TRUSTED_NODE_2>:8090/api/status"
SAFETY_MARGIN=10

H1=$(curl -fsS "${NODE1_URL}" | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["height"]))')
H2=$(curl -fsS "${NODE2_URL}" | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["height"]))')
LIVE_H=$(( H1 > H2 ? H1 : H2 ))
SKIP_HEIGHT=$(( LIVE_H + SAFETY_MARGIN ))
echo "Trusted heights: H1=${H1}, H2=${H2} -> LIVE_H=${LIVE_H}, SKIP_HEIGHT=${SKIP_HEIGHT}"

if [ "${SKIP_HEIGHT}" -le "${LIVE_H}" ]; then
  echo "ABORT: SKIP_HEIGHT (${SKIP_HEIGHT}) must be strictly greater than LIVE_H (${LIVE_H})" >&2
  exit 1
fi

./bin/noegesis-node init-validator-state \
  -network testnet \
  -data-dir ./host-b/data \
  -genesis-file ./genesis.json \
  -skip-height "${SKIP_HEIGHT}"
```

   Verify the printed `SkipThrough` equals `${SKIP_HEIGHT}` and is strictly greater than the current chain height before starting Host B with `-validator-key`.

---

## 6. Node Upgrade Procedure

`noegesis-node` never auto-downloads or auto-executes remote binaries.

### 6.1 Verify New Release Manifest & Binary (Read-Only)

Check the canonical trusted release signer fingerprint at `https://noegesis.com/security.html` and `https://noegesis.com/.well-known/noegesis-signer.txt`, then run:

```bash
./bin/noegesis-node check-update \
  -manifest ./release-manifest.json \
  -trusted-signer <TRUSTED_SIGNER_NOE1_ADDRESS> \
  -verify-file ./noegesis-node-new
```

### 6.2 Compatible Point Upgrade (Same Wire Protocol Version)

1. Check `/api/status` and record current `height`, `tip_hash`, and `client_version`.
2. Stop the running node cleanly (`SIGTERM`, wait for exit).
3. Record a read-only checksum of `priv_validator_state.json` for your audit log (do not roll it back).
4. Replace the binary atomically and verify `version`:

```bash
install -m 0755 ./noegesis-node-new ./bin/noegesis-node
./bin/noegesis-node version
```

5. Start the node and confirm `healthcheck` returns `ok` and `height` advances normally.

### 6.3 Breaking Wire / Genesis Upgrade (e.g., Wire v10 -> Wire v11)

Breaking wire or consensus upgrades **cannot** replay old `blocks.log` directories (startup fails closed with exit code `1`). Follow the **New-Genesis Reset** procedure in §7.2 with a fresh `-data-dir` and the new verified `genesis.json`.

---

## 7. Node Reset Procedures

`noegesis-node` has no built-in `reset` subcommand; perform resets manually only after stopping the process.

### 7.1 Plain Full-Node Data Reset (Non-Validator Only)

Use when a non-validator node needs to resync `blocks.log` from peers:

```bash
# 1. Confirm noegesis-node is stopped first.
# 2. Remove chain data while optionally preserving node-identity.json:
rm -rf ./data/blocks.log ./data/brains ./data/exams ./data/peers.dat
# 3. Restart the full node with -peers <seed:9090> to resync from height 0.
```

### 7.2 New-Network / New-Genesis Reset (Validator or Full Node)

Use **only** when switching to a brand-new `genesis.json` (different `GenesisHash`):

```bash
# 1. Confirm noegesis-node is stopped.
# 2. Archive old data directory instead of deleting blindly:
mv ./data "./data.archive.$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p ./data && chmod 700 ./data
# 3. Verify the new genesis.json:
./bin/noegesis-node verify-genesis -file ./new-genesis.json
# 4. (Validators only) Initialize fresh WAL bound to the new GenesisHash:
./bin/noegesis-node init-validator-state \
  -network testnet \
  -data-dir ./data \
  -genesis-file ./new-genesis.json \
  -genesis
```

> **NEVER delete `priv_validator_state.json` and run `init-validator-state -genesis` on an already-running chain with the same `GenesisHash` and `validator-wallet.json`.** That erases double-sign protection and risks slashing.

---

## 8. Log Collection & Sanitized Incident Bundle

When reporting a stall, fatal consensus stop (`exit 1` with `fatal consensus stop: ...`), or peer issue, collect a **sanitized** diagnostic bundle that **never** includes private keys or WAL contents:

```bash
LOG_FILE="${LOG_FILE:-./node.log}"
BUNDLE_DIR="./diag-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "${BUNDLE_DIR}"

./bin/noegesis-node version > "${BUNDLE_DIR}/version.txt" 2>&1 || true
./bin/noegesis-node healthcheck -url http://127.0.0.1:8090/api/status > "${BUNDLE_DIR}/healthcheck.txt" 2>&1 || true
curl -sS http://127.0.0.1:8090/api/status > "${BUNDLE_DIR}/status.json" 2>&1 || true
curl -sS http://127.0.0.1:8090/api/validators > "${BUNDLE_DIR}/validators.json" 2>&1 || true
ls -la ./data > "${BUNDLE_DIR}/data-dir-listing.txt" 2>&1 || true

# Copy recent stdout/stderr logs — fail loudly if LOG_FILE is missing (never mask with || true).
# On Linux systemd, capture logs via: journalctl -u noegesis-node -n 500 --no-pager > "${BUNDLE_DIR}/node.log"
if [ ! -f "${LOG_FILE}" ]; then
  echo "ERROR: log file not found: ${LOG_FILE} (set LOG_FILE=/path/to/node.log or start node with '>> ./node.log 2>&1')" >&2
  exit 1
fi
tail -n 500 "${LOG_FILE}" > "${BUNDLE_DIR}/node.log"

# Safety check: verify zero private seed material leaked into bundle before archiving
if grep -R -i -E 'master_seed_hex|last_sign_bytes_hex' "${BUNDLE_DIR}" >/dev/null 2>&1; then
  echo "ABORT: secret material detected in ${BUNDLE_DIR}" >&2
  exit 1
fi

tar -czf "${BUNDLE_DIR}.tar.gz" -C "$(dirname "${BUNDLE_DIR}")" "$(basename "${BUNDLE_DIR}")"
ls -lh "${BUNDLE_DIR}.tar.gz"
```

---

## 9. Autostart on Boot

### 9.1 Linux `systemd` (Recommended for Servers — 未实机验证 / Not Yet Verified on a Live Linux Host)

> **未实机验证 (Not verified on a live Linux host)**: The `systemd` unit file and installation commands below are provided as a reference template based on `noegesis-node` flags and have **not** yet been executed end-to-end on a live Linux `systemd` machine. Validate on a staging Linux host before production use.

A ready-to-use unit template is provided at [`docs/examples/noegesis-node.service`](examples/noegesis-node.service).

Key safety settings in the unit:
- Dedicated unprivileged user (`noegesis`), `UMask=0077`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/noegesis`.
- `EnvironmentFile=/etc/noegesis/node.env` (`0600`) provides `NOEGESIS_VALIDATOR_KEY_FILE=/etc/noegesis/validator-wallet.json` (no secret flags on the command line).
- `Restart=on-failure`, `RestartSec=5s`, `StartLimitIntervalSec=300`, `StartLimitBurst=3`: limits automatic restarts so a fatal WAL or consensus divergence (`exit 1`) halts loudly instead of restart-looping.

Install and enable on Linux:

```bash
sudo useradd --system --home-dir /var/lib/noegesis --shell /usr/sbin/nologin noegesis
sudo install -d -o noegesis -g noegesis -m 0700 /var/lib/noegesis /etc/noegesis
sudo install -m 0755 ./bin/noegesis-node /usr/local/bin/noegesis-node
sudo install -o noegesis -g noegesis -m 0644 ./genesis.json /etc/noegesis/genesis.json
sudo install -o noegesis -g noegesis -m 0600 ./keys/validator-wallet.json /etc/noegesis/validator-wallet.json

cat <<'EOF' | sudo tee /etc/noegesis/node.env >/dev/null
NOEGESIS_VALIDATOR_KEY_FILE=/etc/noegesis/validator-wallet.json
EOF
sudo chown noegesis:noegesis /etc/noegesis/node.env
sudo chmod 0600 /etc/noegesis/node.env

# Initialize priv_validator_state.json once as the noegesis user before first start:
sudo -u noegesis /usr/local/bin/noegesis-node init-validator-state \
  -network testnet \
  -data-dir /var/lib/noegesis \
  -genesis-file /etc/noegesis/genesis.json \
  -genesis

sudo install -m 0644 docs/examples/noegesis-node.service /etc/systemd/system/noegesis-node.service
sudo systemctl daemon-reload
sudo systemctl enable --now noegesis-node
sudo systemctl status noegesis-node
journalctl -u noegesis-node -f
```

### 9.2 macOS `launchd` (Optional Reference for macOS Hosts)

A matching `launchd` plist template is provided at [`docs/examples/com.noegesis.node.plist`](examples/com.noegesis.node.plist). Validate its XML syntax before loading:

```bash
plutil -lint docs/examples/com.noegesis.node.plist
```

Create the data and log directories referenced by `StandardOutPath` / `StandardErrorPath` in the plist **before** loading the agent:

```bash
umask 077
mkdir -p "$HOME/.noegesis/data" "$HOME/.noegesis/logs"
chmod 700 "$HOME/.noegesis" "$HOME/.noegesis/data" "$HOME/.noegesis/logs"
```

Copy the plist to `~/Library/LaunchAgents/com.noegesis.node.plist`, replace `REPLACE_USER` with your username, then manage via:

```bash
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.noegesis.node.plist
launchctl print "gui/$(id -u)/com.noegesis.node"

# To stop and permanently prevent auto-restart on next login/reboot:
launchctl bootout "gui/$(id -u)/com.noegesis.node"
launchctl disable "gui/$(id -u)/com.noegesis.node"
mkdir -p "$HOME/.noegesis-disabled"
mv ~/Library/LaunchAgents/com.noegesis.node.plist \
  "$HOME/.noegesis-disabled/com.noegesis.node.plist.disabled"
```
