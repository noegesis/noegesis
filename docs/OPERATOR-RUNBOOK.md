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
| Sync & Storage | Append-only `<data-dir>/blocks.log` replayed from genesis on startup (with automatic backup-and-truncate recovery for an incomplete trailing record); `peers.dat` (`NPX3` binary, `0600`); exported `brains/gen-*.noe` | State-sync / fast-sync snapshots; built-in `reset` or `export` CLI subcommands |
| Upgrades | Read-only ML-DSA-65 manifest + SHA-256 verification via `noegesis-node check-update`; `version` subcommand | Automatic binary download/self-update (intentionally never implemented); in-place migration across breaking Wire versions (e.g. v10 -> v11 requires fresh `-data-dir` and genesis) |
| Observability & Logs | `GET /api/status`, `GET /api/validators`, `noegesis-node healthcheck`; plain stdout/stderr logging | Built-in Prometheus `/metrics` endpoint; built-in log rotation or JSON log formatting (use `systemd`/`journald` or `logrotate`) |
| P2P Transport | TCP gossip (`Wire v10`), `GenesisHash` / `PolicyHash` / `NetworkID` handshake checks, PEX `addrman` | Encrypted/authenticated P2P transport (STS + `node_key.json` ships in Wire v11, not active in v10) |

---

## 1. Data Directory Layout & Security Boundaries

A node started with `-data-dir <DATA_DIR>` stores the following files:

| Path | Mode | Sensitivity | Purpose |
| --- | --- | --- | --- |
| `<DATA_DIR>/LOCK` | `0600` | Non-secret (PID only) | OS-enforced exclusive data-directory lock (`flock` on Linux/macOS; exclusive `CreateFile` on Windows). Contains only `pid=<PID>` for troubleshooting; holds no secrets. |
| `<DATA_DIR>/priv_validator_state.json` | `0600` | **CRITICAL (Safety)** | BFT double-sign protection WAL (`last_height`, `last_round`, `last_step`, locked/valid block, cached signature). **Never delete on an active chain, never restore an older copy, never run two copies simultaneously.** |
| `<DATA_DIR>/node-identity.json` | `0600` | **Secret** | Auto-generated node wallet (separate from `-validator-key`). `noegesis-node` refuses to load secret files with group/other permission bits set (`!= 0600`). |
| `<DATA_DIR>/blocks.log` | `0600`/`0644` | Public chain data | Append-only persisted blocks replayed from genesis on restart. |
| `<DATA_DIR>/blocks.log.torn-<offset>-<hash8>` | `0600` | Diagnostic backup | Created automatically before truncating an incomplete trailing record in `blocks.log` after a crash or power loss. |
| `<DATA_DIR>/peers.dat` | `0600` | Operational | Binary PEX peer address book (`NPX3` with SHA256d trailer). |
| `<DATA_DIR>/brains/gen-*.noe` | `0644` | Public chain data | Exported open-source winning brain binaries. |
| `<DATA_DIR>/exams/` | `0700` | Public chain data | Cached Layer-1 exam bundles (when present). |

Keep your validator keyfile (`validator-wallet.json`, mode `0600`) **outside** `<DATA_DIR>` (for example `/etc/noegesis/validator-wallet.json`) so archiving or resetting chain data cannot accidentally leak or delete the key.

### Data Directory Exclusive Lock (`<DATA_DIR>/LOCK`)

- **One process per data directory**: Only one process may use a given `-data-dir` at a time (including `noegesis-node run` and `noegesis-node init-validator-state`). Any second process targeting the same directory immediately fails with `already locked` and exits non-zero.
- **When you see `already locked`**: First check whether an existing `noegesis-node` process is still running (for example `pgrep -a noegesis-node` or `ps`). **Do NOT delete `<DATA_DIR>/LOCK`.**
- **Abrupt kill (`SIGKILL`) or power loss**: The OS kernel automatically releases the lock when the holding process exits or the machine loses power. It is **normal** for `<DATA_DIR>/LOCK` to remain in the directory after shutdown or a crash — restart `noegesis-node` directly without deleting `LOCK`.
- **NEVER delete or replace `LOCK` while a node is running**: Empirically verified that removing `LOCK` while a validator is running allows a second process to create a new `LOCK` file and boot on the same directory, causing same-height double-signing and corrupting `blocks.log`.
- **Scope boundary**: `LOCK` protects **only the same local directory**. It does **not** prevent running two processes against **copied** validator keys or **copied** data directories (for example in another directory or on another machine).
- **Upgrading from older binaries**: Binaries built before `LOCK` was introduced do not acquire or check `<DATA_DIR>/LOCK`. Always stop the old `noegesis-node` process completely before starting the new binary on the same `-data-dir`.

### Automatic Recovery of Incomplete Trailing `blocks.log` Records

If a node crashes (`SIGKILL`) or loses power mid-write while appending the last block to `<DATA_DIR>/blocks.log`, `noegesis-node run` automatically detects and recovers **only** an incomplete trailing record (after acquiring `<DATA_DIR>/LOCK`, and before loading `priv_validator_state.json` or starting P2P):

- **What qualifies for automatic recovery**:
  1. `1–3` trailing bytes at EOF (incomplete 4-byte length prefix); OR
  2. A valid length prefix (`1 <= n <= MaxPersistedBlockRecordBytes`) with fewer than `n` remaining bytes, where decoding those remaining bytes returns `io.EOF` / `io.ErrUnexpectedEOF` (if the remaining bytes actually decode a complete block, the length prefix itself is corrupted and startup refuses).
- **Recovery sequence & stderr output**:
  1. All preceding complete records are replayed in memory and must pass `VerifyHeaders` first.
  2. The incomplete trailing bytes are written to a sibling temporary file `<DATA_DIR>/blocks.log.torn-<offset>-<sha256[:8]>.tmp` (`0600`), `fsync`ed and closed, atomically renamed to `<DATA_DIR>/blocks.log.torn-<offset>-<sha256[:8]>`, and the data directory is `fsync`ed before truncating `blocks.log`. Any stale `.tmp` left by an earlier interrupted recovery is removed and rewritten automatically; if the final backup already exists, it is reused when byte-identical and startup refuses if content differs.
  3. `blocks.log` is truncated to `<offset>` and `fsync`ed, and the node starts normally to catch up from peers.
  4. On recovery, stderr logs `[NOEGESIS RECOVERY] blocks.log incomplete trailing record recovered: height=<H> offset=<OFF> bytes=<N> backup=<PATH>`.
  5. `priv_validator_state.json` is **never** modified, rebuilt, or relaxed during recovery.
- **Backup file purpose & when safe to delete**:
  - `blocks.log.torn-<offset>-<hash8>` preserves the exact truncated tail bytes for post-mortem forensics (distinguishing an ordinary crash from storage corruption).
  - `<backup>.tmp` (`blocks.log.torn-<offset>-<hash8>.tmp`) is a temporary file left behind if recovery is interrupted before the atomic rename; it is cleaned up automatically on the next recovery attempt, and if any `.tmp` file remains after the node has started normally, it can be safely deleted.
  - The final `blocks.log.torn-<offset>-<hash8>` backup is safe to delete once the node has started cleanly, synced past the recovered height (`height > <H>`), and is operating normally (confirm via `GET /api/status`).
- **Note on `init-validator-state`**: `noegesis-node init-validator-state` **refuses** to run on a data directory whose `blocks.log` has an incomplete trailing record (without modifying any file). Start the node once as a **plain full node** (without `-validator-key`) to complete automatic recovery first, stop it cleanly, then re-run `init-validator-state`.
- **Corruptions that STILL refuse startup (zero files modified)**:
  - Record length `0` or `> MaxPersistedBlockRecordBytes`;
  - Any complete record (`len(body) == n`) that fails decoding (even if the decoder reports `unexpected EOF`), or contains trailing extra bytes after the decoded block;
  - Inflated/corrupted length prefix whose remaining bytes decode a complete block;
  - Non-contiguous block heights, replay failure, or `VerifyHeaders` failure.
  - **How to handle**: Treat as storage corruption or wrong-network data.
    - **Plain full node (non-validator)**: Stop the node, archive/inspect the corrupt `blocks.log`, then reset chain data per **§7.1** and resync from peers.
    - **Validator**: Stop the node. **NEVER delete, edit, or relax `priv_validator_state.json`.** Copy a verified `blocks.log` from a healthy peer on the same `GenesisHash` (or clear only `blocks.log`, `brains/`, `exams/` while keeping `priv_validator_state.json` intact), verify hardware/filesystem health, and restart so the validator resyncs up to and past its WAL height.
- **Manual recovery if the chain stalls with `priv_validator_state.json last_height > torn height` warnings**:
  - After truncating a torn tail at height `H`, if `<DATA_DIR>/priv_validator_state.json` already has `last_height > H`, `noegesis-node` logs:
    `[NOEGESIS WARNING] priv_validator_state.json last_height=<W> > recovered blocks.log torn height=<H>: this validator will NOT sign until it catches up past height <W> (signing protection is never automatically skipped). If validators holding one-third or more of voting power show this warning, disk lost already-committed data and operators must restore blocks.log from another node.`
  - **Single validator (< 1/3 voting power)**: Normal after a migration or isolated crash — the node starts, catches up from peers, and resumes signing once synced past `<W>`.
  - **Chain stalled & validators holding one-third or more of voting power show this warning**: Disk/filesystem write caching dropped already-committed block(s) after the validator WAL advanced (safety held: zero fork, but once `>= 1/3` of voting power cannot sign, the remaining `< 2/3` cannot reach quorum until they regain the committed blocks). **Do NOT delete or reset `priv_validator_state.json` and do NOT run `init-validator-state` to bypass it.** Instead:
    1. Check all remaining validators, sentry/archive nodes, and full nodes (`GET /api/status`) to find a healthy node whose `blocks.log` still contains the committed block(s) at `>= <W>` on the same `GenesisHash`.
    2. Stop the stalled validator(s) cleanly (`SIGTERM`).
    3. Back up each stalled validator's existing `blocks.log` (keep `priv_validator_state.json` **untouched**).
    4. Copy the verified `blocks.log` from the healthy peer onto the stalled validator(s), confirm `cmp -s` / `shasum -a 256` match and permissions, and remove stale `brains/`/`exams/` only if needed (replay rebuilds `brains/`).
    5. Restart the stalled validator(s). They will replay up to `>= <W>`, match their untouched `priv_validator_state.json`, and resume consensus cleanly without risking double-signing.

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

The command below runs inside a subshell `( ... )` so:
- Pasting the entire block into an interactive `zsh` or macOS `bash 3.2` terminal parses the whole block before prompting, so pasted lines are never mistaken for the passphrase.
- `umask 077` ensures the temporary decrypted verification copy is created with mode `0600` (never `0644`), even in a fresh terminal whose default umask is `0022`.
- The passphrase is read twice directly from `/dev/tty` with echo disabled (never enters shell history); empty or mismatched passphrases abort cleanly without closing your terminal or creating an archive, and `BACKUP_PASSPHRASE` never enters the parent shell environment.

```bash
(
  set -euo pipefail
  umask 077
  trap 'stty echo </dev/tty 2>/dev/null || true; unset BACKUP_PASSPHRASE P1 P2; rm -f ./validator-wallet.verify.json' EXIT INT TERM

  stty -echo </dev/tty
  printf 'Enter backup passphrase: ' >/dev/tty
  IFS= read -r P1 </dev/tty
  printf '\nConfirm backup passphrase: ' >/dev/tty
  IFS= read -r P2 </dev/tty
  stty echo </dev/tty
  printf '\n' >/dev/tty

  if [ -z "${P1}" ] || [ "${P1}" != "${P2}" ]; then
    echo "ERROR: passphrase empty or mismatch; aborting without creating backup" >&2
    exit 1
  fi
  BACKUP_PASSPHRASE="${P1}"
  export BACKUP_PASSPHRASE
  unset P1 P2

  openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt \
    -in ./keys/validator-wallet.json \
    -out ./validator-wallet.json.enc \
    -pass env:BACKUP_PASSPHRASE
  shasum -a 256 ./validator-wallet.json.enc > ./validator-wallet.json.enc.sha256

  shasum -a 256 -c ./validator-wallet.json.enc.sha256
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
    -in ./validator-wallet.json.enc \
    -out ./validator-wallet.verify.json \
    -pass env:BACKUP_PASSPHRASE
  ls -l ./validator-wallet.verify.json
  cmp -s ./keys/validator-wallet.json ./validator-wallet.verify.json && echo "BACKUP VERIFIED OK"
)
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

  1. First sync `./data` as a **non-validator full node** (omit `-validator-key` and `NOEGESIS_VALIDATOR_KEY_FILE`, keep HTTP `-addr 127.0.0.1:8090` local-only, listen on `-p2p-addr 0.0.0.0:9090` or pass `-p2p-advertise <PUBLIC_IP:9090>` behind NAT, and pass `-peers <PEER1_HOST:9090>,<PEER2_HOST:9090>` whenever `-no-default-seeds` is used). Wait until local `/api/status` reports `peer_count > 0` and `height` matches the live chain tip reported by trusted peers, then stop cleanly (`SIGTERM`):

  ```bash
  ./bin/noegesis-node run \
    -genesis-file ./genesis.json \
    -node-id val-1-sync \
    -addr 127.0.0.1:8090 \
    -p2p-addr 0.0.0.0:9090 \
    -no-default-seeds \
    -peers <PEER1_HOST:9090>,<PEER2_HOST:9090> \
    -data-dir ./data >> ./node.log 2>&1 &
  NODE_PID=$!
  ```

  Inspect sync progress (repeat this command until sync is complete):

  ```bash
  curl -sS http://127.0.0.1:8090/api/status | python3 -c 'import json,sys; d=json.load(sys.stdin); print("peer_count=", d["peer_count"], "height=", d["height"])'
  ```

  **Do NOT stop the node until BOTH conditions hold:**
  - `peer_count > 0`, **and**
  - `height` matches the live chain height reported by your trusted peer node(s).

  Once synced, stop the temporary full-node process cleanly (`SIGTERM`):

  ```bash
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

Start the validator (prefer `NOEGESIS_VALIDATOR_KEY_FILE` via a `0600` environment file or `-validator-key <path>`; note that on `testnet`/`mainnet`, validators MUST also configure `-reality-feeds <source=https://...>` for `H_exam` assembly or startup refuses with `ErrRealityFeedsRequired`). Always keep HTTP `-addr 127.0.0.1:8090` local-only, bind `-p2p-addr 0.0.0.0:9090` so peers can connect (add `-p2p-advertise <PUBLIC_IP:9090>` if behind NAT/0.0.0.0), supply `-peers <PEER1_HOST:9090>,<PEER2_HOST:9090>` whenever `-no-default-seeds` is set, and redirect stdout/stderr to `./node.log` so §8 log collection captures live logs:

```bash
./bin/noegesis-node run \
  -genesis-file ./genesis.json \
  -node-id val-1 \
  -addr 127.0.0.1:8090 \
  -p2p-addr 0.0.0.0:9090 \
  -no-default-seeds \
  -peers <PEER1_HOST:9090>,<PEER2_HOST:9090> \
  -reality-feeds "arxiv=https://export.arxiv.org/api/query?search_query=cat:cs.AI&max_results=5" \
  -validator-key ./keys/validator-wallet.json \
  -bft-interval 10s \
  -data-dir ./data >> ./node.log 2>&1 &
```

Verify liveness, peer connectivity, and forward progress (`peer_count > 0` and `height` increases across two readings):

```bash
./bin/noegesis-node healthcheck -url http://127.0.0.1:8090/api/status
curl -sS http://127.0.0.1:8090/api/status | python3 -c 'import json,sys; d=json.load(sys.stdin); print("peer_count=", d["peer_count"], "height=", d["height"])'
sleep 12
curl -sS http://127.0.0.1:8090/api/status | python3 -c 'import json,sys; d=json.load(sys.stdin); print("peer_count=", d["peer_count"], "height=", d["height"])'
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
3. **Record checksums and copy key + WAL (`priv_validator_state.json`) + chain data from Host A to Host B** (after Host A is completely stopped; copy with `0600` permissions and verify byte-for-byte match):

```bash
(
  set -euo pipefail
  umask 077
  shasum -a 256 ./host-a/keys/validator-wallet.json ./host-a/data/priv_validator_state.json > ./migration.sha256
  mkdir -p ./host-b/keys ./host-b/data
  cp -p ./host-a/keys/validator-wallet.json ./host-b/keys/validator-wallet.json
  cp -p ./host-a/data/priv_validator_state.json ./host-b/data/priv_validator_state.json
  cp -p ./host-a/data/blocks.log ./host-b/data/blocks.log
  chmod 600 ./host-b/keys/validator-wallet.json ./host-b/data/priv_validator_state.json
  cmp -s ./host-a/keys/validator-wallet.json ./host-b/keys/validator-wallet.json
  cmp -s ./host-a/data/priv_validator_state.json ./host-b/data/priv_validator_state.json
  echo "MIGRATION CHECKSUMS MATCH"
)
```

4. **Decommission the key on Host A BEFORE starting Host B**:
   - Remove `validator-wallet.json` from Host A's live path (and remove Host A's service unit) so Host A can never accidentally sign again:

```bash
rm -f ./host-a/keys/validator-wallet.json
```

5. **Start Host B and verify it replays `blocks.log`, reconnects to peers, and catches up from the carried WAL** (bind `-p2p-addr 0.0.0.0:9090`, add `-p2p-advertise <HOST_B_PUBLIC_IP:9090>` if behind NAT, supply `-peers <PEER1_HOST:9090>,<PEER2_HOST:9090>` whenever `-no-default-seeds` is set, and write logs to `./node.log`):

```bash
./bin/noegesis-node run \
  -genesis-file ./genesis.json \
  -node-id val-1 \
  -addr 127.0.0.1:8090 \
  -p2p-addr 0.0.0.0:9090 \
  -no-default-seeds \
  -peers <PEER1_HOST:9090>,<PEER2_HOST:9090> \
  -reality-feeds "arxiv=https://export.arxiv.org/api/query?search_query=cat:cs.AI&max_results=5" \
  -validator-key ./host-b/keys/validator-wallet.json \
  -bft-interval 10s \
  -data-dir ./host-b/data >> ./node.log 2>&1 &
```

   Confirm Host B has `peer_count > 0` and its `height` advances past the copied `blocks.log` tip to catch up with the live chain:

```bash
./bin/noegesis-node healthcheck -url http://127.0.0.1:8090/api/status
curl -sS http://127.0.0.1:8090/api/status | python3 -c 'import json,sys; d=json.load(sys.stdin); print("peer_count=", d["peer_count"], "height=", d["height"])'
sleep 12
curl -sS http://127.0.0.1:8090/api/status | python3 -c 'import json,sys; d=json.load(sys.stdin); print("peer_count=", d["peer_count"], "height=", d["height"])'
```

6. **Disaster Recovery (Only If Host A Disk Is Irrecoverably Destroyed)**:
   - Confirm Host A is permanently powered off and will never boot again.
   - Sync Host B as a **non-validator full node** until it reaches the live network tip, then stop Host B cleanly.
   - Obtain the live chain height from at least **two independent trusted nodes**. Because `noegesis-node`'s HTTP API listens on `127.0.0.1:8090` by default (**do NOT expose `-addr` to the public internet**), obtain `H1` and `H2` in one of two safe ways:
     - **Option A (manual confirmation from two independent peer operators)**: ask each operator to query their own local `http://127.0.0.1:8090/api/status` and report their current `height`, then set `H1=<height1>` and `H2=<height2>` directly; OR
     - **Option B (private/SSH-tunneled status endpoints)**: forward two trusted nodes' local status ports over SSH/VPN (e.g., `ssh -L 18091:127.0.0.1:8090 ...`) and set `NODE1_URL` and `NODE2_URL`.
   - **Never hardcode `-skip-height`**: `init-validator-state` does not query the network and will silently accept a value lower than the live chain height without error or warning. The subshell `( ... )` below requires **both** `H1` and `H2` to be positive integers (`> 0`) and aborts without writing `priv_validator_state.json` if either node is unreachable or invalid (and exits only the subshell so your terminal stays open with the error visible; **never** use `-genesis` on a live chain):

```bash
(
  set -euo pipefail
  SAFETY_MARGIN="${SAFETY_MARGIN:-10}"
  fetch_h() {
    body="$(curl -fsS --max-time 5 "$1")" || return 1
    printf '%s' "$body" | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["height"]))'
  }
  is_pos() { printf '%s' "$1" | grep -Eq '^[0-9]+$' && [ "$1" -gt 0 ]; }
  if [ -z "${H1:-}" ]; then
    [ -n "${NODE1_URL:-}" ] || { echo "ERROR: set H1 (>0) or NODE1_URL; refusing to init WAL" >&2; exit 1; }
    H1="$(fetch_h "$NODE1_URL")" || { echo "ERROR: failed to query NODE1_URL; refusing to init WAL" >&2; exit 1; }
  fi
  if [ -z "${H2:-}" ]; then
    [ -n "${NODE2_URL:-}" ] || { echo "ERROR: set H2 (>0) or NODE2_URL; refusing to init WAL" >&2; exit 1; }
    H2="$(fetch_h "$NODE2_URL")" || { echo "ERROR: failed to query NODE2_URL; refusing to init WAL" >&2; exit 1; }
  fi
  if ! is_pos "$H1" || ! is_pos "$H2" || ! is_pos "$SAFETY_MARGIN"; then
    echo "ERROR: H1='$H1' H2='$H2' SAFETY_MARGIN='$SAFETY_MARGIN' must be integers > 0; refusing to init WAL" >&2
    exit 1
  fi
  LIVE_H=$(( H1 > H2 ? H1 : H2 ))
  SKIP_HEIGHT=$(( LIVE_H + SAFETY_MARGIN ))
  echo "Trusted heights: H1=${H1}, H2=${H2} -> LIVE_H=${LIVE_H}, SKIP_HEIGHT=${SKIP_HEIGHT}"
  ./bin/noegesis-node init-validator-state \
    -network testnet -data-dir ./host-b/data -genesis-file ./genesis.json -skip-height "$SKIP_HEIGHT"
)
```

   Example invocations before pasting the block above:
   - Option A (manual heights from two peer operators): `export H1=5000 H2=5001` (then `unset H1 H2` afterwards).
   - Option B (two private/SSH-tunneled endpoints): `export NODE1_URL="http://127.0.0.1:18091/api/status" NODE2_URL="http://127.0.0.1:18092/api/status"`.

   Verify the printed `SkipThrough` equals `${SKIP_HEIGHT}` and is strictly greater than the live chain height before starting Host B with `-validator-key`.

---

## 6. Graceful Stop, Exit Codes & Node Upgrade Procedure

`noegesis-node` never auto-downloads or auto-executes remote binaries.

### 6.0 Graceful Stop (`SIGTERM` / `SIGINT`), Exit Codes & Supervisor Stop Timeouts

Send `SIGTERM` (Unix) or `SIGINT` (`Ctrl-C` / `os.Interrupt`) to stop a running node cleanly:

```bash
# Direct foreground/background process:
kill -TERM <PID>
# Linux systemd:
sudo systemctl stop noegesis-node
# macOS launchd:
launchctl bootout "gui/$(id -u)/com.noegesis.node"
# Docker / Docker Compose:
docker stop <container>   # or: docker compose down
```

- **Graceful shutdown sequence**: Upon receiving the first `SIGTERM`/`SIGINT` (after startup initialization completes), `noegesis-node` logs `[NOEGESIS SHUTDOWN] received <sig>; starting graceful shutdown (timeout=8s)` to stderr, cancels active SSE/HTTP streams (`/synapse/stream`) and stops the HTTP server, stops BFT/P2P loops and waits for any already-running BFT timer callbacks and in-flight disk writes (`blocks.log`, `priv_validator_state.json`, `brains/`, `exams/`) to finish, flushes `peers.dat`, releases `<DATA_DIR>/LOCK` **strictly last**, logs `[NOEGESIS SHUTDOWN] graceful shutdown complete`, and exits with code **`0`**. Normal shutdown is never recorded as a fatal consensus error.
- **Signals during startup `blocks.log` replay**: Signal handling is registered **after** `NewDevnetNodeWithConfig` finishes startup replay and initialization. Receiving `SIGTERM`/`SIGINT` during startup replay terminates via OS default signal behavior; because startup replay is read-only until verified, `blocks.log` and `priv_validator_state.json` remain safe (and any incomplete trailing record from an earlier crash is recovered automatically on the next boot).
- **8-second timeout & second signal**: Graceful shutdown has a **total budget of 8 seconds** (chosen to finish with a 2-second cushion inside Docker's default 10-second `docker stop` grace period before `SIGKILL`). If shutdown exceeds 8 seconds, stderr prints the exact step where it stalled and the process exits with code **`1`**. Sending a **second** `SIGTERM`/`SIGINT` while shutdown is already in progress exits immediately with non-zero code **`1`**.
- **Process exit codes**:
  - `0`: Clean graceful shutdown (`SIGTERM`/`SIGINT` completed within 8 seconds with no prior fatal consensus error and `Close()` returned no error), or successful CLI subcommand.
  - `1`: Startup/config/bind error, fatal consensus stop (`fatal consensus stop: ...`), `Close()` failure (e.g., `peers.dat` or lock error), 8-second graceful shutdown timeout, or immediate exit on a second signal during shutdown.
  - `2`: CLI usage error or invalid flags.
- **Supervisor stop timeouts (aligned with 8s graceful budget)**:
  - Linux `systemd` (`docs/examples/noegesis-node.service`): `KillSignal=SIGTERM`, `TimeoutStopSec=10s`.
  - macOS `launchd` (`docs/examples/com.noegesis.node.plist`): `ExitTimeOut` = `10` seconds.
  - Docker Compose (`docker-compose.yml`, `docker-compose.bft.yml`): `stop_grace_period: 10s` (matching `docker stop` default 10s).
  All three give `noegesis-node` a 2-second margin past its 8-second internal timeout to flush diagnostic output before `SIGKILL`.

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

Use when a non-validator node needs to resync `blocks.log` from peers. First confirm `noegesis-node` is stopped, remove chain data while optionally preserving `node-identity.json`, and then restart the full node with `-peers <seed:9090>` to resync from height 0:

```bash
rm -rf ./data/blocks.log ./data/brains ./data/exams ./data/peers.dat
```

### 7.2 New-Network / New-Genesis Reset (Validator or Full Node)

Use **only** when switching to a brand-new `genesis.json` (different `GenesisHash`). Confirm `noegesis-node` is stopped, archive the old data directory, verify `new-genesis.json`, and (validators only) initialize a fresh WAL bound to the new `GenesisHash`:

```bash
(
  set -euo pipefail
  mv ./data "./data.archive.$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p ./data && chmod 700 ./data
  ./bin/noegesis-node verify-genesis -file ./new-genesis.json
  ./bin/noegesis-node init-validator-state \
    -network testnet \
    -data-dir ./data \
    -genesis-file ./new-genesis.json \
    -genesis
)
```

> **NEVER delete `priv_validator_state.json` and run `init-validator-state -genesis` on an already-running chain with the same `GenesisHash` and `validator-wallet.json`.** That erases double-sign protection and risks slashing.

---

## 8. Log Collection & Sanitized Incident Bundle

When reporting a stall, fatal consensus stop (`exit 1` with `fatal consensus stop: ...`), or peer issue, collect a **sanitized** diagnostic bundle that **never** includes private keys or WAL contents. The block runs in a subshell `( ... )` so missing-log or secret-detection errors exit cleanly without closing your interactive terminal (on Linux `systemd`, capture logs with `journalctl -u noegesis-node -n 500 --no-pager > "${BUNDLE_DIR}/node.log"` instead of reading `LOG_FILE`):

```bash
(
  set -euo pipefail
  LOG_FILE="${LOG_FILE:-./node.log}"
  DATA_DIR="${DATA_DIR:-./data}"
  BUNDLE_DIR="./diag-$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "${BUNDLE_DIR}"

  ./bin/noegesis-node version > "${BUNDLE_DIR}/version.txt" 2>&1 || true
  ./bin/noegesis-node healthcheck -url http://127.0.0.1:8090/api/status > "${BUNDLE_DIR}/healthcheck.txt" 2>&1 || true
  curl -sS http://127.0.0.1:8090/api/status > "${BUNDLE_DIR}/status.json" 2>&1 || true
  curl -sS http://127.0.0.1:8090/api/validators > "${BUNDLE_DIR}/validators.json" 2>&1 || true
  ls -la "${DATA_DIR}" > "${BUNDLE_DIR}/data-dir-listing.txt" 2>&1 || true

  if [ ! -f "${LOG_FILE}" ]; then
    echo "ERROR: log file not found: ${LOG_FILE} (set LOG_FILE=/path/to/node.log or start node with '>> ./node.log 2>&1')" >&2
    exit 1
  fi
  tail -n 500 "${LOG_FILE}" > "${BUNDLE_DIR}/node.log"

  if grep -R -i -E 'master_seed_hex|last_sign_bytes_hex' "${BUNDLE_DIR}" >/dev/null 2>&1; then
    echo "ABORT: secret material detected in ${BUNDLE_DIR}" >&2
    exit 1
  fi

  tar -czf "${BUNDLE_DIR}.tar.gz" -C "$(dirname "${BUNDLE_DIR}")" "$(basename "${BUNDLE_DIR}")"
  ls -lh "${BUNDLE_DIR}.tar.gz"
)
```

---

## 9. Autostart on Boot

### 9.1 Linux `systemd` (Recommended for Servers — 未实机验证 / Not Yet Verified on a Live Linux Host)

> **未实机验证 (Not verified on a live Linux host)**: The `systemd` unit file and installation commands below are provided as a reference template based on `noegesis-node` flags and have **not** yet been executed end-to-end on a live Linux `systemd` machine. Validate on a staging Linux host before production use.

A ready-to-use unit template is provided at [`docs/examples/noegesis-node.service`](examples/noegesis-node.service).

Key safety settings in the unit:
- Dedicated unprivileged user (`noegesis`), `UMask=0077`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/noegesis`.
- `EnvironmentFile=/etc/noegesis/node.env` (`0600`) provides `NOEGESIS_VALIDATOR_KEY_FILE=/etc/noegesis/validator-wallet.json` (no secret flags on the command line).
- `Restart=on-failure`, `RestartSec=5s`, `KillSignal=SIGTERM`, `TimeoutStopSec=10s` (matches the node's 8-second internal graceful shutdown timeout with a 2-second margin before `SIGKILL`), `StartLimitIntervalSec=300`, `StartLimitBurst=3`: limits automatic restarts so a fatal WAL or consensus divergence (`exit 1`) halts loudly instead of restart-looping.

Install binary, config, and unit on Linux:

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
```

> **CRITICAL (WAL initialization before starting `systemd`)**:
> - Run `init-validator-state -genesis` below **ONLY** for a brand-new height-0 genesis launch.
> - If joining an already-running chain, migrating an existing validator, or recovering from disaster, **DO NOT** run `-genesis` — first prepare `/var/lib/noegesis/priv_validator_state.json` (owned by `noegesis:noegesis`, mode `0600`) using **§4** (sync as non-validator full node first) or **§5** (carry WAL from Host A / compute `-skip-height` from two trusted nodes), then install and start the unit.

For a **brand-new height-0 genesis launch ONLY**, initialize `/var/lib/noegesis/priv_validator_state.json` as `noegesis`:

```bash
sudo -u noegesis /usr/local/bin/noegesis-node init-validator-state \
  -network testnet \
  -data-dir /var/lib/noegesis \
  -genesis-file /etc/noegesis/genesis.json \
  -genesis
```

Edit `docs/examples/noegesis-node.service` to set your real `-peers` (and optional `-p2p-advertise`), then install and enable the service:

```bash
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

1. Create the data and log directories referenced by the plist (`StandardOutPath` / `StandardErrorPath`), ensure `/usr/local/bin` exists, and install the binary, `genesis.json`, and `validator-wallet.json` into the exact paths referenced in the plist:

```bash
(
  set -euo pipefail
  umask 077
  mkdir -p "$HOME/.noegesis/data" "$HOME/.noegesis/logs"
  chmod 700 "$HOME/.noegesis" "$HOME/.noegesis/data" "$HOME/.noegesis/logs"
  sudo install -d -m 0755 /usr/local/bin
  sudo install -m 0755 ./bin/noegesis-node /usr/local/bin/noegesis-node
  install -m 0644 ./genesis.json "$HOME/.noegesis/genesis.json"
  install -m 0600 ./keys/validator-wallet.json "$HOME/.noegesis/validator-wallet.json"
)
```

2. Initialize `$HOME/.noegesis/data/priv_validator_state.json` **before** loading the plist:
   - Run `-genesis` below **ONLY** for a brand-new height-0 genesis launch.
   - If joining a running chain, migrating, or recovering from disaster, prepare `$HOME/.noegesis/data/priv_validator_state.json` (`0600`) via **§4** or **§5** instead — **never** run `-genesis` on a live chain:

```bash
/usr/local/bin/noegesis-node init-validator-state \
  -network testnet \
  -data-dir "$HOME/.noegesis/data" \
  -genesis-file "$HOME/.noegesis/genesis.json" \
  -genesis
```

3. Install and load the `launchd` plist in **three separate steps** so you never bootstrap unedited placeholders and never overwrite your edited plist:

   **3a. Copy the template** (creates `~/Library/LaunchAgents` if needed; refuses to overwrite if the target plist already exists):

```bash
(
  set -euo pipefail
  PLIST="$HOME/Library/LaunchAgents/com.noegesis.node.plist"
  mkdir -p "$HOME/Library/LaunchAgents"
  if [ -e "$PLIST" ]; then
    echo "Already exists: $PLIST (skipping copy to preserve your edits)"
  else
    cp docs/examples/com.noegesis.node.plist "$PLIST"
    chmod 644 "$PLIST"
    echo "Copied template -> $PLIST"
  fi
)
```

   **3b. Edit placeholders** — open `~/Library/LaunchAgents/com.noegesis.node.plist` and replace every occurrence of `REPLACE_USER` (with your macOS username/home path), `PEER1_HOST`, and `PEER2_HOST` (and add `-p2p-advertise <PUBLIC_IP:9090>` if behind NAT):

```bash
"${EDITOR:-vi}" "$HOME/Library/LaunchAgents/com.noegesis.node.plist"
```

   **3c. Validate placeholders + XML syntax, then load** (aborts without running `launchctl bootstrap` if any placeholder remains):

```bash
(
  set -euo pipefail
  PLIST="$HOME/Library/LaunchAgents/com.noegesis.node.plist"
  if [ ! -f "$PLIST" ]; then
    echo "ERROR: $PLIST does not exist; run step 3a first." >&2
    exit 1
  fi
  if grep -En 'REPLACE_USER|PEER1_HOST|PEER2_HOST' "$PLIST" >&2; then
    echo "ERROR: unedited placeholders remain in $PLIST; edit the file first (refusing to run launchctl bootstrap)." >&2
    exit 1
  fi
  plutil -lint "$PLIST"
  launchctl bootstrap "gui/$(id -u)" "$PLIST"
  launchctl print "gui/$(id -u)/com.noegesis.node"
)
```

To stop and permanently prevent auto-restart on next login/reboot (e.g., before migrating off this host):

```bash
launchctl bootout "gui/$(id -u)/com.noegesis.node"
launchctl disable "gui/$(id -u)/com.noegesis.node"
mkdir -p "$HOME/.noegesis-disabled"
mv ~/Library/LaunchAgents/com.noegesis.node.plist \
  "$HOME/.noegesis-disabled/com.noegesis.node.plist.disabled"
```

> **Re-enabling after `launchctl disable`**: If you previously ran `launchctl disable "gui/$(id -u)/com.noegesis.node"`, `launchctl bootstrap` alone will NOT start the agent again — you MUST first run `launchctl enable "gui/$(id -u)/com.noegesis.node"` (after restoring the plist and verifying WAL safety) before calling `launchctl bootstrap`.
