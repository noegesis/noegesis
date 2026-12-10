# Noegesis Public Testnet & Fair-Launch Operator Guide

> **Honest Status Disclosure (`v0.9.x` — Phase D Public Testnet Not Yet Open & `WeightRootV2` Testnet Reset Pending Architect Review)**:
> 1. **Legacy `noegesis-testnet-1` Voided by `WeightRootV2` & `SPEC-003 §1.2` Hardened Merkle**: Switching to 4 KiB chunked `WeightRootV2` (`.noe` v2), RFC 6962 leaf/internal-node domain separation + odd-node promotion (`SPEC-003 §1.2`), `DomainHashFields`, and BIP-350 Bech32m addresses changes every `TxRoot`, `WeightRoot`, `TraceRoot`, `ExamRoot`, and Genesis block hash. **Devnet and `noegesis-testnet-1` MUST re-genesis cleanly — existing data directories cannot be migrated in place, and all legacy testnet data/balances are void.** Testnet `NOE` have **zero monetary value** and will **never carry over to any subsequent testnet or mainnet**.
> 2. **Candidate Reset Genesis (`noegesis-testnet-2` — Pending Architect Review, NOT Yet Published/Launched)**:
>    - Target `NetworkID`: `noegesis-testnet-2` (superseding `noegesis-testnet-1`)
>    - Candidate `GenesisAnchor`: *TBD — awaits architect approval of a pre-announced future Bitcoin mainnet block height (`btc:<H_btc>:<blockhash> | <UTC> | Noegesis Testnet-2 WeightRootV2 Reset`)*
>    - Epoch 0 Uniform Baseline `WeightRootV2`: `fd56ec725d24483fae6af0a9db4004db6a5815ff18fb28786c9d8874dd2ac651` (`ByteM0-Genesis-Uniform`, `.noe` v2, `DENSE_Q16`, hardened `SPEC-003 §1.2` Merkle)
>    - `TotalGenesis`: strictly `0 NOE`; committee public keys embedded in `genesis.json` (`SPEC-003 §3.8`)
>    - **Status**: Parameters are staged for architect review ONLY — no new public testnet has been launched or announced yet.
> 3. **Public TCP Seeds**: `seed1.noegesis.com` and `seed2.noegesis.com` are **not yet deployed** (DNS currently does not resolve; `main` / `v0.9.1+` logs `[WARN] [P2P]` when DNS seed resolution returns 0 peers). Once the Phase D Edge-only public testnet launches, real seed addresses, operator identities, node counts, and the signed fair-launch `genesis.json` will be published here.
> 4. **Audit & Wipe Risk**: No independent third-party security or cryptographic audit has been completed yet. All pre-mainnet testnet balances will be wiped before mainnet launch.

This guide documents how independent operators, validators, and miners verify official binaries, organize and independently verify a **Fair-Launch Genesis Ceremony** (`TotalGenesis = 0 NOE`), run a self-hosted P2P/BFT testnet cluster, and interact with local wallet, mining, and OpenAI-compatible inference endpoints.

---

## 1. Download & Verify Official Binaries (Published Release `v0.9.0`)

Verify downloads with your OS checksum tool (`shasum` / `sha256sum`) **before** executing any downloaded binary, then verify the read-only **FIPS 204 ML-DSA-65** release manifest against the independent signer fingerprint channels (`https://noegesis.com/security` and `https://noegesis.com/.well-known/noegesis-signer.txt`):

```bash
# 1. Auto-detect OS/Arch and download the latest published release (v0.9.0)
VER=v0.9.0; OS=$(uname -s | tr A-Z a-z); ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
BIN="noegesis-node-${VER}-${OS}-${ARCH}"; WALLET="noegesis-wallet-${VER}-${OS}-${ARCH}"
BASE="https://github.com/noegesis/noegesis/releases/download/${VER}"
curl -fSLO "${BASE}/${BIN}" -fSLO "${BASE}/${WALLET}" -fSLO "${BASE}/SHA256SUMS.txt" -fSLO "${BASE}/release-manifest-${VER}.json"

# 2. Layer-1 SHA-256 verification BEFORE running anything (Linux: sha256sum -c --ignore-missing SHA256SUMS.txt)
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
chmod +x "./${BIN}" "./${WALLET}"

# 3. Layer-2 read-only post-quantum ML-DSA-65 manifest verification (never auto-executes remote code)
# Website HTTPS mirror channels (see https://noegesis.com/security.html for trust boundaries):
#   https://noegesis.com/security.html
#   https://noegesis.com/.well-known/noegesis-signer.txt
# Canonical Trusted Signer address (`main` / `v0.9.1+`, BIP-350 Bech32m):
#   noe1lrhgmzduzukv7fa9r8v6v86gvfqpq97fdwwcxh9lg4xhcqpshx2s66zhal
# (Note: archived v0.9.0 is UNSUPPORTED per SECURITY.md and accepted legacy noe1_<64hex>;
#  on main / v0.9.1+, pass the Bech32m address above.)
"./${BIN}" check-update \
  -manifest "./release-manifest-${VER}.json" \
  -trusted-signer noe1lrhgmzduzukv7fa9r8v6v86gvfqpq97fdwwcxh9lg4xhcqpshx2s66zhal \
  -verify-file "./${BIN}"
```

*(Note: Features marked **`main` / `v0.9.1+`** below—including `genesis_anchor` in `/api/status`, auto-persisted `node-identity.json`, `noegesis-wallet stake/unstake`, and `main`'s `sdk/python/rsi_agent.py`—require building from `main` with Go `1.27+` until `v0.9.1` is released. Do not mix `main`'s Python SDK with `v0.9.0` binaries.)*

---

## 2. Fair-Launch Genesis Ceremony & Independent Anchor Verification

### 2.1 Ceremony Governance Process (Required for Phase D Public Testnet & Mainnet)

A credible zero-premine launch requires a public pre-commitment **before** the entropy anchor exists:

1. **Signed Pre-Launch Announcement**: Core maintainers publish an ML-DSA-65 signed launch notice on GitHub Releases and `https://noegesis.com/security` at least **7 days** before genesis, specifying:
   - Target network ID (`noegesis-testnet-2` / `noegesis-mainnet-1`),
   - Target future **Bitcoin mainnet block height** `H_btc` (chosen at least `1,008` blocks / ~1 week in the future so its hash is unknowable at announcement time),
   - Public list of initial bootstrap validator public keys (`bft-committee.json`) and operator identities (`SPEC-005 §5`),
   - Public seed endpoints and exact genesis deadline.
2. **Structured External Anchor (Offline Format-Validated)**: Once Bitcoin block `H_btc` is mined and confirmed, every operator independently constructs the identical canonical anchor string (validated offline by `ValidateExternalAnchor` with zero network I/O; free-form text goes strictly after ` | `):
   ```text
   btc:<height>:<64-lowercase-hex-blockhash> | <headline>
   ```
   Example:
   ```text
   btc:950000:0000000000000000000123456789abcdef0123456789abcdef0123456789abcd | 2026-12-15T00:00:00Z | Noegesis Phase D Fair Launch
   ```
3. **Deterministic Genesis Generation (Mandatory `-committee`)**:
   > **Security Requirement**: A committee-less genesis is **forbidden on all public networks (`testnet` and `mainnet`)** and is unconditionally rejected by `noegesis-node genesis`, `verify-genesis`, and node startup (`ErrGenesisRequiresCommittee`). Committee-less single-proposer mode is restricted strictly to local `-network devnet`. `genesis.json` carries no unconstrained wall-clock `genesis_unix` field; launch timing is proven independently by the Bitcoin block timestamp referenced in `external_anchor`.
   ```bash
   ./noegesis-node genesis \
     -network testnet \
     -anchor "btc:950000:0000000000000000000123456789abcdef0123456789abcdef0123456789abcd | 2026-12-15T00:00:00Z | Noegesis Phase D Fair Launch" \
     -committee ./bft-committee.json \
     -out genesis.json

   ./noegesis-node verify-genesis -file genesis.json
   ```

### 2.2 What `verify-genesis` Does — and Does NOT — Verify

> **Important Security Caveat**: `noegesis-node verify-genesis` performs **zero network I/O**. It verifies **strict internal file integrity**—rejecting unknown JSON fields (`DisallowUnknownFields`), verifying every declared field (`spec_version`, `network`, `network_id`, `external_anchor` syntax, `free_slots_per_epoch`, `epoch_duration_blocks`, `policy_hash`, `genesis_committee`, `genesis_committee_hash`, `corpus_root`, `baseline_*`, `genesis_hash`), and enforcing `zero_premine == true` plus a non-empty `genesis_committee`. **A syntactically valid fabricated Bitcoin block hash will still print `GENESIS VERIFIED (file integrity only)`!**

Before trusting any network's fair-launch claim, operators MUST independently check the external anchor against an untrusted-free Bitcoin source (your own `bitcoin-cli` or multiple independent block explorers):

```bash
# Example independent Bitcoin anchor verification using your own Bitcoin node:
BTC_HEIGHT=950000
EXPECTED_HASH="000000000000000000012345..."
ACTUAL_HASH=$(bitcoin-cli getblockhash "$BTC_HEIGHT")
test "$ACTUAL_HASH" = "$EXPECTED_HASH" && echo "BTC BLOCK HASH MATCH"
bitcoin-cli getblockheader "$ACTUAL_HASH" | grep -E '"height"|"time"'
# Confirm: (1) height == pre-announced BTC_HEIGHT, (2) block time > signed announcement UTC time.
```

On `main` (`v0.9.1+`), every running node exposes both `genesis_hash` and `genesis_anchor` in `GET /api/status` and `/synapse/pulse`, allowing peers to audit the exact anchor string used to derive `GenesisHash`. Per `SPEC-003 §4.2`, peers with mismatched `GenesisHash` are disconnected on `MsgHello`.

---

## 3. Running a Self-Hosted Testnet Cluster & Why Plain Nodes Do Not Produce Blocks

### 3.1 Why Plain Full Nodes Stay at `height = 0` & Mandatory Committee Security Rule

> **Mandatory Committee Rule**: A genesis without `genesis_committee` **cannot be used for any public network (`testnet` or `mainnet`)** and is rejected at generation, verification, and node startup. Every `testnet`/`mainnet` block at `Height >= 1` MUST be proposed by the scheduled member of the genesis BFT committee `V_0` (via CometBFT `ProposerPriority`) and backed by a `>2/3` ML-DSA-65 Quorum Certificate (`QC`).

If you launch two plain `-network testnet` follower nodes with the same committee-bound `genesis.json` (and neither runs `-validator-key` from that committee), they will establish a P2P mesh (`peer_count = 1`), **and block height will remain `0` (`stage = 1.COMMIT`) — and any forged block signed by a non-committee key is rejected by both `ApplyBlock` and P2P `MsgBlock`**.

On zero-premine `testnet` and `mainnet`:
- **Plain full nodes (Neurons)** sync blocks, verify `SPEC-001/002` evaluations, and gossip transactions, **but never produce blocks**.
- **Blocks are produced only by the BFT validator committee (Cortex nodes)** running with:
  - A local CSPRNG `0600` validator keyfile (`-validator-key <wallet.json>`),
  - A shared `genesis.json` embedding the mandatory public-key-only genesis committee (`noegesis-node genesis -committee bft-committee.json -out genesis.json` — committed into `GenesisHash` per `SPEC-003 §3.8` so nodes with mismatched committees disconnect immediately at `MsgHello`; standalone `-bft-committee` is restricted to `devnet`),
  - An autonomous proposer ticker (`-bft-interval 10s`), and optionally `-dynamic-bft` so any miner who earns `NOE` from `0 NOE` via free-entry slots (`TxBootstrapCommit`) and stakes `>= 100 NOE` via `noegesis-wallet stake` joins the rotating committee permissionlessly after `H + 2` delay.

For a quick local 3-validator BFT cluster on one machine (uses `-allow-insecure-demo-seeds` — **local demo only, never for public networks**):

```bash
docker compose -f docker-compose.bft.yml up --build -d
curl -s http://127.0.0.1:8090/api/status | python3 -m json.tool
```

### 3.2 Manual Self-Hosted Multi-Operator Cluster (Seed + Validator + Miner)

1. **Each genesis validator** generates an independent `0600` keypair and exports its public-only descriptor, then embeds the combined `bft-committee.json` into `genesis.json`:
   ```bash
   ./noegesis-wallet keygen -out ./val1-wallet.json
   ./noegesis-node validator-pubkey -validator-key ./val1-wallet.json -power-noe 100
   # Combine all validators' JSON objects into a JSON array: bft-committee.json
   ./noegesis-node genesis -network testnet -anchor "btc:<height>:<hash> | <headline>" -committee ./bft-committee.json -out ./genesis.json
   ```
2. **Operator A (Seed & Validator Cortex — open TCP `9090`, keep HTTP `8090` local)**:
   ```bash
   ./noegesis-node \
     -genesis-file genesis.json \
     -node-id cortex-seed-1 \
     -addr 127.0.0.1:8090 \
     -p2p-addr 0.0.0.0:9090 \
     -validator-key ./val1-wallet.json \
     -bft-interval 10s \
     -dynamic-bft \
     -data-dir ./noegesis-cortex-1
   ```
3. **Operator B (Non-validator Miner / Full Node — outbound-only or loopback P2P)**:
   Omit `-p2p-addr` (outbound-only) or bind `127.0.0.1:9090` to avoid LAN/firewall prompts; pass your cluster's seed address via `-peers`. *(Do not pass `-dns-seeds seed1.noegesis.com` until Phase D public DNS seeds are deployed.)*
   ```bash
   ./noegesis-node \
     -genesis-file genesis.json \
     -node-id miner-ap-1 \
     -addr 127.0.0.1:8090 \
     -p2p-addr 127.0.0.1:9090 \
     -peers <seed-host-or-ip>:9090 \
     -no-default-seeds \
     -data-dir ./noegesis-miner-data
   ```

Verify sync status, `genesis_anchor`, `genesis_hash`, and peer count:

```bash
curl -s http://127.0.0.1:8090/api/status | python3 -m json.tool
```

---

## 4. Create a Post-Quantum Wallet

Create a local `0600` wallet with `noegesis-wallet` (compatible with both `v0.9.0` and `main`):

```bash
./noegesis-wallet keygen -out ~/.noegesis/wallet.json
./noegesis-wallet address -wallet ~/.noegesis/wallet.json
./noegesis-wallet balance -wallet ~/.noegesis/wallet.json -node http://127.0.0.1:8090
```

> **Honest Cryptography Scope (`SPEC-003 §2`)**: On-chain ledger transactions currently authenticate **bare FIPS 204 ML-DSA-65 addresses only** (`ledger/tx.go`). The P2MR dual-leaf SHA-256 WOTS+ Merkle fallback is implemented in `crypto/` and `noegesis-wallet` (`sign-p2mr` / `verify-p2mr`) only and is **not yet wired into ledger consensus**—do not treat current on-chain balances as having an active on-chain SHA-256 fallback until P2MR ledger integration ships.

---

## 5. Mine Your First `NOE` With `0 NOE` (`main` / `v0.9.1+` Node Required)

Every epoch reserves **8 permanent bounded free-entry micro-PoW slots** (`MaxFreeEntrySlotsPerEpoch = 8`), with unconditional Stage 7 full-exam re-verification for every provisional winner (`Phase A7 / E1`).

> **Version Requirement**: `sdk/python/rsi_agent.py` and `sdk/python/train_ssm_miner.py` on `main` rely on the auto-persisted `0600` `node-identity.json` wallet introduced after `v0.9.0`. Running `main`'s SDK against a `v0.9.0` node will fail with HTTP `400 miner_seed_hex: expected 64-char hex`. Build `noegesis-node` from `main` (or wait for `v0.9.1`) before running:
>
> **On-Chain Weight License Notice**: Any model revealed on-chain is permanently replicated across full nodes and cannot be retracted. Submit only models whose license permits public redistribution (e.g. `MIT`, `Apache-2.0`, `CC-BY-4.0`) — do not submit restricted, non-commercial, or `unknown`-license weights (see [`docs/CONTENT-LICENSE.md`](CONTENT-LICENSE.md)).

```bash
# Against a main-built local node (for local devnet, boot with `-network devnet -dev-solo-validator -data-dir ./data-devnet` and pass `--wallet`):
python3 sdk/python/rsi_agent.py \
  --node http://127.0.0.1:8090 \
  --wallet ~/.noegesis/wallet.json \
  --bootstrap \
  --train WHITEPAPER.md,README.md \
  --rounds 3
```

---

## 6. Query the Active Open Brain via OpenAI-Compatible API

Point any AI agent, IDE, or OpenAI client at your local node's pure-integer `SPEC-001` inference server:

```bash
curl -s http://127.0.0.1:8090/v1/models
curl -s http://127.0.0.1:8090/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"noegesis-latest","messages":[{"role":"user","content":"Noegesis: Proof of Intelligence"}],"max_tokens":48}'
```

> **Gen #0 Behavior Note**: A fresh unsynced node starts with `Gen #0` (an untrained uniform 8.0 bpb prior). On `v0.9.0`, `/v1/chat/completions` on `Gen #0` emitted NUL bytes (`\x00`); on `main` (`v0.9.1+`), it returns an explicit **HTTP `503`** JSON error instructing you to sync peers or train `Gen #1` first. Once at least `Gen #1` is synced or trained, `/v1/chat/completions` returns deterministic completions.
