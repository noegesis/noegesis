# SPEC-003: Post-Quantum Cryptography, Free-Entry Slots, P2P Wire Protocol & Release Signing

**Status**: Reference Specification v0.7 (`protocol_version = 7`, aligned with `p2p/wire.go` & `main` Prototype `v0.9.x`)  
**Supersession Notice**:
- **§3.2** (v0.9 first-come-first-served free slots) is **superseded in Phase B by `SPEC-005 §4.4`** (best-work lowest-hash selection + canary-gas difficulty floor).
- **§4.4** (v0.9 proposer-mediated `MsgExamBundle` Layer 1 sync) is **superseded in Phase B by `SPEC-004`** (on-chain `TxExamData` + commit-reveal beacon + proposer-neutral trimmed scoring).
- **Normative Test Vectors**: `crypto/testdata/spec003_golden_vectors.json` & `evalvm/testdata/golden_vectors.json`.

---

## 1. Cryptographic Conventions, Endianness & Merkle Tree Rules

### 1.1 Domain Separation & Endianness

All hashes use standard `SHA-256` (32 bytes) with null-terminated domain separation:
```text
DomainHash(domain, p_1, ..., p_k) = SHA256(UTF8(domain) || 0x00 || p_1 || ... || p_k)
```

**Cross-SPEC Endianness Convention**:
- **Big-Endian (`be16`, `be32`, `be64`)**: All `SPEC-003` hash preimages, `BlockHeader`, `Tx.signBytes()`, `ReleaseManifest`, `GenesisTicket`, P2P frame length prefixes, and `SPEC-001/002` structural metadata (`idx`, `rows`, `cols`, `step`, `runningMicroNats`, `Exam.Hash()`, `ByteTokenizer.Hash()`).
- **Little-Endian (`le32`)**: Raw `SPEC-001/002` numeric tensor/register payloads (`WeightTensor.Values` in `LeafHash`, `StateBytes_t`, `Instruction.MinQ16/MaxQ16`, and packed `Q8_B32`/`Q4_B32` blocks).

### 1.2 Binary Merkle Tree (`crypto/merkle.go`) & Odd-Leaf Duplication Analysis (`CVE-2012-2459`)

`ComputeMerkleRoot(leaves)` hashes leaf digests directly without re-wrapping:
- Empty slice (`len == 0`) → `DomainHash("noegesis/v0/merkle-null")`.
- Non-empty slice → pair `(L, R)` as `DomainHash("noegesis/v0/merkle-node", L || R)`, duplicating the odd trailing node on uneven levels (`R = L`).

**Security Analysis (CVE-2012-2459-Class Trailing-Leaf Duplication)**:
Because odd levels duplicate the trailing node, `[A, B, C]` and `[A, B, C, C]` produce the **exact same root** (demonstrated explicitly in `crypto/testdata/spec003_golden_vectors.json`):
- **Protected callers**:
  - `P2MR` (`crypto/p2mr.go`) always has a fixed leaf count (`3` leaves) with distinct domain-separated leaf tags (`p2mr-leaf-lattice`, `p2mr-leaf-hash`, `p2mr-leaf-hybrid`).
  - `WeightRoot` (`evalvm/brain.go:170`) hashes the tensor index `be32(idx)` into every leaf, so appending a duplicate tensor at index `k` yields a *different* leaf hash than index `k-1`.
  - `TxRoot` (`ledger/chain.go`) validates transaction nonces sequentially during `applyTx`, so a duplicated trailing transaction `[txA, txB, txC, txC]` fails consensus with `ErrInvalidNonce`.
- **Residual caveat & v8 upgrade**: Generic callers that verify roots without committing leaf count or unique per-leaf indices MUST NOT assume collision resistance against trailing-leaf duplication. New v8 / `SPEC-004` Merkle commitments SHOULD bind `be64(len(leaves))` into the final root (or reject duplicate sibling pairs in inclusion proofs).

---

## 2. P2MR Dual-Leaf Post-Quantum Accounts (`crypto/p2mr.go`)

> **IMPORTANT IMPLEMENTATION STATUS (Honesty Disclosure)**:
> The 3-leaf P2MR account, pure `SHA-256` WOTS+ Merkle fallback, and Lattice Tripwire verification are **implemented and tested in `crypto/p2mr.go` and `cmd/noegesis-wallet` (`sign-p2mr` / `verify-p2mr`)**, **BUT are NOT yet wired into `ledger/` transaction consensus**. In `v0.9.x`, `ledger/tx.go:91,195` authenticates bare `FIPS 204 ML-DSA-65` `Sender` addresses ONLY (`AddressFromPublicKey(SenderPubKey)`). Tripping a Lattice Tripwire does **not** currently unlock on-chain `SHA-256` spending for ledger balances. Per `AGENTS.md §1`, P2MR ledger extensions are currently frozen while Phase A/B/C Proof-of-Intelligence priorities complete.

### 2.1 Master Seed Derivation

From a 32-byte CSPRNG `masterSeed`:
```text
latSeed  = DomainHash("noegesis/v0/p2mr-seed-lattice", masterSeed)
hashSeed = DomainHash("noegesis/v0/p2mr-seed-hash",    masterSeed)
```
- `latSeed` derives a deterministic **FIPS 204 ML-DSA-65** keypair (`crypto/mldsa`).
- `hashSeed` derives a stateful pure-`SHA-256` **WOTS+ Merkle Tree** of height $H \in [1, 12]$ ($2^H$ one-time signing slots).

### 2.2 Pure `SHA-256` WOTS+ Merkle Tree (`HashSigKeyPair`)

Parameters (zero lattice or elliptic-curve assumptions): `wotsLogW = 4` ($w = 16$), `wotsMsgChains = 64`, `wotsCsumLen = 3`, `wotsTotalLen = 67` (`67 × 32 B = 2,144 B` raw WOTS+ signature).

```text
pubSeed        = DomainHash("noegesis/v0/wots-pubseed", hashSeed)
sk(leaf, c)    = DomainHash("noegesis/v0/wots-sk", hashSeed, be32(leaf), be32(c))
step(x,l,c,s)  = DomainHash("noegesis/v0/wots-chain", pubSeed, be32(l), be32(c), be32(s), x)
pk(leaf, c)    = iterate step(..., s = 0..14) starting from sk(leaf, c)
leafHash(leaf) = DomainHash("noegesis/v0/wots-pk", pubSeed, pk(leaf,0) || ... || pk(leaf,66))
hashRoot       = ComputeMerkleRoot([leafHash(0), ..., leafHash(2^H - 1)])
```

> **CRITICAL STATEFUL WOTS+ SECURITY WARNING**:
> WOTS+ is a **one-time signature scheme**. The wallet's default tree height `H = 4` provides **ONLY 16 one-time hash signatures** (`hash_next_index = 0..15`). Restoring an older wallet backup after signing with the `hash` or `hybrid` leaf rolls back `hash_next_index` and **catastrophically reuses a one-time WOTS+ key**, allowing forgery. Operators planning hash-only use SHOULD generate wallets with higher height (e.g., `-height 8` or `10` = 256–1,024 slots) and immediately refresh offline backups after every hash/hybrid signature. Any future on-chain P2MR ledger integration MUST track spent WOTS+ leaf indices on-chain and reconcile `hash_next_index` against chain state before signing.

### 2.3 Three-Leaf Account Root & Leaf Index vs. Leaf Version

Notice the strict distinction between **0-based Merkle Leaf Index (`0, 1, 2`)** and **1-based Wire `P2MRLeafVersion` (`1, 2, 3`)**:

| Merkle Leaf Index | `P2MRLeafVersion` (Wire Enum) | Leaf Preimage | Purpose |
| :---: | :---: | :--- | :--- |
| `0` | `1` (`P2MRLeafLattice`) | `DomainHash("noegesis/v0/p2mr-leaf-lattice", latPub)` | Stateless `ML-DSA-65` path (context `"noegesis/v0/sig/p2mr"`) |
| `1` | `2` (`P2MRLeafHashOnly`) | `DomainHash("noegesis/v0/p2mr-leaf-hash", hashRoot)` | Stateful pure-`SHA-256` fallback (`~2,240 B`) |
| `2` | `3` (`P2MRLeafHybrid`) | `DomainHash("noegesis/v0/p2mr-leaf-hybrid", latPub, hashRoot)` | Dual signature (`ML-DSA-65` AND `SHA-256`) |

```text
AccountAddress = ComputeMerkleRoot([Leaf[index=0], Leaf[index=1], Leaf[index=2]])
```

**Canonical Lossless Address Encoding (`crypto/mldsa.go`)**: All addresses serialize losslessly as `noe1_` + 64 lowercase hex chars (69 chars total), accepted by `crypto.ParseAddress` alongside raw 64-hex.

**Lattice Tripwire (`P2MRPolicy.LatticeTripwireTripped`, crypto-layer)**: When `true`, `P2MRLeafVersion = 1` (Index `0`) is rejected (`ErrLatticeTripwireTripped`), while `P2MRLeafVersion = 2` (Index `1`) and `3` (Index `2`) remain valid.

---

## 3. Networks, Canonical Monetary Constants & Free-Entry Slots

### 3.1 Canonical Network Modes & Single-Source Monetary Constants (`node/network.go`, `protocol/monetary.go`)

| Mode | `NetworkID` | `TotalGenesis` | Epoch Schedule (`Commit / Delay / Reveal / Challenge`) | Default Exam Substrate |
| :--- | :--- | :---: | :--- | :--- |
| `devnet` | `noegesis-devnet-1` | `5,000 NOE` (demo) | `3 / 2 / 3 / 2` (`10` blocks) | `<data-dir>/reality_corpus.bin` snapshot |
| `testnet` | `noegesis-testnet-1` | **`0 NOE`** | `3 / 2 / 3 / 2` (`10` blocks) | `-reality-feeds` live feeds; offline fallback `CanonicalRealityCorpus()` (**devnet/test fixture ONLY**) |
| `mainnet` | `noegesis-mainnet-1` | **`0 NOE`** | `5760 / 1440 / 1440 / 1440` (`10,080` blocks ≈ 7 days) | **MUST NOT use `CanonicalRealityCorpus()`** — Phase B `SPEC-004` `TxExamData` only (`0 NOE` minted if pool `< MinL1Bytes`) |

> **WARNING — `CanonicalRealityCorpus()` Is NOT Valid for Minting (`node/network.go:76`)**:
> `CanonicalRealityCorpus()` repeats a fixed `~1.5 KiB` compiled string to `8 KiB` for deterministic offline startup. Because it is trivially memorizable, **mainnet MUST NEVER mint NOE on `CanonicalRealityCorpus()`**. Under `SPEC-004 §5.4`, if post-commit Layer 1 `TxExamData` falls below `MinL1Bytes` (`128 KiB`) or `MinDistinctSenders` (`16`), the epoch is marked `L1-insufficient` and mints strictly `0 NOE`.

**Canonical `v0.9` Monetary Constants (Single Source of Truth: `protocol/monetary.go:14-57`, `node/node.go:262-272`)**:
- `MaxSupplyNOE = 21,000,000` (`1 NOE = 10^8 noets`), `DefaultAlphaDenom = 256` ($\alpha = 1/256$), `SlashBurnBps = 5000` (`50%`).
- `MinBreakthroughMicroNats (ΔL_min) = 20,000 μnat` (`0.02 nat/B ≈ 0.0289 bpb`).
- `RefBreakthroughMicroNats (ΔL_ref) = 500,000 μnat` (`0.50 nat/B ≈ 0.7213 bpb`).
- `MinBondNoets = 100 NOE`, `ChallengeBondNoets = 50 NOE`, `MinValidatorStakeNoets = 100 NOE`.
- *Phase B Supersession*: `SPEC-005 §2–3` supersedes fixed `ΔL_min`/`ΔL_ref` with log-relative `r_min_q16 = 328` (~0.5%), `r_ref_q16 = 3361` (~5%), and `Z = 3` batch-means significance over `≥ 32 × 4 KiB = 128 KiB`.

### 3.2 `GenesisTicket` Free-Entry Slots (`protocol/genesis.go`) & Squatting Analysis

In `v0.9`, `TxBootstrapCommit = 0x05` allows `Bond = 0`, `Fee = 0` for up to `MaxFreeEntrySlotsPerEpoch = 8` admissions per epoch using:
```text
TicketHash = DomainHash("noegesis/v0/genesis-pow-ticket",
                        MinerAddr[32] || be64(Epoch) || be32(Tier) || CommitHash[32] || be64(PowNonce))
reqBits    = 12 + used + (2 if CirculatingSupply >= 1,000 NOE else 0)   // range 12..21 bits
```

**Known `v0.9` Squatting Vulnerability & Attack Cost Analysis (`docs/ARCHITECTURE-DIRECTION.md §6.2 E4`)**:
- In `v0.9`, first-come-first-served allocation caps at `reqBits = 21` (`used = 7`, post-bootstrap). Filling all 8 slots requires an expected $\sum_{u=0}^{7} 2^{14+u} = 2^{14}(2^8 - 1) = 4{,}177{,}920$ SHA-256 hashes—**taking only ~1–3 seconds on a single laptop CPU**—and failing to reveal a `Bond = 0` commit incurs zero financial penalty!
- **Approved Phase B Redesign (`SPEC-005 §4.4`)**: Replaces `v0.9` first-come-first-served slots with:
  1. **Best-Work Selection at `H_commit`**: Any number of `GenesisTicket` commits may compete during `[H_start, H_commit]`; at `H_commit`, only the **8 tickets with the lowest `TicketHash`** win the slots (so a squatter cannot lock out higher-work honest miners by arriving first).
  2. **Verification-Cost Difficulty Floor**: Minimum difficulty `ceil(log2(MaxCanaryGas(tier) * K_work))` ensures squatting all 8 slots costs at least as much compute as the network spends verifying their canaries.
  3. **Edge-Only Restriction**: Free-entry (`Bond == 0`) slots are restricted to **Tier 0 Edge** only (see §3.3).

### 3.3 Mandatory Stage 7 Verification Guard & Multi-Tier Scaling Boundary (`protocol/epoch.go`)

- **Tier 0 Edge & Phase A Interim Rule**: In `v0.9`, `FinalizeRatchetAndMint` unconditionally re-executes `evalvm.Evaluate` on full $E_t$ for any `Bond == 0` provisional winner (Phase A `E1` extends unconditional full re-verification to **all** winners—bonded or unbonded—until Phase C interactive bisection ships).
- **Tier 1 Desktop & Tier 2 Flagship Boundary**: Full-network re-execution of `Bond == 0` winners is **computationally infeasible** for `7B–400B` models. Therefore, Desktop and Flagship tiers **do NOT permit `Bond == 0` free slots** and will open only in **Phase C** under optimistic interactive $O(\log_2 T)$ bisection with reward-scaled bonds ($B_i \ge \beta \cdot R_{\text{claimed}}, \beta \ge 1$, `SPEC-005 §4.3`).

### 3.4 Permissionless BFT Validator Staking & 50/50 Fee Split (`ledger/tx.go`, `ledger/bft.go`)

- `TxValidatorStake = 0x06` (`Amount >= 100 NOE`) and `TxValidatorUnstake = 0x07` are client-signed ML-DSA-65 transactions submitted via `noegesis-wallet stake|unstake` → `POST /api/tx/submit` (and gossiped via `MsgTx = 0x0F`).
- Fast-layer fees split **50% to block proposer / 50% burned**.
- *Known Phase A/B Gaps*: Equivocation slashing and ≥1-epoch unbonding (`E2`), bootstrap validator sunset (`SPEC-005 §5.2`), and minimum phase wall-clock durations (`E6`) are specified but not yet implemented in `v0.9`.

### 3.5 Consensus Block Header Timestamp Validation & Arrow-of-Time Cutoff (`ledger/block.go`, Phase A3)

Consensus MUST NOT read wall-clock `time.Now()`. Instead, `BlockHeader.TimestampUnix` is validated strictly against the parent block header:
- **Height 1** (`parent.TimestampUnix == 0`): MUST satisfy `TimestampUnix > 0`.
- **Height ≥ 2** (`parent.TimestampUnix > 0`): MUST satisfy strict monotonicity and bounded forward step:
  $$\text{parent.TimestampUnix} < \text{block.TimestampUnix} \le \text{parent.TimestampUnix} + 7{,}200\text{ s}$$
  (`MaxBlockTimestampStepSeconds = 7200`, rejecting backdated or clock-jump headers with `ErrInvalidTimestamp`).
- **Arrow-of-Time Exam Cutoff**: For epoch $t$, Layer 1 artifact filtering MUST use `cutoffUnix = Block[H_commit].Header.TimestampUnix` directly from chain state (never `time.Now()` and never `H_exam - 168h`). Every Layer 1 artifact MUST satisfy `PublishedUnix > cutoffUnix`.

---

## 4. P2P Wire Protocol (`v7`), PEX & Exam Sync (`p2p/wire.go`)

### 4.1 Wire Framing & Serialization Format (`v7` Go `gob` vs. `v8` Canonical Binary)

Every TCP message frame is length-prefixed with a 5-byte big-endian header:
```text
[be32(payloadLen)] [uint8(msgType)] [payload (payloadLen - 1 bytes)]
```
Frames with `payloadLen == 0` or `payloadLen > MaxFrameBytes` (`16 MiB = 16,777,216 B`) MUST be rejected before allocation (`ErrFrameTooLarge`).

> **Cross-Language Honest Caveat (`v7` uses Go `encoding/gob`)**:
> In `protocol_version = 7` (`p2p/wire.go`), the `payload` bytes are serialized using Go's standard-library `encoding/gob` over the Go structs listed below. Consequently, `v7` wire payloads are **Go-specific** and not trivially re-implemented in Rust/C/Python without a Go `gob` decoder. When `SPEC-004` bumps the wire protocol to **`v8`**, `gob` will be replaced by a canonical big-endian length-prefixed binary schema (matching `BlockHeader` and `ReleaseManifest`).

| `msgType` | Name | Go Struct & Canonical Fields (`p2p/wire.go`) |
| :---: | :--- | :--- |
| `0x01` | `MsgHello` | `HelloMsg{PeerID string, NetworkID string, ProtocolVersion uint32, MinPeerVersion uint32, ClientVersion string, ListenAddr string, GenesisHash [32]byte, Height uint64}` |
| `0x02` | `MsgGetBlocks` | `GetBlocksMsg{FromHeight uint64}` |
| `0x03` | `MsgBlock` | `BlockMsg{Block *WireBlock}` (`.noe` brains inside `TxReveal` encoded via canonical `miner.EncodeBrain`) |
| `0x04` | `MsgGetManifest` | `GetManifestMsg{}` |
| `0x05` | `MsgManifest` | `ManifestMsg{Manifest *storage.BrainManifest}` |
| `0x06` | `MsgGetChunks` | `GetChunksMsg{Hashes [][32]byte}` |
| `0x07` | `MsgChunks` | `ChunksMsg{Chunks []storage.StoredChunk}` |
| `0x08` | `MsgGetPeers` | `GetPeersMsg{MaxCount int}` |
| `0x09` | `MsgPeers` | `PeersMsg{Addrs []string}` |
| `0x0A` | `MsgGetExamBundle` | `GetExamBundleMsg{Epoch uint64}` *(deprecated in `SPEC-004` / v8)* |
| `0x0B` | `MsgExamBundle` | `ExamBundleMsg{Bundle *WireExamBundle}` *(deprecated in `SPEC-004` / v8)* |
| `0x0C` | `MsgProposal` | `ProposalMsg{Block *WireBlock}` |
| `0x0D` | `MsgVote` | `VoteMsg{Height uint64, BlockHash [32]byte, Vote ledger.CommitVote}` |
| `0x0E` | `MsgViewChange` | `ViewChangeMsg{Height uint64, NewRound uint32, Vote ledger.ViewChangeVote}` |
| `0x0F` | `MsgTx` | `TxMsg{RawTx []byte}` (gob-encoded `WireTx` via `p2p.EncodeTx`/`DecodeTx`) |

### 4.2 Network Isolation & Non-Security Peer Upgrade Advisory (`p2p/peer.go`)

Upon receiving `MsgHello`:
1. Mismatched `NetworkID`, `ProtocolVersion < local.MinPeerVersion`, or mismatched `GenesisHash` → **disconnect immediately**.
2. **Non-Security Informational Upgrade Hint**: Counting peers advertising `remoteProto > localProto` (`>= 30%` sets `UpgradeRecommended`; `remoteMin > localProto` sets `UpgradeRequired`) is **strictly non-security telemetry**—an attacker operating Sybil peers can trivially trigger the 30% threshold. Nodes MUST NEVER auto-download or auto-execute binaries, and operators MUST verify any release independently via `noegesis-node check-update -manifest <url> -trusted-signer <pinned_noe1_addr> -verify-file <binary>` (§5).

### 4.3 PEX Bounds & DNS Seeds (`p2p/discovery.go`)

- `ValidatePeerAddr` rejects empty strings, `> 128` bytes, invalid ports (`<= 0` or `> 65535`), and wildcard IPs (`0.0.0.0`, `::`).
- Caps: `MaxKnownPeers = 256`, `MaxPEXShare = 32`, `MaxAutoDialPeers = 16`, default P2P port `9090`.
- `ResolveDNSSeeds` queries DNS `A`/`AAAA` records (`seed1.noegesis.com:9090`, `seed2.noegesis.com:9090` by default on `testnet`/`mainnet`; note public TCP seed VPS hosts are not yet deployed as of `v0.9.x`).

### 4.4 Layer 1 In-Block Exam Payload (`Phase A2` Interim — **SUPERSEDED BY `SPEC-004`**)

> **TRUST ASSUMPTION & SUPERSESSION WARNING**:
> In Phase A2 (`v0.9.x`), external HTTP Atom/GitHub fetching is **strictly removed from consensus (`applyBlock`)**. Before proposing height `H_exam + 1`, the scheduled proposer assembles the exam off-consensus (filtered strictly by `PublishedUnix > Block[H_commit].Header.TimestampUnix` per §3.5) and embeds `Block.ExamPayload{Name, CanaryTokens, FullTokens}` directly in the `H_exam + 1` block body:
> - **Hard Size Cap**: `4 * (len(CanaryTokens) + len(FullTokens)) <= MaxBlockExamBytes = 256 KiB` (`262,144` bytes, `ledger/block.go`), with `len(CanaryTokens) >= 2` and `len(FullTokens) >= 2`.
> - **Zero-I/O Consensus Verification**: At `height <= H_exam`, `ExamPayload` MUST be `nil` and `Header.ExamRoot` MUST be zero. At `height == H_exam + 1`, `applyBlock` validates `ExamPayload`, checks `CanonicalExamRoot(epoch, PrevHash, CanaryHash, FullHash) == Header.ExamRoot` (rejecting mismatches with `ErrExamRootMismatch`), and calls `FinalizeFutureReality` strictly from the in-block bytes—enabling 100% offline replay from `blocks.log` alone. At `H_exam + 2 .. H_final`, `ExamPayload` MUST be `nil` and `Header.ExamRoot` MUST match the locked epoch root.
> - **Remaining Trust Assumption**: The `H_exam + 1` proposer still selects which bytes enter `ExamPayload` (a malicious proposer who is also a miner can bias Layer 1, `docs/ARCHITECTURE-DIRECTION.md §1.4-A`).
> - **Phase B Resolution**: `SPEC-004` deletes proposer-chosen `ExamPayload` and `MsgExamBundle`, replacing them with on-chain `TxExamData`, a slashed validator commit-reveal beacon, proposer-neutral weighted sampling, `10%` trimmed paired comparison, and `25%` Layer 2 formal verification weight.

---

## 5. Read-Only Post-Quantum Signed Release Manifest (`node/update.go`)

### 5.1 Canonical Signed Byte Layout (Big-Endian)

```text
Domain  = "noegesis/v0/release-manifest"
Context = "noegesis/v0/sig/release-manifest"

CanonicalBytes(m) =
    UTF8(Domain) || 0x00 ||
    lenStr(Version) ||
    be32(ProtocolVersion) ||
    be32(MinPeerVersion) ||
    lenStr(NetworkID) ||
    be64(PublishedUnix) ||
    lenStr(ReleaseURL) ||
    lenStr(Notes) ||
    be32(len(SHA256Sums)) ||
    for k in sorted_keys(SHA256Sums):
        lenStr(k) || lenStr(lowercase(trim(SHA256Sums[k])))
```
Where `lenStr(s) = be32(len(s)) || UTF8(s)`.

### 5.2 Verification Rules

1. Remote HTTP(S) manifest fetches enforce `MaxReleaseManifestSize = 1 MiB` and timeout `10 s`.
2. Verify **FIPS 204 ML-DSA-65** signature over `CanonicalBytes(m)` under `Context`.
3. Derived 32-byte `AddressFromPublicKey(SignerPubKey)` MUST match the operator-pinned trusted signer address (`noe1_<64-hex>`).
4. Optional `-verify-file <binary>` asserts local `SHA-256` equals `SHA256Sums[artifact]`.

---

## 6. Normative Golden Test Vectors

Independent implementations MUST pass [`crypto/testdata/spec003_golden_vectors.json`](../crypto/testdata/spec003_golden_vectors.json) (locked by `TestSpec003GoldenVectors`):
- `ComputeMerkleRoot` for empty, 2-leaf, 3-leaf odd-duplication, and 4-leaf collision-equivalence cases.
- `P2MR` deterministic derivation from `masterSeed = 0102..20` (`H = 4`) → exact `mldsa_address`, `hash_root`, `p2mr_address`, and `HashOnly` signature verification under `LatticeTripwireTripped = true`.
- P2P v7 5-byte big-endian frame prefix (`0000000601`).
