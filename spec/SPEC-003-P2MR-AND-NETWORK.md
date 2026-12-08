# SPEC-003: Post-Quantum P2MR Accounts, Bounded Free-Entry Slots & P2P/PEX Network Protocol

**Status**: Reference Specification v0.4 (`protocol_version = 4`)  
**Scope**: P2MR dual-leaf post-quantum cryptography (`FIPS 204 ML-DSA-65` + pure `SHA-256` `WOTS+` Merkle fallback + Lattice Tripwire), zero-premine network parameters & permanent bounded free-entry slots, TCP P2P wire framing (`0x01`–`0x09`), PEX/DNS discovery, decentralized upgrade signaling, and read-only signed release verification.

---

## 1. Cryptographic Conventions

All hashes use standard `SHA-256` (32 bytes) with strict null-terminated domain separation:

```text
DomainHash(domain, p_1, ..., p_k) = SHA256(UTF8(domain) || 0x00 || p_1 || ... || p_k)
```

All fixed-width integers in hash preimages and wire frames MUST be encoded in **big-endian** byte order (`uint32` = 4 bytes, `uint64` = 8 bytes).

Merkle tree construction (`ComputeMerkleRoot`) hashes leaf digests directly without re-wrapping, duplicating the odd trailing node on uneven levels:

```text
parent(L, R) = DomainHash("noegesis/v0/merkle-node", L || R)
```

---

## 2. P2MR Dual-Leaf Post-Quantum Account (`crypto/p2mr.go`)

Noegesis eliminates single-assumption lattice risk (inspired by Bitcoin Core's `P2MR + SHRINCS + Tripwire`) by committing every account address to a **3-leaf Merkle root** with zero bare public-key exposure before spend.

### 2.1 Master Seed Derivation

From a single 32-byte `masterSeed`:

```text
latSeed  = DomainHash("noegesis/v0/p2mr-seed-lattice", masterSeed)
hashSeed = DomainHash("noegesis/v0/p2mr-seed-hash",    masterSeed)
```

- `latSeed` derives a deterministic **FIPS 204 ML-DSA-65** keypair (`crypto/mldsa`).
- `hashSeed` derives a stateful pure-`SHA-256` **WOTS+ Merkle Tree** of height $H \in [1, 12]$ ($2^H$ one-time signing slots).

### 2.2 Pure `SHA-256` WOTS+ Merkle Tree (`HashSigKeyPair`)

Parameters (zero lattice or elliptic-curve assumptions; security reduces strictly to `SHA-256` preimage & second-preimage resistance):

| Parameter | Value | Description |
| :--- | :---: | :--- |
| `wotsLogW` | `4` | Winternitz parameter $w = 16$ (4-bit nibbles) |
| `wotsMsgChains` | `64` | 32-byte digest split into 64 big-endian nibbles |
| `wotsCsumLen` | `3` | Checksum $\sum (15 - d_i) \le 960 < 16^3$, 3 big-endian nibbles |
| `wotsTotalLen` | `67` | 67 hash chains × 32 B = **2,144 B** raw WOTS+ signature |

Chain & key generation:

```text
pubSeed        = DomainHash("noegesis/v0/wots-pubseed", hashSeed)
sk(leaf, c)    = DomainHash("noegesis/v0/wots-sk", hashSeed, uint32(leaf), uint32(c))
step(x,l,c,s)  = DomainHash("noegesis/v0/wots-chain", pubSeed, uint32(l), uint32(c), uint32(s), x)
pk(leaf, c)    = iterate step(..., s = 0..14) starting from sk(leaf, c)
leafHash(leaf) = DomainHash("noegesis/v0/wots-pk", pubSeed, pk(leaf,0) || ... || pk(leaf,66))
hashRoot       = ComputeMerkleRoot([leafHash(0), ..., leafHash(2^H - 1)])
```

Signing message `msg` with unused slot `leafIdx`:

```text
digest = DomainHash("noegesis/v0/wots-msg", pubSeed, msg)
digits = wotsMessageDigits(digest) // 64 msg nibbles + 3 big-endian checksum nibbles
sig[c] = iterate step(..., s = 0..digits[c]-1) starting from sk(leafIdx, c)
```

Verification completes each chain from `startStep = digits[c]` for `rem = 15 - digits[c]` steps, recomputes `leafHash`, and verifies the Merkle authentication path against `hashRoot`.

### 2.3 Three-Leaf Account Root & Lattice Tripwire

Each P2MR account commits to three ordered leaves:

| Index | `P2MRLeafVersion` | Leaf Preimage | Purpose |
| :---: | :---: | :--- | :--- |
| `0` | `1` (`P2MRLeafLattice`) | `DomainHash("noegesis/v0/p2mr-leaf-lattice", latPub)` | Fast stateless `ML-DSA-65` path (context `"noegesis/v0/sig/p2mr"`) |
| `1` | `2` (`P2MRLeafHashOnly`) | `DomainHash("noegesis/v0/p2mr-leaf-hash", hashRoot)` | Permanent pure-`SHA-256` fallback (~2,240 B) |
| `2` | `3` (`P2MRLeafHybrid`) | `DomainHash("noegesis/v0/p2mr-leaf-hybrid", latPub, hashRoot)` | Dual signature requiring BOTH `ML-DSA-65` AND `SHA-256` |

```text
AccountAddress = ComputeMerkleRoot([Leaf[0], Leaf[1], Leaf[2]])
```

**Consensus Lattice Tripwire (`P2MRPolicy.LatticeTripwireTripped`)**:
- When `false` (normal operation): Leaves `1`, `2`, and `3` are all valid.
- When `true` (lattice cryptanalysis emergency): Leaf `1` (`P2MRLeafLattice`) MUST be rejected (`ErrLatticeTripwireTripped`). Leaves `2` (`P2MRLeafHashOnly`) and `3` (`P2MRLeafHybrid`) remain spendable without freezing a single `NOE` or requiring emergency address migration.

---

## 3. Zero-Premine Networks & Permanent Bounded Free-Entry Slots

### 3.1 Canonical Network Modes (`node/network.go`, `ledger/block.go`)

| Mode | `NetworkID` | `TotalGenesis` | Epoch Schedule (`Commit / Delay / Reveal / Challenge`) | Exam Reality Corpus |
| :--- | :--- | :---: | :--- | :--- |
| `devnet` | `noegesis-devnet-1` | `5,000 NOE` (demo) | `3 / 2 / 3 / 2` (`10` blocks) | `<data-dir>/reality_corpus.bin` snapshot |
| `testnet` | `noegesis-testnet-1` | **`0 NOE`** | `3 / 2 / 3 / 2` (`10` blocks) | Compiled `CanonicalRealityCorpus()` (CWD-free) |
| `mainnet` | `noegesis-mainnet-1` | **`0 NOE`** | `5760 / 1440 / 1440 / 1440` (`10,080` blocks ≈ 7 days) | Compiled `CanonicalRealityCorpus()` (CWD-free) |

### 3.2 `GenesisTicket` & Permanent Bounded Adaptive Free Slots (`protocol/genesis.go`)

To eliminate both founder premine AND post-genesis "must buy `NOE` first" gatekeeping—without introducing complex L1 sponsor co-signers—every epoch reserves a strictly bounded quota of zero-bond admissions:

- **Transaction Type**: `TxBootstrapCommit = 0x05` (allows `Bond = 0`, `Fee = 0`; matching `TxReveal` for a `Bond == 0` candidate also allows `Fee = 0` when liquid balance `< DefaultBaseFee`).
- **Permissionless BFT Validator Staking & 50/50 Fee Split (`ledger/tx.go`, `ledger/bft.go`)**:
  - `TxValidatorStake = 0x06` bonds `Amount >= MinValidatorStakeNoets` (`100 NOE`) into `LockedBonds` to join/top-up the Fast Layer post-quantum BFT committee (`ProposerForHeight` is stake-weighted to prevent Sybil key splitting); `TxValidatorUnstake = 0x07` exits/reduces stake while prohibiting emptying an active committee (`ErrLastValidatorCannotLeave`).
  - All Fast Layer transaction fees are split **50% to the rotating block proposer** (`Balances[Proposer] += fee - burn`) and **50% permanently burned** (`FeeBurnBps = 5000`), sustaining Fast Layer liveness even during `0-NOE` AI breakthrough sleep.
- **Ticket Digest**:
  ```text
  TicketHash = DomainHash("noegesis/v0/genesis-pow-ticket",
                          MinerAddr[32] || uint64(Epoch) || uint32(Tier) || CommitHash[32] || uint64(PowNonce))
  ```
- **Hard Per-Epoch Cap**: `MaxFreeEntrySlotsPerEpoch = 8`. Any 9th zero-bond admission in the same epoch MUST be rejected with `ErrFreeSlotsExhausted`. Standard bonded commits (`TxCommit`) remain completely unbounded and unaffected.
- **Exponential Anti-Sybil Difficulty Ramp**:
  Let `baseBits` be the chain's base difficulty (`DefaultBootstrapDifficultyBits = 12`) and `used = FreeSlotsUsed` ($0 \le \text{used} < 8$):
  ```text
  reqBits = baseBits + used + (2 if CirculatingSupply >= 1,000 NOE else 0)
  ```
  `TicketHash` MUST start with at least `reqBits` leading zero bits (`HasLeadingZeroBits`). Each additional free slot consumed in the same epoch doubles the required SHA-256 work (`+1 bit = 2x`).

### 3.3 Mandatory Stage 7 Zero-Trust Guard for Unbonded Winners (`protocol/epoch.go`)

Because a `Bond == 0` free-entry candidate has no slashable bond to pay a `50%` challenger bounty, consensus MUST NEVER rely solely on optimistic challenges for unbonded provisional winners.

In Stage 7 (`FinalizeRatchetAndMint`), while `winner != nil && winner.Commitment.Bond == 0`:
1. Re-execute `evalvm.Evaluate(winner.Reveal.Brain, FullExam, Policy.Tier)` deterministically on-chain.
2. Verify `evalErr == nil && trueEval.LossInt64 == winner.Reveal.ClaimedFullLoss && trueEval.TraceRoot == winner.Reveal.ClaimedTraceRoot`.
3. If verification fails, mark `winner.Status = StatusFraudSlash` (`0 NOE` minted), advance `ProvisionalIndex` to the next eligible survivor, and repeat.

---

## 4. P2P Wire Protocol (`v7`), PEX, Exam Bundle Sync, Cross-Process BFT & View-Change

### 4.1 Wire Framing (`p2p/wire.go`)

Every TCP message frame is length-prefixed:

```text
[uint32 big-endian payloadLen] [uint8 msgType] [gob-encoded payload (payloadLen - 1 bytes)]
```

Frames exceeding `MaxFrameBytes = 16 MiB` (`16,777,216` bytes) MUST be rejected before allocation (`ErrFrameTooLarge`).

| `msgType` | Name | Direction / Semantics |
| :---: | :--- | :--- |
| `0x01` | `MsgHello` | Immediate handshake carrying `PeerID`, `NetworkID`, `ProtocolVersion`, `MinPeerVersion`, `ClientVersion`, `ListenAddr`, `GenesisHash`, `Height` |
| `0x02` | `MsgGetBlocks` | Request sequential blocks starting at `FromHeight` |
| `0x03` | `MsgBlock` | Broadcast/deliver sealed `WireBlock` (`.noe` brains encoded via canonical bounds-checked `miner.EncodeBrain`) |
| `0x04` | `MsgGetManifest` | Request active baseline `BrainManifest` (architecture + chunk hashes, no weights) |
| `0x05` | `MsgManifest` | Return compact `BrainManifest` |
| `0x06` | `MsgGetChunks` | Request only missing content-addressed tensor chunk hashes (cross-gen delta sync) |
| `0x07` | `MsgChunks` | Return requested `StoredChunk` payloads (verified bit-for-bit against on-chain `WeightRoot`) |
| `0x08` | `MsgGetPeers` | Request up to `MaxCount` known peer `host:port` addresses (PEX) |
| `0x09` | `MsgPeers` | Return validated peer `host:port` addresses for decentralized auto-mesh discovery |
| `0x0A` | `MsgGetExamBundle` | Request canonical Layer 1 `RealityBundle` for `Epoch` (`0` = all cached bundles up to `MaxExamBundlesPerSync = 64`) |
| `0x0B` | `MsgExamBundle` | Gossip/deliver compact `WireExamBundle` (`RawBytes <= 256 KiB`, `CanaryLen`, `Selected` provenance, `ExamRoot`) |
| `0x0C` | `MsgProposal` | Broadcast candidate BFT block (`QC == nil`) proposed by the height/round's rotating validator |
| `0x0D` | `MsgVote` | Broadcast individual validator FIPS 204 ML-DSA-65 `CommitVote` for cross-process `2/3+` QC aggregation |
| `0x0E` | `MsgViewChange` | Broadcast ML-DSA-65 timeout view-change vote `(Height, NewRound > 0)` so `2/3+` survivors bypass a crashed primary proposer |

### 4.2 Strict Network Isolation & Decentralized Upgrade Advisories (`p2p/peer.go`)

Upon receiving `MsgHello`:
1. If `h.NetworkID != "" && local.NetworkID != "" && h.NetworkID != local.NetworkID` → **disconnect immediately** (`rejectedPeers++`).
2. If `h.ProtocolVersion > 0 && h.ProtocolVersion < local.MinPeerVersion` → **disconnect immediately**.
3. If `h.GenesisHash != local.GenesisHash` → **disconnect immediately**.
4. **Decentralized Upgrade Signaling (Zero Central Killswitch)**:
   - Count handshaked peers advertising `remoteProto > localProto` (`higherPeers`).
   - If `higherPeers > 0 && higherPeers * 100 >= connectedPeers * 30` (≥ 30% peer quorum), set `UpgradeRecommended = true`.
   - If any peer advertises `remoteMin > localProto`, set `UpgradeRequired = true`.
   - Nodes surface the advisory in stderr logs and `GET /api/status` (`upgrade`), and **MUST NEVER** auto-download or auto-execute remote binaries.

### 4.3 PEX Anti-Poisoning Bounds & DNS Seeds (`p2p/discovery.go`)

- `ValidatePeerAddr(addr)` MUST reject empty strings, entries `> 128` bytes, missing/invalid ports (`<= 0` or `> 65535`), and unspecified wildcard IPs (`0.0.0.0`, `::`).
- Per-node discovery caps: `MaxKnownPeers = 256`, `MaxPEXShare = 32`, `MaxAutoDialPeers = 16`, default P2P port `9090`.
- `ResolveDNSSeeds` resolves configured hostnames via standard DNS `A`/`AAAA` lookups, skips unreachable seeds gracefully, deduplicates results, and dials discovered peers best-effort.

### 4.4 Layer 1 Exam Bundle Synchronization (`p2p/peer.go`, `miner/reality_feed.go`)

To guarantee that all nodes converge on the exact same Layer 1 post-cutoff `ExamRoot` even if external Atom/RSS feeds drift across fetch timestamps or late-joining peers lack HTTP feed access:
1. **FIFO Prefetch & Proactive Gossip**: When a block producer seals `H_exam` with a newly assembled `RealityBundle`, it broadcasts `MsgExamBundle` on the same FIFO TCP stream *prior* to broadcasting the `H_exam` `MsgBlock`. Similarly, when answering `MsgGetBlocks`, a peer streams cached `MsgExamBundle`s before sending historical blocks.
2. **Zero-Trust Verification**: Upon receiving `MsgExamBundle`, peers MUST run `miner.VerifyRealityBundleIntegrity`—enforcing `PublishedUnix > CutoffUnix` on every selected artifact, re-deriving `CanaryExam` and `FullExam` deterministically from `(RawBytes, FutureBlockHash, CanaryLen)` via `BuildPostCutoffExam`, and verifying `CanaryRoot` and canonical `ExamRoot` bit-for-bit.
3. **Anti-Equivocation**: Once a valid `RealityBundle` is cached for `(Epoch, FutureBlockHash)`, conflicting bundles with a different `ExamRoot` MUST be rejected (`rejectedExams++`).
4. **Consensus Block Header Anchoring (`ledger/block.go`, `ledger/chain.go`)**: Because `blockhash(H_exam)` causally seeds the exam, `BlockHeader.ExamRoot` MUST be zero for `[0, H_exam]` (preserving GenesisHash compatibility and Axiom 2 causality) and MUST equal the locked 32-byte `ExamRoot` (the Layer 1 `RealityBundle.ExamRoot`, or canonical fallback digest) for every block in `[H_exam+1, H_final]`. Any block carrying a premature or diverging `ExamRoot` MUST be rejected with `ErrExamRootMismatch`, preventing silent partition-induced exam forks.

---

## 5. Read-Only Post-Quantum Signed Release Manifest (`node/update.go`)

Operators verify new software releases offline or online via `noegesis-node check-update` without trusting transport mirrors or GitHub accounts alone.

### 5.1 Canonical Signed Byte Layout

```text
Domain  = "noegesis/v0/release-manifest"
Context = "noegesis/v0/sig/release-manifest"

CanonicalBytes(m) =
    UTF8(Domain) || 0x00 ||
    lenStr(Version) ||
    uint32(ProtocolVersion) ||
    uint32(MinPeerVersion) ||
    lenStr(NetworkID) ||
    uint64(PublishedUnix) ||
    lenStr(ReleaseURL) ||
    lenStr(Notes) ||
    uint32(len(SHA256Sums)) ||
    for k in sorted_keys(SHA256Sums):
        lenStr(k) || lenStr(lowercase(trim(SHA256Sums[k])))
```

Where `lenStr(s) = uint32(len(s)) || UTF8(s)`.

### 5.2 Verification Rules

1. Remote HTTP(S) manifest fetches MUST enforce a strict size cap (`MaxReleaseManifestSize = 1 MiB`) and timeout (`10 s`).
2. `VerifyReleaseManifest` checks the **FIPS 204 ML-DSA-65** signature over `CanonicalBytes(m)` under `Context` (`ErrInvalidReleaseSignature` on any 1-bit tamper).
3. The derived 32-byte `AddressFromPublicKey(SignerPubKey)` MUST match an operator-pinned trusted maintainer address (`ErrUntrustedReleaseSigner` otherwise).
4. Optional `-verify-file <binary>` computes the local file's `SHA-256` and asserts exact equality with `SHA256Sums[artifact]` (`ErrBinaryHashMismatch` otherwise).
