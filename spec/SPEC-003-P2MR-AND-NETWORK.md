# SPEC-003: Post-Quantum Cryptography, Free-Entry Slots, P2P Wire Protocol & Release Signing

**Status**: Reference Specification v0.9 (`protocol_version = 10`, aligned with `p2p/wire.go` & `main` Prototype `v0.9.x`)  
**Supersession Notice**:
- **§3.2** (v0.9 first-come-first-served free slots) is **superseded in Phase B by `SPEC-005 §4.4`** (best-work lowest-hash selection + canary-gas difficulty floor).
- **§4.4** (v0.9 proposer-mediated `MsgExamBundle` Layer 1 sync) is **superseded in Phase B by `SPEC-004`** (on-chain `TxExamData` + commit-reveal beacon + proposer-neutral trimmed scoring).
- **Normative Test Vectors**: `crypto/testdata/spec003_golden_vectors.json` & `evalvm/testdata/golden_vectors.json`.

---

## 1. Cryptographic Conventions, Endianness & Merkle Tree Rules

### 1.1 Domain Separation, Length-Prefixed Fields & Endianness

All hashes use standard `SHA-256` (32 bytes) with null-terminated domain separation:
```text
DomainHash(domain, p_1, ..., p_k)       = SHA256(UTF8(domain) || 0x00 || p_1 || ... || p_k)
DomainHashFields(domain, f_1, ..., f_k) = SHA256(UTF8(domain) || 0x00 || be32(|f_1|) || f_1 || ... || be32(|f_k|) || f_k)
```
- `DomainHash` MUST only be used when all parts have fixed byte widths (or at most the final part is variable-length).
- `DomainHashFields` MUST be used whenever two or more hashed parts contain variable-length data (such as `DomainLayer1Rank`, `DomainLayer1ExamRoot`, `DomainFairLaunchGenesis`, `equivocation-evidence`, and `Tx.ID()`), preventing field-boundary splicing collisions (`("arxiv","2612.0001") != ("arxiv2612",".0001")`).

**Cross-SPEC Endianness Convention**:
- **Big-Endian (`be16`, `be32`, `be64`)**: All `SPEC-003` hash preimages, `BlockHeader`, `Tx.signBytes()`, `ReleaseManifest`, `GenesisTicket`, P2P frame length prefixes, and `SPEC-001/002` structural metadata (`idx`, `rows`, `cols`, `step`, `runningMicroNats`, `Exam.Hash()`, `ByteTokenizer.Hash()`).
- **Little-Endian (`le32`)**: Raw `SPEC-001/002` numeric tensor/register payloads (`WeightTensor.Values` in `LeafHash`, `StateBytes_t`, `Instruction.MinQ16/MaxQ16`, and packed `Q8_B32`/`Q4_B32` blocks).

### 1.2 Binary Merkle Tree (`crypto/merkle.go`) — RFC 6962 Domain Separation & Odd-Node Promotion

`ComputeMerkleRoot(leaves)` enforces strict leaf/internal-node domain separation and odd-node promotion (eliminating Bitcoin `CVE-2012-2459` trailing-leaf malleability and internal-node second-preimage attacks):
- Empty slice (`len == 0`) → `DomainHash("noegesis/v0/merkle-empty")`.
- Leaf wrapping → every input leaf digest `x` is first wrapped via `HashMerkleLeaf(x) = DomainHash("noegesis/v0/merkle-leaf", x)`.
- Internal pairing → each pair `(L, R)` hashes as `HashMerkleNode(L, R) = DomainHash("noegesis/v0/merkle-node", L || R)`.
- Odd trailing node → when a level has odd length, the final node is **promoted directly** to the next level without self-duplication (`next[i/2] = level[i]`), and inclusion proofs omit any sibling at promoted levels.

Because leaves use `"noegesis/v0/merkle-leaf"` and internal nodes use `"noegesis/v0/merkle-node"` with odd promotion:
1. `ComputeMerkleRoot([A, B, C]) != ComputeMerkleRoot([A, B, C, C])` (defeats `CVE-2012-2459` trailing-leaf duplication on `TxRoot`, `WeightRootV2`, `TraceRoot`, and `P2MR`).
2. `ComputeMerkleRoot([A, B, C, D]) != ComputeMerkleRoot([N(L(A), L(B)), N(L(C), L(D))])` and `ComputeMerkleRoot([A, B, C]) != ComputeMerkleRoot([N(L(A), L(B)), C])` (defeats internal-node second-preimage forgery).
3. `ComputeMerkleRoot([A]) = HashMerkleLeaf(A) != A`.

#### Inclusion Proof Verification (`VerifyMerkleProofAt` — RFC 6962 §2.1.1 Audit Path)

Merkle inclusion verification MUST use the canonical **RFC 6962 §2.1.1 audit path algorithm** with a **verifier-committed** `expectedLeafCount` (never trusting a prover-supplied `LeafCount` and with **zero** `LeafCount == 0` fallback):
- Because odd-node promotion bottom-up produces the exact same tree topology as RFC 6962 `MTH(D[n])`, `VerifyMerkleProofAt(root, leaf, expectedIndex, expectedLeafCount, proof)` requires `expectedLeafCount > 0`, `0 <= expectedIndex < expectedLeafCount`, `proof.Index == expectedIndex`, and (if `proof.LeafCount != 0`) `proof.LeafCount == expectedLeafCount`.
- Walking `fn = expectedIndex`, `sn = expectedLeafCount - 1`, `cur = HashMerkleLeaf(leaf)` while `sn > 0`:
  - If `(fn & 1) == 1`: consume next sibling on the **left** (`cur = HashMerkleNode(sibling, cur)`, requiring `IsRight[step] == false` when present).
  - Else if `fn < sn`: consume next sibling on the **right** (`cur = HashMerkleNode(cur, sibling)`, requiring `IsRight[step] == true` when present).
  - Else (`fn == sn` and even): odd trailing node promoted with **no** sibling consumed.
  - Shift `fn >>= 1`, `sn >>= 1`.
- After the loop, every sibling MUST have been consumed (`step == len(proof.Siblings)`) and `cur == root`.
- **Committed `expectedLeafCount` sources**:
  - Block transactions (`TxRoot`): `int(header.TxCount)` committed inside `BlockHeader.Encode()` (Wire v9).
  - P2MR 3-leaf accounts (`crypto/p2mr.go`): fixed `3`.
  - WOTS+ Merkle trees (`crypto/p2mr.go`): fixed power-of-2 `1 << treeHeight` from the verifier's P2MR parameter constant (`P2MRWOTSTreeHeight = 4` by default, or verifier-committed `P2MRPolicy.WOTSTreeHeight`), NEVER inferred from prover-supplied `len(AuthPath.Siblings)`.
  - WeightRootV2 chunk proofs (`evalvm/weight_root_v2.go`, `storage/das.go`): `numChunks = ceil(ByteLen / 4096)` and `len(manifest.ChunkHashes)`.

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

**Canonical Checksummed Address Encoding (`crypto/bech32m.go`, `crypto/mldsa.go`)**: All 32-byte addresses serialize as **BIP-350 Bech32m** with HRP `"noe"` (`noe1<52-char-data><6-char-checksum>`, 62 chars total). `crypto.ParseAddress`, CLI wallet commands, and node HTTP endpoints strictly require valid Bech32m checksummed addresses and reject unchecksummed legacy `noe1_<64-hex>` or raw 64-char hex strings to prevent silent typo loss of funds.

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
- **Height ≥ 2** (`parent.TimestampUnix > 0`): MUST satisfy strict monotonicity (`block.TimestampUnix > parent.TimestampUnix`, rejecting non-monotonic headers with `ErrInvalidTimestamp`). No arbitrary per-block forward-step cap is enforced inside `applyBlock` (the legacy `7,200 s` cap was removed in Wire `v8` once CometBFT PBTS took over freshness enforcement, allowing clusters to recover cleanly after `> 2 h` outages).
- **Arrow-of-Time Exam Cutoff**: For epoch $t$, Layer 1 artifact filtering MUST use `cutoffUnix = Block[H_commit].Header.TimestampUnix` directly from chain state (never `time.Now()` and never `H_exam - 168h`). Every Layer 1 artifact MUST satisfy `PublishedUnix > cutoffUnix`.
- **Minimum Phase Durations (`Phase A9 / E6`)**: To prevent validator cartels from accelerating block timestamps to compress the post-cutoff reality window or rush reveal/challenge phases, `EpochSchedule` enforces consensus minimum elapsed seconds between boundary headers (rejecting premature boundary blocks with `ErrPhaseDurationTooShort`):
  - At `H_commit` (when `H_commit > H_start`): `ts[H_commit] - ts[H_start] >= MinCommitDurationSec` (mainnet default: `172,800 s` = 2 days for 4-day window; testnet default: `2 s`).
  - At `H_exam`: `ts[H_exam] - ts[H_commit] >= MinExamDurationSec` (mainnet default: `43,200 s` = 12 hours for 1-day post-cutoff window; testnet default: `2 s`).
  - At `H_reveal`: `ts[H_reveal] - ts[H_exam] >= MinRevealDurationSec` (mainnet default: `43,200 s` = 12 hours; testnet default: `3 s`).
  - At `H_final`: `ts[H_final] - ts[H_reveal] >= MinChallengeDurationSec` (mainnet default: `43,200 s` = 12 hours; testnet default: `2 s`).
- **Schedule Feasibility (`EpochSchedule.Validate`)**: Consensus requires every phase block count `> 0`, every `Min*DurationSec >= 0`, and when `MinCommitDurationSec > 0`, `CommitBlocks >= 2` (so `H_commit > H_start` has at least one timestamp step).
- **Validator-Side Timeliness — CometBFT PBTS (`p2p/bft_consensus.go`, Wire `v8`)**: Following [CometBFT Proposer-Based Timestamps (PBTS)](https://github.com/cometbft/cometbft/blob/main/spec/consensus/proposer-based-timestamp/README.md), honest validators enforce local clock timeliness strictly **inside the `p2p/` prevote decision** (NEVER inside `ledger.applyBlock`, preserving zero-wall-clock replay determinism) and **ONLY on fresh proposals (`ValidRound == -1`)**:
  $$\text{localNow} - \text{PRECISION} - \text{MSGDELAY} \le \text{proposal.TimestampUnix} \le \text{localNow} + \text{PRECISION}$$
  with defaults `PRECISION = 5 s`, `MSGDELAY = 10 s`. Fresh proposals outside this window receive `MsgPrevote(h, r, nil)`, preventing a Byzantine proposer from pushing timestamps ahead of real time to enter `H_exam` early. Proposals re-proposing a valid Proof-of-Lock (`ValidRound >= 0`) **bypass** PBTS timeliness so a locked block with an older timestamp can always be finalized after a proposer crash or network stall.

### 3.6 Validator Unbonding & Equivocation Slashing (`ledger/tx.go`, `ledger/chain.go`, Phase A8 / E2)

To eliminate zero-risk Byzantine double-signing followed by immediate stake exit (`docs/ARCHITECTURE-DIRECTION.md §6.2 E2`), the Fast Layer enforces a 1-epoch unbonding window and self-verifying equivocation slashing:

- **Unbonding Period (`TxValidatorUnstake = 0x07`)**: Unstaking deducts `Amount` from `ValidatorStakes[sender]` (revoking voting power after CometBFT's `H + 2` validator-set pipeline delay, §4.5.1 #4) and appends `UnbondingEntry{Validator, Amount, UnlockHeight = blockHeight + Schedule.EpochDuration()}` to `UnbondingQueue`. Funds stay in `LockedBonds[sender]` and remain 100% slashable until `UnlockHeight`; matured entries (`UnlockHeight <= blockHeight`) are unlocked deterministically after block transactions execute.
- **Canonical BFT Vote Signing Payload (`ledger/bft.go`)**: Every BFT vote binds the chain's `GenesisHash`, `Height`, `Round`, `VoteType` (`VoteTypePrevote = 1`, `VoteTypeCommit = 2`), and `BlockHash` so votes cannot be replayed across networks, rounds, or vote steps:
  ```text
  bftVoteSignBytes = "noegesis/v0/bft-vote" || 0x00 ||
                     GenesisHash[32] || be64(Height) || be32(Round) || uint8(VoteType) || BlockHash[32]
  ```
- **Crash-Safe Anti-Double-Sign & Proposal-Block WAL (`p2p/bft_sign_state.go`)**: Analogous to CometBFT `priv_validator_state.json` + consensus WAL, validators MUST atomically persist (`temp + fsync + rename + dir fsync`) `(GenesisHash, LastHeight, LastRound, LastStep, LastBlockHash, LockedHeight, LockedRound, LockedBlockHash, LockedBlock, ValidHeight, ValidRound, ValidBlock, ValidPOLPrevotes, SkippedHeight)` to `<DataDir>/priv_validator_state.json` **before** emitting any `MsgPrevote` or `MsgPrecommit` signature or locking on a block, preventing accidental equivocation or lock-body loss across restarts. Validators refuse startup when the WAL is missing unless explicitly initialized via `init-validator-state`.
- **Independent Block Evidence & CometBFT Evidence Pool (`Block.Evidence`, `BlockHeader.EvidenceHash`, `ledger/evidence_pool.go`)**: Following CometBFT, equivocation evidence is **removed from the account-nonce transaction mempool** (`TxEquivocationEvidence` (`0x08`) is deleted). Evidence has **no sender, no nonce, and no fee**—eliminating zero-balance Sybil future-nonce squatting and front-running. Under Tendermint (with POL unlock across rounds), voting for a different `BlockHash` in a higher round after a valid POL is legal; slashable equivocation is signing two conflicting votes at the **same** `(GenesisHash, Height, Round, VoteType)` with distinct `BlockHashA != BlockHashB`. Each `EquivocationEvidence{GenesisHash, Height, Round, RoundB, VoteType, BlockHashA, BlockHashB, OffenderPubKey, VoteA, VoteB}` hashes canonically via `DomainHashFields("noegesis/v0/equivocation-evidence", ...)`, and `BlockHeader.EvidenceHash` commits `ComputeMerkleRoot([ev.Hash() for ev in Block.Evidence])`.
  - **Validity Decoupled from Current Stake (Wire `v11`, Round-8 P0 #2)**: Following CometBFT, evidence validity depends **exclusively** on `(evidence itself, ValidatorSetAtHeight[Height], age)` and **NEVER** on the offender's current remaining stake (`ErrNothingToSlash` is deleted as an invalidation reason). If an offender's current slashable stake is already `0` (or the offender was already removed), valid evidence MUST still be accepted and executed with `slashed = 0` so a valid block containing valid evidence can never be rejected due to concurrent unstaking/slashing.
  - **Cheap Checks Before Signature Verification (Anti-DoS)**: Both **independent `EvidencePool` admission** and **consensus execution (`applyEvidence` inside `applyBlock`)** MUST evaluate cheap structural/state checks (items 1–5 below) **BEFORE** performing any ML-DSA-65 signature verification (item 6), ensuring far-future heights, stale heights, and non-members never burn CPU on signature verification:
    1. `GenesisHash == Block[0].Hash()` (prevents cross-network evidence forgery);
    2. `Height > 0 && Height <= currentHeight` (in `applyBlock`, `Height <= blockHeight`; in `EvidencePool`, `Height <= tipHeight + 1`) and **strict height age bound** `currentHeight - Height < Schedule.EpochDuration()` (`MaxEvidenceAgeBlocks = Schedule.EpochDuration() - 1`, strictly shorter than the unbonding period);
    3. **Canonical Unique Encoding**: `RoundB == Round` strictly (no `RoundB == 0` alias), `Round <= MaxBFTRound`, `BlockHashA != BlockHashB`, and `VoteA.ValidatorAddr == VoteB.ValidatorAddr == AddressFromPublicKey(OffenderPubKey)`;
    4. `VoteType` is `VoteTypePrevote (1)` or `VoteTypeCommit (2)`;
    5. Offender belonged to the active BFT committee at `Height` (`ValidatorSetAtHeight[Height].HasValidator(Offender)` with matching `PubKey`) — verified at `EvidencePool` admission as well as `applyBlock` so unverified or non-validator evidence never enters the pool;
    6. Both signatures pass FIPS 204 ML-DSA-65 verification under `ContextBFTCommit` over `bftVoteSignBytes(GenesisHash, Height, Round, VoteType, BlockHashA/B)`;
    7. **Deduplication**: `(Offender, Height)` has not already been executed in `SlashedEquivocations` (`ErrDuplicateEvidence`).
    8. **Per-Block Evidence Limits**: each block may include at most `MaxBlockEvidenceCount = 16` `EquivocationEvidence` entries and at most `MaxBlockEvidenceBytes = 256 KiB` cumulative evidence bytes (`ErrBlockTooLarge`).
  - **CometBFT Evidence Pool Policy (`DefaultMaxEvidencePoolSize = 256`, Wire `v11`)**:
    - **One Pending Entry Per Offender**: `EvidencePool` retains **at most 1 pending evidence entry per `Offender`** (preventing a minimum-stake Byzantine validator from flooding 256 self-equivocations to crowd out another offender). Once an offender is slashed in a committed block, any remaining pending evidence for that offender is invalidated/evicted from the pool.
    - **Age-Based Eviction & Local-Detection Priority**: When the pool reaches capacity (`256`), eviction removes the oldest remote entry (smallest `Height`). Evidence detected locally by this node (e.g., conflicting votes received directly in consensus) MUST NOT be dropped due to pool fullness (it evicts an older remote entry if needed).
    - **Persistence & Periodic Re-Gossip**: Pending verified evidence MUST be persisted to `<DataDir>/evidence_pool.json` across restarts and periodically re-gossiped over `MsgEvidence (0x12)` until included in a block or expired.
- **Slash Split, Permanent Tombstone & State Commitment (Wire `v11`)**:
  - 100% of `totalSlashable = activeStake + pendingUnbonding` (which may be `0`) is slashed: **90% permanently burned**, **10% (`EquivocationProposerBps = 1000`) awarded to the block proposer** who includes the evidence (if `proposer == offender`, 100% is burned).
  - **Permanent Tombstone (`TombstonedValidators`)**: Upon executing valid equivocation evidence, `Offender` is permanently recorded in `TombstonedValidators` (committed in `BlockHeader.StateRoot`). A tombstoned validator MUST be permanently barred from re-staking (`TxValidatorStake` returns `ErrValidatorTombstoned`), while any subsequent valid evidence for that offender at another height within the slashing window still executes cleanly (slashing any remaining `totalSlashable`, including `0`) without invalidating the block.
  - `UnbondingQueue`, `SlashedEquivocations`, and `TombstonedValidators` are all committed deterministically inside `BlockHeader.StateRoot`.

### 3.7 Exam Oracle Transactions, State Root & Wire `v8` Upgrade (`SPEC-004` Phase B)

Per `SPEC-004 §3–§5 & §10`, replacing proposer-mediated `Block.ExamPayload` and `MsgGetExamBundle`/`MsgExamBundle` requires three new client-signed transaction types, four new state-root commitments, and bumping `ProtocolVersion` from `7` to `8`:

#### 3.7.1 New Transaction Types & Consensus Validation Rules (`ledger/tx.go`)

| `TxType` | Name | Inclusion Window | Payload & Canonical Signing Domain |
| :---: | :--- | :--- | :--- |
| `0x09` | `TxExamData` | `(H_commit, H_data]` | `{Epoch uint64, Content []byte (MinDocBytes..MaxDocBytes), ContentHash [32]byte, SourceMeta []byte (<=256 B, ignored by consensus), DataFee uint64, PowTicket *ExamDataPowTicket (bootstrap only)}`. `ContentHash = DomainHash("noegesis/v1/examdoc", Content)`. Payload hash domain: `"noegesis/v1/tx-exam-data"` over `be64(Epoch) \|\| ContentHash \|\| be32(len(SourceMeta)) \|\| SourceMeta \|\| be64(DataFee) \|\| optionalTicketHash`. `DataFee` is burned **100%**. |
| `0x0A` | `TxBeaconCommit` | `[H_start, H_commit]` | `{Epoch uint64, CommitHash [32]byte}` where `CommitHash = DomainHash("noegesis/v1/beacon-commit", be64(Epoch), ValidatorAddr, Secret32)`. Sender MUST be an active committee validator. Payload hash domain: `"noegesis/v1/tx-beacon-commit"`. |
| `0x0B` | `TxBeaconReveal` | `(H_data, H_exam]` | `{Epoch uint64, Secret [32]byte}`. Must match sender's `TxBeaconCommit.CommitHash` for `Epoch`. Non-revealing committed validators are slashed `BeaconSlashNoets` at `H_exam`. Payload hash domain: `"noegesis/v1/tx-beacon-reveal"`. |

Mandatory consensus validation rules enforced deterministically inside `applyTx` / `applyBlock` (Phase B gate):
1. **Per-Sender Epoch Cap (`MaxDocsPerSender`)**: Each `Sender` may have at most `MaxDocsPerSender` (`64`, *calibrate*) accepted `TxExamData` transactions in a single `Epoch`; the `(MaxDocsPerSender + 1)`-th submission MUST be rejected (`ErrMaxDocsPerSenderExceeded`).
2. **Minimum Burned Data Fee Formula**: Outside bootstrap mode (`CirculatingSupply >= GenesisBootstrapThresholdNoets`), every `TxExamData` MUST satisfy `DataFee >= DataFeePerKiB * ((uint64(len(Content)) + 1023) / 1024)` (exact integer ceiling KiB, checked without overflow) and `PowTicket == nil`; `DataFee` is burned **100%**.
3. **Per-Block Exam Data Byte Cap (`MaxExamDataBytesPerBlock`)**: Within any single block, the cumulative `sum(len(tx.Content))` over all `TxExamData` transactions MUST NOT exceed `MaxExamDataBytesPerBlock` (`1 MiB = 1,048,576 B`, *calibrate*); blocks exceeding the cap are invalid (`ErrBlockTooLarge`).
4. **Single Beacon Commit Per Validator Per Epoch**: Each active committee validator may submit at most **one** `TxBeaconCommit` per `Epoch`; any duplicate `TxBeaconCommit` from the same `ValidatorAddr` for the same `Epoch` MUST be rejected (`ErrDuplicateBeaconCommit`).
5. **`PowTicket` Bound to `ContentHash` (Bootstrap Mode Only)**: When `CirculatingSupply < GenesisBootstrapThresholdNoets` and `DataFee == 0`, `TxExamData` may supply `PowTicket{Epoch, Sender, ContentHash, Nonce}` whose digest `DomainHash("noegesis/v1/examdata-pow", be64(Epoch), Sender, ContentHash, be64(Nonce))` has at least `DataPowBitsPerKiB * ((uint64(len(Content)) + 1023) / 1024)` leading zero bits AND `PowTicket.Epoch == tx.Epoch`, `PowTicket.Sender == tx.Sender`, `PowTicket.ContentHash == tx.ContentHash`. Binding `ContentHash` prevents replaying a mined PoW ticket across distinct documents.

#### 3.7.2 Canonical `ParamSetHash` Serialization & Golden Vector (`protocol/exam_oracle_params.go`)

All `SPEC-004 §9` parameters — including sub-window bounds, Layer 2 generator registry version, Q62 sampling precision, and bootstrap threshold — are serialized with an explicit version prefix under domain `"noegesis/v1/exam-param-set"`:

```text
ParamSetHash = DomainHash("noegesis/v1/exam-param-set",
    be32(ParamSetVersion=1) ||
    be64(DataWindowBlocks) || be64(DataWindowMinSeconds) ||
    be64(BeaconRevealBlocks) || be64(BeaconRevealMinSeconds) ||
    be32(L2GeneratorVersion) || be32(SamplingFracBits) ||
    be64(GenesisBootstrapThresholdNoets) ||
    be64(MinDocBytes) || be64(MaxDocBytes) || be32(MaxDocsPerSender) ||
    be64(DedupEpochs) || be64(DataFeePerKiB) || uint8(DataPowBitsPerKiB) ||
    be64(TargetL1Bytes) || be64(MinL1Bytes) || be64(TargetCanaryBytes) ||
    be64(MaxSenderShareBps) || be32(MinDistinctSenders) || be32(BatchBytes) ||
    be64(TrimBps) || be64(L2WeightBps) || be64(TargetL2AnswerBytes) ||
    be64(uint64(L2RegressionToleranceMicroNats)) ||
    be64(uint64(L2BandLowMicroNats)) || be64(uint64(L2BandHighMicroNats)) ||
    be64(BeaconSlashNoets) || be64(DataShareBps) || be64(MaxExamDataBytesPerBlock))
```

- **Normative v1 Golden Vector** (`DefaultExamOracleParams().ParamSetHash()`, locked by `TestExamOracleParamSetHashSensitivityAndGolden`):
  `bc099529cf7e96e42138d723dd9bda70203e15c08016e7db61f93c3aa623c595`

#### 3.7.3 State Root Commitments (`BlockHeader.StateRoot`)

All four SPEC-004 consensus state structures MUST be serialized deterministically (sorted keys, big-endian) into `ComputeStateRoot()` (Invariants #4 & #6):
1. **Active Exam Data Pool (`EpochExamPool`)**: entries `(ContentHash, Sender, ByteLen)` sorted by `ContentHash` ascending.
2. **Rolling Deduplication Set (`DedupHashes`)**: accepted `ContentHash` values across the current epoch and previous `DedupEpochs = 8` epochs, sorted ascending.
3. **Validator Beacon State (`BeaconCommits` / `BeaconReveals`)**: active epoch validator commit hashes and revealed secrets sorted by `ValidatorAddr` ascending.
4. **Layer 2 Adaptive Difficulty Levels (`L2Levels`)**: `(FamilyID uint16, Level uint32)` sorted by `FamilyID` ascending.

#### 3.7.4 Wire Protocol Cleanup (Phase B Activation)

When `SPEC-004` activates in Phase B:
- `MsgGetExamBundle (0x0A)` and `MsgExamBundle (0x0B)` are **deleted from consensus use** (and removed from `p2p/wire.go` dispatch).
- `WireTx` adds `ExamData`, `BeaconCommit`, and `BeaconReveal` fields so `TxExamData` / `TxBeaconCommit` / `TxBeaconReveal` gossip natively over `MsgTx (0x0F)`.
- `Block.ExamPayload` (Phase A2 interim) is removed; `BlockHeader.ExamRoot` at `H_exam+1` becomes a pure consensus checksum derived independently by every node via `DeriveExam(chain)`.

### 3.8 Genesis Committee & Policy Commitment (`GenesisHash` Binding, `node/genesis_ceremony.go`, `ledger/chain.go`)

To prevent silent network splits caused by operators passing mismatched out-of-band `-bft-committee` files or mismatched economic/tier policies (`NichePolicy`), both the economic policy and the genesis BFT validator committee are committed directly into Block #0 (`GenesisHash`):

1. **Canonical Policy Commitment (`PolicyHash` v2, Wire `v10`)**: `protocol.NichePolicy.PolicyHash()` serializes version prefix `be32(PolicyVersion=2)`, `evalvm.TierLimits`, `WeightBps`, `AlphaDenom`, `LambdaQ48`, `RMinQ16`, `RUnitQ16`, `be64(SignificanceBatchBytes)` (bounded `[1, 16 MiB]` in `Validate()`), `be64(SignificanceMinBatches)` (bounded `[1, 1_000_000]` in `Validate()`), `SignificanceZ`, `CanarySpamMarginMicroNats`, `MinBondNoets`, `ChallengeBondNoets`, `NonRevealPenaltyBps`, `SlashBurnBps`, `be64(MaxFreeEntrySlots)` (bounded `[0, 1024]` in `Validate()`), `FreeSlotFraudCooldownEpochs`, `be64(GenesisBootstrapThresholdNoets)`, `uint8(PostGenesisFreeDifficultyStep)`, `uint8(BootstrapDifficultyBits)` (`>= 1` and `BootstrapDifficultyBits + PostGenesisFreeDifficultyStep + MaxFreeEntrySlots <= 255`), all 8 `PhaseDurations` (`EpochSchedule`) fields, and `ExamParamSetHash` (`ExamOracleParams.ParamSetHash()`) under domain `"noegesis/v1/niche-policy"` in fixed big-endian order.
   - `NichePolicy.Validate()` cross-validates `ExamOracleParams` against `PhaseDurations` and bootstrap fields: `ExamOracleParams.DataWindowBlocks + ExamOracleParams.BeaconRevealBlocks == PhaseDurations.FutureDelayBlocks`, `ExamOracleParams.GenesisBootstrapThresholdNoets == GenesisBootstrapThresholdNoets`, and `ExamParamSetHash == ExamOracleParams.ParamSetHash()`.
   - Runtime execution (`ComputeEpochReward`, `EpochEngine.RequiredFreeEntryDifficulty`, `EpochEngine.SubmitBootstrapCommitment`, `Chain.ApplyBlock`) reads `RMinQ16`, `RUnitQ16`, `LambdaQ48` (with zero `LambdaQ48 == 0` fallback), `GenesisBootstrapThresholdNoets`, `PostGenesisFreeDifficultyStep`, and `BootstrapDifficultyBits` exclusively from the Genesis-committed `NichePolicy`.
   - `NewChainWithCommittee` requires `policy.PhaseDurations == schedule.ToPhaseDurations()` (no silent overwrite), and `Chain.ComputeStateRoot()` commits `PolicyHash` into Block #0's `StateRoot` (and every subsequent block).
   - **Normative v2 Golden Vectors** (locked by `TestPolicyHashDeterministicAndFieldSensitive`):
     - `DefaultEdgePolicy().PolicyHash()`: `b505c68cd288eb7fef6ef8f4f574c25689c490563ea08e29077a2b9ca7c4dfee`
     - `InterimDevnetDesktopPolicy().PolicyHash()`: `8601ad72ee818c5bd60141cef05b179d70b541ae729173feab677aa5bde9b965`
2. **Canonical Genesis Spec & Genesis-Staked Single-Mode BFT (`genesis.json`, Wire `v11`, Round-8 P0 #2)**:
   - `GenesisFileSpec` carries `policy_hash` (`NichePolicy.PolicyHash()`), `genesis_committee: []ValidatorPubEntry` (each entry containing canonical `address`, ML-DSA-65 `pubkey_hex`, and `voting_power`, sorted ascending by `address`), and `genesis_committee_hash` (`ValidatorSet.Hash()`).
   - **Genesis Stake Backing (Cosmos `gentx` model — Single Stake-Derived BFT Mode)**: Static vs. dynamic dual BFT modes (`EnableDynamicStakedBFT` vs static `EnableBFT`) and permanent merging of `bootstrapValidators` into `effectiveValidators` are **removed in Wire `v11`**. Whenever BFT mode is enabled, the active validator set at EVERY height (`H >= 0`) is derived **exclusively from `ValidatorStakes`**. Each genesis committee member's `VotingPower` is initialized at Block #0 as ordinary locked genesis validator stake (`ValidatorStakes[v.Address] = v.VotingPower`, `LockedBonds[v.Address] = v.VotingPower`, accounted in `TotalGenesis` so `CheckConservation()` holds identically). Genesis validators are ordinary validators: they can be **slashed (90% burned / 10% proposer)**, **tombstoned**, **unstaked**, and **removed** after `H + 2` delay; any mutation (unstake or slash) that would empty the entire validator set MUST still be rejected (`ErrEmptyValidatorSet`).
   - **Total Voting Power Cap (`MaxTotalVotingPower`, CometBFT overflow guard, Round-8 P1 #5)**: Both `NewValidatorSet` (genesis and runtime) and `TxValidatorStake` MUST enforce `TotalPower <= MaxTotalVotingPower = math.MaxInt64 / 8` (`1,152,921,504,606,846,975`), guaranteeing zero `uint64` overflow in `QuorumPower = (2 * TotalPower) / 3 + 1` and zero `int64` overflow in `ProposerPriority` arithmetic.
3. **Validator Set Hash Domain, Block #0 Header & `GenesisHash` Commitment (Wire `v11`, Round-8 P1 #5 & P2 #12)**:
   - Following CometBFT, `ValidatorSet.Hash()` uses explicit domain tag **`DomainValSet = "noegesis/v0/validator-set"`**:
     ```text
     ValidatorSet.Hash() = DomainHash("noegesis/v0/validator-set",
         concat_{v in sorted_by_addr(V)}(v.Address[32] || be32(len(v.PubKey)) || v.PubKey || be64(v.VotingPower)))
     ```
     strictly **excluding `ProposerPriority`**.
   - **Block #0 Header Anchors `V_0`**: In BFT mode, Block #0 (`Height = 0`) MUST set `Header_0.ValidatorsHash = V_0.Hash()` and `Header_0.NextValidatorsHash = V_0.Hash()` (zero hashes only in non-BFT single-proposer mode). Thus `GenesisHash = Block_0.Hash()` cryptographically commits `V_0` directly in the genesis header so light clients need only `-genesis-hash` plus `Header_0` (§5.3).
   - `Chain.ComputeStateRoot()` commits `PolicyHash`, `ValidatorStakes`, `UnbondingQueue`, `SlashedEquivocations`, `TombstonedValidators`, and the active/next `ValidatorSet`s (including `ProposerPriority`) into Block #0's `StateRoot` and every subsequent block.
4. **Handshake Enforcement (`MsgHello` + `MsgHelloAuth`, §4.2)**: `HelloMsg` carries both `PolicyHash` and `GenesisHash` alongside `NodePubKey` and a 32-byte CSPRNG challenge `Nonce`. Two nodes booted with different policies or genesis committees fail `MsgHello` immediately before any proposals, votes, or blocks are exchanged.
5. **CLI Isolation**: On `testnet` and `mainnet`, nodes MUST load the genesis committee from `-genesis-file genesis.json` (generated via `noegesis-node genesis -committee <file> -out genesis.json`); the standalone `-bft-committee` flag is restricted to `-network devnet` only.

---

## 4. P2P Wire Protocol (`v11`), Authenticated Handshake, PEX & BFT Consensus (`p2p/wire.go`)

### 4.1 Wire Framing & Serialization Format (`v11` Go `gob` Framing)

Every TCP message frame is length-prefixed with a 5-byte big-endian header:
```text
[be32(payloadLen)] [uint8(msgType)] [payload (payloadLen - 1 bytes)]
```
Frames with `payloadLen == 0` or `payloadLen > MaxFrameBytes` (`16 MiB = 16,777,216 B`) MUST be rejected before allocation (`ErrFrameTooLarge`).

> **Wire `v11` Hard Pre-Genesis Cutover (`CurrentProtocolVersion = 11`, `DefaultMinPeerVersion = 11`)**:
> Wire `v11` formalizes the authenticated mutual challenge-response handshake (`MsgHelloAuth = 0x14`), genesis-staked single-mode BFT with `TombstonedValidators` and Block #0 `ValidatorsHash`/`NextValidatorsHash` (§3.6, §3.8), sparse trusting-period light-client proofs (§5.3), and complete CometBFT consensus gossip (`MsgNewRoundStep = 0x13`, `MsgVoteSetMaj23 = 0x15`, `MsgVoteSetBits = 0x16`). Peers advertising `ProtocolVersion < 11` are rejected at `MsgHello`. Frame payloads remain serialized using Go's standard-library `encoding/gob` over the structs below; replacing `gob` with a language-neutral canonical binary schema is deferred to Phase B (`SPEC-004`).

| `msgType` | Name | Go Struct & Canonical Fields (`p2p/wire.go`) |
| :---: | :--- | :--- |
| `0x01` | `MsgHello` | `HelloMsg{NetworkID string, ProtocolVersion uint32, MinPeerVersion uint32, ClientVersion string, ListenAddr string, PolicyHash [32]byte, GenesisHash [32]byte, Height uint64, NodePubKey []byte, Nonce [32]byte}` (authenticated identity is derived from `NodePubKey` after `MsgHelloAuth`, never self-reported `PeerID`) |
| `0x02` | `MsgGetBlocks` | `GetBlocksMsg{FromHeight uint64}` |
| `0x03` | `MsgBlock` | `BlockMsg{Block *WireBlock}` (`.noe` brains inside `TxReveal` encoded via canonical `miner.EncodeBrain`; `Block.Evidence` carries equivocation proofs committed by `Header.EvidenceHash`; `QC` includes `Round uint32`) |
| `0x04` | `MsgGetManifest` | `GetManifestMsg{}` |
| `0x05` | `MsgManifest` | `ManifestMsg{Manifest *storage.BrainManifest}` |
| `0x06` | `MsgGetChunks` | `GetChunksMsg{Hashes [][32]byte}` |
| `0x07` | `MsgChunks` | `ChunksMsg{Chunks []storage.StoredChunk}` |
| `0x08` | `MsgGetPeers` | `GetPeersMsg{MaxCount int}` |
| `0x09` | `MsgPeers` | `PeersMsg{Addrs []string}` |
| `0x0A` | `MsgGetExamBundle` | `GetExamBundleMsg{Epoch uint64}` *(deprecated in `SPEC-004` Phase B)* |
| `0x0B` | `MsgExamBundle` | `ExamBundleMsg{Bundle *WireExamBundle}` *(deprecated in `SPEC-004` Phase B)* |
| `0x0C` | `MsgProposal` | `ProposalMsg{Height uint64, Round uint32, ValidRound int64, Block *WireBlock, POLPrevotes []ledger.CommitVote, Proposer Address, ProposerPubKey []byte, ProposerSig []byte}` |
| `0x0D` / `0x0E` | *(removed in `v8`)* | Legacy `v7` `MsgVote` / `MsgViewChange` removed |
| `0x0F` | `MsgTx` | `TxMsg{Tx *WireTx}` |
| `0x10` | `MsgPrevote` | `BFTVoteMsg{Height uint64, Round uint32, VoteType=1, BlockHash [32]byte, Vote ledger.CommitVote}` |
| `0x11` | `MsgPrecommit` | `BFTVoteMsg{Height uint64, Round uint32, VoteType=2, BlockHash [32]byte, Vote ledger.CommitVote}` |
| `0x12` | `MsgEvidence` | `EvidenceMsg{Evidence *ledger.EquivocationEvidence}` (gossips verified BFT double-sign evidence directly between independent `EvidencePool`s; no sender/nonce/fee) |
| `0x13` | `MsgNewRoundStep` | `NewRoundStepMsg{Height uint64, Round uint32, Step uint8, LastCommitRound int64}` (CometBFT `PeerRoundState` height/round/step advertisement for height- and round-filtered vote & LastCommit gossip) |
| `0x14` | `MsgHelloAuth` | `HelloAuthMsg{Signature []byte}` (ML-DSA-65 mutual challenge-response signature over both peers' `NodePubKey`s, both 32-byte `Nonce`s, and `GenesisHash`; §4.2) |
| `0x15` | `MsgVoteSetMaj23` | `VoteSetMaj23Msg{Height uint64, Round uint32, VoteType uint8, BlockHash [32]byte}` (CometBFT `+2/3` vote-set majority claim for targeted vote repair; §4.5.6) |
| `0x16` | `MsgVoteSetBits` | `VoteSetBitsMsg{Height uint64, Round uint32, VoteType uint8, BlockHash [32]byte, BitArray []byte, BitCount uint32}` (CometBFT compact validator-index bit-vector reply requesting missing votes for `(Height, Round, VoteType, BlockHash)`; §4.5.6) |

### 4.2 Mutual Challenge-Response Peer Authentication, Network Isolation & Upgrade Advisory (`p2p/peer.go`, Wire `v11`)

To defeat PEX identity-spoofing eclipse attacks (where an unauthenticated attacker advertises an honest peer's `PeerID` to evict or block the honest peer, Round-8 P0 #4), Wire `v11` mandates a **two-step mutual ML-DSA-65 challenge-response handshake** (analogous to CometBFT `SecretConnection` identity authentication) before any peer ID is trusted:

1. **Node Identity Key & Derived `PeerID`**: Each `PeerNode` holds an ML-DSA-65 node identity keypair `(NodePubKey, NodePrivKey)` (separate from consensus validator keys; ephemeral per process if not persisted). The node's canonical peer identity is **`PeerID = AddressFromPublicKey(NodePubKey)`** (`DomainHash("noegesis/v0/addr", NodePubKey)`). Self-reported `PeerID` strings are removed from peer deduplication.
2. **Step 1 — `MsgHello (0x01)` Exchange**:
   - Upon TCP connect/accept, each side immediately generates a fresh 32-byte CSPRNG `Nonce` (`crypto/rand`, strictly off-consensus) and sends `HelloMsg` containing `NetworkID`, `ProtocolVersion`, `MinPeerVersion`, `ClientVersion`, `ListenAddr`, `PolicyHash`, `GenesisHash`, `Height`, `NodePubKey`, and `Nonce`.
   - Receiving `MsgHello`: reject and disconnect immediately if `NetworkID != local.NetworkID`, `ProtocolVersion < local.MinPeerVersion`, `PolicyHash != local.PolicyHash`, `GenesisHash != local.GenesisHash`, or `len(NodePubKey) != MLDSA65PubKeySize`.
   - **Zero Unauthenticated Eviction Rule**: Before `MsgHelloAuth` succeeds, a node MUST NEVER disconnect, evict, or reject any existing peer connection based on the remote's claimed `NodePubKey` / derived `PeerID`.
3. **Step 2 — `MsgHelloAuth (0x14)` Mutual Challenge-Response**:
   - Immediately after validating the remote `HelloMsg`, each side computes the canonical directional handshake transcript binding `GenesisHash`, both public keys, and both 32-byte nonces:
     ```text
     Domain  = "noegesis/v0/p2p-handshake"
     Context = "noegesis/v0/sig/p2p-handshake"
     HandshakeDigest(signer -> verifier) = DomainHash(Domain,
         GenesisHash[32] || SignerPubKey || VerifierPubKey || SignerNonce[32] || VerifierNonce[32])
     ```
     signs `HandshakeDigest(local -> remote)` with `local.NodePrivKey` under `Context`, and sends `HelloAuthMsg{Signature}`.
   - Upon receiving `MsgHelloAuth`, the verifier validates `crypto.Verify(remote.NodePubKey, Context, HandshakeDigest(remote -> local), auth.Signature)`. On failure, disconnect and penalize the peer immediately.
   - Any frame other than `MsgHello` before Step 1 or other than `MsgHelloAuth` before Step 2 disconnects and penalizes the peer immediately.
4. **Post-Authentication `PeerID` Deduplication**: ONLY after `MsgHelloAuth` passes does the node set `pc.authenticated = true`, `pc.remoteID = AddressFromPublicKey(remote.NodePubKey)`, reject authenticated self-connections (`pc.remoteID == local.PeerID`), and apply deterministic mutual-dial deduplication by authenticated `PeerID` (smaller `PeerID` keeps outbound, larger keeps inbound). Because an impersonator cannot forge `HelloAuthMsg` for an honest peer's `NodePubKey`, impersonating an honest `PeerID` can neither evict an existing honest connection nor block a new honest connection.
5. **Non-Security Informational Upgrade Hint**: Counting authenticated peers advertising `remoteProto > localProto` (`>= 30%` sets `UpgradeRecommended`; `remoteMin > localProto` sets `UpgradeRequired`) remains **strictly non-security telemetry**—an attacker operating Sybil keys can trivially trigger the 30% threshold. Nodes MUST NEVER auto-download or auto-execute binaries, and operators MUST verify any release independently via `noegesis-node check-update -manifest <url> -trusted-signer <pinned_noe1_addr> -verify-file <binary>` (§5).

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

### 4.5 Tendermint Two-Phase BFT with Proof-of-Lock (`POL`) & PBTS (`Phase A5`, Wire `v8`)

> **STATUS: NORMATIVE WIRE `v8` SPECIFICATION (`ledger/bft.go`, `p2p/bft_consensus.go`, `p2p/bft_sign_state.go`)**  
> Per `AGENTS.md §2.7` and `docs/ARCHITECTURE-DIRECTION.md §1.3 & §2.7`, Noegesis implements **Buchman, Kwon, and Milosevic (2018)**, *"The latest gossip on BFT consensus"* (`arXiv:1807.04938v3`, **Algorithm 1**, lines 1–67), paired with **CometBFT Proposer-Based Timestamps (PBTS)** (§3.5).

#### 4.5.1 Normative Prerequisites (All 6 Architect Conditions)

1. **POL Transmission (`ProposalMsg.POLPrevotes`)**: When `ValidRound >= 0`, `MsgProposal` (`0x0C`) MUST carry `POLPrevotes []ledger.CommitVote` containing `>= QuorumPower` unique, valid `VoteTypePrevote` signatures for `(GenesisHash, Height, uint32(ValidRound), Block.Hash())` from `ValidatorSetAtHeight[Height]`. Receiving nodes verify `POLPrevotes` (or a matching `>= QuorumPower` local prevote quorum at `(Height, ValidRound, Block.Hash())`) and ingest verified `POLPrevotes` into their local prevote log before applying Algorithm 1 Rule 3. When `ValidRound == -1`, `POLPrevotes` MUST be empty.
2. **QC Excluded from `BlockHash` & Commit Round Separation**: `BlockHeader.Hash()` hashes ONLY `BlockHeader.Encode()` (never `Block.QC`, never `ProposerSig`), guaranteeing `Proposal.Block.Hash() == FinalizedBlock.Hash()`. Because a locked block created in round `r_0` (`Block.Header.Round = r_0`) may be re-proposed via POL and finalized in a later commit round `r_c >= r_0`, `Block.Header.Round` stays fixed at `r_0` (preserving identical `Block.Hash()`), while `Block.QC.Round` records the commit round `r_c` (`r_c >= Block.Header.Round` and `r_c <= MaxBFTRound = 4096`). `VerifyQuorumCertificate` verifies every `VoteTypeCommit` signature in `QC.Votes` against `(GenesisHash, QC.Height, QC.Round, VoteTypeCommit, Header.Hash())`.
3. **CometBFT Weighted Round-Robin Proposer Priority (`ValidatorSet.ProposerForRound`)**: Follows CometBFT `spec/consensus/proposer-selection.md` strictly (independent of `prevHash`, block timestamp, and transactions):
   - Validators are ordered canonically ascending by 32-byte `Address` (`TotalPower = sum(VotingPower)`), each carrying a persisted `ProposerPriority int64` committed inside `BlockHeader.StateRoot` (Consensus Invariant #6).
   - **Priority Rescaling & Euclidean Centering**: Before incrementing, if `max(prio) - min(prio) > 2 * TotalPower`, divide every priority by `ceil(diff / (2 * TotalPower))`; then subtract the **Euclidean average** `avg = big.Int.Div(sum(prio), n)` (floor division toward $-\infty$, matching CometBFT's `Div` semantics) from every validator's priority.
   - **New-Validator Penalty (`WithPrioritiesFrom`)**: Continuing validators retain their `ProposerPriority`; newly joining validators initialize to `-floor(9 * totalPowerBeforeRemovals / 8)` (`-1.125 * totalPowerBeforeRemovals`), where `totalPowerBeforeRemovals = out.TotalPower + sum(old.VotingPower for departing validators)` (CometBFT `UpdateWithChangeSet`: total voting power **after additions/updates and before removals**), followed by rescaling and Euclidean centering on `out`.
   - **Round Step (`CopyIncrementProposerPriority(times)`)**: For each step `1 .. times`, add `VotingPower[i]` to every `prio[i]`, select `winner` maximizing `prio[i]` (ties broken by smallest ascending `Address`), and subtract `TotalPower` from `prio[winner]`. Round `r` selects the winner after `r + 1` steps from the height's committed `ValidatorSet` (`ProposerForRound(_, r, _) (Validator, error)` returns `ErrEmptyValidatorSet` on nil/empty sets).
4. **Height → ValidatorSet Mapping (CometBFT `H + 2` Pipeline Delay & Non-Empty Committee Invariant)**: All proposals, prevotes, precommits, `POLPrevotes`, and QCs for height `h` MUST be validated against `ValidatorSetAtHeight[h]`. Following CometBFT, BFT mode (static or dynamic) MUST start with a non-empty genesis committee (`ErrEmptyValidatorSet` otherwise); `Chain` maintains both the active committee `V_{h+1}` (`Validators`) and the pre-committed next-height committee `V_{h+2}` (`NextValidators`, never `nil` in BFT mode), both committed in `BlockHeader.StateRoot`. Any validator-set mutation (`TxValidatorStake`, `TxValidatorUnstake`, or in-block `Block.Evidence` slashing) executed in block `h` takes effect starting at height **`h + 2`** (never `h + 1`), preventing a proposer from self-staking in block `h` to retain proposer priority at `h + 1`, and ANY mutation (including unstaking or slashing the last validator) that would empty the validator set MUST be rejected.
5. **Full Vote & Proposal Signing Payloads**:
   - Vote payload (`VoteTypePrevote = 0x01`, `VoteTypeCommit = 0x02`; `BlockHash == [32]byte{}` encodes `nil`), signed with FIPS 204 ML-DSA-65 under context `"noegesis/v0/sig/bft-commit"`:
     ```text
     "noegesis/v0/bft-vote" || 0x00 || GenesisHash[32] || be64(Height) || be32(Round) || uint8(VoteType) || BlockHash[32]
     ```
   - Proposal payload (`ValidRound == -1` encoded as `uint64(int64(-1)) = 0xFFFFFFFFFFFFFFFF`), signed with FIPS 204 ML-DSA-65 under context `"noegesis/v0/sig/bft-proposal"`:
     ```text
     "noegesis/v0/bft-proposal" || 0x00 || GenesisHash[32] || be64(Height) || be32(Round) || be64(uint64(ValidRound)) || BlockHash[32]
     ```
6. **Consensus Invariant Exemption Scope (`AGENTS.md §2`)**:
   - `ledger/`, `protocol/`, `evalvm/`: **ZERO** I/O, **ZERO** wall-clock, **ZERO** float exemptions.
   - `p2p/bft_sign_state.go`: exempt ONLY for `os`/`path/filepath` atomic `fsync` of `priv_validator_state.json`.
   - `p2p/bft_consensus.go`: exempt ONLY for `time` inside PBTS timeliness evaluation (`isProposalTimestampTimely`) and Algorithm 1 liveness timers (`timeoutPropose`, `timeoutPrevote`, `timeoutPrecommit`, and proposal wait timeout). None of these functions are reachable from `ledger.applyBlock`.

#### 4.5.2 Weighted Quorum & Cryptographic Instantiation

- Let $N = \sum_{i} w_i$ be the total active validator voting power at height `h` (`ValidatorSetAtHeight[h].TotalPower`).
- Fault tolerance assumption: strictly less than $F = \lfloor (N - 1) / 3 \rfloor$ Byzantine voting power (equivalently, honest power $> 2N/3$).
- **Quorum threshold (`2f + 1` equivalent)**: `QuorumPower = (2 * N) / 3 + 1`.
- **Skip threshold (`f + 1` equivalent)**: `SkipPower = N / 3 + 1` (strictly greater than $N/3$).
- All consensus messages carry **FIPS 204 ML-DSA-65** signatures bound to `GenesisHash`.

#### 4.5.3 Per-Height Validator State (Algorithm 1, Lines 1–9)

Each validator $p$ maintains the following state for height `h_p`:

| Variable | Type | Initial Value | Semantics |
| :--- | :--- | :--- | :--- |
| `h_p` | `uint64` | `tip.Height + 1` | Consensus height currently being decided |
| `round_p` | `uint32` | `0` | Current round at height `h_p` (`<= MaxBFTRound`) |
| `step_p` | `uint8` | `StepPropose (0)` | `{StepPropose=0, StepPrevote=1, StepPrecommit=2}` |
| `lockedValue_p` | `*Block` | `nil` | Block locked upon seeing `>= QuorumPower` prevotes in `StepPrevote` |
| `lockedRound_p` | `int64` | `-1` | Round in which `lockedValue_p` was locked (`-1` = unlocked) |
| `validValue_p` | `*Block` | `nil` | Most recent valid block that gathered a `>= QuorumPower` prevote POL |
| `validRound_p` | `int64` | `-1` | Round of `validValue_p`'s POL (`-1` = none) |
| `validPOL_p` | `[]CommitVote` | `nil` | Verified `>= QuorumPower` prevotes backing `(validValue_p, validRound_p)` |

**Crash-Safety & Full-Block WAL Replay Rule**: Before transmitting any `MsgPrevote` or `MsgPrecommit` over TCP—and whenever locking (`lockedValue`, `lockedRound`) or recording a valid POL (`validValue`, `validRound`, `validPOL`)—validator $p$ MUST atomically fsync `(GenesisHash, LastHeight, LastRound, LastStep, LastBlockHash, LastPrevoteRound, LastPrevoteBlockHash, LockedHeight, LockedRound, LockedBlockHash, LockedBlockHex, ValidHeight, ValidRound, ValidBlockHash, ValidBlockHex, ValidPOLPrevotes)` to `<DataDir>/priv_validator_state.json`.
- **Single-Copy Block Deduplication**: Whenever `LockedHeight == ValidHeight > 0` and `LockedBlockHash == ValidBlockHash`, the WAL stores the serialized block body **once** (in `LockedBlockHex`, omitting `ValidBlockHex`) and restores both `lockedValue` and `validValue` from that single copy; if `LockedBlockHash != ValidBlockHash`, both distinct block bodies are persisted independently.
- **Strict Startup Integrity Refusal (`ErrSignStateCorrupt`)**: Opening `priv_validator_state.json` (`OpenSignStateStore` / `SetSignStatePath`) MUST decode every persisted block body (`LockedBlockHex` / `ValidBlockHex`) and verify `blk.Hash() == committedHash` and `blk.Header.Height == committedHeight` (as well as non-missing `ValidBlockHex` whenever `ValidHeight > 0` and not deduplicated against `LockedBlockHex`). Any hex/gob decode error or hash/height mismatch MUST refuse startup immediately (never silently downgrading to an unlocked/empty state).
Persisting and strictly validating the serialized proposal block (matching CometBFT's consensus WAL) guarantees that even if $\ge f+1$ or all validators restart while locked at round `r` and the wall clock advances past the PBTS timeliness window, recovered validators restore `lockedValue`, `validValue`, `validPOL`, and `blocksByHash` from disk and finalize the height via a POL re-proposal (`ValidRound >= 0`).

#### 4.5.6 CometBFT PeerRoundState Vote Gossip, LastCommit, VoteSetMaj23/VoteSetBits & Bitcoin-wtxid Mempool Rejection Cache (Wire `v11`)

1. **Per-Peer `PeerRoundState` Vote & LastCommit Gossip (`p2p/bft_consensus.go`, `p2p/peer.go`, Round-8 P1 #9)**:
   - Each authenticated `peerConn` maintains a CometBFT `PeerRoundState` tracking the peer's latest announced consensus `(Height, Round, Step, LastCommitRound)` alongside a height-scoped known-vote set `(Height, Round, VoteType, ValidatorAddr, BlockHash)`.
   - Nodes announce their current `(Height, Round, Step, LastCommitRound)` via `MsgNewRoundStep (0x13)` upon completing `MsgHelloAuth` and on every consensus height, round, or step transition (including block commit / catch-up sync).
   - **Height- & Round-Filtered Vote Selection**: Both immediate fan-out (`BroadcastBFTVote`) and periodic vote gossip (`GossipCurrentBFTVotes`) MUST filter votes by `pc.prsHeight == vote.Height`, prioritize votes matching `pc.prsRound` (plus `>= pc.prsRound` skip-threshold votes), and mark a vote as sent on `pc` **only** when `pc.prsHeight == vote.Height`.
   - **LastCommit Precommit Gossip**: When `pc.prsHeight == localHeight - 1` (peer is exactly one height behind local tip), the node MUST gossip the committed `LastCommit` (`QC.Votes` precommits from committed block `localHeight - 1`) to `pc` so the lagging peer can finalize `localHeight - 1` without waiting for a full block sync round-trip.
   - **VoteSetMaj23 & VoteSetBits Repair Path (`0x15` / `0x16`)**:
     - Whenever a node observes a `+2/3` majority (`>= QuorumPower`) of prevotes or precommits for `(Height, Round, VoteType, BlockHash)`, it sends `MsgVoteSetMaj23{Height, Round, VoteType, BlockHash}` to peers at `Height` whose known votes may lag.
     - Upon receiving a valid `MsgVoteSetMaj23` for its active height, a peer replies with `MsgVoteSetBits{Height, Round, VoteType, BlockHash, BitArray, BitCount}`, where `BitCount == len(ValidatorSetAtHeight[Height].Validators)` and bit `i` (LSB-first in `BitArray[i/8]`) is `1` iff the peer already possesses validator `i`'s vote for `(Height, Round, VoteType, BlockHash)`.
     - Upon receiving `MsgVoteSetBits`, the sender validates `BitCount == len(ValidatorSetAtHeight[Height].Validators)` and `len(BitArray) == (BitCount+7)/8` (penalizing malformed bitmaps) and sends ONLY the missing votes (`bit == 0`) that it holds locally.
   - **Monotonic PeerRoundState & Immediate Catch-Up Push**: `MsgNewRoundStep` rejects invalid fields (`Height == 0`, `Round > MaxBFTRound`, `Step > StepPrecommit`) with peer penalty and ignores stale backward `(Height, Round, Step)` regressions. When `MsgNewRoundStep` advances `pc.prsHeight`, `pc`'s per-height known-vote set is cleared and missing votes (or `LastCommit` precommits if `pc.prsHeight == localHeight - 1`) are pushed immediately.
   - **Pre-Verification Deduplication Before Validator-Set Lookup (Zero Per-Vote Deep Copy)**: Upon receiving `MsgPrevote`/`MsgPrecommit`, the node checks `(Height, Round, VoteType, ValidatorAddr, BlockHash)` against its active-height vote log **before** acquiring the chain lock or fetching the validator set. For non-duplicate votes and gossip ticks, `p2p/` reuses a per-height immutable cached `*ledger.ValidatorSet` keyed by `(Height, TipHash)` (plus `ValidatorsHash` at height 0) populated via single-flight under a lock rather than deep-copying `ValidatorSet` on every vote. If `BlockHash` differs for the same `(Height, Round, VoteType, ValidatorAddr)`, `VerifyBFTVote` still executes so equivocation is detected, admitted to `EvidencePool`, and gossiped via `MsgEvidence`.
   - **Invalid Signature Penalty**: Any vote with an invalid ML-DSA-65 signature (or unknown validator) increments the sending peer's DoS penalty score (`penalizePeer`).
2. **Bitcoin-wtxid Mempool Rejection Cache (`p2p/peer.go`)**:
   - Because `Tx.ID()` commits to `Sender` (address) rather than raw `SenderPubKey` wire bytes, keying `rejectedTxLRU` by `Tx.ID()` allows a peer to poison the cache with a mismatched `SenderPubKey` and suppress the genuine transaction.
   - `rejectedTxLRU` MUST therefore be keyed by the full wire-bytes hash `wtxid = DomainHash("noegesis/v0/wtxid", wirePayload)` (analogous to Bitcoin BIP-141 `wtxid`).
   - Cache hits MUST be silently dropped with **zero peer penalty** so honest relayers forwarding a previously rejected payload are never penalized or banned.

#### 4.5.4 Wire `v11` BFT Messages (`p2p/wire.go`)

| `msgType` | Name | Canonical Fields & ML-DSA-65 Signing Domain |
| :---: | :--- | :--- |
| `0x0C` | `MsgProposal` | `ProposalMsg{Height, Round, ValidRound, Block, POLPrevotes, Proposer, ProposerPubKey, ProposerSig}`. Domain: `"noegesis/v0/bft-proposal"`, context `"noegesis/v0/sig/bft-proposal"`. |
| `0x10` | `MsgPrevote` | `BFTVoteMsg{Height, Round, VoteType=0x01, BlockHash, Vote}` (`BlockHash == [32]byte{}` encodes `nil`). Domain: `"noegesis/v0/bft-vote"`, context `"noegesis/v0/sig/bft-commit"`. |
| `0x11` | `MsgPrecommit` | `BFTVoteMsg{Height, Round, VoteType=0x02, BlockHash, Vote}` (`BlockHash == [32]byte{}` encodes `nil`). Domain: `"noegesis/v0/bft-vote"`, context `"noegesis/v0/sig/bft-commit"`. |
| `0x12` | `MsgEvidence` | `EvidenceMsg{Evidence *ledger.EquivocationEvidence}` (gossips verified BFT double-sign evidence between independent `EvidencePool`s; no sender/nonce/fee). |
| `0x13` | `MsgNewRoundStep` | `NewRoundStepMsg{Height, Round, Step, LastCommitRound}` (CometBFT `PeerRoundState` height/round/step advertisement for height/round-filtered vote & LastCommit gossip). |
| `0x14` | `MsgHelloAuth` | `HelloAuthMsg{Signature}` (ML-DSA-65 mutual challenge-response handshake authentication; §4.2). |
| `0x15` | `MsgVoteSetMaj23` | `VoteSetMaj23Msg{Height, Round, VoteType, BlockHash}` (CometBFT `+2/3` vote-set majority claim for repair). |
| `0x16` | `MsgVoteSetBits` | `VoteSetBitsMsg{Height, Round, VoteType, BlockHash, BitArray, BitCount}` (CometBFT compact validator-index bit-vector repair reply). |
| `0x0D` / `0x0E` | *(removed)* | Legacy `v7` `MsgVote` / `MsgViewChange` removed in Wire `v8`. |

`Block.QC` (`QuorumCertificate`) records `{Height, Round, BlockHash, Votes []CommitVote}` where `Votes` contains `>= QuorumPower` unique valid `MsgPrecommit` (`VoteType=0x02`) votes for `(GenesisHash, Height, Round, BlockHash)`.

#### 4.5.5 State Transition Rules (Direct Mapping to Algorithm 1, Lines 11–67 + PBTS)

1. **`StartRound(round)` (Lines 11–21)**:
   - Set `round_p = round`, `step_p = StepPropose`.
   - If `Proposer(h_p, round_p) == self`:
     - If `validValue_p != nil && validRound_p >= 0 && validRound_p < int64(round_p)`, re-propose `proposal = validValue_p` with `vr = validRound_p` and `POLPrevotes = validPOL_p`.
     - Else build fresh candidate `proposal = getValue()` with `vr = -1` and `POLPrevotes = nil`.
     - Sign and broadcast `MsgProposal(h_p, round_p, vr, proposal, POLPrevotes)`.
   - Schedule `timeoutPropose(h_p, round_p)` (outside consensus state; liveness-only timer).

2. **`Upon Proposal(h_p, round_p, v, -1)` from `Proposer(h_p, round_p)` while `step_p == StepPropose` (Lines 22–27 + PBTS)**:
   - Check CometBFT PBTS timeliness: `timely(v) ⇔ v.Header.TimestampUnix ∈ [localNow - PRECISION - MSGDELAY, localNow + PRECISION]`.
   - If `valid(v)` AND `timely(v)` AND (`lockedRound_p == -1` OR `lockedBlockHash_p == v.Hash()`):
     - Broadcast `MsgPrevote(h_p, round_p, v.Hash())`.
   - Else:
     - Broadcast `MsgPrevote(h_p, round_p, nil)`.
   - Set `step_p = StepPrevote`.

3. **`Upon Proposal(h_p, round_p, v, vr)` with `0 <= vr < round_p` AND `>= QuorumPower` `MsgPrevote(h_p, vr, v.Hash())` (POL) while `step_p == StepPropose` (Lines 28–33, PBTS bypassed)**:
   - **PBTS timeliness is NOT checked** (locked POL blocks retain their original timestamp).
   - If `valid(v)` AND (`lockedRound_p <= vr` OR `lockedBlockHash_p == v.Hash()`):
     - Broadcast `MsgPrevote(h_p, round_p, v.Hash())` *(Proof-of-Lock unlock: a POL from `vr >= lockedRound_p` safely overrides any older lock)*.
   - Else:
     - Broadcast `MsgPrevote(h_p, round_p, nil)`.
   - Set `step_p = StepPrevote`.

4. **`Upon >= QuorumPower MsgPrevote(h_p, round_p, *)` (any value or `nil`) for the first time while `step_p == StepPrevote` (Lines 34–35)**:
   - Schedule `timeoutPrevote(h_p, round_p)`.

5. **`Upon Proposal(h_p, round_p, v, *)` AND `>= QuorumPower MsgPrevote(h_p, round_p, v.Hash())` while `valid(v)` and `step_p >= StepPrevote` for the first time (Lines 36–43)**:
   - If `step_p == StepPrevote`:
     - Set `lockedValue_p = v`, `lockedRound_p = round_p`, `lockedBlockHash_p = v.Hash()` and fsync lock to WAL.
     - Broadcast `MsgPrecommit(h_p, round_p, v.Hash())`.
     - Set `step_p = StepPrecommit`.
   - Unconditionally set `validValue_p = v`, `validRound_p = round_p`, `validPOL_p = polPrevotes` *(even if already in `StepPrecommit`, so a later proposer can re-propose `v` with its POL)*.

6. **`Upon >= QuorumPower MsgPrevote(h_p, round_p, nil)` while `step_p == StepPrevote` (Lines 44–46)**:
   - Broadcast `MsgPrecommit(h_p, round_p, nil)`.
   - Set `step_p = StepPrecommit`.

7. **`Upon >= QuorumPower MsgPrecommit(h_p, round_p, *)` for the first time (Lines 47–48)**:
   - Schedule `timeoutPrecommit(h_p, round_p)`.

8. **`Upon Proposal(h_p, r, v, *)` AND `>= QuorumPower MsgPrecommit(h_p, r, v.Hash())` for ANY round `r` while `decision_p[h_p] == nil` (Lines 49–54)**:
   - If `valid(v)`:
     - Finalize `v` with `QC{Height: h_p, Round: r, BlockHash: v.Hash(), Votes: precommits_r}` via `Chain.ApplyBlock(v)`.
     - Advance `h_p = h_p + 1`, reset lock/valid state, and call `StartRound(0)`.

9. **`Upon >= SkipPower` distinct validators sending any valid message (`Proposal`/`Prevote`/`Precommit`) for `(h_p, r)` with `r > round_p` (Lines 55–56)**:
   - Immediately call `StartRound(r)` *(round synchronization catch-up; guarantees at least one honest validator is already in round `r`)*.

10. **Timeout Handlers (Lines 57–67)**:
    - `OnTimeoutPropose(h, r)`: if `h == h_p && r == round_p && step_p == StepPropose`, broadcast `MsgPrevote(h_p, round_p, nil)` and set `step_p = StepPrevote`.
    - `OnTimeoutPrevote(h, r)`: if `h == h_p && r == round_p && step_p == StepPrevote`, broadcast `MsgPrecommit(h_p, round_p, nil)` and set `step_p = StepPrecommit`.
    - `OnTimeoutPrecommit(h, r)`: if `h == h_p && r == round_p`, call `StartRound(round_p + 1)`.
    - Timeout durations scale monotonically with round (`T_base + r * Δ_step`, defaults `T_propose = 3s`, `T_prevote = 1s`, `T_precommit = 1s`, `Δ = 500ms`) and live strictly in `p2p/` (never in `ledger/`).

#### 4.5.6 Safety, Liveness & Equivocation Slashing Interface (`E2`)

- **Safety (arXiv:1807.04938 Lemma 1–2)**: Suppose block `v` commits in round `r` (receiving `>= QuorumPower` `MsgPrecommit` votes for `v`). Because Byzantine power is `< N/3`, at least `> N/3` honest voting power sent `MsgPrecommit(h, r, v.Hash())`, which by Rule 5 required locking `lockedValue = v, lockedRound = r`. In any round `r' > r`, those locked honest validators will only prevote a conflicting `v' != v` if presented a POL for `v'` at some `vr >= r`, which itself requires `>= QuorumPower` prevotes—impossible at `r` (by uniqueness of prevote per honest validator) and inductively impossible at every `r' > r`. Thus no two conflicting blocks can commit at height `h`.
- **Liveness Under Crashed/Byzantine Proposer After Lock (With Old Timestamp)**: If round `0` produces a `>= QuorumPower` prevote POL for `v` (locking honest validators) and then fails to collect `>= QuorumPower` precommits (e.g., proposer crashes), honest validators update `validValue = v, validRound = 0, validPOL = pol0` (Rule 5), time out `Precommit`, and enter round `1`. Round `1`'s honest proposer re-proposes `(v, vr=0, POLPrevotes=pol0)` (Rule 1). Even if wall-clock time has moved past PBTS bounds since round `0`, `vr >= 0` bypasses PBTS timeliness (Rule 3), so all honest validators prevote and precommit `v` at round `1` and finalize height `h` with `QC.Round = 1`.
- **Equivocation Evidence Hook (`E2`)**: Any two valid votes (`MsgPrevote` or `MsgPrecommit`) with identical `(GenesisHash, Voter, Height, Round, VoteType)` and distinct `BlockHash` constitute self-verifying Byzantine equivocation evidence admitted directly into `EvidencePool` and included in `Block.Evidence` (§3.6).

#### 4.5.7 Mandatory Acceptance & Adversarial Tests

1. `TestA5TendermintSafetyNoConflictingCommits`: Byzantine proposer double-proposes `B_A` and `B_B` across partitioned validator subsets; no two honest nodes ever commit conflicting blocks at height `h`.
2. `TestA5TendermintLivenessAfterLockedProposerCrash`: Round `0` proposer drives honest validators into a prevote lock on `B_0` (at timestamp `T0`) and crashes before precommits complete; clock advances far past PBTS bounds (`T0 + 120s`); surviving `3/4` honest validators advance via timeout, Round-1 proposer re-proposes `B_0` with `ValidRound=0` and `POLPrevotes`, PBTS is bypassed for POL, and height `h` finalizes cleanly with `QC.Round=1`.
3. `TestA5TendermintPOLUnlockOverridesStaleLock`: A validator locked on `B_0` at `round=0` receives `Proposal(round=2, B_1, vr=1, POLPrevotes)` accompanied by a valid `>= QuorumPower` prevote POL for `B_1` at `round=1`; it unlocks, prevotes `B_1`, and finalizes `B_1`.
4. `TestA5AdversarialFakePOLRejected`: A Byzantine proposer claims `ValidRound=1` for `B_evil` without a genuine `>= QuorumPower` prevote set at `round=1`; locked honest validators reject the unlock, never unlock, and never commit `B_evil`.
5. `TestA5PBTSThreeHourOutageRecovery`: After committing Block #1 at `T1`, all validators experience a 3-hour (`+10,800 s`) outage (exceeding the deleted `7,200 s` cap); upon recovery at `T1 + 10,800`, fresh Block #2 passes both PBTS and `ledger.ValidateBlockTimestamp` and finalizes cleanly.
6. `TestA5PBTSFastForwardCannotReachHExamEarly`: A Byzantine proposer continuously pushes timestamps forward (`+7200s`, `+PRECISION+1s`, etc.) trying to satisfy `MinExamDurationSec` early; PBTS `[now-PRECISION-MSGDELAY, now+PRECISION]` blocks every future-stamped fresh proposal with `MsgPrevote(nil)`, preventing early entry into `H_exam`.

### 4.6 Transport Security, Handshake Gate, and DoS Bounds (`Wire v11` vs Pre-Mainnet Roadmap)

- **Mandatory Pre-Auth Gate**: A peer connection MUST complete both `MsgHello` (`NetworkID`, `MinPeerVersion`, `PolicyHash`, `GenesisHash`, `NodePubKey`, `Nonce`) and `MsgHelloAuth` (mutual ML-DSA-65 challenge-response signature over both nonces and keys) within `DefaultHandshakeTimeout` (`10 s`) before ANY other message type is accepted or any `PeerID`-based deduplication occurs. Any out-of-order frame prior to authentication immediately disconnects and penalizes the peer.
- **Anti-Amplification & Resource Caps**: `MsgGetBlocks` returns at most `MaxBlocksPerResponse = 128` blocks per request under a per-peer token bucket; inbound connections are bounded by `DefaultMaxInboundPeers = 64` and `DefaultMaxConnsPerIP = 8` (IPv6 aggregated per `/64`); frame streaming enforces `DefaultFrameReadTimeout = 15 s` with incremental `64 KiB` initial buffer allocation (no upfront `16 MiB` allocation on truncated/stalled headers); `seen` (`16,384`) and `seenTx` (`65,536`) caches are bounded FIFO ring-buffered sets; repeated invalid blocks/txs/frames accumulate misbehavior score (`DefaultBanThreshold = 100`) triggering disconnect + temporary IP ban (`DefaultBanDuration = 10 m`).
- **Transport Encryption Disclosure (Honest `v0.9` Disclosure)**: Wire `v11` authenticates peer identities cryptographically via mutual ML-DSA-65 challenge-response (`PeerID = Hash(NodePubKey)`), defeating PEX identity spoofing, while the TCP stream itself remains **cleartext** (confidentiality/AEAD transport via Noise_XX or TLS 1.3 mutually bound to each node's ML-DSA-65 identity key remains on the Phase D / pre-mainnet roadmap). All blocks, transactions, and BFT votes are independently authenticated via FIPS 204 ML-DSA-65 signatures.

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
3. Derived 32-byte `AddressFromPublicKey(SignerPubKey)` MUST match the operator-pinned trusted signer address in canonical BIP-350 Bech32m (`noe1...`, 62 chars, HRP `"noe"` per §1.1; legacy unchecksummed `noe1_<64-hex>` is rejected).
4. Optional `-verify-file <binary>` asserts local `SHA-256` equals `SHA256Sums[artifact]`.

### 5.3 Client-Verifiable On-Chain Brain Provenance & CometBFT Light Client (`GET /api/brain/provenance`, Wire `v11`)

Per Consensus Invariant #8 (`AGENTS.md §2.8`), HTTP endpoints MUST NEVER sign arbitrary or on-demand responses with a validator consensus key or node identity key. Accordingly, `GET /api/brain/provenance` performs **zero cryptographic signing**, labels its raw response `verification_status = "unverified_node_response"`, and serves self-contained CometBFT trusting-period light-client consensus artifacts for the requested winning brain generation `gen`.

#### Canonical `BlockHeader.Encode()` Layout (`Wire v9+`, Genesis Header Commitment in `Wire v11`)

```text
[  0..  8)  Height             (be64)
[  8.. 40)  PrevHash           (32 B)
[ 40.. 48)  Epoch              (be64)
[ 48.. 56)  TimestampUnix      (be64)
[ 56.. 88)  TxRoot             (32 B)
[ 88.. 92)  TxCount            (be32 — exact leaf count in TxRoot; RFC 6962 verifier bound)
[ 92..124)  EvidenceHash       (32 B — ComputeEvidenceRoot(Block.Evidence))
[124..156)  StateRoot          (32 B)
[156..188)  ValidatorsHash     (32 B — V_H.Hash() for H >= 0 in BFT mode, zero only in non-BFT mode)
[188..220)  NextValidatorsHash (32 B — V_{H+1}.Hash() for H >= 1, V_0.Hash() at H == 0 in BFT mode)
[220..252)  BaselineArchHash   (32 B)
[252..284)  BaselineWeightRoot (32 B)
[284..316)  Proposer           (32 B)
Optional suffix (canonical prefix-free):
  + 32 B  ExamRoot (present iff non-zero)
  +  5 B  0xFF || be32(Round) (present iff Round > 0)
Valid canonical lengths: 316, 321, 348, or 353 bytes.
```

Consensus invariants:
- At `H == 0` (Genesis, Wire `v11` BFT mode): `Header_0.ValidatorsHash == V_0.Hash()` and `Header_0.NextValidatorsHash == V_0.Hash()` (anchoring `V_0` inside `GenesisHash = Header_0.Hash()`).
- At every height `H >= 1`:
  - `Header_H.TxCount == uint32(len(Block_H.Txs))`
  - `Header_H.EvidenceHash == ComputeEvidenceRoot(Block_H.Evidence)` (`ComputeMerkleRoot([ev.Hash() for ev in Block_H.Evidence])`)
  - `ValidatorSet.Hash()` commits `(Address, be32(len(PubKey)) || PubKey, be64(VotingPower))` under domain **`"noegesis/v0/validator-set"`** in canonical sorted `Address` order—strictly **excluding `ProposerPriority`** (CometBFT specification), with `TotalPower <= MaxTotalVotingPower = math.MaxInt64 / 8`.
  - `Header_H.ValidatorsHash == V_H.Hash()` (the active committee verifying `Block_H` and `QC_H`)
  - `Header_H.NextValidatorsHash == V_{H+1}.Hash()` (the queued committee governing `Block_{H+1}`, guaranteeing `Header_H.NextValidatorsHash == Header_{H+1}.ValidatorsHash` across every consecutive pair of blocks).

#### Returned Artifacts & Normative CometBFT Sparse Trusting-Period Light-Client Verification (`cmd/noegesis-verify-proof`, Wire `v11`, Round-8 P1 #5)

1. **Returned Consensus Artifacts**:
   - **Genesis Header Trust Anchor**: `network`, `network_id`, `genesis_hash`, `genesis_header_hex` (canonical Block #0 `BlockHeader.Encode()`), `genesis_validators` (`V_0` non-empty `[]ValidatorPubEntry`), `epoch_duration` (informational unbonding period in blocks; cross-checked against the verifier's trusted trusting-period bound, never trusted blindly), `policy_hash`, `verification_status`.
   - Winning brain roots: `generation`, `epoch`, `arch_hash`, `weight_root`, `loss_micro_nats`.
   - On-chain commitment & reveal inclusion proofs: `commit_tx_*`, `reveal_tx_*` with canonical block headers and RFC 6962 `MerkleProof`s.
   - Finalized block proof: `finalized_block_height` (`H_final`), `finalized_block_hash`, `finalized_header_hex`, and `finalized_qc` (`{height, round, block_hash, votes}`).
   - **Sparse Change-Point + Trusting-Period Checkpoint Chain (`validator_set_chain_proof`, `O(#changes + H_final / TrustingPeriodBlocks)`)**:
     - Required whenever `finalized_qc != nil && H_final > 0`.
     - Contains strictly increasing checkpoints `0 < h_1 < h_2 < ... < h_m = H_final`, each carrying `{height, header_hex, qc, validators?}`:
       1. Every validator-set change point `c` where `Header_c.NextValidatorsHash != Header_c.ValidatorsHash` AND the immediately following activation block `c + 1` (carrying `validators = V_{c+1}`);
       2. Intermediate trusting-period checkpoints whenever adjacent carried checkpoints would otherwise be separated by `> TrustingPeriodBlocks` (`TrustingPeriodBlocks = EpochDuration - 1`, guaranteeing signers of every checkpoint remain within the 1-epoch slashable unbonding window);
       3. The `commit_block_height`, `reveal_block_height`, and `finalized_block_height = H_final` checkpoints.
     - Explicit empty `"validators": []` MUST be rejected.
     - **Fail-Closed Exporter Cap**: If the checkpoint chain exceeds `MaxLightClientCheckpoints` (`1024`), the exporter MUST return an explicit error (or paginate) and MUST NEVER emit a truncated proof that is guaranteed to fail verification.
2. **Normative Offline Verification Steps (`cmd/noegesis-verify-proof`)**:
   - **Single-Hash Trust Anchor (`-genesis-hash` Sufficient)**:
     - Caller MUST anchor trust via `-genesis-hash` OR `-genesis-file` (which supplies `genesis_hash`).
     - Decode `genesis_header_hex`, verify `Header_0.Height == 0`, `DomainHash("noegesis/v0/block-header", genesisHeaderBytes) == trustedGenesisHash`, construct non-empty `V_0` from `genesis_validators` (with `TotalPower <= MaxTotalVotingPower`), and assert `Header_0.ValidatorsHash == V_0.Hash()` AND `Header_0.NextValidatorsHash == V_0.Hash()`.
     - `-bft-committee` / `-bft-committee-seeds` / `genesis_committee` in `-genesis-file` are **optional cross-checks**: if supplied, their `ValidatorSet.Hash()` MUST equal `V_0.Hash()` (failing immediately on any mismatch; never silently overriding).
   - Recompute `ArchHash(model.noe)` and `WeightRoot(model.noe)` locally and assert equality with `arch_hash` and `weight_root`.
   - Decode `finalized_header_hex`, verify `DomainHash("noegesis/v0/block-header", headerBytes) == finalized_block_hash`, and assert `header.BaselineArchHash == arch_hash`, `header.BaselineWeightRoot == weight_root`, and `header.Epoch >= pf.Epoch`.
   - Decode `commit_tx_base64` and `reveal_tx_base64`, verify ML-DSA-65 signatures (`ledger.VerifyTx`), pre-cutoff blind commitment binding `C_i`, verify `pf.Epoch == commit_tx.Commitment.Epoch == commit_block_header.Epoch` (and `pf.Epoch == reveal_tx.Reveal.Epoch == reveal_block_header.Epoch`), and verify `commit_tx_proof` / `reveal_tx_proof` via RFC 6962 `crypto.VerifyMerkleProofAt(..., int(header.TxCount), ...)` using `TxCount` from the signed block header (never prover-supplied `LeafCount`).
   - **Mandatory CometBFT Sparse Trusting-Period Verification**:
     - Derive `TrustingPeriodBlocks >= 1` from a **trusted local source** (`-trusting-period` flag, `-genesis-file` policy schedule `EpochDuration() - 1`, or the trusted canonical network policy schedule — NEVER blindly from the untrusted JSON response). If `epoch_duration` is present in the proof JSON, assert `epoch_duration - 1 <= TrustingPeriodBlocks` (or exact match with the trusted `EpochDuration`). Require non-empty `validator_set_chain_proof` ending at `h_m == H_final`.
     - Starting from trusted `prevHeight = 0`, `prevHeader = Header_0`, `curVS = V_0`, `expectedVHash = Header_0.NextValidatorsHash`, for each checkpoint `step_k` (`k = 1..m`):
       1. Decode `Header_k`; assert `Header_k.Height == step_k.Height`, `Header_k.Height > prevHeight`, and **`Header_k.Height - prevHeight <= TrustingPeriodBlocks`** (rejecting any trusting-period violation!).
       2. If `prevHeader.NextValidatorsHash != prevHeader.ValidatorsHash` (committee changed at `prevHeight`): assert `Header_k.Height == prevHeight + 1` AND `Header_k.PrevHash == prevHeader.Hash()` AND `step_k.Validators` is non-empty.
       3. If `Header_k.Height == prevHeight + 1`: assert `Header_k.PrevHash == prevHeader.Hash()`.
       4. Resolve `V_k`: if `step_k.Validators` is omitted (`nil`), reuse `V_k = curVS`; if explicitly empty (`[]`), reject immediately; otherwise build non-empty `V_k` (`TotalPower <= MaxTotalVotingPower`).
       5. Assert `V_k.Hash() == expectedVHash` AND `Header_k.ValidatorsHash == V_k.Hash()`.
       6. Verify `ledger.VerifyQuorumCertificate(V_k, trustedGenesisHash, Header_k, step_k.QC)` (`>2/3` of `V_k`).
       7. Advance `prevHeight = Header_k.Height`, `prevHeader = Header_k`, `curVS = V_k`, `expectedVHash = Header_k.NextValidatorsHash`.
     - Confirm `commit_block_hash`, `reveal_block_hash`, and `finalized_block_hash` appear at their claimed heights in the verified checkpoints, then verify `ledger.VerifyQuorumCertificate(curVS, trustedGenesisHash, finalized_header, finalized_qc)`.
   - Any API response or exporter that does not run full offline cryptographic verification MUST remain labeled unverified (e.g. `unverified_node_response`, `header_hash_verified_qc_unverified`, or `unverified_local_export`); legacy `node_attested_*` labels are forbidden.

---

## 6. Normative Golden Test Vectors

Independent implementations MUST pass [`crypto/testdata/spec003_golden_vectors.json`](../crypto/testdata/spec003_golden_vectors.json) (locked by `TestSpec003GoldenVectors`):
- `ComputeMerkleRoot` for empty, 2-leaf, 3-leaf odd-promotion, and 4-leaf duplicated-tail non-collision cases (`ThreeLeafRoot != FourLeafDupRoot`).
- `P2MR` deterministic derivation from `masterSeed = 0102..20` (`H = 4`) → exact `mldsa_address`, `hash_root`, `p2mr_address`, and `HashOnly` signature verification under `LatticeTripwireTripped = true`.
- P2P v7 5-byte big-endian frame prefix (`0000000601`).
