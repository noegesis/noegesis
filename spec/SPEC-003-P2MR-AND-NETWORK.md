# SPEC-003: Post-Quantum Cryptography, Free-Entry Slots, P2P Wire Protocol & Release Signing

**Status**: Reference Specification v0.9 (`protocol_version = 11` target cutover, aligned with `main` Prototype `v0.9.x`)  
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

| Mode | `NetworkID` | `TotalGenesis` (NOE Supply) | Epoch Schedule (`Commit / Delay / Reveal / Challenge`) | Default Exam Substrate |
| :--- | :--- | :---: | :--- | :--- |
| `devnet` | `noegesis-devnet-1` | `5,000 NOE` (demo) | `3 / 2 / 3 / 2` (`10` blocks) | `<data-dir>/reality_corpus.bin` snapshot |
| `testnet` | `noegesis-testnet-1` | **`0 NOE`** *(bootstrap validator weight tracked separately, §3.8.2)* | `3 / 2 / 3 / 2` (`10` blocks) | `-reality-feeds` live feeds; offline fallback `CanonicalRealityCorpus()` (**devnet/test fixture ONLY**) |
| `mainnet` | `noegesis-mainnet-1` | **`0 NOE`** *(bootstrap validator weight tracked separately, §3.8.2)* | `5760 / 1440 / 1440 / 1440` (`10,080` blocks ≈ 7 days) | **MUST NOT use `CanonicalRealityCorpus()`** — Phase B `SPEC-004` `TxExamData` only (`0 NOE` minted if pool `< MinL1Bytes`) |
| `techtest` | `noegesis-techtest-1` | **`0 NOE`** *(Wire `v11` only; genesis `network = "testnet"`; bootstrap validator weight tracked separately, §3.8.2)* | `144 / 72 / 72 / 72` (`360` blocks ≈ 1 hour at the 10 s target interval) | `-reality-feeds` live feeds **required** (no corpus fallback); `1,536 B` full / `192 B` canary |

> **WARNING — `CanonicalRealityCorpus()` Is NOT Valid for Minting (`node/network.go:76`)**:
> `CanonicalRealityCorpus()` repeats a fixed `~1.5 KiB` compiled string to `8 KiB` for deterministic offline startup. Because it is trivially memorizable, **mainnet MUST NEVER mint NOE on `CanonicalRealityCorpus()`**. Under `SPEC-004 §5.4`, if post-commit Layer 1 `TxExamData` falls below `MinL1Bytes` (`128 KiB`) or `MinDistinctSenders` (`16`), the epoch is marked `L1-insufficient` and mints strictly `0 NOE`.

**Technical Testnet (`noegesis-techtest-1`, Wire `v11` only, `docs/TECH-TESTNET-PLAN.md` T1)**:
1. **Scope.** An invited, zero-value network for testing networking, block production, committee changes,
   restarts, sync and upgrades. Its tokens have no value, the chain MAY be reset with a new genesis at any
   time, and its runtime does NOT count toward the mainnet 12-epoch gate. It MUST NOT be cited as evidence of
   exam fairness, model progress or economic soundness.
2. **Identity.** It exists only under Wire `v11` (fresh genesis; no `v <= 10` registry entry). `network_id` is
   `noegesis-techtest-1`. `GenesisDocV11.network` is `"testnet"`, so `zero_premine = true` and
   `genesis_time_unix > 0` apply (§3.8.2); the `network` enum is NOT extended. The node mode name `techtest`
   selects this network. Nodes of other networks are rejected at `MsgHello` by the existing `NetworkID`,
   `PolicyHash` and `GenesisHash` checks (§4.2).
3. **Policy.** `PolicyForNetwork("noegesis-techtest-1")` MUST return `TechTestnetEdgePolicy()` together with
   `TechTestnetSunsetPolicyParams()` (both defined in `SPEC-005 §3`). Only the Edge tier exists on this network.
   The PolicyHash v3 golden is in §3.8.1.
4. **Exam substrate.** Proposers MUST use live `-reality-feeds`; there is no corpus fallback. The full exam is
   `1,536 B` and the canary `192 B` (Phase A2 block-embedded payload). Because the minimum Future Reality window
   is only `360 s`, operators SHOULD configure at least two high-frequency sources from
   `miner.DefaultAllowedSources()` (for example `wikipedia`, `github-commits`, `hackernews`). An epoch without
   enough post-cutoff material is stagnant: `0 NOE` minted and bonds refunded. A missing exam requires the certificate in §4.4.1.
5. **Where NOE comes from.** With zero premine, NOE exists only after an epoch mints. A new validator therefore
   cannot stake `>= MinValidatorStakeNoets` before at least one epoch has minted; the bootstrap sunset needs
   `S_handover` of bonded NOE (`SPEC-005 §3`). Operators MAY move minted NOE between addresses; the `<= 1/3`
   concentration check is per address and does not identify operators.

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
- **Reveal Signature Coverage of `ClaimedSteps` (`Wire v11`)**: Starting in Wire `v11`, the miner's `RevealSubmission` signature MUST cover `ClaimedSteps` under domain `"noegesis/v1/reveal-tx"` (§4.5.9) so relays cannot strip or pad `ClaimedSteps` before block inclusion; Wire `v10` keeps its legacy signing layout unchanged.

### 3.4 Permissionless BFT Validator Staking & 50/50 Fee Split (`ledger/tx.go`, `ledger/bft.go`)

- `TxValidatorStake = 0x06` (`Amount >= 100 NOE`) and `TxValidatorUnstake = 0x07` are client-signed ML-DSA-65 transactions submitted via `noegesis-wallet stake|unstake` → `POST /api/tx/submit` (and gossiped via `MsgTx = 0x0F`).
- Fast-layer fees split **50% to block proposer / 50% burned**.
- *Known Phase A/B Gaps*: Equivocation slashing and ≥1-epoch unbonding (`E2`), bootstrap validator sunset (`SPEC-005 §5.2`), and minimum phase wall-clock durations (`E6`) are specified but not yet implemented in `v0.9`.

### 3.5 Consensus Block Header Timestamp Validation & Arrow-of-Time Cutoff (`ledger/block.go`, Phase A3)

Consensus MUST NOT read wall-clock `time.Now()`. Instead, `BlockHeader.TimestampUnix` is validated strictly against the parent block header:
- **Every block `Height >= 1`**: MUST satisfy strict monotonicity (`block.TimestampUnix > parent.TimestampUnix`, rejecting non-monotonic headers with `ErrInvalidTimestamp`). In Wire `v11`, Block #0 carries `Header_0.TimestampUnix = genesis_time_unix` (`> 0` on `testnet`/`mainnet`, `>= 0` on `devnet`; §3.8.2), so Height 1 strictly requires `Header_1.TimestampUnix > genesis_time_unix` (which also guarantees `Header_1.TimestampUnix > 0`). No arbitrary per-block forward-step cap is enforced inside `applyBlock` (the legacy `7,200 s` cap was removed in Wire `v8` once CometBFT PBTS took over freshness enforcement, allowing clusters to recover cleanly after `> 2 h` outages).
- **Arrow-of-Time Exam Cutoff**: For epoch $t$, Layer 1 artifact filtering MUST use `cutoffUnix = Block[H_commit].Header.TimestampUnix` directly from chain state (never `time.Now()` and never `H_exam - 168h`). Every Layer 1 artifact MUST satisfy `PublishedUnix > cutoffUnix`.
- **Minimum Phase Durations (`Phase A9 / E6`)**: To prevent validator cartels from accelerating block timestamps to compress the post-cutoff reality window or rush reveal/challenge phases, `EpochSchedule` enforces consensus minimum elapsed seconds between boundary headers (rejecting premature boundary blocks with `ErrPhaseDurationTooShort`):
  - At `H_commit` (when `H_commit > H_start`): `ts[H_commit] - ts[H_start] >= MinCommitDurationSec` (mainnet default: `172,800 s` = 2 days for 4-day window; testnet default: `2 s`).
  - At `H_exam`: `ts[H_exam] - ts[H_commit] >= MinExamDurationSec` (mainnet default: `43,200 s` = 12 hours for 1-day post-cutoff window; testnet default: `2 s`).
  - At `H_reveal`: `ts[H_reveal] - ts[H_exam] >= MinRevealDurationSec` (mainnet default: `43,200 s` = 12 hours; testnet default: `3 s`).
  - At `H_final`: `ts[H_final] - ts[H_reveal] >= MinChallengeDurationSec` (mainnet default: `43,200 s` = 12 hours; testnet default: `2 s`).
  - Technical testnet (`noegesis-techtest-1`): `720 / 360 / 360 / 360 s`, i.e. `5 s` per block = half of the `10 s` target interval, the same ratio as mainnet (`30 s` floor for a `60 s` target); `MinUnbondingDurationSec = 1,800 s`.
- **Schedule Feasibility (`EpochSchedule.Validate`)**: Consensus requires every phase block count `> 0`, every `Min*DurationSec >= 0`, and when `MinCommitDurationSec > 0`, `CommitBlocks >= 2` (so `H_commit > H_start` has at least one timestamp step).
- **Validator-Side Timeliness — CometBFT PBTS (`p2p/bft_consensus.go`, Wire `v8`)**: Following [CometBFT Proposer-Based Timestamps (PBTS)](https://github.com/cometbft/cometbft/blob/main/spec/consensus/proposer-based-timestamp/README.md), honest validators enforce local clock timeliness strictly **inside the `p2p/` prevote decision** (NEVER inside `ledger.applyBlock`, preserving zero-wall-clock replay determinism) and **ONLY on fresh proposals (`ValidRound == -1`)**:
  $$\text{localNow} - \text{PRECISION} - \text{MSGDELAY} \le \text{proposal.TimestampUnix} \le \text{localNow} + \text{PRECISION}$$
  with defaults `PRECISION = 5 s`, `MSGDELAY = 10 s`. Fresh proposals outside this window receive `MsgPrevote(h, r, nil)`, preventing a Byzantine proposer from pushing timestamps ahead of real time to enter `H_exam` early. Proposals re-proposing a valid Proof-of-Lock (`ValidRound >= 0`) **bypass** PBTS timeliness so a locked block with an older timestamp can always be finalized after a proposer crash or network stall.

### 3.6 Validator Unbonding & Equivocation Slashing (`ledger/tx.go`, `ledger/chain.go`, Phase A8 / E2)

To eliminate zero-risk Byzantine double-signing followed by immediate stake exit (`docs/ARCHITECTURE-DIRECTION.md §6.2 E2`), the Fast Layer enforces a 1-epoch unbonding window and self-verifying equivocation slashing:

- **Unbonding Period — Two Disjoint Non-Convertible Queues (`TxValidatorUnstake = 0x07`, Wire `v11`, R3)**: Unstaking revokes voting power after CometBFT's `H + 2` validator-set pipeline delay (§4.5.1 #4) and places the unstaked amount into one of two strictly separate 1-epoch (`UnlockHeight = blockHeight + Schedule.EpochDuration()`) slashable queues:
  1. **Real NOE Stake Queue (`UnbondingQueue` / `LockedBonds`)**: Unstaking real NOE deducts from `ValidatorStakes[sender]` and appends `UnbondingEntry{Validator, Amount, UnlockHeight}` to `UnbondingQueue`. Funds stay in `LockedBonds[sender]` and remain 100% slashable until `UnlockHeight`; matured entries (`UnlockHeight <= blockHeight`) unlock deterministically into spendable `Balances[sender]` after block transactions execute.
  2. **Non-Spendable Bootstrap Weight Queue (`BootstrapUnbondingQueue`, §3.8.2)**: Unstaking genesis bootstrap weight deducts from `BootstrapValidatorStakes[sender]` and appends `BootstrapUnbondingEntry{Validator, Amount, UnlockHeight}` to `BootstrapUnbondingQueue` (NEVER entering `LockedBonds`). It remains 100% slashable until `UnlockHeight`; matured entries (`UnlockHeight <= blockHeight`) are **permanently destroyed/burned** (`TotalBootstrapBurned += Amount`) and **NEVER unlock into spendable `Balances`**.
  3. **Strict Non-Convertibility & Deduction Order**: Real NOE stake (`ValidatorStakes` / `UnbondingQueue` / `LockedBonds`) and non-spendable bootstrap weight (`BootstrapValidatorStakes` / `BootstrapUnbondingQueue`) MUST NEVER convert into each other. When a validator holds both, `TxValidatorUnstake` deducts from non-spendable `BootstrapValidatorStakes` first (entering `BootstrapUnbondingQueue`) and deducts only any remainder from real NOE `ValidatorStakes` (entering `UnbondingQueue`).
- **Canonical BFT Vote Signing Payload (`ledger/bft.go`)**: Every BFT vote binds the chain's `GenesisHash`, `Height`, `Round`, `VoteType` (`VoteTypePrevote = 1`, `VoteTypeCommit = 2`), and `BlockHash` so votes cannot be replayed across networks, rounds, or vote steps:
  ```text
  bftVoteSignBytes = "noegesis/v0/bft-vote" || 0x00 ||
                     GenesisHash[32] || be64(Height) || be32(Round) || uint8(VoteType) || BlockHash[32]
  ```
- **Crash-Safe Anti-Double-Sign & Proposal-Block WAL (`p2p/bft_sign_state.go`)**: Analogous to CometBFT `priv_validator_state.json` + consensus WAL, validators MUST atomically persist (`temp + fsync + rename + dir fsync`) `(GenesisHash, LastHeight, LastRound, LastStep, LastBlockHash, LockedHeight, LockedRound, LockedBlockHash, LockedBlock, ValidHeight, ValidRound, ValidBlock, ValidPOLPrevotes, SkippedHeight)` to `<DataDir>/priv_validator_state.json` **before** emitting any `MsgPrevote` or `MsgPrecommit` signature or locking on a block, preventing accidental equivocation or lock-body loss across restarts. Validators refuse startup when the WAL is missing unless explicitly initialized via `init-validator-state`.
- **Independent Block Evidence & CometBFT Evidence Pool (`Block.Evidence`, `BlockHeader.EvidenceHash`, `ledger/evidence_pool.go`)**: Following CometBFT, equivocation evidence is **removed from the account-nonce transaction mempool** (`TxEquivocationEvidence` (`0x08`) is deleted). Evidence has **no sender, no nonce, and no fee**—eliminating zero-balance Sybil future-nonce squatting and front-running. Under Tendermint (with POL unlock across rounds), voting for a different `BlockHash` in a higher round after a valid POL is legal; slashable equivocation is signing two conflicting votes at the **same** `(GenesisHash, Height, Round, VoteType)` with distinct `BlockHashA != BlockHashB`.
  - **Full-Field Evidence Commitment (`EvidenceHash v1`, Wire `v11`, S3)**: Every field of `EquivocationEvidence` MUST be serialized in fixed order under domain `"noegesis/v1/equivocation-evidence"` using `DomainHashFields` (each field prefixed by `be32(len(field))`), explicitly including **both `VoteA.ValidatorAddr` and `VoteB.ValidatorAddr`** (closing the Wire `v9`/`v10` omission where mutating `VoteB.ValidatorAddr` preserved `EvidenceHash` while causing `VerifyEquivocationEvidence` to fail):
    ```text
    EquivocationEvidence.Hash() = DomainHashFields("noegesis/v1/equivocation-evidence",
        GenesisHash[32],
        be64(Height),
        be32(Round),
        be32(RoundB),
        uint8(VoteType),
        BlockHashA[32],
        BlockHashB[32],
        OffenderPubKey,
        VoteA.ValidatorAddr[32],
        VoteA.Signature,
        VoteB.ValidatorAddr[32],
        VoteB.Signature)
    ```
    `BlockHeader.EvidenceHash` commits `ComputeMerkleRoot([ev.Hash() for ev in Block.Evidence])` (empty slice → `DomainMerkleEmpty`).
    - **Normative `EquivocationEvidence.Hash()` & `Header.EvidenceHash` Golden Vectors** (independently reproducible via `go run ./spec/testdata/gen_spec003_v11_vectors.go`; inputs: `GenesisHash = 0x01*32`, `Height = 10`, `Round = 2`, `RoundB = 2`, `VoteType = 0x02`, `BlockHashA = 0xaa*32`, `BlockHashB = 0xbb*32`, `OffenderPubKey = 0xcc*4`, `VoteA = {0xdd*32, 0xee*4}`, `VoteB = {0xdd*32, 0xff*4}`):
      - `ev.Hash()` (single evidence leaf digest): `3423723361f636b4135296cfc4d4ae15461287d30763b332328c9b88cf9fd43e`
      - `Header.EvidenceHash` (`ComputeMerkleRoot([ev.Hash()]) = HashMerkleLeaf(ev.Hash())`): `98f0cf0b81d10faf831d3ef0b647697f83ca1b9b1d3ee2256e75ecfd8aca91de`
  - **Validity Decoupled from Current Stake (Wire `v11`, Round-8 P0 #2)**: Following CometBFT, evidence validity depends **exclusively** on `(evidence itself, ValidatorSetAtHeight[Height], age)` and **NEVER** on the offender's current remaining stake (`ErrNothingToSlash` is deleted as an invalidation reason). If an offender's current slashable stake is already `0` (or the offender was already removed), valid evidence MUST still be accepted and executed with `slashed = 0` so a valid block containing valid evidence can never be rejected due to concurrent unstaking/slashing. The only block-level exception is the non-empty committee invariant (§3.8.2 item 4): it is checked once, on the final `SelectActiveValidators` result at the end of `ApplyBlock(H)`, and is never an evidence-validity check.
  - **Historical Validator-Set Retention Window (Wire `v11`, S5)**: Nodes MUST retain historical `ValidatorSetAtHeight[h]` snapshots for at least **`Schedule.EpochDuration()`** heights behind tip (`retentionWindow >= Schedule.EpochDuration()`, covering `MaxEvidenceAgeBlocks = Schedule.EpochDuration() - 1` plus the active height) so every unexpired evidence item can be deterministically verified against the exact committee active at `ev.Height`.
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
    - **Architect Rulings (Wire `v11` Plan item 05b; local node policy only, never affecting block validity, wire encoding or state roots)**:
      1. **Same-Offender Replacement**: Pending entries are keyed by `Offender`. A new entry for an offender that already has a pending entry replaces it if and only if (a) the new entry is locally detected and the existing entry is remote, or (b) both have the same source and the new `Height` is strictly greater. A remote entry never replaces a local entry; with the same source and the same `Height`, the existing entry is kept. Admission rejects evidence for any offender already present in `SlashedEquivocations` at any height (`ErrDuplicateEvidence`).
      2. **Capacity Eviction (`256`)**: The eviction victim is the remote entry with the smallest `Height`, ties broken by the smallest raw 32-byte `Offender`. A new remote entry whose `Height` is less than or equal to the victim's `Height` is rejected rather than evicting, so equal-height entries never churn. A new local entry evicts that remote victim; if the pool holds no remote entry, the local entry is admitted above `256` (bounded by the number of offenders this node itself observed within the evidence window). Local entries are never dropped for capacity.
      3. **Pruning After Each Committed Block**: Remove every entry with `(tip + 1) - Height >= Schedule.EpochDuration()` and every entry whose `Offender` has been executed in a committed block. Evidence that a proposer leaves out of a block because of the §3.8.2 #4 non-empty-committee check stays pending until it expires.
      4. **Persistence Format & Strict Load**: `<DataDir>/evidence_pool.json` is written as temp file → `fsync` → `rename` → directory `fsync`. It carries `schema_version`, every evidence field and the source tag, with bytes and hashes in lowercase hex and entries strictly ascending by `(Height, Offender)`, so one pool always yields identical bytes. Loading MUST require the file to equal the re-encoding of its decoded content byte for byte (rejecting duplicate keys, case-variant keys, non-canonical whitespace and out-of-order entries), then revalidate every entry against the current chain: expired and already-executed entries are dropped and counted; any other failure (parse error, unknown field, unknown `schema_version`, trailing data, bad signature, wrong `GenesisHash`, offender outside the historical committee, future height) refuses the load without modifying or clearing the file. Rules 1 and 2 also apply during load.
      5. **Re-Gossip Cadence**: Every `EvidenceRegossipIntervalBlocks = 10` committed heights (height-triggered, never at height `0`, no background timer), all pending entries are re-broadcast over `MsgEvidence`. A node that has begun shutdown sends nothing.
      6. **Dry-Run Isolation**: Candidate-block dry runs operate on a deep copy of the pool; they never mutate the live pool and never write to disk.
- **Slash Split, Permanent Tombstone & State Commitment (Wire `v11`)**:
  - **Real NOE stake (`ValidatorStakes` + NOE `UnbondingQueue`)**: 100% of `noeSlashable = activeNOEStake + pendingNOEUnbonding` (which may be `0`) is slashed: **90% permanently burned**, **10% (`EquivocationProposerBps = 1000`) awarded to the block proposer** who includes the evidence (if `proposer == offender`, 100% is burned).
  - **Non-spendable genesis bootstrap weight (`BootstrapValidatorStakes` + `BootstrapUnbondingQueue`, §3.8.2)**: 100% of `bootstrapSlashable` is **permanently destroyed/burned** (`TotalBootstrapBurned += bootstrapSlashable`) with **0% liquid NOE proposer bounty** (slashing non-spendable bootstrap weight MUST NEVER mint liquid NOE).
  - **Permanent Tombstone (`TombstonedValidators`)**: Upon executing valid equivocation evidence, `Offender` is permanently recorded in `TombstonedValidators` (committed in `BlockHeader.StateRoot`). A tombstoned validator MUST be permanently barred from re-staking (`TxValidatorStake` returns `ErrValidatorTombstoned`), while any subsequent valid evidence for that offender at another height within the slashing window still executes cleanly (slashing any remaining slashable stake/weight, including `0`) without invalidating the block.
  - `GenesisDocHash`, `PolicyHash`, `InitialBootstrapWeight`, `BootstrapInitialStakes`, `BootstrapValidatorStakes`, `BootstrapUnbondingQueue`, `TotalBootstrapBurned`, `BootstrapSunsetCompleted`, `BootstrapSunsetEpoch`, `BootstrapDecayStep`, `ValidatorStakes`, `UnbondingQueue`, `SlashedEquivocations`, `TombstonedValidators`, `ValidatorSigningInfo`, `FreeSlotBanUntilEpoch`, and the active/next `ValidatorSet`s (including `ProposerPriority`) are all committed deterministically inside `BlockHeader.StateRoot` (`StateRoot_v1`, §3.8.3).
- **Architect Rulings for Bonding Execution (Wire `v11` Plan item 09)**:
  1. **Stake Minimum Counts Real NOE Only**: After `TxValidatorStake`, `ValidatorStakes[v] >= MinValidatorStakeNoets` MUST hold; bootstrap weight is not counted, matching the `SPEC-005 §5.2` eligibility rule.
  2. **Unstake Remainder Counts `ActivePower`**: After `TxValidatorUnstake`, `ActivePower(v) = BootstrapValidatorStakes[v] + ValidatorStakes[v]` MUST be `0` or `>= MinValidatorStakeNoets`. A full exit is always allowed.
  3. **Split Unstake**: One unstake that spans both kinds of weight creates two entries, one in each queue, with the same `UnlockHeight = blockHeight + Schedule.EpochDuration()`.
  4. **Proposer Bounty Rounding**: `bounty = floor(noeSlashable × EquivocationProposerBps / 10000)`; the remainder is burned.
  5. **Tombstone Check First**: `TxValidatorStake` from a tombstoned validator returns `ErrValidatorTombstoned` before any balance check.
  6. **In-Block Order Evidence → Transactions → Maturity** (derived from §3.8.2 #3): An entry with `UnlockHeight == H` is still slashed by evidence included in block `H`. The worst-case timeline (unstake in block `u`, equivocate in block `u + 1`, evidence included in block `u + EpochDuration`) therefore remains slashable; the reverse order would let a validator escape in the last block.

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

1. **Canonical Policy Commitment (`PolicyHash` v3, Wire `v11`, R9)**: `protocol.NichePolicy.PolicyHash()` serializes under domain `"noegesis/v1/niche-policy"` in exact fixed big-endian order:
   - Version prefix `be32(PolicyVersion=3)` (replacing `PolicyVersion=2` from Wire `v10`);
   - All existing v2 policy fields in identical order: `evalvm.TierLimits` (`be32(TierID) || lenBytes(Tier.Name) || be64(MaxMemoryBytes) || be64(MaxGasPerToken) || be32(MaxProgramOps)`), `be64(WeightBps)`, `be64(AlphaDenom)`, `be64(LambdaQ48)`, `be64(RMinQ16)`, `be64(RUnitQ16)`, `be64(SignificanceBatchBytes)` (`[1, 16 MiB]`), `be64(SignificanceMinBatches)` (`[1, 1_000_000]`), `be64(SignificanceZ)`, `be64(CanarySpamMarginMicroNats)`, `be64(MinBondNoets)`, `be64(ChallengeBondNoets)`, `be64(NonRevealPenaltyBps)`, `be64(SlashBurnBps)`, `be64(MaxFreeEntrySlots)` (`[0, 1024]`), `be64(FreeSlotFraudCooldownEpochs)`, `be64(GenesisBootstrapThresholdNoets)`, `uint8(PostGenesisFreeDifficultyStep)`, `uint8(BootstrapDifficultyBits)` (`>= 1` and `BootstrapDifficultyBits + PostGenesisFreeDifficultyStep + MaxFreeEntrySlots <= 255`), all 8 `PhaseDurations` (`EpochSchedule`) `be64` fields, and `ExamParamSetHash[32]` (`ExamOracleParams.ParamSetHash()`);
   - **Appended R9 Bootstrap Sunset & Signing-Window Fields (`+36` bytes immediately after `ExamParamSetHash[32]`)**:
     ```text
     be64(SunsetMinEpoch)           // K_sunset >= 1 (mainnet/testnet default: 26)
     be64(SunsetHandoverStakeNoets) // S_handover >= SunsetMinValidators * MinValidatorStakeNoets, <= MaxTotalVotingPower (mainnet default: 10_000_000_000_000 = 100,000 NOE; testnet default: 100_000_000_000 = 1,000 NOE)
     be32(SunsetMinValidators)      // N_min >= 4 (hard floor guaranteeing f >= 1; default: 4)
     be32(SunsetDecayEpochs)        // D in [1, 1024] (mainnet default: 13; testnet default: 4)
     be64(SignedBlocksWindow)       // Cosmos-style liveness window in blocks, 1 <= W <= min(MaxSignedBlocksWindow = 100_000, Schedule.EpochDuration()) (mainnet default: 1000 <= 10080; testnet default: 10 <= 10)
     be32(MinSignedPerWindowBps)    // Minimum signed ratio in [1, 10000] bps (default: 5000 = 50%, Cosmos x/slashing default; gates online qualification ONLY, NEVER exempts <= 1/3 concentration checks)
     ```
   - `NichePolicy.Validate()` cross-validates `ExamOracleParams` against `PhaseDurations` and bootstrap fields (`DataWindowBlocks + BeaconRevealBlocks == FutureDelayBlocks`, `ExamOracleParams.GenesisBootstrapThresholdNoets == GenesisBootstrapThresholdNoets`, `ExamParamSetHash == ExamOracleParams.ParamSetHash()`), and validates all 6 R9 sunset/signing-window bounds above — including **`1 <= SignedBlocksWindow <= min(MaxSignedBlocksWindow = 100_000, PhaseDurations.EpochDuration())`** (ensuring offline validators fall out of the signing window within at most one epoch, capping each validator's `WindowBitmap` at `<= 12,500 B`, and guaranteeing `SignedBlocksWindow * 10_000` never overflows `uint64`).
   - Runtime execution (`ComputeEpochReward`, `EpochEngine.RequiredFreeEntryDifficulty`, `EpochEngine.SubmitBootstrapCommitment`, `Chain.ApplyBlock`, and bootstrap sunset evaluation) reads every parameter exclusively from the Genesis-committed `NichePolicy` (with zero `LambdaQ48 == 0` fallback).
   - `NewChainWithCommittee` requires `policy.PhaseDurations == schedule.ToPhaseDurations()` (no silent overwrite), and `Chain.ComputeStateRoot()` commits `PolicyHash` into Block #0's `StateRoot` (and every subsequent block).
   - **Normative PolicyHash Golden Vectors**:
     - Legacy Wire `v10` (`PolicyVersion=2`, locked by `TestPolicyHashDeterministicAndFieldSensitive`):
       - `DefaultEdgePolicy().PolicyHash()`: `b505c68cd288eb7fef6ef8f4f574c25689c490563ea08e29077a2b9ca7c4dfee`
       - `InterimDevnetDesktopPolicy().PolicyHash()`: `8601ad72ee818c5bd60141cef05b179d70b541ae729173feab677aa5bde9b965`
     - Wire `v11` (`PolicyVersion=3` with R9 / Round-14 B-1 / Round-15 `W <= EpochDuration` defaults, reproducible via `go run ./spec/testdata/gen_spec003_v11_vectors.go`):
       - `DefaultEdgePolicy` v3 (`K_sunset=26, S_handover=10_000_000_000_000, N_min=4, D=13, SignedBlocksWindow=1000, MinSignedPerWindowBps=5000`): `a9df811dadb5c1537eec6c6e17715aaf2a264a247bcf12169fca03da44cc36dc`
       - `InterimDevnetDesktopPolicy` v3 (`K_sunset=26, S_handover=100_000_000_000, N_min=4, D=4, SignedBlocksWindow=10, MinSignedPerWindowBps=5000`): `29d0613689dc686877a08bfe546dda296afedfa9009f503027430b994c69cd58`
       - `TechTestnetEdgePolicy` v3 (`noegesis-techtest-1`, `SPEC-005 §3`; `K_sunset=24, S_handover=100_000_000_000, N_min=4, D=12, SignedBlocksWindow=180, MinSignedPerWindowBps=5000`; its `ExamParamSetHash = 09db5b6a97136e042a195eaa7b35adf135561e6941eb0e62948a91c60da8e275`): `662359961253eea214f30c53cacd078efaf96d186cbf81071a2998cd2d294e64`. Independently recomputed from the serialization text in §3.7.2 and above by a reference outside the Go code (the same reference reproduces the `DefaultEdgePolicy` v3 and `DefaultExamOracleParams` goldens).
2. **Canonical Genesis Spec, Full `GenesisDocHash` Commitment, Cosmos `gentx` Self-Signed Committee & Non-Spendable Bootstrap Weight (`genesis.json`, Wire `v11`, Round-8 P0 #2 / Round-12 R3, R3b, R5 / Round-13 R9, R10)**:
   - Wire `v11` requires a **fresh genesis** (chain data from Wire `v <= 10` is NOT replayed across the `v11` cutover, and legacy uncommitted `genesis_unix` is replaced by consensus-committed `genesis_time_unix`).
   - **Single Source of Truth (R10)**: Duplicate parameters already committed inside `policy_hash` (`epoch_duration_blocks`, `free_slots_per_epoch`) are **deleted** from `genesis.json` (and rejected by `DisallowUnknownFields`) so `policy_hash` is the sole authoritative source for all epoch/slot/policy parameters.
   - `GenesisFileSpec` carries two strictly ordered sections:
     - **Pre-Hash Consensus Document (`GenesisDocV11`, 11 fields in exact canonical order)**: `spec_version` (`"noegesis-genesis/v11"`), `network` (`"mainnet"` | `"testnet"` | `"devnet"`), `network_id` (Cosmos chain-id strict ASCII charset `^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$`), `external_anchor`, `genesis_time_unix` (`int64`, `> 0` on `testnet`/`mainnet`, `>= 0` on `devnet`, `<= 2^53 - 1`, committed into `Header_0.TimestampUnix` and `GenesisDocHash`; Height 1 requires `Header_1.TimestampUnix > Header_0.TimestampUnix`), `zero_premine` (`bool`, MUST be `true` on `testnet`/`mainnet`), `baseline_arch_hash`, `baseline_weight_root`, `policy_hash` (`PolicyHash` v3), `genesis_committee: []GenesisValidatorTx` (strictly ascending by raw 32-byte `address`), and `genesis_committee_hash` (`ValidatorSet.Hash()`).
     - **Derived Consensus Commitments (3 fields appended in exact canonical order)**:
       1. `genesis_doc_hash`: **`GenesisDocHash = DomainHash("noegesis/v1/genesis-doc", CanonicalJSON(GenesisDocV11))`**, committing **every single byte** of all 11 genesis consensus fields above (Cosmos-style full genesis-document commitment so mutating `network`, `spec_version`, `zero_premine`, or any other field changes `GenesisDocHash`, `Header_0.StateRoot`, and `genesis_hash`);
       2. `genesis_state_root`: `Header_0.StateRoot` computed strictly by the **single unified `StateRoot_v1` rule** (§3.8.3), which commits `GenesisDocHash` directly;
       3. `genesis_hash`: `Block_0.Hash() = DomainHash("noegesis/v0/block-header", Header_0.Encode())`.
   - **Mandatory Local Policy-Hash Match at Startup & `verify-genesis`**: Because `epoch_duration_blocks` and `free_slots_per_epoch` are removed from `genesis.json`, `policy_hash` is the sole defense against consensus parameter drift. Both `noegesis-node verify-genesis` and node startup (`LoadGenesisFile` / `NewDevnetNodeWithConfig`) MUST compute the local PolicyHash v3 (§3.8.1, over the local `NichePolicy` and its bootstrap sunset parameters; in Go `protocol.PolicyHashV3(local, sunset)`, never the v10 v2 digest) for the active network/policy and assert **`PolicyHashV3(local, sunset) == genesis.policy_hash`**, refusing startup immediately (`ErrGenesisFileMismatch`) on any mismatch.
   - **Self-Signed Genesis Validator Transactions (`gentx` Proof of Possession & Consent)**: Each genesis committee entry `v` in `genesis_committee` carries `{address, pubkey_hex, voting_power, gentx_sig_hex}` (with `voting_power` encoded as a canonical base-10 decimal string, see uniform `uint64` string rule below) and MUST satisfy ALL of:
     1. `len(pubkey) == MLDSA65PubKeySize` (1,952 bytes) and **`address == AddressFromPublicKey(pubkey)`** (strictly derived from `pubkey_hex`; any mismatch is invalid). The `address` string MUST be byte-identical to the canonical lowercase bech32m encoding of that derived address; uppercase, mixed-case or whitespace-padded forms are invalid even though they decode to the same 32 bytes (Architect Ruling, Plan item 08);
     2. `genesis_committee` entries are ordered **strictly ascending by raw 32-byte `address`** (`v[i-1].Address < v[i].Address` — zero duplicates and zero out-of-order entries);
     3. `voting_power >= MinValidatorStakeNoets` and cumulative **`sum(v.voting_power) <= min(MaxBootstrapVotingPower, S_handover)`** (independent cap + handover-relative bound, see R3b below);
     4. `gentx_sig_hex` is a valid **FIPS 204 ML-DSA-65** signature (3,309 bytes) by `v`'s private key under context `"noegesis/v1/sig/genesis-gentx"` over:
        ```text
        GentxDigest = DomainHashFields("noegesis/v1/genesis-gentx",
            UTF8(NetworkID),
            UTF8(ExternalAnchor),
            be64(uint64(GenesisTimeUnix)),
            PolicyHash[32],
            Address[32],
            PubKey,
            be64(VotingPower))
        ```
     5. **Fail-Closed Whole-Genesis Validity**: If **any** `gentx` entry in `genesis_committee` fails ANY check above, the **entire genesis is invalid** (implementations MUST reject startup and NEVER skip invalid entries).
     6. **Launch Liveness Prerequisite**: A valid `gentx` proves cryptographic key possession and validator consent **at genesis signing time only** — it does **not** guarantee that validators are online at launch. Producing Block #1 requires **`> 2/3` of total genesis voting power to be online and connected** at or after `genesis_time_unix`.
   - **Non-Spendable Bootstrap Weight, Independent `MaxBootstrapVotingPower` & Single Stake-Derived BFT Mode (Architect Rulings R3, R3b & R9, Whitepaper Q10)**:
     - Static vs. dynamic dual BFT modes (`EnableDynamicStakedBFT` vs static `EnableBFT`) and permanent merging of `bootstrapValidators` into `effectiveValidators` are **removed in Wire `v11`**.
     - To preserve strict **Zero Premine** (`TotalGenesis = 0 NOE` on `testnet` and `mainnet`, unified with §3.1 and Whitepaper Q10 *"Non-Spendable Bootstrap Weight"*), genesis validator `VotingPower` is **NOT liquid NOE and is NEVER added to `TotalGenesis`, `Balances`, or `LockedBonds`**:
       1. **Independent Bootstrap Weight Cap & Handover Bound (`MaxBootstrapVotingPower`, R3b)**: Initial cumulative bootstrap weight MUST satisfy:
          ```text
          MinValidatorStakeNoets <= InitialBootstrapWeight = sum(v.voting_power) <= min(MaxBootstrapVotingPower, S_handover)
          MaxBootstrapVotingPower = 10_000_000_000_000   // 100,000 NOE-equivalent (< 0.48% of MaxSupply)
          ```
          Both `BuildFairLaunchGenesisWithCommittee` / `VerifyGenesisFile` and `NewChainWithCommittee` MUST enforce `InitialBootstrapWeight <= min(MaxBootstrapVotingPower, policy.SunsetHandoverStakeNoets)` (rejecting any genesis where initial bootstrap power exceeds either the absolute `MaxBootstrapVotingPower` cap or the policy's `S_handover` threshold — e.g., `<= 100,000 NOE` on mainnet, `<= 1,000 NOE` on testnet). `MaxBootstrapVotingPower` is strictly separate from CometBFT's `MaxTotalVotingPower` overflow guard and bounds the initial non-spendable bootstrap committee weight relative to `S_handover`, `N_min >= 4`, the `<= 1/3` bonded-NOE concentration bound, the signed-blocks liveness window, and the `D`-epoch linear decay schedule (`SPEC-005 §5.2`).
       2. Each valid `gentx` initializes dedicated **non-spendable bootstrap weight** ledger state at Block #0: `BootstrapInitialStakes[v.Address] = v.VotingPower`, `BootstrapValidatorStakes[v.Address] = v.VotingPower`, `InitialBootstrapWeight = sum(v.VotingPower)`, `BootstrapDecayStep = 0`, while `TotalGenesis = 0`, `Balances[v.Address] = 0`, and `LockedBonds[v.Address] = 0`.
       3. A validator's candidate voting power at every height (`H >= 0`) is `ActivePower(v) = BootstrapValidatorStakes[v] + ValidatorStakes[v]` (where `ValidatorStakes[v]` is bonded real NOE staked via `TxValidatorStake`). Following Cosmos `MaxValidators`, `TxValidatorStake` is **NEVER rejected** for active-set capacity; at the end of `ApplyBlock(H)` (after Step 1 signing-window update, evidence, transactions, epoch settlement, matured unbondings, and — at `H_final` — bootstrap sunset decay), `SelectActiveValidators` filters all addresses NOT in `TombstonedValidators` with `ActivePower(v) > 0`, sorts them strictly by **`ActivePower(v)` descending, then raw 32-byte `Address` ascending**, and selects the **top `MaxActiveValidators = 256`** entries into `V_{H+2}` (§4.5.8). Any bonded address ranked `> 256` retains its stake in `BootstrapValidatorStakes`/`ValidatorStakes`, is omitted from `V_{H+2}` with zero voting power, and — if its rank later rises back into the top `256` — is subject to the existing `SPEC-005 §5.2` exit/re-entry signing-window reset rule.
       4. Genesis validators are ordinary BFT validators with respect to slashing, tombstoning, unstaking, top-256 selection, gradual bootstrap sunset (`SPEC-005 §5.2`), and `H + 2` committee updates:
          - **Slashing**: on valid equivocation evidence, 100% of `BootstrapValidatorStakes[v]` (and any pending `BootstrapUnbondingQueue` entries for `v`) is **permanently destroyed/burned** (`TotalBootstrapBurned += slashedBootstrap`) with **0% liquid NOE minted** (only real NOE `ValidatorStakes` pays the 10% proposer bounty / 90% NOE burn, §3.6), and `v` is permanently recorded in `TombstonedValidators`.
          - **Unstaking (`TxValidatorUnstake`, §3.6)**: unstaking bootstrap weight moves it into `BootstrapUnbondingQueue` (slashable for 1 epoch, NEVER entering `LockedBonds`); upon maturity at `UnlockHeight`, unstaked bootstrap weight is **permanently burned/destroyed** (`TotalBootstrapBurned += amount`) and **NEVER becomes spendable `Balances[v]`**. When a validator holds both bootstrap weight and real NOE stake, `TxValidatorUnstake` deducts from non-spendable `BootstrapValidatorStakes` first; only real NOE stake (`ValidatorStakes` → `UnbondingQueue` / `LockedBonds`) unlocks into liquid `Balances[v]`.
          - **Safe Gradual Bootstrap Sunset (`SPEC-005 §5.2`, R9 & Round-14/15/16)**: Updating `ValidatorSigningInfo` from header-committed **`B_H.LastCommit`** (`Header.LastCommitHash`, NEVER from uncommitted `Block.QC.Votes`; `nil` precommits count as absent) is **STEP 1 of `ApplyBlock(B_H)`** (`H >= 2`, corresponding to Cosmos `BeginBlock`), strictly BEFORE evidence, transactions, and `H_final` sunset evaluation. At every `H_final` while `BootstrapSunsetCompleted == false`, let `step_next = BootstrapDecayStep + 1`, `b_next(v)` be each bootstrap validator's post-step remaining weight, and `SelectedSet_next` be the **exact top-`256` set** selected by `SelectActiveValidators(b_next, ValidatorStakes, TombstonedValidators)` (matching `V_{H_final + 2}` if `step_next` advances). All §5.2 metrics count **ONLY validators in `SelectedSet_next`**: `AllBondedNOE = {v in SelectedSet_next : ValidatorStakes[v] > 0}`, `TotalBondedNOEStake = sum(ValidatorStakes[v] for v in AllBondedNOE)`, `QualifyingSet = {v in AllBondedNOE : ValidatorStakes[v] >= MinValidatorStakeNoets && WindowQualified(v)}` (default `5000` bps = 50%, `W <= Schedule.EpochDuration()`), `Q_online = sum(ValidatorStakes[v] for v in QualifyingSet)`, `B_next = sum_{v in SelectedSet_next, b_next(v) > 0}(b_next(v))`, and **`B_next_online`** = `sum_{v in SelectedSet_next, b_next(v) > 0, WindowQualified(v)}(b_next(v))`. Consensus advances `BootstrapDecayStep` by `1` (out of `D`) iff ALL conditions hold simultaneously: (1) `epoch >= K_sunset`, (2) `Q_online >= S_handover`, (3) `len(QualifyingSet) >= N_min` (`>= 4`), (4) **`3 * ValidatorStakes[v] <= TotalBondedNOEStake` for EVERY `v in AllBondedNOE`** (signing window NEVER exempts concentration checks), and (5) **mid-decay liveness-margin guard**: **`3 * (B_next_online + Q_online) > 2 * (B_next + TotalBondedNOEStake)`**. If ANY condition fails, decay **pauses** without burning and resumes at a later `H_final` once all conditions are restored. At `step == D`, `BootstrapSunsetCompleted = true` and `BootstrapSunsetEpoch = epoch`.
          - **Non-Empty Committee Invariant (single whole-block check)**: `ApplyBlock(H)` MUST fail with `ErrEmptyValidatorSet` if and only if `SelectActiveValidators` at the end of `ApplyBlock(H)` returns an empty set, whichever step caused it (`Block.Evidence` slashing, `TxValidatorUnstake`, or bootstrap sunset decay). Matured unbonding cannot cause it: `ActivePower` excludes both unbonding queues, so maturity only moves queued amounts to balances or burns them and never changes any `ActivePower`. This is a block-validity rule only: `EquivocationEvidence` validity (§3.6 checks 1–7) and per-transaction validity never consult it, so evidence pool admission and `MsgEvidence` gossip are unaffected, and the evidence itself remains valid. Block assembly MUST run the same check on the candidate block and omit the evidence or transactions that would trigger it; such evidence stays in the evidence pool until it expires. Rationale: the set can only become empty when every remaining candidate with `ActivePower > 0` is tombstoned or exits in the same block, which means the BFT assumption of fewer than one-third Byzantine voting power has already failed. Committing an empty `V_{H+2}` would break `NextValidatorsHash`, light-client verification and weak-subjectivity checkpoints (§4.5.1 #4, §5.3), so the block is rejected instead; networks MUST treat this situation as a stop condition and restart from a new genesis (`docs/TECH-TESTNET-PLAN.md` §6).
       5. **Separate Conservation Invariants**:
          - **NOE Supply Conservation**: `sum(Balances) + sum(LockedBonds) + TotalBurned == TotalGenesis + TotalMinted` (with `TotalGenesis == 0` on `testnet`/`mainnet`, `<= MaxSupplyNoets`);
          - **Bootstrap Weight Conservation**: `sum(BootstrapValidatorStakes) + sum(BootstrapUnbondingQueue) + TotalBootstrapBurned == InitialBootstrapWeight <= MaxBootstrapVotingPower` (monotonically non-increasing active weight, strictly non-convertible to NOE).
     - **Combined Voting Power Overflow Guard (`MaxTotalVotingPower`, CometBFT overflow guard, Round-8 P1 #5 & Round-16)**: At genesis and at runtime, the caller of `NewValidatorSet` MUST check the full candidate set before truncation. `NewValidatorSet` can check only the supplied members. The caller and `TxValidatorStake` (on the proposed post-stake state) MUST each enforce `sum(ActivePower(v)) <= MaxTotalVotingPower = 1_152_921_504_606_846_975` (`math.MaxInt64 / 8`) summed across **ALL non-tombstoned bonded addresses** (including unselected addresses ranked `> 256`), guaranteeing zero `uint64` overflow in total-stake sums, `QuorumPower = (2 * TotalPower) / 3 + 1`, and zero `int64` overflow in `ProposerPriority` arithmetic.
     - **Architect Rulings for Active Committee Selection (Wire `v11` Plan item 10)**:
       1. The overflow guard above returns `ErrTotalVotingPowerExceeded` (defined in `ledger`). Both `SelectActiveValidators` and `TxValidatorStake` sum `ActivePower` over every non-tombstoned candidate before truncation; a sum exactly equal to `MaxTotalVotingPower` is accepted. `TxValidatorStake` recomputes the sum in one pass over the proposed post-stake state; no cached total is kept, because a cached total would be extra state that has to enter `StateRoot_v1`.
       2. A selected candidate whose `ValidatorPubKeys` entry is missing, or whose `AddressFromPublicKey(pubKey)` differs from its address, makes selection fail. The candidate is never skipped, since skipping would silently shrink the committee. To keep that state unreachable, `TxValidatorStake` rejects an empty public key or one that does not match the sender with `ErrInvalidTxPayload`. Transaction signature verification already guarantees this on the normal path; the stake-time check is defensive.
       3. At genesis, `Validators` (`V_1`) and `NextValidators` (`V_2`) are both `V_0` with every `ProposerPriority = 0`, matching the Block #0 `StateRoot_v1` layout (§3.8.3). This differs from CometBFT, which increments `NextValidators` once at genesis.
       4. After `ApplyBlock(H)` succeeds: record `V_H` (the previous `Validators`) in the retained history, prune retained sets at heights `<= H - EpochDuration` (when `H >= EpochDuration`), promote `Validators = V_{H+1}` (the previous `NextValidators`), and set `NextValidators = V_{H+2} = Selected.WithPrioritiesFrom(V_{H+1}).CopyIncrementProposerPriority(1)`. This equals the Wire `v10` transition and CometBFT `updateState`. Retained members keep their `ProposerPriority`; a newly joining member, including an address that left the top `256` and later re-enters, starts at `-floor(9 * TotalPowerBeforeRemovals / 8)` before rescaling and centering. The governing set is available for height `Tip + 1` and for every height in `(Tip - EpochDuration, Tip]`, and for no other height (including `0` and `Tip + 2`).
       5. Block assembly (local policy, never affecting block validity): try candidate evidence in the given order, then candidate transactions in the given order. Accept each candidate only if the whole block built from it and every previously accepted item passes block execution. Evidence rejected solely because it would empty the committee (`ErrEmptyValidatorSet`) is returned to the caller and stays in the evidence pool until it expires; any other rejected evidence or transaction is dropped. The byte budget and per-block item limits belong to Plan item 16.
   - **Mandatory Committee Bounds (`1 <= len(genesis_committee) <= MaxActiveValidators`) on Public Networks & Removal of Publicly-Derivable Proposer Key**: For `testnet` and `mainnet` (`zero_premine == true` public networks), `BuildFairLaunchGenesisWithCommittee` and `VerifyGenesisFile` MUST require **`1 <= len(genesis_committee) <= MaxActiveValidators` (`256`)** valid `gentx` entries (rejecting empty committees with `ErrEmptyValidatorSet`, and rejecting `len(genesis_committee) > 256` on **all** networks — including `devnet` — with **`ErrCommitteeTooLarge`**). Non-BFT single-proposer mode is restricted strictly to `devnet`. The legacy publicly-derivable proposer key (`deriveFairLaunchProposer`) is **removed** in Wire `v11`: Block #0 is canonically constructed with deterministic `Header_0` (`TimestampUnix = genesis_time_unix`, `ValidatorsHash = V_0.Hash()`, `NextValidatorsHash = V_0.Hash()`, `Proposer = zero`, empty `ProposerSig`), committing all genesis parameters via `GenesisDocHash` inside Block #0's unified `StateRoot_v1` / `GenesisHash`.
   - **Structured `ExternalAnchor` Format & Unicode Control/Bidi Rejection**: On `testnet` and `mainnet`, `external_anchor` MUST match the structured format:
     ```text
     btc:<height>:<64-lowercase-hex> | <headline>
     ```
     where `<height>` is a canonical base-10 `uint64 >= 1` (no leading zeros), `<64-lowercase-hex>` matches `^[0-9a-f]{64}$`, and `<headline>` (`1..200` valid UTF-8 bytes) MUST reject ALL runes belonging to Unicode General Categories **`Cc`** (Control — covering ASCII `U+0000..U+001F`, `U+007F` DEL, AND C1 controls `U+0080..U+009F`), **`Zl`** (Line Separator, `U+2028`), **`Zp`** (Paragraph Separator, `U+2029`), or Unicode property **`Bidi_Control`** (`U+061C`, `U+200E`, `U+200F`, `U+202A..U+202E`, `U+2066..U+2069`). `devnet` allows either this structured format or an explicit `devnet:` anchor (still rejecting all `Cc`, `Zl`, `Zp`, and `Bidi_Control` runes). `ExternalAnchor` is committed directly into `GenesisDocHash` and `GenesisHash` (`Header_0`).
   - **Strict Canonical `genesis.json` Encoding, Go-Version-Independent `CanonicalJSON`, Lowercase Hex, Uniform `uint64` String Rule & Byte-Exact Verification (R5, R10 & Round-14)**: `LoadGenesisFile` and `VerifyGenesisFile` MUST reject: leading UTF-8 BOM (`0xEF 0xBB 0xBF`), duplicate JSON keys (including case-variant duplicates), case-variant or Unicode-folded field names (e.g., `GENESIS_HASH`, `PUBKEY_HEX`, `networK`), unknown fields at any nesting level (including removed duplicate fields `epoch_duration_blocks` and `free_slots_per_epoch`), trailing tokens/objects/garbage after the root object, and non-object top-level JSON values.
     - **Pinned Field Formats & Universal Forbidden-Rune Rule**:
       1. **`network_id` Charset (Cosmos Chain-ID Rule)**: `network_id` MUST match `^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$` (`1..48` ASCII characters).
       2. **Strict Lowercase Hexadecimal**: ALL 32-byte hash fields (`baseline_arch_hash`, `baseline_weight_root`, `policy_hash`, `genesis_committee_hash`, `genesis_doc_hash`, `genesis_state_root`, `genesis_hash`) MUST match `^[0-9a-f]{64}$`; `pubkey_hex` MUST match `^[0-9a-f]{3904}$` (`1,952` bytes); `gentx_sig_hex` MUST match `^[0-9a-f]{6618}$` (`3,309` bytes). Uppercase hex characters (`A`–`F`) MUST be rejected.
       3. **Universal Forbidden Runes Across ALL String Fields**: Every string field in `GenesisDocV11` and `GenesisFileSpec` MUST be valid UTF-8 and MUST reject ALL runes belonging to Unicode General Categories `Cc` (`U+0000..U+001F` including `\b`/`\f`/`\n`/`\r`/`\t`, `U+007F`, and `U+0080..U+009F`), `Zl` (`U+2028`), `Zp` (`U+2029`), or Unicode property `Bidi_Control` (`U+061C`, `U+200E`, `U+200F`, `U+202A..U+202E`, `U+2066..U+2069`). Because every ASCII control character (`< 0x20`) and `U+2028`/`U+2029` is rejected outright by field validation, Go `<1.22` vs. `>=1.22` short-escape differences (`\u0008` vs. `\b`) and `\u2028` escaping differences can never arise on any valid genesis document.
     - **Language- & Go-Version-Independent `CanonicalJSON(v)` Specification**:
       1. **Layout**: Both `CanonicalJSON(GenesisDocV11)` (the exact byte input to `GenesisDocHash`) and the on-disk `genesis.json` (`CanonicalJSON(GenesisFileSpec)`) are UTF-8 JSON objects serialized with **exact struct field order**, **2-space indentation (`"  "` per nesting level)**, single ASCII space after `:` (`"key": value`), `\n` (`0x0A`) line separators, and **exactly one trailing `\n` (`0x0A`)** after the closing `}` (matching Go `encoding/json.MarshalIndent(v, "", "  ")` + `"\n"`).
       2. **Exact Char-by-Char String Escaping Table** (applied to every validated string field, containing zero `Cc`/`Zl`/`Zp`/`Bidi_Control` runes):
          - `"` (`U+0022`) → `\"`
          - `\` (`U+005C`) → `\\`
          - `<` (`U+003C`) → `\u003c`
          - `>` (`U+003E`) → `\u003e`
          - `&` (`U+0026`) → `\u0026`
          - All other printable ASCII (`U+0020..U+007E`, including `/` without `\/` escaping) and all other allowed non-ASCII UTF-8 scalars (`>= U+00A0`, e.g., `— 创世`) → emitted **verbatim as raw UTF-8 bytes** (NEVER `\uXXXX`-escaped).
       3. **Uniform `uint64` String Encoding Rule**: ALL `uint64` fields in canonical `genesis.json` — specifically **`voting_power`** (`json:"voting_power,string"`) — MUST be encoded as canonical base-10 decimal strings (no leading `+`, no leading zeros except `"0"`, e.g. `"10000000000"`) for uniform cross-language `uint64` interoperability without JSON/IEEE-754 numeric ambiguity. Signed bounded `int64` timestamps (`genesis_time_unix`, validated `0 <= genesis_time_unix <= 2^53 - 1`) are encoded as JSON integers; **no JSON numeric literal `> 2^53 - 1` is permitted anywhere in canonical `genesis.json`**.
     - Implementations MUST verify raw JSON tokens for zero duplicate/unknown/case-variant keys, verify **byte-for-byte equality** between the input file and `CanonicalJSON(GenesisFileSpec)`, validate `spec_version`, `network`, `network_id`, `zero_premine`, `genesis_time_unix`, `external_anchor`, strict lowercase hex on all hash/key/sig fields, local `PolicyHashV3(local, sunset) == genesis.policy_hash`, **`len(genesis_committee) <= MaxActiveValidators` (`256`, rejecting with `ErrCommitteeTooLarge`, and `>= 1` on `testnet`/`mainnet` rejecting with `ErrEmptyValidatorSet`)**, `InitialBootstrapWeight <= min(MaxBootstrapVotingPower, S_handover)`, verify every `gentx` ML-DSA-65 signature and `address == AddressFromPublicKey(pubkey)`, and recompute `genesis_committee_hash`, `genesis_doc_hash`, `genesis_state_root` (via the single unified `StateRoot_v1` rule below), and `genesis_hash`.
     - **Verification Order, Size Cap & `devnet` Empty Committee (Architect Rulings, Wire `v11` Plan item 08)**:
       1. Reject input larger than `MaxGenesisFileBytesV11 = 4 MiB` before parsing (a 256-validator file is about 2.8 MB).
       2. Run every cheap check (token scan, byte-exact comparison, field formats, committee size bound, policy hash, entry format and ordering, shared bootstrap-weight bounds) before any ML-DSA-65 `gentx` verification, so an oversized committee never triggers signature work. The token scan and the byte-exact comparison report distinguishable errors.
       3. On `devnet` with an empty `genesis_committee` (single-proposer mode), the bootstrap-weight lower bound is not applied and `genesis_committee_hash` is 32 zero bytes (64 `0` hex characters). A non-empty `devnet` committee follows the same bounds as public networks. `NewBondingStateV11` MUST accept this empty set only for the devnet policy. Genesis construction, verification and startup MUST additionally enforce the proposer binding in §3.8.4.
       4. Until Plan item 22, the caller supplies the local policy; item 22 wires the network-to-policy mapping. `MaxActiveValidators` is defined in `protocol` and `ErrCommitteeTooLarge` in `ledger` for reuse by Plan item 10. `ErrCommitteeRequired` is removed without an alias.
     - **Normative Canonical JSON Golden Fixture (Real ML-DSA-65 Keys, R5, R10 & Round-14/15)**: [`spec/testdata/spec003_v11_genesis_golden.json`](testdata/spec003_v11_genesis_golden.json) (`22,407` bytes, `SHA-256 = 22df1c85076a647b12ab01f1369d346ad74705ed207d7211ab9c5ca1e85e3364`, generated & independently verified via `go run ./spec/testdata/gen_spec003_v11_vectors.go -write-genesis ...` / `-verify-genesis ...`) uses **two real deterministic FIPS 204 ML-DSA-65 validator keypairs** (seeds `SHA256("noegesis/v11/spec-golden-validator-0")` and `SHA256("noegesis/v11/spec-golden-validator-1")`, sorted strictly ascending by raw 32-byte address: `noe185ut4ld0x6s8qggkxj5jh7xejk2slvgvu933srcf7mjcum4u5pzscu6vqx` with power `"25000000000"` and `noe1anqgfkuxmp5ysjcv234n8rnwgke67xkese3mpknx77jpejtj0m8qj55fu2` with power `"10000000000"`, total `350 NOE <= S_handover = 1,000 NOE`), real 1,952-byte pubkeys, real 3,309-byte `gentx_sig_hex` signatures, valid 64-lowercase-hex `btc:880000:...` anchor exercising both `\u003c`/`\u003e`/`\u0026`/`\"` escaping and verbatim non-ASCII UTF-8 (`— 创世`), `policy_hash = InterimDevnetDesktopPolicy v3 (SignedBlocksWindow=10, MinSignedPerWindowBps=5000) = 29d0613689dc686877a08bfe546dda296afedfa9009f503027430b994c69cd58`, `baseline_arch_hash` / `baseline_weight_root` from `miner.NewByteUniformBrain()`, `genesis_committee_hash = 72adb83863ddd8716596b44a9a43775d002e249566f78f19bc8f37e39461a4fb`, `genesis_doc_hash = 9095f52a2b81c42cd0a66f33061e92973699fe31147e5a53ee778631379f039e` (`DomainHash("noegesis/v1/genesis-doc", CanonicalJSON(GenesisDocV11))`), `genesis_state_root = e5fe778686a659e89df034dfe0d3bf1bbf3271fd703966294a0ae5e53e4a5428` (computed strictly by the single unified `StateRoot_v1` rule in §3.8.3 evaluated at Block #0), and `genesis_hash = b61f33b68d1975968ab2736ebf2727f0ebce018face3be4b22ecee7b08d9d3a3` (`Header_0.Hash()` over the 380-byte canonical Wire `v11` `BlockHeader.Encode()` with `LastCommitHash = EmptyLastCommitHash = e338a9190598890fe842d8ebe6c7030476605a87c4fe37d9b3694234a76e49e7`).
3. **Validator Set Hash Domain, Block #0 Header & Single Unified `StateRoot_v1` Rule (Wire `v11`, Round-8 P1 #5 & P2 #12, Round-13 R10, Round-14 B-1)**:
   - Following CometBFT, `ValidatorSet.Hash()` uses explicit domain tag **`DomainValSet = "noegesis/v0/validator-set"`**:
     ```text
     ValidatorSet.Hash() = DomainHash("noegesis/v0/validator-set",
         concat_{v in sorted_by_addr(V)}(v.Address[32] || be32(len(v.PubKey)) || v.PubKey || be64(v.VotingPower)))
     ```
     strictly **excluding `ProposerPriority`**.
   - **Block #0 Header Anchors `V_0`, `EmptyLastCommitHash` & `MMREmptyRoot`**: In BFT mode, Block #0 (`Height = 0`) MUST set `Header_0.LastCommitHash = EmptyLastCommitHash = DomainHash("noegesis/v1/last-commit-empty")`, `Header_0.HistoryRoot = MMREmptyRoot`, `Header_0.ValidatorsHash = V_0.Hash()`, and `Header_0.NextValidatorsHash = V_0.Hash()` (zero validator-set hashes only in non-BFT single-proposer mode). Thus `GenesisHash = Block_0.Hash()` cryptographically commits both `V_0` and `GenesisDocHash` (via `Header_0.StateRoot`), while weak-subjectivity light clients verify historical headers against an operator-supplied trusted checkpoint's `HistoryRoot` MMR (§5.3).
   - **Single Unified `Chain.ComputeStateRoot()` (`StateRoot_v1`) Formula for ALL Blocks (`H >= 0`, including Block #0)**:
     There is **one single normative `StateRoot_v1` formula** used identically for Block #0 and every subsequent block (no separate genesis-only state-root formula):
     ```text
     StateRoot_v1 = DomainHash("noegesis/v1/state-root",
         be64(TotalGenesis) ||                       // 0 on testnet/mainnet
         be64(TotalMinted) ||                        // 0 at Block #0
         be64(TotalBurned) ||                        // 0 at Block #0
         GenesisDocHash[32] ||                       // immutable Block #0 canonical genesis.json commitment (R10)
         PolicyHash[32] ||                           // NichePolicy.PolicyHash() v3 (includes R9 sunset & signing-window params)
         BaselineArchHash[32] ||
         BaselineWeightRoot[32] ||
         be32(len(Accounts)) ||                      // sorted by Address ascending
           concat(Addr[32] || be64(Balance) || be64(LockedBond) || be64(Nonce)) ||
         be64(InitialBootstrapWeight) ||             // sum of Block #0 gentx voting_power
         be64(TotalBootstrapBurned) ||               // 0 at Block #0
         uint8(BootstrapSunsetCompleted) ||          // 0x00 or 0x01 (0x00 at Block #0)
         be64(BootstrapSunsetEpoch) ||               // 0 until completed
         be32(BootstrapDecayStep) ||                 // 0..SunsetDecayEpochs (0 at Block #0)
         be32(len(BootstrapInitialStakes)) ||        // sorted by Address ascending (immutable Block #0 gentx weights)
           concat(Addr[32] || be64(InitialPower)) ||
         be32(len(BootstrapValidatorStakes)) ||      // sorted by Address ascending (equals BootstrapInitialStakes at Block #0)
           concat(Addr[32] || be64(ActiveBootstrapPower)) ||
         be32(len(BootstrapUnbondingQueue)) ||       // FIFO order (empty at Block #0)
           concat(Addr[32] || be64(Amount) || be64(UnlockHeight)) ||
         be32(len(ValidatorStakes)) ||               // sorted by Address ascending (empty at Block #0)
           concat(Addr[32] || be64(NOEStake)) ||
         be32(len(UnbondingQueue)) ||                // FIFO order (empty at Block #0)
           concat(Addr[32] || be64(Amount) || be64(UnlockHeight)) ||
         be32(len(SlashedEquivocations)) ||          // sorted lexicographically by (Offender[32] || be64(Height))
           concat(Offender[32] || be64(Height)) ||
         be32(len(TombstonedValidators)) ||          // sorted by Address ascending
           concat(Addr[32]) ||
         be32(len(ValidatorSigningInfo)) ||          // sorted by Address ascending (active V_{H-1} members; byte-exact LSB-first ring bitmap from Block.LastCommit, SPEC-005 §5.2, Round-14 B-1)
           concat(Addr[32] || be64(ObservedBlocks) || be64(SignedCount) || be32(len(WindowBitmap)) || WindowBitmap) ||
         be32(len(FreeSlotBanUntilEpoch)) ||         // sorted by Address ascending
           concat(Addr[32] || be64(BanUntilEpoch)) ||
         be32(len(ActiveValidators)) ||              // V_{H+1} sorted by Address ascending (V_0 with ProposerPriority=0 at Block #0)
           concat(Addr[32] || be64(VotingPower) || be64(uint64(ProposerPriority))) ||
         be32(len(NextValidators)) ||                // V_{H+2} sorted by Address ascending (V_0 with ProposerPriority=0 at Block #0)
           concat(Addr[32] || be64(VotingPower) || be64(uint64(ProposerPriority)))
     )
     ```
4. **Handshake Enforcement (`MsgHello` + `MsgHelloAuth`, §4.2)**: `HelloMsg` carries `PolicyHash`, `GenesisHash`, `NodePubKey`, a 32-byte CSPRNG challenge `Nonce`, and ephemeral hybrid key-exchange keys (`EphXPub`, `EphKEMPub`), bound into the STS transcript signed by `MsgHelloAuth` before switching to AES-256-GCM AEAD transport. Two nodes booted with different policies or genesis committees fail `MsgHello` immediately before any proposals, votes, or blocks are exchanged.
5. **CLI Isolation**: On `testnet` and `mainnet`, nodes MUST load the genesis committee from `-genesis-file genesis.json` (generated via `noegesis-node genesis -committee <file> -out genesis.json`); the standalone `-bft-committee` flag is restricted to `-network devnet` only.

#### 3.8.4 Single-proposer devnet (Wire `v11`, Plan item 22)

This is a trusted, non-BFT development network. There is one authorized block signer
and no quorum, leader rotation, failover or protection against a compromised signer.
A one-validator committee still runs BFT. The following rules override only the
committee, voting, LastCommit and proof requirements of §§3.8, 4.5 and 5.3.

1. **Genesis and authorization.** The sole selector is the verified genesis document:
   `network = "devnet"`, `network_id = "noegesis-devnet-1"` and `genesis_committee = []`.
   In this case alone, `external_anchor` MUST be exactly
   `devnet:solo:<64-lowercase-hex>`, where the suffix encodes the nonzero 32-byte
   `AddressFromPublicKey` of the designated ML-DSA-65 public key. Reserve the
   `devnet:solo:` prefix for this case. Reject a missing, malformed or unbound anchor,
   a null committee, or this prefix with a nonempty committee. No implicit key,
   CLI override, first-peer election or key derived from public genesis data is valid.
   The existing canonical JSON fields and `GenesisDocHash` bind the address into
   `GenesisHash`. Pre-cutover empty-committee fixtures without this binding require
   a new genesis, never an in-place reinterpretation of stored blocks.
   **Genesis vector.** Use the first test key from the §3.8.2 fixture,
   `genesis_time_unix = "1700000000"`, `zero_premine = false`, the standard
   devnet policy, baseline and demo account balances, and an empty committee.
   The test key is for fixtures only. Expected fields:

   ```text
   external_anchor = devnet:solo:ecc084db86d868484b0c546b338e6e45b3af1ad98663b0da66f7a41cc9727ece
   genesis_doc_hash = a6e1f0b9c66bff550cf3f2b59dd281a60db1114154c26bd313bd9efe2d2fd406
   genesis_state_root = fe088b7791bb426f042cbc7cb27567aa8bf76627c523421e65635c69b536dd4a
   genesis_hash = bb499c29b63fce0246311d2f3267317ca1b2e8db8b7d48ff843bbb371ba7a4f3
   ```

2. **Roles.** An observer needs only the verified genesis and its own transport
   identity. Production requires explicit opt-in and a local private key matching
   the bound address. Check the derived public key and address before enabling
   signing. A missing or mismatched key fails producer startup. A network identity,
   HTTP caller or peer cannot authorize production. Only one operator may use the
   signing key for a given genesis. Never run replicas with independent signer state.
3. **Genesis and state.** Block 0 is the canonical unsigned genesis of §3.8.3:
   zero proposer, no public key, signature, QC or LastCommit, empty body,
   `MMREmptyRoot` and `EmptyLastCommitHash`. At every height both validator hashes
   are zero. `StateRoot_v1` uses the same encoding with zero counts for both
   committee lists and all validator, stake, unbonding, bootstrap, slashing and
   signing-window records. No bootstrap weight, sunset transition or committee
   history is created. Reject `TxValidatorStake`, `TxValidatorUnstake` and any
   evidence at admission and execution. No block can switch modes or rotate the
   signer. All other permitted transactions, epoch phases, exam and reward rules,
   fee accounting, supply checks and block limits apply unchanged.
4. **Production and verification.** At height `H >= 1`, require the exact next
   height and predecessor hash, `Round = 0`, the bound proposer address, empty
   evidence root, `LastCommit = nil`, `LastCommitHash = EmptyLastCommitHash` and
   `QC = nil`. Use the existing header encoding (380 fixed bytes and the normal optional exam root) and block envelope. After preparing
   the full transition, sign exactly `Header.Encode()` under
   `ContextBlock = "noegesis/v0/sig/block"`. Require a 1,952-byte public key and
   3,309-byte signature, with the key deriving the bound address and the signature
   verifying over those exact bytes. The predecessor chain binds the signature to
   this genesis. Check the normal timestamp and phase bounds, all body commitments,
   the pre-block history root and the executed state and baseline commitments.
   Publish the next state and append the header hash to the MMR only after every
   check passes. A valid signed block is final under the single-signer assumption.
5. **Durability and recovery.** Explicit producer initialization creates a
   genesis- and address-bound local journal at height 0 with the genesis hash.
   Hold an exclusive data-directory lock. Before releasing a signature, applying
   a block or sending it to any peer, atomically persist and fsync the complete
   signed block and its height and hash in the journal, including directory
   durability. Only sign the successor of the durable tip. Persist the block log
   before announcing the new tip. On restart, verify genesis, replay the log and
   verify the journal. If the journal matches the tip, resume at the successor.
   If it holds the exact signed successor, verify and finish persisting that
   block before continuing. Never reassemble or sign a different block at that
   height. Missing, corrupt, mismatched, behind-tip or gapped signer state
   prevents signing. Never silently initialize a missing journal or promote a
   synced observer to producer. Restoring an old snapshot or cloning the signer
   directory cannot establish safety. If the latest durable state is uncertain,
   use a new genesis and key.
6. **Distribution and replay.** Use the authenticated v11 session, `MsgBlock`
   for announcements and `MsgGetBlocks` / `MsgBlocksEnd` for bounded catch-up.
   No proposal, vote, POL, QC, validator-state repair or evidence exchange is
   valid in this mode. Verify the same signed sequence on live receipt, disk
   recovery and late join. Discard malformed or unauthenticated copies without
   advancing the tip. Repeated delivery of the same block is idempotent. If a
   second distinct, fully valid signed block extends the same predecessor at
   an already accepted height, halt production and synchronization and report
   signer equivocation. Never select a fork by arrival time or length. A local
   storage failure also halts production. Neither case warrants blaming a relay
   for forwarding an authentic block.
7. **Client verification.** Model download remains available. The BFT provenance
   endpoint MUST return HTTP 409 with error code `bft_proof_unavailable` for this
   mode. A QC-based verifier MUST reject such a proof and never report
   `verified`. To check a model independently, replay the signed chain from the
   trusted genesis through the championship and compare the model commitments.
8. **Acceptance.** Independently reproduce the bound genesis hashes and a signed
   block sequence. Exercise cold start, crash between journal and log writes,
   restart, late join and full replay across an epoch. Reject a wrong key, a
   cross-genesis block, nonzero round, injected committee data, a second signed
   fork and missing or stale journal state. Compare state and history roots
   across nodes. Preserve public-network rejection of empty committees, BFT
   genesis vectors and the v10 default.

### 3.9 Brain Availability Transactions, Manifest Reveals & Schedule (Wire `v12`, `docs/BRAIN-DISTRIBUTION-PLAN.md` D1)

> **Status: design only.** Activates with the Wire `v12` fresh genesis (SPEC-006 §6.4.11). Wire `v11` rules are unchanged until then. Rationale and the meaning of availability are in SPEC-006 §6.4.

#### 3.9.1 `TxAvailabilityAttest = 0x08`

```text
Tx.Attest *AvailabilityAttest
AvailabilityAttest = { Epoch uint64, Candidates []Hash }     // Hash = CandidateKey (SPEC-006 §6.4.3)

payloadHash(TxAvailabilityAttest) =
    DomainHash("noegesis/v1/tx-avail-attest", be64(Epoch) || be32(n) || Candidates[0] || ... || Candidates[n-1])
```

Stateless validity, in addition to the common envelope rules:

- `Attest != nil` and `1 <= n <= MaxCandidatesPerEpoch`;
- `Candidates` strictly ascending as 32-byte big-endian strings, so duplicates are impossible;
- `To`, `Amount`, `Commitment`, `GenesisTicket`, `Reveal`, `ChallengeEpoch` and `ChallengeTier` are zero or `nil` (§4.5.8 R4 rule). For every other `TxType`, `Attest` is an unused field and MUST be `nil`.

Stateful validity:

- the block height `h` satisfies `H_reveal < h < H_avail` of epoch `Attest.Epoch`, and `Attest.Epoch` is the current epoch;
- `Sender` is in `V_A`, the validator set at `H_reveal`;
- every listed key belongs to a reveal admitted in this epoch;
- no listed `(Sender, key)` pair is already recorded;
- nonce, fee and balance follow the rules for every other transaction, including the 50/50 fee split.

Effect: record `Sender` as an attester of each listed candidate. Eligibility is evaluated at the start of `H_avail` (SPEC-006 §6.4.3).

**Encoding.** Wire `v12` `CanonicalTxBytes` appends one presence-tagged field after `be32(tx.ChallengeTier)` and replaces the reveal's brain with a manifest:

```text
optAttest(a)   = 0x00 if a == nil;
                 else 0x01 || be64(a.Epoch) || be32(len(a.Candidates)) || concat(a.Candidates)
optReveal(r)   = ... || lenBytes(r.Signature) || optManifest(r.Manifest)      // replaces optBrain(r.Brain)
optManifest(m) = 0x00 if m == nil; else 0x01 || lenBytes(ManifestBytes(m))    // SPEC-006 §6.4.1
```

**Byte accounting** (`EstimateTxBytes`):

```text
T(tx)  = (Wire v11 terms) + A(Attest)
A(nil) = 1                      A(a) = 1 + 8 + 4 + 32·len(a.Candidates)
R(r)   = (Wire v11 terms with B(r.Brain) replaced by M(r.Manifest))
M(nil) = 1                      M(m) = 1 + 4 + len(ManifestBytes(m))
```

**Unused-field table** (§4.5.8 R4): every existing row gains `Attest` in its unused column, and a new row is added:

| `TxType` | Name | Type-Specific Used Fields | Unused Fields (MUST be zero / `nil`) |
| :---: | :--- | :--- | :--- |
| `0x08` | `TxAvailabilityAttest` | `Attest` | `To`, `Amount`, `Commitment`, `GenesisTicket`, `Reveal`, `ChallengeEpoch`, `ChallengeTier` |

Golden: SPEC-006 §6.4.12 G5 and G6.

#### 3.9.2 Manifest reveals

- A Wire `v12` `TxReveal` carries `Reveal.Manifest` (SPEC-006 §6.4.1) and MUST have `Reveal.Brain == nil`. The admission checks are SPEC-006 §6.4.1 items 1–6. The availability fee is charged at inclusion (SPEC-006 §6.4.6).
- `ArchHash` and `WeightRoot` in the reveal signature and in the commitment check come from the manifest (`DomainHash("noegesis/v0/arch", Program)` and `WeightRoot`).
- The reveal signature preimage (§4.5.9) gains `ManifestHash[32]` right after `WeightRoot`, under the new domains `"noegesis/v1/reveal-tx-manifest"` and `"noegesis/v1/sig/reveal-manifest"`.
- `payloadHash(TxReveal)` becomes `DomainHash("noegesis/v1/tx-reveal-manifest", ArchHash || WeightRoot || ManifestHash || ClaimedTraceRoot || meta[28])`, where `meta` is the Wire `v11` 28-byte field.
- Relays therefore cannot change a manifest's name, totals or program without breaking both signatures.

#### 3.9.3 Schedule: `H_avail` and `H_canary`

Wire `v12` epoch boundaries are `H_start < H_commit <= H_exam <= H_reveal < H_avail < H_canary < H_final`, with two new phases:

| Phase | Blocks | Minimum duration (checked at the closing boundary, `ErrPhaseDurationTooShort`) | Mainnet default | Testnet default |
| --- | --- | --- | --- | --- |
| Availability | `H_reveal < h < H_avail` | `ts[H_avail] - ts[H_reveal] >= MinAvailabilityDurationSec` | 720 blocks, 21,600 s | 2 blocks, 2 s |
| Canary | `H_avail <= h < H_canary` | `ts[H_canary] - ts[H_avail] >= MinCanaryDurationSec` | 720 blocks, 21,600 s | 2 blocks, 2 s |
| Challenge | `H_canary <= h < H_final` | `ts[H_final] - ts[H_canary] >= MinChallengeDurationSec` (was measured from `H_reveal`) | 1,440 blocks, 43,200 s | unchanged |

- Mainnet `CommitBlocks` becomes 4,320 so that an epoch stays 10,080 blocks. `MinCommitDurationSec` stays 172,800 s.
- Eligibility is decided at the start of `H_avail`. Canary screening and deterministic ranking move from `H_reveal` to `H_canary`. Stage 7 stays at `H_final`.
- The evaluation-timing and lagging-node rules are in SPEC-006 §6.4.7.
- The new durations and the policy fields of SPEC-002 §6.2 enter the Wire `v12` `PolicyHash`. Its golden is produced with D8, once the D2 measurement fixes the values.

#### 3.9.4 State

The Wire `v12` state root commits, per epoch:

- the admitted reveals in inclusion order, each with `CandidateKey`, `ManifestHash` and `TotalPayloadBytes`;
- the running count and byte totals;
- for each candidate, its attester addresses in ascending order;
- after `H_avail`, the eligibility result.

**D6 layout.** Let `commonRoot` be the state commitment excluding the
availability extension (the §3.8.3 layout, with the policy version selected
at activation). The extended commitment is
`DomainHash("noegesis/v1/state-availability", commonRoot || extension)`.
All integers below are unsigned big-endian. Append no padding.

```text
extension = 0x00                                                   // no active record
          | 0x01 || epoch:u64 || snapshot || decided:u8
                 || count:u32 || totalPayloadBytes:u64 || record[count]
snapshot  = 0x00 before H_reveal, else 0x01 || ValidatorSetHash(V_A)[32]
record    = CandidateKey[32] || ManifestHash[32] || TotalPayloadBytes:u64
          || n:u32 || attester[32] * n || result
result    = empty when decided = 0, else eligible:u8
```

The active record starts in the reveal phase. Records remain in inclusion
order. Each address list is strictly ascending by unsigned bytes. Boolean
bytes are 0 or 1. Set `decided` at the start of `H_avail`. The snapshot is
from the committee validating `H_reveal`, before changes to future
committees. Attesting power is derived from that snapshot and the address
list. Local files, download progress and pending computations contribute no
bytes. At `H_final`, after settlement, remove the epoch records and encode
`0x00`. This extension is inactive on Wire v11.

---

## 4. P2P Wire Protocol (`v11`), Authenticated Handshake, PEX & BFT Consensus (`p2p/wire.go`)

### 4.1 Wire Framing & Serialization Format (`v11` Go `gob` Framing)

Every TCP message frame is length-prefixed with a 5-byte big-endian header:
```text
[be32(payloadLen)] [uint8(msgType)] [payload (payloadLen - 1 bytes)]
```
Frames with `payloadLen == 0` or `payloadLen > MaxFrameBytes` (`16 MiB = 16,777,216 B`) MUST be rejected before allocation (`ErrFrameTooLarge`).

> **Wire `v11` Hard Pre-Genesis Cutover (`CurrentProtocolVersion = 11`, `DefaultMinPeerVersion = 11`)**:
> Wire `v11` is a fresh-genesis cutover (no replay of `v <= 10` history) and formalizes:
> 1. **Session-bound hybrid post-quantum STS handshake & AEAD transport** (`X25519 + ML-KEM-768 + ML-DSA-65 + HKDF-SHA256 + AES-256-GCM`, persistent `node_key.json`, `MsgHelloAuth = 0x14`, CometBFT unconditional duplicate-`PeerID` new-connection rejection; §4.2, §4.6);
> 2. **Non-spendable bootstrap-weight single-mode BFT, `PolicyHash` v3, full `GenesisDocHash` & deterministic `LastCommitHash` (R3, R3b, R9, R10, Round-14/15)** (`gentx` self-signed genesis committee with `TotalGenesis = 0 NOE` and separate non-spendable bootstrap weight accounting bounded by `min(MaxBootstrapVotingPower, S_handover)`, CometBFT `Block.LastCommit` + `Header.LastCommitHash` driving deterministic `ValidatorSigningInfo` as Step 1 of `ApplyBlock`, `MaxActiveValidators = 256` Cosmos-style top-256 selection & `LastCommit`/`QC` block-size budget deduction (`MaxBlockTxBytes = 8 MiB`), safe `D`-epoch linear sunset gated by `K_sunset`, `S_handover`, `N_min >= 4`, `<= 1/3` concentration over the bonded NOE stake of validators in `SelectedSet_next`, mid-decay liveness-margin guard `3*(B_next_online+Q_online) > 2*(B_next+TotalBondedNOEStake)`, and Cosmos-style `SignedBlocksWindow <= Schedule.EpochDuration()` / `MinSignedPerWindowBps=5000` committed into `PolicyHash` v3, full `GenesisDocHash` committed into the single unified `StateRoot_v1`, `TombstonedValidators`, decoupled evidence validity, `>= EpochDuration` historical validator-set retention, Block #0 `TimestampUnix = genesis_time_unix`, `ValidatorsHash`/`NextValidatorsHash`; §3.6, §3.8, §4.5.1, §4.5.8);
> 3. **Full block-body byte commitment & fatal vs. peer-fault classification** (`TxRoot` over canonical `Tx.WTxID()` covering `SenderPubKey` and all payload fields, full-field `EquivocationEvidence.Hash()` including `VoteB.ValidatorAddr`, deterministic `Header.LastCommitHash` over `Block.LastCommit`, `BlockExamPayload.Name` committed in `ExamRoot`, and `.noe` v2 leading UTF-8 BOM rejection + admission-time Q8/Q4 `cols` alignment per `SPEC-006 §6.1` / `§6.1.1`; §4.5.8, §5.3);
> 4. **NEW v11 transaction & block-payload validity rules (R4 & R6)**:
>    - **Stateless unused-field zero/nil rejection (`ledger.VerifyTx`, §4.5.8)**: every field not used by `tx.Type` MUST be zero/nil (`ErrInvalidTxPayload`), and any `CanonicalTxBytes(tx)` encode failure is statelessly invalid (Case A Peer Fault);
>    - **Consensus transaction byte accounting (`ledger.EstimateTxBytes`)**: `EstimateTxBytes(tx) == len(CanonicalTxBytes(tx))`, including `StateRegs` (§4.5.8);
>    - **Non-empty UTF-8 `BlockExamPayload.Name` (`ledger.BlockExamPayload.Validate`, §4.5.8)**: `BlockExamPayload.Name` (and `fullExam.Name` in `FinalizeFutureReality`) MUST satisfy `1 <= len(Name) <= 256` and valid UTF-8, removing the legacy empty-name `"block-exam"` rewrite and committing `Name` verbatim into `ExamRoot v1`.
>    - **Reveal signature coverage of `ClaimedSteps` (`ledger.VerifyTx`, §4.5.9)**: `RevealSubmission` signatures MUST cover `ClaimedSteps` under domain `"noegesis/v1/reveal-tx"` (`DomainRevealTxV1`) so relays cannot alter `ClaimedSteps` before block inclusion.
> 5. **Weak-subjectivity checkpoint + ZIP-221/FlyClient MMR `HistoryRoot`** in `BlockHeader.Encode()` (`O(log H)` inclusion proofs, operator-supplied trusted checkpoint with off-consensus freshness check `< 2/3 × Σ Min*DurationSec`; §5.3);
> 6. **CometBFT consensus gossip with strict rate/height/reply bounds** (`MsgNewRoundStep = 0x13`, `MsgVoteSetMaj23 = 0x15`, `MsgVoteSetBits = 0x16`; §4.5.6).
>
> Peers advertising `ProtocolVersion < 11` are rejected at `MsgHello`. Frame payloads inside the AEAD channel remain serialized using Go's standard-library `encoding/gob` over the structs below; replacing `gob` with a language-neutral canonical binary schema is deferred to Phase B (`SPEC-004`).

| `msgType` | Name | Go Struct & Canonical Fields (`p2p/wire.go`) |
| :---: | :--- | :--- |
| `0x01` | `MsgHello` | `HelloMsg{NetworkID string, ProtocolVersion uint32, MinPeerVersion uint32, ClientVersion string, ListenAddr string, PolicyHash [32]byte, GenesisHash [32]byte, Height uint64, NodePubKey []byte, Nonce [32]byte, EphXPub [32]byte, EphKEMPub []byte}` (cleartext Step 1 STS exchange; `EphKEMPub` is 1,184 B ML-KEM-768 encapsulation key from outbound Initiator, empty from inbound Responder; authenticated `PeerID` is derived from `NodePubKey` only after `MsgHelloAuth`) |
| `0x02` | `MsgGetBlocks` | `GetBlocksMsg{FromHeight uint64}` |
| `0x03` | `MsgBlock` | `BlockMsg{Block *WireBlock}` (`.noe` v2 brains inside `TxReveal` encoded via canonical `miner.EncodeBrain` with leading UTF-8 BOM rejected per `SPEC-006 §6.1.1`; `Header.TxRoot` commits `Tx.WTxID()` full canonical tx bytes; `Block.Evidence` carries full-field-committed equivocation proofs; `Block.LastCommit` carries committed height `H-1` precommits committed by `Header.LastCommitHash` for `H >= 2`; `Header.HistoryRoot` commits MMR of blocks `0..H-1`; `QC` includes `Round uint32`) |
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
| `0x14` | `MsgHelloAuth` | `HelloAuthMsg{KEMCiphertext []byte, Signature []byte}` (Step 2 STS exchange: Responder includes 1,088 B ML-KEM-768 `KEMCiphertext`, Initiator sends empty `KEMCiphertext`; ML-DSA-65 `Signature` signs the directional STS transcript digest binding ephemeral keys, nonces, `GenesisHash`, `PolicyHash`, and both identity pubkeys; §4.2) |
| `0x15` | `MsgVoteSetMaj23` | `VoteSetMaj23Msg{Height uint64, Round uint32, VoteType uint8, BlockHash [32]byte}` (CometBFT `+2/3` vote-set majority claim for targeted vote repair; rate-limited and height-bounded to `curHeight ± 1`; §4.5.6) |
| `0x16` | `MsgVoteSetBits` | `VoteSetBitsMsg{Height uint64, Round uint32, VoteType uint8, BlockHash [32]byte, BitArray []byte, BitCount uint32}` (CometBFT compact validator-index bit-vector reply requesting missing votes for `(Height, Round, VoteType, BlockHash)`; rate-limited, height-bounded to `curHeight ± 1`, replied at most once per peer per tuple; §4.5.6) |
| `0x19` | `MsgNoExamReport` | Technical testnet only, fixed-length signed report (§4.4.1). |
| `0x17` | `MsgBlocksEnd` | `BlocksEndMsg{FromHeight uint64, LastHeight uint64, TipHeight uint64}` (Wire `v11` only; closes one sync page answering `MsgGetBlocks`; §4.6 Sync Paging) |

### 4.2 Session-Bound Hybrid Post-Quantum STS Handshake & AEAD Transport (`p2p/peer.go`, Wire `v11`, S1)

To defeat both unauthenticated `PeerID` spoofing and active MitM relay / frame-injection eclipse attacks (where an attacker `E` relays unauthenticated or non-session-bound signatures between honest peers `A` and `B` and exploits deterministic connection deduplication to hijack the link), Wire `v11` mandates a **CometBFT `SecretConnection`-style Station-to-Station (STS) session-bound authenticated key-exchange handshake** followed by mandatory **AES-256-GCM AEAD encryption and authentication** of every post-handshake frame (using Go standard-library `crypto/ecdh`, `crypto/mlkem`, `crypto/mldsa`, `crypto/hkdf`, `crypto/aes`, and `crypto/cipher` — zero external dependencies):

1. **Persistent Node Identity Key (`node_key.json`) & Derived `PeerID`**:
   - Each `PeerNode` persists its long-term ML-DSA-65 node identity keypair `(NodePubKey, NodePrivKey)` (separate from consensus validator keys) to `<DataDir>/node_key.json` (in-memory ephemeral only when `DataDir == ""` in unit tests).
   - File permissions and loading MUST enforce the same fail-closed hardening as `node-identity.json` (P2 #12): atomic creation (`0600`, temp + `fsync` + `rename` + dir `fsync`); opening with `O_NOFOLLOW | O_NONBLOCK`, `fstat` regular-file verification, owner UID match on Unix, and rejecting any group/other permission bits (`perm & 0077 != 0`, e.g., `0644` refuses startup).
   - The node's canonical peer identity is **`PeerID = AddressFromPublicKey(NodePubKey)`** (`DomainHash("noegesis/v0/addr", NodePubKey)`). Self-reported `PeerID` strings are removed from wire messages and deduplication.
2. **Step 1 — Cleartext `MsgHello (0x01)` Ephemeral Key & Parameter Exchange**:
   - Let outbound dialer be **Initiator (`I`)** and inbound listener be **Responder (`R`)**.
   - Immediately on TCP connect/accept, each side generates:
     - a fresh 32-byte CSPRNG `Nonce` (`crypto/rand`, strictly off-consensus), and
     - a fresh ephemeral **X25519** keypair `(ephXPriv, EphXPub[32])` via `crypto/ecdh.X25519()`.
   - Initiator (`I`) additionally generates a fresh ephemeral **ML-KEM-768** decapsulation key `dk_I` via `crypto/mlkem.GenerateKey768()` and sets `EphKEMPub = dk_I.EncapsulationKey().Bytes()` (`1,184` bytes). Responder (`R`) sets `EphKEMPub = nil` (empty).
   - Both sides transmit `HelloMsg{NetworkID, ProtocolVersion, MinPeerVersion, ClientVersion, ListenAddr, PolicyHash, GenesisHash, Height, NodePubKey, Nonce, EphXPub, EphKEMPub}`.
   - On receiving the remote `MsgHello`: reject and disconnect immediately if `NetworkID != local.NetworkID`, `ProtocolVersion < local.MinPeerVersion`, `PolicyHash != local.PolicyHash`, `GenesisHash != local.GenesisHash`, `len(NodePubKey) != MLDSA65PubKeySize`, `EphXPub` is not a valid 32-byte X25519 public key, or (for `R` receiving from `I`) `len(EphKEMPub) != 1184` (or for `I` receiving from `R`, `len(EphKEMPub) != 0`).
   - **Handshake Frame Size Cap (`MaxHandshakeFrameBytes = 16 KiB`)**: Prior to completing `MsgHelloAuth`, BOTH cleartext `MsgHello` and `MsgHelloAuth` frames MUST enforce a dedicated maximum frame size of **`MaxHandshakeFrameBytes = 16,384` bytes (`16 KiB`)** (rather than the post-auth `16 MiB` `MaxFrameBytes`), bounding pre-authentication memory exposure.
   - **Optional Outbound Expected-ID Verification (`<peer_id>@<host:port>`)**: Operators and peer configs MAY specify an expected peer identity in `<peer_id>@<host:port>` form (where `<peer_id>` is canonical Bech32m `noe1...` or 64-hex `Address`). When an expected `PeerID` is configured for an outbound dial, Initiator (`I`) MUST verify `AddressFromPublicKey(remote.NodePubKey) == expectedPeerID` upon receiving Responder (`R`)'s `MsgHello` and immediately close the connection on mismatch (matching CometBFT's `ID@host:port` authenticated dial).
   - **Strict Second-`MsgHello` Protocol Violation**: Receiving a second `MsgHello` (or second `MsgHelloAuth`) on the same TCP connection — either before or after handshake completion — MUST immediately disconnect and penalize the peer (`penalizePeer`).
   - **Zero Unauthenticated Eviction Rule**: Before `MsgHelloAuth` succeeds, a node MUST NEVER disconnect, evict, or reject any existing peer connection based on the remote's claimed `NodePubKey` / derived `PeerID`.
3. **Step 2 — Hybrid Shared Secret, Full-Hello Transcript Binding & `MsgHelloAuth (0x14)`**:
   - Define the canonical binary encoding of a `HelloMsg` (where `lenBytes(b) = be32(len(b)) || b`), covering **all** `HelloMsg` fields including `NetworkID`, `ProtocolVersion`, `MinPeerVersion`, `ClientVersion`, `ListenAddr`, `PolicyHash`, `GenesisHash`, `Height`, `NodePubKey`, `Nonce`, `EphXPub`, and `EphKEMPub`:
     ```text
     CanonicalHelloBytes(h) =
         lenBytes(UTF8(h.NetworkID)) ||
         be32(h.ProtocolVersion) ||
         be32(h.MinPeerVersion) ||
         lenBytes(UTF8(h.ClientVersion)) ||
         lenBytes(UTF8(h.ListenAddr)) ||
         h.PolicyHash[32] ||
         h.GenesisHash[32] ||
         be64(h.Height) ||
         lenBytes(h.NodePubKey) ||
         h.Nonce[32] ||
         h.EphXPub[32] ||
         lenBytes(h.EphKEMPub)
     ```
   - Responder (`R`), upon validating `I`'s `MsgHello`:
     1. Computes `ss_x25519 = ephXPriv_R.ECDH(EphXPub_I)` (rejecting error / low-order all-zero shared secret).
     2. Parses `ek_I = mlkem.NewEncapsulationKey768(EphKEMPub_I)` and computes `ss_mlkem, ct_R = ek_I.Encapsulate()` (`ss_mlkem` = 32 B, `ct_R` = 1,088 B).
     3. Computes the canonical **STS Session Transcript Hash** covering both peers' full canonical `HelloMsg` encodings and `ct_R`:
        ```text
        TranscriptHash = DomainHashFields("noegesis/v1/p2p-sts-transcript",
            CanonicalHelloBytes(Hello_I),
            CanonicalHelloBytes(Hello_R),
            ct_R[1088])
        ```
     4. Derives directional **AES-256-GCM** keys via **`crypto/hkdf`** (`SHA-256`, `IKM = ss_x25519[32] || ss_mlkem[32]`, `salt = TranscriptHash[32]`):
        ```text
        key_I2R = HKDF-SHA256(ikm, salt=TranscriptHash, info="noegesis/v1/p2p-aead-i2r", len=32)
        key_R2I = HKDF-SHA256(ikm, salt=TranscriptHash, info="noegesis/v1/p2p-aead-r2i", len=32)
        ```
     5. Signs `DomainHash("noegesis/v1/p2p-sts-auth-r", TranscriptHash)` with `R.NodePrivKey` under ML-DSA-65 context `"noegesis/v1/sig/p2p-handshake"` and sends `HelloAuthMsg{KEMCiphertext: ct_R, Signature: sig_R}`.
   - **Normative STS Transcript & HKDF Golden Vector**: For `Hello_I = {"noegesis-testnet-1", 11, 11, "noegesis-node/0.9.1", "198.51.100.1:9090", 0x21*32, 0x22*32, 42, 0x31*4, 0x41*32, 0x51*32, 0x61*4}`, `Hello_R = {"noegesis-testnet-1", 11, 11, "noegesis-node/0.9.1", "198.51.100.2:9090", 0x21*32, 0x22*32, 43, 0x32*4, 0x42*32, 0x52*32, nil}`, `ct_R = 0x71*4`, and `IKM = 0x81*32 || 0x82*32`:
     - `STS_TranscriptHash = add7657ef2c4b4d590d99b4ec9ea50d594dbd2dcbfa23044eccd404e65b45715`
     - `HKDF_key_I2R       = bc2d440beda8cc83bcc1a821485910989738d67a964d1651bec98b2a667c8e1f`
     - `HKDF_key_R2I       = 433798cfeabce83aee4649d678eb89fd49b4437866303e618870a2f7d7d053e1`
   - Initiator (`I`), upon validating `R`'s `MsgHello` and receiving `R`'s `MsgHelloAuth`:
     1. Requires `len(KEMCiphertext) == 1088`, computes `ss_x25519 = ephXPriv_I.ECDH(EphXPub_R)` and `ss_mlkem = dk_I.Decapsulate(ct_R)`.
     2. Recomputes the identical `TranscriptHash`, verifies `crypto.Verify(NodePubKey_R, "noegesis/v1/sig/p2p-handshake", DomainHash("noegesis/v1/p2p-sts-auth-r", TranscriptHash), sig_R)`, and derives `(key_I2R, key_R2I)`.
     3. Signs `DomainHash("noegesis/v1/p2p-sts-auth-i", TranscriptHash)` with `I.NodePrivKey` under `"noegesis/v1/sig/p2p-handshake"` and sends `HelloAuthMsg{KEMCiphertext: nil, Signature: sig_I}`.
   - Responder (`R`), upon receiving `I`'s `MsgHelloAuth`:
     1. Requires `len(KEMCiphertext) == 0` and verifies `crypto.Verify(NodePubKey_I, "noegesis/v1/sig/p2p-handshake", DomainHash("noegesis/v1/p2p-sts-auth-i", TranscriptHash), sig_I)`.
   - Any verification failure or out-of-order frame prior to handshake completion immediately disconnects and penalizes the peer.
   - **MitM Relay Resistance**: A relay attacker `E` sitting between `A` and `B` cannot substitute ephemeral keys or mutate any `HelloMsg` field (including `ListenAddr` or `Height`) without breaking `TranscriptHash` signatures. If `E` forwards `A` and `B`'s handshake frames verbatim, `A` and `B` derive `(key_I2R, key_R2I)` unknown to `E`, preventing undetected frame injection, modification, reordering, or selective mid-stream frame deletion (any omitted mid-stream frame causes subsequent sequence-counter mismatch and GCM authentication failure; an on-path adversary can still terminate or stall the TCP stream, which is detected by read/liveness timeouts).
4. **Step 3 — Mandatory Post-Handshake AES-256-GCM AEAD Framing**:
   - Immediately after `MsgHelloAuth` succeeds on both sides, ALL subsequent P2P messages MUST be transported inside authenticated **AES-256-GCM** frames (`[be32(cipherLen)] [ciphertext || 16-byte GCM tag]` where plaintext is `[uint8(msgType)] [payload]`, `1 <= len(plaintext) <= MaxFrameBytes`).
   - Initiator encrypts outbound frames with `key_I2R` (`dir = 0x01`) and decrypts inbound frames with `key_R2I` (`dir = 0x02`); Responder encrypts with `key_R2I` (`dir = 0x02`) and decrypts with `key_I2R` (`dir = 0x01`).
   - **Explicit AES-256-GCM Associated Data (`AAD`)**: Every frame's `Seal` / `Open` MUST pass directional sequence-bound associated data:
     ```text
     AAD(dir, seq) = UTF8("noegesis/v1/p2p-frame") || 0x00 || uint8(dir) || be64(seq)
     ```
     where `dir = 0x01` (Initiator→Responder) or `dir = 0x02` (Responder→Initiator), and `seq` is the frame's `uint64` counter.
   - **96-Bit Counter Nonce & Overflow Disconnect**: Each direction maintains an independent `uint64` frame counter `seq` starting at `0`, encoded into the 12-byte GCM nonce as `[0x00, 0x00, 0x00, 0x00] || be64(seq)`. Before encrypting/decrypting, if `seq == math.MaxUint64`, the node MUST immediately close the connection (zero nonce wrap/reuse). Any GCM authentication failure immediately disconnects and penalizes the peer.
5. **Post-Authentication `PeerID` Deduplication (CometBFT `Switch` Semantics, R7)**: ONLY after `MsgHelloAuth` succeeds and the AEAD channel is active does the node set `pc.authenticated = true`, `pc.remoteID = AddressFromPublicKey(remote.NodePubKey)`, and reject authenticated self-connections (`pc.remoteID == local.PeerID`). If an active authenticated connection already exists for `pc.remoteID`, the node MUST **unconditionally keep the existing authenticated connection and reject/close the new connection regardless of direction** (inbound or outbound — matching CometBFT `Switch` duplicate-peer semantics, with no directional tie-break).
6. **Non-Security Informational Upgrade Hint**: Counting authenticated peers advertising `remoteProto > localProto` (`>= 30%` sets `UpgradeRecommended`; `remoteMin > localProto` sets `UpgradeRequired`) remains **strictly non-security telemetry**—an attacker operating Sybil keys can trivially trigger the 30% threshold. Nodes MUST NEVER auto-download or auto-execute binaries, and operators MUST verify any release independently via `noegesis-node check-update -manifest <url> -trusted-signer <pinned_noe1_addr> -verify-file <binary>` (§5).

7. **Architect Rulings for the Handshake and Session Library (Wire `v11` Plan item 18)**:
   1. Scope: item 18 delivers the handshake and the AEAD session as a standalone library over one `net.Conn` (`p2p/sts_v11.go`, `p2p/aead_v11.go`). Wiring into `PeerNode`, the deduplication and self-connection rules of step 5, and persistent `node_key.json` with file hardening (step 1) belong to Plan item 19; until then the caller passes the identity key in. Activation is Plan item 22.
   2. `HelloMsgV11` has no `PeerID` field. The remote identity is `AddressFromPublicKey(NodePubKey)` and counts only after the handshake succeeds. Handshake frames reuse the §4.1 plaintext framing with `gob` payloads; signatures and the transcript always use the canonical bytes of step 3, never `gob` bytes. `CanonicalHelloBytes` is a pure encoding with no length checks.
   3. Each side writes its `MsgHello` concurrently with reading the peer's, so the handshake completes on an unbuffered pipe. `MsgHello` checks run in this order and stop at the first failure: `NetworkID`; peer `ProtocolVersion >= MinPeerVersion`; `PolicyHash`; `GenesisHash`; `len(NodePubKey) == PublicKeySize`; `EphKEMPub` (the responder requires 1184 bytes that parse as an ML-KEM-768 encapsulation key, the initiator requires it empty); finally the initiator's optional expected peer identity, whose mismatch closes the connection without sending `MsgHelloAuth`. `EphXPub` is only parsed at this point; a low-order X25519 point is rejected by the ECDH step.
   4. Before completion only the frame expected at the current step is accepted: any other type, a second `MsgHello` or `MsgHelloAuth`, or `MsgHelloAuth` before `MsgHello` fails. A handshake `payloadLen` must be in `1..16 KiB` (`MaxHandshakeFrameBytes`) and is checked from the 4-byte prefix before any allocation. One deadline (default `DefaultHandshakeTimeout = 10 s`) covers the whole handshake and is cleared on success.
   5. Error classes, each also wrapping `ErrHandshakeV11`: `ErrHandshakeRejected` (the `MsgHello` checks of ruling 3), `ErrPeerIdentityMismatch`, `ErrHandshakeAuth` (ciphertext length, ECDH, decapsulation, signature), `ErrHandshakeProtocol` (order, duplicates, unknown type, frame length, decoding) and `ErrHandshakeTimeout`; session errors are `ErrFrameAuthFailed`, `ErrNonceExhausted`, `ErrSessionClosed` and `ErrSessionProtocol` (`0x01` or `0x14` after completion). Plan items 19 and 22 score peers from these classes, so they must not be mixed. A local configuration error (no identity key, or an expected peer identity configured on the responder) is returned before any I/O; the item-18 library wraps it as `ErrHandshakeRejected`, and Plan item 19 MUST NOT penalize a peer for it.
   6. Session: the frame plaintext is `1..MaxFrameBytes` bytes, so `cipherLen` must be in `17..MaxFrameBytes + 16` and is checked before allocation; the read buffer starts at 64 KiB and grows only with bytes actually received. The largest usable `seq` is `2^64 - 2`; reaching `2^64 - 1` closes the session. Any GCM authentication failure closes the session. One reader and concurrent writers are allowed; writes are serialized so that `seq` order equals wire order. `ReadMsg` sets no deadline: read timeouts and liveness belong to the caller (Plan items 19 and 22).

8. **Architect Rulings for Connection Management (Wire `v11` Plan item 19)**:
   1. Scope: `(*PeerNode).EnableWireV11(PeerConfigV11{Identity, ClientVersion})` selects the v11 transport and MUST be called before `Start`, `Connect` or any loop; a later call, a nil identity, or a keypair whose private and public halves disagree is an error. Before Plan item 22 only tests call it, and production never creates `node_key.json`. In v11 mode `ProtocolVersion = MinPeerVersion = 11`, the v10 `HelloMsg` is never sent or accepted, and the expected peer identity is always absent: the address book stores only `host:port`, and identity-pinned persistent peers (`id@host:port`) are out of scope.
   2. `node_key.json` is exactly `{"type":"noegesis/v1/node-key","seed":"<64 lowercase hex>"}`, at most 4 KiB, decoded strictly (unknown, missing or duplicate fields, uppercase hex and trailing content are rejected); `seed` is the 32-byte ML-DSA-65 key seed. Loading applies the step-1 hardening. A present but invalid file fails closed and is never regenerated or overwritten. Creation writes a `0600` temporary file with a unique name in the same directory, syncs it, publishes it with no-replace semantics (if the target appeared meanwhile, load that file instead), then syncs the directory. A temporary file left by a crash MUST NOT prevent a later start; such files are neither read nor removed. Publication is a hard link from the temporary file to the target; a filesystem without hard links fails creation, with no fallback to rename or a direct write. A failure before the link removes this attempt's temporary file and leaves no target. Once the link succeeds the identity is published: a later failure (removing the temporary file, syncing the directory) is returned as an error but MUST NOT remove the target, since a concurrent creator may already have loaded it. The v10 `node-identity.json` is created by the same procedure; its format, permissions and loading are unchanged.
   3. Admission: the cheap checks (IP ban, inbound cap, per-IP cap) run first; a connection in handshake occupies its inbound and per-IP slots until it completes or fails. The handshake runs in the connection's own goroutine without `peersMu`, with the local chain height at accept or dial time. `Close` closes every connection still in handshake and waits for it. After success, under `peersMu` and in this order: node closed (never register), self, duplicate, register. Message dispatch after registration is shared with v10; the post-`Hello` work (peer metadata, address book, upgrade hint, PEX request, BFT round state and votes, initial block and exam requests) is one function used by both transports.
   4. Self-connection: close without penalty; for an outbound dial, record the dialed address as a self alias and exclude it from persistent reconnects, PEX dials and tried-table collision probes. Duplicate identity: step 5 applies as written (keep the registered connection, close the new one, no tie-break, no penalty). Simultaneous mutual dials may close both streams; recovery relies on the existing reconnect path, measured at 1000 of 1000 trials converged, slowest 152 ms.
   5. Transport: queued frames are written through the session; the writer keeps its priority classes, count and byte quotas, stall timeout and close-on-first-error, with the progress deadline applied to the ciphertext including the tag. Reads use the idle timeout while waiting for a length prefix and the frame timeout counted from its receipt. Sync read-ahead (§4.6) charges the declared ciphertext length including the tag to the shared 128 MiB budget; a frame handed back to the read loop keeps its original body deadline, and the receive `seq` advances only after authentication.
   6. One-shot clients (exam bundle fetch, baseline delta sync, reconnect probe) handshake as initiator with a fresh ephemeral identity per connection and are never registered; the serving side treats them as ordinary inbound connections.
   7. Scoring (one score per connection, IP ban at threshold): `ErrHandshakeProtocol`, `ErrHandshakeAuth` and `ErrSessionProtocol` score 50 and close; `ErrHandshakeRejected` scores 0 and counts as rejected/incompatible; `ErrHandshakeTimeout` scores 0; `ErrFrameAuthFailed` and `ErrNonceExhausted` close without scoring, since on-path tampering also causes them; self and duplicate connections close without scoring. Scores do not accumulate across connections from one IP (a known gap, as in v10).
   8. Amendments to ruling 7.5: (a) every `MsgHello` rejection check of ruling 7.3 wraps its own sentinel under `ErrHandshakeRejected` (`ErrRejectNetworkID`, `ErrRejectProtocolVersion`, `ErrRejectPolicyHash`, `ErrRejectGenesisHash`, `ErrRejectNodePubKey`, `ErrRejectEphKEMPub`, `ErrRejectEphXPub`), and callers classify with `errors.Is`, never with message text. `ErrRejectEphXPub` is currently unreachable, because X25519 accepts every fixed 32-byte `EphXPub`, but it keeps every rejection typed. A local configuration error before any I/O wraps `ErrHandshakeRejected` without a field sentinel. (b) The peer closing the connection at any point of the handshake is `ErrHandshakeClosed`, also wrapping `ErrHandshakeV11`, scores 0 and does not mark the address incompatible. A close is EOF, unexpected EOF, or a reset (Unix `ECONNRESET`, `ECONNABORTED`, `EPIPE`; Windows `WSAECONNRESET`, `WSAECONNABORTED`). A peer that rejects us can only show this by closing, and v10 does not penalize it. Precedence: a timeout is classified first; a violation in a frame already received (type, order, duplicate, length, or decoding, including a decoder EOF inside a complete frame) remains `ErrHandshakeProtocol` even if the peer then closes; when the `MsgHello` writer fails and closes the socket, the reader's `net.ErrClosed` is classified by the original write error.

### 4.3 PEX Bounds & DNS Seeds (`p2p/discovery.go`)

- `ValidatePeerAddr` rejects empty strings, `> 128` bytes, invalid ports (`<= 0` or `> 65535`), and wildcard IPs (`0.0.0.0`, `::`).
- Caps: `MaxKnownPeers = 256`, `MaxPEXShare = 32`, `MaxAutoDialPeers = 16`, default P2P port `9090`.
- `ResolveDNSSeeds` queries DNS `A`/`AAAA` records (`seed1.noegesis.com:9090`, `seed2.noegesis.com:9090` by default on `testnet`/`mainnet`; note public TCP seed VPS hosts are not yet deployed as of `v0.9.x`).

### 4.4 Layer 1 In-Block Exam Payload (`Phase A2` Interim — **SUPERSEDED BY `SPEC-004`**)

> **TRUST ASSUMPTION & SUPERSESSION WARNING**:
> In Phase A2 (`v0.9.x`), external HTTP Atom/GitHub fetching is **strictly removed from consensus (`applyBlock`)**. Before proposing height `H_exam + 1`, the scheduled proposer assembles the exam off-consensus (filtered strictly by `PublishedUnix > Block[H_commit].Header.TimestampUnix` per §3.5) and embeds `Block.ExamPayload{Name, CanaryTokens, FullTokens}` directly in the `H_exam + 1` block body:
> - **Hard Size Cap**: `4 * (len(CanaryTokens) + len(FullTokens)) <= MaxBlockExamBytes = 256 KiB` (`262,144` bytes, `ledger/block.go`), with `len(CanaryTokens) >= 2` and `len(FullTokens) >= 2`.
> - **Zero-I/O Consensus Verification**: At `height <= H_exam`, `ExamPayload` MUST be `nil` and `Header.ExamRoot` MUST be zero. At `height == H_exam + 1`, except for the certified technical-testnet case in §4.4.1, `applyBlock` validates `ExamPayload`, checks `CanonicalExamRoot(epoch, PrevHash, CanaryHash, FullHash) == Header.ExamRoot` (rejecting mismatches with `ErrExamRootMismatch`), and calls `FinalizeFutureReality` strictly from the in-block bytes—enabling 100% offline replay from `blocks.log` alone. At `H_exam + 2 .. H_final`, `ExamPayload` MUST be `nil` and `Header.ExamRoot` MUST match the locked epoch root.
> - **Remaining Trust Assumption**: The `H_exam + 1` proposer still selects which bytes enter `ExamPayload` (a malicious proposer who is also a miner can bias Layer 1, `docs/ARCHITECTURE-DIRECTION.md §1.4-A`).
> - **Phase B Resolution**: `SPEC-004` deletes proposer-chosen `ExamPayload` and `MsgExamBundle`, replacing them with on-chain `TxExamData`, a slashed validator commit-reveal beacon, proposer-neutral weighted sampling, `10%` trimmed paired comparison, and `25%` Layer 2 formal verification weight.

#### 4.4.1 Certified no-exam settlement (Wire `v11`, technical testnet only)

This exception applies only to verified genesis with `network_id = "noegesis-techtest-1"`
and the §3.1 technical-testnet policy. It overrides the mandatory payload at
`H_exam + 1` in §§4.4 and 4.5.8 only as defined below. It does not apply to
devnet, ordinary testnet, mainnet, v10 or the Phase B oracle. All operators
MUST agree on the rules before creating a fresh technical-testnet genesis.
Never enable this rule in place on a running chain.

1. **What is attested.** The certificate proves that validators representing
   strictly more than two thirds of the active voting power reported insufficient
   usable material. It cannot prove global absence on the Internet. A proposer
   alone cannot authorize this outcome. The live-feed requirement, cutoff,
   source policy and 1,536-byte full / 192-byte canary targets still apply.
   Static fallback, a shortened exam and an empty exam are forbidden.
2. **Local reporting policy.** After committing `H_exam`, each participating
   validator may independently attempt the same live collection and bundle
   verification as a fresh proposer, off consensus. Use the certified
   `H_commit` timestamp as the strict lower bound on publication time and the
   certified `H_exam` hash for assembly. Require a valid nonempty configuration
   of allowlisted feeds. Attempt all configured feeds within the existing
   15-second collection budget. Unavailable or timed-out feeds contribute
   no artifacts. Report only if the normal assembly of the usable artifacts
   returns insufficient sources or insufficient bytes, and the validator
   knows of no usable full bundle for that slot. Missing configuration,
   invalid policy, internal errors and an unverified bundle are not grounds
   to report. Recheck the slot before signing. A successful collection MUST
   be used by a fresh proposer that holds it. No local HTTP result, timeout
   or operator clock participates in block validity.
3. **Signed statement.** Let `H = H_exam + 1`, `E` be its epoch, `G` the
   genesis hash, `P` the hash of the committed block at `H_exam`, and `T`
   the nonnegative Unix timestamp of the committed block at `H_commit`.
   Derive every field from the verified chain and schedule, never from
   an untrusted report. A validator at height `H` signs the following 88 bytes
   using its registered ML-DSA-65 key and the distinct context
   `noegesis/v1/sig/no-exam`:

   ```text
   Statement = G[32] || be64(E) || be64(H) || P[32] || be64(T)
   Report    = Statement || ValidatorAddr[32] || Signature[3309]
   ```

   The statement is independent of round and proposer. A report is neither
   a Tendermint vote nor a lock. It does not authorize a proposal by itself,
   bar a later valid exam vote, or count toward a QC. Repeating the statement
   is idempotent. Reporting alone does not trigger slashing or a reward.
4. **Gossip.** Reserve `MsgNoExamReport = 0x19` for this network only.
   Its authenticated v11 plaintext is the type byte followed by exactly
   3,429 report bytes. Reject other lengths before signature work. Accept
   reports only for the current slot, with the exact local statement and
   an address in `V_H`. Verify the signature against that member's key
   before admitting it. Ignore stale, future and duplicate reports without
   retaining them. Invalid copies cannot suppress a later valid report.
   Retain at most one verified report per member, at most 256 in total.
   Relay newly admitted reports once. On authenticated reconnect or round
   change, offer the current set to the peer in address order, coalescing
   outstanding offers. Use an independent per-peer token bucket in each
   direction (burst 16, refill 4 reports per second) and the existing
   bounded send queue. Pace outgoing offers, drop excess incoming reports
   before verification and never consume consensus vote tokens. Clear
   pending offers and reports on height change. Reports are not part of
   sync pages and are never needed to replay a committed block.
5. **Certificate and commitment.** Add an optional byte string
   `NoExamCertificate` to the technical-testnet block body, shared by
   proposals, finalized blocks, persistence and replay. Zero length means
   absent. A present value has exactly this canonical encoding, with no
   trailing bytes or alternative representations:

   ```text
   Certificate = Statement || be32(n) ||
                 concat_{i=0..n-1}(ValidatorAddr_i[32] || Signature_i[3309])
   NoExamRoot  = DomainHash("noegesis/v1/no-exam-root", Certificate)
   ```

   Require `1 <= n <= len(V_H) <= 256` and exact length `92 + 3341*n`
   (maximum 855,388 bytes). Check bounds before allocating or verifying.
   Addresses MUST be strictly ascending by raw bytes. Reject duplicates,
   unknown members, a wrong statement or any invalid signature, including
   entries after quorum. Use the pre-execution `V_H` and checked integer
   arithmetic. Require `3 * signedPower > 2 * totalPower`, with each member
   counted once. The existing total-power cap bounds both products. Do not
   infer a quorum from a count, a peer identity or the proposer signature.

   Encoding vector only (the dummy signature MUST fail verification):
   `G = 0x01*32`, `E = 1`, `H = 217`, `P = 0x02*32`, `T = 1700000000`,
   `n = 1`, address `0x03*32`, signature `0x04*3309`. The certificate is
   3,433 bytes and `NoExamRoot = 87084836c19912077ccf391442daf0715a80d971b8ed6673aa2f7c06fa3494bf`.
6. **Block selection and validation.** At `H` exactly one of a valid
   `ExamPayload` and a valid certificate MUST be present. Keep the normal
   `CanonicalExamRootV1` for an exam. In the certificate case require a
   nonzero `Header.ExamRoot = NoExamRoot`. Before `H` both fields are absent
   and the root is zero. After `H` through `H_final` both fields are absent
   and the chosen root stays locked. Reset it for the next epoch. A fresh
   proposer with a usable full bundle MUST prefer the exam. Otherwise it
   may propose a certificate only with quorum. Without either, follow the
   ordinary round progression and keep trying collection. An existing POL
   re-proposal preserves the exact locked block. A validator MUST validate
   the proposed branch from chain data and block bytes alone, regardless of
   its own feed results. Tendermint proposal, PBTS, lock, POL, prevote,
   precommit and QC requirements are unchanged. A certificate never replaces
   the QC for the block.
7. **Resource and fault boundaries.** Count the complete certificate and
   envelope in proposal and finalized-block size checks and the existing
   page byte budget. Preserve the QC reservation and all transaction,
   evidence and frame limits. Reserve the certificate before selecting
   transactions. No sidecar or network lookup is required. For §4.5.8 the
   body gate checks branch presence, bounded encoding and the exact root.
   A missing, substituted, truncated or altered certificate that fails
   this gate is Case A. Reject an invalid proposal before voting. Check
   statement, membership, ordering, signatures and power before applying
   any state change. A semantically invalid certificate committed by a
   valid QC with matching body commitments is Case B. A relay cannot cause
   a fatal halt by changing bytes outside the signed commitment.
8. **Settlement.** On the certified branch, record `P` and `NoExamRoot`
   in the epoch engine, set the no-exam flag, leave both exams absent and
   enter the ordinary reveal phase. Do not call the legacy nil-payload
   path that leaves the root zero. Reject reveal and challenge transactions
   for this epoch, including in the decision block. Continue all phase
   lengths and timestamp floors. Ordinary transfers, validator operations,
   evidence and fees retain their normal rules. At `H_final`, return every
   locked candidate bond exactly once, including for non-revealers. Zero
   bonds need no transfer. Do not refund fees, mint, select a winner, change
   the incumbent model, impose a non-reveal penalty or advance the ratchet.
   Commit the normal post-state and start the next epoch on schedule.
   Replay and restart MUST reproduce the disposition and balances without
   querying feeds. Rejected blocks leave all state unchanged.
9. **Acceptance.** Exercise equal-power four-validator and unequal-power
   committees, exact two-thirds rejection, a three-of-four success, duplicate
   and unknown members, wrong contexts, cross-genesis and stale-slot replay,
   a forged trailing signature and both/neither payload cases. Test the
   maximum certificate, frame and paging boundaries, interrupted gossip,
   a delayed valid exam and a POL re-proposal. With unavailable feeds, run
   through settlement, restart and late replay, then restore feeds and
   complete a normal exam in the next epoch. Compare state roots, supply,
   bonds, burned fees and baseline hashes. A single proposer with missing
   feeds cannot force stagnation. Without a quorum of reports or a usable
   exam, progress is not guaranteed. Preserve all existing nontechnical
   network rules and goldens.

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
4. **Height → ValidatorSet Mapping (CometBFT `H + 2` Pipeline Delay, Retention Window & Non-Empty Committee Invariant)**: All proposals, prevotes, precommits, `POLPrevotes`, and QCs for height `h` MUST be validated against `ValidatorSetAtHeight[h]`. Following CometBFT, BFT mode (single genesis-staked mode in Wire `v11`) MUST start with a non-empty genesis committee (`ErrEmptyValidatorSet` otherwise); `Chain` maintains both the active committee `V_{h+1}` (`Validators`) and the pre-committed next-height committee `V_{h+2}` (`NextValidators`, never `nil` in BFT mode), both committed in `BlockHeader.StateRoot`. Nodes MUST retain historical `ValidatorSetAtHeight[h]` for at least `Schedule.EpochDuration()` heights behind tip (S5) so unexpired equivocation evidence can always be verified against the exact committee active at `ev.Height`. Any validator-set mutation (`TxValidatorStake`, `TxValidatorUnstake`, or in-block `Block.Evidence` slashing) executed in block `h` takes effect starting at height **`h + 2`** (never `h + 1`), preventing a proposer from self-staking in block `h` to retain proposer priority at `h + 1`, and ANY mutation (including unstaking or slashing the last validator) that would empty the validator set MUST be rejected by the single whole-block check of §3.8.2 item 4: the block is invalid, while the evidence and transactions themselves remain valid.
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

#### 4.5.6 CometBFT PeerRoundState Vote Gossip, LastCommit, VoteSetMaj23/VoteSetBits & `WireFrameHash` Mempool Rejection Cache (Wire `v11`)

1. **Per-Peer `PeerRoundState` Vote & LastCommit Gossip (`p2p/bft_consensus.go`, `p2p/peer.go`, Round-8 P1 #9)**:
   - Each authenticated `peerConn` maintains a CometBFT `PeerRoundState` tracking the peer's latest announced consensus `(Height, Round, Step, LastCommitRound)` alongside a height-scoped known-vote set `(Height, Round, VoteType, ValidatorAddr, BlockHash)`.
   - Nodes announce their current `(Height, Round, Step, LastCommitRound)` via `MsgNewRoundStep (0x13)` upon completing `MsgHelloAuth` and on every consensus height, round, or step transition (including block commit / catch-up sync).
   - **Height- & Round-Filtered Vote Selection**: Both immediate fan-out (`BroadcastBFTVote`) and periodic vote gossip (`GossipCurrentBFTVotes`) MUST filter votes by `pc.prsHeight == vote.Height`, prioritize votes matching `pc.prsRound` (plus `>= pc.prsRound` skip-threshold votes), and mark a vote as sent on `pc` **only** when `pc.prsHeight == vote.Height`.
   - **LastCommit Precommit Gossip**: When `pc.prsHeight == localHeight - 1` (peer is exactly one height behind local tip), the node MUST gossip the committed `LastCommit` (`QC.Votes` precommits from committed block `localHeight - 1`) to `pc` so the lagging peer can finalize `localHeight - 1` without waiting for a full block sync round-trip.
   - **VoteSetMaj23 & VoteSetBits Repair Path (`0x15` / `0x16`, S4 DoS Bounds)**:
     - Whenever a node observes a `+2/3` majority (`>= QuorumPower`) of prevotes or precommits for `(Height, Round, VoteType, BlockHash)`, it sends `MsgVoteSetMaj23{Height, Round, VoteType, BlockHash}` to peers at `Height` whose known votes may lag.
     - **Per-Peer Rate Limit, Height/Round Window & Bounded Single-Reply Dedup (S4)**:
       1. Both `MsgVoteSetMaj23` and `MsgVoteSetBits` MUST be gated by a per-peer token-bucket rate limiter (default burst `16`, sustained `4 msg/s`; excess messages are dropped and penalized).
       2. Incoming `MsgVoteSetMaj23` and `MsgVoteSetBits` MUST ONLY be accepted for `Height ∈ [curHeight - 1, curHeight + 1]` AND `Round <= ledger.MaxBFTRound` (`4096`); messages with `Round > MaxBFTRound` MUST be rejected and penalized, and messages outside the height window MUST be ignored without allocating or replying.
       3. For each connected peer, a node MUST reply to `MsgVoteSetMaj23` (with `MsgVoteSetBits`) and to `MsgVoteSetBits` (with missing votes) **at most once per `(Height, Round, VoteType, BlockHash)` tuple** (tracked per peer in a bounded set capped at **`MaxVoteSetDedupPerPeer = 4096`** entries and cleared when consensus advances height; once the cap is reached at the current height, additional repair queries from that peer are ignored without allocating).
     - Upon receiving a valid, in-window, un-replied `MsgVoteSetMaj23`, a peer replies with `MsgVoteSetBits{Height, Round, VoteType, BlockHash, BitArray, BitCount}`, where `BitCount == len(ValidatorSetAtHeight[Height].Validators)` and bit `i` (LSB-first in `BitArray[i/8]`) is `1` iff the peer already possesses validator `i`'s vote for `(Height, Round, VoteType, BlockHash)`.
     - Upon receiving a valid, in-window, un-replied `MsgVoteSetBits`, the sender validates `BitCount == len(ValidatorSetAtHeight[Height].Validators)` and `len(BitArray) == (BitCount+7)/8` (penalizing malformed bitmaps) and sends ONLY the missing votes (`bit == 0`) that it holds locally.
   - **Monotonic PeerRoundState & Immediate Catch-Up Push**: `MsgNewRoundStep` rejects invalid fields (`Height == 0`, `Round > MaxBFTRound`, `Step > StepPrecommit`) with peer penalty and ignores stale backward `(Height, Round, Step)` regressions. When `MsgNewRoundStep` advances `pc.prsHeight`, `pc`'s per-height known-vote set is cleared and missing votes (or `LastCommit` precommits if `pc.prsHeight == localHeight - 1`) are pushed immediately.
   - **Pre-Verification Deduplication Before Validator-Set Lookup (Zero Per-Vote Deep Copy)**: Upon receiving `MsgPrevote`/`MsgPrecommit`, the node checks `(Height, Round, VoteType, ValidatorAddr, BlockHash)` against its active-height vote log **before** acquiring the chain lock or fetching the validator set. For non-duplicate votes and gossip ticks, `p2p/` reuses a per-height immutable cached `*ledger.ValidatorSet` keyed by `(Height, TipHash)` (plus `ValidatorsHash` at height 0) populated via single-flight under a lock rather than deep-copying `ValidatorSet` on every vote. If `BlockHash` differs for the same `(Height, Round, VoteType, ValidatorAddr)`, `VerifyBFTVote` still executes so equivocation is detected, admitted to `EvidencePool`, and gossiped via `MsgEvidence`.
   - **Invalid Signature Penalty**: Any vote with an invalid ML-DSA-65 signature (or unknown validator) increments the sending peer's DoS penalty score (`penalizePeer`).
2. **Wire-Frame Mempool Rejection Cache (`WireFrameHash`, `p2p/peer.go`)**:
   - Because `Tx.ID()` commits to `Sender` (address) rather than raw `SenderPubKey` wire bytes, keying `rejectedTxLRU` by `Tx.ID()` allows a peer to poison the cache with a mismatched `SenderPubKey` and suppress the genuine transaction.
   - `rejectedTxLRU` MUST therefore be keyed by the raw `MsgTx` wire-frame payload digest **`WireFrameHash = DomainHash("noegesis/v0/wire-tx-frame", wirePayload)`** (distinct from the consensus full-transaction commitment **`Tx.WTxID()`** in §4.5.8, which hashes canonical language-neutral `CanonicalTxBytes(tx)` for `Header.TxRoot`).
   - Cache hits MUST be silently dropped with **zero peer penalty** so honest relayers forwarding a previously rejected payload are never penalized or banned.

#### 4.5.4 Wire `v11` BFT Messages (`p2p/wire.go`)

| `msgType` | Name | Canonical Fields & ML-DSA-65 Signing Domain |
| :---: | :--- | :--- |
| `0x0C` | `MsgProposal` | `ProposalMsg{Height, Round, ValidRound, Block, POLPrevotes, Proposer, ProposerPubKey, ProposerSig}`. Domain: `"noegesis/v0/bft-proposal"`, context `"noegesis/v0/sig/bft-proposal"`. |
| `0x10` | `MsgPrevote` | `BFTVoteMsg{Height, Round, VoteType=0x01, BlockHash, Vote}` (`BlockHash == [32]byte{}` encodes `nil`). Domain: `"noegesis/v0/bft-vote"`, context `"noegesis/v0/sig/bft-commit"`. |
| `0x11` | `MsgPrecommit` | `BFTVoteMsg{Height, Round, VoteType=0x02, BlockHash, Vote}` (`BlockHash == [32]byte{}` encodes `nil`). Domain: `"noegesis/v0/bft-vote"`, context `"noegesis/v0/sig/bft-commit"`. |
| `0x12` | `MsgEvidence` | `EvidenceMsg{Evidence *ledger.EquivocationEvidence}` (gossips verified BFT double-sign evidence between independent `EvidencePool`s; no sender/nonce/fee). |
| `0x13` | `MsgNewRoundStep` | `NewRoundStepMsg{Height, Round, Step, LastCommitRound}` (CometBFT `PeerRoundState` height/round/step advertisement for height/round-filtered vote & LastCommit gossip). |
| `0x14` | `MsgHelloAuth` | `HelloAuthMsg{KEMCiphertext, Signature}` (Step 2 STS hybrid X25519 + ML-KEM-768 + ML-DSA-65 handshake authentication; §4.2). |
| `0x15` | `MsgVoteSetMaj23` | `VoteSetMaj23Msg{Height, Round, VoteType, BlockHash}` (CometBFT `+2/3` vote-set majority claim for repair). |
| `0x16` | `MsgVoteSetBits` | `VoteSetBitsMsg{Height, Round, VoteType, BlockHash, BitArray, BitCount}` (CometBFT compact validator-index bit-vector repair reply). |
| `0x19` | `MsgNoExamReport` | Technical testnet only, fixed-length signed report (§4.4.1). |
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

#### 4.5.8 Full Block-Body Byte Commitment & Fatal vs. Peer-Fault Classification (Wire `v11`, S3)

To guarantee that no malicious relay can mutate any non-committed byte of a `+2/3`-finalized block to trigger a false fatal halt on honest nodes, Wire `v11` commits **every byte of the block body** into `BlockHeader` commitments and strictly separates **peer fault** from **fatal consensus divergence**:

1. **Full Injective Wire Transaction Hash (`Tx.WTxID()`) as `Header.TxRoot` Leaves (S3-1, S3-2)**:
   - In Wire `v9`/`v10`, `Header.TxRoot` hashed `Tx.ID() = DomainHashFields(DomainTx, signBytes, Signature)`, which omitted `SenderPubKey` as well as `Commitment.{MinerAddr, MinerPubKey, Signature}`, `Reveal.{MinerAddr, MinerPubKey, Nonce, ClaimedSteps, Signature, Brain.Name}`, and any type-irrelevant struct fields — allowing a relay to smuggle a payload (such as attaching `Reveal` or `ChallengeEpoch = 99` onto a `TxTransfer`) without changing `TxRoot` or `Block.Hash()`.
   - In Wire `v11`, `Tx.ID()` (`txid`) remains the stable user/mempool lookup identifier, while **`Header.TxRoot` MUST commit `Tx.WTxID()`** (distinct from `p2p/`'s raw-frame `WireFrameHash` rejection-cache key in §4.5.6) for every transaction in `Block.Txs`:
     ```text
     Tx.WTxID()    = DomainHash("noegesis/v1/wtxid", CanonicalTxBytes(tx))
     Header.TxRoot = ComputeMerkleRoot([tx.WTxID() for tx in Block.Txs])
     ```
     where `CanonicalTxBytes(tx)` is a **full injective deterministic big-endian serialization of the ENTIRE `ledger.Tx` struct regardless of `tx.Type`** (in `ledger/`, zero `encoding/gob` dependency, `lenBytes(b) = be32(len(b)) || b`). Every scalar field is always encoded and every optional pointer carries an explicit 1-byte presence tag (`0x00` = `nil`, `0x01` = non-nil followed by all sub-fields):
     ```text
     CanonicalTxBytes(tx) =
         uint8(tx.Type) ||
         tx.Sender[32] ||
         lenBytes(tx.SenderPubKey) ||
         be64(tx.Nonce) ||
         be64(tx.Fee) ||
         lenBytes(tx.Signature) ||
         tx.To[32] ||
         be64(tx.Amount) ||
         optCommitment(tx.Commitment) ||
         optGenesisTicket(tx.GenesisTicket) ||
         optReveal(tx.Reveal) ||
         be64(tx.ChallengeEpoch) ||
         be32(tx.ChallengeTier)
     ```
     where:
     - `optCommitment(c)`: `0x00` if `c == nil`; else `0x01 || c.MinerAddr[32] || lenBytes(c.MinerPubKey) || be32(c.Tier) || be64(c.Epoch) || be64(c.Bond) || c.Commitment[32] || lenBytes(c.Signature)`.
     - `optGenesisTicket(g)`: `0x00` if `g == nil`; else `0x01 || g.MinerAddr[32] || be64(g.Epoch) || be32(g.Tier) || g.CommitHash[32] || be64(g.PowNonce)`.
     - `optReveal(r)`: `0x00` if `r == nil`; else `0x01 || r.MinerAddr[32] || lenBytes(r.MinerPubKey) || be32(r.Tier) || be64(r.Epoch) || r.Nonce[32] || be64(uint64(r.ClaimedCanaryLoss)) || be64(uint64(r.ClaimedFullLoss)) || r.ClaimedTraceRoot[32] || be32(len(r.ClaimedSteps)) || concat(r.ClaimedSteps) || lenBytes(r.Signature) || optBrain(r.Brain)` (note: `r.Nonce` is the full 32-byte `[32]byte` array `crypto.NonceSize = 32`, NOT `be64`).
     - `optBrain(b)`: `0x00` if `b == nil`; else `0x01 || lenBytes(CanonicalNOEv2Bytes(b))` (where `CanonicalNOEv2Bytes` conforms strictly to `SPEC-006 §6.1.1`, including leading UTF-8 BOM rejection).
   - **Consensus transaction bytes (Wire `v11` only)**. For each encodable transaction, `EstimateTxBytes(tx)` MUST equal `len(CanonicalTxBytes(tx))`. Block builders and validators MUST sum this value once per transaction and reject a sum above `MaxBlockTxBytes` (8,388,608 bytes) with `ErrBlockTooLarge`. The separate framing and committee reservations below still apply at assembly. A transport encoding, compressed size, or the size of a signing digest cannot substitute for this count. Use checked unsigned arithmetic for lengths, products and sums. Reject an unencodable value, a count or length that cannot fit its prefix, or arithmetic overflow with `ErrInvalidTxPayload` before accepting a transaction or block. Wire v10 replay keeps its existing rules.

     All lengths below are bytes. `L(x) = 4 + len(x)` includes a big-endian length prefix. Array counts use the number of elements. Each absent pointer costs exactly one byte. For present values use the corresponding expression in field order, even when a scalar is zero.

     ```text
     T(tx) = 1 + 32 + L(SenderPubKey) + 8 + 8 + L(Signature) + 32 + 8
             + C(Commitment) + G(GenesisTicket) + R(Reveal) + 8 + 4
     C(nil) = G(nil) = R(nil) = B(nil) = 1
     C(c) = 1 + 32 + L(c.MinerPubKey) + 4 + 8 + 8 + 32 + L(c.Signature)
     G(g) = 1 + 32 + 8 + 4 + 32 + 8
     R(r) = 1 + 32 + L(r.MinerPubKey) + 4 + 8 + 32 + 8 + 8 + 32
            + 4 + 32*len(r.ClaimedSteps) + L(r.Signature) + B(r.Brain)
     B(b) = 1 + 4 + NOE(b)
     NOE(b) = 8 + 4 + L(UTF8(b.Name)) + 4 + P(b.Program) + 4
              + sum(4 + 4 + 1 + 4 + 4*len(t.Values) for t in b.Weights.Tensors)
     P(p) = 4 + 4 + 4*len(p.RegisterDims) + 4 + 2*len(p.StateRegs)
            + 2 + 4 + 18*len(p.Instructions)
     ```

     **Normative byte-count goldens** using the exact `WTxID` inputs below (encoding fixtures, independent of signature or unused-field validity):

     | Input | C | G | R | T |
     | --- | ---: | ---: | ---: | ---: |
     | Clean transfer or the same transfer with `ChallengeEpoch = 99` | 1 | 1 | 1 | 120 |
     | Witnessed bootstrap commit | 101 | 85 | 1 | 304 |
     | Witnessed reveal (`P = 40`, `NOE = 96`, `B = 101`) | 1 | 1 | 310 | 429 |
     | Same reveal with `StateRegs = [0]` (`P = 42`, `NOE = 98`) | 1 | 1 | 312 | 431 |

     Adding a claimed step adds 32 bytes. Each additional state-register index adds two bytes, including repeated indices. Tensor values occupy four bytes each in the v2 container regardless of the inference format.

     This count is not an upper bound on the gob wire size. Independently of this rule, a producer MUST NOT propose, and a validator MUST NOT prevote or precommit for, a block whose encoded QC-less size exceeds `MaxFrameBytes` minus the message envelope, the committee-sized QC/POL reservation and 4 KiB. The measured size MUST be identical on every node for the same block and MUST NOT depend on process history. This is a pre-finality voting rule: it MUST NOT be applied to blocks that already carry a valid QC, or to local WAL replay. A builder MUST skip a transaction that does not fit the remaining budget and continue with later candidates. Nodes SHOULD refuse mempool admission to a transaction that cannot fit an otherwise empty block.
     - **Architect Rulings for Transaction Byte Counting (Wire `v11` Plan item 03)**:
       1. Until the cutover the count is `ledger.EstimateTxBytesV11(tx) (uint64, error)` in `ledger/txbytes_v11.go`; at Plan item 22 it becomes the `EstimateTxBytes` of this rule. v10 `EstimateTxBytes` (mempool ordering, v10 assembly and validation) is unchanged until then and is never called by `v11` code. The count follows the formula above field by field, without calling `CanonicalTxBytes` or encoding the brain, using checked unsigned arithmetic.
       2. It counts bytes only and does not judge encodability (UTF-8, BOM, name length); encodability is step (c) of `VerifyTxV11`, which block execution reaches for every transaction. Errors: `nil` → `ErrNilTx`; a count or length above `2^32 - 1`, `uint64` overflow, or a non-nil brain whose `Program` or `Weights` is `nil` (where the formula is undefined) → `ErrInvalidTxPayload`. Invariant: whenever `CanonicalTxBytes(tx)` succeeds, the count equals its length; the tests check this on more than 2,000 deterministic random transactions of all seven types.
       3. `CheckBlockTxBytesV11(txs)` sums in order and stops at the first error: a `nil` transaction or a count error is returned as is; sum overflow → `ErrInvalidTxPayload`; a running sum above `MaxBlockTxBytes` → `ErrBlockTooLarge`, without counting later transactions. A sum equal to the limit is valid. Reference sizes with real ML-DSA-65 keys and signatures: 5,373 bytes for a transfer, stake, unstake or challenge without optional payloads; 10,726 for a commit; 10,810 for a bootstrap commit; 10,771 for a reveal with no steps and no brain. 1,561 such transfers (8,387,253 bytes) fit; 1,562 (8,392,626 bytes) do not.
       4. `ExecuteBlockV11` runs this check after its `nil`, height and empty-committee checks and before step 1 (signing window), so an oversized block costs no signature verification and leaves the bonding and committee state unchanged. `AssembleBlockV11` has no separate byte rule: it replays execution with the same budget for each candidate, so a candidate that does not fit the remaining budget is skipped and later candidates are still considered, as required above. Assembly and validation therefore apply one rule.
       5. Outside item 03: mempool rejection of a transaction that cannot fit an empty block (a SHOULD; there is no `v11` mempool yet, Plan items 16 and 22), the `gob` frame and committee reservations (Plan item 16), and a per-block transaction count limit (the `v11` path has none and item 03 adds none).
   - **Relay Smuggling Resistance, `CanonicalTxBytes` Encode Failure & NEW Wire `v11` Unused-Field Rule (R4)**:
     - Because `CanonicalTxBytes(tx)` encodes every field unconditionally, any relay modification or smuggling of an unused field (e.g., attaching `Reveal` or setting `ChallengeEpoch = 99` on a `TxTransfer`) alters `Tx.WTxID()` and fails the Pre-Execution Gate's `Header.TxRoot` check (classified cleanly as **Case A — Peer Fault**, never Case B fatal).
     - **`CanonicalTxBytes` Encoding Failure**: If `CanonicalTxBytes(tx)` returns an encoding error (for example, an unencodable `Reveal.Brain`, `NameLen > 1024`, invalid UTF-8, or leading UTF-8 BOM in `.noe` v2), the transaction is **statelessly invalid** (`ErrInvalidTxPayload`): rejected at mempool/tx admission and classified as **Case A — Peer Fault** in the Pre-Execution Gate (never Case B fatal).
     - **NEW Wire `v11` Stateless Unused-Field Rule**: Prior to Wire `v11`, `ledger.VerifyTx` did not reject populated unused fields (e.g., a `TxTransfer` carrying `Reveal` and `ChallengeEpoch = 99` returned `nil`). Starting with **Wire `v11`** (listed in the §4.1 Cutover Changelog), `ledger.VerifyTx` MUST reject any transaction whose unused fields for `tx.Type` are non-zero or non-nil (`ErrInvalidTxPayload`), strictly according to the normative table below (all 7 types use the common envelope fields `Type`, `Sender`, `SenderPubKey`, `Nonce`, `Fee`, `Signature`):

       | `TxType` | Name | Type-Specific Used Fields | Unused Fields (MUST be zero / `nil`) |
       | :---: | :--- | :--- | :--- |
       | `0x01` | `TxTransfer` | `To`, `Amount` | `Commitment`, `GenesisTicket`, `Reveal`, `ChallengeEpoch`, `ChallengeTier` |
       | `0x02` | `TxCommit` | `Commitment` | `To`, `Amount`, `GenesisTicket`, `Reveal`, `ChallengeEpoch`, `ChallengeTier` |
       | `0x03` | `TxReveal` | `Reveal` | `To`, `Amount`, `Commitment`, `GenesisTicket`, `ChallengeEpoch`, `ChallengeTier` |
       | `0x04` | `TxChallenge` | `ChallengeEpoch`, `ChallengeTier` | `To`, `Amount`, `Commitment`, `GenesisTicket`, `Reveal` |
       | `0x05` | `TxBootstrapCommit` | `Commitment`, `GenesisTicket` | `To`, `Amount`, `Reveal`, `ChallengeEpoch`, `ChallengeTier` |
       | `0x06` | `TxValidatorStake` | `Amount` | `To`, `Commitment`, `GenesisTicket`, `Reveal`, `ChallengeEpoch`, `ChallengeTier` |
       | `0x07` | `TxValidatorUnstake` | `Amount` | `To`, `Commitment`, `GenesisTicket`, `Reveal`, `ChallengeEpoch`, `ChallengeTier` |

     - **Architect Rulings for Unused-Field Validation (Wire `v11` Plan item 04)**:
       1. One exported entry point, `ledger.VerifyTxV11(tx)`, is the complete Wire `v11` stateless validity predicate and replaces `ledger.VerifyTx` at the cutover (Plan item 22). The unused-field check itself stays unexported.
       2. Fixed order, stopping at the first failure: (a) `tx == nil` → `ErrNilTx`; (b) unused-field check: `tx.Type` outside `0x01..0x07` → `ErrInvalidTxPayload`, otherwise the unused columns of the table above are checked in table order and the first non-zero one is reported as `ErrInvalidTxPayload` naming the type and the field; (c) a `CanonicalTxBytes(tx)` encode error is returned as is (it already wraps `ErrInvalidTxPayload`); (d) the v10 `VerifyTx` checks (address derivation, signature, per-type used-field checks) are reused verbatim. Structural checks precede cryptography, so a smuggled field never costs a signature verification. The reveal-signature change of Plan item 02b touches step (d) only.
       3. "Zero" per column: the scalars `Amount`, `ChallengeEpoch` and `ChallengeTier` are `0`; `To` is 32 zero bytes; the pointers `Commitment`, `GenesisTicket` and `Reveal` are `nil`. A non-nil pointer to a zero-valued struct is non-zero and MUST be rejected, consistent with the presence tags of `CanonicalTxBytes` (Plan item 02). The envelope fields (`Type`, `Sender`, `SenderPubKey`, `Nonce`, `Fee`, `Signature`) are outside this check.
       4. In the Wire `v11` execution path, step 2 (transactions) of block execution calls `VerifyTxV11` on every transaction before applying it; any failure rejects the whole block atomically, leaving the bonding state and the committee state (including `ValidatorSigningInfo`) unchanged. This makes the `v11` path verify transaction signatures, matching v10 block application. Block assembly drops failing candidates through its existing per-candidate replay; the resulting quadratic number of signature verifications is a known cost left to Plan item 16 (proposal byte budget).
       5. Until the cutover, v10 `ledger.VerifyTx` is unchanged: a signed `TxTransfer` with `ChallengeEpoch = 99` still returns `nil` under v10, and a test locks this.

   - **Normative `Tx.WTxID()` Golden Vectors** (independently reproducible via `go run ./spec/testdata/gen_spec003_v11_vectors.go`):
     - **`TxTransfer` (all optional payloads `nil`)** — inputs: `Type = 0x01`, `Sender = 0x11*32`, `SenderPubKey = 0x22*4`, `Nonce = 7`, `Fee = 1000`, `Signature = 0x33*4`, `To = 0x44*32`, `Amount = 500000`, `Commitment = nil`, `GenesisTicket = nil`, `Reveal = nil`, `ChallengeTier = 0`:
       - Clean (`ChallengeEpoch = 0`): `fe6c8730a6002d18b57ccfdb2ece6b96694405326333ceea230ba8cae716c04a`
       - Smuggled (`ChallengeEpoch = 99`): `12b54e8b403e2d27ed8b1f82f8983b9cad7ee2f27d1b1d912462b2352df2f87a` (distinct digest → `TxRoot` mismatch → Peer Fault)
     - **Witnessed `TxBootstrapCommit` (non-nil `Commitment` + non-nil `GenesisTicket`)** — inputs: `Type = 0x05`, `Sender = 0x11*32`, `SenderPubKey = 0x22*4`, `Nonce = 8`, `Fee = 0`, `Signature = 0x33*4`, `To = 0x00*32`, `Amount = 0`, `Commitment = {MinerAddr=0x11*32, MinerPubKey=0x22*4, Tier=0, Epoch=1, Bond=0, Commitment=0x55*32, Signature=0x66*4}`, `GenesisTicket = {MinerAddr=0x11*32, Epoch=1, Tier=0, CommitHash=0x55*32, PowNonce=42}`, `Reveal = nil`, `ChallengeEpoch = 0`, `ChallengeTier = 0`:
       - `WTxID_v1_bootstrap_commit`: `4e79acb97b7a5431873b48c2d748b80fe6f967e401f34ffe6e63e0fb1ef48bb8`
     - **Witnessed `TxReveal` (non-nil `Reveal` + `ClaimedSteps` + non-nil `.noe` v2 `Brain`)** — inputs: `Type = 0x03`, `Sender = 0x11*32`, `SenderPubKey = 0x22*4`, `Nonce = 9`, `Fee = 1000`, `Signature = 0x33*4`, `To = 0x00*32`, `Amount = 0`, `Commitment = nil`, `GenesisTicket = nil`, `Reveal = {MinerAddr=0x11*32, MinerPubKey=0x22*4, Tier=0, Epoch=1, Nonce=0x77*32, ClaimedCanaryLoss=12345, ClaimedFullLoss=67890, ClaimedTraceRoot=0x88*32, ClaimedSteps=[0x91*32, 0x92*32], Signature=0x99*4, Brain=CanonicalNOEv2("foo", 96 B, SHA-256 7565d2e5...)}`, `ChallengeEpoch = 0`, `ChallengeTier = 0`:
       - `WTxID_v1_reveal_witnessed`: `6b3b3fce22cb5662e1f7b3b71dc11f82a7805265fb08514d081faa9abf512726`
     - **Same witnessed `TxReveal` with `Brain.Program.StateRegs = [0]`** (`NOE = 98`, `T = 431`; every other input unchanged):
       - `WTxID_v1_reveal_stateregs`: `bcc574878cfe11db88e08116c050ed9d0f311c39106753bd72f7fce88f738500`
2. **Full-Field Commitment Audit Across Remaining Block Components (S3-3, R6)**:
   - **`Block.Evidence` (`Header.EvidenceHash`)**: `EquivocationEvidence.Hash()` commits every field in fixed order under `"noegesis/v1/equivocation-evidence"` via `DomainHashFields`, including both `VoteA.ValidatorAddr` and `VoteB.ValidatorAddr`, and `Header.EvidenceHash = ComputeMerkleRoot([ev.Hash() for ev in Block.Evidence])` (exact field order and golden vectors in §3.6, reproducible via `go run ./spec/testdata/gen_spec003_v11_vectors.go`: single-entry `ev.Hash() = 3423723361f636b4135296cfc4d4ae15461287d30763b332328c9b88cf9fd43e`, `Header.EvidenceHash = 98f0cf0b81d10faf831d3ef0b647697f83ca1b9b1d3ee2256e75ecfd8aca91de`).
   - **`Block.LastCommit` (`Header.LastCommitHash`, CometBFT Deterministic Commit Proof, Round-14 B-1)**:
     Because current-height `Block.QC` stays outside `BlockHeader.Hash()` (§4.5.1 #2), any two nodes can legitimately hold distinct `> 2/3` signer subsets in `Block_H.QC.Votes`. Therefore, `Block.QC.Votes` MUST NEVER enter consensus state transitions (`ApplyBlock` / `ValidatorSigningInfo`). Instead, following CometBFT, every BFT block at height `H >= 2` carries **`Block.LastCommit *QuorumCertificate`** (a canonical commit-round `QuorumCertificate` for `Block_{H-1}` whose `Votes` are sorted strictly ascending by `Vote.ValidatorAddr` with zero duplicates) committed directly inside `BlockHeader.LastCommitHash`:
     ```text
     EmptyLastCommitHash = DomainHash("noegesis/v1/last-commit-empty")

     ComputeLastCommitHash(lc):
       if lc == nil (required iff H == 0, H == 1, or non-BFT devnet):
         return EmptyLastCommitHash
       else (required for H >= 2 in BFT mode; Votes sorted strictly ascending by ValidatorAddr):
         return DomainHash("noegesis/v1/last-commit",
             be64(lc.Height) ||
             be32(lc.Round) ||
             lc.BlockHash[32] ||
             be32(len(lc.Votes)) ||
             concat_{v in lc.Votes}(v.ValidatorAddr[32] || lenBytes(v.Signature)))
     ```
     - **Validity rules, Proposer Inclusion & Block-Size Budget (`MaxActiveValidators` / `MaxCommitBytes`)**:
       - At `H == 0` and `H == 1` (since `Block_0` has no QC), `Block.LastCommit` MUST be `nil` and `Header.LastCommitHash == EmptyLastCommitHash`.
       - At `H >= 2` (in BFT mode), `Block.LastCommit` MUST be non-nil, `LastCommit.Height == H - 1`, `LastCommit.BlockHash == Header.PrevHash`, `LastCommit.Round <= MaxBFTRound`, `LastCommit.Votes` strictly ascending by `ValidatorAddr` (zero duplicates; `nil` precommits are never included), `VerifyQuorumCertificate(V_{H-1}, GenesisHash, Header_{H-1}, Block.LastCommit)` MUST succeed, and `ComputeLastCommitHash(Block.LastCommit) == Header.LastCommitHash`.
       - **Proposer Inclusion Recommendation**: When assembling `Block_H` (`H >= 2`), the block proposer **SHOULD** include **all** valid commit-round precommits for `Header_{H-1}.Hash()` received before proposing (not merely a minimal `> 2/3` subset), maximizing online signing credit for active validators.
       - **Active Validator Cap (Cosmos `MaxValidators = 256`) & CometBFT `LastCommit` / `QC` Size-Budget Deduction**: Each ML-DSA-65 `CommitVote` occupies `~3.34 KiB` (`32 B` address + `3,309 B` signature + framing); at ~1,250 validators a full block + `LastCommit` would overflow `MaxFrameBytes` (`16 MiB`). Wire `v11` enforces BOTH:
         (a) **Cosmos-style top-`MaxActiveValidators = 256` active BFT set selection** (bounding `LastCommit` and `QC` each to `<= ~880 KiB <= MaxCommitBytes = 1 MiB`): `TxValidatorStake` is **NEVER rejected** for active-set capacity (preventing low-stake seat squatting and intra-block unstake/stake ordering divergence). At the end of `ApplyBlock(H)` (using the post-transaction, post-evidence, post-unbonding, and — at `H_final` — post-sunset state), take all addresses `v` NOT in `TombstonedValidators` with `ActivePower(v) = BootstrapValidatorStakes[v] + ValidatorStakes[v] > 0`, sort strictly by **`ActivePower(v)` descending, then raw 32-byte `Address` ascending**, and select the **top `256`** to form `V_{H+2}` (which is then ordered ascending by `Address` for `ValidatorSet.Hash()`). Unselected addresses (`rank > 256`) retain their bonded stake in ledger state with zero voting power and, if they later rise back into the top `256`, follow the existing `SPEC-005 §5.2` exit/re-entry signing-window reset rule. Genesis validation enforces `len(genesis_committee) <= 256` (`ErrCommitteeTooLarge`, §3.8.2).
         (b) **CometBFT `MaxDataBytes` / `MaxCommitBytes` Block-Size Budget Deduction**: Define **`MaxBlockTxBytes = 8 MiB` (`8,388,608` bytes)** as the consensus cap on the sum of canonical transaction bytes (`EstimateTxBytes(tx)`, §4.5.8). When assembling `Block_H`, block assembly separately deducts the `LastCommit` overhead (sized by `V_{H-1}`: `LastCommitBytes(len(V_{H-1}))`) AND the **`QC`/`POL` overhead (sized by `V_H`: `QCBytes(len(V_H))`)** plus header, evidence, exam, envelope, and 4 KiB margin so the encoded QC-less proposal obeys the independent pre-finality wire-size rule above; fitting within `MaxFrameBytes` (`16 MiB`) is guaranteed by that pre-finality encoded-size rule rather than by the `8 MiB` consensus transaction byte count.
       - `ValidatorSigningInfo` updates are executed as **Step 1 of `ApplyBlock(B_H)`** (`H >= 2`, Cosmos `BeginBlock` order) reading **strictly** from this header-committed `B_H.LastCommit` (`SPEC-005 §5.2`), guaranteeing identical `StateRoot_v1` across every node regardless of which `Block_H.QC` subset each node observed.
     - **Normative `LastCommitHash v1` Golden Vectors** (reproducible via `go run ./spec/testdata/gen_spec003_v11_vectors.go`):
       - `EmptyLastCommitHash_v1` (`lc == nil`): `e338a9190598890fe842d8ebe6c7030476605a87c4fe37d9b3694234a76e49e7`
       - `LastCommitHash_v1_sample` (`Height=1, Round=0, BlockHash=0xab*32, Votes=[{0x11*32, 0x21*4}, {0x22*32, 0x22*4}]`): `b76ee7b1e86b78a846c910589ad04e2715776076285964cb00e3be8100900002`
     - **Architect Rulings for LastCommit Validation (Wire `v11` Plan item 11)**:
       1. `ComputeLastCommitHash` is a pure encoding of `lc` in its given order: it never sorts, deduplicates, or verifies signatures (ordering and signatures are checked by the validity rules, never by the hash commitment). A non-nil `lc` with zero votes is encoded under `"noegesis/v1/last-commit"` with `be32(len(Votes)) = 0` and never equals `EmptyLastCommitHash`; a `nil` and an empty `Votes` slice inside a non-nil `lc` encode identically.
       2. Until the 380-byte Wire `v11` header lands (Plan item 15a), LastCommit validation takes explicit inputs instead of a header type: the block height `H`, `Header_H.PrevHash`, `Header_{H-1}.Round`, `GenesisHash`, `V_{H-1}` (taken from the retained committee history, §3.8.2), and `Block_H.LastCommit`. It never takes or reads `Block_H.QC`. For `H >= 2` the checks run in this fixed order and stop at the first failure: (a) `lc != nil` and `V_{H-1}` is non-empty; (b) `lc.Height == H - 1`; (c) `lc.BlockHash == Header_H.PrevHash`; (d) `Header_{H-1}.Round <= lc.Round <= MaxBFTRound`; (e) `lc.Votes` strictly ascending by raw 32-byte `ValidatorAddr`; (f) every vote's address is in `V_{H-1}` and its ML-DSA-65 signature verifies under `ContextBFTCommit` over the commit-vote signing bytes for `(GenesisHash, lc.Height, lc.Round, lc.BlockHash)`, so a `nil` precommit always fails here; (g) the summed voting power of the signers is `>= V_{H-1}.QuorumPower()`. These are exactly the checks of `VerifyQuorumCertificate(V_{H-1}, GenesisHash, Header_{H-1}, lc)` plus the ordering rule (e).
       3. In single-proposer devnet mode, §3.8.4 requires `lc == nil` and `EmptyLastCommitHash` at every height.
       4. Every semantic LastCommit failure wraps both `ErrInvalidLastCommit` and the specific error, so that fatal-vs-peer-fault classification (§4.5.8 #3, Plan item 17) can recognize LastCommit failures: two adjacent votes with the same address report `ErrDuplicateVote`, any other ordering violation reports `ErrInvalidBlock`, an address outside `V_{H-1}` reports `ErrUnknownValidator`, insufficient power reports `ErrInsufficientQuorum`, and every other failure reports `ErrInvalidBlock`. The ordering rule is enforced by the Wire `v11` check itself; the Wire `v10` `VerifyQuorumCertificate` is not changed.
   - **`Block.ExamPayload` (`Header.ExamRoot`, `ExamRoot v1`, Phase A2 interim)**:
     - Define token-sequence digest `evalvm.Exam.Hash(tokens)`:
       ```text
       Exam.Hash(tokens) = DomainHash("noegesis/v0/exam", be32(len(tokens)) || concat_{t in tokens}(be32(t)))
       canaryHash        = Exam.Hash(CanaryTokens)
       fullHash          = Exam.Hash(FullTokens)
       ```
     - Define **`CanonicalExamRootV1`** (Wire `v11`), which **replaces `protocol.ComputeCanonicalExamRoot`** across both `protocol.EpochEngine.FinalizeFutureReality` and `ledger.BlockExamPayload.CanonicalExamRoot` so `EpochEngine.ExamRoot()` and `BlockHeader.ExamRoot` share one identical v1 formula:
       ```text
       CanonicalExamRootV1(epoch, futureBlockHash, canaryHash, fullHash, name) =
           DomainHashFields("noegesis/v1/exam-root",
               be64(epoch),
               futureBlockHash[32],
               canaryHash[32],
               fullHash[32],
               UTF8(name))
       ```
       - **Exact `name` Source in Both Paths (R6)**: `BlockExamPayload.Validate()` MUST enforce `1 <= len(Name) <= 256` and valid UTF-8 (removing the legacy empty-name `"block-exam"` rewrite), and `BlockExamPayload.FullExam()` MUST set `evalvm.Exam.Name = BlockExamPayload.Name` verbatim. In `protocol.EpochEngine.FinalizeFutureReality(futureBlockHash, canaryExam, fullExam)`, the `name` input passed to `CanonicalExamRootV1` MUST be taken strictly from **`fullExam.Name`** (requiring `1 <= len(fullExam.Name) <= 256` and valid UTF-8), guaranteeing `EpochEngine.ExamRoot() == BlockExamPayload.CanonicalExamRoot(...)` unconditionally.
     - **Normative `ExamRoot v1` Golden Vector** (reproducible via `go run ./spec/testdata/gen_spec003_v11_vectors.go`; inputs: `epoch = 1`, `futureBlockHash = 0x05*32`, `CanaryTokens = [1, 2]`, `FullTokens = [1, 2, 3, 4]`, `Name = "ep1-exam"`):
       - `CanaryExamHash = 26793b111b3453ec1db5d149cbcba1dd39f2fdc022943127157bd727678a7830`
       - `FullExamHash   = 430e4c83e1db4dfdf8d5ad85a8fd7805d953bc1f1b5910b90c4d38e523c92321`
       - `ExamRoot_v1    = b2f8e627b94b9965fb3fe2988a6e1bef369b20a1eab1355631dcfb5dd37e4608`
     - **Architect Rulings for `ExamRoot v1` (Wire `v11` Plan item 06)**:
       1. Name rule (`MaxExamNameBytesV11 = 256`, sentinel `ErrInvalidExamName`): `1 <= len(name) <= 256` counted in bytes, not characters, and valid UTF-8 as decided by the strict decoder of Plan item 02 (`evalvm.IsValidUTF8`; consensus packages never import `unicode/utf8`). NUL, a BOM and whitespace are valid UTF-8 and are not additionally rejected.
       2. `CanonicalExamRootV1` checks the name first and, on failure, returns the zero hash and the error without hashing. Its field order is canary before full, the reverse of v10 `ComputeCanonicalExamRoot` (full before canary). `canaryHash` and `fullHash` remain `Exam.Hash(tokens)` and never cover names.
       3. Ledger path: `BlockExamPayload.ValidateV11()` runs every v10 `Validate()` check and then the name rule, wrapping failures in `ErrExamPayloadInvalid`. `BlockExamPayload.CanonicalExamRootV11(epoch, futureBlockHash)` takes the name from `BlockExamPayload.Name` directly, never through `FullExam().Name`, so the legacy `"block-exam"` rewrite cannot reach `ExamRoot v1`. There are no `v11` variants of `CanaryExam()` / `FullExam()`: once `ValidateV11` passes, `FullExam().Name == Name`; the rewrite itself is deleted at the cutover (Plan item 22).
       4. Engine path: `EpochEngine.FinalizeFutureRealityV11` runs the stage check, then the v10 input checks (zero future block hash, `nil` exam, zero steps), then the name rule on `fullExam.Name` only (the canary's name carries a `-canary` suffix and is never committed), wrapping a name failure in `ErrInvalidExam`. All checks and the root computation precede any state change: on failure the stage stays `StageCommit`, `ExamRoot()` stays zero, and a retry with valid input succeeds. v10 `FinalizeFutureReality` shares the implementation with its own root function; its behaviour and errors are unchanged.
       5. The equality required by R6 above is stated precisely as: for every payload `p` that passes `ValidateV11` and every `(epoch, futureBlockHash)`, `FinalizeFutureRealityV11(futureBlockHash, p.CanaryExam(), p.FullExam())` followed by `ExamRoot()` equals `p.CanonicalExamRootV11(epoch, futureBlockHash)`.
       6. Boundary test vectors (same inputs as the golden above except `Name`; recomputed by an independent Python implementation and fixed in the `TestV11_06_` tests):
          - `Name = "a"` (1 byte): `3b34d6d0ee94fa426584ce2eebd6a9846c4defc753e31ff2ffaf20d189301230`
          - `Name = "通"×85 + "a"` (exactly 256 bytes; `"通"` encodes as `e9 80 9a`): `ac39e27b52718fcdc81549e47f0e78e55e40ce23f9c82d706b4458e94310e754`
          - v10 `ComputeCanonicalExamRoot` on the same inputs (unchanged by Wire `v11`): `dd1b99d7f2c079b9f23642fbf2bd15364eeeadb648cdee2a250e11565d0fbcbd`
     - **Architect Rulings for the 380-Byte Header and Commitment Checks (Wire `v11` Plan item 15a)**:
       1. `BlockHeaderV11.Encode()` follows the §5.3 layout: 380 fixed bytes, then `ExamRoot` (32 bytes) only when non-zero, then `0xFF || be32(Round)` only when `Round > 0`. The valid lengths are exactly 380, 385, 412 and 417. `Hash()` keeps the existing domain `"noegesis/v0/block-header"`, because `genesis_hash` (§3.8 #2) and the genesis goldens were computed with it; no `v1` header domain is introduced.
       2. `DecodeBlockHeaderV11` rejects with `ErrInvalidBlock`: any other length (including the v10 lengths 316, 321, 348 and 353), an explicitly encoded all-zero `ExamRoot`, a round marker other than `0xFF`, an explicitly encoded `Round = 0`, and trailing bytes. No v10↔v11 conversion functions exist.
       3. `ComputeTxRootV11(txs)` is the Merkle root of the `WTxID`s. An empty list gives `ComputeMerkleRoot(nil)`; a `nil` element or a `WTxID` error returns an error and no root.
       4. Gate step 3 is split by who can cause a failure. `VerifyBodyCommitmentsV11(header, body, examSlot)` checks only what a relay can alter, in this order: `TxCount`, `TxRoot`, `EvidenceHash`, `LastCommitHash` (hash comparison only; `ValidateLastCommitV11` checks signatures, height and quorum), then the exam payload. Every failure wraps both `ErrInvalidBlock` and `ErrBodyCommitmentMismatch`, which Plan item 17 classifies as Case A. The caller supplies `examSlot`, non-nil exactly at `H == H_exam + 1`: there the payload must be present and its `CanonicalExamRootV11` must equal `ExamRoot`, except for the certified alternative in §4.4.1; elsewhere the payload must be absent and `ExamRoot` is not compared here, since a non-zero `ExamRoot` without a payload is normal in `(H_exam + 1, H_final]`. Comparing it with the epoch engine is left to Plan items 17 and 22.
       5. `VerifyChainCommitmentsV11(header, history, committee)` compares the header with local chain state taken before the block is executed, and every failure wraps `ErrInvalidBlock` and `ErrChainCommitmentMismatch`: `history.Count() == H`; `HistoryRoot == history.Root()` (`MMREmptyRoot` at `H = 0`); then the committee hashes. At `H = 0` it requires `Tip == 0` and both `ValidatorsHash` and `NextValidatorsHash` equal to the hash of `V_0`; at `H >= 1`, `Tip == H - 1`, `ValidatorsHash` equal to the hash of `V_H` and `NextValidatorsHash` equal to the hash of `V_{H+1}`. For single-proposer devnet, use §3.8.4 instead of the BFT committee checks. `StateRoot` (item 15b), `PrevHash` linkage, timestamp, proposer and the epoch/height correspondence are outside item 15a.
       6. `ValidateLastCommitForHeaderV11(h, prev, genesisHash, V_{H-1}, lc)` implements item 11 ruling 2. At `H >= 1` it first requires `prev.Height == H - 1` and `prev.Hash() == h.PrevHash`, failing with `ErrInvalidLastCommit` and `ErrChainLinkBroken` before any signature is checked, and then calls `ValidateLastCommitV11` with `prev.Round`; at `H = 0` it calls `ValidateLastCommitV11` with round 0.
   - **`Block.QC` (`QuorumCertificate` / `CommitVote`) & `ProposerPubKey` / `ProposerSig`**: Intentionally outside `BlockHeader.Hash()` so POL re-proposals preserve `BlockHash` (§4.5.1 #2). `VerifyQuorumCertificate` strictly rejects ANY duplicate `ValidatorAddr`, unknown validator, out-of-range round, or invalid ML-DSA-65 signature across ALL entries in `QC.Votes` (no unverified/extra trailing votes permitted), and `VerifyBlockProposerSig` strictly verifies `AddressFromPublicKey(ProposerPubKey) == Header.Proposer` and the proposer's ML-DSA-65 signature over `Header.Hash()`.
3. **Normative Fatal vs. Peer-Fault Classification**:
   When any node receives a BFT block `B` (via `MsgBlock` sync or `MsgProposal` + precommit quorum) for height `H = tip.Height + 1`:
   - **Pre-Execution Commitment & Authenticity Gate**:
     1. `VerifyQuorumCertificate(V_H, GenesisHash, B.Header, B.QC)` succeeds (`>2/3` of `V_H` signed `B.Header.Hash()`);
     2. `VerifyBlockProposerSig(B)` succeeds;
     3. All header body commitments match:
        - `len(B.Txs) == int(B.Header.TxCount)` AND `ComputeMerkleRoot([tx.WTxID() for tx in B.Txs]) == B.Header.TxRoot`;
        - `ComputeEvidenceRoot(B.Evidence) == B.Header.EvidenceHash`;
        - `ComputeLastCommitHash(B.LastCommit) == B.Header.LastCommitHash` (strictly the **hash commitment check** here: if `ComputeLastCommitHash(B.LastCommit) != B.Header.LastCommitHash`, a relay tampered with or truncated `B.LastCommit` → **Case A Peer Fault**; conversely, if `ComputeLastCommitHash(B.LastCommit) == B.Header.LastCommitHash` — proving `> 2/3` of `V_H` signed `B.Header` committing to these exact `LastCommit` bytes — and `B.LastCommit` subsequently fails height/order/quorum/ML-DSA-65 signature verification inside `ApplyBlock`, then `> 2/3` committed a bad block rather than relay tampering → **Case B Fatal**);
        - `B.ExamPayload` matches `B.Header.ExamRoot` (present with matching `CanonicalExamRoot` at `H == H_exam + 1` unless §4.4.1 applies, nil otherwise).
   - **Case A — Peer Fault (Recoverable)**: If **any** check in the Pre-Execution Gate above fails, the received message was corrupted, tampered with, or forged by a peer/relay. The node MUST **penalize the sending peer**, discard the corrupted copy, **NOT** halt, and re-fetch the block for `B.Header.Hash()` from other peers.
   - **Case B — Fatal Consensus Divergence / Storage Failure (Unrecoverable)**: If **all** checks in the Pre-Execution Gate pass (proving `>2/3` of `V_H` committed this exact, un-malleated block body) AND `Chain.ApplyBlock(B)` or persistent storage `Disk.AppendBlock(B)` still returns an error, the node has suffered an unrecoverable consensus divergence or disk failure. The node MUST immediately **halt BFT voting/signing**, emit the fatal error on `FatalCh` (causing the node binary to exit with non-zero code `1`), and **MUST NOT penalize the honest peer** that delivered the committed block.

#### 4.5.9 Reveal Submission Signature Coverage of `ClaimedSteps` (`Wire v11`)

In Wire `v10`, neither `RevealSubmission.signBytes()` (`"noegesis/v0/reveal-tx"`) nor `Tx.ID()` (`"noegesis/v0/tx-reveal"`) covers `RevealSubmission.ClaimedSteps`. While Wire `v11`'s `WTxID` (§4.5.8) freezes `ClaimedSteps` once a transaction is included in a block, `WTxID` does **not** prevent pre-inclusion tampering during P2P gossip or mempool admission:
- A relay can strip or flip `ClaimedSteps` on an honest miner's `TxReveal` while keeping both `RevealSubmission.Signature` and `Tx.Signature` valid; after block inclusion, a challenger calling `ChallengeProvisionalWinner` observes a step-list length or checkpoint mismatch, slashing the honest miner's entire bond and collecting half as the challenger reward.
- A relay can also append arbitrary `ClaimedSteps` entries to bloat the transaction while keeping the same `Tx.ID()`, occupying the mempool deduplication slot ahead of the honest copy.

**Normative Wire `v11` Rule (v10 Unchanged)**:
1. **Wire `v10` Compatibility**: Wire `v10` MUST NOT modify `RevealSubmission.signBytes()`, its signing domain/context, or `ChallengeProvisionalWinner`'s fraud-slashing rules; changing either is a consensus-breaking rule change.
2. **Wire `v11` Domain Separation & Signing Context**:
   - Reveal signing preimage domain: `DomainRevealTxV1 = "noegesis/v1/reveal-tx"` (`21` ASCII bytes).
   - Step-list digest domain: `DomainRevealStepsV1 = "noegesis/v1/reveal-steps"` (`24` ASCII bytes).
   - FIPS 204 ML-DSA-65 signing context (`ctx`): `ContextRevealV1 = "noegesis/v1/sig/reveal"` (`22` ASCII bytes).
3. **Domain-Separated `ClaimedSteps` Digest**:
   For `steps = r.ClaimedSteps` (`[]Hash`, where each element is 32 bytes):
   - If `uint64(len(steps)) > 0xFFFFFFFF` (`math.MaxUint32`), signing and verification MUST reject the reveal before encoding (no silent truncation).
   - `nil` and empty `[]Hash{}` encode identically (`len(steps) == 0`).
   ```text
   ClaimedStepsHash(steps) = DomainHash("noegesis/v1/reveal-steps",
       be32(len(steps)) || concat_{s in steps}(s[32]))
   ```
   Expanded byte preimage of `SHA-256`:
   `"noegesis/v1/reveal-steps" (24 B) || 0x00 (1 B) || be32(len(steps)) (4 B) || steps[0] (32 B) || ... || steps[k-1] (32 B)`.
4. **Canonical Byte-by-Byte Layout of `RevealSignBytesV1(r)` (Fixed `246` Bytes)**:
   If `r == nil` or `r.Brain == nil`, signing and verification MUST reject the reveal. Otherwise, `RevealSignBytesV1(r)` appends `be32(len(r.ClaimedSteps))` and `ClaimedStepsHash(r.ClaimedSteps)` directly after the legacy v10 fields under the new `v1` domain prefix:

   | Byte Offset | Length | Field | Encoding |
   | :---: | :---: | :--- | :--- |
   | `0..20` | `21` | `DomainRevealTxV1` | ASCII `"noegesis/v1/reveal-tx"` |
   | `21` | `1` | Domain separator | `0x00` |
   | `22..53` | `32` | `r.MinerAddr` | Raw 32-byte address |
   | `54..57` | `4` | `r.Tier` | `be32(r.Tier)` |
   | `58..65` | `8` | `r.Epoch` | `be64(r.Epoch)` |
   | `66..97` | `32` | `r.Brain.ArchHash()` | Raw 32-byte SHA-256 digest |
   | `98..129` | `32` | `r.Brain.WeightRoot()` | Raw 32-byte SHA-256 digest |
   | `130..161` | `32` | `r.Nonce` | Raw 32-byte `[32]byte` commit nonce |
   | `162..169` | `8` | `r.ClaimedCanaryLoss` | `be64(uint64(r.ClaimedCanaryLoss))` (two's-complement `int64`) |
   | `170..177` | `8` | `r.ClaimedFullLoss` | `be64(uint64(r.ClaimedFullLoss))` (two's-complement `int64`) |
   | `178..209` | `32` | `r.ClaimedTraceRoot` | Raw 32-byte SHA-256 digest |
   | `210..213` | `4` | `len(r.ClaimedSteps)` | `be32(len(r.ClaimedSteps))` |
   | `214..245` | `32` | `ClaimedStepsHash` | `ClaimedStepsHash(r.ClaimedSteps)` (32 bytes) |

   - `SignReveal` signs `RevealSignBytesV1(r)` with the miner's ML-DSA-65 private key under context `"noegesis/v1/sig/reveal"`.
   - `VerifyRevealSignature(r)` checks `r != nil && r.Brain != nil`, `uint64(len(r.ClaimedSteps)) <= 0xFFFFFFFF`, `AddressFromPublicKey(r.MinerPubKey) == r.MinerAddr`, and `Verify(r.MinerPubKey, "noegesis/v1/sig/reveal", RevealSignBytesV1(r), r.Signature)`.
   - Because `ledger.VerifyTx` calls `protocol.VerifyRevealSignature(tx.Reveal)` before mempool admission, P2P transaction gossip, and block-body validation, any relay-stripped, flipped, or step-padded `TxReveal` is rejected prior to mempool entry and block inclusion while keeping `Tx.ID()` unchanged.
5. **Normative `RevealSignBytesV1` Golden Vectors**:
   Common inputs: `MinerAddr = 0x11*32`, `Tier = 0`, `Epoch = 1`, `ArchHash = 0x55*32`, `WeightRoot = 0x66*32`, `Nonce = 0x77*32`, `ClaimedCanaryLoss = 12345`, `ClaimedFullLoss = 67890`, `ClaimedTraceRoot = 0x88*32` (exact `RevealSignBytesV1` length = `246` bytes for all cases):

   | Case | `ClaimedSteps` | `ClaimedStepsHash` | `SHA256(RevealSignBytesV1)` |
   | :--- | :--- | :--- | :--- |
   | Empty (`nil` or `[]`) | `[]` (`len = 0`) | `e8a54ed8edeed20852fe63004c8bb461494f4aacf032009dadc2969e994ad21b` | `8da0e9992434d2b7542116856c6c75968f8f5ae242561f6ed6741939a55bf413` |
   | Two steps | `[0x91*32, 0x92*32]` (`len = 2`) | `7a101a47f54418510c27d917df64721a4677139505cff9354f764fde30052538` | `103b43fb4b289674bd14eb49db3ae2d3c8a23f35a8e475e1f6ef628d09db592e` |
   | Step 0 byte 0 flipped | `[0x6e \|\| 0x91*31, 0x92*32]` (`len = 2`) | `cb5c24d2bb152b7cd3ce530fe96f0bfeccd8b8a2adc6fa49a814c1346f475f6b` | `de59635e245658d4e91a2afda1ea1a7047f0c02ef3a4159866f84353fd29a133` |

6. **Mandatory Implementation Tests (v11 Cutover PR)**:
   When implementing this rule (after `02` in the Wire `v11` split plan), the implementation PR MUST:
   - incorporate `r18repro/E/protocol/audit_r18E_steps_test.go`, replacing its `t.Skipf` with a strict assertion that `VerifyRevealSignature` rejects both `stripped` and `one-step-flipped` while `control` succeeds; and
   - update the stale `t.Skip` note in `p2p/audit_r13B2_gate_test.go` (`TestAuditR13B2_RevealClaimedStepsMalleableThroughGate`) so it accurately attributes the pre-inclusion fix to §4.5.9 (not `WTxID` alone).
7. **Architect Rulings for the `v1` Reveal Signature (Wire `v11` Plan item 02b)**:
   1. Until the cutover the `v11` functions carry a `V1`/`V11` suffix and live in `protocol/reveal_sig_v11.go`: `RevealSignBytesV1`, `ClaimedStepsHashV1`, `SignRevealV11`, `VerifyRevealSignatureV11` and `EpochEngine.SubmitRevealV11`. At Plan item 22 they become the `SignReveal` and `VerifyRevealSignature` of item 4. The v0 domain and context constants in `crypto/mldsa.go` are unchanged.
   2. The `nil` precondition of item 4 also covers `r.Brain.Program` and `r.Brain.Weights` (`evalvm.ErrNilBrain`), so `ArchHash` and `WeightRoot` are never computed on a `nil` field. `VerifyRevealSignatureV11` runs in this order and stops at the first failure: `nil` checks; step count `<= 2^32 - 1` (`ErrTooManyClaimedSteps`, checked before any step is read and never truncated); address derivation (`ErrAddressMismatch`); signature.
   3. v0 and v1 reveal signatures are deliberately not interchangeable (different domain and context); tests lock both directions.
   4. `SubmitReveal` and `SubmitRevealV11` share one implementation that differs only in the signature verifier: the stage, epoch, tier and commitment checks and candidate registration are shared and keep their order. `ledger.VerifyTxV11` step (d) uses the v1 verifier through the same shared body as v10 `VerifyTx`. No `v11` challenge entry point is added: `ChallengeProvisionalWinner` compares the registered steps and does not depend on the signature domain. The protection is that an altered reveal never reaches the engine.
   5. The reproduction file named in item 6, `r18repro/E/protocol/audit_r18E_steps_test.go`, is in neither the repository nor its history. A replacement test signs a three-step reveal and checks the unaltered, stripped, flipped, appended and swapped variants at all three entry points (`VerifyRevealSignatureV11`, `SubmitRevealV11`, `VerifyTxV11`): only the unaltered variant passes, `Tx.ID()` is identical for every variant, and the v10 entry points still accept every variant, so the known v10 gap is locked rather than silently changed. An honest reveal challenged through the full flow keeps the miner's bond, and the challenger's bond is penalized under the existing rules.
   6. Supplementary `SHA256(RevealSignBytesV1)` goldens (inputs as in item 5, changing only the listed fields): one step `[0x91*32]` → `ec88032a4ec85da3b3111d78a36667a402d8cb16c1adaa896bd6eb552b301d78`; three steps `[0x91*32, 0x92*32, 0x93*32]` → `45e6aa571be1ab4d6d97d1436804481d89da901a62000dda4592be18a427ca89`; two steps with `ClaimedCanaryLoss = -1` and `ClaimedFullLoss = -2` → `35b4acd377fc25abd2bb35613e10a8c10ab1255622295a4a5def094dade9c3c9`.

### 4.6 Transport Security, Handshake Gate, and DoS Bounds (`Wire v11`)

- **Mandatory STS + AEAD Gate**: A peer connection MUST complete both `MsgHello` (`NetworkID`, `MinPeerVersion`, `PolicyHash`, `GenesisHash`, `NodePubKey`, `Nonce`, `EphXPub`, `EphKEMPub`) and `MsgHelloAuth` (hybrid `X25519 + ML-KEM-768` STS session-bound ML-DSA-65 mutual authentication + `HKDF-SHA256` directional key derivation) within `DefaultHandshakeTimeout` (`10 s`) before ANY other message type is accepted or any `PeerID`-based deduplication occurs. Any out-of-order frame or duplicate `MsgHello` immediately disconnects and penalizes the peer. All post-handshake frames are encrypted and authenticated with **AES-256-GCM** using independent directional 96-bit counter nonces (disconnecting before counter wrap).
- **Anti-Amplification & Resource Caps**: `MsgGetBlocks` returns at most `MaxBlocksPerResponse = 128` blocks per request under a per-peer token bucket, and in Wire `v11` at most `MaxSyncPageBytes` bytes per page (Sync Paging below); inbound connections are bounded by `DefaultMaxInboundPeers = 64` and `DefaultMaxConnsPerIP = 8` (IPv6 aggregated per `/64`); frame streaming enforces `DefaultFrameReadTimeout = 15 s` with incremental `64 KiB` initial buffer allocation (no upfront `16 MiB` allocation on truncated/stalled headers); `seen` (`16,384`) and `seenTx` (`65,536`) caches are bounded FIFO ring-buffered sets; repeated invalid blocks/txs/frames or AEAD authentication failures accumulate misbehavior score (`DefaultBanThreshold = 100`) triggering disconnect + temporary IP ban (`DefaultBanDuration = 10 m`).
- **Cryptographic Layering**: Every TCP peer link provides session-bound confidentiality, integrity, and forward-secret hybrid post-quantum key exchange (`X25519 + ML-KEM-768 + ML-DSA-65 + AES-256-GCM`), while every block, transaction, and BFT vote remains independently end-to-end authenticated via FIPS 204 ML-DSA-65 signatures.
- **Architect Rulings for Sync Paging (Wire `v11` Plan item 16)**: A `MsgGetBlocks` reply of 128 blocks near `MaxBlockTxBytes` reaches about 1 GiB, far beyond the receiver's shared 128 MiB read-ahead budget (`p2p/sync_read.go`, `#148`); once the budget is exhausted the receiver stops draining the socket while it applies blocks, and the sender's write stall timeout drops a healthy late joiner. Replies are therefore bounded in bytes, not only in blocks. Before Plan item 22 these rules apply only to connections in v11 mode (§4.2 ruling 8.1); v10 behavior, bytes and scoring are unchanged, including the `newH % MaxBlocksPerResponse == 0` continuation trigger.
   1. Page and limits: a page is every `MsgExamBundle` and `MsgBlock` frame the server sends to answer one `MsgGetBlocks`, in send order, followed by exactly one `MsgBlocksEnd` (`0x17`). Page bytes are the sum of those frames' plaintext lengths (`payloadLen` of §4.1, message type byte included; `cipherLen - 16` inside the session); `MsgBlocksEnd` is not counted. A page holds at most `MaxBlocksPerResponse = 128` blocks, at most `MaxExamBundlesPerSync = 64` bundles, and at most `MaxSyncPageBytes = 2 × MaxFrameBytes = 33,554,432` page bytes. These limits have no exception: one bundle plus one block always fit, so every page makes progress. `GetBlocksMsg` is unchanged; the client does not negotiate a size.
   2. Assembly: heights ascend from `FromHeight` without gaps. Immediately before the first block of each epoch in the page, the server places that epoch's cached exam bundle if it holds one and fewer than 64 bundles are in the page. The first block and its bundle are always included. Each later block is included, together with its bundle, only if the page stays within every limit of ruling 1; otherwise the page ends before it. The server never skips a block to fit a smaller later one, never splits a block, and ends the page at its tip. Sizes are those of the exact bytes sent; the writer may encode one frame at a time and decide at each block.
   3. `BlocksEndMsg{FromHeight, LastHeight, TipHeight}`: `FromHeight` echoes the request, `LastHeight` is the height of the page's last block, and `TipHeight` is the server's tip when the page ended. It is sent only for a page with at least one block. A request with `FromHeight == 0` or `FromHeight > tip` produces no page and no `MsgBlocksEnd`; the cached-proposal resend for `FromHeight == tip + 1` is unchanged. The receiver rejects a `MsgBlocksEnd` that fails to decode or violates `1 <= FromHeight <= LastHeight <= TipHeight` or `LastHeight - FromHeight < MaxBlocksPerResponse`, scoring 35 as for a malformed `MsgGetBlocks`.
   4. Server sequencing: per connection, at most one page is in progress, from the first frame until its `MsgBlocksEnd` is handed to the session writer. A `MsgGetBlocks` that arrives while a page is in progress is queued; at most one request is queued per connection, and a further one is dropped without scoring. Queued and dropped requests consume a token of the existing per-peer bucket (`DefaultGetBlocksBurst = 8`, `DefaultGetBlocksRefillPerSec = 4`). The writer encodes page frames on demand, so the bytes held per connection stay bounded by the frame in progress.
   5. Handshake catch-up: the post-handshake fill of heights the server committed while the handshake was in flight, currently pushed without a request, is served as a page under rules 1–4 with `FromHeight` equal to the first missed height. It does not consume a token. A client request that arrives during it is queued under rule 4.
   6. Requester slots (local policy; the numbers are defaults): at most one outstanding page request per connection and at most `MaxSyncPagesInFlight = 2` per node. Every `MsgGetBlocks` counts, including the consensus gap fetch for one missing height; a request that finds no free slot waits. A request is outstanding from sending until the `MsgBlocksEnd` with the same `FromHeight` arrives on that connection, the connection closes, or `SyncPageTimeout = 60 s` passes; the timeout frees the slot without scoring. A valid `MsgBlocksEnd` that matches no outstanding request (the handshake page of rule 5, or a reply after timeout) is accepted and used only by rule 7.
   7. Continuation: on every valid `MsgBlocksEnd` the requester raises the peer's known height to at least `TipHeight`. Frames are handled in arrival order, so the page's blocks were already processed. If the local tip is at least `LastHeight`, the connection has no outstanding request, a node slot is free, and the peer's known height exceeds the local tip, the requester sends `MsgGetBlocks{FromHeight: localTip + 1}` on that connection. If the local tip is below `LastHeight`, because a block of the page was rejected or not applied, no continuation is sent from this `MsgBlocksEnd`; rejection and scoring follow §4.5.8 and Plan item 17, and other triggers resume sync.
   8. Read-ahead: while a connection has an outstanding page, the receiver keeps reading its socket until the page's `MsgBlocksEnd` and never stops because a batch reached a frame count; a page has at most 128 + 64 + 1 frames, plus interleaved control frames. The shared budget must satisfy `syncReadLimit >= MaxSyncPagesInFlight × (MaxSyncPageBytes + 193 × 16) + 2 × (MaxFrameBytes + 16)`, where the last term is headroom for frames outside requested pages (relayed blocks and proposals, a handshake page). With the defaults the right side is about 96 MiB, so `syncReadLimit` stays 128 MiB. If the budget is exhausted anyway, the hand-back to the read loop from `#148` applies; that is not a protocol violation.
   9. Required tests for Plan item 16: a late joiner syncs at least three pages of blocks near `MaxBlockTxBytes` with no disconnect and no write stall; byte boundary (the next block exceeding `MaxSyncPageBytes` by 1 byte ends the page, exactly equal is included); a 16 MiB bundle plus a 16 MiB first block form one page; the 128-block limit with small blocks; a malformed `MsgBlocksEnd` scores 35 and an unmatched valid one is accepted; a request during a page in progress is queued and a second is dropped; a timeout frees the slot; continuation follows `TipHeight` beyond the height announced in `MsgHello`; v10 mode is byte-for-byte unchanged.

### 4.7 Brain Distribution Messages (Wire `v12`, `docs/BRAIN-DISTRIBUTION-PLAN.md` D1)

> **Status: design only.** Activates with Wire `v12`. Codes `0x04`–`0x07` are redefined; `MsgBrainHave` takes `0x18`, since Wire `v11` already uses `0x14` (`MsgHelloAuth`), `0x15`–`0x16` (vote-set repair) and `0x17` (`MsgBlocksEnd`); the Wire `v11` baseline-only `MsgGetManifest` / `MsgManifest` / `MsgGetChunks` / `MsgChunks` are removed. Baseline sync uses these messages with the baseline's `WeightRoot`.

| Code | Message | Fields, in order | Bounds |
| --- | --- | --- | --- |
| `0x04` | `MsgGetTableNode` | `WeightRoot[32]`, `Level uint8`, `Index uint32` | `Level <= 10` |
| `0x05` | `MsgTableNode` | the three request fields, `Found bool`, `Entries [][53]byte`, `Proof []Hash` | at most 1,024 entries, at most 16 proof hashes |
| `0x06` | `MsgGetWeightNode` | `WeightRoot[32]`, `TensorIndex uint32`, `Level uint8`, `Index uint32` | `Level <= 10` |
| `0x07` | `MsgWeightNode` | the four request fields, `Found bool`, `Chunks [][]byte`, `Proof []Hash` | at most 1,024 chunks of at most 4,096 bytes each, at most 22 proof hashes |
| `0x18` | `MsgBrainHave` | `Roots []Hash` | at most 64 roots; only brains the sender holds completely |

Rules:

1. **Verify first.** The requester verifies a response by SPEC-006 §6.4.2 before writing anything to disk. The `n` used for verification comes from the manifest or from an already verified `TensorEntry`, never from the response.
2. **Responses.**
   - A response echoes its request fields exactly.
   - `Found = false` with empty `Entries` / `Chunks` and empty `Proof` means the responder does not hold that node. This is not a fault.
   - A response that fails verification, has the wrong count or chunk length, or does not match an outstanding request is a peer fault. The requester discards it, raises the peer's fault score and disconnects at the threshold of §4.6.
3. **What a node serves.** A node MAY serve any node it holds completely. It MUST serve the current baseline and every brain it is required to retain (SPEC-006 §6.4.8).
4. **Flow control.**
   - A requester keeps at most 16 outstanding requests per connection. A responder MAY disconnect a peer that exceeds this.
   - `MsgBrainHave` is sent after the handshake and whenever a brain completes, at most once every 10 seconds per connection.
   - Requesters spread requests across peers. They prefer attesters of the candidate (known from the chain) and peers that announced the root.
   - A peer that answers slowly or with `Found = false` is replaced. Multi-source scheduling, resumption and per-peer limits beyond these are D4 implementation details.
5. **Transport and encoding.** Messages travel inside the Wire `v11` authenticated session (§4.2) and use the §4.1 framing. Each response fits in `MaxFrameBytes`: 4 MiB of chunks plus at most 22 hashes.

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

### 5.3 Client-Verifiable On-Chain Brain Provenance, Weak-Subjectivity Checkpoint & MMR `HistoryRoot` (`GET /api/brain/provenance`, Wire `v11`, S2)

Per Consensus Invariant #8 (`AGENTS.md §2.8`), HTTP endpoints MUST NEVER sign arbitrary or on-demand responses with a validator consensus key or node identity key. Accordingly, `GET /api/brain/provenance` performs **zero cryptographic signing**, labels its raw response `verification_status = "unverified_node_response"`, and serves self-contained consensus artifacts verifiable offline against an operator-supplied **weak-subjectivity trusted checkpoint** and the block header's **Merkle Mountain Range (MMR) `HistoryRoot`**.

> **Why Weak-Subjectivity Checkpoints + MMR (Replacing Legacy Sparse Checkpoint Chains)**:
> In Proof-of-Stake BFT systems, verifying a chain starting only from Genesis (`-genesis-hash`) across a long history cannot defeat **long-range attacks**: long-unbonded historical validators can sign an entire alternate fork whose inter-checkpoint gaps are all small, yet whose signers are no longer slashable. Following CometBFT light-client security, an offline verifier MUST anchor trust to a **recent out-of-band trusted checkpoint** `(H_ckpt, Hash_ckpt)` whose timestamp is within the trusting period of the verifier's local clock (read strictly inside `cmd/`, never in consensus packages), and verify historical `commit` / `reveal` block headers via `O(log H_ckpt)` MMR inclusion proofs committed in `Header_{H_ckpt}.HistoryRoot`.

#### Canonical `BlockHeader.Encode()` Layout (`Wire v11`)

```text
[  0..  8)  Height             (be64)
[  8.. 40)  PrevHash           (32 B)
[ 40.. 48)  Epoch              (be64)
[ 48.. 56)  TimestampUnix      (be64)
[ 56.. 88)  TxRoot             (32 B — ComputeMerkleRoot([tx.WTxID() for tx in Block.Txs]), S3)
[ 88.. 92)  TxCount            (be32 — exact leaf count in TxRoot; RFC 6962 verifier bound)
[ 92..124)  EvidenceHash       (32 B — ComputeEvidenceRoot(Block.Evidence), full-field v1, S3)
[124..156)  LastCommitHash     (32 B — ComputeLastCommitHash(Block.LastCommit), Round-14 B-1)
[156..188)  StateRoot          (32 B)
[188..220)  HistoryRoot        (32 B — ZIP-221/FlyClient MMR committing [Block_0.Hash()..Block_{H-1}.Hash()], S2)
[220..252)  ValidatorsHash     (32 B — V_H.Hash() for H >= 0 in BFT mode, zero only in non-BFT mode)
[252..284)  NextValidatorsHash (32 B — V_{H+1}.Hash() for H >= 1, V_0.Hash() at H == 0 in BFT mode)
[284..316)  BaselineArchHash   (32 B)
[316..348)  BaselineWeightRoot (32 B)
[348..380)  Proposer           (32 B)
Optional suffix (canonical prefix-free):
  + 32 B  ExamRoot (present iff non-zero)
  +  5 B  0xFF || be32(Round) (present iff Round > 0)
Valid canonical lengths: 380, 385, 412, or 417 bytes.
```

The QC-based proof and the following committee and LastCommit rules apply to BFT only. For single-proposer devnet see §3.8.4.

Consensus invariants:
- At `H == 0` (Genesis, Wire `v11` BFT mode):
  - `Header_0.LastCommitHash == EmptyLastCommitHash = DomainHash("noegesis/v1/last-commit-empty")` (`e338a9190598890fe842d8ebe6c7030476605a87c4fe37d9b3694234a76e49e7`).
  - `Header_0.HistoryRoot == MMREmptyRoot = DomainHash("noegesis/v1/mmr-empty")` (`3c69af03ac97abd31b455a05ccad884a5d5566b64f16208cc9ac580d515d57d0`).
  - `Header_0.ValidatorsHash == V_0.Hash()` and `Header_0.NextValidatorsHash == V_0.Hash()` (anchoring `V_0` inside `GenesisHash = Header_0.Hash()`).
- At every height `H >= 1`:
  - `Header_H.TxCount == uint32(len(Block_H.Txs))` and `Header_H.TxRoot == ComputeMerkleRoot([tx.WTxID() for tx in Block_H.Txs])`.
  - `Header_H.EvidenceHash == ComputeEvidenceRoot(Block_H.Evidence)`.
  - `Header_H.LastCommitHash == ComputeLastCommitHash(Block_H.LastCommit)` (`EmptyLastCommitHash` at `H == 1` with `Block_1.LastCommit == nil`; valid committed `V_{H-1}` QC for `Header_{H-1}` at `H >= 2`).
  - `Header_H.HistoryRoot == MMRRoot([Block_0.Hash(), Block_1.Hash(), ..., Block_{H-1}.Hash()])`.
  - `ValidatorSet.Hash()` commits `(Address, be32(len(PubKey)) || PubKey, be64(VotingPower))` under domain **`"noegesis/v0/validator-set"`** in canonical sorted `Address` order—strictly **excluding `ProposerPriority`**, with `TotalPower <= MaxTotalVotingPower = math.MaxInt64 / 8`.
  - `Header_H.ValidatorsHash == V_H.Hash()` and `Header_H.NextValidatorsHash == V_{H+1}.Hash()`.

#### Domain-Separated MMR `HistoryRoot` Specification (Zcash ZIP-221 / FlyClient, S2)

For a sequence of `count = H` finalized block header hashes `[B_0, B_1, ..., B_{H-1}]` (`B_h = Header_h.Hash()`):

```text
MMREmptyRoot            = DomainHash("noegesis/v1/mmr-empty")
MMRLeaf(h, B_h)         = DomainHash("noegesis/v1/mmr-leaf", be64(h) || B_h[32])
MMRNode(level, L, R)    = DomainHash("noegesis/v1/mmr-node", uint8(level) || L[32] || R[32])  // level >= 1
MMRBag(leftPeak, acc)   = DomainHash("noegesis/v1/mmr-bag",  leftPeak[32] || acc[32])
MMRRoot(count, bagged)  = DomainHash("noegesis/v1/mmr-root", be64(count) || bagged[32])
```

- **Peak Construction**: Append leaves `h = 0 .. count - 1` sequentially onto a stack of `(level, hash)` peaks; while the top two peaks share the same `level`, pop right `R` and left `L` and push `(level + 1, MMRNode(level + 1, L, R))`. After `count >= 1` leaves, the stack contains `k = popcount(count)` peaks `[P_0, P_1, ..., P_{k-1}]` ordered **strictly left-to-right from tallest (`height(P_0)`) to shortest (`height(P_{k-1})`)**, corresponding to the `1`-bits of `count` from MSB to LSB.
- **Fixed Right-to-Left Peak Bagging Order**:
  - If `count == 0`: `HistoryRoot = MMREmptyRoot`.
  - If `count >= 1`: initialize `acc = P_{k-1}`; for `i = k - 2` down to `0`, set `acc = MMRBag(P_i, acc)`; finally return `MMRRoot(count, acc)`.
- **MMR Inclusion Proof (`MMRInclusionProof`) for Height `h` (`0 <= h < H_ckpt`)**:
  - Proof fields: `{PeakSiblings []Hash, LeftPeaks []Hash, RightPeaks []Hash}`.
  - The verifier deterministically derives the peak bit decomposition `peakLevels` of `count = H_ckpt`, locates the unique peak `p` covering `h` (with height `peakLevel` and subtree-local index `localIdx = h - peakOffset`), and strictly requires `len(PeakSiblings) == peakLevel`, `len(LeftPeaks) == p`, and `len(RightPeaks) == len(peakLevels) - 1 - p` (total `O(log H_ckpt)` hashes, `<= 64` hashes for any 64-bit height).
  - Starting from `cur = MMRLeaf(h, Header_h.Hash())`, for `lvl = 0 .. peakLevel - 1`: if bit `lvl` of `localIdx` is `1`, `cur = MMRNode(lvl + 1, PeakSiblings[lvl], cur)`, else `cur = MMRNode(lvl + 1, cur, PeakSiblings[lvl])`.
  - Form `allPeaks = LeftPeaks || [cur] || RightPeaks`, bag right-to-left, and assert `MMRRoot(H_ckpt, bagged) == Header_{H_ckpt}.HistoryRoot`.

#### Normative MMR Golden Vectors (`B_h = DomainHash("noegesis/v1/test-mmr-block", be64(h))`)

| `count` (`H`) | Peak Levels | `HistoryRoot` (hex) |
| :---: | :--- | :--- |
| `0` | `[]` | `3c69af03ac97abd31b455a05ccad884a5d5566b64f16208cc9ac580d515d57d0` |
| `1` | `[0]` | `c74d55ef0170c0ae2facdaee7dc057cc88fb9b014d63c90bc4f0e487114b24b7` |
| `2` | `[1]` | `eb6497b034a80ed53c622ecccfcf2d8c7529f15bb1c9861cf2bd5c8e9183ccec` |
| `3` | `[1, 0]` | `28c238fefa263b36a0845189b9a545f0d3cc15432983dd88e5e7950326d2b83d` |
| `4` | `[2]` | `8f7a4b391c64c4031c54ef97107bd59765dc6fbe80fc098d0f4ee16003e25302` |
| `5` | `[2, 0]` | `da5a0edc656ddc6f773c4cb5372815bc42b247c58a3f5f6368683d44677e828f` |
| `7` | `[2, 1, 0]` | `2b7b76bba06826a42d8e10bd6415b07eab217ada839d224e206093758249ef96` |

- Sample inclusion proof `(count = 5, h = 2)`:
  - `PeakSiblings`: `["d02683f4afbeca99200f9911868aa04c74429245fd1b7cb9797ffbd9ba545e71", "f452d89e6af79b90c90e0af27aa8e409af095c86ea03e8b967680db1e9e4a086"]`
  - `LeftPeaks`: `[]`, `RightPeaks`: `["70a94860ad903b3476658f183c29e6804680c09e2e9e932177f801340212930f"]`
- Sample inclusion proof `(count = 7, h = 5)`:
  - `PeakSiblings`: `["70a94860ad903b3476658f183c29e6804680c09e2e9e932177f801340212930f"]`
  - `LeftPeaks`: `["68a4226bfe3e9a6a32b9e5da9e46794e7a54329f4cdef40185038786e3cbc81a"]`, `RightPeaks`: `["c1398b8c749bbd7d5bf13e2f515c4da6624c1a7adc2dc0191f999a6b762d6737"]`

#### Returned Artifacts & Normative Offline Verification (`cmd/noegesis-verify-proof`, Wire `v11`, S2)

1. **API Query & Returned Consensus Artifacts**:
   - **Explicit Checkpoint Query Parameter (`?checkpoint_height=<H_ckpt>`)**: `GET /api/brain/provenance` MUST accept optional query parameter `?checkpoint_height=<H_ckpt>` (defaulting to the node's current tip height when omitted; returning `400` if invalid or `< finalized_block_height`, and `404` if `> tip.Height`) so offline verifiers can fetch MMR proofs anchored to their exact out-of-band trusted checkpoint `(H_ckpt, Hash_ckpt)` even as the node advances.
   - **Chain Identity & Checkpoint Header**: `network`, `network_id`, `genesis_hash`, `policy_hash`, `verification_status`, `checkpoint_height` (`H_ckpt >= finalized_block_height`), `checkpoint_block_hash`, `checkpoint_header_hex`, `checkpoint_validators` (`V_{H_ckpt}` non-empty `[]ValidatorPubEntry`), `checkpoint_qc` (`{height, round, block_hash, votes}`), and `genesis_mmr_proof` (proving `Header_0` with hash `genesis_hash` is leaf `0` of `Header_{H_ckpt}.HistoryRoot` when `H_ckpt > 0`).
   - Winning brain roots: `generation`, `epoch`, `arch_hash`, `weight_root`, `loss_micro_nats`.
   - On-chain `commit_tx_*`, `reveal_tx_*`, and `finalized_block_*`: canonical headers (`commit_header_hex`, `reveal_header_hex`, `finalized_header_hex`), RFC 6962 `TxRoot` inclusion proofs (over `Tx.WTxID()` with verifier-committed `header.TxCount`), and `O(log H_ckpt)` MMR inclusion proofs (`commit_mmr_proof`, `reveal_mmr_proof`, `finalized_mmr_proof`) proving each block header is committed in `Header_{H_ckpt}.HistoryRoot` (omitted only if that header's height equals `H_ckpt`).
2. **Normative Offline Verification Steps (`cmd/noegesis-verify-proof`)**:
   - **Verifier Inputs**:
     - `-genesis-hash` (or `-genesis-file`): required chain identity anchor.
     - **Out-of-Band Trusted Checkpoint** (`-trusted-checkpoint-height`, `-trusted-checkpoint-hash`): required for `"verified"` status, obtained by the operator from an independent trusted channel (block explorer, peer consensus, or own node).
     - `-trusting-period-sec` (strictly in **seconds**, `uint64 > 0`): local weak-subjectivity freshness threshold. Because unbonding is `1` epoch (`Schedule.EpochDuration()` blocks) and consensus enforces a minimum elapsed epoch duration of `MinUnbondingDurationSec = MinCommitDurationSec + MinExamDurationSec + MinRevealDurationSec + MinChallengeDurationSec` (§3.5), `TrustingPeriodSec` MUST strictly satisfy:
       ```text
       0 < TrustingPeriodSec < floor(2 * MinUnbondingDurationSec / 3)
       ```
       - **Mainnet (`MainnetPhaseDurations`)**: `MinUnbondingDurationSec = 172,800 + 43,200 + 43,200 + 43,200 = 302,400 s` (`3.5` days); upper bound `2/3 × 302,400 = 201,600 s` (`56` hours); **mainnet default = `172,800 s` (`48` hours / 2 days)**, strictly `< 201,600 s`.
       - **Testnet (`TestnetPhaseDurations`)**: `MinUnbondingDurationSec = 2 + 2 + 3 + 2 = 9 s`; upper bound `2/3 × 9 = 6 s`; **default 10-block testnet default = `5 s`**, strictly `< 6 s` (operators deploying longer-lived public testnets MUST configure larger `Min*DurationSec` in `PolicyHash` accordingly).
       - **Technical testnet (`noegesis-techtest-1`)**: `MinUnbondingDurationSec = 720 + 360 + 360 + 360 = 1,800 s`; upper bound `2/3 × 1,800 = 1,200 s`; **default `900 s` (15 minutes)**, strictly `< 1,200 s`.
     - **`MaxClockSkewSec = 600`** (`10` minutes): Noegesis offline-verifier upper bound on tolerated forward clock drift between `Header_ckpt.TimestampUnix` and the verifier's local clock (note: this is a Noegesis verifier parameter chosen for offline CLI usability, distinct from CometBFT's `10 s` default `MaxClockDrift`).
   - **Step A — Checkpoint Identity, Freshness & QC Verification**:
     1. Decode `checkpoint_header_hex`, assert `Header_ckpt.Height == H_ckpt` and `Header_ckpt.Hash() == Hash_ckpt`.
     2. If `-trusted-checkpoint-height` & `-trusted-checkpoint-hash` were supplied: assert exact match with `(H_ckpt, Hash_ckpt)` AND enforce **weak-subjectivity freshness strictly inside `cmd/noegesis-verify-proof`** (NEVER in consensus packages): `localClockUnix - Header_ckpt.TimestampUnix <= TrustingPeriodSec` AND `Header_ckpt.TimestampUnix <= localClockUnix + MaxClockSkewSec` (`MaxClockSkewSec = 600` seconds). If stale or excessively in the future, fail verification immediately.
     3. Build non-empty `V_{H_ckpt}` from `checkpoint_validators` (`TotalPower <= MaxTotalVotingPower`), assert `V_{H_ckpt}.Hash() == Header_ckpt.ValidatorsHash`, and verify `ledger.VerifyQuorumCertificate(V_{H_ckpt}, trustedGenesisHash, Header_ckpt, checkpoint_qc)` (`>2/3` of `V_{H_ckpt}`).
     4. Verify `genesis_mmr_proof` proves leaf `(h = 0, trustedGenesisHash)` in `Header_ckpt.HistoryRoot` (anchoring the checkpoint to the exact chain identity `-genesis-hash`).
   - **Step B — `O(log H_ckpt)` MMR Historical Header & Transaction Verification**:
     1. Recompute `ArchHash(model.noe)` and `WeightRoot(model.noe)` locally and assert equality with `arch_hash` and `weight_root`.
     2. For `finalized_header`, `commit_header`, and `reveal_header`: decode canonical header bytes, verify `MMR` inclusion in `Header_ckpt.HistoryRoot` (or equality with `Header_ckpt` when at `H_ckpt`), and assert `finalized_header.BaselineArchHash == arch_hash`, `finalized_header.BaselineWeightRoot == weight_root`, and `finalized_header.Epoch >= pf.Epoch`.
     3. Decode `commit_tx_base64` and `reveal_tx_base64`, verify ML-DSA-65 signatures (`ledger.VerifyTx`), pre-cutoff blind commitment binding `C_i`, `pf.Epoch == commit_tx.Commitment.Epoch == commit_header.Epoch`, `pf.Epoch == reveal_tx.Reveal.Epoch == reveal_header.Epoch`, and RFC 6962 `crypto.VerifyMerkleProofAt(header.TxRoot, tx.WTxID(), index, int(header.TxCount), proof)`.
   - **Step C — Honest Verification Status Labeling**:
     - Full verification WITH operator-supplied fresh trusted checkpoint `(H_ckpt, Hash_ckpt)` → output status **`"verified"`**.
     - Running with **`-genesis-hash` ONLY** (no out-of-band trusted checkpoint supplied) MAY execute all structural, MMR, QC, and signature checks and print the result, **BUT MUST label the output `"unverified_long_range"`** (and MUST NEVER label it `"verified"`), because without a recent weak-subjectivity checkpoint, unbonded historical validators could have forged a long-range fork.
     - Any API response or exporter that does not run offline cryptographic verification MUST remain labeled unverified (e.g. `unverified_node_response`, `unverified_local_export`); legacy `node_attested_*` labels are forbidden.

---

## 6. Normative Golden Test Vectors

Independent implementations MUST pass [`crypto/testdata/spec003_golden_vectors.json`](../crypto/testdata/spec003_golden_vectors.json) (locked by `TestSpec003GoldenVectors`) and the Wire `v11` vector suite generated by [`spec/testdata/gen_spec003_v11_vectors.go`](testdata/gen_spec003_v11_vectors.go):
- `ComputeMerkleRoot` for empty, 2-leaf, 3-leaf odd-promotion, and 4-leaf duplicated-tail non-collision cases (`ThreeLeafRoot != FourLeafDupRoot`).
- `P2MR` deterministic derivation from `masterSeed = 0102..20` (`H = 4`) → exact `mldsa_address`, `hash_root`, `p2mr_address`, and `HashOnly` signature verification under `LatticeTripwireTripped = true`.
- P2P v7 5-byte big-endian frame prefix (`0000000601`).
- Wire `v11` generator & verifier (`go run ./spec/testdata/gen_spec003_v11_vectors.go` / `-verify-genesis spec/testdata/spec003_v11_genesis_golden.json`, Go stdlib + in-repo packages `crypto`/`miner`/`protocol`, zero third-party deps): reproduces `PolicyHash` v3 (Edge & InterimDevnet with `MinSignedPerWindowBps=5000`, §3.8.1), `Tx.WTxID()` clean, smuggled, witnessed `TxBootstrapCommit`, and witnessed `TxReveal` vectors (§4.5.8), `ev.Hash()` & `Header.EvidenceHash` (§3.6), `EmptyLastCommitHash` & sample `LastCommitHash` (§4.5.8), `CanaryExamHash` / `FullExamHash` / `ExamRoot v1` (§4.5.8), `STS_TranscriptHash` & `HKDF_key_I2R`/`HKDF_key_R2I` (§4.2), `.noe` v2 BOM accept/reject vectors (`SPEC-006 §6.1.1`), and the real ML-DSA-65 canonical [`spec/testdata/spec003_v11_genesis_golden.json`](testdata/spec003_v11_genesis_golden.json) with `GenesisDocHash`, unified `StateRoot_v1`, and 380-byte `Header_0` (§3.8.2–§3.8.3).
