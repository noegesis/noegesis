# SPEC-005: Tokenomics — Baseline, Reward Metric, Evaluation Fees & Validator Economics

> **Status:** Draft. The architecture decisions here were approved on 2026-12-08 (see
> `docs/ARCHITECTURE-DIRECTION.md` §6). Every value marked *calibrate* is an initial value
> and must be tuned on the public testnet before mainnet.
> **Supersedes:** `WHITEPAPER.md` §5.2 reward formula, and the reward, bond and fee
> constants in `protocol/monetary.go`.
> **Depends on:** SPEC-001 §5.2 (`ln_q16`), SPEC-003 (transactions, timestamps), and the
> Phase A work (every winner is fully re-verified; validator slashing and unbonding).

## 0. Design Principles (normative)

1. **Cheating must have negative expected value.** A bond must be on the same order as
   the maximum gain it secures. Fixed nominal bonds are not enough.
2. **Whoever consumes compute pays for it.** Verification cost is never pushed onto the
   network at large.
3. **Mint only for progress made after launch.** No windfall for porting what already
   existed at genesis.
4. **Only Proof of Intelligence mints.** Validators are paid by fees, never by a share
   of issuance. *Amended 2026-12-08 (approved): when a mint happens, `DataShareBps` (5%)
   of it goes to the exam-data contributors in the winner's scored set; see SPEC-004
   §7.2.*
5. **Time comes from consensus.** Every time-denominated economic parameter is enforced
   by block validation.

Unchanged from the current protocol: the 21,000,000 NOE asymptotic cap, `1 NOE = 10^8 noets`,
the base release rate `α = 1/256`, the niche weights `w_c`, and the 50% burn on slashes.

*Amended 2026-12-08 (E9):* the per-epoch cap `min(1, r/r_ref)` is replaced by the
exponential reserve drawdown in §2.3. That rule is path-independent, so revealing a
large breakthrough in one epoch earns exactly what splitting it would.

---

## 1. Genesis Baseline `M_0` (decision E5-a)

The genesis baseline is **the strongest public open-weights Edge model at launch**,
not the uniform 8-bpb distribution.

### 1.1 Epoch 0: the Baseline Tournament (zero issuance)

1. **Nomination window.** Before the genesis anchor (SPEC-003 §3 fair-launch ceremony),
   anyone may nominate a model. A nomination is valid only if all of these hold:
   - Its weights were publicly downloadable before the anchor time, pinned by an
     upstream repository commit hash.
   - Its license permits redistribution of the weights.
   - It compiles deterministically with `noegesis-import` into a `.noe` within the
     Edge tier limits.
2. **Reproducible compile.** The compiler must be bit-reproducible: the same upstream
   commit and the same flags must give the same `ArchHash` and `WeightRoot` on every
   platform. Any two independent operators must get identical roots, or the nomination
   is void.
3. **Selection.** Every valid nomination is scored on an exam assembled from data that
   appeared after the anchor, using the same exam rules as normal epochs. The lowest
   `Loss_int64` becomes `M_0`. Ties go to the lowest `WeightRoot`.
4. **No reward.** Nominators receive nothing. `M_0`'s `ArchHash`, `WeightRoot` and
   upstream commit are written into `genesis.json`, and from there into the genesis hash.

### 1.2 Consequence

Porting a model that already existed at genesis earns nothing. Porting a stronger open
model **released after genesis** can still earn a reward. That is intended: the network
is meant to absorb the open ecosystem. But the reward is measured as a relative gain
over `M_{t-1}` (§2), so it is proportional, not a windfall.

---

## 2. Reward Metric: Log-Relative Improvement (decision E5-b)

### 2.1 Why the log ratio

An absolute `ΔL` in nats/byte front-loads issuance: early gains are huge, while gains
near the entropy floor are tiny. A plain ratio `ΔL / L_base` fixes the scaling, but it
rewards **splitting** one breakthrough across two epochs, because
`δ1/L + δ2/(L−δ1) > (δ1+δ2)/L`. The log ratio is **exactly additive**:

$$r = \ln\frac{L_{base}}{L_{new}}, \qquad \ln\frac{L_0}{L_2} = \ln\frac{L_0}{L_1} + \ln\frac{L_1}{L_2}$$

The metric itself is therefore split-neutral. §2.3 makes the **payout** split-neutral
as well.

### 2.2 Integer definition

Both losses are SPEC-001 `Loss_int64` values in micro-nats per byte, computed on the
**same** exam `E_t` (the baseline is re-scored every epoch):

```
require L_new > 0 and L_base > L_new
ratio_q16 = (uint64(L_base) << 16) / uint64(L_new)   // >= 65536, floor
r_q16     = ln_q16(ratio_q16)                         // SPEC-001 §5.2
```

`ln_q16` is the existing `evalvm.LnQ16`. Only integer arithmetic is used, and the result
is bit-identical on every platform.

### 2.3 Reward: Path-Independent Reserve Drawdown (amended for E9)

**Problem with a capped envelope (E9).** The v0.9 rule
`floor(w_c · U_t/256 · min(1, r/r_ref))` caps the reward at one envelope. Take a
breakthrough of `6·r_ref`:

| Strategy | Reward (Edge tier, U = 21M NOE) |
|---|---|
| Reveal in one epoch | 1 envelope ≈ 20,508 NOE |
| Drip-feed over 6 epochs at `r_ref` each | ≈ 122,747 NOE (about 6×) |

A capped rule therefore **rewards hoarding and drip-feeding** large breakthroughs,
which is exactly the behaviour the open-source ratchet exists to prevent.

**Rule.** Treat `n = r / r_unit` as the number of *standard releases* the gain is
worth, and pay all of them at once as an exponential drawdown of the reserve:

$$R(t,c) = \left\lfloor U_t \cdot \left(1 - \beta_c^{\,n}\right) \right\rfloor,\qquad \beta_c = 1 - \frac{w_c}{256},\qquad n = \frac{r}{r_{unit}}$$

This applies only if the mint conditions in §3 hold. Otherwise the reward is 0.

**Properties** (verified numerically, and to be locked by golden vectors):

1. **Path independence.** Mint `x` and then `y`, with no other tier minting in between:
   `U(1−β^x) + Uβ^x(1−β^y) = U(1−β^{x+y})`. Splitting earns **exactly** what revealing
   in one epoch earns. If other tiers mint in between, or a competitor overtakes,
   splitting earns **strictly less**. Revealing everything at once is the weakly
   dominant strategy, at every size of breakthrough.
2. **Same calibration in the normal range.** At `n = 1`,
   `R = U·(1−β) = w_c·U/256`, which equals one v0.9 envelope. For `n < 1` the reward is
   within 0.05% of the old linear rule.
3. **Reserve-safe without a cap.** `R < U_t` always holds. Even an implausible
   breakthrough draws only a small share of the reserve in the Edge tier:

   | Gain | Share of `U_t` drawn |
   |---|---|
   | `n = 19.5` (loss reduced by 63%) | 1.9% |
   | `n = 97` | 9.0% |

| Parameter | Meaning | Initial value (*calibrate*) |
|---|---|---|
| `r_min_q16` | smallest relative gain that can mint (~0.5%) | `328` |
| `r_unit_q16` | relative gain worth one standard release (~5%); replaces `r_ref` | `3361` |

### 2.4 Integer computation of `1 − β^n` (normative)

Everything is fixed-point Q48 (`2^48` = 1.0) with 128-bit intermediates
(`bits.Mul64` / `bits.Div64`). There are no floats.

```
// Per-tier constants: LAMBDA_q48[c] = floor(-ln(1 - w_bps/(256*10000)) * 2^48)
LAMBDA_q48 = { 2500: 275012212117, 3500: 385092376488, 4000: 440148606827 }
G_HALF_q48 = 110751773393743           // floor((1 - e^-0.5) * 2^48)

n_q16 = (uint64(r_q16) << 16) / uint64(r_unit_q16)      // floor
x_q48 = (n_q16 * LAMBDA_q48[c]) >> 16                    // x = n*lambda, 128-bit product

// g(x) = 1 - e^-x, computed by range reduction over halves:
k   = x_q48 >> 47                  // number of whole 0.5 steps; clamp k <= 64
rem = x_q48 - (k << 47)            // rem in [0, 0.5)
g   = taylor_1mexp_q48(rem)        // sum_{i=1..14} (-1)^(i+1) rem^i / i!, truncating each term
repeat k times: g = G_HALF_q48 + ((2^48 - G_HALF_q48) * g >> 48)
                                   // identity: g(a+b) = g(a) + (1-g(a))*g(b)

R = (U_t * g) >> 48                // 128-bit product, floor
```

- The degree-14 Taylor truncation error on `[0, 0.5)` is below `3·10^-17`, which is
  under one Q48 ULP.
- Output resolution is `U_t / 2^48`, under 8 noets at `U = 21M NOE`.
- Rounding: flooring of `n_q16` and of each term can move a split's total in either
  direction. In a prototype of this exact algorithm (3,000 random splits into 2–20
  parts, all tiers, gains up to 30 units), **splitting gained at most 9 noets**
  (`9·10^-8` NOE). It typically lost a few NOE to `n` flooring. Both effects are
  economically negligible. The tests must assert a bound of 100 noets.
- The constants above were derived with 60-digit decimal arithmetic. The implementing PR
  must regenerate them independently and assert equality in a test.

The existing `ComputeEpochReward` signature changes. It takes `(U_t, tier, r_q16)`
instead of `(remainingReserve, alphaDenom, weightBps, deltaL, deltaLMin, deltaLRef)`.

---

## 3. Mint Conditions (statistical significance)

A provisional winner mints only if **all** of these hold:

1. **Re-verification.** Consensus has recomputed the winner's full-exam `Loss_int64`
   and `TraceRoot` (Phase A7). Self-reported values are never used for reward math.
2. **Relative gain.** `r_q16 >= r_min_q16`.
3. **Significance.** The lower confidence bound of the paired improvement is at least 0,
   computed with **batch means**:
   - Split the exam byte stream into `n_b` consecutive batches of `B` bytes. Bytes are
     autocorrelated, so per-byte i.i.d. statistics are not valid.
   - For each batch `j`, let `d_j = TotalMicroNats_base(j) − TotalMicroNats_new(j)`
     (int64). The VM must therefore expose per-batch totals for both models.
   - Let `mean = Σd_j / n_b` (floor), `var = Σ(d_j − mean)² / (n_b − 1)` (use 128-bit
     accumulation), and `se = isqrt64(var / n_b)` (SPEC-002 `ISqrt64`).
   - Require `mean − Z·se >= 0`, with `Z = 3`.

   | Parameter | Initial value (*calibrate*) |
   |---|---|
   | Batch size `B` | `4096` bytes |
   | Minimum batch count `n_b` | `32` (so the full exam is at least 128 KiB) |
   | `Z` | `3` |

   **Single-Source Network Policy & Interim `v0.9` Disclosure (`protocol.PolicyForNetwork`)**:
   All binaries (`noegesis-node`, `noegesis-miner`) resolve their `NichePolicy` from one canonical registry in `protocol/monetary.go`, committed into `GenesisHash` and verified at `MsgHello` (`PolicyHash`):

   | Network ID | Constructor | Tier / Weight | Batch Size `B` × Min Batches `n_b` | Minimum Exam | Status |
   |---|---|---|---|---|---|
   | `noegesis-mainnet-1` | `DefaultEdgePolicy()` | `Edge` / `25%` | `4096 B × 32` | `128 KiB` | Normative Phase D / mainnet target |
   | `noegesis-testnet-1`, `noegesis-devnet-1` | `InterimDevnetDesktopPolicy()` | `Desktop` / `35%` | `64 B × 16` | `1,024 B` (1,536 B exam → 24 batches) | **Engineering transition only** (before Phase B `SPEC-004`) |
   | `noegesis-techtest-1` | `TechTestnetEdgePolicy()` | `Edge` / `25%` | `64 B × 16` | `1,024 B` (1,536 B exam → 24 batches) | **Technical testnet only** (Wire `v11`, zero value; see the profile below) |

   *Statistical-power warning on the interim `64 B × 16` profile:* natural-language and code bytes exhibit strong autocorrelation across sentence/function spans far longer than 64 bytes. Treating 64-byte chunks as near-independent batches **underestimates the true standard error `SE`**, inflating the false-positive rate above the nominal `Z = 3` (`0.135%`) normal tail, while a `1,536 B` total exam retains large cross-document variance (`0.149 nat/B` empirical window SD; `WHITEPAPER.md §5.3`). Consequently, `InterimDevnetDesktopPolicy()` is strictly for end-to-end engineering tests on zero-value devnet/testnet and MUST NOT be used for mainnet issuance.

   **Technical Testnet Parameter Profile (`noegesis-techtest-1`, `docs/TECH-TESTNET-PLAN.md` T1)**:
   This network tests networking, block production, committee changes, restarts, sync and upgrades. It does
   not test exams or economics, and nothing on it has value (`SPEC-003 §3.1`).

   - `TechTestnetEdgePolicy()` is `DefaultEdgePolicy()` with exactly these fields changed; every other field
     (Tier `Edge` limits, `WeightBps = 2500`, `LambdaQ48`, `RMinQ16`, `RUnitQ16`, `Z = 3`, bonds, penalties,
     free-slot cap and PoW difficulty) is identical:

     | Field | Value | Reason |
     |---|---|---|
     | `SignificanceBatchBytes` × `SignificanceMinBatches` | `64 B × 16` | See *Exam size* below. |
     | `CanarySpamMarginMicroNats` | `150,000` | Same as the interim profile: a `192 B` canary is noisy, and the mainnet `50,000` would slash honest miners as spam. |
     | `PhaseDurations` (`TechTestnetPhaseDurations()`) | blocks `144 / 72 / 72 / 72` (`EpochDuration = 360`); minimum seconds `720 / 360 / 360 / 360` | About 1 hour per epoch at a `10 s` target interval, so the bootstrap sunset can complete within two days. The floors are `5 s` per block, half the target, the same ratio as mainnet. |
     | `ExamOracleParams` | `InterimExamOracleParams()` with `DataWindowBlocks = 60`, `DataWindowMinSeconds = 300`, `BeaconRevealBlocks = 12`, `BeaconRevealMinSeconds = 60` | Sub-windows must sum to `FutureDelayBlocks = 72` (`SPEC-003 §3.8.1`); the seconds use the same `5 s` per block floor. These are Phase B parameters and have no effect before `SPEC-004`. |
     | `ExamParamSetHash` | `09db5b6a97136e042a195eaa7b35adf135561e6941eb0e62948a91c60da8e275` | Recomputed from the `ExamOracleParams` above. |

   - `TechTestnetSunsetPolicyParams()`:

     | Parameter | Value | Reason |
     |---|---|---|
     | `SunsetMinEpoch` (`K_sunset`) | `24` | About one day at the target interval (at least 12 hours at the timestamp floors). |
     | `SunsetHandoverStakeNoets` (`S_handover`) | `100_000_000_000` (1,000 NOE) | Same as `noegesis-testnet-1`: `10 × MinValidatorStakeNoets`, reachable by `>= 4` validators, ten times a lone `100 NOE` stake. It also caps total genesis bootstrap weight at 1,000 NOE-equivalent (four operators at 250 each). |
     | `SunsetMinValidators` (`N_min`) | `4` | The consensus floor, matching the `>= 4` independent operators required to open the network. |
     | `SunsetDecayEpochs` (`D`) | `12` | About 12 hours of decay; with `K_sunset = 24` the earliest completion is epoch `K_sunset + D - 1 = 35` (about 35 hours, at least 17.5 hours). |
     | `SignedBlocksWindow` (`W`) | `180` | Half an epoch (30 minutes at the target). A restart of a few minutes misses far fewer than the `90` blocks allowed, and a validator that joins mid-epoch can qualify before the next `H_final`. `W <= EpochDuration` holds. |
     | `MinSignedPerWindowBps` | `5000` | Same as mainnet and the Cosmos default. |

   - **Unbonding and evidence age.** Both are one epoch in Wire `v11` (`SPEC-003 §3.6`): `360` blocks, at least
     `1,800 s`. The light-client trusting period default is `900 s` (`SPEC-003 §5.3`).

   - **Exam size and re-verification cost.**
     - *Why not `4096 B × 32`:* before Phase B the exam travels inside the `H_exam + 1` block as uint32 tokens, capped at
       `MaxBlockExamBytes = 256 KiB` (`65,536` tokens for canary plus full). The mainnet Edge exam (`128 KiB` full plus
       `16 KiB` canary = `147,456` tokens = `576 KiB`) cannot fit. The technical testnet therefore keeps the `1,536 B` /
       `192 B` exam and the `64 B × 16` significance profile. The statistical-power warning above applies unchanged; this is
       acceptable only because the network does not test exams and its tokens have no value.
     - *Measured worst case (2026-12-18, Apple M5 Max, Go 1.27.2, one goroutine; load average 84–99 on 18 cores from other
       processes, so treat the figures as noisy upper references):* brains passing `Validate(TierEdge())` at `98.4%–100%` of
       `MaxGasPerToken = 16,384`. Among metered operators the slowest per gas is attention with `headDim = 1`
       (`10–13 ns/gas`), the fastest dense `MATVEC` (`~1.3 ns/gas`). The overall worst case is a brain that spends the 64 KiB
       memory limit on a `16,128`-token vocabulary declared as a state register: per-step cross-entropy over the vocabulary and
       per-step hashing of state registers are **not metered by gas**, and add about `197 µs` per step. Its full exam
       (`1,535` steps) took median `489–742 ms`, maximum `878 ms`; its canary (`191` steps) median `58–60 ms`, maximum `162 ms`.
     - *Budget at the minimum validator:* the reference minimum validator is 2 vCPU and 4 GiB RAM. Assuming it is `10×` slower
       than the maximum figures above, one candidate costs at most `1.6 s` (canary) plus `8.8 s` (full). An epoch with `N`
       revealed candidates costs at most `(N + 1) × 10.4 s` (the baseline included), so about `340` candidates fit in one
       nominal epoch (`3,600 s`). Candidates per epoch are `8` free slots plus bonded commitments (`>= 100 NOE` each); the
       protocol has no other cap.
     - *Not settled by this measurement:* (1) the `10×` factor is an assumption; T7 MUST measure on the actual minimum
       hardware. (2) This work runs inside the application of the stage-boundary blocks, so it delays those blocks; T2 MUST
       set BFT timeouts with this in mind and T7 MUST record boundary-block application time. (3) A per-epoch cap on
       candidates and bytes is planned in `docs/BRAIN-DISTRIBUTION-PLAN.md`, not specified here.

   - **PolicyHash v3 golden**: `662359961253eea214f30c53cacd078efaf96d186cbf81071a2998cd2d294e64` (`SPEC-003 §3.8.1`).

4. **Data availability.** The DA audit passed (SPEC-003 / Phase C). Until network DAS
   exists, this condition is **reported but not enforced**, and the status table must
   say so.

If any condition fails, the next-best re-verified candidate is tried. If none qualifies,
**zero is minted** and the baseline is unchanged.

---

## 4. Evaluation Fees, Bonds and Free Slots (decision E7, closes E1/E4)

### 4.1 Evaluation fee (non-refundable)

Every reveal pays an `EvalFee` for the canary evaluation that every validator performs:

```
EvalFee = CanaryGasUsed * GasPriceNoets(tier)
```

- `CanaryGasUsed` is the deterministic gas from the VM's canary run.
- `GasPriceNoets(tier)` is a protocol constant per tier (*calibrate*). Changing it is a
  SPEC change.
- The fee is escrowed at commit time as `MaxCanaryGas(tier) * GasPriceNoets(tier)`.
  The unused part is refunded at reveal.
- **The fee is never refunded because the miner was honest.** It pays for work that was
  actually performed.

**Winner's full-exam verification** is paid from the winner's mint:

```
WinnerPayout   = R(t,c) − FullGasUsed(winner) * GasPriceNoets(tier)
FullVerifyCost = FullGasUsed(winner) * GasPriceNoets(tier)
```

`WinnerPayout` is floored at 0. If the reward does not cover `FullVerifyCost`, the
shortfall is taken from the winner's bond. Baseline re-scoring is a protocol cost and is
paid from the same `FullVerifyCost` pool. Any remainder is not minted.

### 4.2 Validator fee pool (decision E7)

- `EvalFee` and `FullVerifyCost` go into a per-epoch **validator pool**. Nothing from
  this pool is burned.
- At `H_final`, the pool is split pro-rata by stake among the validators whose
  signatures appear in at least 2/3 of the epoch's QCs (the liveness requirement).
  Any undistributed remainder is burned.
- Fast-layer transaction fees keep the existing 50% burn / 50% proposer split.
- **Validators receive no share of PoI issuance.**

### 4.3 Bonds

| Bond | Rule |
|---|---|
| Submission bond `B_i` | `B_i >= max(B_floor, MaxFullGas(tier) * GasPriceNoets(tier))`. It covers the full verification cost if the miner turns out to be a fraudulent winner. `B_floor` = 100 NOE (*calibrate*). |
| Non-reveal penalty | 50% of `B_i`, unchanged |
| Fraud (winner whose re-verified loss ≠ claim) | 100% of `B_i`: 50% burned, 50% to the validator pool |
| Challenge bond (Phase C, optimistic mode) | Defined in the bisection SPEC. It must satisfy `B_i >= β · R_claimed`, with β ≥ 1. **Until bisection ships, every winner is re-verified and no challenge game exists.** |

### 4.4 Free entry slots (replaces first-come-first-served)

- Keep 8 free slots per epoch per tier.
- **Allocation by best work.** During the commit window, free-entry commitments carry a
  `GenesisTicket`. At `H_commit`, the 8 tickets with the **lowest ticket hash** win the
  slots. All others are void, at no cost to the submitter beyond their own PoW.
- **Difficulty floor tied to verification cost.** The minimum ticket difficulty is
  `ceil(log2(MaxCanaryGas(tier) * K_work))` bits, where `K_work` (*calibrate*) converts
  VM gas into SHA-256 work. Squatting all slots must cost at least as much compute as
  the network spends verifying them.
- Free-slot miners pay no `EvalFee`. A free-slot winner's `FullVerifyCost` is deducted
  from their mint, the same as for bonded winners.
- **Fraud cooldown (`FreeSlotFraudCooldownEpochs = 8`, *calibrate*)**: Any zero-bond
  free-slot address caught falsifying its canary or Stage 7 full-exam claim is banned
  from zero-bond `TxBootstrapCommit` slots for `8` epochs (`FreeSlotBanUntilEpoch`
  committed into `StateRoot`). Because an attacker can rotate addresses, this cooldown
  is strictly an auxiliary friction layer; the primary Sybil/DoS bound against up to 8
  extra full re-verifications per epoch is the best-work selection and verification-cost
  difficulty floor above.

---

## 5. Validator Set and Bootstrap Sunset (mitigates E3)

1. **Bootstrap committee & independent weight cap (`MaxBootstrapVotingPower`).** The genesis
   validators (`genesis_committee` self-signed via `gentx`, `SPEC-003 §3.8.2`) must be
   published in `genesis.json`, with each operator's identity disclosed in
   `docs/PUBLIC-TESTNET.md`. Genesis bootstrap weight is **strictly non-spendable**
   (`TotalGenesis = 0 NOE`; tracked in `BootstrapValidatorStakes` and
   `BootstrapUnbondingQueue`, never convertible to liquid `Balances` or `LockedBonds`).
   Cumulative initial bootstrap weight is bounded by a dedicated, separately accounted
   constant AND by the policy's handover threshold `S_handover`:
   ```text
   MinValidatorStakeNoets <= InitialBootstrapWeight <= min(MaxBootstrapVotingPower, S_handover)
   MaxBootstrapVotingPower = 10_000_000_000_000   // 100,000 NOE-equivalent (< 0.48% of MaxSupply)
   ```
   distinct from CometBFT's `MaxTotalVotingPower = math.MaxInt64 / 8` overflow guard.
   Both genesis validation (`BuildFairLaunchGenesisWithCommittee` / `VerifyGenesisFile`)
   and `NewChainWithCommittee` enforce `InitialBootstrapWeight <= min(MaxBootstrapVotingPower, S_handover)`
   (e.g., `<= 100,000 NOE` on mainnet and `<= 1,000 NOE` on testnet), so initial bootstrap
   power is strictly bounded at `<= 1x` of `S_handover`.
   Bootstrap weight can never increase after Block #0 and obeys strict conservation:
   `sum(BootstrapValidatorStakes) + sum(BootstrapUnbondingQueue) + TotalBootstrapBurned == InitialBootstrapWeight <= min(MaxBootstrapVotingPower, S_handover)`.
2. **Safe Gradual Bootstrap Sunset Exit Path (`SPEC-003 §3.8.1–§3.8.2 & §4.5.8`, R9 & Round-14/15).**
   All sunset and signing-window parameters — `K_sunset` (`SunsetMinEpoch`), `S_handover`
   (`SunsetHandoverStakeNoets`), `N_min` (`SunsetMinValidators`), `D`
   (`SunsetDecayEpochs`), `SignedBlocksWindow` (`1 <= W <= min(MaxSignedBlocksWindow = 100_000, Schedule.EpochDuration())`),
   and `MinSignedPerWindowBps` (`1..10_000`, default **`5000`** = 50%, matching Cosmos SDK
   `x/slashing`, *calibrate*) — are committed directly into `PolicyHash` v3 (`SPEC-003 §3.8.1`).

   - **Deterministic Signing Window Source, `BeginBlock` Ordering & Byte-Exact Ring-Buffer Semantics (B-1 & Round-15)**:
     Because current-height `Block.QC` stays outside `BlockHeader.Hash()`, `Block.QC.Votes`
     is NOT unique across honest nodes and MUST NEVER be read by `ApplyBlock` state
     transitions. Instead, following CometBFT, every BFT block `B_H` at height `H >= 2`
     carries header-committed **`B_H.LastCommit`** (`Header.LastCommitHash`,
     `SPEC-003 §4.5.8 & §5.3`, commit-round precommits for `Block_{H-1}` from `V_{H-1}`,
     sorted strictly ascending by `ValidatorAddr`; proposers **SHOULD** include all
     received valid commit-round precommits). `ValidatorSigningInfo` is updated
     **exclusively** from `B_H.LastCommit` (`B_0` and `B_1` have `LastCommit == nil` and
     make zero updates) and is committed into `StateRoot_v1`:
     1. **Intra-`ApplyBlock` Ordering (Cosmos `BeginBlock` Rule)**: Updating
        `ValidatorSigningInfo` from `B_H.LastCommit` (`H >= 2`) is **STEP 1 of
        `ApplyBlock(B_H)`**, executed strictly **BEFORE** evidence execution, transactions,
        epoch settlement, and `H_final` bootstrap sunset evaluation. (Thus at `H_final`,
        sunset evaluation ALWAYS sees the signing window already updated through
        `B_{H_final}.LastCommit`.)
     2. **Cross-Field Window Cap (`W <= Schedule.EpochDuration()`)**: `NichePolicy.Validate()`
        MUST enforce:
        ```text
        1 <= W = SignedBlocksWindow <= min(MaxSignedBlocksWindow = 100_000, Schedule.EpochDuration())
        ```
        (defaults: `SignedBlocksWindow = 1000` on mainnet where `EpochDuration = 10,080`,
        and **`SignedBlocksWindow = 10`** on testnet where `EpochDuration = 10`, *calibrate*).
        Bounding `W <= Schedule.EpochDuration()` ensures an offline validator drops out of
        the signing window within at most one epoch (preventing stale windows from driving
        consecutive decay steps past quorum), caps `WindowBitmap` to `ceil(W / 8) <= 12,500`
        bytes per validator, and guarantees `W * 10_000 <= 1_000_000_000` (zero `uint64`
        overflow).
     3. **Exit / Re-Entry Reset**: At Step 1 of `ApplyBlock(B_H)` (`H >= 2`), delete any
        `ValidatorSigningInfo[v]` entry whose address `v` is NOT in `V_{H-1}` (e.g.,
        unstaked, slashed, or tombstoned). If a non-tombstoned validator later re-enters
        the active set, it starts from a fresh zeroed entry (`ObservedBlocks = 0`,
        `SignedCount = 0`, all-zero `WindowBitmap`) and must re-accumulate `W` observed
        blocks.
     4. **Per-Block Ring-Buffer Update** (iterated over `v in V_{H-1}` in ascending
        `Address` order):
        - If `v` has no entry, initialize `ObservedBlocks = 0`, `SignedCount = 0`,
          `WindowBitmap = make([]byte, (W + 7) / 8)` (all zero bits; unused high padding
          bits in the final byte MUST remain `0`).
        - Compute ring slot `slot = ObservedBlocks % W` (`0 <= slot < W`), byte index
          `slot / 8`, and **LSB-first bit mask** `mask = uint8(1) << (slot % 8)` (bit `0`
          is `0x01`, bit `7` is `0x80`, matching `MsgVoteSetBits`).
        - Let `oldBit = (WindowBitmap[slot/8] >> (slot%8)) & 1` and `newBit = 1` iff
          `v.Address` is present in `B_H.LastCommit.Votes` (else `0`). A `nil` precommit
          (`BlockHash == [32]byte{}`) is never included in `B_H.LastCommit` and therefore
          counts as **absent** (`newBit = 0`) — an intentional deviation from Cosmos SDK
          (which credits `BlockIDFlagNil`).
        - If `ObservedBlocks >= W` and `oldBit == 1`, decrement `SignedCount--`.
        - Write `newBit` into `WindowBitmap[slot/8]`: if `newBit == 1`, set `|= mask` and
          increment `SignedCount++`; else clear `&^= mask`.
        - Increment `ObservedBlocks++` (`SignedCount == popcount(WindowBitmap)` holds as
          an exact invariant at every height).
     5. **Proposer Omission Caveat & Scope of Signing Window**: Because a block proposer
        only needs `> 2/3` of `V_{H-1}` votes in `LastCommit`, it may legitimately omit up
        to `< 1/3` of valid signatures (though proposers SHOULD include all received valid
        commit-round precommits). Consequently: (a) default `MinSignedPerWindowBps` is
        recalibrated to **`5000` (50%, Cosmos default)**, and (b) the signing window is
        used **EXCLUSIVELY** to decide which validators count as proven online (`Q_online`,
        `N_min`, `B_next_online`), and **NEVER** to exempt any validator from the `<= 1/3`
        concentration check below (B-3).
     6. **Architect Rulings for Signing-Window Execution (Wire `v11` Plan item 12)**:
        - (a) `ValidatorSigningInfo` is part of the bonding state: a map from address to
          `{ObservedBlocks, SignedCount, WindowBitmap}` entries held by value. Block #0 holds an
          empty map, and every copy of the state deep-copies each `WindowBitmap`.
        - (b) Block execution takes `B_H.LastCommit` as an explicit input and runs Step 1 on the
          same speculative copy as evidence, transactions and unbonding maturity, before them;
          if any later step fails, the signing window is unchanged as well. `V_{H-1}` is read
          from the retained committee history (`SPEC-003 §3.8.2`) by block execution itself,
          never supplied by the caller.
        - (c) Step 1 does not re-verify signatures, quorum, round or `BlockHash`; LastCommit
          validation (`SPEC-003 §4.5.8`) runs before block execution. Step 1 fails closed only
          on its own structural preconditions: at `H == 0` and `H == 1` the LastCommit MUST be
          `nil` and nothing is added or deleted; at `H >= 2` it MUST be non-nil, with
          `Height == H - 1` and every vote address in `V_{H-1}`. A failure wraps both
          `ErrInvalidLastCommit` and `ErrUnknownValidator` (vote outside `V_{H-1}`) or
          `ErrInvalidBlock` (any other failure). Votes outside `V_{H-1}` are never silently
          ignored. A LastCommit with zero votes records every member of `V_{H-1}` as absent.
        - (d) If an entry about to be updated has `len(WindowBitmap) != (W + 7) / 8`, the block
          is rejected with `ErrInvalidSigningInfo` and the state is unchanged. A separate
          invariant check covers every entry: bitmap length, zero padding bits in the final
          byte, `SignedCount == popcount(WindowBitmap)`, and
          `SignedCount <= min(ObservedBlocks, W)`. It is used by audits and tests and is
          independent of the dual conservation check.
        - (e) `WindowQualified(v)` below is provided by the bonding state for the sunset
          evaluation. No part of Step 1 takes or reads `Block_H.QC`.

   Let `WindowQualified(v)` hold iff `ValidatorSigningInfo[v]` exists with
   `ObservedBlocks >= SignedBlocksWindow` AND
   `SignedCount * 10_000 >= SignedBlocksWindow * uint64(MinSignedPerWindowBps)` (pure
   integer arithmetic, zero floats).

   At the end of every epoch at `H_final` (after Step 1 signing-window update, evidence,
   transactions, Stage 7 minting, and matured unbondings; strictly before
   `advanceValidatorsForNextHeight`), while `BootstrapSunsetCompleted == false`,
   consensus evaluates sunset eligibility strictly against the **Cosmos-style top-`256`
   active validator set** (`SPEC-003 §3.8.2 & §4.5.8`, `SelectActiveValidators`):
   - Let `step_next = BootstrapDecayStep + 1` (`1 <= step_next <= D`) and compute each
     bootstrap validator's hypothetical post-step remaining weight:
     ```text
     b_next(v) = min(BootstrapValidatorStakes[v], floor(BootstrapInitialStakes[v] * uint64(D - step_next) / uint64(D)))
     ```
     (for addresses without bootstrap weight, `b_next(v) = 0`).
   - **Selected Top-`256` Set (`SelectedSet_next`, matching `V_{H_final + 2}` if `step_next`
     advances)**: Take all addresses `v` NOT in `TombstonedValidators` with
     `ActivePower_next(v) = b_next(v) + ValidatorStakes[v] > 0`, sort strictly by
     **`ActivePower_next(v)` descending, then raw 32-byte `Address` ascending**, and take
     the **top `MaxActiveValidators = 256`** entries. All quantities below count **ONLY
     validators in `SelectedSet_next`**, so the denominator `B_next + TotalBondedNOEStake`
     matches the exact actual voting power of `V_{H_final + 2}` (unselected bonded stakers
     ranked `> 256` retain their stake and still count toward `MaxTotalVotingPower`
     overflow checks, but have zero voting power and are excluded from `AllBondedNOE`,
     `TotalBondedNOEStake`, `QualifyingSet`, `Q_online`, `N_min`, `B_next`, `B_next_online`,
     and the `<= 1/3` concentration check):
   - **All Selected Bonded NOE Validators (`AllBondedNOE`)**: Every `v in SelectedSet_next`
     with active real NOE stake `ValidatorStakes[v] > 0`. Let:
     ```text
     TotalBondedNOEStake = sum(ValidatorStakes[v] for v in AllBondedNOE)
     ```
   - **Qualifying Proven-Online NOE Validator Set (`QualifyingSet`)**: A validator `v` is
     included in `QualifyingSet` iff ALL of:
     1. `v in SelectedSet_next` (not tombstoned and within top `256` active validators);
     2. `ValidatorStakes[v] >= MinValidatorStakeNoets` (holds active real NOE stake);
     3. **`WindowQualified(v)`** holds (defaults: `SignedBlocksWindow = 1000` mainnet /
        `10` testnet, `MinSignedPerWindowBps = 5000` = 50%, *calibrate*).
        Offline or newly-staked validators who have not yet proven liveness across a full
        signing window (including unselected validators newly promoted into the top `256`)
        are excluded from `QualifyingSet` (making handover harder, never exempting any
        `v in AllBondedNOE` from concentration checks).
   - Let `Q_online = TotalQualifyingNOEStake = sum(ValidatorStakes[v] for v in QualifyingSet)`
     and compute BOTH post-step remaining bootstrap weight totals over `SelectedSet_next`:
     ```text
     B_next        = sum_{v in SelectedSet_next, b_next(v) > 0}(b_next(v))
     B_next_online = sum_{v in SelectedSet_next, b_next(v) > 0 and WindowQualified(v)}(b_next(v))
     ```
     (`B_next_online` counts ONLY selected bootstrap validators whose signing window proves
     online participation, preventing dead genesis bootstrap validators from inflating the
     liveness margin.)
   - **Simultaneous Handover Conditions**: Decay advances at `H_final` **if and only if
     ALL FIVE conditions hold simultaneously**:
     1. **Epoch maturation floor**: `epoch >= K_sunset` (`SunsetMinEpoch >= 1`; default
        `26` epochs, *calibrate*);
     2. **Total qualifying online NOE stake**: `Q_online >= S_handover`
        (`SunsetHandoverStakeNoets >= N_min * MinValidatorStakeNoets`; mainnet default
        `10_000_000_000_000` = 100,000 NOE, testnet default `100_000_000_000` = 1,000 NOE,
        *calibrate*);
     3. **Minimum distinct qualifying validators**: `len(QualifyingSet) >= N_min`, where
        `N_min >= 4` (hard consensus floor guaranteeing BFT fault tolerance `f >= 1`);
     4. **Per-validator concentration bound (`<= 1/3`) over the bonded NOE stake of validators in `SelectedSet_next` (B-3)**:
        `TotalBondedNOEStake > 0` AND for **EVERY** `v in AllBondedNOE` (including
        under-signing or newly-staked validators NOT in `QualifyingSet`):
        ```text
        3 * ValidatorStakes[v] <= TotalBondedNOEStake
        ```
        (pure integer arithmetic, zero floats — no single bonded NOE validator may hold
        more than `1/3` of `TotalBondedNOEStake`; deliberately signing below
        `MinSignedPerWindowBps` can NEVER bypass this bound);
     5. **Mid-Decay Liveness-Margin Guard (Round-14 B-2 / Round-15 Amended Formula)**:
        Before burning any bootstrap weight for `step_next`, consensus MUST verify that
        post-step window-proven online voting power (`B_next_online + Q_online`) remains
        **strictly greater than `2/3`** of post-step total active voting power:
        ```text
        3 * (B_next_online + Q_online) > 2 * (B_next + TotalBondedNOEStake)
        ```
        (pure integer arithmetic; since `B_next + TotalBondedNOEStake <= MaxTotalVotingPower = MaxInt64 / 8`,
        multiplying by `3` never overflows `uint64`).
        - **Exact Provable Scope & Residual Outage Caveats**: This inequality mathematically
          implies `B_next_online + Q_online >= (2 * (B_next + TotalBondedNOEStake)) / 3 + 1`,
          guaranteeing that **at the moment of evaluation, per the sliding-window data, the
          post-step committee `V_{H_final + 2}` still has a `> 2/3` quorum** (including when
          part of the bootstrap committee itself has been offline since genesis). However,
          this guard does **NOT** unconditionally guarantee that the chain can never halt:
          (a) a concentrated validator outage occurring during the final half-window
          (`<= floor(W * (10_000 - MinSignedPerWindowBps) / 10_000)` blocks) immediately
          before `H_final` has not yet fallen out of the signing window and can still cause
          a halt if it drops active online power below `2/3`; (b) because each decay step
          takes effect with the CometBFT **`H + 2` validator-set activation delay**
          (`V_{H_final + 2}`), an outage that begins at or after `H_final` — as well as any
          `>= 1/3` simultaneous outage occurring **after** a mid-decay evaluation — can
          likewise halt consensus; and (c) once sunset completes (`BootstrapDecayStep == D`),
          any `>= 1/3` simultaneous outage halts consensus until validators reconnect, as in
          any Tendermint/CometBFT chain.
   - **Linear Decay Over `D` Epochs (Pause & Resume, Never One-Shot Burn)**:
     Consensus tracks `BootstrapDecayStep uint32` (`0..D`) and immutable
     `BootstrapInitialStakes[v]` (Block #0 initial bootstrap weight per validator), both
     committed into `BlockHeader.StateRoot`:
     - **If ANY of the five handover conditions above fails at `H_final`**: consensus
       **PAUSES** decay (`BootstrapDecayStep` is unchanged; `0` bootstrap weight is burned
       at this `H_final`). Conditions are re-evaluated at every subsequent `H_final`;
       decay resumes automatically once all five conditions hold again.
     - **If ALL five handover conditions hold at `H_final`**:
       1. Increment `BootstrapDecayStep = step_next` (`1 <= step_next <= D`, where
          `D = SunsetDecayEpochs`, `1 <= D <= 1024`; mainnet default `13` epochs, testnet
          default `4` epochs, *calibrate*).
       2. For every validator `v` with `BootstrapValidatorStakes[v] > 0` (iterated in
          sorted `Address` order), compute the exact remaining weight cap:
          ```text
          targetRemaining(v) = floor(BootstrapInitialStakes[v] * uint64(D - step_next) / uint64(D))
          ```
          If `BootstrapValidatorStakes[v] > targetRemaining(v)`, set
          `burn = BootstrapValidatorStakes[v] - targetRemaining(v)`, subtract `burn` from
          `BootstrapValidatorStakes[v]` (deleting the key when `0`), and add `burn` to
          `TotalBootstrapBurned`. (If `v` already unstaked or was slashed below
          `targetRemaining(v)`, `burn = 0` for `v`.)
       3. When `BootstrapDecayStep == D`, `targetRemaining(v) == 0` for every `v`, so all
          remaining `BootstrapValidatorStakes` reach `0`; set
          `BootstrapSunsetCompleted = true` and `BootstrapSunsetEpoch = epoch`.
       4. Any already-unbonding entries in `BootstrapUnbondingQueue` remain slashable
          until their `UnlockHeight` (preserving full 1-epoch equivocation accountability)
          and burn into `TotalBootstrapBurned` upon maturity (never unlocking to
          `Balances`).
       5. Following CometBFT's `H + 2` validator-set pipeline (`SPEC-003 §4.5.1 #4`),
          each decay step takes effect in `V_{H_final + 2}`; after step `D`, bootstrap
          voting power is permanently `0` and the committee is 100% stake-based.
   - **Honest Limitations (Sybil Splitting & Permanent Decay-Veto Cost) & `S_handover` Rationale**:
     - **Sybil Splitting Cannot Be Prevented On-Chain**: Just as noted in §5.4, on-chain
       consensus cannot distinguish four independent operators from a single well-capitalized
       entity splitting `S_handover` across `N_min >= 4` distinct validator keys (each
       holding `<= 1/3` of `TotalBondedNOEStake`). The threshold requires that much qualifying stake
       in aggregate. It gives no lower bound on the cost of delaying handover.
     - **Decay veto with a full committee**. A change in rank can displace online stake
       from the projected top 256. This can reduce `Q_online` as well as change the
       denominator in Condition 5. Wire v11 has no automatic downtime removal.
       Holding more than 1/3 of bonded NOE stake can also veto decay via Condition 4.
       With dispersed stake, a persistent veto can therefore cost less than 100,000 NOE.
       In shortened simulations with the mainnet thresholds and eight of the 256
       online validators each also holding 12,500 bootstrap units, the observed costs
       were about **65,688 NOE** at 781 NOE per online validator and **2,406 NOE**
       at 400 NOE each. These examples vary with both the stake distribution and
       address ordering (which breaks equal-stake ties when selecting the projected
       top 256). Wire v11 does not guarantee that bootstrap weight reaches zero without
       adding downtime jailing in a future protocol upgrade.
     - **An honest committee can also stall**. If the projected decay would displace
       bootstrap-only validators, their replacements count in the denominator of
       Condition 5 but lack signing windows. While decay is paused, they may remain
       outside the active set and cannot earn those windows. With unchanged stakes
       this can persist indefinitely even while the current committee keeps signing
       blocks. In a shortened simulation (20 blocks per epoch, `W = 10`, `K = 2`,
       `D = 13`), 300 online stakers at 900 NOE each and 100 genesis validators at
       1,000 bootstrap units each stalled after step 1 of 13. Tested committees of
       4, 21, 64 and 80 sharing the same initial bootstrap budget completed decay.
       Projected-out bootstrap validators can voluntarily unstake in stages
       (`TxValidatorUnstake`, SPEC-003 §3.6 and §3.8) so replacements enter the
       actual committee and build signing windows before the next step. Bootstrap
       weight follows its burn rules and never becomes spendable NOE. Re-evaluate
       all five conditions at each finalization. **A mainnet genesis committee of
       at most 64 is recommended** as operating guidance. The consensus cap remains
       256. This recommendation cannot guarantee completion.
     - **`S_handover` Defaults (*calibrate*)**:
       - **Mainnet (`100,000 NOE`)**: Set equal to `MaxBootstrapVotingPower` (`100,000 NOE`-equivalent)
         and sized relative to multi-month PoI issuance over `>= K_sunset = 26` epochs (~6 months),
         so completing handover requires substantial accumulated Proof-of-Intelligence minting
         and real economic commitment rather than early dust, while staying reachable well
         before `MaxSupply` (`21,000,000 NOE`).
       - **Testnet (`1,000 NOE`)**: `10 × MinValidatorStakeNoets` (`100 NOE`), allowing
         `>= 4` independent public-testnet validators to exercise and verify the full
         `D`-epoch sunset transition promptly while still blocking a lone `100 NOE` attacker
         by a `10x` stake margin.
3. **Slashing and unbonding** are as specified in Phase A8 and `SPEC-003 §3.6`:
   equivocation evidence (with permanent tombstoning), an unbonding period of at least one
   full epoch, and two disjoint queues (`UnbondingQueue` unlocking NOE vs.
   `BootstrapUnbondingQueue` permanently burning bootstrap weight).
4. **Honest limitation.** A per-validator power cap is **not** specified, because an
   attacker can defeat it by splitting stake across identities. The real defense against
   the "mint → stake → propose → exam control" loop is making the exam proposer-neutral
   (Phase B, exam-oracle SPEC). Until that lands, public documents must not claim that
   exam assembly is decentralized.

---

## 6. Optional: Collaborative Payout Split (addresses E8, P2)

A commitment may include a payout vector: at most 16 `(address, bps)` pairs that sum
to 10,000. The vector is hashed into `C_i`. Mint and refunds are paid according to it.
This gives open collaborations an on-chain revenue split without relying on a
custodial pool. It is implemented after §1–§5.

---

## 7. Implementation Order and Required Tests

| Step | Scope | Required adversarial tests |
|---|---|---|
| 1 | §2 log-relative reward with path-independent drawdown + §3 significance gate | Splitting a gain of `n ∈ {0.3, 1, 6, 20}` units into up to 20 epochs never pays more than a one-shot reveal + 100 noets; `r_unit` multiples reproduce the v0.9 envelope at `n = 1`; the Q48 constants are regenerated and match; a noise-only "improvement" (same model, re-quantized) fails the significance gate; integer results identical on amd64/arm64 golden vectors |
| 2 | §4.1–4.3 fees, pool, bonds | Copy-the-baseline spam has strictly negative expected value; a fraudulent bonded winner loses 100% of the bond and the runner-up is promoted; pool distribution is deterministic and sums exactly |
| 3 | §4.4 free slots | A squatter submitting 1000 cheap tickets cannot take the slots without out-working honest miners; the difficulty floor is enforced |
| 4 | §5 bootstrap sunset & top-256 `MaxActiveValidators` (R9 & Round-14/15/16) | Linear decay over `D` epochs brings bootstrap power to `0` while the chain keeps running on NOE-staked validators; `ValidatorSigningInfo` updates as **Step 1 of `ApplyBlock(B_H)`** (`H >= 2`, Cosmos `BeginBlock` order, strictly before sunset evaluation) from header-committed `Block.LastCommit` (`Header.LastCommitHash`, `nil` precommits count as absent), producing identical `StateRoot_v1` across nodes observing distinct `Block.QC` subsets; `NichePolicy.Validate()` enforces `1 <= SignedBlocksWindow <= min(MaxSignedBlocksWindow, Schedule.EpochDuration())`; **Counterexample 1 ("100 NOE attacker")**: a lone validator staking `100 NOE` (`MinValidatorStakeNoets`) at/after `K_sunset` cannot advance decay or take over the committee (blocked by `S_handover`, `N_min >= 4`, and `<= 1/3` concentration bound); **Counterexample 2 ("mid-decay >1/3 offline NOE stakers — mainnet & testnet")**: (a) on mainnet (`100k` bootstrap, 8 × `25k` NOE, `W=1000`, `Epoch=10,080`), 3/8 NOE offline after step 1 pauses at step 9/13 without halting; (b) on testnet (`1k` bootstrap, 8 × `250` NOE, `D=4`, `Epoch=10`), `W=10` (replacing stale `W=100`, which halted 41/41 offline moments) detects offline validators within one epoch and pauses cleanly; (c) **offline bootstrap weight (Round-15 ruling)**: with 30% bootstrap dead since genesis + 34% NOE offline before decay, `3*(B_next_online + Q_online) > 2*(B_next + TotalBondedNOEStake)` pauses at step 7/13 without halting (whereas counting dead bootstrap weight as online halted after step 8). Provable scope: the guard guarantees quorum at evaluation time per window data only (concentrated drop in the final half-window before `H_final`, an outage beginning at or after `H_final` across the `H + 2` delay, any `>= 1/3` drop after a mid-decay evaluation, or any `>= 1/3` drop after sunset completes can still halt); **Counterexample 3 ("under-signing whale", Round-14 B-3)**: a validator holding `120k NOE` (`44.4%` of `270k` bonded NOE) who deliberately signs below `MinSignedPerWindowBps` is excluded from `QualifyingSet` yet STILL fails `3 * ValidatorStakes[v] <= TotalBondedNOEStake`, blocking handover at step `0`; **Top-256 `MaxActiveValidators` selection (Round-16)**: (a) **257th validator evicts lowest**: with 256 active validators, a 257th staker with strictly higher `ActivePower` is accepted by `TxValidatorStake`, enters `V_{H+2}`, and displaces the lowest-power validator (whose stake remains bonded with 0 voting power, and whose `ValidatorSigningInfo` resets to zero if it later re-enters); (b) **tie-breaking by ascending `Address` bytes**: two validators tied at the 256/257 boundary select the lexicographically smaller 32-byte `Address` deterministically; (c) **intra-block `TxValidatorUnstake` / `TxValidatorStake` order invariance**: executing `unstake A` then `stake B` vs. `stake B` then `unstake A` in the same block `H` produces the exact same `V_{H+2}` active set |
| 5 | §1 Epoch 0 tournament | Two independent compiles of the same upstream commit produce identical roots; a nomination whose weights postdate the anchor is rejected |
| 6 | §6 payout split | The split sums exactly, and remainder dust is assigned deterministically |

Update `WHITEPAPER.md` §5 (both languages) to match this SPEC in the same PR as step 1.
