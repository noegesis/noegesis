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
the reserve release `R_max(t) = floor(U_t / 256)`, the niche weights `w_c`, and the
50% burn on slashes.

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

So splitting a breakthrough is reward-neutral before any cap is applied, and
reward-negative after it, because the reserve shrinks and a competitor may get there
first. This keeps the whitepaper's anti-hoarding property.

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

### 2.3 Reward

$$R(t,c) = \left\lfloor w_c \cdot R_{max}(t) \cdot \min\!\left(1, \frac{r}{r_{ref}}\right)\right\rfloor \quad \text{if the mint conditions in §3 hold, else } 0$$

| Parameter | Meaning | Initial value (*calibrate*) |
|---|---|---|
| `r_min_q16` | smallest relative gain that can mint (~0.5%) | `328` |
| `r_ref_q16` | relative gain that earns the full niche envelope (~5%) | `3361` |

Compute it with 128-bit intermediates (`bits.Mul64` / `bits.Div64`), as
`ComputeEpochReward` does today.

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

---

## 5. Validator Set and Bootstrap Sunset (mitigates E3)

1. **Bootstrap committee.** The genesis validators (`BootstrapValidators`) must be
   published in `genesis.json`, with each operator's identity disclosed in
   `docs/PUBLIC-TESTNET.md`.
2. **Sunset.** Bootstrap voting power is removed at the earlier of:
   - epoch `K_sunset` (*calibrate*, initial value 26 ≈ 6 months), or
   - the first epoch in which total staked NOE reaches `S_handover` (*calibrate*).

   After that, the committee is purely stake-based.
3. **Slashing and unbonding** are as specified in Phase A8: equivocation evidence, and
   an unbonding period of at least one full epoch.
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
| 1 | §2 log-relative reward + §3 significance gate | Splitting one gain across two epochs never pays more than one-shot; a noise-only "improvement" (same model, re-quantized) fails the significance gate; integer results identical on amd64/arm64 golden vectors |
| 2 | §4.1–4.3 fees, pool, bonds | Copy-the-baseline spam has strictly negative expected value; a fraudulent bonded winner loses 100% of the bond and the runner-up is promoted; pool distribution is deterministic and sums exactly |
| 3 | §4.4 free slots | A squatter submitting 1000 cheap tickets cannot take the slots without out-working honest miners; the difficulty floor is enforced |
| 4 | §5 bootstrap sunset | Bootstrap power drops to 0 at the trigger, and the chain keeps running on staked validators only |
| 5 | §1 Epoch 0 tournament | Two independent compiles of the same upstream commit produce identical roots; a nomination whose weights postdate the anchor is rejected |
| 6 | §6 payout split | The split sums exactly, and remainder dust is assigned deterministically |

Update `WHITEPAPER.md` §5 (both languages) to match this SPEC in the same PR as step 1.
