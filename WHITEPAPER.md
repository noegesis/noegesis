# Noegesis: A Peer-to-Peer Perpetually Evolving Superintelligence
# 智生（Noegesis）：点对点永续进化的超级智能

**Version**: `Whitepaper v0.4` (Aligned with Prototype `v0.9.x` & `SPEC-001`–`SPEC-005`) · **Domain**: `noegesis.com` · **Native Unit**: `NOE` (`1 NOE = 10^8 noets`)

> *Language Notice*: **Part I** contains the full English whitepaper; **Part II** contains the complete Chinese edition（中文完整版）with identical section numbering, equations, quantitative analyses, and protocol status disclosures.

---

# Part I — English Edition

## Abstract

A peer-to-peer monetary protocol for the silicon age should not anchor economic scarcity solely in thermodynamically entropic hash puzzles, nor should planetary intelligence be enclosed exclusively behind corporate walls that die with their owners or freeze on a single era's architecture. We propose **Noegesis (`NOE`)**, a decentralized monetary and evolutionary protocol in which new currency is issued as proof of verifiable information-entropy reduction—**Proof of Intelligence (PoI)**. Miners compete off-chain using arbitrary hardware and training methods to produce superior executable brains (architecture program plus quantized weights), commit to them cryptographically before an epoch cutoff, and are evaluated on post-cutoff public data streams and future-seeded formal verification tasks. Verification executes inside a pure-integer deterministic tensor sandbox (`SPEC-001`/`SPEC-002`) designed so conforming pure-integer implementations compute identical integer cross-entropy loss (`Loss_int64`, verified in CI across 5 OS/arch targets: `linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`, `windows/amd64`). Issuance occurs only when a submission surpasses the incumbent global baseline on the *same* epoch exam above the breakthrough gate; the non-negotiable price of minting is public publication of the winning brain, which immediately becomes the baseline for the next epoch. By coupling a fast post-quantum ledger (FIPS 204 ML-DSA-65 + SHA-256) with a slow evolutionary ratchet, Noegesis aims to align self-interested compute competition among humans and AI agents toward a continuously evolving, openly published public intelligence mainline.

> **Current Status Disclosure (`v0.9.x` Engineering Testnet — Mainnet Not Launched)**:
> As of this revision, Noegesis is an early-stage prototype running an engineering testnet (`noegesis-testnet-1`, 10-block epochs) whose active champion (`Gen #2`) is a `~324 KiB` byte-level neural state-space model trained primarily on English technical text. Testnet `NOE` has **zero monetary value** and **will not carry over to mainnet**. **Explicit `v0.9` Trust Assumption**: In `v0.9` Phase A2, Layer 1 exam bundles are **proposer-trusted**—consensus checks structural self-consistency, allowlisted source tags, and cutoff timestamps only (live HTTP re-fetch is prohibited in consensus to preserve deterministic replay), so a colluding `H_exam` proposer can fabricate Layer 1 text and allow a colluding miner to extract `>10%` of the reserve despite commit-reveal. Several core mechanisms—including proposer-neutral Layer 1 exam assembly (`SPEC-004`), `128–544 KiB` exam scaling (`miner.MainnetRealityPolicy` + `SPEC-005 §3`), and real multi-round interactive bisection (`SPEC-006`)—are formally specified for Phase B/C and not yet active on testnet (see Section 9 for module-by-module status and Section 10 for risk disclosures).

---

## 1. Motivation and Position in Monetary History

Every monetary regime anchors trust in a physical or institutional constraint:

1. **Commodity Money (Gold)**: Anchored in geological scarcity of atoms. Hard to counterfeit, slow to settle, inert as capital.
2. **Fiat Money**: Anchored in sovereign taxation and legal coercion. Fast to clear, structurally vulnerable to discretionary debasement and political capture.
3. **Proof-of-Work Cryptocurrencies (Bitcoin)**: Anchored in verifiable thermodynamic work via SHA-256 preimage search. Trustless, neutral, and censorship-resistant, yet its security expenditure is pure heat dissipation—**thermodynamic entropy generation**.
4. **Proof-of-Intelligence Money (Noegesis)**: Anchored in **verifiable information-entropy reduction (negentropy)**. Every unit of `NOE` minted corresponds to a publicly verifiable compression and reasoning improvement over the prior public baseline on an unseen epoch exam.

Parallel to monetary history runs the crisis of intelligence governance. Biological evolution took four billion years of blind DNA mutation and natural selection, trapped inside mortal organisms. Contemporary frontier AI achieves rapid capability gains, but concentrates intelligence inside closed corporate vaults subject to monopoly rent-seeking, regulatory capture, commercial obsolescence, and architectural lock-in.

Noegesis unifies these two problems. Just as Bitcoin converted electricity into an unforgeable ledger, Noegesis seeks to convert global compute competition into an **open evolutionary lineage of intelligence**:

- **The Arrow of Time & Post-Commit Randomness** constrain exam memorization and leakage (with explicit residual oracle boundaries in Section 7.1).
- **Information compression & formal truth** serve as the objective fitness function.
- **Deterministic verification & the Open-Source Ratchet** serve as heredity and natural selection.
- **`NOE`** serves as the metabolic energy (ATP) aligning self-interested economic actors toward compounding public intelligence.

---

## 2. Five First-Principle Axioms

### Axiom 1: Compression as a Measurable Proxy for Intelligence

For a probabilistic world model $M$ evaluated on an unseen sequence $D = (x_1, x_2, \dots, x_N)$ drawn from a target distribution $P^*$, its mean negative log-likelihood (cross-entropy loss) is:

$$L(M; D) = -\frac{1}{N}\sum_{i=1}^{N} \ln P_M(x_i \mid x_{<i}) \approx H(P^*) + D_{\text{KL}}(P^* \,\|\, P_M)$$

By Shannon's source coding theorem, achieving strictly lower expected cross-entropy loss on unseen samples from $P^*$ corresponds directly to tighter lossless compression (shorter expected codelength) and strictly lowers $D_{\text{KL}}(P^* \,\|\, P_M)$ with respect to the exam distribution. Under tight compute, memory, and parameter budgets, systematically lowering loss on diverse, evolving streams strongly rewards models that capture deeper linguistic, mathematical, algorithmic, and structural regularities—though next-byte compression alone is an imperfect proxy for long-horizon agency or causal intervention, which is why Noegesis pairs it with Layer 2 formal verification and Layer 3 bounties (see Section 7.2).

### Axiom 2: The Arrow of Time (and Honest Oracle Boundaries)

Static benchmarks eventually succumb to data contamination, memorization, and leaderboard gaming. Noegesis enforces temporal ordering through block heights and post-commit randomness, while drawing an explicit boundary between what consensus can and cannot prove (`SPEC-004 §1.3`):

1. **Pre-Cutoff Commitment**: Every candidate brain must be cryptographically committed and frozen at or before epoch cutoff height $H_{\text{commit}}$.
2. **Two Distinct Post-Cutoff Exam Sources**:
   - **Layer 2 — Future-Seeded Formal Verification Tasks (Strong Unpredictability)**: Deterministic mathematical, algorithmic, and program-trace verification tasks generated from a randomness seed that does not exist at $H_{\text{commit}}$. In the `v0.9` prototype this seed uses `SHA256(blockhash(H_commit + k) || t)`; in the approved Phase B upgrade (`SPEC-004 §4`), it is replaced by a **validator commit-reveal randomness beacon** (with slashing for withholding) so no block proposer can grind block hashes for free. Because the seed does not exist at $H_{\text{commit}}$, Layer 2 tasks cannot be leaked or pre-solved before commitment (modulo bounded last-revealer withholding bias documented in `SPEC-004 §4`).
   - **Layer 1 — Post-Commit On-Chain Public Data Streams (Bounded Contamination, Not Physical Proof of Authorship)**: Consensus **cannot** prove that a piece of text (such as an arXiv preprint or code diff) was *first authored* after $H_{\text{commit}}$; it can prove only that the data **entered the chain** after $H_{\text{commit}}$ (`TxExamData` included in `(H_commit, H_data]`). Pre-existing text resubmitted as new, or post-cutoff poisoning text tailored to a committed model, is a decentralized-oracle threat (Section 7.1). Under the **Phase B `SPEC-004` design target (not yet implemented in `v0.9`)**, Layer 1 is designed to defend against this not by claiming physical impossibility, but through planned **proposer-neutral weighted sampling**, **100% burned byte fees (`DataFee`)**, and **trimmed paired comparison (`TrimBps = 10%`)** intended to bound adversary inflation below the mint threshold.

### Axiom 3: Unconstrained Training, Pure-Integer Deterministic Verification

Consensus cannot tolerate floating-point nondeterminism. Across different GPU microarchitectures, SIMD widths, FMA fusion orders, and compiler flags, IEEE-754 `float32`/`bfloat16` reductions routinely diverge in low-order bits, which would cause consensus splits around narrow victory margins.

Noegesis cleanly separates **training** from **verification**:

- **Off-chain training is unconstrained**: miners may train with FP8, BF16, analog chips, evolutionary search, symbolic distillation, reinforcement learning, or novel algorithms not yet invented.
- **Consensus verification is strictly pure-integer deterministic**: every submitted brain must compile to the Noegesis Deterministic Evaluation VM (`SPEC-001`/`SPEC-002`), using fixed-point quantized weights, deterministic integer matrix arithmetic (`BDOT32`), and fixed-point piecewise/table `log-sum-exp` cross-entropy. Compliant implementations produce identical 64-bit signed integer `Loss_int64` outputs, verified in CI across 5 OS/arch targets (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`, `windows/amd64`).

### Axiom 4: The Open-Source Ratchet

Without cryptographic commitment, a miner publishing a breakthrough brain would immediately have its weights copied and front-run. Without mandatory public release, society pays minting seigniorage for a private black box.

Noegesis enforces a one-way **Open-Source Ratchet**:

1. **Blind Commitment**: Before $H_{\text{commit}}$, miner $i$ publishes:
   $$C_i = \text{SHA256}(\text{"noegesis/v0/commit"} \parallel \text{addr}_i \parallel \text{tier} \parallel \text{epoch} \parallel \text{arch\_hash}_i \parallel \text{weight\_root}_i \parallel \text{nonce}_i)$$
   signed with miner $i$'s post-quantum key, locking an anti-spam bond $B_{\min}$ (or using a bounded micro-PoW free slot).
2. **Strict Same-Exam Breakthrough Gate**: After reveal and deterministic evaluation, both the incumbent baseline $M_{t-1}$ and candidate $M^*$ are evaluated on the **exact same epoch exam $E_t$** (raw scores from different epochs are never compared directly). Minting occurs *only if* $M^*$ clears the breakthrough and statistical significance gates on $E_t$ (Section 5.2–5.3):
   $$\Delta L_t = L_{\text{int64}}(M_{t-1}; E_t) - L_{\text{int64}}(M^*; E_t) \ge \Delta L_{\min} \quad \text{(upgraded in SPEC-005 to log-relative } r \ge r_{\min} \text{ and } Z=3 \text{ batch-means LCB)}$$
3. **Public Publication as Minting Consideration**: To claim minted `NOE`, the full executable architecture bytecode and quantized weights matching $(\text{arch\_hash}, \text{weight\_root})$ must be publicly revealed and verified.
4. **Irreversible Ratchet**: Upon finalization, $M_t \leftarrow M^*$ immediately becomes the new global starting line for epoch $t+1$. Every future miner may inspect, distill, fine-tune, or architecturally surpass $M_t$. (For legal license boundaries vs. technical public availability, see FAQ Q5 and Section 10.)

### Axiom 5: Decoupled Ledger and Evolution

Intelligence breakthroughs happen on timescales of days to weeks; economic coordination and agent micropayments require seconds. Coupling them into a single synchronous block loop makes both layers fail.

Noegesis separates consensus into two cleanly interfaced layers:

- **Fast Layer (Post-Quantum Minimalist Ledger)**: Handles transaction ordering, epoch height clocks, bond escrow, commitment anchoring, and low-latency micropayments for humans and AI agents using **FIPS 204 ML-DSA-65** signatures (`ledger/tx.go`, canonical `noe1_<64-hex>` addresses). At the cryptography and wallet layer (`crypto/p2mr.go`, `noegesis-wallet`), the project also ships a **P2MR Dual-Leaf Post-Quantum** prototype binding ML-DSA-65 with a stateful pure-`SHA-256` WOTS+ Merkle fallback and Lattice Tripwire; however, **on-chain ledger consensus currently authenticates bare ML-DSA-65 addresses only** (P2MR spend paths and consensus tripwire activation are not yet wired into `ledger/`, see `SPEC-003 §2` and Section 9).
- **Slow Layer (Evolutionary Epoch Engine)**: Targets 7–14 day epochs on mainnet (`10,080` blocks @ 60s = 7 days in `ledger/block.go:37`, paired with minimum wall-time checks in `SPEC-004 §2`; testnet uses compact 10-block epochs for rapid iteration). Performs bond-backed **Canary Screening**, deterministic evaluation, **Optimistic Bisection Fraud Challenges** (planned for Phase C; until shipped, winners must be fully re-verified), baseline ratcheting, and elastic issuance.

---

## 3. Three Genes of Perpetual Evolution

Most protocols encode assumptions of the year they were written and fossilize within a decade. Noegesis embeds three architectural genes so the public intelligence mainline can evolve over time:

### 3.1 Architecture-Agnostic Evolvable Sandbox

The verification specification **never hard-codes Transformers**, attention heads, or LayerNorm. Instead, `SPEC-001` and `SPEC-002` define a composable pure-integer deterministic tensor virtual machine (extensible toward deterministic integer WASM) bounded strictly by:

- Maximum **Compute Gas** per byte/token ($G_{\max}(c)$),
- Maximum **Working Memory / State RAM** ($W_{\max}(c)$),
- Maximum **Program + Weight Footprint** ($S_{\max}(c)$).

A miner submits a complete executable brain: `(Architecture Program, Quantized Weights)`. Any state-space model, sparse routing graph, recurrent network, or neuro-symbolic architecture that achieves lower loss within the niche's $(G_{\max}, W_{\max}, S_{\max})$ budget can supersede prior architectures without requiring a governance hard fork.

### 3.2 Multi-Scale Compute Niches (Pareto Frontier Tracks)

If a protocol rewarded only the single lowest-loss model regardless of size, hyperscalers with megawatt clusters would dominate minting and produce models no individual could run. Noegesis defines parallel evolutionary niches partitioned by strict inference budgets (`SPEC-002 §6` target production envelopes):

| Niche Tier | Target Production Caps ($S_{\max}$ / $G_{\max}$) | Target Hardware & Verification Mode | Reward Share $w_c$ | Rollout Status |
| :--- | :---: | :--- | :---: | :--- |
| **Tier 0 — Edge** | `≤ 2 GiB` / `≤ 2×10⁹` gas/B | Phones, laptops, consumer CPUs; full-node re-verification viable (`~1.5–2h`/epoch for 0.5B on `544 KiB` exam before doc-parallelism) | 25% | **Phase D first public testnet tier** (Phase 0 prototype currently runs small `64–512 KiB` caps) |
| **Tier 1 — Desktop** | `≤ 16 GiB` / `≤ 1.6×10¹⁰` gas/B | Consumer workstations / single accelerators; **requires Phase C interactive bisection** | 35% | Gated on Phase C (not open on full-node CPU re-verify) |
| **Tier 2 — Flagship** | `≤ 256 GiB` / `≤ 1.2×10¹¹` gas/B | Multi-node open research clusters; **requires Phase C bisection + GPU integer VM** | 40% | Gated on Phase C (not open on full-node CPU re-verify) |

> **Honest Rollout Note**: While only Edge (or a single active tier) is open, unallocated tier shares remain untouched inside the unminted reserve $U_t$—they are not burned or diverted to other tiers. Desktop and Flagship tiers will **not** open until Phase C optimistic interactive bisection and chunked DA are empirically proven affordable (see `docs/ARCHITECTURE-DIRECTION.md §1.4-C & §4`).

### 3.3 Three-Layer Evolving Evaluation Exam

To prevent models from optimizing narrowly for passive text statistics, the protocol design combines three post-cutoff layers (`SPEC-004`):

1. **Layer 1 — World Compression Stream**: Deterministic cross-entropy over post-commit on-chain data contributions (`TxExamData` in `SPEC-004`, fed off-chain from newly emerged public code, scientific preprints, technical artifacts, and structured byte streams), evaluated with per-document state reset and `10%` trimmed paired comparison.
2. **Layer 2 — Future-Seeded Objective Truth**: Procedurally generated formal math, symbolic algebra, program-trace prediction, and constraint-solving items generated from the post-commit randomness beacon (`SPEC-004 §4 & §6.5`), scoring **answer bytes only**, with adaptive difficulty levels $\ell_k$ that ratchet upward whenever the baseline gets too strong. Carries a fixed weight (`L2WeightBps = 25%` initial) and a non-regression guard so models cannot sacrifice reasoning to game Layer 1.
3. **Layer 3 — Market Bounty Stream**: Humans, laboratories, and AI agents fund `NOE` bounties attached to open verifiable problem suites with deterministic ground-truth evaluators, economically steering public intelligence toward high-value scientific and engineering tasks. *(Status: `Design-Only` — off-consensus HTTP bounty mutation endpoints were removed in Phase A1 to preserve the single-state-entry invariant; `protocol/bounty.go` remains as a library pending an on-chain `TxBounty*` SPEC.)*

---

## 4. The Seven-Stage Epoch State Machine

Each compute niche executes an identical seven-stage deterministic state machine per epoch $t$:

```text
[1. COMMIT] ──(H_commit)──► [2. FUTURE REALITY] ──(H_exam)──► [3. REVEAL]
                                                                   │
                                                               (H_reveal)
                                                                   ▼
[7. RATCHET & MINT] ◄──(H_final)── [6. BISECTION CHALLENGE] ◄── [5. DETERMINISTIC EVAL] ◄── [4. CANARY]
```

| Stage | Height Window | Protocol Action & Consensus Invariant |
| :--- | :--- | :--- |
| **1. Commit** | $[H_{\text{start}}, H_{\text{commit}}]$ | Miners post ML-DSA-65 signed commitments $C_i$ with locked bond $B_i \ge B_{\min}$ (or bounded free-entry `GenesisTicket`). Under `SPEC-004`, committee validators also submit `TxBeaconCommit`. |
| **2. Future Reality** | $(H_{\text{commit}}, H_{\text{exam}}]$ | Post-cutoff data enters the chain (`TxExamData` in `(H_commit, H_data]`), followed by validator `TxBeaconReveal` in `(H_data, H_exam]` (`SPEC-004`). Every node deterministically derives `ExamRoot_t`, `CanaryRoot_t`, and Layer 2 items at $H_{\text{exam}}$ with zero proposer discretion. *(In `v0.9` prototype, Layer 1 is still proposer-mediated; see Section 9.)* |
| **3. Reveal** | $(H_{\text{exam}}, H_{\text{reveal}}]$ | Committed miners reveal $(\text{arch\_program}, \text{weights}, \text{nonce})$ and claim self-computed $(\text{CanaryLoss}, \text{FullLoss}, \text{TraceRoot})$. Commitment hash must match $C_i$ exactly; failure to reveal forfeits 50% of $B_i$. |
| **4. Canary Screening** | $(H_{\text{reveal}}, H_{\text{canary}}]$ | Fast lightweight evaluation on a deterministic canary subset. Under `SPEC-005 §4.1`, every reveal pays a non-refundable gas-metered `EvalFee` into the validator pool. Invalid VM programs, spam submissions, or falsified canary claims are rejected and slashed. |
| **5. Deterministic Eval** | $(H_{\text{canary}}, H_{\text{eval}}]$ | Surviving candidates are ranked on **full exam $E_t$** against re-scored incumbent $M_{t-1}$ (same exam!). Under `SPEC-004/005`, ranking uses combined log-relative score $r$ subject to statistical significance and Layer 2 non-regression. |
| **6. Verification / Bisection Challenge** | $(H_{\text{eval}}, H_{\text{final}}]$ | **Target Phase C design**: Interactive $O(\lceil \log_2 T \rceil)$ binary search over `SHA-256` step checkpoints isolates any single disputed step for on-chain replay (dishonest claimant slashed 100%: 50% burned, 50% to challenger). **Current interim rule (Phase A E1)**: Until real multi-round bisection ships, **every** provisional winner (bonded or unbonded) must be fully re-verified by consensus—self-reported full losses are never trusted for minting. |
| **7. Ratchet & Mint** | $H_{\text{final}}$ | If a verified winner $M^*$ clears all breakthrough and significance gates: (a) $M_t \leftarrow M^*$ becomes the new permanent open baseline; (b) `NOE` reward $R_t$ is minted (with `5%` data-contributor share in `SPEC-004 §7.2` and winner `FullVerifyCost` deducted to the validator pool in `SPEC-005 §4.1`) and bond $B_i$ returns. Otherwise: **zero `NOE` is minted** and baseline remains $M_{t-1}$. |

---

## 5. Monetary Policy: Elastic Issuance, Statistical Significance, and Fair Launch

Noegesis rejects time-only inflation schedules that mint coins regardless of measurable progress. Issuance is strictly **progress-gated** and **asymptotically capped**.

### 5.1 Supply Constants & Issuance Timeline

- **Hard Asymptotic Supply Cap**: $S_{\max} = 21{,}000{,}000\text{ NOE} = 2.1 \times 10^{15}\text{ noets}$.
- **Current Circulating Supply at Start of Epoch $t$**: $S_t < S_{\max}$, with remaining unminted reserve $U_t = S_{\max} - S_t$.
- **Base Release Rate ($\alpha = 1/256 \approx 0.390625\%$)**: Single-epoch reserve drawdown is governed by the uncapped exponential formula in Section 5.2 (`SPEC-005 §2.3`) with **no per-epoch cap**; each standard release unit (`n = 1`, i.e., $r = r_{\text{unit}}$) draws $\alpha \cdot w_c \cdot U_t$, producing smooth exponential decay with no halving cliffs and guaranteeing $R(t, c) < U_t$ and $\sum R_t < S_{\max}$ forever.

**Issuance Half-Life & Epoch Clocks** *(illustrated at 1 standard release $n = 1$ per epoch)*:

| Regime | Standard Release ($n = 1$) / Epoch | Epochs to 50% Supply (at $n = 1$ every epoch) | Calendar Half-Life (`7–14 days/epoch`) |
| :--- | :---: | :---: | :---: |
| **All 3 Tiers Active (`100%` weight)** | $\alpha = 1/256 \approx 0.391\%$ | $\lceil \ln 2 / \ln(256/255) \rceil \approx \mathbf{177\text{ epochs}}$ | **~3.4–6.8 years** (longer whenever epochs have partial or zero mint) |
| **Edge Tier Only (`25%` weight, Phase D / early mainnet)** | $0.25/256 \approx 0.098\%$ | $\approx \mathbf{709\text{ epochs}}$ | **~13.6–27.2 years** |
| **Current `v0.9` Testnet Prototype** | `10` blocks/epoch (`3/2/3/2`, `ledger/block.go:25`) | Fast engineering cadence only | **Testnet coins have 0 value and do not carry over** |

Mainnet's epoch clock is `10,080` blocks (`5,760` Commit / `1,440` Future Delay / `1,440` Reveal / `1,440` Challenge, `ledger/block.go:37`, targeting ~7 days at 60s/block), enforced in Phase A/B by consensus block timestamp validation and minimum phase wall-clock durations (`SPEC-004 §2`, closing `E6`).

### 5.2 Path-Independent Log-Relative Issuance (`SPEC-005 §2.3`, E9 Amendment — Implemented in `protocol/monetary.go`)

Audit findings `E5` and `E9` identified two flaws in the historical `v0.9` fixed-cap absolute-$\Delta L$ formula (now **superseded by `SPEC-005`**): (a) an absolute $\Delta L$ scale severely front-loads issuance onto early drops from `8.0 bpb` while starving mature breakthroughs near `1.6 bpb`, and (b) capping each epoch at one standard release (`min(1, r / r_unit)`) rewards hoarding and drip-feeding large breakthroughs across multiple epochs—splitting a `6·r_unit` leap into 6 epochs earned ~6× as much as revealing it at once (the direct motivation for `E9`). Plain relative ratio $\Delta L / L_{\text{base}}$ would likewise fail split-neutrality because $\delta_1/L + \delta_2/(L-\delta_1) > (\delta_1+\delta_2)/L$.

Therefore `protocol/monetary.go` implements the **strictly additive log-relative metric** and **uncapped, path-independent exponential reserve drawdown** (`SPEC-005 §2.3`, pure integer `evalvm.LnQ16` + `Q48` 128-bit arithmetic, zero floats):

$$r = \ln\!\left(\frac{L_{\text{base}}}{L_{\text{new}}}\right), \qquad n = \frac{r}{r_{\text{unit}}}, \qquad \beta_c = 1 - \frac{w_c}{256}$$

$$R(t, c) = \begin{cases} 0 & \text{if } r < r_{\min} \text{ or statistical significance fails} \\ \left\lfloor U_t \cdot \left(1 - \beta_c^{\,n}\right) \right\rfloor & \text{otherwise} \end{cases}$$

- **Exact Path Independence (No Split Arbitrage)**: Because $\ln(L_0/L_2) = \ln(L_0/L_1) + \ln(L_1/L_2)$ and $U(1-\beta^x) + U\beta^x(1-\beta^y) = U(1-\beta^{x+y})$, splitting a breakthrough across epochs earns **at most** the exact same total reward as revealing it at once (and **strictly less** whenever another tier mints in between or a competitor overtakes). Revealing everything immediately is weakly dominant at every breakthrough size.
- **Same Normal-Range Calibration & Uncapped Reserve Safety**: At $n = 1$ ($r = r_{\text{unit}}$), $R = U_t(1-\beta_c) = w_c \cdot U_t / 256$ equals one standard release, while $R < U_t$ holds unconditionally with **no per-epoch cap**.
- **Centralized `*calibrate*` Parameters (`protocol/params.go`)**: $r_{\min} \approx 0.5\%$ (`RMinQ16 = 328`), $r_{\text{unit}} \approx 5\%$ (`RUnitQ16 = 3361`, the relative improvement worth one standard release). In Phase B (`SPEC-004 §6.3, §7.2`), $r$ becomes the weighted blend $(1 - w_{\text{L2}})r_{\text{L1}} + w_{\text{L2}}r_{\text{L2}}$ (`L2WeightBps = 25%`), with `DataShareBps = 5%` of minted `R(t,c)` distributed to honest Layer 1 exam-data contributors in the **trimmed scored set** (`SPEC-004 §7.2`).

**Economic Properties & Fee Architecture**:
- **Zero Breakthrough, Zero Issuance**: Stagnant epochs mint strictly `0 NOE`.
- **Validators Paid by Fees, Never Issuance (`SPEC-005 §4.2`)**: Every reveal pays a non-refundable gas-metered `EvalFee`, and winning full-exam verification deducts `FullVerifyCost` into a per-epoch validator fee pool (split pro-rata by stake among liveness-meeting validators), while fast-layer transaction fees split 50% proposer / 50% burn.
- **Structural Deflation Sinks**: Slashed bonds from spam, non-reveal griefing, and fraud burn **50%** permanently; in the Phase B `SPEC-004` design target (not yet implemented in `v0.9`), Layer 1 `DataFee` (`SPEC-004 §3.2`) is planned to burn **100%**.

### 5.3 Exam Size, Statistical Significance, and Same-Exam Comparability

**Why the `v0.9` Prototype Exam Size (`1,536 B`) Is Insufficient for Production**:
In `v0.9` *(historical prototype, superseded by `SPEC-005`)*, the prototype ran a compact `1,536`-byte exam with a fixed absolute `ΔL_min = 20,000 μnat` (`0.02 nat/B ≈ 0.029 bpb`). Because adjacent bytes in language and code are positively autocorrelated and heterogeneous across documents, naive i.i.d. standard errors severely underestimate true exam variance. Empirical measurement on the live testnet's `Gen #1` (`KN-Bigram`) vs. `Gen #2` (`NeuralSSM-d32`) `.noe` brains confirms this directly:

- On `118,784 B` of homogeneous English technical markdown (`spec/*.md`, `README.md`, English `WHITEPAPER.md`): per-byte paired difference `sd = 0.6612 nat/B` with lag-1 autocorrelation $\rho_1 = 0.293$. Naive i.i.d. `SE(1,536 B) = 0.0169 nat/B`, whereas the **actual empirical standard deviation across 79 non-overlapping `1,536 B` windows is `0.1490 nat/B` (`0.215 bpb`)**—**7.5× larger** than `ΔL_min = 0.02 nat/B`.
- On `81,920 B` of mixed bilingual text, cross-domain shift further inflates `1,536 B` window SD to `0.3276 nat/B` (`0.473 bpb`).

Thus, a `1,536`-byte exam with a fixed constant threshold **cannot reliably distinguish genuine breakthroughs from sampling noise**. This is a **protocol design requirement**, not a copywriting issue.

**Approved Protocol Fix (`SPEC-004 §6.2, §9` & `SPEC-005 §3`, Phase B)**:
1. **Larger Multi-Document Exam**: Layer 1 scales to `TargetL1Bytes = 512 KiB` (`MinL1Bytes = 128 KiB`, at least `32` consecutive `4 KiB` batches across `≥ 16` distinct contributors), plus `32 KiB` of Layer 2 answer bytes.
2. **Trimmed Batch-Means Significance Gate ($Z = 3$)**: Split each document into `B = 4,096 B` batches; compute per-batch paired improvement $d_j = (\text{Tot}_{\text{base}}(j) - \text{Tot}_{\text{cand}}(j))/B$; trim the top and bottom `10%` (`TrimBps = 1000`); compute integer mean $\bar{d}$ and standard error $\text{SE} = \text{isqrt64}(\text{var}/n_b)$ over the trimmed set; require $\bar{d} - 3 \cdot \text{SE} \ge 0$ in addition to $r \ge r_{\min}$. Under the empirical English `4 KiB` batch `SD = 0.1348 nat/B`, `3·SE` shrinks to `0.0715 nat/B` at `128 KiB` (`32` batches) and `0.0357 nat/B` (`0.052 bpb`) at `512 KiB` (`128` batches).

**Same-Exam Comparability Rule**:
Because every epoch draws a brand-new post-cutoff exam with different intrinsic entropy $H(P^*_t)$, **raw `bpb` values from different epochs are never directly comparable**. Consensus always re-evaluates the incumbent $M_{t-1}$ and every challenger on the *exact same* exam $E_t$. For example, on `noegesis-testnet-1`, `Gen #1` won Epoch 6 at `4.607 bpb` (beating `Gen #0`'s `8.000 bpb` by `-3.393 bpb`), whereas Epoch 12's exam was harder: re-scored on Epoch 12, incumbent `Gen #1` scored **`5.017 bpb`** and `Gen #2` scored **`4.801 bpb`** (true same-exam improvement `ΔL = -0.217 bpb / +150,326 μnat`). Any cross-epoch explorer or leaderboard MUST display same-exam `incumbent → winner` comparisons rather than plotting raw cross-epoch `bpb` on one axis.

### 5.4 Testnet vs. Mainnet & Fair-Launch Genesis (Zero-Premine Credibility)

On the current engineering testnet (`noegesis-testnet-1`), starting from a `Gen #0` uniform prior (`8.000 bpb`) meant that two early testnet addresses minted `28,710.94 + 8,620.20 = 37,331.14 NOE` using simple `KN-Bigram` and `NeuralSSM-d32` models before public TCP seed nodes were provisioned. If mainnet launched the same way, early insiders or fast porters of existing open models would capture a huge initial share—making "zero premine" nominal rather than credible (`docs/ARCHITECTURE-DIRECTION.md §6.2 E5`).

Mainnet (`noegesis-mainnet-1`) is designed to mitigate this at the protocol level via three rules (Epoch 0 tournament currently design-only, `SPEC-005 §1.1`):

1. **Zero Carry-Over from Testnet**: All testnet balances (`noegesis-testnet-1` and any subsequent public testnets) have **zero monetary value** and are **completely discarded** at mainnet genesis (`Height 0`, `TotalGenesis = 0 NOE`).
2. **Epoch 0 Baseline Tournament (`SPEC-005 §1.1`, Zero Issuance, design-only)**: Before mainnet genesis, an open public nomination window is designed to accept any publicly downloadable, redistributable open-weights Edge model compiled bit-reproducibly via `noegesis-import`. Valid nominations are scored deterministically on a post-anchor exam, with the strongest model intended to become mainnet's genesis baseline `M_0` (committed in `genesis.json`) for **0 NOE**—mitigating windfalls from porting pre-launch models so issuance targets intelligence progress created after mainnet launch.
3. **Simultaneous Open Genesis Ceremony (`SPEC-003 §3`)**: Mainnet parameters (`PolicyHash`), `M_0` roots, public TCP seed nodes, and reproducible build checksums will be published weeks in advance, with the genesis block hash bound to a pre-announced future external entropy anchor (e.g., a future Bitcoin block hash and UTC cutoff). This is designed so that the initial zero-supply bootstrap window ($S_t < 1{,}000\text{ NOE}$) and `SPEC-005 §4.4` best-work free slots open simultaneously to every participant worldwide—not privately to any operator.

**Quantitative Fair-Launch Analysis (Why Epoch 0 `M_0` Replaces Early Caps & Preserves Free-Slot Minting)**:
Under the path-independent Edge-tier formula (`U = 21,000,000 NOE`, $w_c = 25\%$, `r_unit = 3361`), launching from an `8.000 bpb` uniform prior (`5.545 nat/B`) would let a single ordinary pre-existing `~1.01 nat/B` model (`5.5×` loss drop) mint **`671,046.99 NOE` (`3.20%` of max supply)** on Epoch 1. Mainnet rejects two naive workarounds—*early-epoch reward caps* would re-introduce `E9` split-arbitrage hoarding, and *forbidding free-slot minting* would permanently deadlock a zero-premine chain at $S_0 = 0\text{ NOE}$ where nobody holds NOE to post a bond. Instead, the planned Epoch 0 Baseline Tournament (`SPEC-005 §1.1`, design-only) is designed to initialize mainnet at a strong public baseline `M_0` (e.g. `1.150 nat/B ≈ 1.66 bpb` compiled at 0 issuance), placing post-launch improvements on a bounded, proportional curve (exact integer Q48 `ComputeEpochReward` output):

| Scenario (Edge Tier, $U = 21\text{M NOE}$) | $L_{\text{base}} \to L_{\text{new}}$ (nat/B) | $r_{\text{Q16}}$ | Exact Minted Reward | Share of 21M Cap |
| :--- | :---: | :---: | :---: | :---: |
| *Rejected: Uniform `8.0 bpb` start (`5.5×` jump)* | `5.545 → 1.008` | `111,718` | `671,046.99 NOE` | **`3.20%`** *(mitigated by Epoch 0 `M_0` tournament — `SPEC-005 §1.1`, design-only)* |
| **Mainnet `M_0` +1% relative gain** | `1.150 → 1.139` | `650` | **`3,967.56 NOE`** | `0.019%` |
| **Mainnet `M_0` +5% relative gain** | `1.150 → 1.095` | `3,196` | **`19,501.28 NOE`** | `0.093%` |
| **Mainnet `M_0` +10% relative gain** | `1.150 → 1.045` | `6,244` | **`38,082.89 NOE`** | `0.181%` |
| **Mainnet `M_0` +25% rare breakthrough** | `1.150 → 0.920` | `14,620` | **`89,060.80 NOE`** | `0.424%` |
| **Mainnet `M_0` `2.0×` generational leap** | `1.150 → 0.575` | `45,426` | **`275,488.06 NOE`** | `1.312%` |

---

## 6. Four Primary Attack Surfaces and Game-Theoretic Analysis

### 6.1 Attack 1: Memorization, Data Contamination & Exam Manipulation

- *Threat*: Miners train on exam answers in advance, collude with a curator/proposer to shape $E_t$, or flood Layer 1 after $H_{\text{commit}}$ with text tailored to their committed model.
- *Defense*: Axiom 2 separates Layer 2 and Layer 1 honestly. **Layer 2** derives from a post-commit randomness seed (upgraded to a slashed validator commit-reveal beacon in `SPEC-004 §4`), making pre-commit leakage infeasible. **Layer 1** cannot prove post-commit *authorship*, only post-commit on-chain inclusion (`SPEC-004 §1.3`); in Phase B it defends against proposer selection and post-commit poisoning via proposer-neutral sampling over `TxExamData`, 100% burned `DataFee`, `10%` symmetric batch trimming (`TrimBps`), and mandatory Layer 2 non-regression—further examined in Section 7.1. *(Honest `v0.9` trust assumption: until Phase B `SPEC-004` ships, Layer 1 assembly in `v0.9` is **proposer-trusted**—consensus only verifies structural self-consistency and `DefaultAllowedSources()`, NOT external origin authenticity, so proposer-miner collusion can fabricate Layer 1 content to bypass commit-reveal and extract `>10%` of the reserve. Validators may run off-consensus `miner.VerifyRealityBundleAgainstObserved` before voting, while Phase B removes proposer discretion structurally. In parallel, exam size scales from `1,536 B` in `v0.9` to `≥ 128 KiB` under `MainnetRealityPolicy`/`DefaultEdgePolicy` and `544 KiB` under `SPEC-004 §6`.)*

### 6.2 Attack 2: Front-Running, Plagiarism & Trivial Fine-Tuning

- *Threat*: An adversary watches revealed weights in the mempool, copies them, and submits them under their own address; or applies trivial post-epoch tweaks to claim reward.
- *Defense*: Commitments must be anchored **before** $H_{\text{commit}}$, while reveals occur **after** $H_{\text{exam}}$. Because $C_i$ binds `addr_i || arch_hash || weight_root || nonce`, copying another miner's revealed weights cannot match any pre-$H_{\text{commit}}$ commitment—the plagiarist's submission is cryptographically invalid and earns **zero**. Copying $M_{t-1}$ (or adding meaningless noise) fails both the significance gate (`Z = 3`) and `r_min`, and under `SPEC-005 §4.1` still forfeits the non-refundable `EvalFee` (making copy-the-baseline spam strictly negative-EV). *(Note: compiling an external post-launch open model from outside the chain is a separate policy question addressed directly in FAQ Q5.)*

### 6.3 Attack 3: Spam / Sybil Evaluation DoS & Dishonest Loss Claims

- *Threat*: An attacker floods the network with garbage models to exhaust verifier compute, squats free slots, or falsely claims an ultra-low `Loss_int64` hoping no one checks.
- *Defense*:
  - **Anti-Spam & Free-Slot Defense**: Bonded submissions lock $B_i \ge B_{\min}$ and pay non-refundable gas-metered `EvalFee` (`SPEC-005 §4.1`). Under `SPEC-005 §4.4`, the 8 free slots per epoch shift from first-come-first-served to **lowest ticket-hash (best work) selection at $H_{\text{commit}}$** with a difficulty floor tied to canary verification cost, preventing cheap slot-squatting.
  - **Loss Fraud Defense**: Audit finding `E1` noted that fixed `100 NOE` bonds are too small relative to a `~20k+ NOE` epoch reward under optimistic verification. Therefore: (a) until Phase C interactive bisection ships, **every** provisional winner (bonded or unbonded) is fully re-verified by consensus; (b) once Phase C bisection launches, submission bonds must scale with claimed reward ($B_i \ge \beta \cdot R_{\text{claimed}}$, $\beta \ge 1$), and any single honest verifier can isolate fraud in $\lceil \log_2 T \rceil$ rounds and claim 50% of the slashed bond.

### 6.4 Attack 4: Strategic Sandbagging, Hardware Monopoly & Consensus Capture

- *Threat*: A dominant lab drip-feeds breakthroughs across epochs; hyperscalers monopolize minting; or an early winner stakes minted `NOE` to capture BFT block production and steer exams ("mint → stake → propose → exam control", audit finding `E3`).
- *Defense*:
  1. **Against Sandbagging**: The uncapped path-independent reserve drawdown ($R(t,c) = \lfloor U_t(1-\beta_c^n) \rfloor$, `SPEC-005 §2.3`) makes splitting earn at most the same as revealing at once—and strictly less whenever another tier mints in between or a competitor overtakes.
  2. **Against Hardware Monopoly**: Multi-scale Pareto niches reserve 60% of long-term issuance for Edge (25%) and Desktop (35%) budgets once Phase C enables Desktop; the Open-Source Ratchet resets every winner's lead to zero at epoch $t+1$.
  3. **Against Mint→Stake→Exam Capture (`E3`)**: Per-validator stake caps can be bypassed by Sybil splitting (`SPEC-005 §5.4`), so the real structural firewall is **proposer-neutral exam derivation (`SPEC-004`)**—even a majority staker cannot pick Layer 1 documents or grind Layer 2 seeds—reinforced by validator equivocation slashing and ≥1-epoch unbonding (`Phase A E2`) plus public sunset of bootstrap validators (`SPEC-005 §5.2`).

---

## 7. Honest Assessment of Open Frontier Problems

In the spirit of scientific honesty, Noegesis (`v0.x` testnet) does **not** claim that every foundational challenge is solved. The following six open problems define the core research and engineering agenda toward mainnet:

### 7.1 Canonical World-Stream Assembly Without a Trusted Oracle
Layer 2 (future-beacon-seeded formal verification) is oracle-free, whereas Layer 1 (real-world compression) cannot cryptographically prove post-commit *authorship*, only post-commit on-chain *inclusion* (`SPEC-004 §1.3`). Ensuring a large, diverse honest `TxExamData` pool while quantitatively bounding contamination and post-commit poisoning via burned `DataFee` and trimmed paired comparison (`SPEC-004 §6.4`) remains the hardest mechanism-design problem in the protocol and requires adversarial testnet calibration.

### 7.2 Goodhart's Law Between Cross-Entropy and Agentic Intelligence
Lower byte-level cross-entropy strongly correlates with world modeling, yet long-horizon planning, tool execution, and causal reasoning are not completely captured by passive sequence prediction. Balancing Layer 1 compression with adaptive Layer 2 formal reasoning (`SPEC-004 §6.5`) and Layer 3 market bounties without creating gameable proxy metrics requires empirical iteration.

### 7.3 Integer-VM Efficiency vs. Frontier Accelerator Utilization
Using pure-integer verification (`SPEC-001`/`SPEC-002`) avoids floating-point rounding drift across tested CI platforms, while pure-CPU evaluation (`~49 tok/s` for `Qwen2.5-0.5B`) currently restricts full-node re-verification to **Edge (Tier 0)**. Making Desktop and Flagship tiers practical requires both Phase C interactive bisection and native GPU/NPU integer `BDOT32` kernels (`DP4A`/`IMMA`/`AMX`) verified against locked golden vectors.

### 7.4 Decentralized Data Availability for Large Open Brains
Permanently publishing multi-gigabyte models during Reveal requires chunked submission (removing the `v0.9` `16 MiB` single-frame `TxReveal` cap) and true network-level Merkle Data Availability Sampling (Phase C), replacing the current local-store self-check stub.

### 7.5 Architecture-Neutral Gas Metering
Assigning deterministic gas costs across dense matrix multiplications, sparse MoE routing, recurrent state updates, and random memory lookups so `SPEC-001`/`SPEC-002` reflects real physical latency and energy across hardware families—without subtly biasing toward one architecture—requires cross-hardware benchmarking.

### 7.6 Dual-Use Safety of an Open Evolving Intelligence
Openly publishing increasingly capable weights removes corporate monopoly risk, but introduces irreversible proliferation risk in high-consequence dual-use domains (e.g., autonomous cyber offense or biological synthesis). Designing protocol-level exam filtering norms and verifiable safety bounty tracks without recreating a centralized censorship kill-switch remains an open civilizational problem.

---

## 8. Critical Objections & First-Principles FAQ

### Q1: "Without a 10,000-GPU cluster, isn't everything just unverified speculation? Isn't raw GPU count the #1 law of AI?"

Within the **single-company closed-source paradigm**—trying to pretrain a monolithic frontier model from scratch alone—yes, raw cluster scale dominates. Applied to Noegesis, however, the objection makes three category errors:

1. **Confusing a protocol designer with a miner**: Satoshi Nakamoto ran the genesis Bitcoin node on a single personal CPU with zero ASIC foundries. A protocol's job is to define an objective verification standard (`SPEC-001`/`SPEC-002`) and an incentive-compatible ratchet so independent compute holders worldwide join out of self-interest.
2. **Confusing "training a flagship giant" with "verifying mechanisms and architectural efficiency"**: Chinchilla scaling laws, MoE routing, state-space models, FlashAttention, and low-bit quantization all first proved strictly lower loss curves *under fixed small-scale compute budgets*. Starting with **Edge (`Tier 0`)** allows mechanisms and architectural advances to be verified bit-for-bit on consumer hardware from Day 1.
3. **Inverting cause and effect**: Extreme GPU concentration is precisely why separating architectural discovery from hyperscale capital matters—small-compute researchers prove better architectures in Edge, mint `NOE`, and open-source them; larger clusters scale those open architectures once Phase C opens Desktop/Flagship.

### Q2: "How does Noegesis cold-start when `NOE` has no market price on Day 1?"

Like Bitcoin's 2009 CPU bootstrap, mainnet begins with `Tier 0 Edge` where consumer GPUs, university labs, and independent researchers can compete at modest electricity cost without upfront foundation subsidies. Unlike `noegesis-testnet-1` (which started from uniform `8.0 bpb`), mainnet is designed to start from the planned Epoch 0 Baseline Tournament champion `M_0` (`SPEC-005 §1.1`, design-only), so that early minting reflects post-launch progress rather than trivial scripts.

### Q3: "Why would GPU owners mine `NOE` instead of renting compute for fiat or selling closed APIs?"

First, global compute contains large pools of idle, off-peak, academic, and sovereign hardware whose owners may prefer asymmetric protocol upside over commodity cloud margins. Second, every Noegesis miner starts **for free on top of the open global baseline $M_{t-1}$**, paying compute only for the *marginal breakthrough* rather than burning hundreds of millions of dollars catching up from scratch.

### Q4: "Won't the single largest GPU cluster monopolize every epoch?"

Three structural forces limit permanent capture: (1) strict per-niche Gas/RAM/size caps neutralize brute-force parameter bloat (60% of long-term issuance is allocated to Edge + Desktop once Desktop opens); (2) algorithmic and data-pipeline efficiency multiplies compute; and (3) the **Open-Source Ratchet** publishes every winning brain, resetting the winner's private lead at epoch $t+1$. (On the consensus side, `SPEC-004` proposer-neutral exams prevent a large winner from converting stake into exam control.)

### Q5: "With hundreds of thousands of open models on HuggingFace, how does Noegesis relate to them—can someone just port an existing model to mint `NOE`, and what about model licenses?"

We reject the unqualified claim that *"within one epoch $M_t \ge$ the strongest open model on HuggingFace."* Reality has three strict boundaries—technical, economic, and legal:

1. **Technical & Verification Feasibility Boundary**:
   - Every niche enforces hard $(S_{\max}, G_{\max}, W_{\max})$ caps (`SPEC-002 §6`: `Edge ≤ 2 GiB`, `Desktop ≤ 16 GiB`, `Flagship ≤ 256 GiB`). A 70B+ model cannot fit in Edge without heavy distillation/quantization.
   - Under current full-node pure-integer CPU re-verification (`~49 tok/s` for `Qwen2.5-0.5B`), `Edge (Tier 0)` takes `~1.5–2h`/epoch/node on a `544 KiB` exam (`SPEC-004 §9`) and is viable today. **Desktop (`7B–24B`) and Flagship (`70B+`) are NOT viable under full-node CPU re-verification** and will only open after Phase C real interactive bisection (and GPU integer acceleration) lands. Thus, Noegesis can absorb external open models *only within each currently active niche's compute and verification envelope*.
2. **Protocol Position on Porting External Models**:
   - **Pre-launch models earn `0 NOE`**: The Epoch 0 Baseline Tournament (`SPEC-005 §1.1`, design-only) is designed to absorb the strongest public redistributable Edge model into `M_0` for zero reward, mitigating pre-launch porting windfalls.
   - **Post-launch external open releases are permitted**: Permissionless consensus cannot cryptographically verify whether weights were trained from scratch or compiled from an external open release—and absorbing post-launch open breakthroughs into a single deterministic, verifiable mainline is an explicit goal (`SPEC-005 §1.2`). However, under `SPEC-005 §2` (log-relative reward $r = \ln(L_{\text{base}}/L_{\text{new}})$) and `SPEC-004 §6.5` (Layer 2 adaptive reasoning), porting yields proportional incremental rewards rather than full-envelope windfalls, and anyone who distills, improves, or adapts the model further captures subsequent epochs.
3. **License Compatibility ("Permanent Open Source" vs. Restrictive Open-Weights)**:
   - Consensus enforces **technical public availability** of `.noe` bytes matching `WeightRoot`, but **cannot enforce copyright or license law on-chain**.
   - Many corporate "open-weights" releases carry restrictive terms (e.g., Llama Community License's 700M-MAU commercial cap and naming clauses, or CC-BY-NC non-commercial licenses) that conflict with unrestricted OSI-style open-source reuse.
   - Policy: Epoch 0 baseline nominations MUST carry a license permitting public redistribution (`SPEC-005 §1.1`, preferring permissive licenses such as Apache-2.0 / MIT / BSD). For ongoing epochs, submitters are solely responsible for complying with upstream licenses and attributing provenance in submission metadata; downstream users must verify the upstream license of any derived `.noe` artifact before commercial deployment (see Section 10).

### Q6: "Is there a 'wall' where the front is the exam and the back is the challenge—and are both sides formalized?"

Yes, with two important distinctions:

1. **The Wall (`H_commit` + Blind Commitment)**: Before `H_commit`, every candidate brain is frozen via its `SHA-256` commitment.
2. **In Front of the Wall (The Exam)**: The *scoring engine* is strictly deterministic pure-integer math (`SPEC-001/002` `Loss_int64` + `SPEC-005` batch-means significance). **Layer 2** (beacon-seeded math/code/logic tasks) and **Layer 3** (deterministic bounty suites) are formal/machine-generated, whereas **Layer 1** draws from post-commit on-chain `TxExamData` so models are tested on open-world bytes rather than a closed synthetic sandbox (subject to Section 7.1's oracle boundaries).
3. **Behind the Wall (Verification & Challenge)**: Zero human judges. In the target Phase C design, disputes run an interactive $O(\lceil \log_2 T \rceil)$ binary search over `SHA-256` execution checkpoints down to a single step $t^*$ replayed by `SPEC-001`. In the current `v0.9` / Phase A interim regime (before Phase C bisection ships), consensus avoids optimistic trust altogether by re-verifying every winning brain deterministically.

### Q7: "How is large-model storage solved? Who do you download the final model from—and what if nobody seeds BitTorrent?"

Noegesis never puts gigabytes of neural weights into ledger state—only the **32-byte `WeightRoot` / `BrainHash`** lives in block headers. The architecture separates storage from consensus:

1. **Tiny Active Frontier + Content-Addressed Dedup + Epoch GC**: Nodes need only track the active champion per niche (`storage/`), deduplicating unchanged chunks across generations and garbage-collecting losing candidates.
2. **Zero-Trust Multi-Channel Download**: Any user can fetch `.noe` chunks from next-epoch miners, inference operators, IPFS/BitTorrent, or public HTTP/HF mirrors without trusting the host, because local `SHA-256` verification against the on-chain 32-byte `WeightRoot` rejects any 1-bit tamper.
3. **Honest Implementation Status**: In `v0.9`, `TxReveal` still embeds the brain in a `16 MiB` wire frame and Merkle DAS runs as a local self-check stub (`protocol/epoch.go`). True chunked reveal and network-level P2P Merkle DAS anti-withholding audits are scheduled for **Phase C** (`docs/ARCHITECTURE-DIRECTION.md §4`), which is a hard prerequisite for multi-gigabyte Desktop/Flagship models.

### Q8: "Isn't whoever stores and computes the model the real power—not whoever holds a 32-byte hash?"

Compute and weights are indeed the physical engine; a 32-byte hash cannot run inference. What consensus holds is **global naming authority ("which model is the canonical $M_t$") and the monetary minting faucet (`NOE`)**—functioning like a clearing house and traffic light that coordinates independent compute and storage operators into compounding a single open baseline instead of fragmenting into closed silos.

### Q9: "Everything hinges on preventing exam leakage—how do you actually guarantee no one leaks the test?"

We do **not** claim "100% physical impossibility" for the entire exam. Instead, we separate what causality guarantees from what requires economic oracle defense (`SPEC-004 §1.3`):

1. **Freeze First (`H_commit`)**: Every candidate brain commits its `SHA-256` hash before $H_{\text{commit}}$; altering any weight afterward invalidates the commitment.
2. **Layer 2 (Formal Math/Logic/Code Verifiers — Strong Unpredictability)**: Generated deterministically from a post-commit randomness seed (`SPEC-004 §4` validator commit-reveal beacon, replacing the prototype's grindable blockhash). Because the beacon secrets are revealed strictly *after* $H_{\text{commit}}$ and $H_{\text{data}}$, Layer 2 questions do not exist when models freeze (with residual last-revealer withhold bias bounded by `BeaconSlashNoets`).
3. **Layer 1 (Open-World Data — Post-Commit Inclusion, NOT Provable Post-Commit Creation)**: Consensus **cannot** verify whether an arXiv preprint or code snippet existed privately or publicly before $H_{\text{commit}}$; it proves only that `TxExamData` entered the chain in `(H_commit, H_data]`. Both pre-commit contamination and post-commit poisoning are real attack vectors (Section 7.1). As a **Phase B design target (`SPEC-004`, not yet implemented in `v0.9`)**, these vectors are intended to be bounded economically via proposer-neutral sampling, 100% burned `DataFee`, `10%` trimmed paired comparison, and Layer 2 non-regression. *(In the `v0.9` prototype, Layer 1 is still proposer-mediated and is NOT yet decentralized.)*
4. **Layer 3 (Market Bounties)**: Sponsors commit a hash of their hidden test suite before $H_{\text{commit}}$ and reveal tests after freeze (or seed them from the post-commit beacon).

### Q10: "Zero premine, zero ICO, zero team allocation—where does the very first `NOE` come from if committing requires a bond?"

Genesis starts with **`TotalGenesis = 0 NOE`** (`protocol/genesis.go`), and genesis BFT validators hold only non-spendable, non-minted bootstrap voting weight (`0` liquid `NOE`, see Section 10.1):

1. **Zero-Supply Bootstrap Window ($S_t < 1{,}000\text{ NOE}$)**: While circulating supply is below `1,000 NOE`, any miner may submit a CPU micro-PoW **`GenesisTicket`** (`TxBootstrapCommit`) in place of an `NOE` bond.
2. **First `NOE` Minted Strictly via PoI**: `GenesisTicket` itself mints **zero** coins. The first `NOE` is designed to be minted only when a verified `.noe` brain beats the planned Epoch 0 Baseline Tournament champion `M_0` (`SPEC-005 §1.1`, design-only) across the statistical significance and breakthrough gates.
3. **Permanent Bounded Free-Entry Slots (`MaxFreeEntrySlotsPerEpoch = 8`)**: Once $S_t \ge 1{,}000\text{ NOE}$, bonded miners enter without PoW, while 8 zero-bond slots remain permanently open per epoch so any `0 NOE` researcher can still compete. In `v0.9` these use exponential `+1` bit/slot ramp (`protocol/genesis.go`); in `SPEC-005 §4.4`, allocation upgrades to **lowest ticket-hash (best work) at $H_{\text{commit}}$** with a verification-cost difficulty floor to prevent slot-squatting. Note that on live `explorer.html`, `0 / 8` reflects the *current* epoch (the counter resets to `0/8` every epoch), whereas earlier generations (`Gen #1`, `Gen #2`) were admitted via free slots in historical epochs (`Ep 6`, `Ep 12`).

---

## 9. Reference Implementation Status (`v0.9.x` vs. Roadmap)

This repository ships a zero-external-dependency Go `1.27+` reference implementation (`no go.sum`) plus CLI binaries (`noegesis-node`, `noegesis-wallet`, `noegesis-eval`, `noegesis-import`), Python miner SDK (`sdk/python/`), and browser PWA (`site/`). Following the project's honesty standard (`docs/ARCHITECTURE-DIRECTION.md §3 & §5`), every capability is classified strictly as **`Implemented + Tested`**, **`Partial`**, **`Stub`**, or **`Design-Only`**:

| Module / Capability | Status | Code Evidence & Honest Caveats (as of `main`) |
| :--- | :---: | :--- |
| **Pure-Integer Deterministic VM (`SPEC-001/002`)** | `Implemented + Tested` | `evalvm/` — zero-float AST gate, cross-platform golden vectors, row-parallel `QMATVEC_Q8/Q4`, multi-head attention, lossless byte scoring. |
| **Consensus Invariant AST Gate** | `Implemented + Tested` | `ledger/invariants_test.go` — Phase A4 static AST gate enforcing zero I/O, zero wall clock (`time.Now`), zero floats, and zero RNG imports across all non-test Go files in `ledger/`, `protocol/`, and `evalvm/`. |
| **HuggingFace → `.noe` Compiler** | `Implemented + Tested` | `miner/hf_import.go`, `cmd/noegesis-import` — zero-dep Go compiler verified on `SmolLM2-135M` and `Qwen2.5-0.5B` (`Q8_B32`/`Q4_B32`). |
| **Post-Quantum Accounts (ML-DSA-65 & P2MR)** | `Partial` (ML-DSA-65 live; P2MR crypto-only) | `crypto/p2mr.go`, `ledger/tx.go`, `node/update.go` — FIPS 204 ML-DSA-65 ledger signatures, canonical `noe1_<64-hex>` addresses, and signed release manifests are `Implemented + Tested`. P2MR dual-leaf WOTS+ & Lattice Tripwire are implemented in `crypto/` + `noegesis-wallet` only, **not yet wired into `ledger/` consensus** (`SPEC-003 §2`). |
| **Seven-Stage Epoch State Machine** | `Implemented + Tested` | `ledger/chain.go`, `protocol/epoch.go` — height-driven stages, canary re-verification, unconditional Stage 7 re-verify for unbonded winners. *(Phase A `E1` extends full re-verify to bonded winners too.)* |
| **Permissionless Staking & Client-Signed Txs** | `Implemented + Tested` | `ledger/tx.go`, `cmd/noegesis-wallet` (`stake`/`unstake`/`send`), `POST /api/tx/submit`, `-dynamic-bft` bootstrap+staker merge. *(Validator equivocation slashing & unbonding period `E2` are still `Design-Only`.)* |
| **Python Miner SDK (`train_ssm_miner.py`, `rsi_agent.py`)** | `Implemented + Tested` | `sdk/python/` — auto-detects `testnet`/`mainnet` to use local node identity + `bootstrap_commit`; `--auto-advance` restricted to `devnet`; `rsi_agent.py --bootstrap` functional. |
| **BFT Consensus & View-Change** | `Partial` | `p2p/bft_consensus.go`, `ledger/bft.go` — cross-process ML-DSA-65 QC voting & view-change, plus Phase A3 block header timestamp monotonicity & `≤ 7200 s` max-step validation (`SPEC-003 §3.5`). Tendermint 2018 two-phase BFT with POL (`arXiv:1807.04938`) is drafted in `SPEC-003 §4.5` (Phase A5 design, pending architect review); equivocation slashing/unbonding (`E2`) and minimum phase durations (`E6`) remain open. Deterministic label seeds are rejected on `testnet`/`mainnet`; `docker-compose.bft.yml` is local demo only. |
| **P2P Sync, PEX & DNS Seeds** | `Partial` | `p2p/`, `cmd/noegesis-node` — TCP sync, PEX, and default `seed1/seed2.noegesis.com:9090` DNS lookup implemented, **but public TCP seed VPS hosts are NOT yet deployed** (DNS currently unresolvable). |
| **Layer 1 Reality Exam Assembly** | `Partial` | `miner/reality_feed.go`, `node/node.go`, `ledger/block.go` — Phase A2 removed `ExamProvider` and HTTP/wall-clock from consensus: `H_exam+1` embeds `Block.ExamPayload` (`≤ 256 KiB`) verified purely offline from `blocks.log`, with cutoff strictly anchored to `Block[H_commit].Header.TimestampUnix` (Phase A3). Still **proposer-mediated** until Phase B `SPEC-004` (`TxExamData` + commit-reveal beacon + trimmed comparison, **`Design-Only`**). |
| **Layer 2 Formal Verification Exam** | `Partial` | `miner/formal_exam.go` — Level-0 arithmetic/logic generator exists for CLI/telemetry only; **not yet wired into consensus**. Adaptive multi-family Layer 2 is **`Design-Only`** (`SPEC-004 §6.5`). |
| **Interactive $O(\log T)$ Bisection Challenge** | `Stub` | `protocol/epoch.go` — currently replays full $O(T)$ on-chain rather than multi-round `TxBisect` over step checkpoints. Full 4-level bisection is **`Design-Only`** (`SPEC-006`, Phase C). |
| **Network Merkle DAS & Multi-GB Chunked Reveal** | `Stub` | `storage/`, `protocol/epoch.go`, `p2p/wire.go` — DAS currently self-samples local store; `TxReveal` capped at `16 MiB` wire frame. Chunked reveal, `WeightRootV2`, and P2P DAS audits are **`Design-Only`** (`SPEC-006`, Phase C). |
| **Layer 3 Market Bounties** | `Design-Only` | `protocol/bounty.go` — Phase A1 removed off-consensus HTTP bounty mutation endpoints (`POST /api/bounties/create\|settle`) from the node; library retained pending an on-chain `TxBounty*` SPEC. |
| **Log-Relative Reward, Significance Gate & Epoch 0 Tournament** | `Design-Only` | `spec/SPEC-005-TOKENOMICS.md` (architecture-approved 2026-12-08) — replaces `v0.9` fixed `ΔL_min = 20,000 μnat` & uniform `M_0` with `128–512 KiB` `Z=3` batch-means LCB, `r = ln(L_base/L_new)`, non-refundable `EvalFee`, best-work free slots, and bootstrap sunset (Phase B). |

---

## 10. Governance, Decentralization Boundaries, and Risk Disclosures

### 10.1 Current Governance & Validator Authority (Honest `v0.x` Reality)

- **Maintainer & Release Signing Concentration**: During the `v0.x` testnet phase, SPEC proposals, reference repository merges, and binary release manifests are controlled by the core maintainers, and release manifests are signed by a single ML-DSA-65 release key (`noe1_f8ee8d89bc172ccf...`, fingerprint published independently at `https://noegesis.com/security` and `/.well-known/noegesis-signer.txt`). A release-signing key authenticates **only** that a binary came from a specific build channel—it does **not** grant consensus authority to force upgrades; node operators remain free to audit, compile from source, or reject any change. Before mainnet, release signing targets multi-maintainer / threshold signatures and deterministic CI provenance builds (`actions/attest-build-provenance`).
- **Genesis BFT Committee & Non-Spendable Bootstrap Weight**: In `noegesis-testnet-1`, the initial 4-validator committee is operator-designated via `BootstrapValidators`. Each genesis validator's initial `VotingPower = 100 × 10^8` (`node/bft_runner.go:138`) is **non-spendable, non-minted consensus weight (`genesis_bootstrap_weight`, `0` liquid `NOE`)**, NOT a token balance or premine (`TotalGenesis = 0 NOE`). For mainnet, `SPEC-005 §5` requires full public disclosure of any bootstrap committee operators and an **automatic protocol sunset** (`K_sunset` epochs or `S_handover` staked `NOE`) after which consensus is 100% permissionless stake-based.
- **Demo Key Hygiene**: Early `docker-compose.bft.yml` demos derived validator keys from public string labels (`NOEGESIS_VALIDATOR_SEED`), which are trivially derivable by anyone. On `main` (`d30ef64`), deterministic label seeds are hard-rejected on `testnet` and `mainnet` (requiring CSPRNG `0600` wallet keyfiles), and `docker-compose.bft.yml` is strictly scoped to local single-machine demonstrations (`noegesis-local-demo-bft`).

### 10.2 Mainnet Launch Gate

Noegesis version numbers remain in `0.x` until all six mainnet readiness gates (`docs/ARCHITECTURE-DIRECTION.md §4`) are met:
1. Consensus invariant test gates pass (zero I/O, zero wall-clock, zero floats, deterministic iteration, single state entry point);
2. Proposer-neutral exam oracle (`SPEC-004`) deployed and adversarially tested;
3. Statistical significance gate (`Z = 3`, `≥ 128 KiB`), log-relative issuance, and evaluation fees (`SPEC-005`) active;
4. Real multi-round on-chain interactive bisection verified with adversarial tests (required before Desktop/Flagship; Edge may launch earlier with full re-verification);
5. Public Edge-tier testnet operates continuously across multiple epochs with zero consensus splits or invalid mints;
6. Independent third-party security and cryptographic audit completed.

### 10.3 Risk & Legal/Compliance Disclosures

1. **Testnet Value & Wipe Risk**: All tokens on `devnet`, `noegesis-testnet-1`, and any pre-mainnet testnet are worthless test units that will be wiped or reset without compensation. Do not buy, sell, or value testnet `NOE`.
2. **Audit & Software Risk**: As of this writing, **no independent third-party security or cryptographic audit** has been completed. The Go implementation (`v0.9.x`) contains known consensus and economic limitations documented in Section 9 and `docs/ARCHITECTURE-DIRECTION.md`. Running node software or staking/locking funds on experimental networks carries risk of bugs, forks, and total loss.
3. **Regulatory & Tax Compliance**: Participation in open-source software, mining, staking, or operating validators may be subject to securities, money-transmission, tax, sanctions, or AI/export-control laws depending on jurisdiction. Noegesis is an open-source protocol with no issuer, foundation token sale, or investment promise; every participant is solely responsible for their own legal and tax compliance.
4. **Model & Data Licensing Risk**: Submitters who upload `.noe` models or `TxExamData` bear sole legal responsibility for respecting third-party copyrights, dataset terms, and open-weights licenses (see FAQ Q5).

---
---

# Part II — 中文完整版

# 智生（Noegesis）：点对点永续进化的超级智能

**版本**：`白皮书 v0.4`（对齐参考实现 `v0.9.x` 与规范 `SPEC-001`–`SPEC-005`） · **域名**：`noegesis.com` · **原生货币单位**：`NOE`（`1 NOE = 10^8 noets`）

---

## 摘要

面向硅基时代的点对点货币协议，不应把经济稀缺性仅锚定在消耗电力、制造热力学增熵的哈希碰撞上；人类文明的行星级智能，也不应被永远封闭在会随公司兴衰、受垄断寻租与单一时代架构锁死的闭源围墙之内。本文提出 **Noegesis（中文名「智生」，原生货币 `NOE`）**——一种将货币发行与智能进化耦合的去中心化协议。协议不再通过工作量证明（PoW）增发货币，而是依据**可验证的信息熵减——智能证明（Proof of Intelligence, PoI）**释放铸币权。矿工可在链下自由使用任意硬件与训练范式构建可执行大脑（架构程序 + 定点量化权重），于纪元截止高度前加密锁定承诺，并在截止高度*之后*进入链上的公开数据流与未来随机种子生成的形式化验证题上接受考核。全网验收运行在纯整数确定性张量虚拟机规范（`SPEC-001`/`SPEC-002`）之下，使遵循同一规范的节点输出相同的整数交叉熵损失 `Loss_int64`（当前已在 5 个 OS/arch 目标的 CI 上验证一致性）。仅当候选大脑在**同一张纪元考卷**上超越当前全局基线并跨过突破与统计显著性门槛时才触发铸币，而领取铸币权的唯一对价是公开发布胜出大脑，并使其立即成为下一纪元的新起跑线。通过将抗量子极简快账本（FIPS 204 ML-DSA-65 + SHA-256）与慢层进化棘轮解耦，Noegesis 旨在把全人类与 AI Agent 的自利算力竞争引导为一条持续演化、公开发布的开源智能主干。

> **当前现状如实披露（`v0.9.x` 工程测试网阶段——主网尚未启动）**：
> 截至本版修订，Noegesis 处于早期工程测试网阶段（`noegesis-testnet-1`，每纪元仅 10 区块），当前线上活跃冠军（`Gen #2`）是一个约 `324 KiB`、以英文技术语料为主的字节级神经状态空间模型（SSM）。测试网 `NOE` **没有任何货币价值，且绝不会延续至主网**。**明确的 `v0.9` 信任假设**：在 `v0.9` Phase A2 阶段，Layer 1 考卷组装**假设当前 `H_exam` 出块人可信**——共识仅校验考卷结构自洽、来源白名单与截止时间戳（共识内禁止实时 HTTP 回源以保证确定性重放），因此若出块人与矿工合谋伪造 Layer 1 文本，即使存在 commit-reveal 也可获得近乎零损失并提取超过 `10%` 储备。出块者零裁量的 Layer 1 考卷预言机（`SPEC-004`）、`128–544 KiB` 考卷扩容（`miner.MainnetRealityPolicy` + `SPEC-005 §3`）以及真正的多轮链上交互式二分挑战（`SPEC-006`）均在 Phase B/C 规范中定义并尚未在测试网启用（逐模块实现状态见第 9 节，治理与风险披露见第 10 节）。

---

## 1. 动机与货币史定位

人类历史上每一次货币范式跃迁，本质上都是价值锚定物的物理或制度升级：

1. **商品货币（黄金）**：锚定原子的地质稀缺性。抗伪造，但清算迟缓、本身是静止资本。
2. **主权法币**：锚定国家税收与强制信用。清算高效，但结构性面临超发稀释与政治捕获。
3. **工作量证明加密币（比特币）**：锚定可验证的热力学做功（SHA-256 原像搜索）。实现了去信任与抗审查，但其庞大的电力消耗在物理学上仍是纯粹的废热耗散——**热力学增熵**。
4. **智能证明货币（Noegesis）**：锚定**可验证的信息熵减（负熵）**。每一枚被铸造的 `NOE`，都对应在未知纪元考卷上相对于前代公共基线的一次可公开复验的压缩与推理进步。

与货币史并行的是当代智能治理的深层危机。碳基生物演化耗费 40 亿年，靠盲目的 DNA 突变与自然选择推进，演化成果封闭在物种体内且随个体死亡归零；当代前沿 AI 虽突飞猛进，却高度集中于少数闭源巨头之手，受限于商业寿命、垄断壁垒、审查风险与当前时代的模型架构锁死。

Noegesis 用同一套第一性原理回应这两个问题：正如比特币把电力竞争转化为不可篡改的账本，Noegesis 试图把全球算力博弈转化为一条**开放、持续演化的公共智能谱系**：

- **时间之箭与后置随机性**约束考卷背题与提前泄题（残余预言机边界详述于第 7.1 节）；
- **信息压缩与形式化真理**构成客观的适应度函数；
- **确定性验收与开源棘轮**构成遗传与自然选择；
- **`NOE`** 则是驱动全球自利参与者持续推进公共基线的激励通货（ATP）。

---

## 2. 五大第一性原理公理

### 公理一：压缩作为可度量的智能代理指标（Compression as a Measurable Proxy）

对于在目标分布 $P^*$ 产生的未知序列 $D = (x_1, x_2, \dots, x_N)$ 上评估的概率世界模型 $M$，其平均负对数似然（交叉熵损失）为：

$$L(M; D) = -\frac{1}{N}\sum_{i=1}^{N} \ln P_M(x_i \mid x_{<i}) \approx H(P^*) + D_{\text{KL}}(P^* \,\|\, P_M)$$

根据香农信源编码定理，在未知样本分布 $P^*$ 上获得更低的期望交叉熵 Loss，直接对应更短的期望无损编码长度，并严格降低模型分布与考卷分布之间的 KL 散度 $D_{\text{KL}}(P^* \,\|\, P_M)$。在受限的算力、内存与体积预算下，要在多样且持续演化的真实流上系统性降低 Loss，模型会受到强激励去捕捉更深层的语言、数学、程序与结构规律——但需诚实指出，单靠字节级压缩并非长程规划与因果干预能力的完整充分条件，因此协议同时引入 Layer 2 形式化推理与 Layer 3 市场悬赏作为平衡（见第 7.2 节）。

### 公理二：时间之箭与诚实的预言机边界（The Arrow of Time）

任何静态基准测试终将被数据污染、过拟合与刷榜攻破。Noegesis 借助区块高度的因果顺序与后置随机性来约束背题，同时严格区分共识**能证明**与**不能证明**的边界（`SPEC-004 §1.3`）：

1. **截止前盲承诺**：所有候选大脑必须在纪元截止高度 $H_{\text{commit}}$ 之前提交加密承诺并锁死；
2. **两类性质不同的后置考卷来源**：
   - **Layer 2 — 未来随机种子生成的形式化真理题（强不可预知性）**：由在 $H_{\text{commit}}$ 时刻尚未存在的随机种子程序化生成数学、符号代数、程序轨迹预测与约束求解题。`v0.9` 原型暂用 `SHA256(blockhash(H_commit + k) || t)`；已拍板的 Phase B 升级（`SPEC-004 §4`）将其替换为**验证者先承诺后揭示的随机信标（Commit-Reveal Beacon）**（弃权不揭示即罚没），消除出块者免费研磨区块哈希的漏洞。因为随机种子在 $H_{\text{commit}}$ 时不存在，Layer 2 考题在封箱交卷前无法被泄露或预计算（仅存 `SPEC-004 §4` 如实披露、受罚没约束的末位揭示者弃权偏差）。
   - **Layer 1 — 截止后上链的公开数据流（有界防污染，而非「物理证明首次创作时间」）**：共识**无法证明**某段文本（如 arXiv 预印本或未合并代码 PR）是在 $H_{\text{commit}}$ 之后才*首次写成或公开*的；共识只能证明该数据是在 $H_{\text{commit}}$ 之后才**被打包上链**（`SPEC-004` 的 `TxExamData` 位于 `(H_commit, H_data]` 窗口内）。旧文本重投导致的数据污染、或交卷后针对已锁定模型的定向灌水，是核心的去中心化预言机问题（第 7.1 节）。作为 **Phase B 设计目标（`SPEC-004`，`v0.9` 尚未实现）**，该方案不宣称物理上杜绝污染，而是计划通过**出块者零裁量加权抽样**、**100% 销毁的按字节数据费（`DataFee`）**与**双侧 10% 截尾配对比较（`TrimBps`）**，将攻击者的作弊收益定量压制在铸币门槛之下。

### 公理三：训练自由、纯整数确定性验收（Deterministic Integer Verification）

分布式共识不能容忍浮点漂移。在不同 GPU 微架构、SIMD 宽度、FMA 融合指令与编译器优化下，IEEE-754 `float32`/`bfloat16` 的累加顺序差异会导致低位误差，在微小胜负差处引发共识分叉。

Noegesis 将**训练**与**验收**彻底分离：

- **链下训练完全自由**：矿工可使用 FP8、BF16、模拟芯片、进化搜索、符号蒸馏、强化学习或未来尚未发明的任何算法与硬件进行训练。
- **全网共识验收严格纯整数确定性**：提交的大脑必须编译到 Noegesis 纯整数确定性评估虚拟机（`SPEC-001`/`SPEC-002`）——采用定点量化权重、结合律精确分块点积 `BDOT32` 以及定点分段/查表 `log-sum-exp` 交叉熵。遵循同一规范的实现输出相同的 64 位有符号整数 `Loss_int64`（当前已在 `linux/amd64`、`linux/arm64`、`darwin/arm64`、`darwin/amd64`、`windows/amd64` 这 5 个 OS/arch 目标的 CI 上验证）。

### 公理四：开源棘轮（The Open-Source Ratchet）

没有盲承诺，率先突破的矿工会被抢跑抄作业；没有强制公开发布，社会就会为私有黑箱支付铸币税。Noegesis 建立单向不可逆的**开源棘轮**：

1. **盲承诺（Commit）**：在 $H_{\text{commit}}$ 前，矿工 $i$ 提交抗量子签名的盲承诺并锁定防垃圾押金 $B_{\min}$（或使用有界微 PoW 免费槽）：
   $$C_i = \text{SHA256}(\text{"noegesis/v0/commit"} \parallel \text{addr}_i \parallel \text{tier} \parallel \text{epoch} \parallel \text{arch\_hash}_i \parallel \text{weight\_root}_i \parallel \text{nonce}_i)$$
2. **严格同卷突破门禁**：揭示并确定性评估后，旧冠军 $M_{t-1}$ 与候选者 $M^*$ 必须在**同一张纪元考卷 $E_t$** 上接受复测（不同纪元的原始得分绝不跨期直比）。仅当 $M^*$ 在 $E_t$ 上跨过突破与统计显著性门禁时才释放铸币权（详见 5.2–5.3 节）：
   $$\Delta L_t = L_{\text{int64}}(M_{t-1}; E_t) - L_{\text{int64}}(M^*; E_t) \ge \Delta L_{\min} \quad \text{（SPEC-005 升级为对数相对进步 } r \ge r_{\min} \text{ 且 } Z=3 \text{ 批均值显著）}$$
3. **公开发布即领奖对价**：领取 `NOE` 的硬性前提是公开发布与 $(\text{arch\_hash}, \text{weight\_root})$ 严格匹配的完整可执行架构程序与定点权重。
4. **棘轮锁死新基线**：纪元终结后，$M_t \leftarrow M^*$ 立即成为第 $t+1$ 纪元全网共同的起跑线。任何后来者均可检查、蒸馏、微调或在架构上超越 $M_t$。（关于协议层「技术公开可用」与法律层「开源许可证合规」的区别，见 FAQ Q5 与第 10 节。）

### 公理五：快慢解耦（Decoupled Ledger & Evolution）

真正的智能跃迁以周为尺度，而日常清算与 AI Agent 之间的微支付要求秒级确认。把两者硬绑在同一个同步出块循环中必然两败俱伤。

Noegesis 将协议解耦为两层：

- **快层（抗量子极简账本）**：负责交易排序、纪元高度时钟、押金托管、承诺锚定与高频微支付，当前链上交易统一采用 **FIPS 204 ML-DSA-65** 签名验真（`ledger/tx.go`，规范 `noe1_<64-hex>` 地址）。在密码库与钱包层（`crypto/p2mr.go`、`noegesis-wallet`），项目同时实现了绑定 ML-DSA-65 与纯 `SHA-256` WOTS+ 有状态逃生路径及格密码熔断绊线的 **P2MR 双叶子原型**，但**链上账本共识目前仅验签裸 ML-DSA-65 地址**（P2MR 链上花费路径与熔断激活尚未接入 `ledger/`，详见 `SPEC-003 §2` 与第 9 节）。
- **慢层（智能进化纪元引擎）**：主网以 7–14 天为一个纪元（`ledger/block.go:37` 定义为 `10,080` 区块 ≈ 7 天，配合 `SPEC-004 §2` 最短区块时长校验；测试网为方便联调设为 10 区块）。负责押金/评估费驱动的**金丝雀快筛**、全量确定性评估、**乐观二分欺诈挑战**（Phase C 规划；上线前一律全量复算赢家）、基线棘轮更新与弹性铸币发行。

---

## 3. 确保「持续进化」的三项关键基因

绝大多数协议会把诞生年份的技术假设写死在共识里，十年内便彻底化石化。Noegesis 从设计层植入三项机制，使公共智能主干能够跨越架构代际持续演进：

### 3.1 架构本身也可进化的确定性沙箱

评估规范**绝不写死为 2026 年的 Transformer**、注意力头数或 LayerNorm。`SPEC-001` 与 `SPEC-002` 定义了一个可组合的纯整数确定性张量虚拟机（未来可平滑演进至确定性纯整数 WASM），仅对以下三项硬预算设限：

- 单字节/token 最大**算力 Gas 上限**（$G_{\max}(c)$）；
- 最大**工作内存 / 状态 RAM 上限**（$W_{\max}(c)$）；
- 最大**架构程序 + 权重体积上限**（$S_{\max}(c)$）。

矿工提交的是完整的「**架构程序 + 定点权重**」可执行大脑。无论未来诞生状态空间模型、稀疏路由图、循环网络还是神经符号推理器，只要在同等 $(G_{\max}, W_{\max}, S_{\max})$ 预算下实现更优得分，即可在不硬分叉的情况下自然替代旧架构。

### 3.2 多尺度算力生态位（帕累托前沿并行赛道）

如果全网只奖励绝对 Loss 最低的单一巨型模型，兆瓦级算力巨头会主导铸币权，且产出无人能在本地运行的巨兽。Noegesis 按推理预算划分三个帕累托前沿档位（`SPEC-002 §6` 目标生产包络）：

| 生态位档位 | 目标生产上限 ($S_{\max}$ / $G_{\max}$) | 目标硬件与验证模式 | 奖励权重 $w_c$ | 开放进度 |
| :--- | :---: | :--- | :---: | :--- |
| **Tier 0 — 端侧档（Edge）** | `≤ 2 GiB` / `≤ 2×10⁹` gas/B | 手机、笔记本、消费级 CPU；全节点纯整数复算可行（0.5B 模型跑 `544 KiB` 考卷约 `1.5–2h`/纪元，文档级并行前） | 25% | **Phase D 首个公开测试网档位**（Phase 0 原型暂用 `64–512 KiB` 轻量上限） |
| **Tier 1 — 桌面档（Desktop）** | `≤ 16 GiB` / `≤ 1.6×10¹⁰` gas/B | 消费级工作站 / 单卡节点；**必须依赖 Phase C 交互式二分** | 35% | 挂钩 Phase C（全节点 CPU 复算模式下不开放） |
| **Tier 2 — 旗舰档（Flagship）** | `≤ 256 GiB` / `≤ 1.2×10¹¹` gas/B | 开放科研集群；**必须依赖 Phase C 二分 + GPU 整数加速** | 40% | 挂钩 Phase C（全节点 CPU 复算模式下不开放） |

> **如实进度说明**：当仅开放 Edge 档（或单个试点档位）时，未开放档位的权重额度自动留在未铸造储备 $U_t$ 中，既不会销毁也不会挪给其他档位。在 Phase C 真正的乐观交互式二分与分块 DA 经实测证明验证成本可承受之前，Desktop 与 Flagship 档**不会开放**（见 `docs/ARCHITECTURE-DIRECTION.md §1.4-C & §4`）。

### 3.3 三层可演化考卷

为避免模型沦为被动的文本统计机器，协议设计由三层后置测试加权构成（`SPEC-004`）：

1. **第一层：世界压缩流（Layer 1）**：对截止后上链的数据贡献（`SPEC-004` `TxExamData`，链下工具可从公开代码、学术预印本、技术文档等采集提交）做逐文档状态重置的确定性交叉熵评测，并以双侧 `10%` 截尾配对比较计分；
2. **第二层：未来随机种子的客观真理题（Layer 2）**：由后置随机信标（`SPEC-004 §4 & §6.5`）现场程序化生成多步模算术、程序轨迹预测、符号代数化简、小规模 SAT 等题目，**仅对答案字节计分**，且各题族难度等级 $\ell_k$ 随基线水平自适应攀升；设定固定权重（初始 `25%`）与不退化约束，防止模型牺牲推理能力去迎合 Layer 1；
3. **第三层：市场悬赏流（Layer 3）**：人类、实验室与 AI Agent 用 `NOE` 发布带确定性验收器的公开悬赏题库，用真实需求引导公共智能进化。*（现状：`仅设计` — Phase A1 已从节点移除绕过区块改账本的链下悬赏端点，`protocol/bounty.go` 仅保留作库，待上链交易 `TxBounty*` 规范落定后实现。）*

---

## 4. 七阶段纪元状态机

每个算力生态位在纪元 $t$ 内运行同一套七阶段状态机：

```text
[1. 盲承诺 Commit] ──(H_commit)──► [2. 未来现实 Future Reality] ──(H_exam)──► [3. 揭示 Reveal]
                                                                                     │
                                                                                (H_reveal)
                                                                                     ▼
[7. 棘轮与铸币 Ratchet & Mint] ◄──(H_final)── [6. 验证/二分挑战 Challenge] ◄── [5. 确定性评估 Eval] ◄── [4. 金丝雀快筛 Canary]
```

| 阶段 | 区块高度窗口 | 协议动作与共识不变量 |
| :--- | :--- | :--- |
| **1. 盲承诺（Commit）** | $[H_{\text{start}}, H_{\text{commit}}]$ | 矿工提交 ML-DSA-65 签名的盲承诺 $C_i$ 并锁仓押金 $B_i \ge B_{\min}$（或附带免费槽 `GenesisTicket`）。`SPEC-004` 下验证者同步提交 `TxBeaconCommit`。 |
| **2. 未来现实（Future Reality）** | $(H_{\text{commit}}, H_{\text{exam}}]$ | 后置数据以 `TxExamData` 进入 `(H_commit, H_data]`，随后验证者在 `(H_data, H_exam]` 提交 `TxBeaconReveal`（`SPEC-004`）。到达 $H_{\text{exam}}$ 时每个节点独立推导逐字节一致的 `ExamRoot_t`、`CanaryRoot_t` 与 Layer 2 考题，出块者零裁量。*（`v0.9` 原型暂由出块者组装 Layer 1，见第 9 节。）* |
| **3. 揭示（Reveal）** | $(H_{\text{exam}}, H_{\text{reveal}}]$ | 已承诺矿工公开 $(\text{arch\_program}, \text{weights}, \text{nonce})$ 并声明自算的 $(\text{CanaryLoss}, \text{FullLoss}, \text{TraceRoot})$。必须与 $C_i$ 逐字节吻合；弃权不揭示者扣除 50% 押金。 |
| **4. 金丝雀快筛（Canary）** | $(H_{\text{reveal}}, H_{\text{canary}}]$ | 在确定性金丝雀子卷上初筛。`SPEC-005 §4.1` 下每笔揭示均需支付不可退还的按 Gas 计价评估费 `EvalFee`（进入验证者池）。凡违反 VM 规范、属垃圾提交或伪造金丝雀成绩者，立即淘汰并罚没押金。 |
| **5. 确定性评估（Deterministic Eval）** | $(H_{\text{canary}}, H_{\text{eval}}]$ | 通过快筛的候选者在**同一张全量考卷 $E_t$** 上与重测后的旧基线 $M_{t-1}$ 对比排序。`SPEC-004/005` 下按混合对数相对进步 $r$ 排序，并校验统计显著性与 Layer 2 不退化。 |
| **6. 验真 / 乐观二分挑战（Challenge）** | $(H_{\text{eval}}, H_{\text{final}}]$ | **Phase C 目标设计**：在执行步 $1 \dots T$ 上进行 $O(\lceil \log_2 T \rceil)$ 轮交互式二分定位，锁定唯一分歧单步重放裁决（作假者罚没 100% 押金：50% 销毁、50% 奖给挑战者）。**现阶段过渡规则（Phase A E1）**：在真正的多轮链上二分上线前，**所有**暂定赢家（无论是否带押金）一律由共识全量复算，绝不采信矿工自报的全卷 Loss。 |
| **7. 棘轮与铸币（Ratchet & Mint）** | $H_{\text{final}}$ | 若经复验的胜者 $M^*$ 满足全部突破与显著性门槛：（a）$M_t \leftarrow M^*$ 更新为新基线；（b）铸造奖励 $R_t$（`SPEC-004 §7.2` 划拨 5% 给计分数据贡献者，`SPEC-005 §4.1` 从赢家奖励中扣除 `FullVerifyCost` 进入验证者池）并退还押金。否则：**严格零增发**，基线保持 $M_{t-1}$。 |

---

## 5. 铸币发行、统计显著性与公平启动机制

Noegesis 拒绝「只要时间流逝就无条件印钞」的通胀模型。货币发行严格受**经显著性检验的有效智能增量**门控，并具备渐近硬顶。

### 5.1 总量常数与发行时间线

- **渐近总量硬顶**：$S_{\max} = 21{,}000{,}000\text{ NOE} = 2.1 \times 10^{15}\text{ noets}$。
- **纪元 $t$ 初始流通量与剩余储备**：当前供应 $S_t < S_{\max}$，未铸造储备 $U_t = S_{\max} - S_t$。
- **基础释放率（$\alpha = 1/256 \approx 0.390625\%$）**：单期储备提取由第 5.2 节（`SPEC-005 §2.3`）的指数提取公式决定，**没有单期封顶**；每份标准释放额度（$n = 1$，即 $r = r_{\text{unit}}$）对应释放 $\alpha \cdot w_c \cdot U_t$，呈平滑指数衰减、无阶跃减半冲击，且恒有 $R(t, c) < U_t$ 与累计发行 $\sum R_t < S_{\max}$。

**发行半衰期与纪元时钟对照** *（按每期 1 份标准释放额度 $n = 1$ 示意）*：

| 运行模式 | 每份标准额度（$n = 1$）释放比例 | 释放一半总量所需纪元（按每期 $n = 1$ 计） | 对应现实时间（按 `7–14 天/纪元`） |
| :--- | :---: | :---: | :---: |
| **三档全开（`100%` 权重）** | $\alpha = 1/256 \approx 0.391\%$ | $\lceil \ln 2 / \ln(256/255) \rceil \approx \mathbf{177\text{ 纪元}}$ | **约 3.4–6.8 年**（存在部分突破或零增发纪元时更长） |
| **仅开放 Edge 档（`25%` 权重，Phase D / 主网初期）** | $0.25/256 \approx 0.098\%$ | 约 **709 纪元** | **约 13.6–27.2 年** |
| **当前 `v0.9` 工程测试网** | 每纪元 `10` 区块（`3/2/3/2`，`ledger/block.go:25`） | 仅用于快速联调验证 | **测试网币零价值，绝不延续至主网** |

主网默认纪元时钟为 `10,080` 区块（`5,760` 承诺 / `1,440` 后置等待 / `1,440` 揭示 / `1,440` 挑战，`ledger/block.go:37`，按 60 秒/块约 7 天），并在 Phase A/B 叠加共识区块时间戳校验与各阶段最短时长约束（`SPEC-004 §2`，修复审计项 `E6`）。

### 5.2 路径无关的对数相对发行公式（`SPEC-005 §2.3`，E9 修订 — 已实现于 `protocol/monetary.go`）

代币经济审计 `E5` 与 `E9` 指出历史 `v0.9` 固定上限 + 绝对 $\Delta L$ 公式（**已被 `SPEC-005` 取代**）存在两项根本缺陷：（1）绝对 $\Delta L$ 使发行严重前置到早期 `8.0 bpb` 阶段，而成熟期 `1.6 bpb` 附近的真实突破只能拿零头；（2）旧的封顶公式（单期封顶于 `min(1, r / r_unit)`）会激励矿工**囤积并分期释放**重大突破——将 `6` 份额度（`6·r_unit`）的突破拆成 6 期释放约可多拿 6 倍奖励，这正是 `E9` 的修复动机。若改用简单比值 $\Delta L / L_{\text{base}}$，又因 $\delta_1/L + \delta_2/(L-\delta_1) > (\delta_1+\delta_2)/L$ 而破坏拆期中性。

因此，`protocol/monetary.go` 现已采用纯整数 `evalvm.LnQ16` 与 `Q48` 128 位中间值（零浮点）实现**严格可加的对数相对进步**与**无封顶、路径无关的储备指数提取**（`SPEC-005 §2.3`）：

$$r = \ln\!\left(\frac{L_{\text{base}}}{L_{\text{new}}}\right), \qquad n = \frac{r}{r_{\text{unit}}}, \qquad \beta_c = 1 - \frac{w_c}{256}$$

$$R(t, c) = \begin{cases} 0 & \text{若 } r < r_{\min} \text{ 或未通过批均值统计显著性检验} \\ \left\lfloor U_t \cdot \left(1 - \beta_c^{\,n}\right) \right\rfloor & \text{其他情形} \end{cases}$$

- **严格路径无关（拆期无套利）**：由于 $\ln(L_0/L_2) = \ln(L_0/L_1) + \ln(L_1/L_2)$ 且 $U(1-\beta^x) + U\beta^x(1-\beta^y) = U(1-\beta^{x+y})$，新公式与拆分方式无关——拆期释放**最多**与一次性交出拿得一样多；一旦期间有其他档位铸币或被对手抢先，拆期收益严格更亏，立即完整公开在任何突破幅度下均为弱占优策略。
- **常规区间平滑衔接且无封顶安全**：当 $n = 1$（$r = r_{\text{unit}}$）时，$R = U_t(1-\beta_c) = w_c \cdot U_t / 256$ 对应一份标准释放额度，且无需人工封顶即恒有 $R < U_t$。
- **集中管理的待校准参数（`protocol/params.go`）**：$r_{\min} \approx 0.5\%$（`RMinQ16 = 328`）、$r_{\text{unit}} \approx 5\%$（`RUnitQ16 = 3361`，含义：值一份标准额度的相对改进）。在 Phase B（`SPEC-004 §6.3, §7.2`）中，$r$ 将升级为双层混合进步 $(1 - w_{\text{L2}})r_{\text{L1}} + w_{\text{L2}}r_{\text{L2}}$（`L2WeightBps = 25%`），成功铸币时拨出 `DataShareBps = 5%` 分配给进入**截尾计分集**（`SPEC-004 §7.2`）的诚实考卷数据贡献者。

**核心经济学与手续费规则**：
- **无突破即零增发**：停滞纪元严格铸造 `0 NOE`。
- **验证者靠评估费与手续费生存，不切分铸币（`SPEC-005 §4.2`）**：每笔揭示支付不可退还的 `EvalFee`，赢家全量复算费用 `FullVerifyCost` 从奖励中扣除，统一汇入验证者池按质押比例分配给满足 `≥2/3` 活性签名的验证者；快层交易手续费维持 50% 给提议者 / 50% 销毁。
- **结构性通缩黑洞**：垃圾提交、弃权不揭示与欺诈罚没押金 **50% 永久销毁**；Layer 1 的 `DataFee`（`SPEC-004 §3.2`）**100% 销毁**。

### 5.3 考卷规模、统计显著性与同卷可比原则

**为什么 `v0.9` 原型的 `1,536 B` 考卷不足以支撑主网铸币？**
`v0.9` 历史原型（**已被 `SPEC-005` 取代**）仅使用 `1,536` 字节考卷与固定绝对门槛 `ΔL_min = 20,000 μnat`（`0.02 nat/B ≈ 0.029 bpb`）。由于自然语言与代码的相邻字节存在强自相关且跨文档异质，天真的 i.i.d. 误差公式会严重低估真实抽样波动。我们使用线上测试网真实 `.noe` 大脑 `Gen #1`（`KN-Bigram`）与 `Gen #2`（`NeuralSSM-d32`）做了直接实测：

- 在 `118,784 B` 同质英文技术文档（`spec/*.md`、`README.md` 与英文版白皮书）上：逐字节配对差值标准差 `sd = 0.6612 nat/B`，1 阶自相关 $\rho_1 = 0.293$。按 i.i.d. 估算的 `SE(1,536 B) = 0.0169 nat/B`，但 **79 个不重叠 `1,536 B` 窗口的真实经验标准差高达 `0.1490 nat/B`（`0.215 bpb`）**——是 `ΔL_min = 0.02 nat/B` 的 **7.5 倍**！
- 在 `81,920 B` 中英双语混合语料上，跨语域切换使 `1,536 B` 窗口真实标准差进一步放大到 `0.3276 nat/B`（`0.473 bpb`）。

由此可证：**`1,536 B` 考卷配固定常数门槛在统计上显著不足以区分真实进步与抽样噪声**——这属于必须通过协议升级解决的设计问题，而非文案修辞问题。

**已拍板的协议根治方案（`SPEC-004 §6.2, §9` & `SPEC-005 §3`，Phase B）**：
1. **扩大多文档考卷规模**：Layer 1 扩容至 `TargetL1Bytes = 512 KiB`（下限 `MinL1Bytes = 128 KiB`，至少 `32` 个 `4 KiB` 连续批、来自 `≥ 16` 个独立贡献者），外加 `32 KiB` Layer 2 答案字节。
2. **截尾批均值置信下界门禁（$Z = 3$）**：按 `B = 4,096 B` 切批，计算每批配对差 $d_j = (\text{Tot}_{\text{base}}(j) - \text{Tot}_{\text{cand}}(j))/B$，对双侧各裁去 `10%`（`TrimBps = 1000`），用纯整数 `ISqrt64` 计算截尾均值 $\bar{d}$ 与标准误 $\text{SE}$，要求同时满足 $\bar{d} - 3\cdot\text{SE} \ge 0$ 与 $r \ge r_{\min}$。按上述英文实测 `4 KiB` 批标准差 `0.1348 nat/B` 计，在 `128 KiB`（`32` 批）时 `3·SE = 0.0715 nat/B`，在 `512 KiB`（`128` 批）时进一步收敛至 `0.0357 nat/B`（约 `0.052 bpb`）。

**同卷可比原则（消除跨期 bpb 误解）**：
由于每个纪元都会抽取全新考卷，不同考卷的固有信息熵 $H(P^*_t)$ 不同，**不同纪元的原始 bpb 绝不能跨期直接比较**。共识永远在**同一张考卷 $E_t$** 上重测旧冠军与挑战者：例如 `noegesis-testnet-1` 上，`Gen #1` 在 Epoch 6 以 `4.607 bpb` 击败 `Gen #0`（`8.000 bpb`，净降 `-3.393 bpb`）；而 Epoch 12 考卷更难，旧冠军 `Gen #1` 在 Epoch 12 重测得 **`5.017 bpb`**，新冠军 `Gen #2` 得 **`4.801 bpb`**（同卷净降 `ΔL = -0.217 bpb / +150,326 μnat`）。任何跨期展示与浏览器必须给出同卷「旧冠军 → 新冠军」对比。

### 5.4 测试网与主网关系及主网公平启动流程（「零预挖」可信度）

在当前工程测试网（`noegesis-testnet-1`）中，由于创世基线为 `8.000 bpb` 均匀分布且公网 TCP 种子尚未上线，两个早期测试地址分别凭 `KN-Bigram` 与 `NeuralSSM-d32` 铸出了 `28,710.94 + 8,620.20 = 37,331.14 NOE`。如果主网沿用这一方式，最先搬运现有开源模型或熟悉工具链的内部人就会拿走早期最大一笔铸币，使「零预挖」流于名义（`docs/ARCHITECTURE-DIRECTION.md §6.2 E5`）。

主网（`noegesis-mainnet-1`）计划通过三条机制在协议层缓解（其中纪元 0 锦标赛当前为仅设计，`SPEC-005 §1.1`）：

1. **测试网币绝不延续到主网**：`noegesis-testnet-1` 及后续所有公开测试网的 `NOE` **价值归零、彻底清零**；主网从全新创世块（`Height 0`、`TotalGenesis = 0 NOE`）启动。
2. **纪元 0 基线锦标赛（`SPEC-005 §1.1`，零奖励，仅设计）**：主网创世前拟开设公开提名窗口，接受上线前公开可下载、许可证允许再分发且可用 `noegesis-import` 逐 bit 复现编译的 Edge 开源权重模型；所有有效提名在同一份锚定后考卷上确定性评测，最优者写入 `genesis.json` 作为主网创世基线 `M_0`，**提名者获得 0 NOE**，以缓解「搬运上线前存量开源模型领暴利」问题，使主网铸币主要面向主网上线*之后*产生的新增进步。
3. **全球同步公开创世仪式（`SPEC-003 §3`）**：主网参数（`PolicyHash`）、`M_0` 根哈希、公网 TCP 种子节点与可复现构建校验和将提前数周公开；创世块哈希绑定到一个提前公告的未来外部熵源（如未来某一比特币区块哈希与 UTC 截止时间），使零流通创世窗口（$S_t < 1{,}000\text{ NOE}$）与 `SPEC-005 §4.4` 最佳工作量免费槽竞争对全球所有人**同一时刻开放**。

**公平启动量化论证（为何用纪元 0 强基线 `M_0`，而非前 N 期封顶或禁止免费槽铸币）**：
在路径无关的 Edge 档指数提取公式下（$U = 21{,}000{,}000\text{ NOE}$、$w_c = 25\%$、`r_unit = 3361`），若直接从 `8.000 bpb` 均匀分布（`5.545 nat/B`）启动，搬运一个普通存量 `~1.01 nat/B` 模型（`5.5×` 降幅）即可在第 1 纪元一次铸出 **`671,046.99 NOE`（总上限的 `3.20%`）**。主网不采用两类表面补丁——**前 N 期加奖励封顶**会重新引入 `E9` 藏私拆期套利，而**禁止免费槽位铸币**会让零预挖冷启动（$S_0 = 0\text{ NOE}$，无人持币交押金）永久死锁。主网拟采用 `SPEC-005 §1.1`（仅设计）纪元 0 零奖励锦标赛把起点锚定在上线时最强公开 Edge 模型 `M_0`（例如 `1.150 nat/B ≈ 1.66 bpb`），使上线后的真实增量进步落在温和且与贡献成正比的区间（纯整数 Q48 `ComputeEpochReward` 实算）：

| 场景（Edge 档，$U = 2100\text{ 万 NOE}$） | $L_{\text{base}} \to L_{\text{new}}$ (nat/B) | $r_{\text{Q16}}$ | 精确铸币奖励 | 占 2100 万上限比例 |
| :--- | :---: | :---: | :---: | :---: |
| *已否决：均匀分布 `8.0 bpb` 起步（`5.5×` 跳变）* | `5.545 → 1.008` | `111,718` | `671,046.99 NOE` | **`3.20%`** *（拟由仅设计的纪元 0 `M_0` 锦标赛缓解，`SPEC-005 §1.1`）* |
| **主网强基线 `M_0` 相对进步 +1%** | `1.150 → 1.139` | `650` | **`3,967.56 NOE`** | `0.019%` |
| **主网强基线 `M_0` 相对进步 +5%** | `1.150 → 1.095` | `3,196` | **`19,501.28 NOE`** | `0.093%` |
| **主网强基线 `M_0` 相对进步 +10%** | `1.150 → 1.045` | `6,244` | **`38,082.89 NOE`** | `0.181%` |
| **主网强基线 `M_0` 罕见大突破 +25%** | `1.150 → 0.920` | `14,620` | **`89,060.80 NOE`** | `0.424%` |
| **主网强基线 `M_0` 跨代级腰斩 `2.0×`** | `1.150 → 0.575` | `45,426` | **`275,488.06 NOE`** | `1.312%` |

---

## 6. 四大攻击面与博弈分析

### 6.1 攻击面一：背题、数据污染与考卷操纵

- **威胁**：矿工提前拿到考卷背题，或与出题人/出块者合谋操控 $E_t$，或在 $H_{\text{commit}}$ 之后向 Layer 1 灌入专门迎合自身已锁定模型的文本。
- **防御**：公理二诚实区分 Layer 2 与 Layer 1。**Layer 2** 源自后置随机信标（`SPEC-004 §4`，替代原型中可被研磨的区块哈希），封箱交卷前无法提前泄题。**Layer 1** 无法证明文本的首次创作时间，只能证明其上链时间晚于 $H_{\text{commit}}$（`SPEC-004 §1.3`）；Phase B 通过出块者零裁量抽样、100% 销毁的 `DataFee`、双侧 `10%` 截尾配对比较（`TrimBps`）以及 Layer 2 不退化约束，将定向投毒收益压制在门槛以下（详见第 7.1 节）。*（明确的 `v0.9` 信任假设：在 Phase B `SPEC-004` 落地前，`v0.9` 的 Layer 1 组装**假设当前 `H_exam` 出块人可信**——共识仅验证结构自洽与 `DefaultAllowedSources()` 白名单、不回源抓外部 HTTP，若出块人与矿工合谋伪造 Layer 1 文本，commit-reveal 无法阻止其单次提取超过 `10%` 储备。验证者可在签名前经链外 `miner.VerifyRealityBundleAgainstObserved` 做独立回源交叉核对，而彻底消除出块人裁量权需依赖 Phase B `SPEC-004`。同时考卷规模将随 `protocol/` 显著性门禁从 `v0.9` 的 `1,536 B` 扩容至主网下限 `128 KiB`（`MainnetRealityPolicy` / `DefaultEdgePolicy` `4,096 B × 32`）及 `SPEC-004 §6` 目标 `544 KiB`。）*

### 6.2 攻击面二：抢跑抄作业与微调搭便车

- **威胁**：攻击者监听内存池截获他人公开权重冒领奖励，或复制上期基线做无意义微调消耗全网验证算力。
- **防御**：盲承诺必须在 $H_{\text{commit}}$ 前上链锁定，而揭示发生在 $H_{\text{exam}}$ 之后。由于 $C_i$ 密码学绑定 `addr_i || arch_hash || weight_root || nonce`，抄袭当期他人揭示权重无法匹配已锁定的承诺，收益严格为 **0**；复制 $M_{t-1}$ 或注入噪声无法通过统计显著性门禁（$Z=3$）与 $r_{\min}$，且在 `SPEC-005 §4.1` 下仍需支付不可退还的 `EvalFee`，使零成本刷屏的期望收益严格为负。*（注：搬运链外新发布开源模型的策略与许可问题，另在 FAQ Q5 专门讨论。）*

### 6.3 攻击面三：垃圾提交女巫 DoS 与虚假 Loss 声明

- **威胁**：攻击者批量发送垃圾模型耗尽全网验证算力、抢占免费槽，或虚报极低 `Loss_int64` 蒙混过关。
- **防御**：
  - **防垃圾与防免费槽抢占**：带押金提交需锁定 $B_i \ge B_{\min}$ 并支付不可退还的按 Gas 计价 `EvalFee`（`SPEC-005 §4.1`）。每纪元 8 个免费槽在 `SPEC-005 §4.4` 中取消先到先得，改为在 $H_{\text{commit}}$ 按**最低门票哈希（最大工作量）排序录取**，且难度下限与金丝雀验证成本挂钩。
  - **防虚假 Loss 声明**：经济审计 `E1` 发现固定 `100 NOE` 押金相对 `~2 万+ NOE` 奖励过小。因此：（a）在 Phase C 真正交互式二分上线前，**所有**暂定赢家（无论是否带押金）一律由共识全量复算；（b）Phase C 上线后，押金必须随自报奖励缩放（$B_i \ge \beta \cdot R_{\text{claimed}}$，$\beta \ge 1$），且任何单个诚实挑战者均可在 $\lceil \log_2 T \rceil$ 轮内证明作假并拿走 50% 罚没赏金。

### 6.4 攻击面四：藏私挤牙膏、算力垄断与共识捕获

- **威胁**：大厂分段慢放突破；算力巨头垄断铸币；或早期赢家把铸出的 `NOE` 拿去质押以控制 BFT 出块权，进而操纵考卷持续赢币（「铸币→质押→出块→控卷→再铸币」正反馈，审计项 `E3`）。
- **防御**：
  1. **破解藏私**：无封顶的路径无关储备指数提取（$R(t,c) = \lfloor U_t(1-\beta_c^n) \rfloor$，`SPEC-005 §2.3`）使拆期最多与一次性公开拿得一样多；其他档位在中间铸币或被对手抢先时，拆期严格更亏。
  2. **破解算力垄断**：多尺度生态位在 Phase C 开放 Desktop 后将 60% 长期铸币权留给端侧（25%）与桌面（35%）预算赛道；开源棘轮使胜者私有领先在下期起跑线归零。
  3. **切断「铸币→质押→控卷」闭环（`E3`）**：单验证者质押上限可被拆分成多个地址绕过（`SPEC-005 §5.4`），因此根本防火墙是**出块者对考卷零裁量（`SPEC-004`）**——即便大户掌握高质押比例，也既不能挑选 Layer 1 文档也不能研磨 Layer 2 种子；再辅以双签罚没与至少一整个纪元的解绑期（Phase A `E2`）及创世验证者自动退出日落机制（`SPEC-005 §5.2`）。

---

## 7. 当前未解前沿问题（诚实边界）

秉承学术诚实原则，Noegesis（`v0.x` 测试网阶段）**绝不宣称以下难题已彻底解决**。以下六项前沿问题构成迈向主网的核心研究与工程议程：

### 7.1 无信任预言机下的现实信息流规范化组装
Layer 2（后置随机信标生成的形式化题）无需预言机；但 Layer 1 无法证明文本的首次创作时间，只能证明其上链时间晚于 $H_{\text{commit}}$（`SPEC-004 §1.3`）。如何在保持诚实 `TxExamData` 素材池足够大的同时，通过全额销毁的 `DataFee` 与双侧截尾配对比较（`SPEC-004 §6.4`）将污染与投毒影响定量锁在铸币门槛以下，是协议最难的机制设计问题，需在公开测试网上实测校准。

### 7.2 交叉熵指标与具身/长程智能之间的古德哈特定律（Goodhart's Law）
更低的字节级交叉熵虽与世界建模强相关，但长程规划、工具调用与因果推理未必被被动序列预测完全覆盖。如何平衡 Layer 1 压缩、自适应难度的 Layer 2 形式化推理（`SPEC-004 §6.5`）与 Layer 3 市场悬赏，避免向可钻空子的代理指标过拟合，需要长期实证迭代。

### 7.3 纯整数确定性虚拟机与前沿加速卡的效率鸿沟
`SPEC-001`/`SPEC-002` 的纯整数确定性消除了浮点分叉，但纯 CPU 复算速度（`Qwen2.5-0.5B` 约 `49 tok/s`）决定了当前全节点复算仅对 **Edge（Tier 0）** 可行。让 Desktop 与 Flagship 档真正落地，必须依赖 Phase C 交互式二分以及面向现代 GPU/NPU 的确定性整数 `BDOT32` 内核（`DP4A`/`IMMA`/`AMX`）。

### 7.4 超大开源大脑的去中心化数据可用性（DA）
在揭示阶段分发数十 GB 级胜出权重，必须先移除 `v0.9` 单帧 `16 MiB` 的 `TxReveal` 限制，落地分块提交与真正的网络侧 P2P Merkle 数据可用性抽样（Phase C），替代当前仅在本地存储自检的桩实现。

### 7.5 跨架构公平 Gas 定价
为稠密矩阵乘、稀疏 MoE 路由、循环状态更新与随机访存设定忠实反映真实硬件耗时与能耗的确定性 Gas 价格，避免虚拟机隐性偏袒某一神经网络架构，需持续跨硬件基准校准。

### 7.6 开放演化智能之双刃剑安全边界
公开发布持续增强的权重消除了巨头垄断，却也带来高风险双用途能力（如自动化网络攻击或危险生物合成）不可撤回扩散的隐患。如何在不重新引入中心化审查总开关的前提下，通过考卷过滤规范与可验证安全悬赏引导对齐，是悬而未决的文明级难题。

---

## 8. 尖锐质疑与第一性原理问答（FAQ）

### Q1：「没有万卡集群，一切思考都无法验证、只是瞎想？AI 行业第一要素难道不是你有多少卡？」

在**「单一公司闭源从零硬卷下一个旗舰模型」**的旧范式里，算力规模确实占绝对主导。但将其用于否定 Noegesis，犯了三个范畴错误：

1. **混淆了「协议设计者」与「矿工」**：中本聪运行比特币创世节点时只有一台普通电脑 CPU，既无水电站也无矿机厂。协议的职责是定义客观验收标准（`SPEC-001`/`SPEC-002`）与激励相容的棘轮，吸引全球分散算力自利接入。
2. **混淆了「训出绝对旗舰巨兽」与「验证机制及架构效率」**：Chinchilla 缩放律、MoE、状态空间模型、FlashAttention、低比特量化都是在小规模固定算力预算下先证明更低 Loss 曲线再放大的。主网先从 **Edge（Tier 0）** 起步，消费级硬件从第一天即可按纯整数 VM 确定性验证机制与架构创新。
3. **颠倒了因果**：正因为 GPU 资本向少数巨头集中，才需要把「架构发现」与「超大集群」解耦再通过开源棘轮重新接通。

### Q2：「第一天 `NOE` 还没有市场价格时，如何解决冷启动？」

与比特币 2009 年 CPU 创世同构，主网从 `Tier 0 Edge` 轻量档起步，普通消费级显卡、高校实验室与独立研究者以低电费成本即可参与，无需基金会提前补贴。与 `noegesis-testnet-1`（从 `8.0 bpb` 均匀基线起步）不同，主网拟以纪元 0 基线锦标赛（`SPEC-005 §1.1`，仅设计）选出的公开最强 Edge 模型 `M_0` 为起跑线，使早期铸币对应上线后的真实进步而非演示脚本。

### Q3：「有卡的算力方为什么要来挖 `NOE`，而不是直接卖云算力或做闭源 API？」

其一，全球存在大量闲置、谷电、高校与主权算力，相较同质化云租借更看重非对称协议上行空间；其二，不同于闭源创业必须烧钱从零追赶前沿，Noegesis 矿工可以**零成本站在当前公共基线 $M_{t-1}$ 的肩膀上**，只需为*边际突破*付出算力。

### Q4：「算力最大的巨头最终会不会通吃每一个纪元？」

三道防线约束永久垄断：（1）严格的单档 Gas/内存/体积上限封死了纯靠堆参数的路径（Desktop 开放后，60% 长期铸币权属于端侧与桌面赛道）；（2）算法效率与数据工程可放大同等算力的产出；（3）开源棘轮迫使每期胜者公开大脑，私有领先在下期起跑线归零。（在共识侧，`SPEC-004` 出块者零裁量考卷防止算力/大户把质押权转化为控卷权。）

### Q5：「HuggingFace 上已有大量开源模型，Noegesis 和它们是什么关系？搬运他人模型领币合理吗？原模型许可证怎么办？」

我们正式撤回早期「一个纪元内 $M_t \ge$ 全 HuggingFace 最强开源模型」的过度表述，改为给出清晰的技术、经济与法律三条边界：

1. **技术与验证成本边界**：
   - 每个档位都有硬性 $(S_{\max}, G_{\max}, W_{\max})$ 上限（`SPEC-002 §6` 目标：`Edge ≤ 2 GiB`、`Desktop ≤ 16 GiB`、`Flagship ≤ 256 GiB`），70B+ 巨型模型不经蒸馏量化无法进入 Edge 档。
   - 实测纯整数 CPU 评估 `Qwen2.5-0.5B` 约 `49 tok/s`，在 `544 KiB` 考卷上每节点单纪元需 `~1.5–2` 小时（文档级并行前，`SPEC-004 §9`），这对 **Edge 档**可行；但 **Desktop（7B–24B）与 Flagship（70B+）在全节点 CPU 复算模式下不可行**，必须等待 Phase C 真正交互式二分与 GPU 整数加速落地后才会开放。因此 Noegesis 仅能在**当前已开放档位的预算与验证能力范围内**吸收开源生态。
2. **协议对「搬运外部开源模型」的明确立场**：
   - **主网上线前的存量模型：设计为 0 奖励**：纪元 0 基线锦标赛（`SPEC-005 §1.1`，仅设计）拟将上线前公开可再分发的最强 Edge 模型以零铸币吸收为创世基线 `M_0`，以缓解开局搬运暴利。
   - **主网上线后的外部新开源模型：允许编译提交**：无许可共识无法在密码学上区分「从零自训」与「编译/量化外部新权重」，且将外部新突破及时纳入确定性公共主干本就是协议目标（`SPEC-005 §1.2`）。但在 `SPEC-005 §2` 对数相对进步公式与 `SPEC-004 §6.5` Layer 2 推理题约束下，单纯搬运只能获得与其相对增益成比例的增量奖励，而后续任何在此基础上做蒸馏、微调或架构创新的人将赢得下一纪元。
3. **许可证兼容性（「技术公开」与「法律永久开源」的区分）**：
   - 链上共识只能验证 `.noe` 字节与 `WeightRoot` 匹配且公开可下载（**技术公开可用**），**无法在链上执行著作权与开源许可法**。
   - 许多大厂「开放权重」协议附带限制性条款（如 Llama Community License 的 7 亿月活商用上限与命名约束，或 CC-BY-NC 非商用条款），与不受限的 OSI 自由开源衍生/商用存在法律冲突。
   - 明确规则：纪元 0 基线提名**必须**具备允许再分发的许可证（`SPEC-005 §1.1`，优先 Apache-2.0 / MIT / BSD 等宽松许可）；后续纪元中，提交者须自行承担上游许可证合规与来源署名责任，下游商用方在部署任何 `.noe` 权重前须自行核验上游许可条款（见第 10 节）。

### Q6：「是不是有一道墙，墙前面是题目，墙后面是 Challenge，而且两边都是形式化的？」

这个直觉很准确，但需补齐两处精确限定：

1. **墙本身（`H_commit` + 盲承诺）**：在 $H_{\text{commit}}$ 之前所有候选大脑经 `SHA-256` 承诺锁死。
2. **墙前面（考题与打分）**：**打分引擎完全确定性形式化**（`SPEC-001/002` 纯整数 `Loss_int64` + `SPEC-005` 批均值显著性检验）。**Layer 2**（后置信标生成的数学/逻辑/程序题）与 **Layer 3**（确定性悬赏题库）为机器形式化题；**Layer 1** 则来自截止后上链的 `TxExamData` 开放世界字节流，防过拟合合成沙箱（受第 7.1 节预言机边界约束）。
3. **墙后面（验真与 Challenge）**：零人类裁判。Phase C 目标为在 `SHA-256` 步级检查点上做 $O(\lceil \log_2 T \rceil)$ 交互式二分并单步重放裁决；在 Phase C 上线前的 `v0.9`/Phase A 阶段，共识直接对赢家执行确定性全量复算，不依赖乐观假设。

### Q7：「大模型存储怎么解决？最终模型从谁那里获得？如果 BT 无人做种怎么办？」

链上账本永远只存 **32 字节 `WeightRoot` / `BrainHash`**，绝不把 GB 级权重塞进区块状态：

1. **极小活跃前沿 + 内容寻址去重 + 纪元 GC**：节点只需保留当前各档活跃冠军（`storage/`），跨代未变张量分片去重，落选模型及时回收。
2. **零信任多源下载**：可从下一轮矿工、推理服务商、IPFS/BT 或公开镜像任意下载，本地校验 32 字节链上根哈希即可拒绝 1 bit 篡改。
3. **现状如实披露**：`v0.9` 中 `TxReveal` 仍受单帧 `16 MiB` 上限约束，且 Merkle DAS 仅为本地自检桩（`protocol/epoch.go`）；支持多 GB 模型的分块提交与真正网络侧 P2P Merkle DAS 防扣留审计属于 **Phase C** 里程碑（`docs/ARCHITECTURE-DIRECTION.md §4`）。

### Q8：「肯定是存模型、算模型的人牛逼，而不是拿着哈希的人牛逼？」

完全正确——算力与权重才是物理引擎，32 字节哈希不能跑推理。但共识握有**全网唯一的「正统冠军命名权（谁是官方 $M_t$）」与协议铸币水龙头（`NOE`）**，像红绿灯与清算所一样，把分散的自利算力与存储节点协调进同一条开放基线，而不是各自闭源内耗。

### Q9：「这套机制的核心在于防透题——如何保证不透题？」

我们**不再宣称「全考卷 100% 物理级不可透题」**，而是按 `SPEC-004 §1.3` 严格区分两层：

1. **先封箱交卷（`H_commit`）**：所有候选大脑在 $H_{\text{commit}}$ 前锁死 `SHA-256` 承诺，事后改 1 个参数即失效。
2. **Layer 2（形式化真理题——强不可预知）**：由后置随机信标（`SPEC-004 §4` 验证者先承诺后揭示信标，替代原型中可被出块者研磨的区块哈希）现场生成。封箱交卷时种子尚未揭示，题目尚不存在（仅存受 `BeaconSlashNoets` 罚没约束的末位揭示者弃权偏差）。
3. **Layer 1（真实世界数据流——只能证明「截止后上链」，不能证明「截止后才写成」）**：例如 arXiv 预印本或未合并 PR 在上链前可能已存在，共识无法检测旧文本重投或事后定向灌水（见第 7.1 节）。在 Phase B `SPEC-004` 设计目标（`v0.9` 尚未实现）中，计划通过出块者零裁量抽样、100% 销毁 `DataFee`、双侧 `10%` 截尾配对比较与 Layer 2 不退化约束，将投毒收益压制到铸币门槛以下。*（`v0.9` 原型中 Layer 1 仍由出块者决定，尚未完成去中心化。）*
4. **Layer 3（市场悬赏）**：悬赏方在 $H_{\text{commit}}$ 前仅锁定隐藏测试集哈希承诺，待全网交卷封箱后再揭示（或结合后置信标派生）。

### Q10：「零预挖、零 ICO、零团队分配——如果交卷需要押金，第一枚 `NOE` 从哪来？」

创世账本严格满足 **`TotalGenesis = 0 NOE`**（`protocol/genesis.go`），创世 BFT 验证者仅持不可花费的共识启动权重（`0` 流动 `NOE`，见 10.1 节）：

1. **零流通创世窗口（$S_t < 1{,}000\text{ NOE}$）**：流通量低于 `1,000 NOE` 时，任何矿工可用 CPU 微 PoW 门票 **`GenesisTicket`**（`TxBootstrapCommit`）替代 `NOE` 押金提交承诺。
2. **第一枚 `NOE` 严格源于智能证明**：`GenesisTicket` 本身铸造 **0 枚币**。主网第一枚 `NOE` 拟仅在首个经复验的 `.noe` 大脑击败纪元 0 基线锦标赛选出的 `M_0`（`SPEC-005 §1.1`，仅设计）并通过显著性门禁时诞生。
3. **永久有界免费槽（每纪元 8 席）**：流通量跨过 `1,000 NOE` 后，持币矿工走无上限押金通道，同时每纪元永久保留 8 个零押金免费槽，确保 `0 NOE` 研究者永远可无许可入场。`v0.9` 采用每多占 1 席 `+1 bit` 翻倍难度；`SPEC-005 §4.4` 将其升级为在 $H_{\text{commit}}$ **按最低门票哈希（最大工作量）竞争录取**且难度下限与验证成本挂钩，防止低成本抢占。注：官网 `explorer.html` 显示的 `0 / 8` 仅统计**当前纪元**（每纪元清零重置为 8 席），历史 `Gen #1`、`Gen #2` 均经各自纪元（`Ep 6`、`Ep 12`）的免费槽入场铸币。

---

## 9. 参考实现状态表（`v0.9.x` 代码实况 vs. 路线图）

本仓库交付了零第三方 Go 依赖（无 `go.sum`）的 Go `1.27+` 参考实现、静态 CLI（`noegesis-node`、`noegesis-wallet`、`noegesis-eval`、`noegesis-import`）、Python 矿工 SDK（`sdk/python/`）与离线 PWA（`site/`）。严格遵循 `docs/ARCHITECTURE-DIRECTION.md §3 & §5` 的诚实口径，所有模块按 **`已实现+有测试`** / **`部分`** / **`桩`** / **`仅设计`** 如实标注：

| 模块 / 能力 | 当前状态 | 代码位置与诚实说明（基于当前 `main`） |
| :--- | :---: | :--- |
| **纯整数确定性 VM（`SPEC-001/002`）** | `已实现+有测试` | `evalvm/` — AST 零浮点门禁、跨平台黄金向量、多核确定性 `QMATVEC_Q8/Q4`、多头注意力、无分词器锁死字节计分。 |
| **共识不变量 AST 门禁** | `已实现+有测试` | `ledger/invariants_test.go` — Phase A4 静态 AST 门禁，扫描 `ledger/`、`protocol/`、`evalvm/` 全部非测试 Go 源码，零白名单强制零 I/O、零墙钟（`time.Now`）、零浮点与零随机源。 |
| **HuggingFace → `.noe` 编译器** | `已实现+有测试` | `miner/hf_import.go`、`cmd/noegesis-import` — 零依赖 Go 编译器，已实跑 `SmolLM2-135M` 与 `Qwen2.5-0.5B`（`Q8_B32`/`Q4_B32`）。 |
| **抗量子账户（ML-DSA-65 与 P2MR）** | `部分`（ML-DSA-65 已接入；P2MR 仅密码库） | `crypto/p2mr.go`、`ledger/tx.go`、`node/update.go` — FIPS 204 ML-DSA-65 链上验签、69 字符规范地址与发布清单验签已实现并测试；P2MR 双叶子 WOTS+ 与熔断绊线仅在 `crypto/` 与 `noegesis-wallet` 实现，**尚未接入 `ledger/` 共识**（`SPEC-003 §2`）。 |
| **七阶段纪元状态机** | `已实现+有测试` | `ledger/chain.go`、`protocol/epoch.go` — 区块高度驱动、全节点复算金丝雀、无押金赢家 Stage 7 强制全量复算。*（Phase A `E1` 将全量复算扩展至所有带押金赢家。）* |
| **无许可质押与客户端本地签名交易** | `已实现+有测试` | `ledger/tx.go`、`cmd/noegesis-wallet`（`stake`/`unstake`/`send`）、`POST /api/tx/submit`、`-dynamic-bft` 创世+质押合并。*（验证者双签罚没与解绑期 `E2` 仍属 `仅设计`。）* |
| **Python 矿工 SDK（`train_ssm_miner.py` / `rsi_agent.py`）** | `已实现+有测试` | `sdk/python/` — 自动识别 `testnet`/`mainnet` 走本节点身份与 `bootstrap_commit`；`--auto-advance` 仅限 `devnet`；`rsi_agent.py --bootstrap` 可用。 |
| **BFT 共识与切轮（View-Change）** | `部分` | `p2p/bft_consensus.go`、`ledger/bft.go` — 支持跨进程 ML-DSA-65 QC 投票与切轮，Phase A3 已上线区块头时间戳单调递增与 `≤ 7200 s` 步长上限校验（`SPEC-003 §3.5`）。Tendermint 2018 两阶段含 POL 方案（`arXiv:1807.04938`）已在 `SPEC-003 §4.5` 起草（Phase A5 设计，待架构评审）；双签罚没/解绑期（`E2`）与阶段最短时长（`E6`）待实现。非 devnet 下已硬拒绝 label 派生私钥，`docker-compose.bft.yml` 仅作本地单机演示。 |
| **P2P 同步、PEX 与 DNS Seeds** | `部分` | `p2p/`、`cmd/noegesis-node` — 已实现 TCP 同步、PEX 与默认 `seed1/seed2.noegesis.com:9090` DNS 解析，**但公网 TCP 种子 VPS 主机尚未部署**（DNS 目前无法解析）。 |
| **Layer 1 现实考卷去中心化组装** | `部分` | `miner/reality_feed.go`、`node/node.go`、`ledger/block.go` — Phase A2 已将 `ExamProvider` 与 HTTP/墙钟彻底移出共识：`H_exam+1` 区块体嵌入 `Block.ExamPayload`（`≤ 256 KiB`），支持纯离线重放 `blocks.log`，截止时间严格锚定 `Block[H_commit].Header.TimestampUnix`（Phase A3）。仍为**出块者决定**，出块者零裁量 `TxExamData` + 随机信标 + 截尾比较为 **`仅设计`**（`SPEC-004`，Phase B）。 |
| **Layer 2 形式化真理题** | `部分` | `miner/formal_exam.go` — 目前仅含 0 级算术/逻辑题用于 CLI 与观测台展示，**尚未接入共识**。多题族自适应难度为 **`仅设计`**（`SPEC-004 §6.5`）。 |
| **交互式 $O(\log T)$ 二分欺诈挑战** | `桩` | `protocol/epoch.go` — 当前为链上 $O(T)$ 全量重跑再二分，尚无多轮 `TxBisect` 检查点交互。四级交互式二分为 **`仅设计`**（`SPEC-006`，Phase C）。 |
| **网络侧 Merkle DAS 与多 GB 分块揭示** | `桩` | `storage/`、`protocol/epoch.go`、`p2p/wire.go` — DAS 仅本地自抽样，`TxReveal` 帧上限为 `16 MiB`。分块提交、`WeightRootV2` 与 P2P 抽样为 **`仅设计`**（`SPEC-006`，Phase C）。 |
| **Layer 3 市场悬赏** | `仅设计` | `protocol/bounty.go` — Phase A1 已从节点移除链下改账本端点（`POST /api/bounties/create\|settle`），仅保留库代码，待链上交易 `TxBounty*` 规范后实现。 |
| **对数相对奖励、显著性门禁与纪元 0 锦标赛** | `仅设计` | `spec/SPEC-005-TOKENOMICS.md`（2026-12-08 架构拍板）— 替换 `v0.9` 固定 `ΔL_min = 20,000 μnat` 与均匀 `M_0`，升级为 `128–512 KiB` `Z=3` 批均值检验、`r = ln(L_base/L_new)`、不可退还 `EvalFee`、最佳工作量免费槽与创世委员会日落（Phase B）。 |

---

## 10. 治理、权力边界与风险合规披露

### 10.1 当前治理与验证者权力现状（`v0.x` 诚实披露）

- **维护者与发布签名集中现状**：在 `v0.x` 测试网阶段，SPEC 规范修订、仓库合并与版本发布由核心维护者负责，发布清单由单一维护者 ML-DSA-65 密钥签发（`noe1_f8ee8d89bc172ccf...`，独立指纹公布于 `https://noegesis.com/security` 与 `/.well-known/noegesis-signer.txt`）。需要明确：发布签名密钥**仅用于校验二进制包来源**，不具备强迫全网升级共识的权力；节点运营者始终可以审计源码、自行编译或拒绝任何变更。主网前目标升级为多维护者/门限发布签名与可复现 CI 溯源构建（`actions/attest-build-provenance`）。
- **创世 BFT 委员会与不可花费权重**：当前 `noegesis-testnet-1` 的 4 个创世验证者由测试网运营方通过 `BootstrapValidators` 指定；代码中每个创世验证者的初始 `VotingPower = 100 × 10^8`（`node/bft_runner.go:138`）是**不可转账、未铸币的共识启动权重（`genesis_bootstrap_weight`，链上流动余额为 `0 NOE`）**，**绝非预挖代币**（`TotalGenesis = 0 NOE`）。主网按 `SPEC-005 §5` 要求公开披露所有创世委员会运营者，并写入**自动日落机制**（达到 `K_sunset` 纪元或链上总质押达到 `S_handover` 时，创世启动权重自动清零，转为 100% 无许可质押共识）。
- **演示密钥安全隔离**：早期 `docker-compose.bft.yml` 使用公开字符串标签（`NOEGESIS_VALIDATOR_SEED`）推导验证者私钥，任何人均可复算。当前 `main`（`d30ef64`）已在 `testnet`/`mainnet` 硬拒绝 label 派生私钥（强制使用随机 CSPRNG `0600` 密钥文件），并将 `docker-compose.bft.yml` 严格限定为本地单机演示集群（`noegesis-local-demo-bft`）。

### 10.2 主网启动门槛

在同时满足以下六项硬条件（`docs/ARCHITECTURE-DIRECTION.md §4`）前，项目版本号冻结在 `0.x` 且不启动主网：
1. 共识不变量门禁测试全绿（零 I/O、零墙钟、零浮点、确定性遍历、唯一状态入口）；
2. 出块者零裁量考卷预言机（`SPEC-004`）完成实现与对抗测试；
3. 统计显著性门禁（$Z=3$、`≥ 128 KiB`）、对数相对发行与不可退还评估费（`SPEC-005`）上线；
4. 真正的多轮链上交互式二分通过红队测试（Desktop/Flagship 档前置条件；Edge 档可在全量复算下先行）；
5. 仅开 Edge 档的公开测试网连续稳定运行多纪元且无分叉、无误铸；
6. 完成独立第三方安全与密码学审计。

### 10.3 风险与法律合规提示

1. **测试网币零价值与清零风险**：`devnet`、`noegesis-testnet-1` 及任何主网前测试网上的 `NOE` 均无任何经济价值，且会在主网启动前彻底清零、不予映射或补偿。切勿买卖或对测试网 `NOE` 定价。
2. **代码与审计状态风险**：截至本版发布，本项目**尚未经过任何独立第三方安全或密码学审计**；`v0.9.x` 代码仍存在第 9 节与 `docs/ARCHITECTURE-DIRECTION.md` 列明的已知共识与经济缺口。运行实验性节点或参与质押面临程序漏洞、链分叉及资产损失风险。
3. **参与者法律与合规责任**：参与开源协议运行、挖矿、质押或运维验证节点，在不同司法辖区可能涉及证券、支付、税务、制裁或 AI/出口管制合规要求。Noegesis 为无发行方、无代币募资、无收益承诺的开源协议；每位参与者须自行评估并承担所在地区的法律与税务合规义务。
4. **模型权重与数据许可风险**：提交 `.noe` 模型或 `TxExamData` 的参与者须自行确保遵守第三方著作权、数据集条款与原模型开源/开放权重许可证（详见 FAQ Q5）。
