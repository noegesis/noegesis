# Noegesis: A Peer-to-Peer Perpetually Evolving Superintelligence
# 智生（Noegesis）：点对点永续进化的超级智能

**Version**: `v0.3` · **Domain**: `noegesis.com` · **Native Unit**: `NOE` (`1 NOE = 10^8 noets`)

> *Language Notice*: **Part I** contains the full English whitepaper; **Part II** contains the complete Chinese edition（中文完整版）with identical section numbering, equations, and protocol semantics.

---

# Part I — English Edition

## Abstract

A peer-to-peer monetary protocol for the silicon age should not anchor economic scarcity in thermodynamically entropic hash puzzles, nor should planetary intelligence be enclosed behind corporate walls that die with their owners or freeze on a single era's architecture. We propose **Noegesis (`NOE`)**, a decentralized monetary and evolutionary protocol in which new currency is issued strictly as proof of verifiable information-entropy reduction—**Proof of Intelligence (PoI)**. Miners compete off-chain using arbitrary hardware and training methods to produce superior executable brains (architecture program plus quantized weights), commit to them cryptographically before an epoch cutoff, and are evaluated exclusively on public reality and formal verification challenges born *after* that cutoff. Verification executes inside a pure-integer deterministic tensor sandbox (`SPEC-001`) whose integer cross-entropy loss (`Loss_int64`) is bit-identical across all CPUs, GPUs, and operating systems. Issuance occurs only when a submission surpasses the incumbent global baseline by a strict minimum threshold $\Delta L_{\min}$; the non-negotiable price of minting is irrevocable open-source publication of the winning brain, which immediately becomes the baseline for the next epoch. By coupling a fast post-quantum ledger (FIPS 204 ML-DSA-65 + SHA-256) with a slow evolutionary ratchet, Noegesis transforms self-interested global compute competition among humans and AI agents into a perpetually evolving, permanently open public superintelligence.

---

## 1. Motivation and Position in Monetary History

Every monetary regime anchors trust in a physical or institutional constraint:

1. **Commodity Money (Gold)**: Anchored in geological scarcity of atoms. Hard to counterfeit, slow to settle, inert as capital.
2. **Fiat Money**: Anchored in sovereign taxation and legal coercion. Fast to clear, structurally vulnerable to discretionary debasement and political capture.
3. **Proof-of-Work Cryptocurrencies (Bitcoin)**: Anchored in verifiable thermodynamic work via SHA-256 preimage search. Trustless, neutral, and censorship-resistant, yet its security expenditure is pure heat dissipation—**thermodynamic entropy generation**.
4. **Proof-of-Intelligence Money (Noegesis)**: Anchored in **verifiable information-entropy reduction (negentropy)**. Every unit of `NOE` ever minted corresponds to an irreversible, publicly verifiable reduction in humanity's collective uncertainty about the universe.

Parallel to monetary history runs the crisis of intelligence governance. Biological evolution took four billion years of blind DNA mutation and natural selection, trapped inside mortal organisms. Contemporary frontier AI achieves rapid capability gains, but concentrates intelligence inside closed corporate vaults subject to monopoly rent-seeking, regulatory capture, commercial obsolescence, and architectural lock-in.

Noegesis unifies these two problems. Just as Bitcoin converted electricity into an unforgeable ledger, Noegesis converts global compute competition into an **immortal, open evolutionary lineage of intelligence**:

- **The Arrow of Time** serves as the uncheatable natural environment.
- **Information compression & formal truth** serve as the objective fitness function.
- **Deterministic verification & the Open-Source Ratchet** serve as heredity and natural selection.
- **`NOE`** serves as the metabolic energy (ATP) aligning selfish economic actors toward compounding public intelligence.

---

## 2. Five First-Principle Axioms

### Axiom 1: Compression Is Intelligence

For a probabilistic world model $M$ evaluated on an unseen sequence $D = (x_1, x_2, \dots, x_N)$ drawn from reality's true distribution $P^*$, its mean negative log-likelihood (cross-entropy loss) is:

$$L(M; D) = -\frac{1}{N}\sum_{i=1}^{N} \ln P_M(x_i \mid x_{<i}) = H(P^*) + D_{\text{KL}}(P^* \,\|\, P_M)$$

By Shannon's source coding theorem and Solomonoff's theory of universal induction, achieving strictly lower cross-entropy loss on genuinely unseen future data is mathematically equivalent to achieving tighter lossless compression—and, because $H(P^*)$ is fixed by reality, directly minimizes $D_{\text{KL}}(P^* \,\|\, P_M)$. To compress the unfolding world better than any predecessor under a bounded compute budget, a model must internalize deeper causal, mathematical, linguistic, and structural regularities of reality.

### Axiom 2: The Arrow of Time

Any static benchmark eventually succumbs to data contamination, memorization, and leaderboard gaming. Noegesis enforces causality physically through block height ordering:

1. Every candidate brain must be cryptographically committed and frozen at or before epoch cutoff height $H_{\text{commit}}$.
2. The epoch evaluation exam $E_t$ is assembled *strictly after* $H_{\text{commit}}$ from two causal sources:
   - **Post-cutoff public reality streams**: newly merged open-source code, newly published scientific papers, technical documentation, and public telemetry whose cryptographic existence is provably posterior to $H_{\text{commit}}$.
   - **Future-seeded formal verification tasks**: deterministic mathematical proof obligations, algorithmic synthesis puzzles, and executable specification tests generated from seed $s_t = \text{SHA256}(\text{blockhash}(H_{\text{commit}} + k) \parallel t)$ for confirmation delay $k > 0$.

Because neither future reality nor $\text{blockhash}(H_{\text{commit}} + k)$ exists prior to $H_{\text{commit}}$, overfitting or pre-computing exam answers violates causality.

### Axiom 3: Unconstrained Training, Bit-Exact Verification

Consensus cannot tolerate floating-point nondeterminism. Across different GPU microarchitectures, SIMD widths, FMA fusion orders, and compiler flags, IEEE-754 `float32`/`bfloat16` reductions routinely diverge in low-order bits, which would cause catastrophic consensus splits around narrow victory margins.

Noegesis cleanly separates **training** from **verification**:

- **Off-chain training is completely unconstrained**: miners may train with FP8, BF16, analog chips, evolutionary search, symbolic distillation, reinforcement learning, or novel algorithms not yet invented.
- **Consensus verification is strictly pure-integer deterministic**: every submitted brain must compile to the Noegesis Deterministic Evaluation VM (`SPEC-001`), using fixed-point quantized weights, deterministic serial/tree reduction order integer matrix arithmetic, and fixed-point piecewise/table `log-sum-exp` cross-entropy. Any compliant node on `arm64`, `amd64`, `riscv64`, Linux, macOS, or Windows computes the exact same 64-bit signed integer `Loss_int64` down to the last bit.

### Axiom 4: The Open-Source Ratchet

Without cryptographic commitment, a miner publishing a breakthrough brain would immediately have its weights copied and front-run. Without open publication, society pays minting seigniorage for a private black box.

Noegesis enforces a one-way **Open-Source Ratchet**:

1. **Blind Commitment**: Before $H_{\text{commit}}$, miner $i$ publishes:
   $$C_i = \text{SHA256}(\text{"noegesis/v0/commit"} \parallel \text{addr}_i \parallel \text{tier} \parallel \text{epoch} \parallel \text{arch\_hash}_i \parallel \text{weight\_root}_i \parallel \text{nonce}_i)$$
   signed with miner $i$'s post-quantum key, locking an anti-spam bond $B_{\text{min}}$.
2. **Strict Breakthrough Gate**: After reveal and deterministic evaluation, minting occurs *only if* the winning brain $M^*$ beats the incumbent global baseline $M_{t-1}$ on exam $E_t$ by at least $\Delta L_{\min}$:
   $$\Delta L_t = L_{\text{int64}}(M_{t-1}; E_t) - L_{\text{int64}}(M^*; E_t) \ge \Delta L_{\min}$$
3. **Public Publication as Minting Consideration**: To claim minted `NOE`, the full executable architecture bytecode and quantized weights matching $(\text{arch\_hash}, \text{weight\_root})$ must be permanently publicly revealed and verified.
4. **Irreversible Ratchet**: Upon finalization, $M_t \leftarrow M^*$ immediately becomes the new global starting line for epoch $t+1$. Every future miner may inspect, distill, fine-tune, or architecturally surpass $M_t$. Intelligence can only ratchet upward and can never be re-enclosed.

### Axiom 5: Decoupled Ledger and Evolution

Intelligence breakthroughs happen on timescales of days to weeks; economic coordination and agent micropayments require seconds. Coupling them into a single synchronous block loop makes both layers fail.

Noegesis separates consensus into two cleanly interfaced layers:

- **Fast Layer (Post-Quantum Minimalist Ledger)**: Handles transaction ordering, epoch height clocks, bond escrow, commitment anchoring, and low-latency micropayments for humans and AI agents. Accounts use a **P2MR Dual-Leaf Post-Quantum** commitment (`crypto/p2mr.go`): each 32-byte address is a Merkle root over three spending paths—**Leaf (a) Fast Path** (`FIPS 204 ML-DSA-65`, NIST security level 3), **Leaf (b) Hash-Only Fallback** (pure `SHA-256` WOTS+ Merkle Tree, `2,240 B`, zero lattice assumptions), and **Leaf (c) Hybrid Dual-Signature** (`ML-DSA-65 + SHA-256`). A consensus **Lattice Tripwire** can sunset Leaf (a) if lattice assumptions are ever weakened, seamlessly falling back to pure `SHA-256` without freezing a single `NOE`.
- **Slow Layer (Evolutionary Epoch Engine)**: Operates on 7–14 day epochs. Performs low-cost bond-backed **Canary Screening** to reject low-quality submissions early, deterministic full evaluation, **Optimistic Bisection Fraud Challenges** (interactive $O(\log T)$ step-checkpoint verification), baseline ratcheting, and elastic issuance.

---

## 3. Three Genes of Perpetual Evolution

Most protocols encode assumptions of the year they were written and fossilize within a decade. Noegesis embeds three architectural genes so the public superintelligence can evolve indefinitely across centuries:

### 3.1 Architecture-Agnostic Evolvable Sandbox

The verification specification **never hard-codes Transformers**, attention heads, LayerNorm, or any specific 2026 neural architecture. Instead, `SPEC-001` defines a minimal, deterministic, pure-integer tensor virtual machine (extensible toward deterministic integer WASM) bounded strictly by:

- Maximum **Compute Gas** per token ($G_{\max}(c)$),
- Maximum **Working Memory / State RAM** ($W_{\max}(c)$),
- Maximum **Program + Weight Footprint** ($S_{\max}(c)$).

A miner submits a complete executable brain: `(Architecture Program, Quantized Weights)`. If a future researcher or AI agent discovers a state-space model, sparse routing graph, neuro-symbolic reasoner, or recurrent dynamics that achieves lower loss within the same $(G_{\max}, W_{\max}, S_{\max})$ budget, it wins the epoch and naturally supersedes prior architectures without requiring a governance hard fork.

### 3.2 Multi-Scale Compute Niches (Pareto Frontier Tracks)

If a protocol rewarded only the single lowest-loss model regardless of size, hyperscalers with megawatt clusters would monopolize minting and produce models no individual could run. Noegesis maintains parallel evolutionary niches partitioned by strict inference budgets:

| Niche Tier | Target Hardware | Role in the Ecosystem | Reward Share $w_c$ (Illustrative) |
| :--- | :--- | :--- | :---: |
| **Tier 0 — Edge** | Phones, laptops, local agents | Ultra-fast sovereign personal intelligence & algorithmic efficiency breakthroughs | 25% |
| **Tier 1 — Desktop** | Consumer workstations / single accelerators | Broadly accessible developer & autonomous agent backbone | 35% |
| **Tier 2 — Flagship** | Multi-node open research clusters | Pushing the absolute frontier of world modeling & scientific discovery | 40% |

Each tier maintains its own baseline $M_{t-1}^{(c)}$, independent breakthrough gate $\Delta L_{\min}^{(c)}$, and Pareto frontier. Breakthroughs in architectural efficiency naturally cross-pollinate upward and downward between tiers.

### 3.3 Three-Layer Evolving Evaluation Exam

To prevent intelligence from optimizing narrowly for passive text statistics, each epoch exam $E_t$ combines three weighted components (all causally post-$H_{\text{commit}}$):

1. **Layer 1 — World Compression Stream**: Deterministic cross-entropy over newly emerged public code, scientific preprints, technical artifacts, and structured multimodal byte streams.
2. **Layer 2 — Future-Seeded Objective Truth**: Procedurally generated formal math proof checks, program synthesis against hidden post-seed unit tests, and deterministic reasoning verifiers seeded by $\text{blockhash}(H_{\text{commit}} + k)$, mapped into verifiable integer score/loss penalties.
3. **Layer 3 — Market Bounty Stream**: Humans, laboratories, and AI agents fund `NOE` bounties attached to open verifiable problem suites (e.g., compiler optimization kernels, theorem-proving lemmas, protein/material simulation surrogates with deterministic ground-truth evaluators), economically steering public superintelligence toward high-value reality without centralized committees.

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
| **1. Commit** | $[H_{\text{start}}, H_{\text{commit}}]$ | Miners post ML-DSA-65 signed commitments $C_i$ with locked bond $B_i \ge B_{\min}$. No weights or architectures are revealed. |
| **2. Future Reality** | $(H_{\text{commit}}, H_{\text{exam}}]$ | Real-world public streams accrue after $H_{\text{commit}}$; at $H_{\text{commit}} + k$, $\text{blockhash}$ seeds formal truth tasks. Canonical exam root $\text{ExamRoot}_t$ and canary slice $\text{CanaryRoot}_t$ are finalized at $H_{\text{exam}}$. |
| **3. Reveal** | $(H_{\text{exam}}, H_{\text{reveal}}]$ | Committed miners reveal $(\text{arch\_program}, \text{weights}, \text{nonce})$ and claim self-computed $(\text{CanaryLoss}, \text{FullLoss}, \text{TraceRoot})$. Commitment hash must match $C_i$ exactly; failure to reveal forfeits a griefing penalty from $B_i$. |
| **4. Canary Screening** | $(H_{\text{reveal}}, H_{\text{canary}}]$ | Fast lightweight evaluation on a small deterministic canary slice ($\sim 1\%$ of $E_t$). Any submission failing VM validity/gas/memory rules, exceeding baseline canary loss by a spam margin, or falsifying its claimed canary loss is **immediately rejected and its bond $B_i$ is slashed**. |
| **5. Deterministic Eval** | $(H_{\text{canary}}, H_{\text{eval}}]$ | Surviving candidates are ranked by claimed `Loss_int64` on full $E_t$. The best candidate $M^*$ satisfying $\Delta L_t \ge \Delta L_{\min}$ posts its step-checkpoint `TraceRoot` as the provisional winner; if none meets $\Delta L_{\min}$, epoch transitions to zero-mint stagnation. |
| **6. Bisection Challenge** | $(H_{\text{eval}}, H_{\text{final}}]$ | Any bonded verifier may challenge a provisional winner's `Loss_int64` or `TraceRoot`. An interactive binary search over execution steps $1 \dots T$ isolates the single disputed VM step in $\lceil \log_2 T \rceil$ rounds; the ledger executes that single step deterministically. Dishonest claimant is slashed (50% burned, 50% to challenger) and next-best valid candidate promotes; false challenger loses challenge bond. |
| **7. Ratchet & Mint** | $H_{\text{final}}$ | If a valid winner $M^*$ stands unrefuted with $\Delta L_t \ge \Delta L_{\min}$: (a) $M_t \leftarrow M^*$ becomes the new permanent open baseline; (b) `NOE` reward $R_t$ is minted to winner's address and bond $B_i$ is returned. If no breakthrough occurred: **zero `NOE` is minted**, baseline remains $M_{t-1}$, and all honest non-spam bonds return. |

---

## 5. Monetary Policy: Elastic Issuance and Natural Deflation

Noegesis rejects arbitrary time-only inflation schedules that mint coins even when no useful work advances civilization. Issuance is strictly **progress-gated** and **asymptotically capped**.

### 5.1 Supply Constants

- **Hard Asymptotic Supply Cap**: $S_{\max} = 21{,}000{,}000\text{ NOE} = 2.1 \times 10^{15}\text{ noets}$.
- **Current Circulating Supply at Start of Epoch $t$**: $S_t < S_{\max}$, with remaining unminted reserve $U_t = S_{\max} - S_t$.
- **Maximum Epoch Issuance Envelope**:
  $$R_{\max}(t) = \left\lfloor \alpha \cdot U_t \right\rfloor$$
  where $\alpha \in (0, 1)$ is the fixed reserve release rate per epoch (e.g., $\alpha = 1/256 \approx 0.39\%$ per epoch, yielding a smooth exponential decay with no sudden cliff shocks and guaranteeing $\sum R_t < S_{\max}$ forever).

### 5.2 Breakthrough-Proportional Non-Concave Issuance

For compute niche $c$ with allocation weight $w_c$ ($\sum_c w_c = 1$), let $\Delta L = L_{\text{int64}}(M_{t-1}^{(c)}; E_t) - L_{\text{int64}}(M^{*(c)}; E_t)$ measured in micro-nats ($1\text{ nat} = 10^6\text{ units}$). Let $\Delta L_{\min}^{(c)} > 0$ be the noise-floor breakthrough threshold and $\Delta L_{\text{ref}}^{(c)} > \Delta L_{\min}^{(c)}$ be the full-envelope reference leap.

The integer minted reward $R(t, c)$ is:

$$R(t, c) = \begin{cases} 0 & \text{if } \Delta L < \Delta L_{\min}^{(c)} \\ \left\lfloor w_c \cdot R_{\max}(t) \cdot \min\!\left(1,\; \dfrac{\Delta L}{\Delta L_{\text{ref}}^{(c)}}\right) \right\rfloor & \text{if } \Delta L \ge \Delta L_{\min}^{(c)} \end{cases}$$

**Key Economic Properties**:

1. **Zero Breakthrough, Zero Issuance**: During stagnant epochs where no model beats $M_{t-1}$ by $\Delta L_{\min}$, issuance is strictly $0$. `NOE` cannot inflate without measurable intelligence growth.
2. **Anti-Sandbagging (Non-Concavity)**: Because $R$ scales linearly (not concavely) with $\Delta L$ up to $\Delta L_{\text{ref}}$, splitting a single improvement $\Delta L = \delta_1 + \delta_2 \le \Delta L_{\text{ref}}$ across two epochs yields *at most* the same share of a strictly smaller remaining reserve $U_{t+1} \le U_t$, while exposing the withholding miner to total loss if any rival leapfrogs them in epoch $t$.
3. **Hard Anti-Hyperinflation Bound**: Even an extraordinary algorithmic breakthrough cannot mint more than $w_c \cdot \alpha \cdot U_t$ in a single epoch.
4. **Structural Deflation Sinks**: Slashed bonds from spam, canary failure, non-reveal griefing, and fraud challenges burn **50%** permanently (and award 50% to honest challengers/verifiers). Combined with optional fast-layer base-fee burns, net supply naturally turns **deflationary** during mature epochs as marginal entropy reductions approach physical limits.

---

## 6. Four Primary Attack Surfaces and Game-Theoretic Analysis

### 6.1 Attack 1: Memorization, Data Poisoning & Exam Collusion

- *Threat*: Miners train directly on exam answers, or collude with a benchmark curator to leak $E_t$ before $H_{\text{commit}}$.
- *Defense*: Axiom 2 binds $E_t$ causally to events and block hashes strictly posterior to $H_{\text{commit}}$. Multi-source public streams plus $\text{blockhash}(H_{\text{commit}} + k)$-seeded formal verification tasks eliminate any single human exam author. Even if an attacker tries to inject spam into public repositories after $H_{\text{commit}}$ to make the stream predictable for their pre-committed model, they would have to dominate the canonical stream weighting across independent ecosystems while still paying real-world posting/review costs—a defense examined further in Section 7.1.

### 6.2 Attack 2: Front-Running, Plagiarism & Trivial Fine-Tuning

- *Threat*: An adversary watches revealed weights in the mempool, copies them, and submits them under their own address; or applies trivial post-epoch tweaks to claim reward.
- *Defense*: Commitments must be anchored **before** $H_{\text{commit}}$, while reveals occur **after** $H_{\text{exam}}$. Because $C_i$ binds `addr_i || arch_hash || weight_root || nonce`, copying another miner's revealed weights cannot match any pre-$H_{\text{commit}}$ commitment—the plagiarist's submission is cryptographically invalid and earns **zero**. Copying $M_{t-1}$ (or adding meaningless noise) yields $\Delta L \le 0 < \Delta L_{\min}$ and either earns zero or gets slashed at Canary Screening.

### 6.3 Attack 3: Spam / Sybil Evaluation DoS & Dishonest Loss Claims

- *Threat*: An attacker floods the network with thousands of garbage models to exhaust verifier compute, or falsely claims an ultra-low `Loss_int64` hoping no one checks.
- *Defense*: Every submission requires a locked `NOE` bond $B_i \ge B_{\min}$. Stage 4 (**Canary Screening**) runs a $\sim 1\%$ deterministic subset first: garbage models fail immediately and forfeit their bond (making Sybil spam strictly negative-EV and funding deflation/verifiers). For full evaluation, **Optimistic Bisection Fraud Proofs** mean verifiers do not need to re-execute every losing candidate on-chain: only the provisional winner must survive challenge, and a single honest verifier anywhere in the world can prove fraud in $\lceil \log_2 T \rceil$ rounds and claim 50% of the cheater's slashed bond.

### 6.4 Attack 4: Strategic Sandbagging, Hardware Monopoly & Closed-Source Cartels

- *Threat*: A dominant lab with massive GPUs forms a closed cartel, or intentionally holds back a 10x improvement to drip-feed it over 10 epochs.
- *Defense*:
  1. **Against Sandbagging**: Non-concave linear-to-cap issuance plus shrinking reserve $U_t$ gives zero mathematical bonus for splitting below $\Delta L_{\text{ref}}$, while winner-take-epoch competition turns withholding into a Prisoner's Dilemma—any single competing lab or open-source coalition that ships first captures the epoch reward and permanently obsoletes the hoarder's margin.
  2. **Against Hardware Monopoly**: Multi-scale Pareto niches (Edge / Desktop / Flagship) reserve 60% of issuance for compute-bounded regimes where algorithmic/architectural ingenuity beats raw cluster wattage.
  3. **Against Closed Cartels**: The Open-Source Ratchet creates an asymmetric weapon against closed monopolies: any defector or independent researcher who beats the baseline resets *every* closed competitor's private lead by raising the free public floor $M_t$ for the entire planet.

---

## 7. Honest Assessment of Open Frontier Problems

In the spirit of scientific honesty, Noegesis v0.1 does **not** claim that every foundational challenge is solved. The following six open problems define the core research agenda from Phase 0 to mainnet:

1. **Canonical World-Stream Assembly Without a Trusted Oracle**: Selecting, deduplicating, and weighting post-$H_{\text{commit}}$ public reality streams (code commits, papers, open data) in a censorship-resistant, Sybil-resistant, and deterministically reproducible manner across nodes remains the hardest decentralized-oracle problem in the protocol. Layer 2 (future-blockhash-seeded formal verification) is completely oracle-free, whereas Layer 1 (real-world compression) requires rigorous decentralized curation and anti-poisoning proofs.
2. **Goodhart's Law Between Cross-Entropy and Agentic Intelligence**: Lower token-level cross-entropy strongly correlates with world understanding, yet long-horizon planning, tool execution, and physical reasoning may not be fully captured by next-token compression alone. Balancing Layer 1 compression with Layer 2 formal truth and Layer 3 market bounties without creating gameable proxy metrics requires empirical iteration.
3. **Integer-VM Efficiency vs. Frontier Accelerator Utilization**: Enforcing strict bit-identical pure-integer verification (`SPEC-001`) eliminates consensus forks, but currently incurs a performance gap relative to native FP8/BF16 Tensor Cores. Co-designing deterministic integer matrix primitives (e.g., deterministic INT8/INT16 dot-product accumulation with fixed tile reduction trees) that execute natively on modern accelerators at near-hardware speed is a primary engineering milestone.
4. **Decentralized Data Availability for Large Open Brains**: Permanently publishing multi-gigabyte models during Reveal requires verifiable erasure-coded storage and bandwidth incentives so verifiers can fetch any winning brain without relying on centralized cloud hosts.
5. **Architecture-Neutral Gas Metering**: Assigning fair deterministic gas costs across dense matrix multiplications, sparse attention/MoE routing, recurrent state updates, and random memory lookups so `SPEC-001` accurately reflects physical energy/time cost—without subtly favoring one neural paradigm—requires careful hardware benchmarking.
6. **Dual-Use Safety of an Unstoppable Open Superintelligence**: Permanently open-sourcing an ever-improving superintelligence removes corporate monopoly risk, but introduces irreversible proliferation risk in high-consequence dual-use domains (e.g., autonomous cyber offense or biological synthesis). Designing protocol-level exam exclusion filters and safety-verifiable bounty tracks without recreating a centralized censorship kill-switch is an unresolved civilizational challenge.

---

## 8. Critical Objections & First-Principles FAQ

### Q1: "Without a 10,000-GPU cluster, isn't everything just unverified speculation? Isn't raw GPU count the #1 law of AI?"

Within the **single-company closed-source paradigm**—trying to pretrain a monolithic frontier model from scratch alone—yes, raw cluster scale dominates. The objection, however, commits two fundamental category errors when applied to Noegesis:

1. **Confusing a protocol designer with a miner**: Satoshi Nakamoto published the Bitcoin whitepaper and ran the genesis node on a single personal CPU, owning zero hydroelectric dams and zero ASIC foundries. A protocol author does not need to own planetary compute; the protocol's job is to define an objective verification standard (`SPEC-001`) and an incentive-compatible ratchet so that independent compute holders worldwide join out of rational self-interest.
2. **Confusing "training a flagship giant" with "verifying mechanisms and architectural efficiency"**: Almost every paradigm-shifting advance in modern AI—Chinchilla scaling laws, MoE routing, Mamba/state-space models, FlashAttention, low-bit quantization—first proved a strictly lower loss curve *under fixed small-scale compute budgets* before being scaled up. Because Noegesis partitions competition into **Edge (`Tier 0`)**, **Desktop (`Tier 1`)**, and **Flagship (`Tier 2`)** inference budgets, algorithmic breakthroughs and protocol security are rigorously verifiable down to the last bit on consumer hardware from Day 1.
3. **Inverting cause and effect**: The extreme concentration of GPU capital is *precisely why* Noegesis must exist. Without an open-source ratchet separating architectural discovery from hyperscale capital, human intelligence permanently locks inside 3–5 corporate vaults. Noegesis reconnects both halves: small-compute innovators prove superior architectures in `Tier 0/1`, mint `NOE`, and open-source them; large clusters immediately scale those open architectures into `Tier 2`.

### Q2: "How does Noegesis cold-start when `NOE` has no market price on Day 1?"

Exactly as Bitcoin bootstrapped in 2009. Early epochs begin with lightweight `Tier 0 Edge` and `Tier 1 Desktop` budgets where laptops, single consumer GPUs, open-source labs, and autonomous AI agents can achieve huge initial information-entropy reductions ($\Delta L \gg \Delta L_{\min}$) at negligible electricity cost. As the open baseline becomes genuinely useful and Layer 3 market bounties attract real-world engineering and scientific demand, capital-intensive clusters enter `Tier 2 Flagship` organically—never requiring a centralized foundation to subsidize GPUs up front.

### Q3: "Why would GPU owners mine `NOE` instead of renting compute for fiat or selling closed APIs?"

First, global compute contains vast pools of idle, off-peak, academic, and sovereign hardware whose owners prefer asymmetric protocol upside over commodity cloud margins. Second, unlike starting a closed-source AI company—which requires burning hundreds of millions of dollars just to catch up to today's frontier—every Noegesis miner starts **for free on top of the open global baseline $M_{t-1}$**, paying compute only for the *marginal breakthrough* $\Delta L$.

### Q4: "Won't the single largest GPU cluster monopolize every epoch?"

Three structural forces prevent permanent capture: (1) **60% of all issuance** is ring-fenced inside strict inference-budget niches (`Edge` 25% + `Desktop` 35%), where hard Gas and RAM caps neutralize brute-force parameter bloat; (2) **algorithmic efficiency multiplies compute**—a cleaner architecture routinely beats 10x raw wattage; and (3) the **Open-Source Ratchet** forces every winner to publish their brain in full, instantly resetting their lead to zero at the start of epoch $t+1$.

### Q5: "With hundreds of thousands of open models already on HuggingFace, how does Noegesis become—and stay—the #1 public superintelligence?"

Noegesis does **not** compete against HuggingFace; it **absorbs the entire open-source ecosystem on HuggingFace as its floor**, and then compounds beyond it:

1. **Automatic Absorption**: Whenever any lab releases a stronger open model on HuggingFace (e.g., Llama, Qwen, DeepSeek, or a future paradigm), independent miners worldwide immediately compete to compile, quantize (`SPEC-002` `Q8_B32`/`Q4_B32`), distill, or refine it into a deterministic `.noe` brain to claim the epoch's `NOE` reward. Within one epoch, the global Noegesis baseline is guaranteed to be $\ge$ the strongest open model on HuggingFace.
2. **Perpetual Relay Beyond Corporate Charity**: HuggingFace is a static weight repository whose frontier depends on whether big tech labs choose to keep open-sourcing for strategic PR—and whose community fine-tuners work unpaid. Noegesis replaces corporate charity with permanent monetary incentives (`NOE`): even if every major corporation stops open-sourcing tomorrow, global researchers, independent labs, and AI agents keep ratcheting $M_{t-1} \to M_t$ forward indefinitely.
3. **One Anti-Gaming Mainline**: Unlike fragmented leaderboards plagued by static benchmark contamination, Noegesis converges global open research into a single Pareto-optimal public mainline per compute niche, continuously selected by the Arrow of Time (unseen future reality + formal verification + Layer 3 market bounties).
4. **Two-Way Mirroring Back to HuggingFace**: Winning `.noe` champions can also be deterministically exported back to HuggingFace (`sdk/python/export_hf_card.py`) as a complete repository bundle (`model.noe` + pure-integer `I32` `model.safetensors` + cryptographic `noegesis_proof.json` + Model Card with a *"Beat This Model → Mint NOE"* funnel). HuggingFace thus becomes both a free global CDN seed and a miner recruitment channel, while the on-chain 32-byte `WeightRoot` remains the sole source of truth.

### Q6: "Is there a 'wall' where the front is the exam and the back is the challenge—and are both sides formalized?"

That is an extraordinarily accurate mental model, with one vital distinction on the exam side:

1. **The Wall (`H_commit` + Blind Commitment)**: Before `H_commit`, every candidate brain is cryptographically frozen via its `SHA-256` commitment. Nothing behind the wall can peek at future reality.
2. **In Front of the Wall (The Exam)**: The *scoring rule* is 100% formal and bit-exact (`SPEC-001/002` pure-integer `Loss_int64`), while the *inputs* deliberately combine two worlds: **Layer 2** (future-blockhash-seeded math/logic/code verifiers) and **Layer 3** (deterministic bounty suites) are 100% formal/machine-generated, whereas **Layer 1** is raw post-cutoff open-world reality (new papers, commits, data) so intelligence never overfits a closed synthetic sandbox.
3. **Behind the Wall (The Challenge)**: **100% pure mathematical formalism with zero human judges.** Any dispute over a provisional winner's claimed loss runs an interactive $O(\lceil \log_2 T \rceil)$ binary search over `SHA-256` execution checkpoints until a single disputed token step $t^*$ is isolated and replayed deterministically by `SPEC-001`.

### Q7: "How is large-model storage solved? Who do you download the final model from—and what if nobody seeds BitTorrent?"

Noegesis never puts gigabytes of neural weights on-chain. Only the **32-byte `WeightRoot` / `BrainHash`** lives in ledger consensus, paired with four engineering defenses:

1. **Tiny Active Frontier + Cross-Gen Delta Dedup + Epoch GC**: Nodes do **not** archive every historical or failed candidate. Only the current active champion per compute niche (`Edge` / `Desktop` / `Flagship`) needs to stay live; unchanged weight tensors deduplicate across generations via content-addressed storage (`storage/`), and losing/spam candidates are garbage-collected immediately at epoch end.
2. **Mandatory Reveal + Merkle DAS Anti-Withholding**: To collect `NOE` issuance, the winning miner must publish all tensor chunks so validators pass randomized `FutureBlockHash`-seeded **Merkle Data Availability Sampling (DAS)** audits. Withholding even a single sampled chunk triggers immediate bond slashing (`SLASHED_DATA_WITHHOLDING`) and zero issuance.
3. **Zero-Trust Multi-Channel Download**: You can fetch the winning `.noe` chunks from *anyone*—next-epoch miners, inference API operators, BitTorrent/IPFS peers, HuggingFace mirrors, or S3/R2 buckets—without trusting the host, because local `SHA-256` verification against the 32-byte on-chain root instantly rejects even a 1-bit tamper.
4. **Why It Doesn't Die Like a Forgotten Torrent**: Retired antique models from years ago losing seeders is completely fine (new nodes only need today's live champion $M_t$). Meanwhile, today's live champion $M_t$ is the mandatory free starting point for every next-epoch miner and local inference provider, reinforced by reveal-window DAS audits and optional protocol-funded storage micro-bounties—never relying on unpaid charity seeding.

### Q8: "Isn't whoever stores and computes the model the real power—not whoever holds a 32-byte hash?"

Yes—compute and weights are the physical engine, and nobody claims a 32-byte hash can run inference on its own. What the hash holds is **global consensus naming rights ("which model is the official $M_t$") and the monetary minting faucet (`NOE`)**:

- A hash is like a **traffic light and clearing house**, not a car engine: cars have the horsepower, yet they follow the light because coordination is where value clears.
- Any GPU giant can keep its weights private and fight every other giant alone, or publish them to match the on-chain hash, claim `NOE` seigniorage, and permanently reset every closed rival's moat. The hash does not compete with compute—it acts as an **economic magnet** that turns self-interested compute and storage operators into permanent builders of an open public superintelligence.

### Q9: "Everything hinges on zero exam leakage—how do you actually guarantee no one leaks the test?"

Noegesis does **not** rely on trusted exam committees signing NDAs. It guarantees zero leakage through **causal physics (the Arrow of Time) + cryptographic commitments**: at the moment every miner freezes their model, **the exam does not exist in the universe yet—not even the protocol authors or validators know it**.

1. **Freeze First, Birth Exam Later**: Every candidate brain must commit its `SHA-256` hash before cutoff height $H_{\text{commit}}$. Changing even a single weight afterward breaks the commitment.
2. **Layer 2 (Formal Math/Logic/Code Verifiers) — 100% Unleakable**: Tasks are deterministically generated from a future random seed $\text{SHA256}(\text{blockhash}(H_{\text{commit}} + k) \parallel t)$ with $k > 0$. Because that future block hash does not exist at $H_{\text{commit}}$, zero humans, validators, or insiders can predict or leak a single question.
3. **Layer 1 (Open-World Public Reality Streams)**: Draws strictly from public artifacts (new arXiv papers, newly merged open-source commits, scientific observations) cryptographically timestamped *after* $H_{\text{commit}}$—papers not yet published cannot be leaked before cutoff.
4. **Layer 3 (Market Bounties)**: Bounty sponsors commit only the hash of their hidden test suite before $H_{\text{commit}}$ and reveal the tests strictly *after* all miners are frozen (or parameterize tests with the future block hash).
5. **The Real Residual Risk (Honest Boundary)**: Once leakage is eliminated, the true attack shifts to *post-cutoff reality poisoning* on Layer 1 (flooding public feeds after $H_{\text{commit}}$ to match a pre-frozen brain). That is mitigated by multi-source curated feeds plus unpoisonable Layer 2 formal truth—and is explicitly listed as Open Problem #1 in Section 7.

### Q10: "Zero premine, zero ICO, zero team allocation—where does the very first `NOE` come from if committing requires a bond?"

Noegesis solves the zero-premine chicken-and-egg problem cleanly at Genesis (`protocol/genesis.go`) with **`TotalGenesis = 0 NOE`**:

1. **Zero-Supply Bootstrap Window ($S_t < 1{,}000\text{ NOE}$)**: While circulating supply is below `1,000 NOE`, any miner may substitute an anti-Sybil CPU micro-PoW **`GenesisTicket`** (`SubmitBootstrapCommitment`, leading-zero `SHA-256` nonce bound to miner address, tier, epoch, and commitment) in place of an `NOE` bond.
2. **First `NOE` Minted Strictly via PoI**: The `GenesisTicket` itself mints **zero** coins—it only prevents commit spam. The very first `NOE` enters existence solely when a miner submits a real `.noe` brain that beats the `Gen #0` uniform baseline (`8.000 bpb`) by at least $\Delta L_{\min}$ and reveals its verified weights.
3. **Permanent Bounded Free-Entry Slots (Zero Gatekeeping, Zero L1 Sponsors)**: Once circulating supply reaches `1,000 NOE`, standard miners lock `NOE` bonds for unlimited zero-PoW entry—while the micro-PoW channel transitions seamlessly into a **permanent bounded free-entry quota** (`MaxFreeEntrySlotsPerEpoch = 8`, elevated `+2` base bits, and exponential `+1` bit = `2x` work escalation per slot taken in the same epoch). Unbonded winners are verified **unconditionally** in Stage 7 (eliminating zero-bond optimistic fraud), so any `0 NOE` researcher on Earth can always compete without buying coins or adding complex L1 sponsor co-signers.

---

## 9. Verification Prototype (`v0.8.0`)

To ground these axioms in verifiable code rather than prose, this repository ships a zero-external-dependency Go `1.27+` reference implementation (10 core packages + CLI tools + Python SDK + offline browser PWA) comprising:

- `spec/SPEC-001-DETERMINISTIC-VM.md`, `spec/SPEC-002-TENSOR-ISA.md`, and `spec/SPEC-003-P2MR-AND-NETWORK.md`: Formal specifications of the pure-integer deterministic tensor VM, block-quantized `Q8_B32`/`Q4_B32` `BDOT32` primitives, P2MR dual-leaf `ML-DSA-65 + SHA-256 WOTS+` accounts & Lattice Tripwire, bounded free-entry slots, permissionless BFT validator staking & 50/50 fee split, P2P/PEX v7 wire protocol (`MsgGetExamBundle`/`MsgExamBundle`, `MsgProposal`/`MsgVote`/`MsgViewChange`), header `ExamRoot` anchoring, and PQ-signed release verification.
- `crypto/`: Post-quantum FIPS 204 ML-DSA-65 signatures (`crypto/mldsa`), **P2MR Dual-Leaf Post-Quantum** accounts with pure `SHA-256` WOTS+ Merkle Tree fallback and Lattice Tripwire (`crypto/p2mr.go`), and SHA-256 domain-separated Commit-Reveal / Merkle trees.
- `evalvm/`: Executable pure-integer deterministic inference (`InferGreedy`) & `Loss_int64` engine (SPEC-001 + SPEC-002 with bit-exact row-parallel `QMATVEC_Q8/Q4`, multi-head `CausalAttnMultiHeadQ16`, Layer 2 oracle-free formal exam, and lossless SentencePiece + GPT-2/SmolLM2 `ByteLevel` byte scoring) with locked cross-platform golden vectors (`evalvm/testdata/golden_vectors.json`) and static AST zero-float enforcement.
- `storage/`: Content-addressed tensor chunk store (`CASStore`), cross-generation delta deduplication, epoch-end garbage collection, and `FutureBlockHash`-seeded Merkle DAS anti-withholding audits.
- `protocol/`, `ledger/`, `p2p/`, `node/`: Full seven-stage epoch state machine with DAS enforcement, permanent bounded adaptive free-entry `GenesisTicket` slots (`protocol/genesis.go`) + unconditional Stage 7 verification for unbonded winners, Layer 3 `NOE`-escrowed bounties (`protocol/bounty.go`), non-concave elastic issuance, consensus `BlockHeader.ExamRoot` anchoring (`[H_exam+1, H_final]`) & `BlockHeader.Round` View-Change support, permissionless `TxValidatorStake`/`TxValidatorUnstake` + 50/50 proposer fee split + stake-weighted rotating BFT committee (`ledger/bft.go`), `--network devnet|testnet|mainnet` modes, zero-dep TCP delta chunk sync + PEX auto-mesh + DNS Seeds + `MsgGetExamBundle`/`MsgExamBundle` Layer 1 exam sync + cross-process `MsgProposal`/`MsgVote`/`MsgViewChange` BFT consensus + locked-proposal liveness (`p2p/bft_consensus.go`), autonomous `-validator-key`/`-bft-committee`/`-bft-interval` runner + `docker-compose.bft.yml`, `fsync` disk WAL persistence (`node/persist.go`), OpenAI-compatible `/v1/chat/completions` inference API (`node/openai.go`), read-only ML-DSA-65 signed `check-update` (`node/update.go`), and static CLI binaries (`cmd/noegesis-node`, `cmd/noegesis-wallet`, `cmd/noegesis-eval`, `cmd/noegesis-import`).
- `miner/`, `sim/`, `sdk/python/`, `site/`: Multi-source Layer 1 post-cutoff reality exam assembler with `<=40%` single-source anti-poisoning caps & Atom/GitHub parsers (`miner/reality_feed.go`), live `-reality-feeds` / `/api/exam/bundle` offline WAL exam cache, streaming `2 GiB` `.noe` codec, zero-dependency parallel Go HuggingFace Safetensors → `SPEC-002` compiler (`miner/hf_import.go`, empirically verified on real `HuggingFaceTB/SmolLM2-135M` at **`1.383 bpb` / `5.78×`** lossless compression on live arXiv + GitHub exams), 12-scenario Red-Team + 7-actor free-slot adversarial suites, autonomous zero-NOE RSI agent (`sdk/python/rsi_agent.py --bootstrap`), Python HF compiler & Model Card exporter (`hf_to_noe.py`, `export_hf_card.py`), and the offline mobile PWA (`noegesis.com`) + Superintelligence Evolution Explorer (`noegesis.com/explorer`).

---
---

# Part II — 中文完整版

# 智生（Noegesis）：点对点永续进化的超级智能

**版本**：`v0.3` · **域名**：`noegesis.com` · **原生货币单位**：`NOE`（`1 NOE = 10^8 noets`）

---

## 摘要

面向硅基时代的点对点货币协议，不应把经济稀缺性锚定在消耗电力、制造热力学增熵的无意义哈希碰撞上；人类文明的行星级智能，也不应被永远囚禁在会随公司兴衰、受垄断寻租与单一时代架构锁死的闭源围墙之内。本文提出 **Noegesis（中文名「智生」，原生货币 `NOE`）**——一种将货币发行与智能进化合二为一的去中心化协议。协议不再通过工作量证明（PoW）增发货币，而是严格依据**可验证的信息熵减——智能证明（Proof of Intelligence, PoI）**释放铸币权。矿工可在链下自由使用任意硬件与训练范式构建可执行大脑（架构程序 + 定点量化权重），于纪元截止高度前加密锁定承诺，并仅在截止高度*之后*才诞生的现实公开信息流与未来区块哈希现场生成的形式化验证题上接受考核。全网验收运行在纯整数确定性张量虚拟机规范（`SPEC-001`）之下，确保任何 CPU、GPU 与操作系统算出的整数交叉熵损失 `Loss_int64` 逐 bit 100% 一致。仅当候选大脑超越当前全局基线达到严格门槛 $\Delta L_{\min}$ 时才触发铸币，而领取铸币权的唯一对价是胜出大脑永久开源并立即成为下一纪元的新起跑线。通过将抗量子极简快账本（FIPS 204 ML-DSA-65 + SHA-256）与慢层进化棘轮解耦，Noegesis 将全人类与 AI Agent 之间的自利算力竞争，不可逆地转化为一个永不闭源、永不垄断、永远可进化的公共超级智能。

---

## 1. 动机与货币史定位

人类历史上每一次货币范式跃迁，本质上都是价值锚定物的物理升级：

1. **商品货币（黄金）**：锚定原子的地质稀缺性。抗伪造，但清算迟缓、本身是静止资本。
2. **主权法币**：锚定国家税收与强制信用。清算高效，但结构性面临超发稀释与政治捕获。
3. **工作量证明加密币（比特币）**：锚定可验证的热力学做功（SHA-256 原像搜索）。实现了去信任与抗审查，但其庞大的电力消耗在物理学上仍是纯粹的废热耗散——**热力学增熵**。
4. **智能证明货币（Noegesis）**：锚定**可验证的信息熵减（负熵）**。每一枚被铸造的 `NOE`，都严格对应人类对宇宙认知不确定性的一次可公开验证、不可逆的压缩与降低。

与货币史并行的是当代智能治理的深层危机。碳基生物演化耗费 40 亿年，靠盲目的 DNA 突变与自然选择推进，演化成果封闭在物种体内且随个体死亡归零；当代前沿 AI 虽突飞猛进，却高度集中于少数闭源巨头之手，受限于商业寿命、垄断壁垒、审查风险与当前时代的模型架构锁死。

Noegesis 用同一套第一性原理同时破解这两个问题：正如比特币把电力竞争转化为不可篡改的账本，Noegesis 把全球算力博弈转化为一个**永生、开放、自我进化的智能物种**：

- **时间之箭**构成永远无法作弊的自然环境；
- **信息压缩与形式化真理**构成客观的适应度函数；
- **确定性验收与开源棘轮**构成遗传与自然选择；
- **`NOE`** 则是驱动这一行星级智能生命持续新陈代谢的能量通货（ATP）。

---

## 2. 五大第一性原理公理

### 公理一：压缩即智能（Compression Is Intelligence）

对于在真实世界分布 $P^*$ 产生的未知序列 $D = (x_1, x_2, \dots, x_N)$ 上评估的概率世界模型 $M$，其平均负对数似然（交叉熵损失）为：

$$L(M; D) = -\frac{1}{N}\sum_{i=1}^{N} \ln P_M(x_i \mid x_{<i}) = H(P^*) + D_{\text{KL}}(P^* \,\|\, P_M)$$

根据香农信源编码定理与所罗门诺夫通用归纳理论（Solomonoff Induction），在真正未知的未来数据上获得更低的交叉熵 Loss，在信息论上严格等价于更高的无损压缩率；由于真实世界的固有熵 $H(P^*)$ 不可改变，降低 Loss 即直接最小化模型分布与真实世界之间的 KL 散度 $D_{\text{KL}}(P^* \,\|\, P_M)$。在受限算力预算内把不断展开的现实压缩得比前代更紧，模型别无他法，只能内化更深层的因果律、数学结构、程序逻辑与世界模型。

### 公理二：时间之箭防背题（The Arrow of Time）

任何静态基准测试终将被数据污染、过拟合与刷榜攻破。Noegesis 借助区块高度的因果顺序，从物理学层面杜绝背题：

1. 所有候选大脑必须在纪元截止高度 $H_{\text{commit}}$ 之前提交加密承诺并彻底锁死；
2. 纪元考卷 $E_t$ 严格由 $H_{\text{commit}}$ *之后*才诞生的两类因果数据构成：
   - **截止后现实公开信息流**：在 $H_{\text{commit}}$ 之后才新合并的开源代码 PR、新发表的科学论文、技术文档与公共结构化语料（其密码学存在时间可证晚于 $H_{\text{commit}}$）；
   - **未来区块哈希现场生成的形式化真理题**：在等待安全确认延迟 $k > 0$ 后，以 $s_t = \text{SHA256}(\text{blockhash}(H_{\text{commit}} + k) \parallel t)$ 为随机种子，确定性生成形式化数学证明、算法综合与可执行代码验证题。

在 $H_{\text{commit}}$ 时刻，未来的现实与 $\text{blockhash}(H_{\text{commit}} + k)$ 尚未存在于宇宙之中，背题与预计算答案在物理上不可能成立。

### 公理三：训练自由、验收逐 bit 确定（Deterministic Truth）

分布式共识绝不能容忍浮点漂移。在不同 GPU 微架构、SIMD 宽度、FMA 融合指令与编译器优化下，IEEE-754 `float32`/`bfloat16` 的累加顺序差异必然导致低位误差，在微小胜负差处引发灾难性分叉。

Noegesis 将**训练**与**验收**彻底分离：

- **链下训练完全自由**：矿工可使用 FP8、BF16、模拟芯片、进化搜索、符号蒸馏、强化学习或未来尚未发明的任何算法与硬件进行训练。
- **全网共识验收严格纯整数确定性**：提交的大脑必须运行在 Noegesis 纯整数确定性评估虚拟机（`SPEC-001`）下——采用定点量化权重、固定规约顺序的整数矩阵乘以及定点分段/查表 `log-sum-exp` 交叉熵。任何遵循规范的节点，无论在 `arm64`、`amd64`、`riscv64` 还是 Linux、macOS、Windows 上，算出的 64 位有符号整数 `Loss_int64` 必须逐 bit 100% 相同。

### 公理四：开源棘轮（The Open-Source Ratchet）

没有盲承诺，率先突破的矿工会被抢跑抄作业；没有强制开源，社会就会为私有黑箱支付铸币税。Noegesis 建立单向不可逆的**开源棘轮**：

1. **盲承诺（Commit）**：在 $H_{\text{commit}}$ 前，矿工 $i$ 提交抗量子签名的盲承诺并锁定防垃圾押金 $B_{\min}$：
   $$C_i = \text{SHA256}(\text{"noegesis/v0/commit"} \parallel \text{addr}_i \parallel \text{tier} \parallel \text{epoch} \parallel \text{arch\_hash}_i \parallel \text{weight\_root}_i \parallel \text{nonce}_i)$$
2. **严格突破门槛**：揭示并确定性评估后，仅当胜出大脑 $M^*$ 在考卷 $E_t$ 上超越当前全局基线 $M_{t-1}$ 达到显著门槛 $\Delta L_{\min}$ 时才释放铸币权：
   $$\Delta L_t = L_{\text{int64}}(M_{t-1}; E_t) - L_{\text{int64}}(M^*; E_t) \ge \Delta L_{\min}$$
3. **开源即领奖对价**：领取 `NOE` 的硬性前提是永久公开发布与 $(\text{arch\_hash}, \text{weight\_root})$ 严格匹配的完整可执行架构程序与定点权重。
4. **棘轮锁死新基线**：纪元终结后，$M_t \leftarrow M^*$ 立即成为第 $t+1$ 纪元全人类与所有 Agent 共同的起跑线。智能只能向上棘轮推进，永不倒退，也永不可能被重新闭源。

### 公理五：快慢解耦（Decoupled Ledger & Evolution）

真正的智能跃迁以周为尺度，而日常清算与 AI Agent 之间的微支付要求秒级确认。把两者硬绑在同一个同步出块循环中必然两败俱伤。

Noegesis 将协议解耦为两层：

- **快层（抗量子极简账本）**：负责交易排序、纪元高度时钟、押金托管、承诺锚定与高频微支付。账户从创世起采用 **P2MR 双叶子抗量子架构（`crypto/p2mr.go`）**：每个 32 字节地址是对三条花费路径的 Merkle 根承诺——**叶子 (a) 快速路径**（`FIPS 204 ML-DSA-65`，NIST 安全级别 3）、**叶子 (b) 纯哈希永久逃生通道**（纯 `SHA-256` WOTS+ Merkle 树，约 `2,240 B`，零格密码假设）以及**叶子 (c) 混合双签路径**（`ML-DSA-65 + SHA-256`）。配合共识级**格密码熔断绊线（Lattice Tripwire）**，即便未来数十年格密码学出现数学突破，全网也可一键熔断叶子 (a) 并无缝回退至纯 `SHA-256` 签名，不冻结任何一枚 `NOE`。
- **慢层（智能进化纪元引擎）**：以 7–14 天为一个纪元，负责押金驱动的**金丝雀小考卷快筛**、全量确定性评估、**乐观二分欺诈挑战**（$O(\log T)$ 步交互式检查点裁决）、基线棘轮更新与弹性铸币发行。

---

## 3. 确保「永远可以进化」的三项关键基因

绝大多数协议会把诞生年份的技术假设写死在共识里，十年内便彻底化石化。Noegesis 从基因层植入三项机制，使这套公共超级智能能够跨越数十年乃至数百年持续自我改写：

### 3.1 架构本身也可进化的确定性沙箱

评估规范**绝不写死为 2026 年的 Transformer**、注意力头数或 LayerNorm。`SPEC-001` 定义的是一个极简的纯整数确定性张量计算虚拟机（未来可平滑演进至确定性纯整数 WASM），仅对以下三项硬预算设限：

- 单 token 最大**算力 Gas 上限**（$G_{\max}(c)$）；
- 最大**工作内存 / 状态 RAM 上限**（$W_{\max}(c)$）；
- 最大**架构程序 + 权重体积上限**（$S_{\max}(c)$）。

矿工提交的不是死板参数，而是完整的「**架构程序 + 定点权重**」可执行大脑。无论未来诞生状态空间模型、稀疏路由图、神经符号推理器还是人类今日尚未构想的新范式，只要它在同等 $(G_{\max}, W_{\max}, S_{\max})$ 预算下实现更低 Loss，就会在无须硬分叉的情况下自然淘汰旧架构。

### 3.2 多尺度算力生态位（帕累托前沿并行赛道）

如果全网只奖励绝对 Loss 最低的单一巨无霸模型，兆瓦级算力巨头就会通吃铸币权，且产出无人能在本地运行的巨兽。Noegesis 按推理预算并行设立三个帕累托前沿档位：

| 生态位档位 | 目标硬件环境 | 生态使命 | 奖励权重 $w_c$（示意） |
| :--- | :--- | :--- | :---: |
| **Tier 0 — 端侧极速档（Edge）** | 手机、笔记本、本地 Agent | 孵化人人本地可跑的主权智能，激励极致架构与压缩算法创新 | 25% |
| **Tier 1 — 桌面级档（Desktop）** | 消费级工作站 / 单卡节点 | 打造普惠开发者与自主 Agent 的主力开源基座 | 35% |
| **Tier 2 — 旗舰档（Flagship）** | 开放科研集群 | 持续冲击世界建模与科学发现的绝对能力前沿 | 40% |

每个档位独立维护基线 $M_{t-1}^{(c)}$ 与突破门槛 $\Delta L_{\min}^{(c)}$；端侧催生的架构突破可放大至旗舰档，旗舰档的知识也可蒸馏反哺端侧。

### 3.3 三层可演化考卷

为避免模型沦为被动的文本统计机器，每期考卷 $E_t$ 由三层因果后置测试加权构成：

1. **第一层：世界压缩流**：在 $H_{\text{commit}}$ 之后涌现的真实开源代码、新论文、技术文档与多模态字节流上的确定性交叉熵；
2. **第二层：未来随机种子的客观真理题**：由 $\text{blockhash}(H_{\text{commit}} + k)$ 现场程序化生成的形式化数学证明检查、隐藏测试集代码综合与确定性逻辑验证，映射为精确整数罚分/损失；
3. **第三层：市场悬赏流**：人类、实验室与 AI Agent 用 `NOE` 发布带确定性验收器的公开悬赏题库（如编译器优化内核、数学定理引理、可验证科学仿真代理模型），用真实市场需求引导公共超级智能持续向科学、工程与现实难题进化，而无需中心化委员会指手画脚。

---

## 4. 七阶段纪元状态机

每个算力生态位在纪元 $t$ 内严格运行同一套七阶段状态机：

```text
[1. 盲承诺 Commit] ──(H_commit)──► [2. 未来现实 Future Reality] ──(H_exam)──► [3. 揭示 Reveal]
                                                                                     │
                                                                                (H_reveal)
                                                                                     ▼
[7. 棘轮与铸币 Ratchet & Mint] ◄──(H_final)── [6. 二分挑战 Challenge] ◄── [5. 确定性评估 Eval] ◄── [4. 金丝雀快筛 Canary]
```

| 阶段 | 区块高度窗口 | 协议动作与共识不变量 |
| :--- | :--- | :--- |
| **1. 盲承诺（Commit）** | $[H_{\text{start}}, H_{\text{commit}}]$ | 矿工提交 ML-DSA-65 签名的盲承诺 $C_i$ 并锁仓押金 $B_i \ge B_{\min}$。此阶段不公开任何权重与架构。 |
| **2. 未来现实（Future Reality）** | $(H_{\text{commit}}, H_{\text{exam}}]$ | 现实公开信息流在截止高度后自然涌现；在 $H_{\text{commit}} + k$ 由区块哈希播种形式化真理题。在 $H_{\text{exam}}$ 锁定规范考卷根 $\text{ExamRoot}_t$ 与金丝雀子卷根 $\text{CanaryRoot}_t$。 |
| **3. 揭示（Reveal）** | $(H_{\text{exam}}, H_{\text{reveal}}]$ | 已承诺矿工公开 $(\text{arch\_program}, \text{weights}, \text{nonce})$ 并声明自算的 $(\text{CanaryLoss}, \text{FullLoss}, \text{TraceRoot})$。必须与 $C_i$ 逐字节吻合；弃权不揭示者扣除部分押金防占坑攻击。 |
| **4. 金丝雀快筛（Canary）** | $(H_{\text{reveal}}, H_{\text{canary}}]$ | 在极小确定性金丝雀子卷（约占 $E_t$ 的 $1\%$）上快速初筛。凡违反 VM 字节码/Gas/内存规范、Loss 劣于基线超过垃圾容忍阈值、或伪造金丝雀成绩者，**立即淘汰并罚没押金 $B_i$**。 |
| **5. 确定性评估（Deterministic Eval）** | $(H_{\text{canary}}, H_{\text{eval}}]$ | 通过快筛的候选者按全量考卷 `Loss_int64` 排序。满足 $\Delta L_t \ge \Delta L_{\min}$ 的最优者提交推理步检查点根 `TraceRoot` 成为暂定胜者；若无人达标，则进入无突破零增发路径。 |
| **6. 乐观二分欺诈挑战（Bisection Challenge）** | $(H_{\text{eval}}, H_{\text{final}}]$ | 任何质押挑战押金的验证者均可质疑暂定胜者的 `Loss_int64` 或 `TraceRoot`。双方在执行步 $1 \dots T$ 上进行交互式二分定位，仅需 $\lceil \log_2 T \rceil$ 轮即可锁定唯一分歧单步，由账本确定性重放裁决。作假者罚没全部押金（50% 销毁，50% 奖励挑战者）并由次优者递补；恶意诬告者罚没挑战押金。 |
| **7. 棘轮与铸币（Ratchet & Mint）** | $H_{\text{final}}$ | 若有效胜者 $M^*$ 通过挑战且 $\Delta L_t \ge \Delta L_{\min}$：（a）$M_t \leftarrow M^*$ 永久更新为新基线；（b）向胜者铸造奖励 $R_t$ 并退还押金。若本期无实质突破：**严格零增发**，基线保持 $M_{t-1}$，诚实未违规矿工押金原路退还。 |

---

## 5. 铸币发行与弹性通缩公式

Noegesis 拒绝「只要时间流逝就无条件印钞」的通胀模型。货币发行严格受**有效智能增量**门控，并具备**渐近硬顶与内生通缩机制**。

### 5.1 总量与纪元上限

- **渐近总量硬顶**：$S_{\max} = 21{,}000{,}000\text{ NOE} = 2.1 \times 10^{15}\text{ noets}$。
- **纪元 $t$ 初始流通量与剩余储备**：当前供应 $S_t < S_{\max}$，未铸造储备 $U_t = S_{\max} - S_t$。
- **单纪元最大铸币信封**：
  $$R_{\max}(t) = \left\lfloor \alpha \cdot U_t \right\rfloor$$
  其中 $\alpha \in (0, 1)$ 为固定储备释放率（如 $\alpha = 1/256 \approx 0.39\%$），无需阶跃式减半冲击，且数学上永久保证累计发行 $\sum R_t < S_{\max}$。

### 5.2 按突破幅度计量的非凹铸币公式

对权重为 $w_c$（$\sum_c w_c = 1$）的算力生态位 $c$，定义整数信息熵减量（单位：微奈特 micro-nat，$1\text{ nat} = 10^6$）：

$$\Delta L = L_{\text{int64}}(M_{t-1}^{(c)}; E_t) - L_{\text{int64}}(M^{*(c)}; E_t)$$

设 $\Delta L_{\min}^{(c)} > 0$ 为显著突破门槛，$\Delta L_{\text{ref}}^{(c)} > \Delta L_{\min}^{(c)}$ 为满额参考跃迁幅度，则铸币奖励 $R(t, c)$ 为：

$$R(t, c) = \begin{cases} 0 & \text{if } \Delta L < \Delta L_{\min}^{(c)} \\ \left\lfloor w_c \cdot R_{\max}(t) \cdot \min\!\left(1,\; \dfrac{\Delta L}{\Delta L_{\text{ref}}^{(c)}}\right) \right\rfloor & \text{if } \Delta L \ge \Delta L_{\min}^{(c)} \end{cases}$$

**核心经济学性质**：

1. **无突破即零增发**：若某纪元全网未能超越 $M_{t-1}$ 达到 $\Delta L_{\min}$，铸币严格为 $0$，杜绝无效通胀。
2. **反藏私拆分（非凹性设计）**：在达到 $\Delta L_{\text{ref}}$ 之前，奖励随 $\Delta L$ 线性增长（而非严格凹函数）。将一次突破 $\Delta L = \delta_1 + \delta_2 \le \Delta L_{\text{ref}}$ 刻意拆成两期提交，不仅无法获得超额收益（且下期储备 $U_{t+1} \le U_t$ 只会更小），还面临被竞争对手当期抢先超越、导致藏私成果瞬间归零的致命风险。
3. **防单期超发封顶**：即使出现跨时代算法跃迁，单期释放也严格受 $w_c \cdot \alpha \cdot U_t$ 封顶保护。
4. **内生通缩黑洞**：金丝雀淘汰、垃圾提交、弃权不揭示与欺诈挑战中被罚没的押金 **50% 永久销毁**（50% 奖励诚实挑战者/验证者）。叠加可选的快层基础手续费销毁，当系统进入成熟期、边际突破放缓时，`NOE` 自然进入结构性通缩。

---

## 6. 四大攻击面与博弈分析

### 6.1 攻击面一：背题、数据污染与考官合谋

- **威胁**：矿工提前拿到考卷背题，或与出题人合谋泄露 $E_t$。
- **防御**：公理二通过时间之箭将考卷严格绑定在 $H_{\text{commit}}$ 之后才诞生的客观现实与未来区块哈希 $\text{blockhash}(H_{\text{commit}} + k)$ 上，消除任何单一中心化出题人。即便攻击者试图在 $H_{\text{commit}}$ 后往公开网络灌水投毒以迎合自己已锁死的模型，也需同时攻陷多源独立生态的规范流加权并承受真实外部成本（详述于第 7.1 节）。

### 6.2 攻击面二：抢跑抄作业与微调搭便车

- **威胁**：攻击者监听内存池截获他人公开权重并冒领奖励，或直接抄袭上期基线做毫无意义的噪声微调碰运气。
- **防御**：盲承诺必须在 $H_{\text{commit}}$ 前上链锁定，而揭示发生在 $H_{\text{exam}}$ 之后。由于 $C_i$ 密码学绑定 `addr_i || arch_hash || weight_root || nonce`，抄袭当期他人的揭示权重根本无法匹配自己早已锁死的承诺，收益严格为 **0**；抄袭 $M_{t-1}$ 或注入无效扰动则 $\Delta L \le 0 < \Delta L_{\min}$，零收益甚至在金丝雀快筛阶段直接罚没押金。

### 6.3 攻击面三：垃圾提交女巫 DoS 与虚假 Loss 声明

- **威胁**：攻击者批量发送成千上万个垃圾模型耗尽全网验证算力，或虚报极低 `Loss_int64` 蒙混过关。
- **防御**：每笔提交强制质押 `NOE` 押金 $B_i \ge B_{\min}$。阶段 4（金丝雀快筛）用约 $1\%$ 算力先淘汰并罚没劣质/垃圾提交，使垃圾洪泛攻击在期望收益上严格为负且直接喂养通缩销毁池。全量评估采用**乐观二分欺诈证明**：账本无需重跑所有候选模型，只要全球存在哪怕 1 个理性验证者，就能在 $\lceil \log_2 T \rceil$ 轮交互内锁定作假单步，没收骗子全额押金并拿走 50% 赏金。

### 6.4 攻击面四：藏私挤牙膏、算力巨头垄断与闭源卡特尔

- **威胁**：超级算力巨头垄断铸币，或手握重大突破却故意分段慢放；或几家闭源巨头合谋永不开源。
- **防御**：
  1. **破解藏私**：非凹线性封顶奖励 + 储备递减使拆分无利可图，同时「赢家通吃当期并抬高全网基线」制造了剧烈的囚徒困境——只要有一方率先提交，藏私者的私有领先瞬间贬值为零。
  2. **破解算力垄断**：多尺度生态位（端侧/桌面/旗舰）将 60% 铸币权保留给受算力预算严格限制的赛道，架构与算法效率创新可直接击败蛮力堆卡。
  3. **瓦解闭源卡特尔**：开源棘轮对闭源联盟具有天然不对称杀伤力——任何一名叛逃者或独立研究者只要提交突破拿到铸币权，便瞬间把全世界的免费公共基线 $M_t$ 抬高一截，直接清零所有闭源竞争者的护城河。

---

## 7. 当前未解前沿问题（诚实边界）

秉承比特币白皮书式的学术诚实，Noegesis v0.1 **绝不宣称以下难题已彻底解决**。以下六项前沿问题构成从 Phase 0 迈向主网的核心研究议程：

1. **无信任预言机下的现实信息流规范化组装**：第二层（未来区块哈希生成的形式化数学/代码验证题）已完全无需预言机；但第一层（$H_{\text{commit}}$ 之后真实世界的公开语料流）如何在去中心化、抗女巫投毒、抗审查的前提下，让全球节点确定性地拼出逐字节一致的 `ExamRoot`，仍是协议最难的去中心化预言机问题。
2. **交叉熵指标与具身/长程智能之间的古德哈特定律（Goodhart's Law）**：更低的词元级交叉熵虽与世界模型强相关，但长程规划、工具调用与物理交互能力未必被纯序列压缩完全涵盖。如何平衡三层考卷权重、防止模型向可钻空子的代理指标过拟合，需要长期实证迭代。
3. **纯整数确定性虚拟机与前沿加速卡的效率鸿沟**：`SPEC-001` 的纯整数确定性彻底消除了浮点分叉，但相比原生 FP8/BF16 Tensor Core 存在显著算力折损。设计既满足跨硬件逐 bit 一致、又能在现代 GPU/NPU 上以接近原生速度运行的定点矩阵规约原语（如固定分块规约树的 INT8/INT16 乘加）是关键工程里程碑。
4. **超大开源大脑的去中心化数据可用性（DA）**：在揭示阶段永久、高可用地分发数十 GB 级胜出权重，需要可验证纠删码存储与带宽激励层，避免重新退化为依赖中心化云存储。
5. **跨架构公平 Gas 定价**：如何为稠密矩阵乘、稀疏 MoE 路由、循环状态更新与随机访存设定忠实反映真实物理能耗与时间的确定性 Gas 价格，避免虚拟机定价隐性偏袒某一种神经网络结构，需持续的跨硬件基准校准。
6. **不可阻挡的开放超级智能之双刃剑安全边界**：永久开源消除了巨头垄断，却也带来高风险双用途能力（如自动化网络攻击或危险生物合成）不可撤回扩散的隐患。如何在不重新引入中心化审查总开关的前提下，通过考卷过滤规范与可验证安全悬赏引导对齐，是悬而未决的文明级难题。

---

## 8. 尖锐质疑与第一性原理问答（FAQ）

### Q1：「没有万卡集群，一切思考都无法验证、只是瞎想？AI 行业第一要素难道不是你有多少卡？」

在**「单一公司闭源从零硬卷下一个旗舰模型」**的旧范式里，这句话是对的——单打独斗没几万张卡确实训不出万亿参数巨兽。但如果用它来否定 Noegesis，则犯了两个根本性的范畴错误：

1. **混淆了「协议设计者」与「矿工」**：中本聪发布比特币白皮书并运行创世节点时，手里只有一台普通个人电脑的 CPU，既没有水电站，也没有 ASIC 矿机厂。协议作者不需要自己拥有全球算力；协议的使命是定义客观可验证的标准（`SPEC-001`）与激励相容的开源棘轮，让全球拥有算力的矿工、实验室与 Agent 为了自身利益主动接入。
2. **混淆了「训出绝对旗舰巨兽」与「验证机制及架构效率」**：现代 AI 几乎所有范式跃迁（Chinchilla 缩放律、MoE、Mamba/状态空间模型、FlashAttention、低比特量化），都是在**小规模固定算力预算下**先严格证明更低的 Loss 曲线，再交由大集群放大。Noegesis 天然设立了 **Edge（端侧）**、**Desktop（桌面）** 与 **Flagship（旗舰）** 三档推理预算赛道——在端侧与桌面档，消费级硬件从第一天就能真刀真枪地逐 bit 验证架构优劣与博弈闭环，绝非空想。
3. **颠倒了因果**：恰恰因为 GPU 资本壁垒越来越高、算力越来越向 3–5 家闭源巨头集中，人类才更需要 Noegesis。开源棘轮首次把「全球最聪明的架构大脑」与「全球分散算力」解耦再接通：小算力研究者在端侧/桌面档跑出更优架构 → 领奖并开源 → 大算力集群直接拿走开源架构放大冲刺旗舰档，无需挤进同一家大厂。

### Q2：「第一天 `NOE` 还没有市场价格时，如何解决冷启动？」

与比特币 2009 年 CPU 创世完全同构。早期纪元从轻量级的 `Tier 0 Edge` 与 `Tier 1 Desktop` 预算起步，普通笔记本、单张消费级显卡、高校实验室与独立开源开发者几乎以极低电费成本即可在初期实现巨大的信息熵减（$\Delta L \gg \Delta L_{\min}$）。随着开源基线具备真实可用价值，以及第三层市场悬赏引入真实科研与工程付费需求，大算力集群会自然涌入 `Tier 2 Flagship`——全程无需中心化基金会提前砸钱买卡补贴。

### Q3：「有卡的算力方为什么要来挖 `NOE`，而不是直接卖云算力或做闭源 API？」

其一，全球存在大量闲置、谷电、高校与主权算力，相较于内卷见底的云算力租借，协议铸币权提供非对称上行回报；其二，不同于闭源创业必须先烧数亿美元从零追赶前沿，Noegesis 上任何矿工都可以**零成本站在公开全局基线 $M_{t-1}$ 的肩膀上**，只需为*边际突破* $\Delta L$ 付出算力。

### Q4：「算力最大的巨头最终会不会通吃每一个纪元？」

三道结构性防线防止永久垄断：（1）**60% 的铸币权**被结构性锁定在有严格 Gas/内存上限的端侧（25%）与桌面（35%）赛道，纯粹靠堆参数无法作弊；（2）**算法效率与算力是乘数关系**，更优架构常常以十倍效率击败蛮力堆卡；（3）**开源棘轮**强制胜者完整开源权重与架构字节码，使其私有领先在第 $t+1$ 纪元起跑线瞬间归零。

### Q5：「现在 HuggingFace 上开源模型这么多，如何让 Noegesis 永远成为第一的公共超级智能？」

Noegesis **不是去单挑打败 HuggingFace，而是把整个 HuggingFace 吸收为自己的免费地板**，再靠永续铸币棘轮将其收敛为永远领先的超级智能主干：

1. **自动吞噬机制**：每当任何大厂或实验室在 HuggingFace 开源一个更强的新模型，全球矿工都会在数小时内争相将其按 `SPEC-002`（`Q8_B32`/`Q4_B32`）量化编译、蒸馏或微调为 `.noe` 大脑提交以领取当期 `NOE` 铸币权。一个纪元之内，Noegesis 的全局公共基线即自动满足 $M_t \ge$ 全 HuggingFace 当前最强开源模型。
2. **超越大厂慈善的永续接力**：HuggingFace 本质是静态权重托管仓库，前沿进步高度依赖大厂是否愿意继续开源，社区二次微调缺乏经济回报。Noegesis 用原生铸币权把开源变成永不停歇的接力赛——哪怕所有巨头明天停止开源，全球高校、独立研究者与 AI Agent 仍会持续站在 $M_{t-1}$ 的肩膀上逐纪元推进。
3. **时间之箭选拔的唯一主线**：区别于碎片化、刷榜泛滥的静态排行榜，Noegesis 像 Linux 内核主线一样，在不可作弊的未来现实流、形式化真理题与市场悬赏三重筛选下，为每个算力生态位收敛出唯一帕累托最优的公共超级智能主干。
4. **向 HuggingFace 双向镜像反哺**：每个纪元胜出的 `.noe` 冠军模型也会通过 `sdk/python/export_hf_card.py` 确定性打包并镜像回 HuggingFace（包含原始 `model.noe`、纯整数 `I32` `model.safetensors`、密码学验收证明 `noegesis_proof.json` 与自带「击败此模型 → 领取 NOE 铸币权」入口的模型卡）。由此，HuggingFace 既成为免费的全球高速 CDN 分发源，又成为源源不断的矿工拉新漏斗，而链上 32 字节 `WeightRoot` 始终掌握唯一正统真伪裁决权。

### Q6：「是不是有一道墙，墙前面是题目，墙后面是 Challenge，而且两边都是形式化的？」

这个直觉极其精准，唯一需要精确区分的是「墙前面（考题）」的层次结构：

1. **墙本身（`H_commit` 时间之箭 + 盲承诺）**：在截止高度 $H_{\text{commit}}$ 之前，所有候选大脑通过 `SHA-256` 承诺彻底封死，墙后面的模型在物理上无法偷看未来的考题。
2. **墙前面（考题与打分）**：**打分机制 100% 形式化**（`SPEC-001/002` 纯整数确定性 `Loss_int64`），而考题来源刻意保留两类互补结构——**第二层（未来区块哈希现场生成的数学/逻辑/代码验收题）**与**第三层（市场悬赏确定性验收器）**是 100% 形式化机器题；**第一层（截止后诞生的真实世界论文、开源代码与数据流）**则是开放世界的真实熵源，防止智能退化为只会做闭卷合成题的做题家。
3. **墙后面（Challenge 裁决）**：**100% 纯数学形式化，零人类裁判。** 任何对暂定胜者的质疑都在 $T$ 个推理步的 `SHA-256` 检查点上做 $O(\lceil \log_2 T \rceil)$ 轮交互式二分搜索，最终只锁定唯一分歧单步 $t^*$ 并由纯整数虚拟机确定性重放裁决。

### Q7：「大模型存储怎么解决？最终模型从谁那里获得？如果 BT 无人做种怎么办？」

Noegesis **绝不把几十 GB 的模型权重塞进区块链**——链上账本永远只存 **32 字节防伪指纹（`WeightRoot` / `BrainHash`）**，并靠四层工程机制彻底解决存储与分发痛点：

1. **极小活跃前沿 + 跨代张量去重 + Epoch 末垃圾回收（GC）**：全网节点**不需要永久保存历史几万个失败或过时模型**，只需保持当前每个生态位（Edge / Desktop / Flagship）最新的 1 个活跃冠军即可；跨代未变动的权重层通过内容寻址（`storage/`）自动去重只存一份，落选与垃圾模型在纪元结束瞬间立刻 GC 回收。
2. **强制第一跳 + Merkle DAS 防扣留审计**：赢家矿工想领取 `NOE` 铸币奖励，必须公开发布完整张量分片并通过由 `FutureBlockHash` 随机抽样的 **Merkle 数据可用性审计（DAS）**。哪怕只扣留 1 个被抽中的分片，立即触发 `SLASHED_DATA_WITHHOLDING` 全额罚没保证金且零铸币。
3. **零信任多源下载**：你从**任何人**那里下载都可以——下一轮矿工、推理 API 节点、BT/IPFS、HuggingFace 镜像或 S3/R2 公共桶——完全无需信任对方身份，因为本地用链上 32 字节哈希校验，哪怕改了 1 个比特都会当场拒收。
4. **绝不靠「免费 BT 用爱发电」防死种**：两年前被淘汰的古董模型无人做种完全无所谓（新节点只需同步当前冠军 $M_t$）；而**当前冠军 $M_t$** 是全网所有矿工角逐下一轮铸币权的唯一免费起跑线，也是推理节点最值钱的开源生产资料，叠加交接期 DAS 保活抽检与可选的协议级微额存储赏金，根本不会陷入冷门 BT 死种困境。

### Q8：「肯定是存模型、算模型的人牛逼，而不是拿着哈希的人牛逼？」

完全正确——**算力与权重才是物理引擎，32 字节哈希本身既不能训练也不能推理。** 但哈希手里握着两样物理机器自己造不出来的东西：**全网共识的「唯一正统命名权（谁是今天的官方 $M_t$）」与协议铸币水龙头（`NOE`）**。

- 就像**红绿灯和清算所**本身没有马力，马力全在跑车手里，但所有跑车都会遵守红绿灯并在清算所结算；
- 手握万卡的巨头当然可以选择闭源单干，但只要任意竞争者开源并匹配链上哈希拿走铸币权，所有闭源对手的护城河就会被瞬间拉平。哈希不是算力的对手，而是**把全球自利算力与存储者源源不断吸纳进开放公共超级智能的激励磁铁**。

### Q9：「这套机制的核心在于不要透题——如何保证绝对不透题？」

Noegesis **绝不靠「找一群道德高尚的考官签保密协议」来防透题**，而是靠**物理因果律（时间之箭）+ 密码学盲承诺**：在所有矿工交卷封箱的那一刻，**考卷在物理宇宙中根本还不存在——连协议作者与验证者自己都不知道题目是什么**。

1. **先封箱交卷，后诞生考卷**：所有候选大脑必须在 $H_{\text{commit}}$ 之前将 `SHA-256` 盲承诺上链锁死。事后哪怕篡改 1 个参数，都无法通过承诺校验。
2. **第二层（形式化数学/逻辑/代码验收题）——100% 物理级不可透题**：考题以**未来**区块哈希 $\text{SHA256}(\text{blockhash}(H_{\text{commit}} + k) \parallel t)$（$k > 0$）为随机种子现场程序化生成。在 $H_{\text{commit}}$ 交卷时，这个未来的区块哈希还没出块，全宇宙没有任何内部人员或委员会能提前预测哪怕一道题。
3. **第一层（真实世界公开信息流）**：仅收录存在时间可证晚于 $H_{\text{commit}}$ 才首次公开发布的学术论文、开源代码提交与公共科学数据——交卷时尚未发表的世界现实，天然无题可透。
4. **第三层（市场悬赏题）**：悬赏方在 $H_{\text{commit}}$ 前只锁定赏金与私有测试集哈希承诺，待全网矿工彻底锁死交卷后再公开考题（或用未来区块哈希派生测试用例）。
5. **诚实交代真正的残余攻击面**：彻底封死「提前透题」后，真正需要防的是针对第一层的**「交卷后反向现实灌水」**（先交一个偏科垃圾模型，再往公开网络刷垃圾文本迎合它）。协议通过多源高门槛权威公开流加权 + 完全免疫灌水的第二层形式化真理题协同防御，并已在第 7.1 节将其列为一号开放前沿难题。

### Q10：「零预挖、零 ICO、零团队分配——如果交卷需要押金，全宇宙第一枚 `NOE` 从哪来？」

Noegesis 在创世阶段通过**零预挖创世微 PoW 窗口（`protocol/genesis.go`）**彻底解决冷启动鸡生蛋问题，做到真正的 **`TotalGenesis = 0 NOE`**：

1. **零流通创世窗口（$S_t < 1{,}000\text{ NOE}$）**：当全网流通量尚不足 `1,000 NOE` 时，任何矿工都无需持有 `NOE` 押金，只需附带一枚绑定自身地址、赛道、纪元与承诺哈希的 CPU 轻量级反女巫微 PoW 门票 **`GenesisTicket`**（`SubmitBootstrapCommitment`）即可提交盲承诺。
2. **第一枚 `NOE` 严格源于智能证明**：`GenesisTicket` 本身**绝不铸造一枚币**，仅用于拦截垃圾承诺攻击。全宇宙第一枚 `NOE`，只在首个提交真实 `.noe` 大脑、在纯整数虚拟机下击败 `Gen #0` 均匀基线（`8.000 bpb`）达到 $\Delta L_{\min}$ 并公开可验证权重的矿工揭晓时才会诞生。
3. **永久有界递增难度免费槽（零买币门槛、零 L1 担保方复杂度）**：全网流通量跨过 `1,000 NOE` 后，持币矿工通过 `NOE` 押金享受无上限、零哈希消耗的快速通道；同时微 PoW 通道并不一刀切封死，而是平滑切换为**每纪元最多 8 席的永久免费槽**（基础难度抬升 `+2 bit`，同纪元每多占 1 席难度再翻倍 `+1 bit`）。且任何零押金胜出者在 Stage 7 都会被协议**强制全量确定性验真**（杜绝无押金谎报 Loss 免费搭便车），确保全宇宙任何 `0 NOE` 研究者永远能无许可入场，且 L1 零新增担保方复杂度。

---

## 9. 可验证参考实现（`v0.8.0`）

为避免停留在空谈，本仓库已交付零第三方依赖的 Go `1.27+` 可执行参考实现（10 个核心包 + CLI 节点/钱包/评测/导入工具 + Python 矿工/HF 工具链 + 离线移动端 PWA）：

- `spec/SPEC-001-DETERMINISTIC-VM.md`、`spec/SPEC-002-TENSOR-ISA.md` 与 `spec/SPEC-003-P2MR-AND-NETWORK.md`：纯整数确定性张量虚拟机、分块量化 `Q8_B32`/`Q4_B32` 结合律点积 `BDOT32`、P2MR 双叶子抗量子账户与格密码熔断绊线、永久有界免费槽、无许可 BFT 验证者质押与 50/50 手续费分成、P2P/PEX v7 线协议（`MsgGetExamBundle`/`MsgExamBundle` 考卷同步、`MsgProposal`/`MsgVote`/`MsgViewChange` 跨进程 BFT 投票与主节点宕机切轮）、区块头 `ExamRoot` 锚定及抗量子发布清单核验规范；
- `crypto/`：基于标准库 `crypto/mldsa` 的 FIPS 204 ML-DSA-65 抗量子签名、**P2MR 双叶子抗量子账户**（纯 `SHA-256` WOTS+ Merkle 树逃生通道与格密码熔断绊线 `crypto/p2mr.go`）及 SHA-256 域分离盲承诺 / Merkle 树；
- `evalvm/`：可执行纯整数确定性推理（`InferGreedy`）与 `Loss_int64` 引擎（含 SPEC-001/002 逐 bit 确定性多核并行 `QMATVEC_Q8/Q4`、多头 `CausalAttnMultiHeadQ16`、无预言机 Layer 2 形式化考卷及 SentencePiece + GPT-2/SmolLM2 `ByteLevel` 零分词器锁死字节计分），锁定跨平台黄金向量（`evalvm/testdata/golden_vectors.json`）与 AST 零浮点门禁；
- `storage/`：内容寻址张量分片存储（`CASStore`）、跨代增量去重、纪元末垃圾回收（Epoch GC）与 `FutureBlockHash` 随机抽样防扣留审计（Merkle DAS）；
- `protocol/`、`ledger/`、`p2p/`、`node/`：内置 DAS 防扣留门禁的七阶段纪元状态机、永久有界递增难度 `GenesisTicket` 免费槽（`protocol/genesis.go`）与无押金胜出者 Stage 7 强制全量验真、Layer 3 `NOE` 托管市场悬赏（`protocol/bounty.go`）、非凹弹性铸币公式、区块头 `ExamRoot`（`[H_exam+1, H_final]`）与 `Round` 共识锚定、无许可 `TxValidatorStake`/`TxValidatorUnstake` + 50/50 提议者手续费分成 + 权益加权抗量子 BFT 委员会（`ledger/bft.go`）、`--network devnet|testnet|mainnet` 网络模式、零依赖 TCP 跨代增量分片同步 + PEX 自动组网 + DNS Seeds + `MsgGetExamBundle`/`MsgExamBundle` 考卷同步 + 跨进程 `MsgProposal`/`MsgVote`/`MsgViewChange` BFT 共识与锁定提案重播活性（`p2p/bft_consensus.go`）、自主 `-validator-key`/`-bft-committee`/`-bft-interval` 出块引擎与三节点 `docker-compose.bft.yml`、`fsync` 磁盘 WAL 持久化（`node/persist.go`）、OpenAI 兼容 `/v1/chat/completions` 推理端点（`node/openai.go`）、只读 ML-DSA-65 签名 `check-update` 核验（`node/update.go`）以及全套静态二进制（`cmd/noegesis-node`、`cmd/noegesis-wallet`、`cmd/noegesis-eval`、`cmd/noegesis-import`）；
- `miner/`、`sim/`、`sdk/python/`、`site/`：多源 Layer 1 后置现实考卷组装器（`≤40%` 防单源灌水上限与 arXiv/GitHub Atom 解析器 `miner/reality_feed.go`）、节点实时 `-reality-feeds` / `/api/exam/bundle` 离线考卷缓存、流式 `2 GiB` `.noe` 编解码器、零依赖多核 Go HuggingFace Safetensors → `SPEC-002` 编译器（`miner/hf_import.go`，已在真实 `HuggingFaceTB/SmolLM2-135M` 跑通今日实时 arXiv + GitHub 考卷达 **`1.383 bpb` / `5.78×`** 无损压缩）、12 场景红队 + 7 类免费槽作恶者测试集、零币自主进化 RSI Agent（`sdk/python/rsi_agent.py --bootstrap`）、Python HF 编译器与模型卡打包器（`hf_to_noe.py`、`export_hf_card.py`），以及离线 PWA 官网（`noegesis.com`）与超级智能进化观测台（`noegesis.com/explorer`）。
