# Glossary — Brand Terms ↔ Standard Terms

Brand terms may appear only in user-facing narrative (website, explorer UI, whitepaper
introduction). Normative spec text and Go code use standard terms. See `AGENTS.md` §6.

Every brand term must have **exactly one row** here with a **strict 1:1 mapping** to a
single standard term. Add the row **before** using a new brand term anywhere.

## Brand terms (user-facing narrative only)

| Brand term | 中文 | Standard term (use in specs and code) | Notes |
|---|---|---|---|
| Neuron | 神经元 | full node | Syncs the ledger, stores and verifies `.noe` brains, serves inference and telemetry |
| Cortex | 皮层神经元 | BFT validator (staked) | Proposes blocks and signs quorum certificates; slashable for equivocation |
| Evolver | 进化者 | miner | Trains off-chain, commits and reveals brains, mints on breakthrough |
| Synapse Pulse | 突触脉冲 | telemetry API (SSE stream) | Read-only `/synapse/pulse` & `/synapse/stream` endpoints. **Frozen-API exemption** (`AGENTS.md §1, §6`): existing `Synapse*` identifiers in `node/synapse.go` are grandfathered while SSE is frozen; no new `Synapse*` identifiers may be added |
| Superintelligence | 开源超级智能 | evolving open-source baseline model lineage | Narrative long-term aspiration ONLY (website & whitepaper intro; never use in CLI flags, logs, or Go code). Phase 0 `v0.9` prototypes run small deterministic Edge/Desktop byte-level models (64–512 KiB), not AGI |
| Superintelligence Observatory | 进化观测台 | web explorer | Narrative UI name for `noegesis.com/explorer.html` (read-only public web dashboard) |
| Arrow of Time | 时间之箭 | post-cutoff causal exam window | Narrative name in `README.md` and `WHITEPAPER.md` for committing model hashes at `H_commit` before the exam is derived at `H_exam` (`SPEC-004`) |
| Studio | 本地工作室（已弃用） | local node dashboard | Deprecated legacy UI label; replaced in `node/dashboard.go` (`40eb05c`) and `site/explorer.js` with `Local Node Dashboard` / `本地节点仪表盘` |

## Protocol-native concepts (not brand terms)

These name mechanisms that have no prior standard term, so they are used in specs and
code as-is.

| Term | 中文 | Definition | Spec / Code Ref |
|---|---|---|---|
| Brain (`.noe`) | 大脑（模型文件） | Architecture bytecode (`Program`) plus quantized weight tensors (`Weights`); the unit committed, evaluated, and ratcheted | `SPEC-001 §3`, `evalvm/brain.go` |
| Exam | 考卷 | Per-epoch post-cutoff evaluation byte stream (Layer 1 real-world documents + Layer 2 seeded formal items) | `SPEC-004 §5–§6`, `evalvm/vm.go` |
| ExamRoot | 考卷根 | Canonical 32-byte Merkle commitment to the epoch's derived exam anchored in `BlockHeader.ExamRoot` | `SPEC-004 §5`, `ledger/block.go` |
| Ratchet | 棘轮 | Irreversible replacement of the incumbent baseline `M_{t-1}` by a verified strictly better winning brain `M_t` | `WHITEPAPER.md §3`, `protocol/epoch.go` |
| Baseline | 基线模型 | Current open-source champion brain of a tier, re-scored on every epoch's new exam as the reference loss `L_base` | `SPEC-005 §1–§2`, `protocol/epoch.go` |
| Tier | 档位 | Canonical compute resource envelope (`Edge`, `Desktop`, `Flagship`) with its own baseline, memory/gas caps, and reward share. **Deprecated synonym**: `niche` (retained only in existing Go symbol `NichePolicy`; new code and docs must use `Tier`) | `SPEC-001 §4`, `SPEC-002 §5`, `evalvm/brain.go` |
| Epoch | 纪元 | One complete block-height-driven cycle: Commit → Future Exam → Reveal → Canary → Eval/Challenge → Ratchet & Mint | `SPEC-003 §3.5`, `ledger/block.go` |
| Proof of Intelligence (PoI) | 智能证明 | Consensus issuance mechanism that mints `NOE` strictly for deterministic, verifiable cross-entropy reduction on post-cutoff exams | `WHITEPAPER.md §1–§4`, `SPEC-004`, `SPEC-005` |
| bpb (bits per byte) | 每字节比特数 | Compression loss metric (`nats_per_byte / ln(2)`); lower is better (`8.000 bpb` = uniform distribution over 256 bytes) | `SPEC-001 §5`, `SPEC-002 §4` |
| Genesis | 创世 | Block `#0` (`Height = 0`) committing initial baseline, mandatory non-empty bootstrap validator committee (`V_0`, proposing Block `#1+` via CometBFT `ProposerPriority` + `>2/3` QC), and `PolicyHash` into `GenesisHash`; on zero-premine networks, external validators bootstrap from `0 NOE` via free-entry mining rewards into `TxValidatorStake` | `SPEC-003 §3.8`, `node/genesis_ceremony.go`, `ledger/chain.go` |
| Gas | 计算步费（Gas） | Deterministic integer compute budget per token step statically validated by `Brain.Validate(TierLimits)` | `SPEC-001 §4`, `SPEC-002 §5` |
| Layer 1 / Layer 2 / Layer 3 | 第一/二/三层机制 | Three evaluation tracks: Layer 1 post-cutoff text corpus (`SPEC-004`), Layer 2 seeded formal verifiable items (`SPEC-004 §6`), Layer 3 user-funded market bounties (`protocol/bounty.go`, design-only on-chain) | `WHITEPAPER.md §4`, `SPEC-004` |
| Lineage | 进化谱系 | Ordered historical chain of ratcheted winning brains from Generation `0` (Genesis) to the current champion | `WHITEPAPER.md §3`, `node/node.go` |
| Canary | 金丝雀子卷 | Small deterministic prefix slice of the epoch exam re-evaluated during Reveal to reject and slash obvious falsification/spam early | `WHITEPAPER.md §3`, `protocol/epoch.go` |
| Breakthrough | 突破 | Verified loss improvement passing both the minimum log-relative gain (`r >= r_min`) and the `Z=3` paired batch-means significance gate | `SPEC-005 §2–§3`, `protocol/monetary.go` |
| Generation | 代（代数） | Monotonic integer index of each ratcheted global baseline brain (`Gen 0` = Genesis baseline, `Gen 1+` = subsequent winners) | `WHITEPAPER.md §3`, `node/node.go` |
| WeightRoot (`WeightRootV2`) | 权重根 | Canonical Merkle root over a brain's quantized weight tensors (`WeightRootV2` adds 4 KiB chunk-level row openings for optimistic verification) | `SPEC-001 §3`, `SPEC-006 §6.1` |
| TraceRoot | 执行轨迹根 | Merkle root over per-step VM state checkpoints emitted during `Evaluate`, used to anchor fraud challenges | `SPEC-001 §5`, `SPEC-006 §4` |
| ArchHash | 架构哈希 | Domain-separated SHA-256 hash of a brain's canonical `Program` bytecode | `SPEC-001 §3`, `evalvm/brain.go` |
| Bootstrap / Free Slot | 冷启动 / 免费槽位 | Zero-NOE-bond commitment slot (`TxBootstrapCommit`) gated by adaptive micro-PoW (`MaxFreeEntrySlotsPerEpoch = 8`) allowing 0-NOE entry | `SPEC-005 §4`, `protocol/genesis.go` |
| P2MR (Pay-to-Merkle-Root) | 默克尔根支付账户 | Multi-leaf post-quantum account committing ML-DSA-65 and pure SHA-256 WOTS+ fallback leaves behind a single Merkle root (currently wallet/crypto layer only) | `SPEC-003 §1–§2`, `crypto/p2mr.go` |
| WOTS+ | Winternitz 一次性签名 | Pure SHA-256 stateful hash-based one-time signature scheme serving as the lattice-independent emergency leaf in P2MR accounts | `SPEC-003 §2`, `crypto/p2mr.go` |
| NOE / noets | NOE / 最小单位 noets | Native protocol currency capped at `21,000,000 NOE`; `1 NOE = 10^8 noets` (all consensus accounting uses exact integer `noets`) | `SPEC-005 §1–§2`, `protocol/monetary.go` |
