# Glossary — Brand Terms ↔ Standard Terms

Brand terms may appear only in user-facing narrative (website, explorer UI, whitepaper
introduction). Normative spec text and code use the standard term. See `AGENTS.md` §6.

Every brand term must have exactly one row here. Add the row **before** using a new
brand term anywhere.

| Brand term | 中文 | Standard term (use in specs and code) | Notes |
|---|---|---|---|
| Neuron | 神经元 | full node | Syncs the ledger, stores and verifies `.noe` brains, serves inference and telemetry |
| Cortex | 皮层神经元 | BFT validator (staked) | Proposes blocks and signs quorum certificates; slashable for equivocation |
| Evolver | 进化者 | miner | Trains off-chain, commits and reveals brains, mints on breakthrough |
| Synapse Pulse | 突触脉冲 | telemetry API (SSE stream) | `GET /synapse/pulse`, `GET /synapse/stream` — read-only |
| Superintelligence / Superintelligence Observatory | 开源超级智能 / 进化观测台 | evolving baseline model lineage / web explorer | User-facing narrative aspiration ONLY (website & whitepaper intro; never use in CLI flags, logs, or Go code). Phase 0 `v0.9` prototypes run small deterministic Edge/Desktop byte-level models (64–512 KiB), not AGI |

## Protocol-native concepts (not brand terms)

These name mechanisms that have no prior standard term, so they are used in specs and
code as-is.

| Term | Meaning |
|---|---|
| Brain (`.noe`) | Architecture program plus quantized weights; the unit that is committed, evaluated and ratcheted |
| Exam | The per-epoch evaluation byte stream (Layer 1 documents and Layer 2 items) |
| ExamRoot | Merkle commitment to the derived exam (SPEC-004 §5) |
| Ratchet | Replacement of the baseline `M_{t-1}` by a verified better brain `M_t` |
| Baseline | The current champion brain of a tier, re-scored on every epoch's exam |
| Tier / niche | A compute envelope (Edge, Desktop, Flagship) with its own baseline and reward weight |
| Epoch | One full commit → exam → reveal → challenge → mint cycle |
