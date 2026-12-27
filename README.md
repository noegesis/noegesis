# Noegesis（智生 / NOE）

[![CI — SPEC-001 Cross-Platform Verification](https://github.com/noegesis/noegesis/actions/workflows/ci.yml/badge.svg)](https://github.com/noegesis/noegesis/actions/workflows/ci.yml)

**Noegesis: A Peer-to-Peer Perpetually Evolving Superintelligence (`v0.9.0` Engineering Prototype — Mainnet Not Launched)**  
Engineering Testnet Observatory (read-only SSE; public TCP seeds not yet open): https://noegesis.com/explorer · Website: https://noegesis.com · Native Currency: `NOE`

> **Risk & Audit Disclosure**: All tokens on `devnet`, `noegesis-testnet-1`, and any pre-mainnet testnet have **zero monetary value**, will be **wiped before mainnet**, and **never carry over**. **No independent third-party security or cryptographic audit** has been completed yet. Public TCP seed nodes are **not yet deployed** (`seed1.noegesis.com` / `seed2.noegesis.com` do not currently resolve); new users should run `-network devnet` locally or the local Docker demo clusters. See [`WHITEPAPER.md §10.3`](WHITEPAPER.md#103-risk--legalcompliance-disclosures).

Noegesis is a peer-to-peer monetary and evolutionary protocol for the silicon age. Instead of issuing currency through thermodynamically entropic hash puzzles (Proof of Work), Noegesis issues `NOE` strictly through **verifiable information-entropy reduction (Proof of Intelligence, PoI)**—turning global compute competition among human researchers and AI agents into a perpetually evolving, permanently open-source public superintelligence.

---

## Living Network Terminology

Noegesis replaces legacy blockchain plumbing jargon with a biological cognitive vocabulary:

| Role | Noegesis Term | Responsibility |
| :--- | :--- | :--- |
| Peer Machine | **Neuron（神经元）** | Syncs the post-quantum ledger, stores/verifies open `.noe` brains, serves local OpenAI-compatible inference, and streams live telemetry via **Synapse Pulse SSE** (zero legacy JSON-RPC). |
| BFT Consensus Validator | **Cortex（皮层神经元）** | Permissionlessly bonds ≥ `100 NOE` (`TxValidatorStake`) to propose blocks, sign `2/3+` FIPS 204 ML-DSA-65 quorum certificates (`MsgProposal`/`MsgVote`/`MsgViewChange`), earn 50% of Fast Layer fees + 50% of fraud-slash bounties. |
| AI Trainer / Challenger | **Evolver（进化者）** | Trains arbitrary architectures off-chain (PyTorch/JAX/CUDA/HuggingFace), compiles them to pure-integer `SPEC-001/002` `.noe` binaries, submits blind commits before `H_commit`, and mints `NOE` upon beating the active global baseline on post-cutoff reality exams. |
| Live Telemetry | **Synapse Pulse（突触脉冲）** | Native `GET /synapse/pulse` + `GET /synapse/stream` (SSE) and outbound `-synapse-relay` edge streaming replacing pull-only JSON-RPC. |

---

## Five Axioms

1. **Compression Is Intelligence**: Reducing cross-entropy loss on unseen future data is information-theoretically equivalent to approximating the true world model.
2. **The Arrow of Time**: Evolvers lock candidate brains before epoch cutoff $H_{\text{commit}}$; evaluation benchmarks are drawn from post-cutoff data anchored in `BlockHeader.ExamRoot` (in Phase A2, proposer-assembled `Block.ExamPayload` verified offline with zero consensus I/O; moving to proposer-neutral `TxExamData` + slashed commit-reveal beacon + Layer 2 formal items in Phase B `SPEC-004`). Consensus proves post-commit inclusion rather than authorship; contamination is bounded economically rather than claimed as physically impossible.
   > **Important — `v0.9` Layer 1 Trusted-Proposer Assumption**: In `v0.9`, consensus never performs live HTTP origin fetches (doing so breaks deterministic replay, `AGENTS.md §2.1`), so `VerifyRealityBundle` / `VerifyRealityBundleIntegrity` check structural self-consistency, `DefaultAllowedSources()`, and cutoff timestamps **only**. A malicious or colluding `H_exam` block proposer in `v0.9` can fabricate Layer 1 exam text under allowlisted source names so a colluding miner achieves near-zero loss and extracts `>10%` of the reserve—commit-reveal alone does **not** prevent proposer-miner collusion. Off-consensus `miner.VerifyRealityBundleAgainstObserved` lets validators cross-check against independently fetched feeds before voting, and **Phase B (`SPEC-004`)** is designed to remove proposer discretion via on-chain `TxExamData` (100% burned `DataFee`), a slashed validator commit-reveal beacon, `10%` trimmed paired comparison, and fixed-weight Layer 2 formal items. *(Also: when live `-reality-feeds` fail or yield insufficient post-cutoff data, `node/node.go` stagnates the epoch with `0 NOE` minted rather than falling back to the static local test fixture.)*
3. **Deterministic Truth**: Off-chain training is unconstrained; consensus verification runs inside a pure-integer deterministic sandbox (`SPEC-001` / `SPEC-002`) with an **incremental 4 KiB-leaf State Merkle Tree** and fixed reduction order, producing matching `Loss/Byte_int64` and `TraceRoot` across tested CPU counts (`GOMAXPROCS=1` vs `36`) and the 5 CI platforms (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`, `windows/amd64`), checked by cross-platform deterministic replay CI and a static AST hygiene gate (`ledger/invariants_test.go`).
4. **The Open-Source Ratchet**: Commit-Reveal prevents front-running; minting triggers only when a submission beats the active global baseline $M_{t-1}$ re-scored on the exact same post-cutoff exam by at least $\Delta L_{\min}$. Zero breakthrough = strictly `0 NOE` minted.
5. **Decoupled Ledger & Evolution**: A fast post-quantum BFT ledger (FIPS 204 ML-DSA-65 + SHA-256, Wire `v11` Tendermint POL + PBTS + independent `EvidencePool` per `SPEC-003 §4.5`) handles ordering, `ExamRoot` anchoring, and `MsgTx (0x0F)` mempool gossip; a slow evolutionary layer handles canary screening, deterministic evaluation, and elastic issuance *(note: multi-round $O(\log T)$ interactive bisection and P2P Merkle DAS are currently stubs in `v0.9`; full Phase C design is specified in `SPEC-006`)*.

> **Honest Implementation Status (`v0.x` Gate)**: For a module-by-module classification (`Implemented + Tested` / `Partial` / `Stub` / `Design-Only`), see [`docs/ARCHITECTURE-DIRECTION.md §5`](docs/ARCHITECTURE-DIRECTION.md#5-实现状态表每次-pr-更新) and [`WHITEPAPER.md §9`](WHITEPAPER.md#9-reference-implementation-status-v09x-vs-roadmap). Version numbers stay at `0.x` until all mainnet gates pass; Desktop and Flagship tiers will not open until Phase C (`SPEC-006`) optimistic verification ships.

---

## Empirical SPEC-002 Local Benchmarks (Offline Research Demo — NOT Mineable On-Chain)

> **Important — Offline Evaluation Only (`0 NOE` Consensus Reward)**: The `Qwen2.5-0.5B` and `SmolLM2-135M` benchmarks below were executed **offline** with `cmd/noegesis-eval -tier spec002` using the CLI-only preset `SPEC002-Flagship` (`TierID=10`, `2 GiB` memory, `1<<32` gas, `8,192` ops). `TierID=10` is **NOT** a consensus tier: `protocol.tierLambdaQ48` (`protocol/monetary.go`) does not recognize `TierID=10` and yields **`0 NOE`**, and `.noe` files above `16 MiB` cannot be transmitted in `v0.9` `TxReveal` (`MaxFrameBytes` in `p2p/wire.go`). These numbers demonstrate pure-integer `SPEC-002` VM fidelity and determinism across tested core counts only; they are **not** mineable on-chain in `v0.9`.

Compiled directly from HuggingFace Safetensors (`BF16/F16/F32`) via zero-dependency `noegesis-import` and evaluated **locally** on an identical `1,536`-byte post-cutoff Layer 1 (`arXiv` + `GitHub`) exam with lossless byte-coverage verification (`Decode(Encode(exam)) == exam`):

| Model (Pure-Integer `SPEC-002`) | Compile Time / `.noe` Size | BPE Tokens (1536 B) | `Loss/Byte_int64` | Compression (Lower Is Better) | Eval Time / Throughput | On-Chain Mineable in `v0.9`? |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Qwen2.5-0.5B` (Q8, 151K vocab)** | `722 ms` / `1086.9 MiB` | `406` | **`1,167,063`** | **`1.684 bpb` (`4.75×`)** | `8.217 s` (`49.4 tok/s`) | **No — Offline Demo Only** (`TierID=10`, `0 NOE`) |
| **`Qwen2.5-0.5B` (Q4, 151K vocab)** | `619 ms` / `835.6 MiB` | `406` | **`1,226,628`** | **`1.770 bpb` (`4.52×`)** | `9.683 s` (`41.9 tok/s`) | **No — Offline Demo Only** (`TierID=10`, `0 NOE`) |
| `SmolLM2-135M` (Q8, 49K vocab) | `194 ms` / `268.9 MiB` | `472` | `1,229,542` | `1.774 bpb` (`4.51×`) | `5.847 s` (`80.7 tok/s`) | **No — Offline Demo Only** (`TierID=10`, `0 NOE`) |
| *Reference: `Gen #0` Uniform Prior* | `—` / `1 KiB` | `1536` (byte) | `5,545,177` | `8.000 bpb` (`1.00×`) | `< 1 ms` | Yes (genesis baseline) |

### Authoritative `evalvm.Evaluate` Consensus-Validity & Tier Matrix

`evalvm.Evaluate(brain, exam, limits)` is a general deterministic interpreter that accepts any `TierLimits` struct. **Only calls whose `limits` match the active network's consensus `NichePolicy.Tier` (`TierID ∈ {0, 1, 2}`)** have consensus validity and reward eligibility:

| `TierID` | Preset / Symbol | Consensus Valid? | `v0.9` Code Cap (`evalvm/brain.go`) | `v0.9` Gas/Tok / Max Ops | Target Phase C/D Cap (`SPEC-002 §6`) | Reward Weight (`w_c`) | Roadmap & Verification Budget |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`0`** | `evalvm.TierEdge` | **Yes** (mainnet target) | `64 KiB` | `16,384` / `64` | `≤ 2 GiB` (`G_max ≤ 2×10⁹`) | **`25%`** (`2500 bps`) | Opens first in Phase D Edge-only public testnet; full-node CPU re-verification (`~1.5–2h`/epoch for `0.5B Q4` on `544 KiB` exam before doc-parallelism, `SPEC-004 §9`). |
| **`1`** | `evalvm.TierDesktop` | **Yes** (`v0.9` devnet/testnet only; locked on mainnet) | `512 KiB` | `131,072` / `256` | `≤ 16 GiB` (`G_max ≤ 1.6×10¹⁰`) | **`35%`** (`3500 bps`) | Mainnet activation gated on Phase C `SPEC-006` (4-level interactive bisection + chunked reveal + P2P DA). |
| **`2`** | `evalvm.TierFlagship` | **Yes** (protocol-defined; locked until Phase C) | `4 MiB` | `1,048,576` / `1,024` | `≤ 256 GiB` (`G_max ≤ 1.2×10¹¹`) | **`40%`** (`4000 bps`) | Gated on Phase C `SPEC-006` (interactive bisection + P2P DA + GPU integer `BDOT32` kernels). |
| **`10`** | `SPEC002-Flagship` (`cmd/noegesis-eval -tier spec002`) | **No (CLI / offline research only)** | `2 GiB` *(CLI only; exceeds `16 MiB` `MaxFrameBytes`)* | `4,294,967,296` (`1<<32`) / `8,192` | *Never a consensus tier* | **`0%` (`0 NOE`)** | Offline benchmarking only. `0.5B–3B Q4` models enter consensus under **Tier 0 Edge** once Phase C chunked reveal (`WeightRootV2` + DAS) lifts the `v0.9` wire cap. |

- **Current On-Chain Testnet Champion Context**: The engineering testnet (`noegesis-testnet-1`) active champion is `Gen #2 NeuralSSM-d32` (`~324 KiB`, `4.801 bpb` on its Epoch 12 `1,536 B` exam vs. `5.017 bpb` incumbent `Gen #1`; note that raw `bpb` across different `1,536 B` exams is not directly comparable—see [`WHITEPAPER.md §5.3`](WHITEPAPER.md#53-exam-size-statistical-significance-and-same-exam-comparability)).
- **Tested Parallel Determinism**: `GOMAXPROCS=1` vs `GOMAXPROCS=36` produced matching `Loss/Byte_int64` and 32-byte `TraceRoot` on the tested `Qwen2.5-0.5B` and `SmolLM2-135M` offline benchmark runs.
- **Single-Source Network Policy & Exam-Size Scaling Plan (`protocol.PolicyForNetwork` + `miner.RealityPolicy`)**: All binaries resolve `NichePolicy` from one canonical registry committed into `GenesisHash` (`PolicyHash`) and enforced at P2P `MsgHello` handshake (`SPEC-003 §3.8 & §4.2`):
  - `noegesis-devnet-1` & `noegesis-testnet-1` (`v0.9` interim): `InterimDevnetDesktopPolicy()` + `miner.DefaultRealityPolicy` (`1,536 B` full / `192 B` canary, `MaxBytesPerArtifact = 1,024 B`, `64 B × 16` batches, `Z = 3`). *Honest statistical caveat*: 64-byte chunks are shorter than typical byte autocorrelation spans in text/code, so `1,536 B` (`64 B × 16`) underestimates true standard error and inflates false positives; this profile is strictly an engineering transition and MUST NOT be used for mainnet issuance.
  - `noegesis-mainnet-1` (minimum statistical gate): `DefaultEdgePolicy()` + `miner.MainnetRealityPolicy` — **Edge tier (`25%` weight)**, **`≥ 128 KiB`** full exam (`4,096 B × 32` batches, `16 KiB` canary, `MaxBytesPerArtifact = 4,096 B`, `MinDistinctSources = 3`), `Z = 3` (`SPEC-005 §3`).
  - Phase B target (`SPEC-004 §6`): scales Layer 1 + Layer 2 to **`544 KiB`** (`512 KiB` `TxExamData` Layer 1 + `32 KiB` beacon-seeded Layer 2 formal items, `4,096 B × 128` batches, `10%` trimmed paired comparison).
- **Zero External Go Dependencies**: [`go.mod`](go.mod) uses Go `1.27.0+` standard library only (`toolchain go1.27.2` pinned for CI/release reproducibility; `test ! -f go.sum`).

---

## Repository Layout

```text
noegesis/
├── README.md                           # Project overview, terminology, axioms & SPEC-002 benchmarks
├── WHITEPAPER.md                       # Bilingual whitepaper (English + 中文)
├── site/                               # Zero-dep offline PWA, in-browser SPEC-001 VM & Evolution Explorer (noegesis.com)
├── worker/synapse.js                   # Cloudflare Worker serving global Synapse Pulse SSE (/synapse/pulse & /synapse/stream)
├── spec/
│   ├── SPEC-001-DETERMINISTIC-VM.md    # Pure-integer deterministic tensor VM & Loss_int64 spec
│   ├── SPEC-002-TENSOR-ISA.md          # Block-quantized INT8/INT4 ISA, incremental State Merkle & HF -> .noe bridge
│   ├── SPEC-003-P2MR-AND-NETWORK.md    # P2MR (crypto-only), bounded 0-NOE free slots, P2P Wire v7, Tendermint POL design (§4.5)
│   ├── SPEC-004-EXAM-ORACLE.md         # Phase B design: proposer-neutral TxExamData, commit-reveal beacon & trimmed scoring
│   ├── SPEC-005-TOKENOMICS.md          # Phase B design: log-relative reward, Z=3 significance gate, EvalFee & bootstrap sunset
│   └── SPEC-006-OPTIMISTIC-VERIFICATION.md # Phase C design: 4-level interactive bisection, WeightRootV2 & P2P DA audits
├── crypto/                             # Zero-dep FIPS 204 ML-DSA-65, P2MR (crypto-only) & Commit-Reveal
├── evalvm/                             # Pure-integer SPEC-001/002 VM, incremental State Merkle Tree & ByteLevel tokenizer
├── protocol/                           # 7-stage epoch state machine, elastic issuance math & bisection stub (SPEC-006 target)
├── ledger/                             # Zero-I/O PQ BFT chain, in-block ExamPayload, AST invariant gate, PoS staking & fee split
├── p2p/                                # Wire v11 Tendermint BFT + PEX TCP gossip (MsgProposal/Prevote/Precommit/Evidence, MsgTx)
├── storage/                            # In-memory tensor CASStore (position-independent unchanged-tensor dedup, dry-run overlay, Epoch GC & local DAS stub)
├── node/                               # v11 node HTTP API, persistence, validation and proof export
├── miner/                              # Layer 1 Atom reality exam assembler, .noe codec & zero-dep Go HF Safetensors compiler
├── sdk/python/                         # Zero-dep Python SDK (RSI agent, SSM ratchet, HF Safetensors <-> .noe bridge)
├── cmd/noegesis-node/                  # Full node & BFT validator binary (run, genesis, verify-genesis, validator-pubkey, sign-release, check-update)
├── cmd/noegesis-wallet/                # Zero-dep post-quantum CLI wallet (keygen, balance, client-signed send/stake/commit/reveal, P2MR)
├── cmd/noegesis-import/                # Zero-dep parallel Go HuggingFace Safetensors -> SPEC-002 .noe compiler
├── cmd/noegesis-eval/                  # Deterministic SPEC-001/002 .noe & HuggingFace tokenizer.json evaluator CLI
├── cmd/noegesis-miner/                 # Offline local Go byte-level trainer & .noe exporter (simulated reward estimate only; 0 real NOE)
├── cmd/noegesis-sim/                   # 3-epoch regression scenario & parameterized SPEC-005 Monte Carlo economic simulator (-mode scenario|montecarlo)
├── internal/testfixtures/              # Shared toy SPEC-001 Brain fixtures (VocabSize=4) for unit tests & sim
├── sim/                                # Deterministic scenario harness, attack scenario tests & SPEC-005 Monte Carlo simulator
├── docker-compose.yml                  # 3-neuron zero-premine PEX testnet cluster
└── docker-compose.bft.yml              # 3-cortex autonomous ML-DSA-65 BFT consensus cluster
```

## CLI Reference (`cmd/`) — What Each Binary Does & Who Should Use It

The seven CLI tools generally follow these conventions: invoking with **no arguments** prints usage to `stderr` and exits with code `2`; passing **`-h` / `--help`** prints help and exits with code `0`.

| Binary (`cmd/`) | Purpose | Who Should Use It | Connects to Live Node? |
| :--- | :--- | :--- | :---: |
| **`noegesis-node`** | Runs a full node / BFT validator (explicit `run`) plus operator subcommands (`check-update`, `sign-release`, `gentx`, `init-validator-state`, `export`, `genesis`, `verify-genesis`, `validator-pubkey`, `healthcheck`, `version`). | Node operators, validators, developers, anyone verifying release binaries. | Yes (IS the node) |
| **`noegesis-verify-proof`** | Checks a v11 proof and model with local trust anchors. | Model recipients and auditors. | No |
| **`noegesis-wallet`** | Zero-dep post-quantum wallet (`keygen`, `address`, `balance`, client-signed `send`, `stake`, `unstake`, `bootstrap-commit`, `commit`, `reveal`, `sign-p2mr`, `verify-p2mr`). | All users holding NOE, staking, or signing transactions locally. | Yes (`POST /api/tx/submit`) |
| **`noegesis-eval`** | Deterministic pure-integer `SPEC-001/002` evaluator for `.noe` brains (supports `-exam-file`, `-tokenizer`, `-layer2`, `-exact-match`, `-live-feeds`). | Researchers, auditors, and miners reproducing exact on-chain `Loss/Byte_int64` & `TraceRoot`. | No (offline verifier; optional Atom fetch) |
| **`noegesis-import`** | Zero-dep parallel Go compiler turning HuggingFace Safetensors (`BF16/F16/F32`) into quantized `SPEC-002` `.noe` binaries. | ML engineers compiling open-weight Transformers (e.g. SmolLM2, Qwen2.5) to `.noe`. | No (offline compiler) |
| **`noegesis-miner`** | **Offline** local Go trainer & `.noe` exporter running 3 tiny byte-level models (Unigram, Bigram, RecurrentResidual) against an ephemeral in-memory ledger. | Developers testing local byte-level `.noe` generation or inspecting the Go `miner/` package. **Reward numbers are simulated estimates only (`0` real NOE minted).** | **No (offline only)** |
| **`noegesis-sim`** | Runs the 3-epoch protocol regression harness (`-mode scenario`) or parameterized `SPEC-005` Monte Carlo economic simulations (`-mode montecarlo`). | Protocol researchers and auditors testing tokenomics, slashing, and attack scenarios. | No (offline simulator) |

> **Choosing Between `cmd/noegesis-miner`, `sdk/python/`, and `sim/` (`cmd/noegesis-sim`)**:
> - **Want to mine on a running node (devnet or testnet)?** Use **`sdk/python/`** (`noegesis_miner.py`, `train_ssm_miner.py`, or `rsi_agent.py`) together with `noegesis-wallet` and a running `noegesis-node`. These submit real client-signed commit/reveal transactions.
> - **Want to train & export a standalone Go `.noe` brain offline without starting a node?** Use **`cmd/noegesis-miner`** (`-train <files> -eval <files> -save m.noe`). It runs in-memory only and mints **0 real NOE**.
> - **Want to stress-test protocol rules or `SPEC-005` issuance curves?** Use **`cmd/noegesis-sim`** (`sim/`).

## Documents

- **Architecture Direction & Honest Status Table**: [docs/ARCHITECTURE-DIRECTION.md](docs/ARCHITECTURE-DIRECTION.md)
- **Whitepaper (Bilingual)**: [WHITEPAPER.md](WHITEPAPER.md)
- **Deterministic VM Specification**: [spec/SPEC-001-DETERMINISTIC-VM.md](spec/SPEC-001-DETERMINISTIC-VM.md)
- **Block-Quantized Tensor ISA & HF Bridge**: [spec/SPEC-002-TENSOR-ISA.md](spec/SPEC-002-TENSOR-ISA.md)
- **P2MR, Free-Entry Slots, P2P Wire v7 & Tendermint POL Design**: [spec/SPEC-003-P2MR-AND-NETWORK.md](spec/SPEC-003-P2MR-AND-NETWORK.md)
- **Exam Oracle Redesign (Phase B Design)**: [spec/SPEC-004-EXAM-ORACLE.md](spec/SPEC-004-EXAM-ORACLE.md)
- **Tokenomics & Significance Gate**: [spec/SPEC-005-TOKENOMICS.md](spec/SPEC-005-TOKENOMICS.md)
- **Optimistic Verification & Bisection (Phase C Design)**: [spec/SPEC-006-OPTIMISTIC-VERIFICATION.md](spec/SPEC-006-OPTIMISTIC-VERIFICATION.md)
- **Security Policy & Vulnerability Reporting**: [SECURITY.md](SECURITY.md) (GitHub Private Vulnerability Reporting enabled; see Supported Versions before running archived `v0.9.0`)
- **Changelog & Upgrade / Migration Guide**: [CHANGELOG.md](CHANGELOG.md) (release history, `v0.9.0` → `main` breaking changes & migration table)
- **Public Testnet & Fair-Launch Operator Guide**: [docs/PUBLIC-TESTNET.md](docs/PUBLIC-TESTNET.md)

## Quick Start (Archived Release `v0.9.0` — **UNSUPPORTED**, Prefer Building From `main`)

> [!WARNING]
> **`v0.9.0` is archived and UNSUPPORTED (see [SECURITY.md](SECURITY.md)).** It predates all Phase A security hardening fixes on `main` (CSRF/CORS, non-custodial HTTP boundary, atomic `ApplyBlock`, P2P handshake & rate limits, Wire `v11` Tendermint POL + PBTS + `EvidencePool`, and BIP-350 Bech32m checksummed addresses). **Do not run `v0.9.0` on exposed networks**—use the **[Build From Source (`main`)](#unreleased-main--build-from-source-target-v091)** section below until `v0.9.1` is published.

> **Release Alignment Rule**: The commands below match the archived `v0.9.0` binary CLI (which accepted legacy `noe1_<64hex>` signer addresses). On `main` / `v0.9.1+`, `check-update -trusted-signer` requires canonical BIP-350 Bech32m **`noe1lrhgmzduzukv7fa9r8v6v86gvfqpq97fdwwcxh9lg4xhcqpshx2s66zhal`**.

Verify downloads with your OS tool (`shasum` / `sha256sum`) **before** executing any downloaded binary, then run second-layer FIPS 204 ML-DSA-65 verification against the website HTTPS mirror (`https://noegesis.com/security.html` · `https://noegesis.com/.well-known/noegesis-signer.txt` — note that this mirror shares the repository/website deployment trust root; see `security.html` for the full trust-boundary matrix and cross-check with `gh attestation verify`):

```bash
# 1. Auto-detect OS/Arch and download v0.9.0 node + wallet + checksums + ML-DSA-65 manifest
VER=v0.9.0; OS=$(uname -s | tr A-Z a-z); ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
BIN="noegesis-node-${VER}-${OS}-${ARCH}"; WALLET="noegesis-wallet-${VER}-${OS}-${ARCH}"
BASE="https://github.com/noegesis/noegesis/releases/download/${VER}"
curl -fSLO "${BASE}/${BIN}" -fSLO "${BASE}/${WALLET}" -fSLO "${BASE}/SHA256SUMS.txt" -fSLO "${BASE}/release-manifest-${VER}.json"

# 2. Layer-1 check BEFORE running anything (Linux: sha256sum -c --ignore-missing SHA256SUMS.txt)
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
# NOTE: v0.9.0 and earlier were manually uploaded BEFORE .github/workflows/release.yml existed
# and therefore have NO GitHub Artifact Build Provenance attestation (gh attestation verify
# returns HTTP 404 on v0.9.0 by design). Starting with v0.9.1+, ALL official releases are built
# exclusively by tag-triggered .github/workflows/release.yml (manual binary uploads prohibited),
# and MUST be verified before execution with:
#   gh attestation verify "./${BIN}" --owner noegesis

# 3. Layer-2 post-quantum ML-DSA-65 manifest check (read-only, never auto-executes remote code)
# Website HTTPS mirror (see https://noegesis.com/security.html for trust boundaries): https://noegesis.com/.well-known/noegesis-signer.txt
# Canonical Bech32m Trusted Signer (`main` / `v0.9.1+`): noe1lrhgmzduzukv7fa9r8v6v86gvfqpq97fdwwcxh9lg4xhcqpshx2s66zhal
# Archived `v0.9.0` legacy hex format (unsupported; rejected on `main`): noe1_f8ee8d89bc172ccf27a519d9a61f4862401017c96b9d835cbf454d7c0030b995
chmod +x "./${BIN}" "./${WALLET}"
"./${BIN}" check-update \
  -manifest "./release-manifest-${VER}.json" \
  -trusted-signer noe1_f8ee8d89bc172ccf27a519d9a61f4862401017c96b9d835cbf454d7c0030b995 \
  -verify-file "./${BIN}"

# 4. Run a local single-node devnet sandbox (open http://127.0.0.1:8090/ in your browser)
#    Note: Public testnet TCP seed hosts are NOT yet deployed (seed1/seed2.noegesis.com do not resolve yet);
#    public Edge-tier testnet joining opens in Phase D once seed operators and addresses are published.
"./${BIN}" -network devnet -addr 127.0.0.1:8090 -data-dir ./data-devnet

# 5. In a second terminal: inspect node status, create a local post-quantum wallet, and check its balance
curl -s http://127.0.0.1:8090/api/status
"./${WALLET}" keygen -out ./wallet.json
"./${WALLET}" address -wallet ./wallet.json
"./${WALLET}" balance -node http://127.0.0.1:8090 -wallet ./wallet.json
```

---

## Unreleased (`main`) — Build From Source (Target `v0.9.1`)

The commands below require building `noegesis-node` and `noegesis-wallet` from current **`main`** (Go `1.27.0+` minimum, `toolchain go1.27.2` pinned in [`go.mod`](go.mod), zero external dependencies). **Do NOT use `go install github.com/noegesis/noegesis/...@latest`**—until `v0.9.1` is tagged (which activates `retract [v0.1.0, v0.9.0]` in `go.mod`), `@latest` still resolves to archived/EOL `v0.9.0` with known P0 vulnerabilities; build from `main` via `make build`. **Do not mix `main`'s Python SDK or `node-identity.json` / `stake` commands with `v0.9.0` binaries**—`v0.9.0` does not generate `node-identity.json` or support `noegesis-wallet stake/unstake`.

- **Prerequisites**: Go `1.27.0+` (`toolchain go1.27.2` pinned in `go.mod`; under default `GOTOOLCHAIN=auto`, older Go versions automatically download `go1.27.2`; offline or `GOTOOLCHAIN=local` environments require Go `1.27.0+` installed locally, and exact `go1.27.2` to reproduce CI/release binary checksums); Docker for local 3-node Compose demos.
Wire v11 requires a fresh directory and a pinned, signed genesis. Keep old history and signing state separate. These Bash commands create an isolated loopback devnet. They do not join or reset any shared testnet. For a shared network, obtain the expected genesis hash independently of the downloaded file.

```bash
make build
d="$(mktemp -d)"
./bin/noegesis-wallet keygen -out "$d/validator.json"
common=(-network devnet -anchor devnet:local -unix "$(date +%s)")
./bin/noegesis-node gentx "${common[@]}" -validator-key "$d/validator.json" -power 20000000000 > "$d/entry"
./bin/noegesis-node genesis "${common[@]}" -gentx "$d/entry" > "$d/genesis.json"
checked="$(./bin/noegesis-node verify-genesis -network devnet -genesis-file "$d/genesis.json")"
flags=(-network devnet -genesis-file "$d/genesis.json" -genesis-hash "${checked##*genesis_hash=}" -data-dir "$d/data")
# Initialize exactly once for this fresh validator. Preserve its signing state on restart.
./bin/noegesis-node init-validator-state "${flags[@]}"
./bin/noegesis-node run "${flags[@]}" -validator-key "$d/validator.json" -p2p-addr 127.0.0.1:9090 -http-addr 127.0.0.1:8090
```

In a second terminal, submit a locally signed devnet model. Only publish weights you have the right to redistribute.

```bash
m="$(mktemp -d)"
./bin/noegesis-wallet keygen -out "$m/miner.json"
python3 sdk/python/noegesis_miner.py --node http://127.0.0.1:8090 --wallet "$m/miner.json" \
  --wallet-bin ./bin/noegesis-wallet --train WHITEPAPER.md --state-file "$m/pending.json"
```

After generation 1 is finalized, stop the local node with Ctrl+C and export from the first terminal.

```bash
./bin/noegesis-node export "${flags[@]}" -gen 1 -out "$d/bundle"
./bin/noegesis-verify-proof "$d/bundle/noegesis_proof.json" -genesis-file "$d/genesis.json"
```

Genesis alone yields `unverified_long_range`. For `verified`, also pass `-trusted-checkpoint-height` and `-trusted-checkpoint-hash` from an independent trusted source at the proof's checkpoint. Never use the proof itself as its trust anchor. Run `make e2e` to exercise the binaries, including authenticated catch-up and independent replay. The v11 HTTP surface is limited to the routes in [server_v11.go](node/server_v11.go). Legacy dashboard and telemetry routes are unavailable.

```bash
# Option B (LOCAL OFFLINE COMPILATION & EVAL ONLY — NOT ON-CHAIN SUBMITTABLE IN v0.9):
# Download a HuggingFace model (Qwen2.5-0.5B ~1.0 GB -> ~1.09 GB q8.noe, exceeds current 16 MiB TxReveal frame cap),
# compile to pure-integer SPEC-002 .noe, and verify deterministically on local Layer 1 + Layer 2 ExactMatch:
pip3 install -U huggingface_hub
hf download Qwen/Qwen2.5-0.5B --local-dir ./qwen2.5-0.5b
go run ./cmd/noegesis-import -model-dir ./qwen2.5-0.5b -out qwen2.5-0.5b-q8.noe -layer-quant q8 -head-quant q8 -kv-cap 512
go run ./cmd/noegesis-eval -tier spec002 -layer2 -exact-match -tokenizer ./qwen2.5-0.5b/tokenizer.json -brain qwen2.5-0.5b-q8.noe

# Submit a pre-compiled .noe brain fitting the current v0.9 16 MiB TxReveal frame cap (Edge-only prior to Phase C SPEC-006):
# Note: on-chain weight reveals are permanently replicated across the network and cannot be retracted —
# submit only weights whose license permits public redistribution (see docs/CONTENT-LICENSE.md).
# python3 sdk/python/noegesis_miner.py --node http://127.0.0.1:8090 --wallet /tmp/alice.json --submit-brain ./my-model.noe

# Isolated three-node PEX and BFT demos (requires Docker Compose and Python 3)
make docker-e2e

```

---

## Reproducing Release Builds & Release Policy (`v0.9.1+`)

- **Tag-only CI publishing (no manual binary uploads)**: Starting with `v0.9.1+`, all official release binaries (`noegesis-node`, `noegesis-wallet`, `noegesis-verify-proof`, `noegesis-miner`, `noegesis-import`, `noegesis-eval`) across `linux/{amd64,arm64}`, `darwin/{arm64,amd64}`, and `windows/amd64` are built exclusively by tag-triggered [`.github/workflows/release.yml`](.github/workflows/release.yml) after passing `make ci` and `make e2e` (`scripts/ci/e2e_quickstart.sh`), signed with GitHub Artifact Build Provenance (`gh attestation verify`), and published directly to GitHub Releases.
- **Offline ML-DSA-65 manifest (`release-manifest-${TAG}.json`)**: The release signer's FIPS 204 ML-DSA-65 private key never enters CI. After `release.yml` publishes the binaries and `SHA256SUMS.txt`, the release maintainer downloads and verifies the CI-attested `SHA256SUMS.txt` offline, signs `release-manifest-${TAG}.json` using the air-gapped key (`noe1lrhgmzduzukv7fa9r8v6v86gvfqpq97fdwwcxh9lg4xhcqpshx2s66zhal`), and uploads only `release-manifest-${TAG}.json` to the release.
- **Pinned-toolchain build & CI double-build verification (`v0.9.1+`)**: Using the exact Go patch version pinned in [`go.mod`](go.mod) (`go1.27.2`), [`scripts/ci/build_release.sh`](scripts/ci/build_release.sh) builds all 30 release binaries twice in CI from two distinct source paths with fresh `GOCACHE` directories and requires `diff -u` of both `SHA256SUMS.txt` files to be empty before attestation or publishing. Note that CI checks two-build reproducibility on Linux (`ubuntu-latest`) with the pinned Go toolchain; contributors can run the same script locally to compare `SHA256SUMS.txt`:

```bash
TAG=v0.9.1 # replace with target release tag
git checkout "${TAG}"
COMMIT="$(git rev-parse "${TAG}^{commit}")"
VER="${TAG#v}"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -buildvcs=false \
  -ldflags="-s -w -buildid= -X github.com/noegesis/noegesis/p2p.BuildVersion=${VER} -X github.com/noegesis/noegesis/p2p.BuildCommit=${COMMIT}" \
  -o "./noegesis-node-${TAG}-linux-amd64" ./cmd/noegesis-node
shasum -a 256 "./noegesis-node-${TAG}-linux-amd64"
```

- **Archived `v0.9.0` build record (why `v0.9.0` hashes differ & has no attestation)**: `v0.9.0` (`6d13e8274fa5`) was built manually on `2026-12-08` **before** `.github/workflows/release.yml` (`8dbbad1`) and **before** `git tag v0.9.0` existed, using `go1.27.2`, `CGO_ENABLED=0`, `-trimpath`, `-ldflags="-s -w"` (without `-buildvcs=false`). Inspecting the uploaded `noegesis-node-v0.9.0-linux-amd64` with `go version -m` shows Go embedded the pre-tag module pseudo-version `v0.8.2-0.20261208103024-6d13e8274fa5` instead of `v0.9.0` (producing identical file sizes `8,540,320` / `6,844,576` bytes with different SHA-256). `v0.9.0` has no GitHub provenance attestation (`gh attestation verify` returns `404`) and is archived/unsupported.

## License

- **Source code & binaries**: [MIT](LICENSE) (included in `v0.9.1+` release bundles and Docker images at `/usr/share/doc/noegesis/LICENSE`).
- **On-chain model weights & content policy**: see [`docs/CONTENT-LICENSE.md`](docs/CONTENT-LICENSE.md) (only weights whose license permits public redistribution may be submitted on-chain).
