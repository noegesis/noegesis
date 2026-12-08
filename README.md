# Noegesis（智生 / NOE）

[![CI — SPEC-001 Cross-Platform Verification](https://github.com/noegesis/noegesis/actions/workflows/ci.yml/badge.svg)](https://github.com/noegesis/noegesis/actions/workflows/ci.yml)

**Noegesis: A Peer-to-Peer Perpetually Evolving Superintelligence (`v0.9.0` Engineering Prototype — Mainnet Not Launched)**  
Live Observatory (Synapse Pulse SSE): https://noegesis.com/explorer · Website: https://noegesis.com · Native Currency: `NOE`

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
3. **Deterministic Truth**: Off-chain training is completely unconstrained; consensus verification runs inside a pure-integer deterministic sandbox (`SPEC-001` / `SPEC-002`) with an **incremental 4 KiB-leaf State Merkle Tree** and fixed reduction order, producing bit-identical `Loss/Byte_int64` and `TraceRoot` across every CPU count (`GOMAXPROCS=1` vs `36`) and ISA (`arm64` vs `amd64`), enforced by a static AST consensus gate (`ledger/invariants_test.go`).
4. **The Open-Source Ratchet**: Commit-Reveal prevents front-running; minting triggers only when a submission beats the active global baseline $M_{t-1}$ re-scored on the exact same post-cutoff exam by at least $\Delta L_{\min}$. Zero breakthrough = strictly `0 NOE` minted.
5. **Decoupled Ledger & Evolution**: A fast post-quantum BFT ledger (FIPS 204 ML-DSA-65 + SHA-256, Wire `v7`; Tendermint 2018 two-phase POL upgrade drafted in `SPEC-003 §4.5`) handles ordering, `ExamRoot` anchoring, and `MsgTx (0x0F)` mempool gossip; a slow evolutionary layer handles canary screening, deterministic evaluation, and elastic issuance *(note: multi-round $O(\log T)$ interactive bisection and P2P Merkle DAS are currently stubs in `v0.9`; full Phase C design is specified in `SPEC-006`)*.

> **Honest Implementation Status (`v0.x` Gate)**: For a module-by-module classification (`Implemented + Tested` / `Partial` / `Stub` / `Design-Only`), see [`docs/ARCHITECTURE-DIRECTION.md §5`](docs/ARCHITECTURE-DIRECTION.md#5-实现状态表每次-pr-更新) and [`WHITEPAPER.md §9`](WHITEPAPER.md#9-reference-implementation-status-v09x-vs-roadmap). Version numbers stay at `0.x` until all mainnet gates pass; Desktop and Flagship tiers will not open until Phase C (`SPEC-006`) optimistic verification ships.

---

## Empirical SPEC-002 Flagship Benchmarks (Zero Floats, Pure Go 1.27)

Compiled directly from HuggingFace Safetensors (`BF16/F16/F32`) via zero-dependency `noegesis-import` and evaluated on an identical live 1536-byte post-cutoff Layer 1 (`arXiv` + `GitHub`) exam with lossless byte-coverage verification (`Decode(Encode(exam)) == exam`):

| Model (Pure-Integer `SPEC-002`) | Compile Time / `.noe` Size | BPE Tokens (1536 B) | `Loss/Byte_int64` | Compression (Lower Is Better) | Eval Time / Throughput |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`Qwen2.5-0.5B` (Q8, 151K vocab)** | `722 ms` / `1086.9 MiB` | `406` | **`1,167,063`** | **`1.684 bpb` (`4.75×`)** | `8.217 s` (`49.4 tok/s`) |
| **`Qwen2.5-0.5B` (Q4, 151K vocab)** | `619 ms` / `835.6 MiB` | `406` | **`1,226,628`** | **`1.770 bpb` (`4.52×`)** | `9.683 s` (`41.9 tok/s`) |
| `SmolLM2-135M` (Q8, 49K vocab) | `194 ms` / `268.9 MiB` | `472` | `1,229,542` | `1.774 bpb` (`4.51×`) | `5.847 s` (`80.7 tok/s`) |

- **Bit-Exact Parallelism**: `GOMAXPROCS=1` vs `GOMAXPROCS=36` verified bit-identical (`Loss/Byte_int64` and 32-byte `TraceRoot`) on both `Qwen2.5-0.5B` and `SmolLM2-135M`.
- **Zero External Go Dependencies**: `go.mod` uses Go `1.27` standard library only (`test ! -f go.sum`).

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
├── p2p/                                # Wire v7 TCP gossip (PEX, MsgProposal/Vote/ViewChange, MsgTx 0x0F)
├── storage/                            # Content-addressed tensor chunk store, cross-gen delta dedup, Epoch GC & local DAS stub
├── node/                               # Living Superintelligence Neuron, BFT runner, Synapse Pulse SSE & release manifest signing
├── miner/                              # Layer 1 Atom reality exam assembler, .noe codec & zero-dep Go HF Safetensors compiler
├── sdk/python/                         # Zero-dep Python SDK (RSI agent, SSM ratchet, HF Safetensors <-> .noe bridge)
├── cmd/noegesis-node/                  # Neuron & Cortex BFT binary (genesis, validator-pubkey, sign-release, check-update)
├── cmd/noegesis-wallet/                # Zero-dep post-quantum P2MR CLI wallet
├── cmd/noegesis-import/                # Zero-dep parallel Go HuggingFace Safetensors -> SPEC-002 .noe compiler
├── cmd/noegesis-eval/                  # Deterministic SPEC-001/002 .noe & HuggingFace tokenizer.json evaluator CLI
├── docker-compose.yml                  # 3-neuron zero-premine PEX testnet cluster
└── docker-compose.bft.yml              # 3-cortex autonomous ML-DSA-65 BFT consensus cluster
```

## Documents

- **Architecture Direction & Honest Status Table**: [docs/ARCHITECTURE-DIRECTION.md](docs/ARCHITECTURE-DIRECTION.md)
- **Whitepaper (Bilingual)**: [WHITEPAPER.md](WHITEPAPER.md)
- **Deterministic VM Specification**: [spec/SPEC-001-DETERMINISTIC-VM.md](spec/SPEC-001-DETERMINISTIC-VM.md)
- **Block-Quantized Tensor ISA & HF Bridge**: [spec/SPEC-002-TENSOR-ISA.md](spec/SPEC-002-TENSOR-ISA.md)
- **P2MR, Free-Entry Slots, P2P Wire v7 & Tendermint POL Design**: [spec/SPEC-003-P2MR-AND-NETWORK.md](spec/SPEC-003-P2MR-AND-NETWORK.md)
- **Exam Oracle Redesign (Phase B Design)**: [spec/SPEC-004-EXAM-ORACLE.md](spec/SPEC-004-EXAM-ORACLE.md)
- **Tokenomics & Significance Gate (Phase B Design)**: [spec/SPEC-005-TOKENOMICS.md](spec/SPEC-005-TOKENOMICS.md)
- **Optimistic Verification & Bisection (Phase C Design)**: [spec/SPEC-006-OPTIMISTIC-VERIFICATION.md](spec/SPEC-006-OPTIMISTIC-VERIFICATION.md)
- **Public Testnet & Fair-Launch Operator Guide**: [docs/PUBLIC-TESTNET.md](docs/PUBLIC-TESTNET.md)

## Quick Start (Prebuilt Binaries — Zero Dependencies)

Verify downloads with your OS tool (`shasum` / `sha256sum`) **before** executing any downloaded binary, then run second-layer FIPS 204 ML-DSA-65 verification against the independent signer fingerprint channel (`https://noegesis.com/security.html` · `https://noegesis.com/.well-known/noegesis-signer.txt`):

```bash
# 1. Auto-detect OS/Arch and download node + wallet + checksums + ML-DSA-65 manifest
VER=v0.9.0; OS=$(uname -s | tr A-Z a-z); ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
BIN="noegesis-node-${VER}-${OS}-${ARCH}"; WALLET="noegesis-wallet-${VER}-${OS}-${ARCH}"
BASE="https://github.com/noegesis/noegesis/releases/download/${VER}"
curl -fSLO "${BASE}/${BIN}" -fSLO "${BASE}/${WALLET}" -fSLO "${BASE}/SHA256SUMS.txt" -fSLO "${BASE}/release-manifest-${VER}.json"

# 2. Layer-1 check BEFORE running anything (Linux: sha256sum -c --ignore-missing SHA256SUMS.txt)
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
# For CI-attested releases: gh attestation verify "./${BIN}" --owner noegesis

# 3. Layer-2 post-quantum ML-DSA-65 manifest check (read-only, never auto-executes remote code)
# Independent channels: https://noegesis.com/security.html & https://noegesis.com/.well-known/noegesis-signer.txt
# Trusted Signer (canonical full address): noe1_f8ee8d89bc172ccf27a519d9a61f4862401017c96b9d835cbf454d7c0030b995
chmod +x "./${BIN}" "./${WALLET}"
"./${BIN}" check-update \
  -manifest "./release-manifest-${VER}.json" \
  -trusted-signer noe1_f8ee8d89bc172ccf27a519d9a61f4862401017c96b9d835cbf454d7c0030b995 \
  -verify-file "./${BIN}"

# 4A. Single-node local sandbox (recommended for first-time exploration: open http://127.0.0.1:8090/)
"./${BIN}" -network devnet -addr 127.0.0.1:8090 -data-dir ./data-devnet

# 4B. Zero-premine testnet node (omit -p2p-addr or bind 127.0.0.1:9090 to avoid LAN/macOS firewall prompts;
#     only pass -p2p-addr 0.0.0.0:9090 when hosting public inbound peers)
# "./${BIN}" -network testnet -addr 127.0.0.1:8090 -data-dir ./data-testnet -peers <seed_host:9090>

# 5. Next steps: check sync status, inspect auto-persisted 0600 ML-DSA-65 wallet, send or stake via local client signing
curl -s http://127.0.0.1:8090/api/status
"./${WALLET}" address -wallet ./data-devnet/node-identity.json
"./${WALLET}" balance -node http://127.0.0.1:8090 -wallet ./data-devnet/node-identity.json
# Permissionless staking once you earn >=100 NOE via zero-NOE micro-PoW mining (signed locally, zero node-hosted accounts):
# "./${WALLET}" stake -node http://127.0.0.1:8090 -wallet ./data-devnet/node-identity.json -amount 100
```

### Build From Source, Challenge Champions & Local Demo BFT Cluster

- **Prerequisites**: Prebuilt binaries require zero dependencies; building from source uses **Go 1.27+** (stdlib only); running the local 3-validator demo Compose cluster requires **Docker**.
- **Prerequisite for Python mining scripts**: start a local node listening on `http://127.0.0.1:8090` first (Quick Start Step 4A for `-network devnet`, or Step 4B for `-network testnet`).

```bash
# Run full cross-package race test suite
go test -v -race ./...

# Option A: Train & submit a Neural SSM challenger (pure Python 3 ~30-50s; optional `pip3 install torch` gives ~10-20x speedup)
# On devnet use --auto-advance; on testnet omit --auto-advance (SDK auto-uses node's 0600 ML-DSA-65 wallet + 0-NOE bootstrap_commit)
python3 sdk/python/train_ssm_miner.py --node http://127.0.0.1:8090 --train WHITEPAPER.md,README.md --auto-advance

# Option B: Download a HuggingFace model (requires Go 1.27+; Qwen2.5-0.5B ~1.0 GB download -> ~1.09 GB q8.noe),
# compile to pure-integer SPEC-002 .noe, and verify locally on Layer 1 + Layer 2 ExactMatch
pip3 install -U huggingface_hub
hf download Qwen/Qwen2.5-0.5B --local-dir ./qwen2.5-0.5b
go run ./cmd/noegesis-import -model-dir ./qwen2.5-0.5b -out qwen2.5-0.5b-q8.noe -layer-quant q8 -head-quant q8 -kv-cap 512
go run ./cmd/noegesis-eval -tier spec002 -layer2 -exact-match -tokenizer ./qwen2.5-0.5b/tokenizer.json -brain qwen2.5-0.5b-q8.noe

# Submit any pre-compiled .noe file fitting the current v0.9 16 MiB TxReveal frame cap
# (Edge tier only prior to Phase C SPEC-006 chunked reveal and interactive bisection):
# python3 sdk/python/noegesis_miner.py --node http://127.0.0.1:8090 --submit-brain ./my-model.noe

# LOCAL SINGLE-MACHINE DEMO ONLY (requires Docker; uses -allow-insecure-demo-seeds — NEVER for public testnet/mainnet!):
# Genesis committee bootstrap weights (100) are non-spendable, non-minted consensus weights (TotalMinted=0 strictly preserves zero premine).
docker compose -f docker-compose.bft.yml up --build -d
```

## License

[MIT](LICENSE)
