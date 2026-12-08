# Noegesis（智生 / NOE）

[![CI — SPEC-001 Cross-Platform Verification](https://github.com/noegesis/noegesis/actions/workflows/ci.yml/badge.svg)](https://github.com/noegesis/noegesis/actions/workflows/ci.yml)

**Noegesis: A Peer-to-Peer Perpetually Evolving Superintelligence**  
Website: https://noegesis.com · Native Currency: `NOE` · Repo: https://github.com/noegesis/noegesis

Noegesis is a peer-to-peer monetary and evolutionary protocol for the silicon age. Instead of issuing currency through thermodynamically entropic hash puzzles (Proof of Work), Noegesis issues `NOE` strictly through **verifiable information-entropy reduction (Proof of Intelligence, PoI)**—turning global compute competition among humans and AI agents into a perpetually evolving, permanently open-source public superintelligence.

---

## Five Axioms

1. **Compression Is Intelligence**: Reducing cross-entropy loss on unseen future data is information-theoretically equivalent to approximating the true world model.
2. **The Arrow of Time**: Miners lock candidate brains before epoch cutoff $H_{\text{commit}}$; evaluation benchmarks are drawn exclusively from post-cutoff public reality and future-block-hash-seeded formal verification tasks. Memorization is physically impossible.
3. **Deterministic Truth**: Off-chain training is completely unconstrained; on-chain/network verification runs inside a pure-integer deterministic sandbox (`SPEC-001`), producing bit-identical `Loss_int64` across every CPU, GPU, and OS.
4. **The Open-Source Ratchet**: Commit-Reveal prevents front-running; minting triggers only when a submission beats the global baseline $M_{t-1}$ by at least $\Delta L_{\min}$. The price of minting is permanent open publication of the winning brain, which immediately becomes the new baseline $M_t$.
5. **Decoupled Ledger & Evolution**: A fast post-quantum ledger (FIPS 204 ML-DSA-65 + SHA-256) handles ordering, timestamping, and micropayments; a slow evolutionary layer (7–14 day epochs) handles canary bond screening, deterministic evaluation, optimistic bisection challenges, and elastic issuance.

## Three Perpetual-Evolution Genes

- **Evolvable Architectures**: Miners submit executable brain programs (`architecture bytecode + quantized weights`) under strict gas and memory budgets—never hard-coding today's Transformer forever.
- **Multi-Scale Compute Niches**: Parallel Pareto-frontier tracks across **Edge**, **Desktop**, and **Flagship** inference budgets prevent megascale monopoly and cultivate sovereign local intelligence.
- **Three-Layer Evolving Exams**: World compression streams + future-seeded formal math/code verifiers + `NOE`-funded market bounties steering intelligence toward real scientific and engineering frontiers.

---

## Repository Layout

```text
noegesis/
├── README.md                           # Project overview and axioms
├── WHITEPAPER.md                       # Bilingual whitepaper (v0.3/v0.4, English + 中文)
├── site/                               # Zero-dep offline PWA, live SPEC-001 browser VM & Evolution Explorer (noegesis.com)
├── spec/
│   ├── SPEC-001-DETERMINISTIC-VM.md    # Pure-integer deterministic tensor VM & Loss_int64 spec (Phase 0)
│   ├── SPEC-002-TENSOR-ISA.md          # Block-quantized INT8/INT4 ISA & HuggingFace -> .noe bridge (Phase 1)
│   └── SPEC-003-P2MR-AND-NETWORK.md    # P2MR dual-leaf PQ accounts, bounded 0-NOE free slots, P2P/PEX v4 & PQ check-update
├── crypto/                             # [Phase 0] Zero-dep FIPS 204 ML-DSA-65 & Commit-Reveal
├── evalvm/                             # [Phase 0] Pure-integer deterministic inference & Loss VM + golden vectors
├── protocol/                           # [Phase 0] 7-stage epoch state machine & elastic issuance math
├── ledger/                             # [Phase 0] Fast-layer post-quantum chain, tx mempool & epoch height clock
├── p2p/                                # [Phase 0] Zero-dep TCP gossip, delta tensor chunk sync & independent block replay
├── storage/                            # [Phase 1] Content-addressed tensor chunk store, cross-gen delta dedup, Epoch GC & Merkle DAS audit
├── node/                               # [Phase 0] Living Superintelligence Studio, live inference & open miner HTTP APIs
├── sdk/python/                         # [Phase 0] Zero-dep Python SDK (RSI agent, SSM ratchet, HF Safetensors <-> .noe bridge & HF card exporter)
├── sim/                                # [Phase 0] Multi-miner game-theoretic evolution simulator & tests
├── miner/                              # [Phase 0] Byte-level post-cutoff exam assembler, .noe codec & Q16.16 trainers
├── cmd/noegesis-sim/                   # [Phase 0] CLI verification & epoch audit runner
├── cmd/noegesis-miner/                 # [Phase 0] Real-corpus byte-level PoI trainer & evolution CLI
├── cmd/noegesis-eval/                  # [Phase 1] Deterministic SPEC-002 .noe & HuggingFace tokenizer.json evaluator CLI
├── cmd/noegesis-wallet/                # [Phase 1] Zero-dep post-quantum P2MR CLI wallet (keygen, balance, send, sign/verify)
└── cmd/noegesis-node/                  # [Phase 0] Interactive local devnet server & dashboard (http://127.0.0.1:8090)
```

## Documents

- **Whitepaper (v0.3/v0.4, Bilingual)**: [WHITEPAPER.md](WHITEPAPER.md)
- **Deterministic VM Specification (Phase 0)**: [spec/SPEC-001-DETERMINISTIC-VM.md](spec/SPEC-001-DETERMINISTIC-VM.md)
- **Block-Quantized Tensor ISA & HF Bridge (Phase 1)**: [spec/SPEC-002-TENSOR-ISA.md](spec/SPEC-002-TENSOR-ISA.md)
- **P2MR Post-Quantum Accounts, Free-Entry Slots & P2P/PEX v4**: [spec/SPEC-003-P2MR-AND-NETWORK.md](spec/SPEC-003-P2MR-AND-NETWORK.md)
- **Public Testnet & Fair-Launch Operator Guide**: [docs/PUBLIC-TESTNET.md](docs/PUBLIC-TESTNET.md)

## Quick Start (Phase 0 Prototype)

- **Go 1.27+** (zero external dependencies; uses standard library `crypto/mldsa` and `crypto/sha256`).

```bash
go test -v -race ./...
go run ./cmd/noegesis-sim
go run ./cmd/noegesis-miner -train WHITEPAPER.md -eval spec/SPEC-001-DETERMINISTIC-VM.md
go run ./cmd/noegesis-node -network testnet -addr 127.0.0.1:8090 -data-dir ./data-node1 -p2p-addr 127.0.0.1:9090
go run ./cmd/noegesis-node -network testnet -addr 127.0.0.1:8091 -data-dir ./data-node2 -p2p-addr 127.0.0.1:9091 -peers 127.0.0.1:9090
go run ./cmd/noegesis-node check-update -manifest release.json -trusted-signer <64-hex-addr>
docker compose up --build -d   # 1-command 3-node zero-premine testnet PEX cluster (~14 MB scratch image)
python3 sdk/python/noegesis_miner.py --node http://127.0.0.1:8090 --train WHITEPAPER.md --auto-advance
python3 sdk/python/rsi_agent.py --node http://127.0.0.1:8090 --rounds 3 --auto-advance
go run ./cmd/noegesis-wallet keygen -out ~/.noegesis/wallet.json
go run ./cmd/noegesis-wallet balance -node http://127.0.0.1:8090 -name PyTorchMiner
python3 sdk/python/export_hf_card.py --brain site/brains/gen3.noe --out ./hf-bundle --gen 3 --bpb 4.497
```

## License

[MIT](LICENSE)
