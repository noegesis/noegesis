# AGENTS.md — Rules for coding agents working on Noegesis

Read this before every task. The full rationale lives in
[`docs/ARCHITECTURE-DIRECTION.md`](docs/ARCHITECTURE-DIRECTION.md) (written in Chinese). If a
request conflicts with that file, **stop and ask** instead of finding a workaround.

## 1. What matters

Noegesis has one moat: **Proof of Intelligence**. That means an exam nobody can game,
deterministic and re-verifiable scoring, and the open-source ratchet economics.
Everything else (BFT, P2MR accounts, P2P, explorer, SSE, release signing) is commodity
infrastructure. It only needs to be correct and boring.

Before starting any task, ask: *does this make the exam harder to game, the scoring
easier to verify, or the ratchet more incentive-compatible?* If not, it is low priority.

Currently **frozen** (bug fixes only, no new features): `site/`, `worker/`, Synapse Pulse
SSE, terminology/branding renames, marketing copy, P2MR extensions, release-manifest tooling.

## 2. Consensus invariants (hard rules)

These apply to `ledger/`, `protocol/`, `evalvm/`, `p2p/bft_*`, and any code reachable from
`applyBlock`, `applyTx`, or `VerifyCandidateBlock*`:

1. **No I/O.** No network, no filesystem. The outside world enters the chain only as
   signed transactions. Fetching and assembling data happens outside consensus.
2. **No wall clock.** Never call `time.Now()`. Time comes only from block height or headers.
3. **No floats.** `float32`/`float64` are forbidden on the consensus path.
4. **Deterministic iteration.** Never depend on map iteration order. Sort first.
5. **Single state entry point.** Ledger state changes only through `applyTx`/`applyBlock`.
   HTTP handlers may build and broadcast transactions, but must **never** mutate
   `chain.Ledger` or epoch state directly.
6. **Consensus state is committed.** Any state that affects future blocks must be in the
   state root or provably derivable from block replay.
7. **No home-grown consensus.** BFT changes must follow a published algorithm
   (Tendermint with POL, or HotStuff) step by step. Cite the paper section in the PR.
8. **No custodial signing over HTTP.** This rule applies to the whole node, including
   the `node/` HTTP layer.
   - The node never signs user transactions on behalf of HTTP callers.
   - The node never accepts private keys or seeds over HTTP.
   - All user transactions are client-signed (e.g. by `noegesis-wallet`) and submitted
     via `POST /api/tx/submit`.
   - State-changing `POST` endpoints must not send wildcard CORS headers, and must
     reject any `Content-Type` other than `application/json`.

### Documented non-ledger exemptions (`p2p/bft_*`)

Pure consensus packages (`ledger/`, `protocol/`, `evalvm/`, `crypto/`, `storage/`) have
**zero** exemptions from Invariants #1–#4. Two non-ledger BFT networking/signer files
under `p2p/` carry narrow, architect-approved exemptions (`SPEC-003 §4.5.1 #6`) enforced
by `ledger/invariants_test.go`:

- `p2p/bft_sign_state.go`: allows `os` and `path/filepath` strictly to `fsync` the
  validator's local double-sign protection WAL (`priv_validator_state.json`, Tendermint
  local signer state — never part of `applyBlock` or state-root transitions).
- `p2p/bft_consensus.go`: allows `encoding/gob` for P2P wire framing, `time.*` strictly
  scoped by exact `package+receiver+funcName` to CometBFT PBTS proposal-timeliness
  checks (`ValidRound == -1`), Tendermint Algorithm 1 round timeouts, and vote-gossip
  interval ticks, plus one background `go` loop (`startBFTVoteGossipLoop`). None of
  these paths are reachable from `applyBlock` or `applyTx`.

## 3. Process

This section is the **single authoritative source** for repository PR and workflow rules
(`docs/ARCHITECTURE-DIRECTION.md §7` links here). See [`CONTRIBUTING.md`](CONTRIBUTING.md)
for exact local commands and [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md)
for the required PR checklist.

- **Architect-owned documents.** `AGENTS.md`, `docs/ARCHITECTURE-DIRECTION.md`
  (everything except the evidence column of the §5 status table),
  `docs/WIRE-V11-PLAN.md`, `docs/TECH-TESTNET-PLAN.md`,
  `docs/BRAIN-DISTRIBUTION-PLAN.md`, the mainnet gate, and invariant exemptions are
  changed only by the architect. Implementers may edit the §5 evidence
  column and `docs/status/`; propose anything else in the PR description. An exemption
  is valid only if the gate implements exactly what the text says, no wider.
- **One PR, one concern.** The PR description must say which invariant-relevant code
  changed and which row of the status table (§5 of the direction doc) moved.
- **Spec first (no retroactive approval by default).** Do not add a transaction type,
  change the wire protocol, or change exam or reward rules without first updating the
  relevant `spec/SPEC-00x` file. Retroactive spec approval after code lands is
  **prohibited**; in an extraordinary security emergency, the architect must record
  explicit written approval in the PR description and status-table evidence column, and
  the spec must be brought into sync in the immediately following PR.
- **Adversarial tests required.** Changes to `ledger/`, `protocol/`, `evalvm/`, `crypto/`,
  `storage/`, or `p2p/bft_*` need at least one test written from the attacker's side (a malicious
  proposer, miner, or challenger), not only happy-path tests.
- **Keep the build green.** `go vet ./...` and `go test -race ./...` must pass. The project
  keeps zero external Go dependencies (no `go.sum`).

## 4. Honesty rules

Credibility is a core asset of this project.

- Every capability claimed in `README.md`, `WHITEPAPER.md`, or `spec/` must have a row in
  the status table (`docs/ARCHITECTURE-DIRECTION.md §5`). **Only 4 canonical status
  values are allowed** (enforced in CI by `TestStatusTableAllowedValues`):

  | English | 中文 | Meaning |
  |---|---|---|
  | `implemented+tested` | `已实现+有测试` | Implemented and verified by unit + adversarial tests (architect acceptance required to promote) |
  | `partial` | `部分` | Partially implemented or has open known gaps (qualifiers go in the evidence column) |
  | `stub` | `桩` | Placeholder / local stub only (e.g., local DAS self-check, on-chain bisection stub) |
  | `design-only` | `仅设计` | Specified or planned only; not yet implemented (or rejected pending rework — noted in evidence) |

  Status-column promotions are decided by architect acceptance; implementation PRs update
  the **evidence column** only.
- Do not describe a stub as implemented. Do not use absolute wording ("100%",
  "physically impossible", "uncheatable") without a formal argument.
- **Version numbers stay at `0.x`** until the mainnet gate in the direction doc is met.
  Bump the minor version only for mechanism-layer milestones, never for UI, docs, or infra.
- Commit messages describe what the code does, not what it aspires to do.

## 5. Current priority order

1. **Phase A — consensus hygiene:**
   - Move bounties to on-chain transactions, or remove them.
   - Take `ExamProvider` off the consensus path.
   - Remove wall-clock use from consensus.
   - Add invariant-gate tests.
   - Correct overstated claims.
   - Economic-security stopgaps (direction doc §6):
     - Fully re-verify every winner (E1).
     - Slash validators for equivocation and add an unbonding period (E2).
     - Validate block timestamps and require minimum phase durations (E6).
2. **Phase B — exam oracle redesign.** The spec is `spec/SPEC-004-EXAM-ORACLE.md`.
   It supersedes the Phase A2 interim design. Implement it in its §10 migration order
   with every test in its §11.
   - Exam data enters the chain as `TxExamData`. The exam is derived from chain data
     only, and the proposer has zero discretion.
   - The exam is sampled using a validator commit-reveal beacon. Never use a raw block
     hash as the seed.
   - Scoring is a trimmed paired comparison. Layer 2 (seeded formal items) carries a
     fixed share of the score.
   - Implement `spec/SPEC-005-TOKENOMICS.md` in the order given in its §7. Its design
     decisions are approved; values marked *calibrate* are tuned on testnet. Any
     economic change outside SPEC-005 needs architect approval first.
3. **Phase C — scalable verification.** The spec is
   `spec/SPEC-006-OPTIMISTIC-VERIFICATION.md`. Implement its §9 in order, with every
   test in its §10.
   - `WeightRootV2` (row-openable weights) must land before any public genesis.
   - Desktop and Flagship tiers must not open until SPEC-006 is fully implemented.
4. **Technical testnet (after Wire v11 cutover, before Phase D).** Invited operators,
   valueless tokens, no rewards of any kind. Follow
   [`docs/TECH-TESTNET-PLAN.md`](docs/TECH-TESTNET-PLAN.md). Its items T3–T6 may run in
   parallel with Wire v11; this does not unfreeze Phase B or Phase C.
5. **Chunked brain distribution (moved ahead of Phase C, required before Phase D).**
   Follow [`docs/BRAIN-DISTRIBUTION-PLAN.md`](docs/BRAIN-DISTRIBUTION-PLAN.md). Only D1
   (spec) and D2 (measurement) may start now. Interactive dissection stays in Phase C.
6. **Phase D:** Edge-tier-only public testnet. Requires Phase B, item 5, and E5-a.

Do not start a later phase's features while an earlier phase still has open P0 items,
unless the architect explicitly approves.

## 6. Innovation budget and terminology

Innovate only where existing designs do not fit this protocol's purpose. Everywhere else,
reuse proven designs. Every new component is unreviewed attack surface.

| Layer | Rule | Examples |
|---|---|---|
| Mechanism | **Original design is expected** | Proof of Intelligence, exam oracle (SPEC-004), progress-gated issuance (SPEC-005), optimistic AI-eval verification (SPEC-006), deterministic integer VM |
| Security primitives | **Never invent; use published, peer-reviewed designs** | Hashes, signatures (ML-DSA), Merkle trees, commit-reveal, BFT algorithms, slashing and unbonding |
| Narrative | Free branding, but every brand term maps 1:1 to a standard term | Website, explorer UI, whitepaper introduction |

### Terminology rules

1. **Normative spec text and code identifiers use standard terms**:
   - block, transaction, validator, full node, miner, mempool;
   - Merkle root, quorum certificate, slashing, unbonding.

   Auditors and integrators must be able to recognize known attack classes at a glance.
2. **New concepts get new names; existing concepts keep their standard names.** For
   example, `Brain`, `Exam`, `Ratchet` and `ExamRoot` name things that did not exist
   before, so they are fine. Renaming a BFT validator "Cortex" in a spec or in code is
   not.
3. **Brand terms (Neuron, Cortex, Evolver, Synapse Pulse, ...) may appear only in
   user-facing narrative.** Each one must have exactly one entry in
   `docs/GLOSSARY.md`, mapping it to its standard term. No brand term may be introduced
   without a glossary entry.
4. **Do not spread brand terms into any Go source package (`ledger/`, `protocol/`,
   `evalvm/`, `crypto/`, `storage/`, `p2p/`, `miner/`, `node/`, `cmd/`) comments or
   identifiers, or into normative SPEC sections.** Enforced in CI by
   `TestGlossaryAndTerminologyDiscipline`.
   - **Documented frozen-API exemption (`node/synapse.go`):** existing `Synapse*`
     identifiers (`SynapsePulse`, `BuildSynapsePulse`, `StartSynapseRelay`,
     `handleSynapsePulse`, `handleSynapseStream`, etc.) and `/synapse/pulse` /
     `/synapse/stream` routes are grandfathered while Synapse Pulse SSE is frozen
     (§1); **no new `Synapse*` identifiers** may be added, and new code must use
     `telemetry*` / standard terms.
