# Changelog

All notable changes to Noegesis are documented in this file following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) conventions.
Release tags `v*` published via `.github/workflows/release.yml` MUST include a
matching `## [vX.Y.Z]` section declaring the exact `protocol_version` from
`p2p/wire.go`.

> **Implementation honesty note**: Noegesis is an `0.x` engineering prototype
> (mainnet not launched). For the current module-by-module acceptance status and
> remaining Phase A/B/C gaps, see
> [`docs/ARCHITECTURE-DIRECTION.md §5`](docs/ARCHITECTURE-DIRECTION.md#5-实现状态表每次-pr-更新).

## [Unreleased] (target `v0.9.1`, `protocol_version = 11`)

- **Offline evaluation**. Omit only a final transient output projection on unscored document steps. Preserve full validation, gas charges, recurrent state and execution traces.

- **Offline evaluation**. Compute model commitments once per multi-document evaluation. Document state, scores, gas, traces and Wire v11 limits are unchanged.

- **Wallet and transaction pool**. Preserve Edge tier 0 when signing model commitments and reveals. Reject missing, null or unsupported node tiers before signing. Reject wrong-tier submissions before they reserve a pending nonce.

- **Evaluation (D2)**. Process four signed Q4 weights per integer multiplication on large projections with at most 12,160 bytes of activation scratch on 64-bit targets. The scalar fallback, per-block rounding, gas and wire format are unchanged.

- **Evaluation (D2)**. Reuse packed activation pairs across Q8 matrix rows with bounded scratch space. Quantization, per-block rounding, gas and execution traces are unchanged.

- **Offline import (D2)**. Add opt-in `-compact-gqa` to share KV heads while preserving context length. It produces a different program, weight root and trace. The default layout and active limits are unchanged.

- **Edge recovery (D7)**. Add isolated v12 recovery, retention and checkpoint verification for tests. The v11 node, voting code and HTTP routes are unchanged.

- **Q8 evaluation (D2)**. Extract signed packed bytes with fixed integer shifts. Block order, scaling, saturation and gas accounting are unchanged.

- **Edge availability (D6)**. Test-only v12 attestation, voting-power eligibility and deferred evaluation on isolated snapshots. Wire v11 behavior and limits are unchanged.

- **Edge weight storage (D3)**. Add a test-only disk cache for verified chunks with shared payloads, resumable reads and retention-aware cleanup. Wire v11 nodes do not open it.

- **P2P (R17)**. Read up to eight queued frames within the shared sync budget while votes are being processed, preserving dispatch order, frame deadlines and disconnects on write errors.

- **CI (R17)**. Isolate the Windows full-size TCP fixtures and check coverage on all platforms. Only tests install the internal frame error observer. Transport deadlines are unchanged.

- **Operator rehearsal (T6)**. Clarify the techtest polling default in CLI help, local loopback setup, comparison endpoints and release network checks. Runtime defaults are unchanged.

- **Node HTTP**. Require one unambiguous JSON `tx_base64` field, reject duplicate origin and media-type headers, and preserve server read deadlines. Wire v11 limits concurrent submissions to four per node (HTTP 429 with `Retry-After: 1`), verifies signatures outside the chain lock and indexes receipts for the last 128 certified blocks.

- **Edge manifest reveals (D5)**. Add an isolated Wire v12 manifest codec, signature and admission checks for tests. Wire v11 still uses embedded models and its existing limits.

- **Operator guidance (T6)**. Align the runbook, systemd and launchd examples and wallet staking guidance with Wire v11. Replace the example settings before use. The systemd example now leaves failed nodes stopped for inspection.

- **Technical testnet (T2)**. Add the separate Wire v11 `techtest` network and quorum-certified no-exam settlement. Requires fresh, independently verified genesis. No network reset or deployment.

- **Wire v11 hard cutover (item 22)**. Both peer versions are 11. Use signed genesis entries, pin the independent genesis hash and start with a fresh data directory. No in-place upgrade, network reset or deployment is performed. The default verifier reads v11 proofs. Evaluation gas now includes per-step overhead.

> **What this means for users**: This is the active Phase A security-hardening
> branch that closes the critical consensus, HTTP non-custodial, P2P, and
> address-checksum vulnerabilities present in archived `v0.9.0`. **Build from
> `main` using `make build`** (produces all 7 binaries under `./bin/`; requires
> Go `1.27+`, zero external Go dependencies).

### Historical migration measurements at `4e806a8` (Wire v10)

The following measurements predate v11. For the current local setup see the [source quick start](README.md#unreleased-main--build-from-source-target-v091).

All compatibility statements below were **empirically tested** between tag
`v0.9.0` (`6d13e82`) and `main` (`4e806a8`):

1. **Can `v0.9.0` and `main` nodes peer?**
   **No.** `main` enforces `CurrentProtocolVersion = 10` and
   `DefaultMinPeerVersion = 10` (hard pre-genesis cutover; `v0.9.0` speaks
   `protocol_version = 7`). Empirically verified: a `v0.9.0` node dialing a
   `main` node is rejected at `MsgHello` (`peer_count = 0`).
2. **Can an existing `v0.9.0` `-data-dir` be reused?**
   **No.** Empirically verified: starting `main`'s `noegesis-node` against a
   `v0.9.0` `-data-dir` containing persisted `blocks.log` (height #2, genesis
   `115c0d61...`) immediately exits with code `1`:
   `noegesis-node init error: node: replay persisted block 1: ledger: block prev hash or height mismatch: prev hash mismatch at height 1`.
   Start `main` with a **fresh `-data-dir`** (or archive/remove old `v0.9.0`
   `blocks.log`).
3. **How do old `v0.9.0` wallets and addresses migrate?**
   - **ML-DSA-65 account seed (`master_seed_hex`)**: Empirically verified —
     `main`'s `noegesis-wallet address -wallet <v090-wallet.json>` and
     `noegesis-wallet balance -node ... -wallet <v090-wallet.json>` **succeed**,
     re-deriving the same 32-byte ML-DSA-65 account in canonical BIP-350
     Bech32m (`noe1...`).
   - **Legacy hex address strings rejected**: `main` HTTP APIs reject unchecksummed
     `noe1_<64hex>` / 64-hex addresses with `HTTP 400 invalid checksummed address
     (expected Bech32m noe1...)`. Because `v0.9.0` wrote a legacy `mldsa_address`
     string into `wallet.json`, Python SDK scripts reading `mldsa_address`
     directly from a `v0.9.0` wallet JSON must either re-export a fresh wallet
     via `main`'s `noegesis-wallet keygen` / `devnet-key` or query the Bech32m
     address via `noegesis-wallet address`.
   - **P2MR / WOTS+ root changed**: Empirically verified — for the same
     `master_seed_hex`, `SHA-256 Hash Root` and `P2MR Address` differ between
     `v0.9.0` and `main` because RFC 6962 Merkle leaf/node domain separation
     changed WOTS+ tree hashing. P2MR is currently wallet-layer only (not yet
     active on-chain).
4. **Does testnet / genesis reset?**
   **Yes.** Wire `v9` header fields (`TxCount`, `ValidatorsHash`,
   `NextValidatorsHash`, `EvidenceHash`), on-chain `PolicyHash` commitment, and
   RFC 6962 Merkle domain separation change the genesis hash (`devnet`:
   `115c0d61da127d84...` → `820be1090c255296...`). Fresh genesis is required.
   All pre-mainnet tokens have zero monetary value and never carry over.
5. **Removed custodial HTTP endpoints & client-side replacements** (Consensus Invariant #8):

   | Removed `v0.9.0` Endpoint | Replacement on `main` / `v0.9.1` |
   | :--- | :--- |
   | `POST /api/tx/transfer` | `noegesis-wallet send` (client-signed → `POST /api/tx/submit`) |
   | `POST /api/validator/stake` | `noegesis-wallet stake` (client-signed → `POST /api/tx/submit`) |
   | `POST /api/validator/unstake` | `noegesis-wallet unstake` (client-signed → `POST /api/tx/submit`) |
   | `POST /api/miner/commit` | `noegesis-wallet commit` or `sdk/python/noegesis_miner.py --wallet ...` |
   | `POST /api/miner/bootstrap_commit` | `noegesis-wallet bootstrap-commit` or `sdk/python/noegesis_miner.py --wallet ...` |
   | `POST /api/miner/reveal` | `noegesis-wallet reveal` or `sdk/python/noegesis_miner.py --wallet ...` |
   | `POST /api/miner/train_epoch` | Off-chain training via `sdk/python/` or `cmd/noegesis-miner` |
   | `POST /api/block/produce` | Autonomous BFT (`-dev-solo-validator` or BFT committee) |
   | `POST /api/bounties/create`, `POST /api/bounties/settle` | Removed (violated Invariant #5; deferred to on-chain tx design) |
6. **BFT Validator WAL (`priv_validator_state.json`) upgrade & load-vs-recovery validation boundary** (Round-11 P1 #5 / Round-12 P1 #5):
   - **Load path (`OpenSignStateStore` / `SetSignStatePath`)**: Fail-closed full structural and cryptographic validation of persisted `LockedBlockHex` / `ValidBlockHex` (proposer signature, `TxCount`/`TxRoot`, `EvidenceHash`, `ExamRoot`, `QC == nil`, every `VerifyTx`, every `VerifyEquivocationEvidence`, `ValidPOLPrevotes` against `ValidatorSetAtHeight`), plus mandatory cached proposal signature fields (`LastSignBytesHex` / `LastSignatureHex` / `LastProposalValidRound`) whenever `LastProposalBlockHex` is present. Legacy pre-`#38` WAL files lacking cached proposal signatures are rejected on startup and must be explicitly re-initialized with `noegesis-node init-validator-state` (skipping the in-progress height).
   - **Recovery path (`resetHeightLocked` / `RecoverVoteFromWAL`)**: Replays already-validated in-memory `SignStateStore` state on height transitions rather than re-running full block/tx verification on every height reset; however, any `RecoverVoteFromWAL` failure (e.g. validator key mismatch or corrupted cached vote bytes) now immediately locks out `SignStateStore.LockOutFatal`, halts BFT (`halted = true`), and fires `triggerFatalConsensusStop` rather than silently skipping vote recovery.
7. **Strict `0600` keyfile permission check on `node-identity.json` and validator keys (no silent `chmod`)**:
   Nodes no longer silently `chmod 0600` existing key files on startup. On Unix
   systems, if an existing `node-identity.json` or validator key file has
   group/world permissions (such as `0644`), `noegesis-node` now refuses to
   start (`O_NOFOLLOW|O_NONBLOCK` + `fstat` regular-file/UID/mode check).
   **Action required before upgrading**: run `chmod 600 <data-dir>/node-identity.json`
   (and `chmod 600` on any validator seed/key file).

7. **SDK `testnet`/`mainnet` license gate (breaking CLI change)**:
   `sdk/python/noegesis_miner.py`, `sdk/python/train_ssm_miner.py`, and
   `sdk/python/rsi_agent.py` now **refuse** submissions (including `--resume`
   reveals) on `testnet`/`mainnet` unless a permitted `docs/CONTENT-LICENSE.md §2.1`
   SPDX license is supplied via a `weight_root`-bound `<brain>.noe.meta.json`
   sidecar, `--license <spdx>`, or `--i-have-redistribution-rights <spdx>`.
   Local `devnet` emits a warning only.

8. **Mandatory BFT committee on `testnet`/`mainnet` genesis & startup (`ErrCommitteeRequired`)** (Round-15 P1 #5 — minimal security PR split from `#66`/`#44`, architect-approved prior to `#35`):
   - `BuildFairLaunchGenesis`, `BuildFairLaunchGenesisWithCommittee`, `VerifyGenesisFile` / `LoadGenesisFile`, `noegesis-node genesis`, and `NewDevnetNodeWithConfig` now **refuse** `testnet` and `mainnet` without a non-empty `genesis_committee` (`ErrCommitteeRequired`); single-proposer mode is strictly restricted to `devnet`, and `testnet`/`mainnet` nodes never retain a publicly-derivable `node.Proposer` signing key.
   - **Migration**: Any existing committeeless `testnet`/`mainnet` `genesis.json` is rejected and its `-data-dir` **must be wiped** before re-booting with a committee-bound `-genesis-file genesis.json`. Existing `genesis.json` files that already embed `genesis_committee` keep the **exact same `GenesisHash`** and JSON format and load without changes.

### Added

- The opt-in v11 rehearsal node can run a trusted single-proposer devnet
  with a genesis-bound key, a durable signed-block journal and replay by
  observers. BFT proofs are unavailable in this mode. The default is v10.

- The Wire v11 rehearsal node reports the certified state root, active round
  and observed validator signing heights. Missing observations stay null.
  The existing compare-nodes tool can query verified block commitments.
- Wire v11 rehearsal exports can be checked offline with
  `noegesis-verify-proof --wire-v11`. The verifier requires a local genesis
  anchor and reports `verified` only with a fresh trusted checkpoint.

- The separate Wire v11 rehearsal command can serve loopback status, signed transaction submission, model download and certified provenance. Model export replays a fixed verified tip. The default node remains on v10.

- Empty proposal candidate selection no longer initializes the transaction index under a shared lock.

- Wire v11 item 22 rehearsal includes a separately built operator command for signed genesis, fresh validator initialization, authenticated sync, production and offline winner export. The default binaries remain on v10.

- The opt-in v11 node accepts signed transactions over encrypted peers, bounds both nonce queues by canonical bytes and can produce blocks automatically from certified state and configured exam feeds. The live node remains on v10.
- Wire v11 preparation binds empty devnet committees to a single genesis-authorized block signer and checks signed execution and replay without a QC. This is an isolated execution path. The default node remains on v10.

- Wire v11 cutover preparation builds canonical genesis files from signed validator entries, binds offline verification to the local network ID, mode and policy, and recomputes both genesis commitments for single-proposer devnet. The first epoch uses that verified ledger, checks the local baseline and applies v11 gas and reveal signatures. Certified replay checks signatures, history, phase timing, exam vocabulary and post-state before publication. A separate non-voting v11 sync node verifies and persists certified blocks, restores the evidence pool, and serves late joiners over authenticated connections. The v11 proposal builder derives the signed header from the verified predecessor and executed body. Offline export replays stored certificates to recover winning models and their proofs across committee changes. An opt-in v11 validator restores authenticated proposals, locks and votes from its signing WAL and commits through the shared Tendermint state machine. The live node remains on v10.

- Wire v11 item 21 adds isolated provenance export and offline checkpoint verification. The live node and default verifier remain on v10 until cutover.

- **Wire v11 block rejection and fatal stops (item 17, tests only)**: Check quorum, proposer and body commitments before execution. Reject and re-fetch corrupted relays, and stop signing on a committed execution or storage failure.

- **Wire v11 proposal and synchronization budgets (item 16, tests only)**: Bound signed proposals by both committee sizes, page authenticated history by plaintext bytes, and resume from the reported tip with at most two outstanding requests per node.

- **Wire v11 genesis (item 15c, tests only)**: Rebuild the BFT genesis state and header from the verified document, check both derived hashes and replay the genesis fixture across platforms.

- Wire v11 item 01b adds test-only per-token gas accounting for the full vocabulary and persistent state, with checked totals. Wire v10 retains instruction-only gas until the item 22 cutover.
- Create v10 `node-identity.json` and test-only v11 `node_key.json` via synced, unique temporary files and a no-replace hard link. Test-only Wire v11 now distinguishes typed Hello rejections from unpenalized peer disconnects during the handshake.
- **Wire v11 authenticated connections (item 19, tests only)**: Only tests enable persistent node identity, authenticated peer registration and encrypted transport. Production remains on Wire v10.
- Wire v11 item 13 evaluates gradual bootstrap decay at epoch finalization against the projected committee and its signing windows. This runs only in v11 tests until item 22.
- **Wire v11 block header (item 15a, test-only until item 22)**: Added the 380-byte header codec, ordered WTxID root, separate body and chain commitment checks, and a previous-header entry point for LastCommit validation. Wire v10 is unchanged.
- **Wire v11 state root (item 15b, test-only until item 22)**: Compute the same commitment for genesis and later blocks, including accounts, both staking tracks, signing windows, bans and both committees.
- **Wire v11 stateless unused-field rejection and `VerifyTxV11` (Plan item 04, test-only until item 22 cutover)**:
  - Added `VerifyTxV11(tx *Tx) error` and internal `checkUnusedTxFieldsV11(tx *Tx) error` in `ledger/verify_tx_v11.go` per `SPEC-003 §4.1 #4` and `§4.5.8 #1` (R4), checking in strict order: nil check (`ErrNilTx`) -> unknown type / non-zero or non-nil unused fields across all 7 transaction types (`ErrInvalidTxPayload`) -> `CanonicalTxBytes(tx)` encode check (`ErrInvalidTxPayload`) -> v10 `VerifyTx(tx)`.
  - Wired `VerifyTxV11` into `BondingStateV11.ExecuteBlock` strictly before `dry.ApplyTx` so invalid unused fields, unencodable payloads, and invalid signatures atomically reject the whole block without mutating ledger, bonding, committee, or signing-window state.
  - Added `TestV11_04_*` covering all 7 valid tx types, all 39 normative unused-field cells (including non-nil zero-valued pointers and last-byte `To`), reflection field-partition completeness, validation-order checks (including valid v10 `TxReveal` with leading UTF-8 BOM / invalid UTF-8 rejected at `CanonicalTxBytes` before signature check), atomic execution/assembly rollback, v10 `VerifyTx` lock, and AST production-isolation guard; Wire v10 `VerifyTx`, `Tx.ID()`, mempool, `chain.go`, and goldens remain unchanged.
- **Wire v11 vote gossip (item 20, tests only)**: Authenticated peers exchange round state, majority claims and bounded missing-vote replies. Wire v10 remains the default.
- **Wire v11 encrypted sessions (Plan item 18, test-only until item 22 cutover)**: Added an authenticated X25519 + ML-KEM-768 handshake with ML-DSA-65 signatures and bounded AES-256-GCM frames. PeerNode and the active v10 transport are unchanged.
- **Wire v11 signing-window state update as Step 1 of `ApplyBlock` (Plan item 12, test-only until item 22 cutover)**:
  - Added `SigningInfoV11`, `ErrInvalidSigningInfo`, `BondingStateV11.ApplySigningWindowStepV11`, `BondingStateV11.WindowQualifiedV11`, and `BondingStateV11.CheckSigningInfoInvariantsV11` in `ledger/signing_window_v11.go` per `SPEC-005 §5.2` and `SPEC-003 §3.8.2–§3.8.3 & §4.5.8 #2`.
  - Extended `BondingStateV11` with deep-copied `ValidatorSigningInfo` (empty at Block #0) and wired Step 1 into `ExecuteBlockV11` (and `lastCommit` pass-through into `AssembleBlockV11`) strictly before evidence/transactions/maturity on the atomic `dryBond` clone using `V_{H-1}` from `CommitteeStateV11.ValidatorSetAtHeight(H-1)`, without ever reading `Block.QC`.
  - Added comprehensive unit/adversarial tests (`TestV11_12_*`) including hand-worked ring-buffer golden, independent sliding-window model equivalence across `W=1, 8, 9, 10, 17`, exit/re-entry/tombstone lifecycle, `WindowQualifiedV11` integer boundaries, structural/corruption fail-closed checks, and AST production-isolation guard; Wire v10 behavior, state roots, and goldens remain unchanged.
- **Wire v11 reveal signatures (Plan item 02b, test-only until item 22 cutover)**: Bind the checkpoint count and ordered digest to the reveal signature in both transaction and epoch validation. Wire v10 signing and validation are unchanged.
- **Wire v11 `LastCommit` validation and header commitment (Plan item 11, test-only until item 22 cutover)**:
  - Added `DomainLastCommitEmptyV11`, `DomainLastCommitV11`, `EmptyLastCommitHashV11()`, `ComputeLastCommitHashV11`, `ValidateLastCommitV11`, `NewLastCommitV11`, and sentinel `ErrInvalidLastCommit` in `ledger/lastcommit_v11.go` per `SPEC-003 §4.5.8 #2–#3` and `§4.5.1 #2`.
  - Pure header commitment (`ComputeLastCommitHashV11`) matches both normative golden digests (`EmptyLastCommitHash_v1` and `LastCommitHash_v1_sample`), distinguishes non-nil empty `Votes` from `nil`, and performs no sorting or verification (Case A Pre-Execution Gate); `ValidateLastCommitV11` validates BFT `Block_H.LastCommit` strictly against `V_{H-1}` in normative order `a -> h`, rejecting nil precommits, out-of-order/duplicate votes, and below-quorum weight sums while wrapping both `ErrInvalidLastCommit` and the specific sentinel (`ErrDuplicateVote`, `ErrUnknownValidator`, `ErrInsufficientQuorum`, or `ErrInvalidBlock`) without reading `Block.QC`.
  - Added comprehensive unit/adversarial tests (`TestV11_11_*`), AST guard ensuring zero production references before cutover, and independent vector parity test (`TestV11_11_LastCommitVectorsIndependentParity`); Wire v10 `Block`, `BlockHeader`, `VerifyQuorumCertificate`, gob encoding, state roots, and goldens remain unchanged.
- **Wire v11 exam name validation and unified `ExamRoot v1` (Plan item 06, test-only until item 22 cutover)**:
  - Exported `evalvm.IsValidUTF8` (strict RFC 3629 UTF-8 validator from `evalvm/v11_strict.go`, behavior unchanged) so consensus packages validate UTF-8 without importing `unicode/utf8`.
  - Added `DomainExamRootV1`, `MaxExamNameBytesV11`, `ErrInvalidExamName`, `ValidateExamNameV11`, `CanonicalExamRootV1`, and `EpochEngine.FinalizeFutureRealityV11` in `protocol/exam_root_v11.go` (sharing unexported `finalizeFutureReality` with v10 `FinalizeFutureReality` in `protocol/epoch.go`), plus `BlockExamPayload.ValidateV11` and `BlockExamPayload.CanonicalExamRootV11` in `ledger/exam_v11.go` per `SPEC-003 §4.1 #3–#4` and `§4.5.8 #2` (R6).
  - Added `TestV11_06_*` covering normative and boundary goldens (`"ep1-exam"`, 1-byte `"a"`, 256-byte `"通"×85+"a"`, plus unchanged v10 control), byte-length and UTF-8 edge cases across all 4 entry points, 60-case randomized engine-vs-ledger root parity, atomic engine failure without state mutation, `canaryExam.Name` independence, empty-name rejection (no `"block-exam"` rewrite), and AST production-isolation guard; Wire v10 `ComputeCanonicalExamRoot`, `FinalizeFutureReality`, `BlockExamPayload`, `chain.go`, and goldens remain unchanged.
- **T9 automatic recovery for incomplete trailing `blocks.log` records, strict persisted block decoding, and write-failure poisoning**:
  - `node.DiskStore` and `NewDevnetNodeWithConfig` now automatically detect and recover an incomplete trailing record in `<data-dir>/blocks.log` after acquiring `<data-dir>/LOCK` and before loading `priv_validator_state.json` or starting P2P: only (a) `1–3` trailing header bytes or (b) a valid length prefix (`1..MaxPersistedBlockRecordBytes`) with fewer remaining bytes whose `p2p.DecodeBlock` returns `io.EOF`/`io.ErrUnexpectedEOF` qualify; all preceding complete records are replayed and `VerifyHeaders`-checked first, the incomplete tail is written atomically via `<data-dir>/blocks.log.torn-<offset>-<hash8>.tmp` (`0600`, `fsync` + close + atomic `os.Rename` to `<data-dir>/blocks.log.torn-<offset>-<hash8>` + directory `fsync`; stale `.tmp` files from interrupted recoveries are removed and rewritten automatically; an existing final backup is reused only if byte-identical and otherwise rejected), and `blocks.log` is truncated and `fsync`ed without ever modifying or relaxing `priv_validator_state.json`.
  - Complete persisted records are now decoded strictly via `p2p.DecodeBlockStrict` (rejecting trailing extra bytes with `ErrTrailingBlockBytes`); length-field corruptions (0, oversized, or inflated length whose remaining bytes decode a complete block), non-EOF decode errors on truncated tails, complete-record decode errors (even `io.ErrUnexpectedEOF`), height discontinuities, and replay/`VerifyHeaders` failures fail closed without modifying or creating any file in `-data-dir`.
  - Recovery logs `[NOEGESIS RECOVERY]` (height, offset, bytes, backup path) to stderr and emits an explicit `[NOEGESIS WARNING]` (warning when validators holding one-third or more of voting power show `last_height > torn height`). `noegesis-node init-validator-state` refuses torn `blocks.log` without modifying files (prompting a plain full-node start first); `DiskStore.AppendBlock` rejects torn logs on lazy init and permanently poisons the `DiskStore` (`ErrDiskStoreAppendPoisoned`) through a single unified failure site after any write/sync/close failure to prevent appending behind partial bytes.
  - Added exhaustive unit tests (`node/persist_torn_recovery_test.go`, covering every byte truncation offset of a real BFT record, 120 length-field corruptions, non-EOF Case (b) corruptions, non-recoverable corruptions, atomic backup interruption at every `.tmp`/rename/truncate stage, backup dir-`fsync` ordering before truncate, WAL-ahead warning & runbook verbatim log alignment, and append poisoning), a real-process kill-during-recovery test (`TestT9_RealProcess_KillDuringTornRecoveryAlwaysRecovers`), and multi-process T5 fault scenarios `TestT9A_SingleValidatorTornLogRecoversAndCatchesUp` and `TestT9B_AllFourValidatorsMidWriteCrashSameHeightRecoversLockedHash` (`cmd/noegesis-node/t9_torn_log_fault_test.go`, wired into `make fault-test`), plus operator procedures in `docs/OPERATOR-RUNBOOK.md`.

- **Wire `v11` canonical transaction byte budget (item 03, test-only until item 22)** — Added checked sizing without encoding and a shared 8 MiB limit for v11 block execution and assembly. Wire v10 accounting is unchanged.
- **Wire `v11` canonical transaction encoding and `Tx.WTxID()` (`evalvm/v11_strict.go`, `ledger/tx_v11.go`, `spec/testdata/gen_spec003_v11_vectors.go`, Plan item 02, SPEC-003 §4.5.8 item 1; test-only, not wired into v10 production paths)**:
  Added pure-consensus `evalvm.CanonicalNOEv2Bytes` (strict `.noe` v2 encoding with RFC 3629 UTF-8, leading-BOM, Q8/Q4 alignment, and shape checks matching `miner.EncodeBrainV11` byte-for-byte), `ledger.CanonicalTxBytes` (full injective big-endian serialization of every `Tx` field with explicit `0x00`/`0x01` optional pointer tags and checked unsigned bounds, wrapping unencodable inputs in `ErrInvalidTxPayload`), and `Tx.WTxID()` (`DomainHash("noegesis/v1/wtxid", CanonicalTxBytes(tx))`). Extended `spec/testdata/gen_spec003_v11_vectors.go` with the fourth witnessed vector (`StateRegs=[0]`, `431 B`, `bcc57487...`) and verified independent generator parity across all 5 SPEC-003 §4.5.8 goldens (`120 B`, `120 B`, `304 B`, `429 B`, `431 B`), nil-vs-zero distinguishability, single-field mutation sensitivity across every witness/payload field, and Wire v10 `Tx.ID()` invariance.

- **OS-enforced exclusive data-directory lock (`docs/TECH-TESTNET-PLAN.md` T9; `node/datadir_lock.go`, `node/datadir_lock_unix.go`, `node/datadir_lock_windows.go`, `node/node.go`, `cmd/noegesis-node/main.go`)**:
  - `NewDevnetNodeWithConfig` acquires a non-blocking OS-enforced exclusive file lock on `<DataDir>/LOCK` (`flock(LOCK_EX|LOCK_NB)` with `O_CLOEXEC`/`O_NOFOLLOW` on Linux/macOS; `CreateFile` with `sharemode=0`, non-inheritable handle, and `FILE_FLAG_OPEN_REPARSE_POINT` check on Windows — zero `unsafe`, zero external dependencies) before reading or writing any file in `DataDir`, returning `node.ErrDataDirLocked` when another process or already-open node instance holds the directory.
  - Prevents two validator processes from simultaneously sharing a `-data-dir` (closing the blocker where two processes on one directory double-signed at the same height and corrupted `blocks.log`), blocks `init-validator-state` against an active node's `-data-dir` while holding the lock across WAL initialization, releases the lock on any partial startup error and strictly after `stopBFTLoop()`/`Peer.Close()` during `DevnetNode.Close()`, never unlinks `LOCK` on close (avoiding unlink-vs-open races), and permits immediate restart after abrupt process kill (`SIGKILL` / `TerminateProcess`) because the OS kernel releases the lock automatically.

- **Multi-process 4-validator BFT fault-injection test suite (`docs/TECH-TESTNET-PLAN.md` T5; `cmd/noegesis-node/t5_fault_test.go`, `scripts/ci/run_fault_tests.sh`, `Makefile`, `.github/workflows/ci.yml`)**:
  - Added real multi-process fault tests launching 4 independent `noegesis-node` OS processes with separate `-data-dir` directories, real `0600` ML-DSA-65 `-validator-key` files, real `noegesis-node genesis -network testnet` / `verify-genesis` / `init-validator-state` setup, local deterministic Atom feeds, and a cross-platform pure-Go bidirectional TCP fault-injection proxy mesh (supporting hard link cuts and per-direction FIFO propagation delay).
  - Core CI suite (`TestT5_MultiProcessFaultScenarios`, runs in `make ci` across all 5 platforms): (1) rolling forceful `Kill()` + restart of each validator (`0..3`) with WAL/sign-state recovery and resumed signing; (2) stopping 1 validator while 3/4 quorum continues producing (`compare-nodes` exit `0` on survivors, exit `5` on all 4) then restarting; (3) stopping 2 validators with continuous `20s` height polling (`t5NoQuorumStallObserveDuration`, failing immediately on any height change) and zero fork (`compare-nodes` exit `4`, `diverged=false`, `stalled=true`) then recovering; (4) real OS-level 2-vs-2 TCP partition (`{0,1}` vs `{2,3}`, `peer_count == 1` on every validator, continuous `20s` stall polling with zero fork, blocked reconnects > 0) then healing (`peer_count == 3`) and resuming; (5) heterogeneous real bidirectional network latency (`45ms–80ms` one-way / `90ms–160ms` RTT across all 6 links, all 4 validators signing); (6) brand-new 5th full node joining midway from an empty data directory, syncing from height 0, persisting `blocks.log`, and following live blocks.
  - Extended fault suite (`make fault-test`, skipped during normal `go test` with an explicit reason; enforced with a strict pass/no-skip coverage guard via `scripts/ci/run_fault_tests.sh` and run on every PR in a dedicated `linux/amd64` GitHub Actions job within 10 minutes): (A) `TestT5A_SimultaneousKillAllRestart5x` — 5 rounds of back-to-back simultaneous kill of all 4 validators and joint restart, asserting `>= 3` new blocks and bit-identical pre-kill hashes/state roots for every recorded height across all 4 nodes; (B) `TestT5B_RandomTimingSingleValidatorKill20x` — 20 random-timing kills/restarts of the same validator with logged & `NOEGESIS_T5B_SEED`-reproducible seed, verifying clean boot, catch-up, and resumed signing each round; (C) `TestT5C_HighLatency300msSustained30s` — `300ms` one-way delay on all 6 links with empirically measured proxy RTT `>= 550ms` per link, sustained `>= 30s` block production and signing by all 4 validators with zero fork.
  - Every scenario verifies identical `hash` and `state_root` across all heights `1..commonHeight` on every node via both `noegesis-node compare-nodes -json` and per-height `GET /api/block`, checks read-only `GET /api/validators`, persisted `blocks.log`, and process logs for zero double-sign/equivocation evidence (explicitly allowing the normal `double-sign prevented by persisted priv_validator_state` WAL guard), and includes self-guard unit tests (`TestT5_FaultProxyAndConsistencyGuard`). Zero changes to production node/consensus code, Wire v10 encoding/validity, state root, or golden vectors.

- **Wire v11 full-field evidence hash (`EquivocationEvidence.HashV11`, `ComputeEvidenceRootV11`) and historical-committee evidence validation (`Chain.ValidateEvidenceV11`, `docs/WIRE-V11-PLAN.md` item 05, `SPEC-003 §3.6 & §4.5.8`)**:
  Added test-only Wire v11 full-field evidence hashing under `"noegesis/v1/equivocation-evidence"` (`DomainHashFields` over all 12 fields including both `VoteA.ValidatorAddr` and `VoteB.ValidatorAddr`), RFC 6962 `ComputeEvidenceRootV11`, and shared pool/block `Chain.ValidateEvidenceV11` enforcing strict 1→7 check order (cheap checks 1–5 before ML-DSA-65 verification, strict `RoundB == Round`, `Round <= MaxBFTRound`, `VoteType in {1,2}`, historical `ValidatorSetAtHeight[Height]` pubkey check, stake-independent validity with no `ErrNothingToSlash`, and `(Offender, Height)` `SlashedEquivocations` deduplication); verified golden parity against `spec/testdata/gen_spec003_v11_vectors.go` and real dynamic-BFT committee rotation + `blocks.log` replay (`ledger/evidence_v11.go`, `ledger/evidence_v11_test.go`, `node/evidence_v11_replay_test.go`, `spec/testdata/gen_spec003_v11_vectors_test.go`). Wire v10 evidence hashing, validation, and replay remain unchanged until item 22 cutover.
- **Wire v11 CometBFT Evidence Pool policy, atomic persistence, dry-run isolation, and height-triggered re-gossip (`ledger/evidence_pool_v11.go`, `node/evidence_pool_persist_v11.go`, `p2p/evidence_regossip_v11.go`, `docs/WIRE-V11-PLAN.md` item 05b, `SPEC-003 §3.6 & §3.8.2 #4`; test-only until item 22 cutover)**:
  Added standalone `ledger.EvidencePoolV11` indexed strictly by `Offender` (1 pending entry per offender, calling `ValidateEvidenceV11(ev, EvidenceValidatePool, 0)` on admission, with `EvidenceSourceLocal`/`EvidenceSourceRemote` provenance, architect-ruled same-offender replacement `local > remote` then larger `Height` then keep existing, capacity `256` evicting oldest remote `(min Height, min Offender)` while allowing all-local pools to exceed `256`, post-block pruning clearing executed offenders and `age >= EpochDuration` while retaining evidence omitted under §3.8.2 #4 until expiry, and isolated `CloneForDryRun`), atomic `<DataDir>/evidence_pool.json` persistence (`SaveEvidencePoolV11` via `.tmp` + `fsync` + `rename` + dir `fsync`, deterministic lowercase-hex `(Height, Offender)`-sorted schema v1 JSON, strict fail-closed `LoadEvidencePoolV11` requiring byte-exact canonical JSON encoding and strictly ascending `(Height, Offender)` order and rejecting corruption/unknown fields/schema/non-expiry validation errors without modifying the file while dropping & logging expired/executed entries, and `PersistentEvidencePoolV11.CloneForDryRun`), and local-policy height-triggered re-gossip (`p2p.EvidenceRegossipIntervalBlocks = 10`, `SelectEvidenceForRegossipV11`, `PeerNode.RegossipEvidenceAtHeightV11` respecting `SignalClose`/`Close`), plus full test coverage `(a)–(j)` including dynamic H+2 handover `Height = tip+1` validation and a repo-wide AST guard confirming zero production references; Wire v10 evidence pool, validation, goldens, and production paths remain unchanged.
- **T9 graceful `SIGTERM`/`os.Interrupt` shutdown & BFT timer callback drain (`p2p/bft_consensus.go`, `p2p/peer.go`, `node/node.go`, `node/bft_runner.go`, `node/synapse.go`, `cmd/noegesis-node/main.go`, `cmd/noegesis-node/signals_*.go`)**:
  - Tracked all three `time.AfterFunc` BFT round-timer callbacks (`propose`, `prevote`, `precommit`) under `p.bftMu` (`timersClosed` / `activeTimerCallbacks` / `timerCallbacksDone`) so `PeerNode.Close()` prevents new timers, stops pending timers, and waits for any already-running callback without holding `bftMu` or `chainMu` and without racing `sync.WaitGroup.Add` vs `Wait`. `DevnetNode.Close()` signals shutdown immediately (canceling open `/synapse/stream` SSE connections, outbound Synapse relay HTTP requests, and blocking `ProposeBFTBlockOverP2PForRound` waits), stops BFT/P2P loops, drains active timer callbacks and in-flight disk writes, saves `peers.dat`, and releases `<data-dir>/LOCK` strictly last so zero files in `-data-dir` are modified after `Close()` returns.
  - Added graceful `SIGTERM` (Unix) / `os.Interrupt` signal handling to `noegesis-node run` registered strictly after `NewDevnetNodeWithConfig` completes (startup replay retains OS default signal termination, backed by torn-log recovery): logs start/complete lines, enforces an 8-second total timeout (reporting the stalled step on stderr and exiting `1`), exits non-zero immediately on a second signal, returns `1` on any pre-existing fatal consensus error or `Close()` error (never recording normal shutdown as fatal), and guarantees `dn.Close()` runs on every `run` return path including HTTP port-already-in-use bind errors.
  - Aligned `docs/examples/noegesis-node.service` (`TimeoutStopSec=10s`), `docs/examples/com.noegesis.node.plist` (`ExitTimeOut=10`), `docker-compose.yml` / `docker-compose.bft.yml` (`stop_grace_period: 10s`), and `docs/OPERATOR-RUNBOOK.md` with the 8-second graceful shutdown budget; added unit tests (`p2p/bft_timer_close_test.go`, `node/t9_close_order_test.go`, cross-platform injectable-signal tests in `cmd/noegesis-node/t9_graceful_shutdown_test.go`) and Unix 4-process `SIGTERM` rolling-20× and simultaneous-all-4 restart tests (`cmd/noegesis-node/t9_sigterm_unix_test.go`).

- **Read-only committed block commitment API (`GET /api/block?height=<h>`) and cross-node consistency CLI (`noegesis-node compare-nodes`, `docs/TECH-TESTNET-PLAN.md` T4; `node/snapshot.go`, `node/server.go`, `node/compare_nodes.go`, `cmd/noegesis-node/main.go`)**:
  - Added lock-free `O(1)` read-only `GET /api/block?height=<h>` backed by an append-only 256-entry paged commitment table in `nodeSnapshot` (zero `n.mu`, zero chain scan, bounded response `<= 4 KiB`), returning `height`, full 64-hex `hash`, full 64-hex `state_root`, and `genesis_hash` (`404` on uncommitted height, `400` on invalid/missing height) without modifying any existing HTTP endpoint.
  - Added GET-only, zero-key `noegesis-node compare-nodes` subcommand (`-nodes` / positional URLs, `-observe` default `60s` / `>= 6x` target block interval, `-max-lag`, `-timeout`, `-max-total`, `-json`) with strict response-body, redirect, per-request, and `10m` total-duration caps: validates URLs before splitting `-nodes` or issuing requests (rejecting `'@'` anywhere in any URL and emitting only 1-based argument index + fixed reason without echoing invalid URLs or stdlib parse errors) and validates `-observe < effective max-total` before issuing requests (exit `2`), verifies lowercase-normalized `genesis_hash` and `protocol_version` agreement before and after observation (exit `2` on mismatch or mid-observe chain switch), detects chain-wide stall, single-node stall (height unchanged while max reachable height advances `>= 2` blocks), height regression, and per-node lag `> -max-lag` (exit `4`), compares full lowercase-normalized `hash` and `state_root` at the lowest common reachable height with binary search to the earliest divergence height (reporting an explicit undetermined upper bound in text and JSON if a node fails mid-bisection; exit `3`), escapes control chars/newlines and caps error bodies at `256` bytes before terminal output, and flags unreachable/timed-out/malformed/non-200/incomplete responses (exit `5`); when multiple issues coexist, all are printed with exit-code priority `3 > 5 > 4`.

- **Read-only BFT & state-root observability on `GET /api/status` (`docs/TECH-TESTNET-PLAN.md` T3; `p2p/status.go`, `p2p/bft_consensus.go`, `node/snapshot.go`, `node/server.go`, `node/node.go`)**:
  Added `state_root` (committed tip header `StateRoot`), `bft_active`, `current_round` / `current_step` (strictly read from `PeerNode.BFTRoundState()` without acquiring `n.mu`, omitted when BFT is inactive or the consensus engine has not entered `height+1` rather than reporting a fake `0`), and `validator_signing` (each active validator's monotonic max committed signing height across persisted block QCs and in-memory verified precommits voting for committed blocks, including late precommits archived in `LastCommit` that missed a block's QC; `null` means this node has not observed a verified commit signature from the validator—not that the validator never signed—and because archived late precommits are in-memory only, `last_signed_height` may temporarily fall back to persisted QC heights after restart); bounded `/api/status` output via `MaxStatusValidators = 256` (with `validator_count` and `validator_signing_truncated`) and `MaxStatusKnownPeers = 64` (with `known_peers_total` and `known_peers_truncated`), keeping responses strictly under `MaxStatusResponseBytes = 64 KiB`. Zero changes to Wire v10 validity, encoding, state root, goldens, or P2P send paths.

- **Wire `v11` `PolicyHashV3` & `SunsetPolicyParams` validation (Plan item 07, SPEC-003 §3.8.1 / SPEC-005 §5.2; test-only, not wired into v10 production paths)**:
  Added standalone `protocol.SunsetPolicyParams`, `protocol.PolicyHashV3`, `protocol.ValidatePolicyV3`, and `PhaseDurations.EpochDurationChecked` in `protocol/policy_v3.go` with 128-bit `bits.Mul64` overflow protection on `SunsetMinValidators * MinValidatorStakeNoets`, moved `MinValidatorStakeNoets` to `protocol` (with `ledger.MinValidatorStakeNoets` aliased to it), and verified both SPEC-003 §3.8.1 v3 golden vectors and all parameter bounds in `protocol/policy_v3_test.go`; Wire v10 `NichePolicy`, `PolicyHash()`, and `Validate()` remain byte-for-byte unchanged.
- **Wire `v11` non-spendable bootstrap weight accounting, dual unbonding queues, slashing, and permanent tombstoning (`protocol/policy_v3.go`, `ledger/bonding_v11.go`, `ledger/bonding_v11_test.go`, `docs/WIRE-V11-PLAN.md` item 09, `SPEC-003 §3.6 & §3.8.2 #1–#5`, `SPEC-005 §5.2`; test-only until item 22 cutover)**:
  Added `protocol.MaxBootstrapVotingPower = 10_000_000_000_000` alongside `MaxTotalVotingPower`, `ledger.ErrValidatorTombstoned`, and standalone `ledger.BondingStateV11` reusing `protocol.Ledger` for real NOE accounting while tracking non-spendable genesis bootstrap weight (`BootstrapInitialStakes`, `BootstrapValidatorStakes`, `BootstrapUnbondingQueue`, `InitialBootstrapWeight`, `TotalBootstrapBurned`, `BootstrapDecayStep = 0`), `TombstonedValidators`, and `SlashedEquivocations`: enforces zero-premine genesis bounds `MinValidatorStakeNoets <= InitialBootstrapWeight <= min(MaxBootstrapVotingPower, S_handover)` with overflow checks, overflow-checked `ActivePower`, tombstone-before-balance NOE-only stake floor checks, bootstrap-first mixed unstaking (`UnlockHeight = blockHeight + EpochDuration`) with combined-`ActivePower` remaining-stake floor, post-tx maturity (NOE unlocks to `Balances`; bootstrap permanently burns into `TotalBootstrapBurned`), floor-rounded 10% NOE proposer bounty / 100% self-slash burn / 0-bounty bootstrap burn with zero-stake tombstoning, atomic intra-block `Evidence -> Transactions -> Maturity` execution, independent dual conservation (`CheckDualConservation`), and full deep-copy `Clone()`; verified via tests `(a)–(i)` including 3×10,000-step randomized non-convertibility fuzzing and a repo-wide AST guard confirming zero production references, leaving Wire v10 bonding, `protocol.Ledger`, state root, and goldens unchanged.
- **Wire `v11` active committee selection, `H+2` height transition, whole-block non-empty invariant, and block assembly (`ledger/committee_v11.go`, `ledger/bonding_v11.go`, `docs/WIRE-V11-PLAN.md` item 10, `SPEC-003 §3.8.2 #3–#4, §4.5.1 #3–#4, §4.5.8 (a)`; test-only until item 22 cutover)**:
  Added `ledger.ErrTotalVotingPowerExceeded`, pure `ledger.SelectActiveValidatorsV11` (filtering non-tombstoned `ActivePower > 0` candidates, overflow-checked total-power sum across ALL candidates including rank `> 256` against `protocol.MaxTotalVotingPower`, fail-closed `ValidatorPubKeys` verification, deterministic `(ActivePower desc, Address asc)` top-`256` truncation into a canonical address-sorted `ValidatorSet` with zero `ProposerPriority`), defensive `pubKey`/`MaxTotalVotingPower` guards in `BondingStateV11.ApplyValidatorStake`, standalone `ledger.CommitteeStateV11` (`NewCommitteeStateV11`, `ValidatorSetAtHeight` over `(Tip-EpochDuration, Tip]` + `Tip+1`, deep `Clone`), atomic `ledger.ExecuteBlockV11` (enforcing `blockHeight == Tip+1`, whole-block `ErrEmptyValidatorSet`, `History` pruning `<= blockHeight-EpochDuration`, `H+2` promotion, and `WithPrioritiesFrom(oldNext).CopyIncrementProposerPriority(1)`), and local `ledger.AssembleBlockV11` (returning `ErrEmptyValidatorSet`-rejected evidence in `deferredEvidence`); verified via `TestV11_10_*` `(a)–(j)` and repo-wide AST guard with Wire v10 committee rotation, state root, and goldens unchanged.
- **Wire `v11` canonical genesis document & `gentx` verification, `ErrCommitteeRequired` → `ledger.ErrEmptyValidatorSet` rename, and shared bootstrap weight validation (`protocol/policy_v3.go`, `ledger/bft.go`, `ledger/bonding_v11.go`, `node/genesis_v11.go`, `node/genesis_ceremony.go`, `node/node.go`, `docs/PUBLIC-TESTNET.md`, `docs/WIRE-V11-PLAN.md` item 08, `SPEC-003 §3.8.2`; v11 verifier test-only until item 22 cutover)**:
  Added `protocol.MaxActiveValidators = 256` alongside `MaxBootstrapVotingPower`/`MaxTotalVotingPower`, `ledger.ErrCommitteeTooLarge` alongside `ErrEmptyValidatorSet`, extracted shared `ledger.ValidateBootstrapGenesisWeightsV11` from `NewBondingStateV11` (`#127`) for identical reuse by both item 09 and item 08, replaced all `ErrCommitteeRequired` references across `node/` code/tests and `docs/PUBLIC-TESTNET.md` with `ledger.ErrEmptyValidatorSet` (deleting `ErrCommitteeRequired` with no alias, guarded repo-wide), and implemented `GenesisFileSpecV11`, `GenesisDocV11`, `GenesisValidatorTx`, `CanonicalJSONV11`, `GentxDigestV11`, `SignGentxV11`, `GenesisDocHashV11`, `ScanStrictGenesisJSONV11`, and `VerifyGenesisFileV11` (4 MiB cap, strict raw JSON token scanning for BOM/duplicate/unknown/case-variant keys/unsafe integers `> 2^53-1`, byte-exact canonical round-trip, forbidden `Cc`/`Zl`/`Zp`/`Bidi_Control` rune rejection, structured `external_anchor`, strict lowercase hex, canonical lowercase bech32m address, committee-size bounds `<= 256` before all ML-DSA-65 verifications with empty-committee devnet exemption, `ValidatePolicyV3` + `PolicyHashV3` match, fail-closed `gentx` verification, and `genesis_committee_hash`/`genesis_doc_hash` recomputation; `genesis_state_root`/`genesis_hash` value recomputation deferred to item 15c); verified against normative `spec/testdata/spec003_v11_genesis_golden.json` (`22,407` B, `SHA-256 = 22df1c85...3364`), tests `(a)–(j)`, and repo-wide AST guard. Wire v10 genesis ceremony, `deriveFairLaunchProposer`, and v10 goldens remain unchanged.

- **Wire `v11` `.noe` v2 strict input validation (`evalvm/v11_strict.go`, `miner/codec_v11.go`, `sdk/python/noegesis_miner.py`, Plan item 01, SPEC-006 §6.1 / §6.1.1; test-only, not wired into v10 production paths)**:
  Added standalone Wire v11 strict validators (`evalvm.ValidateBrainStrictV11`, `miner.DecodeBrainV11` / `DecodeBrainWithLimitV11` / `EncodeBrainV11` / `WriteBrainV11` delegating to existing v10 codecs without duplication, and optional `strict_v11=False` flag on Python `decode_brain_noe` / `encode_brain_noe`) enforcing leading UTF-8 BOM rejection and `Q8_B32` (`cols % 9 == 0`) / `Q4_B32` (`cols % 5 == 0`) alignment on both decode and encode; added shared cross-language corpus `evalvm/testdata/noe_v2_codec_corpus.json` verified identically by Go (`miner/codec_v11_test.go`) and Python (`sdk/python/test_weight_root_v2.py`) plus byte-exact round-trip checks on all valid vectors and `site/brains/gen{0,1,2}.noe`. Wire v10 `DecodeBrain`, `Brain.Validate`, `WeightRootV2`, and `site/vm.js` remain untouched.

- **Incremental HTTP snapshot (`crypto.Trie32`), complete compiler-enforced counted encapsulation (`internal/counted`), O(1) append-only CoW `BlockLog.Clone`, lock-free `atomic.Uint64` work counters, `MempoolEvent` stream with explicit `MempoolEventReason`, `TxLookupLimit`, full-sum `CheckConservationFull` & library-enforced `BlockRange`**
  (Round-8 P0 #3, Round-9 P0 #2, Round-10 P0 #4, Round-11 P0 #3, Round-12 P0 #3, Round-13 P0 #3, Round-14 P0 #3 & Round-15 P0 #4, pending architect re-verification):
  Added zero-dependency immutable structurally-shared 16-way compressed radix trie
  `crypto.Trie32` instrumented with lock-free `atomic.Uint64` `Trie32NodeVisitCount`
  in `crypto/hash_metrics.go` (eliminating global mutex serialization on parallel
  HTTP snapshot reads, verified via `crypto/audit_r13C_trie_contention_test.go`,
  with `Trie32Iter.Next()` flushing visits on every step so early exit never drops
  counts: `TestR13_P0_3_Trie32IterEarlyExitFlushesVisits`), powering incremental
  `O(touched × log16 N)` **HTTP `nodeSnapshot`** account state and height-segmented
  `TxLookupLimit` (`DefaultTxLookupLimit = 65_536`) `txID` snapshots in `node/snapshot.go`;
  encapsulated ALL protected chain, mempool, and node collections (`Chain.blocks`,
  `Chain.txIndex`, `Chain.txIndexQueue`, `Chain.stateRootBuckets`,
  `DevnetNode.txIndexQueue`, `mempoolIndex.byID`, `mempoolIndex.pendingByAcct`,
  `mempoolIndex.queuedByAcct`, `mempoolIndex.pendingTails`,
  `mempoolIndex.acctTotalCost`, `mempoolIndex.pendingTailHeap`,
  `mempoolIndex.queuedHeap`) into compiler-enforced container types in repo-level
  `internal/counted` (`BlockLog`, `HashMap`, `AddressMap`, `AccountNonceMap`,
  `IndexedHeap`, `FIFOQueue`, `StateRootBuckets`) with dedicated unit tests
  (`internal/counted/counted_test.go`): `BlockLog.Clone()` uses an `O(1)` append-only
  copy-on-write shared read-only prefix (deleted unused `SetLast`/`overrides`;
  parent MUST NOT be mutated concurrently while clones live) with
  `CommitFromOverlay` keeping the live chain flat (eliminating `O(history)` copies in
  `CloneForProposal` — `1k→1M` blocks stays `1.00x` alloc bytes in
  `ledger/audit_r14C_counted_escape_test.go`), `HashMap.ForEachSorted` and
  `AddressMap.ForEachSorted` charge full `N` keys up-front before early-break,
  `AccountNonceMap` charges `MempoolAcctStepCount` up-front on ALL 4 sorting iterators
  (`SortedAccountNonces`, `ForEachAccountEntrySorted`, `SortedAccounts`,
  `ForEachAllAccountsSorted`), and `TestA4ConsensusInvariantsASTGate` auto-derives
  all non-test packages importing `ledger` or `internal/counted` and forbids
  `reflect`/`unsafe` imports across all of them; tightened runtime gates to exact
  constants (`produceWork.BlockIterSteps == 25`, `produceWork.MempoolByIDSteps == 0`,
  `publishWork.BlockIterSteps == 50` from `BlockAt` + `BlockSummaryAt` per block,
  `submitWork.MempoolByIDSteps == 0 && MempoolAcctSteps == 0`) AND exact
  mempool-scaled produce bounds across `N ∈ {16, 128, 512}` (`6*N` `MempoolAcctSteps`
  for all-pending multi-tx inclusion, `5*N+1` for 1-pending + `(N-1)`-queued, `byID==0`,
  `blk==1` in `TestR15_P0_4_ProduceBlockExactMempoolAcctSteps` and
  `TestR8_P0_3_RealisticScale2kTo200kAccountsAnd100kHistoricalTxs`);
  added a lossless `ledger.Chain` `MempoolEvent` stream with explicit `MempoolEventReason`
  (`Included` / `Evicted` / `Replaced` / `Moved`, preserved across `commitFromClone`) and
  refreshed stale non-`included`/non-`pending` `TxStatuses` entries back to `"pending"` on
  `MempoolEventAdded` re-admission without pushing duplicate `"pending"` entries into
  `RecentTxStatuses` (`node/audit_r12C_readmit_test.go`, `node/audit_r13C_recentdup_test.go`,
  `node/audit_r11C_mempool_events_test.go` with follower-applied `incB` passing across seeds
  `1, 9, 11, 20261210` with 0 mislabels); removed all wall-clock gates in
  `TestR9_P0_2_FullMempool4096SubmitAndDropAreO1UnderLock` and
  `TestR8_P0_3_RealisticScale2kTo200kAccountsAnd100kHistoricalTxs` (wall-clock timings
  logged for diagnostics only) and gated strictly on real execution-point
  `WorkCounters` + `TotalAlloc` ratios over `2k → 200k` accounts and real `ApplyBlock`
  historical transactions (`100,352` txs in non-race; `10,240` txs under `-race` CI
  unless `NOEGESIS_FULL_100K_SCALE=1`); used `main`'s `O(log N)` indexed min-heaps
  for pending/queued eviction (`ledger/audit_r11C_evict_heap_test.go`); retained an
  independent full-sum `CheckConservationFull()` walk in `Chain.VerifyChain()` and
  tests; protected committed (`included`) tx status from ever being overwritten by
  `rejected`; removed the caller-supplied `maxBlocks` parameter from
  `ledger.Chain.BlockRange(from, to)` so `DefaultMaxBlockRange = 128` is strictly
  enforced by the library. *Honest complexity boundary*: block production and block
  validation (`ProduceBlockWithExam` / `ApplyBlock`) remain `O(accounts)` (~0.9 ms at
  2k accounts vs ~8.5 ms at 200k accounts) because `BlockHeader.StateRoot` hashes the
  flat serialized account table; a Merkle state trie is deferred to a separate spec
  after Wire `v11`.

- **Round-8 P2 #12 / Round-10 P1 #5 / Round-11 P1 #6 / Round-12 P1 #4 cross-package security & Bitcoin Core `addrman` hardening** *(pending architect acceptance)*:
  - **Key-file & `node-identity.json` hardening (`node/`)**:
    Unix key opens (`ValidatorKeyFromFile` and `LoadOrCreateNodeIdentity`) now
    use `O_NOFOLLOW|O_NONBLOCK` + `fstat` regular-file/mode `0600`/UID checks
    (no silent `chmod` on load); Windows POSIX permission subtests use explicit
    `t.Skip(...)` with documented rationale.
  - **Bitcoin Core `addrman` two-table PEX (`p2p/pex_addrman.go`, `p2p/discovery.go`, `p2p/reconnect.go`, `p2p/peer.go`, `p2p/peers_file_*.go`) & single-flight validator-set cache (`p2p/bft_consensus.go`)**:
    Replaced flat `knownAddrs` with Bitcoin Core's two-table `addrman`
    (`new`: 1024 buckets × 64 slots, 64 buckets per `/16` IPv4 or `/32` IPv6
    source group, single collapsed `"loopback"` group — never per `ip:port` —
    and `IsTerrible`-only eviction; `tried`: 256 buckets × 64 slots, 8 buckets
    per address group, populated exclusively via `MarkGood` with full Bitcoin
    Core **test-before-evict**: 4h `ADDRMAN_REPLACEMENT` keeping recent
    occupants without probing, 60s failed-probe grace, 40m `TEST_WINDOW`
    skipping re-probes of occupants tried within the last 40 minutes, and a full
    P2P `MsgHello` handshake probe rejecting bare TCP, wrong genesis, and
    stateless echo servers); removed all direct dialing from `MsgPeers`
    (addresses enter `addrman` only and all outbound PEX dials go exclusively
    through `addrman.SelectMany()` in `p2p/reconnect.go`); aligned
    `IsRoutableIP`/`IsRoutableAddr` with Bitcoin Core `CNetAddr::IsRoutable`
    (rejecting `0/8`, `127/8`, `169.254/16`, `224/4`, `240/4`, `255.255.255.255`,
    RFC 2544 `198.18/15`, RFC 5737 `192.0.2/24` / `198.51.100/24` /
    `203.0.113/24`, `::`, `::1`, `fe80::/10`, `ff00::/8`, `2001:db8::/32`,
    `2001:10::/28`, `2001:20::/28`, `fec0::/10`, embedded-IPv4 recursion for
    `6to4` `2002::/16` / `NAT64` `64:ff9b::/96` / IPv4-compatible `::/96`, and
    RFC1918/CGNAT/ULA unless operator-enabled via `-p2p-allow-private-addrs`);
    restricted PEX and `ValidatePeerAddr` strictly to IP literals (rejecting
    wildcard DNS hostnames); replaced JSON `peers.dat` with compact fixed-size
    binary format (`NPX3` v3: 44B header + 52B/entry + 32B SHA256d trailer,
    derived `MaxPeersFileBytes = 4,259,916` fitting all 81,920 IPv4/IPv6
    entries), enforcing `O_NOFOLLOW`/`Lstat` symlink refusal, `0600` Unix
    permissions, and per-entry `IsRoutableIP` filtering on `Load`, lock-free
    disk writes (snapshot under `peersMu.RLock`, atomic write outside `peersMu`
    under `peersSaveMu`), periodic persistence in the reconnect loop, and
    fail-loud error reporting; serialized `activeConsensusContext` cache misses
    via single-flight `valSetFillMu`.
  - **Protocol sampling test alignment (`protocol/`)**:
    Routed `TestSpec004AppendixAChiSquaredMillionDocs` directly through the
    production `protocol.SelectWeightedDocs` function. *(Note: un-specced
    validity/state changes — `.noe` v2 BOM rejection, `CreditGenesis` cap,
    128-bit `SlashBondWithBountyBps`, `ParseAddress` whitespace removal, and
    forced P2MR height-4 CLI policy — are excluded from this PR and tracked
    under Wire `v11` SPEC PR `#35`.)*
- **SDK client-side pre-submit & `--resume` content license gate**
  (`docs/CONTENT-LICENSE.md` P1 #1 / Round-11 P2 #8, single-concern SDK PR):
  `sdk/python/noegesis_miner.py`, `sdk/python/train_ssm_miner.py`, and
  `sdk/python/rsi_agent.py` enforce `docs/CONTENT-LICENSE.md §2.1` before both
  commit and `--resume` reveal: `<brain>.noe.meta.json` sidecars are
  cryptographically bound to the decoded `.noe` binary's `weight_root` (foreign
  or unbound sidecars are refused); `--license` cannot silently override a
  conflicting sidecar (explicit `--i-have-redistribution-rights <spdx>`
  attestation is required); `unknown`, unlisted, or non-exact-`devnet`
  submissions fail closed on `testnet`/`mainnet` and warn only on `devnet`.

- **Pending-quorum fetch scheduling, IPv6 `/32` timeout grouping vs `/64` bad-peer cooldown, atomic `FatalLatch`, CSPRNG fail-closed & `make stress-race` timeout**
  (`#50` follow-up / Round-15 P0 #3 & Round-16 #72):
  - Split IPv6 fetch key granularity: `fetchRemoteGroupKey` aggregates non-loopback IPv6 by plain `/32` prefix (collapsing `/48` reconnect churn into one timeout group; unlike Bitcoin Core `addrman`, it does not extract embedded IPv4 addresses for 6to4/Teredo/NAT64), while `fetchBadPeerKey` uses IPv6 `/64` so one bad host does not cool down unrelated `/64` neighbors in the same `/32`; preserved `::1` loopback verbatim (and stripped IPv6 zones).
  - Replaced strict `minGroupTimeouts` layering with **alternating slot allocation** (one slot to the least-timeouts layer collapsed to one representative per group with one-pass cross-height global demotion yield on a dedicated fresh-ring cursor, alternating with one slot to the least-recently-asked online already-asked group ignoring timeout count), bounding wait time for any online asked group to `~2 × (groups asked at this height, including returning groups)` under fresh-subnet churn while keeping same-IP reconnects collapsed to a single group slot (`<= 2*k - 1` for `k` fixed attacker groups), and resetting a group's global timeout counter to `0` on valid block delivery.
  - Replaced global `pendingFetchBadPeers` clearing with **per-key expiring cooldowns** (`25 -> 50 -> 100 -> 200` ticks = `5s..40s` exponential doubling per strike at the same height), ignoring duplicate marks until expiry, retaining strike history in a 1,024-entry LRU and rotating equal-timeout representatives clockwise, and pruned disconnected `connID`s from `pendingFetchConnTimeouts` to bound per-height state under churn.
  - Closed the `SignStateStore.LockOutFatal` vs `AttachFatalLatch` race by holding `s.mu` across latch lookup & recording (`0/3000` lost fatals in `TestAuditR15B1_LatchRace`), with callbacks still invoked outside all locks.
  - Removed the public node-ID fallback on OS CSPRNG failure in `p2p` (`TryNewPeerNodeWithLock` returns `ErrCSPRNGUnavailable`; `NewPeerNodeWithLock` panics fail-closed).
  - Added explicit `-timeout 25m` (`< 30m` CI job limit) to `Makefile` `stress-race`, updated its `Makefile` help text to the measured `~10-11 min` local runtime, and parallelized/accelerated the four slow `p2p` audit tests without weakening assertions.
- **Sync `docs/status/consensus-evidence.md` factual implementation notes & repro commands to Wire `v10`**
  (`consensus-evidence.md` review / Round-12 P2 #11):
  Updated `docs/status/consensus-evidence.md` to current `Wire v10` (`v8 → v9 → v10`
  progression), synced §1 (`635c431`/`3e7ffbc`/`99ded07`), §3
  (`TestR8_P1_8_FullPoolSubmitTxDeterministicWorkBounds`), and §5
  (`152c7f9`/`a523880` resolved vs remaining Phase B gaps), added verified
  `go test` repro commands for every section, and kept all acceptance verdicts
  strictly in `docs/ARCHITECTURE-DIRECTION.md §5`.

- **Whole-block local re-encoding admission/production gate & decoupled `blocks.log` reload limit**
  (Round-15 P0 #2 / Round-16 III #1 — closes Wire v10 uncommitted-field padding restart-brick attack):
  - Bound sync and missing-block fetch by the full encoded record plus its frame tag. Proposal bodies reserve space for the signed envelope, one QC or POL vote per active validator, and 4 KiB of framing/metadata safety slack, while `p2p/wire.go` `init()` primes gob type IDs deterministically so every honest node measures the exact same encoded size regardless of process history. Local WAL recovery keeps structural and signature validation without a network size gate.
  - Price signed transactions at wire size for local admission and packing. Defer entries that do not fit alongside the exam and evidence, continuing with other senders. Keep v10 validity and fee ordering unchanged. Relay committed tips outside connection readers so simultaneous large writes do not block reciprocal reads.
  - Decoupled `node.DiskStore.LoadBlocks()` single-record reload cap (`node.MaxPersistedBlockRecordBytes = 32 MiB`) from `p2p.MaxFrameBytes` (`16 MiB`) while keeping `AppendBlock` free of independent size rejection. Incorporated `node/audit_r15B2_name_padding_test.go`, `p2p/audit_r15B2_stage_test.go`, and `p2p/r15_p0_2_block_size_gate_test.go`.
- **Round-10 P2 #8 & Round-11 P2 #7 (`#40` follow-up) — deny-by-default `fmt` whitelist AST gate, lock-free `atomic.Uint64` counters & runtime alloc-byte mempool work guards** *(pending architect acceptance)*:
  - Rewrote the consensus `fmt` AST gate in `ledger/invariants_test.go` from a blacklist to a strict deny-by-default whitelist: every formatted argument must recursively unwrap to basic integer, `bool`, `string`, `[]byte`, or fixed-size `[N]byte` values (no nested/unexported-field method exemptions); `error`/`fmt.Stringer` is allowed strictly at top level with `%v`/`%s`/`%q`/`%x`/`%X` (and `%w` strictly in `fmt.Errorf`, never `fmt.Sprintf`/`fmt.Appendf`); incorporated verbatim `ledger/audit_r10F_gate_test.go` (4/4 pass) and `ledger/audit_r11F_fmtgate_test.go` (14/14 escapes caught).
  - Moved `crypto.VerifyCallCount()` / `crypto.DomainHashCallCount()` to lock-free `atomic.Uint64` in dedicated `crypto/hash_metrics.go` (narrowly exempted for `sync/atomic` only on that single file in the consensus AST gate), eliminating parallel mutex contention (`crypto/audit_r11F_dhcost_test.go`).
  - Tightened `ledger/mempool_txpool_test.go` to exact `DomainHash` counts (`4` on `TxTransfer` admission/post-verify rejection, `2` on duplicate-ID fast-path), added queued full-pool rejection and duplicate-ID resubmit work guards, and incorporated verbatim runtime allocation-bytes ratio guard `ledger/audit_r11F_workalloc_test.go` (`mutF`/`mutG`/`mutH`/`mutI` verified RED).
- **On-chain weight license policy, release/Docker `LICENSE` bundling & `site/brains/*.noe.meta.json` sidecars**
  (`LICENSE` review):
  Added `docs/CONTENT-LICENSE.md` documenting permitted redistributable weight
  licenses, restricted/non-commercial handling, submitter responsibility, and a
  design-only proposal for a declarative `LicenseSPDX` field in `TxReveal` (no
  consensus code changes prior to review); bundled `LICENSE` into
  `scripts/ci/build_release.sh` (`dist/LICENSE`, `SHA256SUMS.txt`),
  `.github/workflows/release.yml` (`attest-build-provenance`), and `Dockerfile`
  (`/usr/share/doc/noegesis/LICENSE` + `org.opencontainers.image.licenses="MIT"`,
  verified by `scripts/ci/docker_e2e.sh`); added `site/brains/gen{0,1,2}.noe.meta.json`
  sidecars, website footer `MIT License` links, mining license reminders in
  `README.md`/`docs/PUBLIC-TESTNET.md`, and patent-grant rationale in
  `CONTRIBUTING.md`.
- **Cross-language `.noe` v2 decoder parity across Go, Python, and JavaScript**
  (`SPEC-006 §6.1.1`, Round-7 P1 #10, pending architect acceptance — JS BOM / `weightID` parity follow-up tracked in Round-8 P2 #12):
  Unified strict `.noe` v2 container validation across `miner/codec.go`,
  `sdk/python/noegesis_miner.py`, and `site/vm.js`: enforced `NameLen <= 1024`
  and strict valid UTF-8 names (`utf8.Valid`, Python `utf-8`, JS
  `TextDecoder("utf-8", { fatal: true })`), added full `decode_program`
  bytecode validation in Python (rejecting truncated or trailing bytes inside
  `Program`), and aligned `ProgLen` / `NumTensors` / `uint32` shape-overflow
  bounds across all three decoders with shared parity tests.
- **`SPEC-004` Appendix A pure weighted-sampling library & multi-select distribution tests**
  (`SPEC-004 Appendix A`, Round-7 P1 #9, pending architect acceptance — first-draw χ² library reuse follow-up tracked in Round-8 P2 #12):
  Moved Turner (2010) Q62 `log2` + 128-bit cross-multiplication weighted
  sampling into pure library functions in `protocol/exam_sampling.go`
  (`NegLog2Q62`, `CompareWeightedKeys`, `RankWeightedDocs`, `SelectWeightedDocs`,
  not wired into ledger while Phase B stays frozen); enforced `MaxDocBytes < 2^60`
  in `ExamOracleParams.Validate()` and sampling helpers; removed `"ungrindable"`
  wording in `SPEC-004` Appendix A (documenting the last-revealer 1-bit
  withholding bias) and added full without-replacement Plackett–Luce
  permutation goodness-of-fit tests.
- **Unified trailing short-batch handling & `StepByteLens`-bound `TraceRoot`**
  (`SPEC-004 §6.1`, Round-7 P1 #8, pending architect acceptance — zero-byte cross-batch / `MaxDocBytes` follow-up tracked in Round-8 P2 #11):
  `EvaluateRawBytes` (both native 256-byte and BPE modes) and `EvaluateDocuments`
  now share `aggregateRawByteBatches` to preserve trailing short batches
  (`ceil(totalRawBytes / BatchBytes)`) and emit exact per-batch `BatchByteCounts`;
  `HashStepByteLens` (`nil` canonicalized identically to all-`1`) is now bound
  into both `DocEvalResult.TraceRoot` and multi-document `TraceRoot` Merkle
  leaves (`be32(i) || docRoot_i || stepLensHash_i`).
- **PolicyHash v2 hardening & Wire `v10` cutover**
  (`SPEC-003 §3.8`, Round-7 P1 #7, pending architect acceptance):
  Bumped `PolicyVersion` (`1 → 2`) and `CurrentProtocolVersion` /
  `DefaultMinPeerVersion` (`9 → 10`); `PolicyHash` now serializes
  `SignificanceBatchBytes`, `SignificanceMinBatches`, and `MaxFreeEntrySlots` as
  big-endian `uint64` (with strict upper bounds in `Validate()`); moved
  `GenesisBootstrapThresholdNoets`, `PostGenesisFreeDifficultyStep`, and
  `BootstrapDifficultyBits` into `NichePolicy` and `PolicyHash` so runtime
  execution reads strictly from policy (deleting mutable
  `Chain.SetGenesisBootstrapDifficultyBits`); deleted the `LambdaQ48 == 0`
  fallback in `ComputeEpochReward`; embedded `ExamOracleParams` in `NichePolicy`
  with `InterimExamOracleParams()` and strict `Validate()` cross-checks against
  `PhaseDurations.FutureDelayBlocks` and `NewChainWithCommittee` schedule parity.
- **Compact Wire `v9` light-client proofs, `VerifyMerkleProofAt` WeightRootV2 & `-min-peer >= 9` floor**
  (`SPEC-003 §5.3`, Round-7 P1 #6, pending architect acceptance — genesis-header trust anchor & trusting-period sparse proof tracked in Round-8 P1 #5):
  `node/snapshot.go` and `cmd/noegesis-verify-proof` now omit unchanged `V_h`
  entries in `validator_set_chain_proof` (reusing `V_{h-1}` for `O(#changes × |V|)`
  proof size), unconditionally reject empty validator sets (including explicit
  `"validators": []`), require `-genesis-file` or `-genesis-hash` alongside
  `-bft-committee`, and enforce `pf.Epoch` equality with commit/reveal
  transactions and block headers; deleted the `numLeaves == 0` fallback in
  `evalvm/weight_root_v2.go` in favor of `crypto.VerifyMerkleProofAt` with
  verifier-committed `numTensors`; enforced `-min-peer >= 9` across
  `sign-release`, `node.Config`, and `p2p.Peer.SetProtocolIdentity`.
- **Validator-set non-empty safety & CometBFT pre-removal initial priority**
  (`SPEC-003 §4.5.1 #3/#4`, Round-7 P1 #5, pending architect acceptance — `MaxTotalVotingPower` cap tracked in Round-8 P1 #5):
  BFT startup (static or `-dynamic-bft`) now requires a non-empty genesis
  committee (`ErrEmptyValidatorSet` otherwise); unstaking or slashing the last
  validator and `vNext == nil` fallbacks are unconditionally rejected;
  `ProposerForRound`/`ProposerForHeight` return `(Validator, error)` on empty
  sets; `WithPrioritiesFrom` initializes newly joining validators using
  CometBFT's post-addition, pre-removal total voting power.
- **Strict BFT WAL startup validation & single-copy block deduplication**
  (`SPEC-003 §4.5.3`, Round-7 P1 #4, pending architect acceptance — full stateless block-body/POL/trailing-byte & pre-broadcast WAL follow-up tracked in Round-8 P1 #6):
  `OpenSignStateStore` / `SetSignStatePath` now decode and verify every
  persisted `LockedBlockHex`/`ValidBlockHex` against its committed hash and
  height, refusing startup (`ErrSignStateCorrupt`) on corruption or mismatch
  instead of silently downgrading; `PersistLockAndValid` stores a single block
  copy on disk whenever `lockedValue` and `validValue` are identical.
- **CometBFT `PeerRoundState` height-filtered vote gossip & zero-deep-copy validator cache**
  (`SPEC-003 §4.1/§4.5.4/§4.5.6`, Round-7 P1 #3, pending architect acceptance — `LastCommit` / `VoteSetMaj23` / `VoteSetBits` follow-up tracked in Round-8 P1 #9):
  Added `MsgNewRoundStep (0x13)` (`NewRoundStepMsg{Height, Round, Step}`) so
  peers advertise consensus height/round/step on handshake and every transition,
  filter vote transmission by `prsHeight == vote.Height`, mark votes sent only
  at matching height (delivering missed votes when lagging peers catch up), run
  pre-verify deduplication before validator-set lookup, and reuse a per-height
  immutable validator-set cache (`HasValidators`/`ValidatorsHash`/`TipHash`).
- **Wire `v9` independent equivocation evidence & sequential light-client headers**
  ([#8](https://github.com/noegesis/noegesis/pull/8), [`07ea3b9`](https://github.com/noegesis/noegesis/commit/07ea3b9), [`09b29f5`](https://github.com/noegesis/noegesis/commit/09b29f5)):
  Added `Block.Evidence`, independent `EvidencePool`, `MsgEvidence (0x12)`,
  block-header `TxCount` / `ValidatorsHash` / `NextValidatorsHash` /
  `EvidenceHash`, CometBFT sequential light-client verification in
  `cmd/noegesis-verify-proof`, and verifier-committed `-hash-height` in
  `noegesis-wallet verify-p2mr` ([`5432d0d`](https://github.com/noegesis/noegesis/commit/5432d0d)).
  *(Note: several Wire `v9` / light-client polish items remain tracked as `部分` in
  `docs/ARCHITECTURE-DIRECTION.md §5`.)*
- **Lock-free immutable HTTP snapshot & `txID → height` index**
  ([#11](https://github.com/noegesis/noegesis/pull/11), [`d0988f7`](https://github.com/noegesis/noegesis/commit/d0988f7)):
  Published an `atomic.Pointer` read-only snapshot on block commit so HTTP read
  handlers no longer take the consensus lock or call per-request `VerifyHeaders`;
  added commit-maintained `txID` lookup and bounded `Chain.BlockRange`
  ([#6](https://github.com/noegesis/noegesis/pull/6), [`f0a9ca2`](https://github.com/noegesis/noegesis/commit/f0a9ca2)).
- **5-platform deterministic `StateRoot` replay CI & nightly stress-race**
  ([#13](https://github.com/noegesis/noegesis/pull/13), [`82b629d`](https://github.com/noegesis/noegesis/commit/82b629d)):
  Added `ledger/testdata/deterministic_replay_golden.json` and cross-platform
  block-by-block `StateRoot` comparison across `linux/amd64`, `linux/arm64`,
  `darwin/arm64`, `darwin/amd64`, and `windows/amd64`, plus scheduled nightly
  `go test -race -count=5 ./p2p ./sim ./ledger`.
- **Developer & build ergonomics**
  ([#10](https://github.com/noegesis/noegesis/pull/10), [`559cafe`](https://github.com/noegesis/noegesis/commit/559cafe);
  [#7](https://github.com/noegesis/noegesis/pull/7), [`cf4b095`](https://github.com/noegesis/noegesis/commit/cf4b095)):
  Added `make build` (all 7 `cmd/*` binaries with ldflags and `-trimpath`),
  `make help` (default target), `make clean`, `make e2e`, `make docker-e2e`,
  `E2E_PORT` override, tool preflight checks, POSIX gate count guard, shared
  `scripts/ci/*.sh` entrypoints, and `scripts/ci/check_changelog.sh` PR/version gate.
- **Cryptography, addresses & cross-language `.noe` v2**
  ([`73c51a2`](https://github.com/noegesis/noegesis/commit/73c51a2),
  [`16d08c8`](https://github.com/noegesis/noegesis/commit/16d08c8)):
  Added BIP-350 Bech32m checksummed addresses (`noe1...`), RFC 6962-style Merkle
  leaf/node domain separation with odd-node promotion, offline
  `cmd/noegesis-verify-proof`, and WeightRootV2 cross-language golden tests
  (Go, Python, JS).
- **Local solo-validator devnet shortcut & Python SDK alignment**
  ([`c5c6b89`](https://github.com/noegesis/noegesis/commit/c5c6b89)):
  Added `-dev-solo-validator` for single-command local BFT devnet block
  production and updated `sdk/python/` to Bech32m addresses and client-signed
  BFT commit/reveal flow.
- **Wire `v11` History MMR & `HistoryRoot` (`crypto/mmr.go`, Plan item 14, SPEC-003 §5.3; test-only, not wired into v10 production paths)**:
  Added peak-only append-only `crypto.HistoryMMR` (`Append`, `Root`, `Peaks`, `Clone`), `ComputeHistoryMMRRoot`, `BuildMMRInclusionProof`, and overflow-safe `VerifyMMRInclusionProof` (checking all three proof list lengths before hashing and safe up to `count = math.MaxUint64`) with zero `ledger` dependency; verified all 7 SPEC-003 §5.3 golden roots, both golden inclusion proofs, exhaustive `0..300` reference parity + all-height proofs, and full adversarial mutation suite in `crypto/mmr_test.go`.

### Changed

- **Split `darwin/amd64` non-race scale tests into parallel `darwin/amd64 scale` CI job (`.github/workflows/ci.yml`)**:
  Moved the `Run single-threaded scale and simulation tests without -race` (`make test-scale GOTESTFLAGS=-v`) step off the `darwin/amd64` job onto a dedicated parallel `darwin/amd64 scale` job on `macos-15-intel` (`timeout-minutes: 25`, zero tests dropped, same manifest coverage guard via `scripts/ci/run_split_tests.sh scale`, all existing job names and other platforms unchanged) to keep `darwin/amd64` safely below the 25-minute job limit without raising the timeout.

- Count node pending transaction and sender indexes, check follower block application work, and extend the encapsulation gate to indirect ledger importers.

- **Independent 5-platform CI replay matrix, tightened AST gate, and O(log N) mempool deterministic work assertions**
  (Round-8 P1 #8, pending architect re-verification):
  Split deterministic cross-platform replay in `.github/workflows/ci.yml` into a
  dedicated fast 5-platform `replay` matrix job (decoupled from the full `-race`
  suite) with `compare-state-roots` running under `needs: replay` + `if: always()`
  so any missing platform report fails CI; tightened `ledger/invariants_test.go`
  to remove `runtime` from the allowlist, forbid `select` statements and `chan`
  types in consensus packages, and forbid `fmt` formatting of pointers, `chan`,
  `func`, or `%p` verbs; upgraded `ledger/mempool.go` eviction to indexed binary
  min-heaps (`pendingTailHeap`/`queuedHeap`) and replaced the wall-clock `1ms`
  test with `TestR8_P1_8_FullPoolSubmitTxDeterministicWorkBounds` (exact 1 ML-DSA
  verify, 0 existing ID recomputations, `<= 4*log2(N)` eviction touches across
  `N=512` and `N=4096`) plus a non-blocking warn-only `mempool-benchmark` CI job
  running `BenchmarkFullPool4096SubmitTx`.
- **`go.mod` toolchain split, EOL retraction, and `Dockerfile` version lock** (`go.mod` review):
  Separated minimum language version (`go 1.27.0`) from pinned reproducible
  toolchain (`toolchain go1.27.2`) in `go.mod` and documented the policy in
  `CONTRIBUTING.md` and `README.md` (with explicit warning against
  `go install ...@latest` until `v0.9.1` ships); added `retract [v0.1.0, v0.9.0]`
  for archived/EOL tags; updated `Dockerfile` from drifted `golang:1.27-alpine`
  (`1.27.4`) to `golang:1.27.2-alpine@sha256:f92b6ef...` (`GOLANG_VERSION=1.27.2`)
  with `ENV GOTOOLCHAIN=local` and build-time `go env GOVERSION` / `docker_e2e.sh`
  parity checks against `go.mod`.
- **BFT consensus & wire protocol upgraded to Wire `v9`**
  ([`88a5374`](https://github.com/noegesis/noegesis/commit/88a5374),
  [`07ea3b9`](https://github.com/noegesis/noegesis/commit/07ea3b9)):
  Moved from legacy `v7` BFT to Tendermint Algorithm 1 with POL, CometBFT PBTS
  proposal-timeliness window, weighted round-robin `ProposerPriority` (Euclidean
  centering, `H+2` activation), full-block WAL persistence, and Bitcoin-style
  `wtxid` mempool rejection cache. *(Open BFT/WAL/gossip polish items remain
  tracked in `docs/ARCHITECTURE-DIRECTION.md §5`.)*
- **Unstamped source `BuildVersion` updated to `0.9.1-dev`** (`p2p/wire.go`) so
  `main` source builds are clearly distinguished from archived `v0.9.0`.
- **Release workflow (`release.yml`) least-privilege split & CI double-build verification**
  ([`02d0b0e`](https://github.com/noegesis/noegesis/commit/02d0b0e),
  [`a03748f`](https://github.com/noegesis/noegesis/commit/a03748f), Round-7 P1 #12, pending architect acceptance — `publish` `GH_REPO` & fail-closed HTTP 404 check fixed in Round-8 P1 #10):
  Switched to tag-only workflow triggers with pinned Go toolchain (`go 1.27.2`),
  `-trimpath -buildvcs=false`, SHA-pinned Actions, `make ci` + `make e2e` gate,
  and least-privilege job separation: workflow-level `permissions: {}`, `build`
  (`contents: read`, `persist-credentials: false`, running
  `scripts/ci/build_release.sh` twice across distinct source paths and fresh
  `GOCACHE`s and diffing `SHA256SUMS.txt`), `attest` (`attestations: write`,
  `id-token: write`, `contents: read`, no repo checkout), and `publish`
  (`contents: write`, no repo checkout, refusing to overwrite an existing
  release — `--clobber` removed). *(All Round-7 PRs remain pending architect
  re-verification until the next formal acceptance pass.)*

### Fixed

- The opt-in Wire v11 node now offers a bounded batch of pending signed transactions to its first authenticated peer after isolation. The default remains v10.

- An offline Wire v11 devnet validator now pins its local exam corpus and
  can propose the first exam after restart. Testnet still requires live feeds.
- Reject invalid or ambiguous generation selectors with HTTP 400 on both model download and provenance. Omitting `gen` still selects the latest model.
- Keep the published v10 node identity and test-only v11 node key if temporary file removal or directory sync fails. The creator still returns the error.
- Keep reading during block sync with a bounded, ordered P2P receive queue. Test progress, slow links and recovery from a dropped connection without changing socket deadlines.
- **Eliminate BFT vote-archiving race between `chainMu.Unlock()` and `onBFTHeightCommitted()` (`p2p/bft_consensus.go`)**:
  - When `resetHeightLocked(h+1)` transitions away from an unarchived height `h` (`lastCommitArchivedHeight < h`, e.g., when `GossipCurrentBFTVotes()` observes `Chain.Height() == h` in the window after `chainMu.Unlock()` and before `onBFTHeightCommitted(blk)` runs), retain at most one height's vote tables and `maxRoundSeen` (`pendingArchive*`), route concurrent in-flight votes arriving during that gap into `pendingArchive*`, and release them immediately once `onBFTHeightCommitted` consumes or supersedes height `h`.
  - When `onBFTHeightCommitted(blk)` archives height `h` and `lastCommitHeight == h` was already initialized by a late vote arriving during the post-commit gap, merge existing `lastCommitSeenPrevotes`/`lastCommitSeenPrecommits` instead of overwriting them, preserving strict `round <= commitRound` and committed-block-only `LastCommit` filtering and reporting any equivocations discovered during the merge via `recordEquivocationLocked`/`submitAndBroadcastEquivocation`.
  - Added deterministic tests covering both `commitWithQC` and synced-block commit paths, equivocation detection across all race orderings, round/height isolation, and pending-table release (`p2p/bft_vote_archive_race_test.go`); verified 0/400 failures on 64-process concurrent `-race` stress runs of `TestT3_R22_LateVerifiedPrecommitRetainedAtLaterHeights` and `TestAuditR22_LateVerifiedPrecommitCountsAsSigned`.
- **Add deterministic follow-up regression guards for `#120` BFT vote archiving (`p2p/bft_vote_archive_race_test.go`, `p2p/peer.go`, `p2p/bft_consensus.go`)**:
  Added `TestBFTVoteArchiveRace_Round1AndInFlightVerifyGuards` covering (a) round-1 commit preserving `pendingArchiveMaxRoundSeen` and detecting subsequent round-1 equivocation after `OnBlockApplied` triggers `GossipCurrentBFTVotes()`, (b) excluding round-0 precommits voting for the same block hash from round-1 `LastCommitPrecommits(1)`, and (c) in-flight votes verified across a concurrent `ApplyBlock` + `GossipCurrentBFTVotes()` reset (using a nil-by-default package-private `onVoteVerifiedForTest` hook mirroring `onBlockDecodedForTest`) verifying both retention after archiving and immediate equivocation detection.
- **Eliminate `MsgHello` handshake catch-up race and fixed sleeps in `TestAuditR22_LateVerifiedPrecommitCountsAsSigned` (`node/audit_r22_status_test.go`)**:
  Build block 1 on a non-networked `builder` node so `helper` stays at height 0 and handshake catch-up cannot push block 1 ahead of validator 3's height-1 precommit; replaced the fixed `200ms`/`500ms` sleeps with condition waits confirming `helper` transmitted the precommit (`helper.Peer.GossipVotesSent() > 0`) and `n` received and verified it (`n.Peer.GossipCurrentBFTVotes()` → `n.Peer.GossipVotesSent() > 0` to a height-0 observer) before broadcasting block 1, preserving all original QC-size and `last_signed_height == 1` assertions.
- **Use 2s per-call and honest-latency bounds in `TestP2PAsyncSend_StalledPeerDoesNotDelayHonestPeer/BroadcastLatencyIsolatedFromStalledPeer` (`p2p/p2p_async_send_test.go`)**:
  Raised `maxBroadcastCall` (`200ms` → `2s`) and `maxHonestLatency` (`500ms` → `2s`), and changed the 8-block saturation check from a `1.5s` aggregate cap to a `2s` per-call cap (with comments documenting the `2s` rationale: encoding ~1.4 MiB blocks under `-race` on slow runners can exceed `200ms` per call / `1.5s` across 8 calls, while a genuine synchronous stall hits write-stall disconnect after ~4.9s and is still caught well below `2s`).
- **Eliminate timing flakiness and vacuous pass in CI tests (`node/t3_status_observability_r22_test.go`, `p2p/pbts_test.go`, `node/t4_compare_nodes_test.go`)**:
  - `TestT3_R22_LateVerifiedPrecommitRetainedAtLaterHeights`, `TestT3_R22_InvalidOtherBlockAndNilPrecommitsNeverUpdateLastSigned`, and `TestT3_StatusMergeNeverMutatesSharedSnapshotSliceGuard`: build blocks on a separate non-networked `builder` node so `helper` stays at height 0 and handshake catch-up cannot race ahead of height-1 vote delivery; replaced fixed sleeps with deterministic wait loops confirming `helper.Peer.GossipVotesSent()` actually sent every vote (and `n.Peer.RejectedVotes()` increased for the invalid-signature vote) before broadcasting block 1; removed misleading post-commit `BroadcastBFTVote` re-broadcast calls/comments that `tryClaimVoteSend` intentionally skips by design.
  - `TestE6AdversarialPBTSProposerFastForwardBlocked`: raised `TimeoutPropose` to `60s` (keeping `TimeoutPrevote`/`TimeoutPrecommit`/`TimeoutDelta` and the Byzantine `600ms` timeout unchanged), raised normal block proposal and condition waits to `30s`, and replaced the single-read rejection count check with a `30s` condition wait followed by an explicit re-check that all nodes remain at height `1`.
  - `TestT4_CompareNodes_SimultaneousIssuesPriority3Over5Over4` (and other non-timeout `< 1s` `RequestTimeout` configs in `node/t4_compare_nodes_test.go`): raised `RequestTimeout` to `10s` so slow `/api/block` bisection queries under CI load do not time out into an undetermined upper bound (while preserving the dedicated `60ms` timeout test).
- **Use progress-based stall detection and per-round cap in `TestP2PAsyncSend_MutualHistorySync20x` (`p2p/p2p_async_send_test.go`)**:
  Replaced the fixed `1.5s` all-12-blocks wall-clock limit with a `3s` per-block progress gap (`maxBlockProgressGap`, catching zero-progress deadlocks well below `DefaultSendStallTimeout=5s` and `DefaultWriteTimeout=15s`) plus a `10s` per-round total cap (`maxRoundTotal`), while preserving all original assertions (all 12 block heights received on both sides, identical connection IDs with zero disconnect/reconnect, zero bans, and fresh node C catch-up).
- **Read `ObservedCommitSignedHeights()` before `nodeSnapshot` in `handleStatus` and add `#102` T3 regression guards (`node/server.go`, `p2p/status_test.go`, `node/t3_status_observability_r22_test.go`)**:
  Reordered `handleStatus` to snapshot `PeerNode.ObservedCommitSignedHeights()` before loading `nodeSnapshot` so a concurrent block commit between the two reads cannot briefly drop a validator's older observed signing height; added reverse-verified regression guards covering both `VoteTypeCommit`-only observation sites in `p2p/bft_consensus.go`, `obsH > snap.Height` clamping in `node/server.go`, and copy-on-merge immutability of shared `snap.ValidatorSigning`.
- **Per-connection bounded async P2P writer, on-demand pull streaming, write-progress stall disconnect & close-on-write-error (`p2p/peer.go`, `p2p/bft_consensus.go`, `p2p/wire.go`)**:
  - Replaced synchronous `readLoop` and `Broadcast*` socket writes with a dedicated per-connection `writeLoop` goroutine backed by two independent bounded outbound queues (count and byte limits on both: high-priority consensus/handshake/control lane for `MsgHello`, `MsgProposal`, `MsgPrevote`, `MsgPrecommit`, `MsgNewRoundStep`, `MsgEvidence`, `MsgGetBlocks`; low-priority bulk lane for `MsgBlock`, `MsgTx`, exam/DAS/PEX frames), preventing mutual `MsgGetBlocks` write deadlocks and preventing a stalled non-reading peer from delaying broadcasts to honest peers.
  - Switched bulk block, exam bundle, and DAS chunk replies (`MsgGetBlocks`, `MsgHello` missed-blocks catch-up, `MsgGetExamBundle`, `MsgGetChunks`) to on-demand per-connection pull streaming: `readLoop` records only bounded, merged height ranges / epoch lists / chunk hash lists without blocking or buffering full payloads, and `writeLoop` fetches and writes one frame at a time outside `chainMu` so large pages (>64 MiB) never overflow or drop blocks and non-reading peers cannot inflate per-connection queued memory. When `BroadcastBlock` encounters `ErrSendQueueFull`, it records the block height on the connection's on-demand pull queue so the block is delivered automatically once earlier frames drain without waiting for another block.
  - High-priority consensus frames are always dequeued before bulk frames and on-demand pulls; disconnect detection now tracks actual chunked wire write progress (`writeFullChunked`, 64 KiB chunks refreshing the deadline on progress) rather than queue occupancy, so continuously reading slow links (e.g. 20 Mbit/s) never disconnect while non-reading/stalled connections close within `SendStallTimeout`/`WriteTimeout` with zero peer penalty or IP ban.
  - Enforced fail-closed stream teardown on any write error (including partial-frame timeout) so zero subsequent frames can follow a truncated frame onto the wire; wired `onDrop` callbacks through `BroadcastBFTVote`, `gossipActiveVotesToPeer`, `broadcastLastCommitVote`, and pending-quorum fetch so votes/fetches dropped before wire completion roll back their claim and remain eligible for resend; tracked `writeLoop` in `PeerNode.wg` so `Close()` waits for every writer goroutine to exit cleanly. Incorporated verbatim `p2p/audit_r22_sync_test.go` (`TestAuditR22_FreshSyncCompletes`) into `make test-scale`.
- **Honor verified `ProposalMsg.POLPrevotes` in Tendermint Rule 3 when local prevotes hold an equivocator's earlier vote (`p2p/bft_consensus.go`)**:
  Recorded `POLVerified` and `POLValSetHash` on `storedProposal` strictly after `ledger.VerifyPOLPrevotes` succeeds for the exact `(Height, ValidRound, BlockHash, active ValidatorSet)` at proposal entry, and updated `advanceBFTStateLocked` Rule 3 to accept either `prop.POLVerified` (matching height, `ValidRound`, and validator set) or local `>= QuorumPower` prevotes without overwriting earlier votes or altering locking/equivocation rules; closes the 1/4-Byzantine liveness stall verified by verbatim `p2p/audit_r22_pol_test.go` plus negative POL/lock guards in `p2p/r22_pol_rule3_test.go`.
- **Encode handshake missed-blocks resend via `toWireBlock` (`p2p/peer.go`, Round-19 §4.1)**: The handshake race-window missed-blocks resend loop now converts each `*ledger.Block` via `toWireBlock(blk)` before sending `MsgBlock` (matching `relayCommittedBlocks` and `MsgGetBlocks`), preventing `TxReveal` payloads from being dropped on `WireBlock` decode and stopping honest senders from being penalized +50 for `TxRoot` mismatch; covered by `p2p/r19_missed_blocks_wire_test.go`.
- **Solicited-only bad-peer fetch cooldown (`p2p/bft_consensus.go`, Round-18 §5.1)**: `markPendingFetchPeerBad` now triggers per-key cooldown and strike backoff only when the sender is the active in-flight fetch target (`pendingFetchInFlight && pendingFetchTargetConnID == connID`); unsolicited tampered bodies still penalize the sending connection without cooling down shared NAT peers. Incorporated `p2p/audit_r18B2_fetch_test.go` and `p2p/audit_r18B2_state_test.go` with failing assertions, adapted 3 existing fetch tests to query the bad peer before bad replies, and fixed the stale 10-tick comment to 5 ticks.
- **`attachConnStatus` shutdown race fix (`p2p/peer.go`, Round-18 §5.2)**: Check `p.closed` and call `p.wg.Add(1)` inside `peersMu` before registering a connection in `attachConnStatus`, preventing post-`Close()` peer registration/leaks and `WaitGroup` add/wait races; covered by `p2p/r18_attach_close_race_test.go`.

- **Incorporate verbatim Round-11 follow-up audit guards for PR #37 and PR #49 (Round-11 P2 #9 / Round-12 P2 #10, pending architect re-verification)**:
  Added verbatim `p2p/audit_r11D_r9dcopy_test.go` (4/4 pass) and `node/audit_r11D_timeoutrace_test.go` (`TestAuditR11D_StartBFTLoopTimeoutInitVsConcurrentReaders`, `-race` clean), added `node/audit_r12_timeoutrace_loop_test.go` looping startup/init 24 times per invocation so reverting `a8eb36b` fails reliably in a single `-race` run, restored `t.Fatalf` on `MsgHello` write failure in `p2p/r8_p0_4_peer_impersonation_test.go` (`dialAndSendSpoofedHello`) while isolating rejection-tolerant dialing (`dialAndSendSpoofedHelloAllowReject`) strictly to `TestAuditR11D_R9Dcopy_PerIPCapStillBoundsDuplicates`, moved the `PeerCount() <= 4` check in `sim/attack_scenarios_test.go` into a standalone post-`waitUntil` assertion, and aligned the `docs/ARCHITECTURE-DIRECTION.md §5` evidence entry to cite the exact files in the repository.

- **Treat v0.9 local DAS self-check failure as fatal internal invariant error across all paths and reject zero-tensor brains at `Brain.Validate`/`PutBrain` (Round-11 P1 #4 / Round-12 P2 #12, pending architect re-verification)**:
  Updated `protocol.EpochEngine.RunCanaryScreening` so a `storage.RunDASAuditAgainstRoot` failure in v0.9 local self-check mode returns `protocol.ErrInternalDASInvariant` (CometBFT-style fatal internal invariant violation) and never slashes the miner's bond (`StatusDataWithholdingSlash` is reserved strictly for Phase C `SPEC-006` network P2P DAS); unified `errors.Is(err, protocol.ErrInternalDASInvariant)` across commit (`commitWithQC`), proposal validation (`processProposalMsg`), proposer block building (`ProposeBFTBlockOverP2PForRound` + `node.StartBFTLoop`), and block sync (`MsgBlock`) to trigger `triggerFatalConsensusStop` / `SignStateStore.LockOutFatal` with zero peer penalty and no `nil` vote; enforced `len(Tensors) >= 1` in both `evalvm.Brain.Validate` and `storage.CASStore.PutBrain`; updated `storage/das.go` and `ErrDataWithholding` wording; incorporated verbatim audit guards `storage/audit_r11D_dasfuzz_test.go`, `protocol/audit_r12D_zerotensor_test.go`, and `storage/audit_r12D_dasfuzz2_test.go` plus `storage/r12_p2_12_das_zero_tensor_guard_test.go` and `p2p/r12_p2_12_das_fatal_all_paths_test.go`.
- **Route `resetHeightLocked` `RecoverVoteFromWAL` errors to `LockOutFatal`, document WAL load/recovery asymmetry, and expand invariant gate to `GOARCH=arm64` (Round-12 P1 #5, `#38` follow-up, pending architect re-verification)**:
  Updated `p2p/bft_consensus.go` (`resetHeightLocked` and all callers) so any `RecoverVoteFromWAL` error immediately locks out `SignStateStore.LockOutFatal`, sets `bft.halted = true`, and invokes `triggerFatalConsensusStop` (and `PeerNode.FatalError()` also surfaces latched `SignStateStore.FatalError()`); documented the WAL load-path vs recovery-path validation asymmetry in Breaking/Migration item #6; expanded `ledger/invariants_test.go` multi-platform transitive dependency and `p2p/bft_*.go` AST scanning from `GOARCH=amd64` only to all 5 CI `GOOS/GOARCH` pairs (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`); added `p2p/r12_p1_5_wal_recover_fatal_test.go`.
- **Revert `8580621` Q8/Q4 `Cols` alignment rejection in `storage.BrainManifest.Validate` (Round-10 P0 #1)**:
  Restored `storage/store.go` `expectedTensorByteLen` to match `evalvm.Brain.Validate` and `PutBrain` (`ByteLen == Rows * Cols * 4`) so VM-valid reveals with non-aligned unreferenced Q8/Q4 tensors are not slashed as `SLASHED_DATA_WITHHOLDING` during canary screening; corrected the `StatusDataWithholdingSlash` reachability comment in `protocol/epoch.go` and incorporated verbatim Round-10 audit repro tests (`protocol/audit_r10E_das_slash_test.go`, `storage/audit_r10E_manifest_test.go`).
- **Synchronize `PeerNode.SetDefaultBFTTimeouts` under `bftMu` (Round-10 P1 #5 split / `d717fee`)**:
  Eliminated a data race between `StartBFTLoop` initializing default BFT round timeouts and concurrent timer/gossip readers (`TestAutonomousThreeNodeBFTClusterWithPublicCommitteeFileAndWAL`).
- **Fail-closed BFT WAL validation, persist-before-mutate fatal stop, dir `fsync` error propagation, and same-`(h,r)` restart re-emission**
  (Round-8 P1 #6, Round-9 P1 #4, Round-10 P0 #3 & Round-11 P1 #5, pending architect re-verification):
  Hardened `ledger/chain.go`, `p2p/bft_sign_state.go`, `p2p/wal_dirsync_*.go`,
  `p2p/bft_consensus.go`, and `ledger/invariants_test.go` so:
  - Proposal entry (`processProposalMsg`, `BuildSignedProposalMsg`, and
    `ledger.Chain.VerifyCandidateBlock`) rejects non-nil `blk.QC` before voting
    or WAL persistence (closing junk-QC liveness stalls).
  - WAL load (`OpenSignStateStore` / `SetSignStatePath`) strictly rejects
    trailing gob bytes in `LockedBlockHex`/`ValidBlockHex`, validates every tx
    via `ledger.VerifyTx`, every evidence entry via `VerifyEquivocationEvidence`,
    requires `QC == nil`, checks proposer sig, `TxCount`/`TxRoot`,
    `EvidenceHash`, size caps, `ExamPayload`/`ExamRoot` + schedule bounds, and
    cryptographically verifies `ValidPOLPrevotes`; whenever `LastProposalBlockHex`
    is present, `LastSignBytesHex` and `LastSignatureHex` are required (fail-closed).
  - Parent-directory `fsync` uses explicit build-tag files
    (`wal_dirsync_nonwin.go` / `wal_dirsync_win.go`), failing closed on Unix and
    ignoring ONLY `syscall.ERROR_ACCESS_DENIED` on Windows; `ledger/invariants_test.go`
    scans `p2p/bft_*.go` and reachable helpers across `GOOS={linux,darwin,windows}`
    (no build-tag skipping).
  - `SignStateStore` permanently latches `fatalErr` inside the store on any
    WAL persistence failure OR `ErrSignStateCorrupt` and refuses all subsequent
    signing/persistence calls; `PeerNode` gates all signing/gossip/timeout/propose
    handlers on `FatalError()`/`halted`; `resetHeightLocked` crash recovery reuses
    cached signatures via `SignStateStore.RecoverVoteFromWAL` (no direct
    `ledger.SignBFTVote`).
  - Same-`(h,r)` FilePV re-emission strictly compares persisted `LastSignBytes`
    with zero legacy re-sign fallback (refusing differing `validRound` or missing
    cached signature with `ErrDoubleSignPrevented`); removed unused
    `CheckAndPersistProposal` / `CheckAndPersistVote`; incorporated verbatim
    `p2p/audit_r10B_wal_test.go` (3/3 pass) and `p2p/audit_r11B_wal_test.go`
    (`TestAuditR11B_FatalLocksEverySigningEntrypoint` and
    `TestAuditR11B_SameHRProposalMatrix`, 6/6 subcases pass).
- **Replace fixed 12s window with count-based termination in `TestAuditR14B1_ReconnectingSybilStarvesHonestServer` (`p2p/audit_r14B1_fetch_test.go`)**:
  Replaced the fixed `12s` sleep (which falsely failed on slower CI runners when the honest observer's turn after the attacker fell past 12s) with a count-based polling loop across both `reconnect=false` and `reconnect=true`: passes as soon as the honest observer is asked after the attacker, fails if the attacker reaches 8 asks without the honest observer getting a turn, and fails with the full request sequence if 90s elapses, preserving all existing logs and assertions with zero production code changes.
- **BFT fail-closed disk persistence, single authoritative `FatalLatch` / `ErrFatalConsensusStop`, IP/subnet-keyed single-in-flight quorum fetch, and bounded CometBFT `LastCommit` gossip**
  (Round-10/11/12/13/14 P0 #1/#2, pending architect re-verification):
  - `ledger/chain.go`, `node/persist.go`, `node/node.go`, `p2p/bft_sign_state.go`, `p2p/bft_consensus.go`, `p2p/peer.go`: unified all fatal sentinels (`ErrFatalConsensusCommit`, `ErrFatalWALPersist`, `ErrSignStateCorrupt`, and node disk-fatal errors) under `p2p.ErrFatalConsensusStop` backed by a single shared `*p2p.FatalLatch` instance across `SignStateStore`, `PeerNode`, and `DevnetNode` (first-error-wins across all layers, zero drift); added pure dry-run `Chain.PrepareBlock` / `PrepareProducedBlockWithExam` / `PrepareBFTBlockWithExam` + `CommitPreparedBlock` so `commitWithQC`, `MsgBlock`, `DevnetNode.ProduceBlocks`, and `PeerNode.ProduceAndBroadcast` all execute in strict CometBFT order under a single write lock (`chainMu` == `node.mu`): prepare → `Disk.AppendBlock` (strict `persistedTip+1` continuity check) → `CommitPreparedBlock` → post-commit lineage (`SaveBrainNOE`), latching `p.bft.halted` / `FatalLatch` BEFORE releasing the lock on any failure and never advancing height or broadcasting unpersisted blocks; received `ExamBundle` disk persistence failure in `peer.OnExamBundle` also triggers unified `ErrFatalConsensusStop` (`TestR10_P0_2_DiskAppendBlockFailureTriggersFatalConsensusStop`, `TestR10_P0_2_ProduceBlocksDiskFailureTriggersFatalAndSkipsBroadcast`, `TestR10_P0_2_BinaryFatalChExitsWithCode1`, `TestR13_P0_1_DiskStoreAppendBlockEnforcesTipPlusOne`, `TestR13_P0_1_SaveBeforeAdvanceAndUnifiedSentinel`, `TestR13_P0_1_ReceivedExamBundleDiskFailureTriggersFatal`, `TestR13_P0_1_UnifiedFatalSentinelAndProduceAndBroadcast`, `TestR14_P0_1_SingleAuthoritativeFatalLatch`).
  - `p2p/bft_sign_state.go`, `p2p/bft_consensus.go`, `p2p/peer.go`: missing-block quorum fetch (`pendingQuorumQC`) binds the single in-flight `MsgGetBlocks` to a locally assigned connection ID (`pendingFetchTargetConnID`; unsolicited tampered `MsgBlock`/`MsgProposal` pushes from non-target peers penalize the sender without cancelling in-flight state or triggering new requests — closing B1-1 fetch-storm ban), keys timeout/demotion and non-loopback bad-peer accounting strictly on remote IPv4 / IPv6 `/64` (never self-reported `PeerID` or ephemeral ports, surviving reconnects, with loopback bad-peer tracking isolated per dialed address / `connID` and newly-reconnected same-IP connections inheriting the group's max pass tier), orders rotation via a node-local 32-byte CSPRNG secret keyed hash (`fetchSecretKey`, analogous to `addrman` `nKey`), replaces bulk map clearing with a 1,024-entry LRU (`fetchTimeoutLRU`), applies exponential backoff per completed pass (and 25-tick = 5s cooldown when all connected peers are marked bad), and runs shared `validateBlockBodyStateless` before `commitWithQC`; incorporated verbatim `p2p/audit_r11I_fetch_test.go` (6/6), `p2p/audit_r13B1_fetch_test.go` (3/3), and `p2p/audit_r14B1_fetch_test.go` (`TestAuditR14B1_ReconnectingSybilStarvesHonestServer`, `TestAuditR14B1_LastCommitRegossipAmplification`) plus `TestR14_P0_1_FetchTimeoutLRUAndGroupKeys`.
  - `p2p/bft_consensus.go`, `p2p/peer.go`: removed all test fault-injection fields/hooks from production `castVoteLocked` and `flushOutboundBFT`; archived CometBFT `LastCommit` (`lastCommitVotes`) containing ONLY commit-round precommits voting for the committed block hash (`<= len(Validators)` entries, never bumped by arbitrary late rounds), gated `LastCommit` gossip strictly to peers at `prsHeight == H` or `(prsHeight == H+1 && prsStep == StepPropose)`, and replaced the 4,096-entry map cap with a per-peer validator-index bit array (`lastCommitSentBits []uint64`, zero cap overflow, `TestR14_P0_1_LastCommitBitArrayUnboundedAndPeerRoundStateGated`); late conflicting votes at `round <= lastCommitCommitRound` trigger local equivocation detection and converge across peers via `MsgEvidence` gossip (CometBFT semantics; both partitioned-then-connected `TestR13_P0_1_LastCommitGossipConvergesSplitConflictingVotes` and verbatim connected-first `p2p/audit_r14B1_lastcommit_test.go::TestAuditR14B1_SplitVotesWhileConnectedConverge` covered, plus `TestR10_P0_2_LiveVoteEquivocationSlashesWithin3Blocks` using a live Byzantine twin validator signing through `#38` `SignStateStore`).
- **Shared stateless proposal & block-body entry gate with stage-based `MsgBlock` sync fatal classification**
  (Round-11/12/13/14 P0 #2, pending architect re-verification):
  - `p2p/bft_sign_state.go`, `p2p/bft_consensus.go`, `p2p/peer.go`: reordered `validateBlockBodyStateless` so cheap count, byte-size, schedule, and SHA-256 commitment checks (`TxCount`, `TxRoot`, `EvidenceHash`, `ExamRoot`) run BEFORE expensive ML-DSA-65 signature verifications (`ProposerSig`, `VerifyTx`, `VerifyEquivocationEvidence`), verified at the real execution point via `crypto.VerifyCallCount() == 0`; wired the shared gate unconditionally at `processProposalMsg` entry (BEFORE writing `proposalsByHR[hr]` or `blocksByHash`) and on next-height `MsgBlock` sync; deleted sentinel-matching `isSyncPeerFaultError` and replaced it with strict stage-based classification on the `MsgBlock` sync path: Stage 1 (Height/PrevHash + `+2/3` QC verification) and Stage 2 (`validateBlockBodyStateless`) failures are peer faults (`+50` penalty), while ANY Stage 3 (`PrepareBlock`/persist) error after Stages 1 & 2 pass triggers `LatchFatalStop`/`ErrFatalConsensusStop` with `0` peer penalty — identical to `commitWithQC`, even when the execution error wraps overloaded sentinels such as `ErrUnknownValidator` or `ErrInvalidBlock`.
  - **Wire `v10` known consequence**: under `v10`, a relay can still mutate uncommitted fields (such as `Reveal.ClaimedSteps`, read during challenge settlement at `protocol/epoch.go`), causing state divergence on the victim node and subsequent `ErrStateRootMismatch` → `LockOutFatal` halt on the next honest QC block (i.e. a relay can halt a node under `v10`); `v10` wire format is unchanged and this is resolved in Wire `v11` (`SPEC #35` S3-1 / R4 / `ExamRoot` `Name` commitment).
  - Incorporated verbatim `p2p/audit_r11B_wal_test.go::TestAuditR11B_RelayMutatedProposalFieldsMustNotPoisonRound` (9/9 PASS), `p2p/audit_r13B2_gate_test.go` (`CommittedButStatelessInvalidRejected` PASS; the 3 known `v10` uncommitted-field gaps skipped with `SPEC #35` references), `p2p/audit_r14B2_sync_test.go` (`TamperedTxRootZeroSignatureVerifies` and `QCVerifiedEvidenceFailureMisclassifiedAsPeerFault` PASS; diagnostic log line 154 adjusted after deleting `isSyncPeerFaultError`), and `p2p/r12_p0_1_proposal_block_gate_test.go` (including `VerifyCallCount()==0` cheap-check test and `TestR14_P0_2_SyncPathQCVerifiedPeerClassSentinelStillFatals` exercising a real Stage-3 `ledger.ErrInvalidBlock` `header epoch != active epoch` failure).
- **Phase C unwired prerequisites: `EvaluateDocuments` 0-byte cross-batch guard, `StepByteLens` `MaxDocBytes` overflow cap, native first-byte spec, and DAS `TensorMeta`/`ChunkMerkleRoot` binding**
  (Round-8 P2 #11, pending architect re-verification):
  Compacted out `ByteCount == 0` buckets in `evalvm.EvaluateDocuments` and
  `aggregateRawByteBatches` so cross-batch multi-byte tokens or fully masked
  Layer 2 buckets can never trigger `SPEC-004 §6.2` division by zero; added
  overflow-checked `evalvm.MaxDocBytes` (`64 KiB`) validation on `StepByteLens`
  sums and `BuildTokenizedExamDocument` to prevent wraparound/allocation panics;
  documented the native 256-byte unpredicted first-byte rule, `MaxDocBytes`,
  and non-empty batch invariant in `spec/SPEC-004-EXAM-ORACLE.md §6.1`; added
  `BrainManifest.TensorChunkRoots` and `BrainManifest.Validate()` in
  `storage/` verifying `ComputeTensorLeaf(TensorMeta[i], TensorChunkRoots[i]) == ChunkHashes[i]`
  for every tensor (including unsampled tensors) and `ChunkMerkleRoot == WeightRoot`
  in `ProveChunk`, `VerifyChunkProof`, and `RunDASAudit`.
- **Fail-closed `release.yml` publish check (`GH_REPO` + explicit HTTP 404 vs error) & `README`/`CHANGELOG` honesty cleanup**
  (Round-8 P1 #10, pending architect re-verification):
  Added `GH_REPO: ${{ github.repository }}` and `--repo "${GH_REPO}"` to the
  checkout-free `publish` job in `.github/workflows/release.yml` and replaced
  the fail-open `gh release view` check with an explicit `gh api -i` HTTP
  status check that proceeds ONLY on HTTP `404`, refuses overwrite on `200`,
  and fails closed on any auth/network/CLI error; removed absolute
  `"bit-identical ... across every CPU count ... enforced by a static AST
  consensus gate"` phrasing in `README.md`, marked all Round-7 `CHANGELOG.md`
  entries explicitly as `pending architect acceptance` (and deduplicated
  Round-7 P2 #13).
- **Entry-point `Clone` guards against input write-aliasing (Consensus Invariant #5)**
  (Round-8 P1 #7, pending architect re-verification):
  Cloned caller-supplied consensus inputs on entry in `ledger.Chain.SubmitTx`
  (`tx.Clone()`), `ledger.NewChainWithCommittee`/`NewChain`
  (`genesisBaseline.Clone()`), `ledger.Chain.produceBlockForRoundWithExamLocked`
  (`examPayload.Clone()`, `tx.Clone()`, `ev.Clone()`),
  `protocol.NewEpochEngine` (`baseline.Clone()`), `SubmitCommitment` /
  `SubmitBootstrapCommitment` (`cloneSignedCommitment`),
  `FinalizeFutureReality` (`canaryExam.Clone()`, `fullExam.Clone()`),
  `SubmitReveal` (`sub.Clone()`), and `FinalizeRatchetAndMint`
  (`winner.Reveal.Brain.Clone()`, `winner.Manifest.Clone()`, returning
  `summary.Clone()`); added behavioral write-aliasing guard tests in
  `protocol/r8_p1_7_input_aliasing_test.go` and
  `ledger/r8_p1_7_input_write_aliasing_test.go`.
- **BFT `commitWithQC` dropped `Block.Evidence` & CometBFT fatal-stop on committed-block apply failure**
  (Round-8 P0 #1, pending architect re-verification):
  Replaced manual field-by-field block reconstruction in
  `p2p/bft_consensus.go` `commitWithQC` with `cand.Clone()` + `qc.Clone()` so
  `Block.Evidence` is never dropped on commit (which previously halted dynamic
  BFT on the first equivocation); on `ApplyBlock` failure for a `+2/3`
  committed block, nodes now halt cleanly with `ErrFatalConsensusCommit`
  instead of silently returning `nil`; added 4-validator dynamic-BFT
  equivocation slashing test, fatal-stop test, and 5-platform CI replay fixture
  covering real `p2p` commit-path + wire-codec evidence blocks
  (`p2p/testdata/p2p_commit_replay_golden.json`).
- **Slashing-window pruning of `validatorSetAtHeight` & DAS manifest `WeightRoot` verification**
  (Round-7 P2 #15, pending architect acceptance — `TensorMeta`/`ChunkHashes` binding follow-up tracked in Round-8 P2 #11):
  `ledger.Chain.advanceValidatorsForNextHeight` now prunes
  `validatorSetAtHeight` entries older than `Schedule.EpochDuration` (using
  `crypto.SortedKeys` to uphold Invariant #4) so historical committee snapshots
  stay bounded; `VerifyHeaders` validates `ValidatorsHash`/`NextValidatorsHash`
  continuity for pruned historical heights while `node/` caches bounded
  provenance validator sets (`<= MaxProvenanceBlockRange`);
  `storage.VerifyChunkProof` now verifies `len(ChunkHashes) == len(TensorMeta)`
  and `WeightRoot == ComputeMerkleRoot(ChunkHashes)`.
- **Docs/tests cleanup: `WHITEPAPER` wording, `TestKnownGap_*` renames, non-race `< 1ms` mempool gate & BFT event sync**
  (Round-7 P2 #14, pending architect acceptance — wall-clock `< 1ms` gate superseded by deterministic work bounds in Round-8 P1 #8):
  Removed `"Proof"` and `"windfall eliminated"` from `WHITEPAPER.md` §5.4 and
  replaced `"calibrated"` with `"assumed"` in `sim/montecarlo.go`; renamed
  known-gap scenarios (`#1`, `#2B`, and `#3` dual-source) in
  `sim/attack_scenarios_test.go` to `TestKnownGap_*` with remediation spec
  references; tightened `TestP0_4_FullPool4096SingleSubmitUnder1ms` in
  `ledger/mempool_txpool_test.go` to strictly `< 1ms` in non-race builds
  (`< 5ms` under `-race`); replaced the raw `250ms` sleep in
  `TestA5TendermintSafetyNoConflictingCommits` with deterministic event-based
  wait for Round-0 prevote lock/commit.
- **Complete official BIP-350 test vector suite & `SPEC-003 §5.2` Bech32m sync**
  (Round-7 P2 #13, pending architect acceptance):
  Expanded `crypto/bech32m_bip350_test.go` to cover all 7 valid and 14 invalid
  Bech32m strings, all 5 valid SegWit v1–v16 Bech32m addresses (including 40B v1
  and 2B v16), all 3 legacy v0 Bech32 rejections, and all 15 official BIP-350
  invalid SegWit address vectors (removing the `if i == 3` mixed-table hack);
  updated stale `SPEC-003 §5.2` trusted-signer address format from `noe1_<64-hex>`
  to canonical BIP-350 Bech32m (`noe1...`).
- **PEX duplicate-dial race & handshake-vs-broadcast sync race**
  ([#17](https://github.com/noegesis/noegesis/pull/17), [`4bb1592`](https://github.com/noegesis/noegesis/commit/4bb1592), [`def08d1`](https://github.com/noegesis/noegesis/commit/def08d1)):
  Added atomic pre-dial guard under `peersMu`, idempotent duplicate outbound
  attach, and post-`helloSeen` catch-up push for blocks committed mid-handshake
  *(note: `#17`'s unauthenticated `PeerID` deduplication was superseded and
  removed by Round-8 P0 #4 Part 1 below; authenticated deduplication moves to
  Wire `v11` STS)*.
- **Windows Winsock TCP RST in P2P tests**
  ([#13](https://github.com/noegesis/noegesis/pull/13), [`2fbb43c`](https://github.com/noegesis/noegesis/commit/2fbb43c)):
  Deferred client `conn.Close()` until after server frame processing so Winsock
  does not discard unread server buffers on early socket close.
- **CI `! grep -q` silent-pass bug**
  ([#7](https://github.com/noegesis/noegesis/pull/7), [`cf4b095`](https://github.com/noegesis/noegesis/commit/cf4b095)):
  Replaced `! grep -q` under `set -e` (where bash disables `errexit` on negated
  commands) with explicit `if grep -q ...; then exit 1; fi`.
- **Hold reserved test TCP ports open simultaneously until child nodes start (`cmd/noegesis-node/fatal_exit_test.go`, `t5_fault_test.go`, `compare_nodes_test.go`, `datadir_lock_cli_test.go`)**:
  Replaced the single-port close-immediately `reserveFreeTCPAddr` helper with `reserveTCPPorts(t, n)` (`tcpPortReservation`), which keeps all reserved `127.0.0.1:0` listeners kernel-bound until immediately before each child `noegesis-node` process starts (via `ReleaseRange`/`Release` with `t.Cleanup` fallback); prevents Linux ephemeral-port reuse from assigning the same port to two nodes or in-process proxy/feed/echo listeners in the same test (which caused `TestT5_MultiProcessFaultScenarios/5_NetworkLatency` to fail with `bind: address already in use`). Added unit guard `TestReserveTCPPorts_SimultaneousReservationBlocksCollision`.

### Security

> Cross-reference: see [`SECURITY.md` Supported Versions & EOL table](SECURITY.md#supported-versions)
> for the full list of known `v0.9.0` vulnerabilities closed on `main`.

- **Remove unauthenticated `PeerID` eviction/blocking eclipse primitive & close repeat-`MsgHello` `incompatiblePeers` poisoning**
  (Round-8 P0 #4 Part 1 & Round-9 P0 #3, pending architect acceptance):
  Removed all pre-authentication `HelloMsg.PeerID`-based peer disconnection,
  eviction, and rejection in `p2p/peer.go` (defeating PEX identity-spoofing
  eclipse attacks prior to Wire `v11` STS mutual authentication specified in PR
  #35); treated a second `MsgHello` on an already-handshaked connection as an
  immediate protocol violation (disconnect + penalize); restricted
  `incompatiblePeers` recording strictly to this node's own outbound
  `dialedAddr` (never peer-advertised `ListenAddr`); and isolated outbound
  `dialedAddr` from inbound `remoteListen` so spoofed inbound `ListenAddr`
  advertisements cannot block outbound `Connect` or poison persistent-peer
  reconnects. Verified by
  `TestR8_P0_4_ImpersonatingHonestPeerIDCannotEvictOrBlockHonestPeer` and
  `TestAuditR9D_RepeatHelloPoisonsIncompatiblePeers`.
- **Atomic `ApplyBlock`, non-BFT proposer enforcement, and Invariant #5 write-aliasing closure**
- **Atomic `ApplyBlock`, non-BFT proposer enforcement, and Invariant #5 getter/ApplyBlock write-aliasing hardening**
  ([`1559724`](https://github.com/noegesis/noegesis/commit/1559724);
  [#15](https://github.com/noegesis/noegesis/pull/15), [`6f58113`](https://github.com/noegesis/noegesis/commit/6f58113); additional entry-point input clones tracked in Round-8 P1 #7):
  `ApplyBlock` executes on a cloned chain before committing, clones inbound
  blocks, `ProduceBlock*` returns defensive clones, `EnableBFT` rejects calls
  above height 0, and `node.store` is unexported.
- **Non-custodial HTTP boundary, Slowloris `ReadTimeout`, and key-file `open + fstat` check**
  ([`554a2dc`](https://github.com/noegesis/noegesis/commit/554a2dc);
  [#16](https://github.com/noegesis/noegesis/pull/16), [`d2e0044`](https://github.com/noegesis/noegesis/commit/d2e0044)):
  Enforced Consensus Invariant #8 (no custodial signing, no wildcard CORS on
  state-changing `POST`, strict `application/json`), added `http.Server`
  `ReadHeaderTimeout`/`ReadTimeout`/`WriteTimeout` plus per-request body read
  deadlines, and switched validator key loading to `open`-then-`fstat` verifying
  regular file, `0600` mode, and matching UID.
- **P2P handshake gate, bounded `GetBlocks`, and `MsgEvidence` exact-hash dedup**
  ([`88a5374`](https://github.com/noegesis/noegesis/commit/88a5374);
  [#12](https://github.com/noegesis/noegesis/pull/12), [`7ad8bfd`](https://github.com/noegesis/noegesis/commit/7ad8bfd)):
  Blocked all non-`MsgHello` messages prior to handshake completion, capped
  `GetBlocks` to `128` blocks with per-peer rate limits and connection/IP caps,
  and keyed pre-verify `MsgEvidence` dedup strictly by exact evidence hash with
  objective-only peer penalties.
- **Narrowed `go/types` transitive-closure AST consensus invariant gate**
  ([#14](https://github.com/noegesis/noegesis/pull/14), [`635c431`](https://github.com/noegesis/noegesis/commit/635c431)):
  Removed `crypto.SortedKeysFunc`, banned `// +build` / platform filename
  suffixes / all function-typed package `var`s / generic map `range` in
  consensus packages, expanded `p2p` helper call-graph tracing across function
  values, and added 7 adversarial bypass regression tests.

### Removed

- Removed `TxEquivocationEvidence` from the account mempool in favor of
  independent `Block.Evidence` / `EvidencePool` with 90% burn + 10% proposer
  inclusion reward ([#8](https://github.com/noegesis/noegesis/pull/8), [`07ea3b9`](https://github.com/noegesis/noegesis/commit/07ea3b9)).
- Removed server-side custodial HTTP signing endpoints, `UseNodeIdentity` /
  `MinerSeedHex` shortcuts, and `POST /api/block/produce`
  ([`554a2dc`](https://github.com/noegesis/noegesis/commit/554a2dc)).
- Removed `crypto.SortedKeysFunc` ([#14](https://github.com/noegesis/noegesis/pull/14), [`635c431`](https://github.com/noegesis/noegesis/commit/635c431))
  and the static built-in corpus fallback on live exam assembly
  ([`1559724`](https://github.com/noegesis/noegesis/commit/1559724)).

---

## [v0.9.0] — 2026-12-08 (`protocol_version = 7`, **ARCHIVED / UNSUPPORTED**)

> **What this means for users**: Archived early engineering prototype with known
> P0 security vulnerabilities (see [`SECURITY.md`](SECURITY.md#supported-versions));
> **do not run on exposed networks** — build from `main` instead.

> [!WARNING]
> **`v0.9.0` is archived and UNSUPPORTED (see [SECURITY.md](SECURITY.md)).**
> It predates all Phase A security fixes on `main` and has **no GitHub Build
> Provenance attestation** (built manually from [`6d13e82`](https://github.com/noegesis/noegesis/commit/6d13e8274fa5)
> before `.github/workflows/release.yml` existed).

- **Added / Changed**: 3.59× faster `SPEC-002` incremental 4 KiB-leaf State
  Merkle VM, offline `Qwen2.5-0.5B` CLI evaluation preset, and Synapse Pulse
  observatory updates ([`6d13e82`](https://github.com/noegesis/noegesis/commit/6d13e8274fa5)).
- **Build record**: Initial prototype binaries (`noegesis-node`,
  `noegesis-wallet`, `noegesis-import`, `noegesis-eval`) built manually with
  `go1.27.2`, `CGO_ENABLED=0`, `-trimpath`, `-ldflags="-s -w"` prior to tagging
  `v0.9.0` (embedding module pseudo-version `v0.8.2-0.20261208103024-6d13e8274fa5`).

---

## Historical Pre-`v0.9.0` Prototypes (**ARCHIVED / UNSUPPORTED**)

All tags below are historical Phase 0 engineering milestones archived on
[GitHub Releases](https://github.com/noegesis/noegesis/releases) and are
**unsupported** ([`SECURITY.md`](SECURITY.md#supported-versions)).

## [v0.8.1] — 2026-12-08 (`protocol_version = 7`, **ARCHIVED / UNSUPPORTED**)

> **What this means for users**: Early prototype adding Layer 1 BFT `ExamRoot` convergence and transaction gossip.

- Added `MsgTx (0x0F)` mempool gossip, Layer 1 BFT `ExamRoot` convergence, and Synapse Pulse SSE relay ([`6c8554d`](https://github.com/noegesis/noegesis/commit/6c8554d)).

## [v0.8.0] — 2026-12-08 (`protocol_version = 7`, **ARCHIVED / UNSUPPORTED**)

> **What this means for users**: Introduced multi-validator ML-DSA-65 BFT consensus prototypes.

- Added autonomous post-quantum BFT committee, view-change prototypes, and consensus `ExamRoot` anchoring ([`7070a13`](https://github.com/noegesis/noegesis/commit/7070a13)).

## [v0.7.0] — 2026-12-08 (`protocol_version = 5`, **ARCHIVED / UNSUPPORTED**)

> **What this means for users**: Added parallel `SPEC-002` evaluation and HuggingFace safetensors import CLI.

- Added parallel `SPEC-002` VM execution, flagship HF safetensors import (`noegesis-import`), and Wire `v5` exam sync ([`a24261e`](https://github.com/noegesis/noegesis/commit/a24261e)).

## [v0.6.0] — 2026-12-08 (`protocol_version = 4`, **ARCHIVED / UNSUPPORTED**)

> **What this means for users**: Added live Atom feed fetching for Layer 1 reality exams.

- Added multi-source Layer 1 reality exam fetching, offline exam WAL persistence, and `SPEC-002` HF verification ([`f20a255`](https://github.com/noegesis/noegesis/commit/f20a255)).

## [v0.5.0] — 2026-12-08 (`protocol_version = 4`, **ARCHIVED / UNSUPPORTED**)

> **What this means for users**: Added genesis ceremony tooling, `SPEC-003` draft, and Docker PEX cluster demo.

- Added fair-launch genesis ceremony commands, `SPEC-003`, zero-NOE RSI agent prototype, and Docker PEX cluster ([`bf7c25f`](https://github.com/noegesis/noegesis/commit/bf7c25f)).

## [v0.4.0] — 2026-12-08 (`protocol_version = 4`, **ARCHIVED / UNSUPPORTED**)

> **What this means for users**: Added peer discovery (PEX), free-entry slots, and ML-DSA-65 `check-update`.

- Added decentralized PEX peer discovery, bounded 0-NOE bootstrap slots, and post-quantum release manifest verification ([`7b8ce77`](https://github.com/noegesis/noegesis/commit/7b8ce77)).

## [v0.3.0] — 2026-12-08 (`protocol_version = n/a`, **ARCHIVED / UNSUPPORTED**)

> **What this means for users**: Added zero-premine genesis, P2MR CLI wallet prototype, and local OpenAI-compatible inference API.

- Added zero-premine genesis, P2MR post-quantum wallet (`noegesis-wallet`), OpenAI-compatible `/v1/chat/completions`, and offline PWA ([`8a8a3b7`](https://github.com/noegesis/noegesis/commit/8a8a3b7)).

## [v0.2.0] — 2026-12-08 (`protocol_version = n/a`, **ARCHIVED / UNSUPPORTED**)

> **What this means for users**: Added `SPEC-002` HuggingFace bridge, tensor CAS storage, and P2P delta sync prototypes.

- Added `SPEC-002` HF bridge, in-memory CAS/DAS storage prototype, P2P delta sync, and Python RSI agent ([`92b5920`](https://github.com/noegesis/noegesis/commit/92b5920)).

## [v0.1.0] — 2026-12-07 (`protocol_version = n/a`, **ARCHIVED / UNSUPPORTED**)

> **What this means for users**: Initial Proof-of-Intelligence pure-integer `SPEC-001` VM and local dashboard prototype.

- Initial Proof of Intelligence prototype with pure-integer `SPEC-001` VM, epoch ratchet state machine, and local web dashboard ([`5c4baf0`](https://github.com/noegesis/noegesis/commit/5c4baf0)).

---

[Unreleased]: https://github.com/noegesis/noegesis/compare/v0.9.0...HEAD
[v0.9.0]: https://github.com/noegesis/noegesis/compare/v0.8.1...v0.9.0
[v0.8.1]: https://github.com/noegesis/noegesis/compare/v0.8.0...v0.8.1
[v0.8.0]: https://github.com/noegesis/noegesis/compare/v0.7.0...v0.8.0
[v0.7.0]: https://github.com/noegesis/noegesis/compare/v0.6.0...v0.7.0
[v0.6.0]: https://github.com/noegesis/noegesis/compare/v0.5.0...v0.6.0
[v0.5.0]: https://github.com/noegesis/noegesis/compare/v0.4.0...v0.5.0
[v0.4.0]: https://github.com/noegesis/noegesis/compare/v0.3.0...v0.4.0
[v0.3.0]: https://github.com/noegesis/noegesis/compare/v0.2.0...v0.3.0
[v0.2.0]: https://github.com/noegesis/noegesis/compare/v0.1.0...v0.2.0
[v0.1.0]: https://github.com/noegesis/noegesis/releases/tag/v0.1.0
