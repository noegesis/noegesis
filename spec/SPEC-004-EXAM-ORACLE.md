# SPEC-004: Exam Oracle — Proposer-Neutral, Poisoning-Bounded Epoch Exams

> **Status:** Draft. Architecture-approved design, 2026-12-08. Parameters marked
> *calibrate* are initial values, to be tuned on testnet.
> **Supersedes:**
> - The Layer 1 exam assembly path: `ExamProvider`, `miner.AssembleLayer1RealityBundle`
>   used inside consensus, and `MsgGetExamBundle`/`MsgExamBundle` exam sync.
> - The Phase A2 interim rule ("proposer places exam bytes in the block body").
> - The Layer 2 seed `SHA256(blockhash(H_commit+k) ‖ t)`.
>
> **Amends:** SPEC-005 §2 (reward metric becomes the Layer 1/Layer 2 blend in §6.3),
> SPEC-005 §3 (the significance test runs on the trimmed set from §6.2), and SPEC-005
> §0.4 (adds a data-contributor share, §7.2).
>
> **Depends on:** SPEC-001/002 (VM), SPEC-003 (transactions, timestamps, validator
> slashing), SPEC-005 (fees, mint conditions).

---

## 1. Problem Statement and Threat Model

The exam `E_t` is the protocol's fitness function. If a party can shape it after models
are committed, Proof of Intelligence collapses into "whoever controls the exam wins".

### 1.1 Adversaries

| ID | Adversary | Capability |
|---|---|---|
| A1 | **Proposer** | Chooses which transactions enter its blocks; may also be a miner |
| A2 | **Poisoning miner** | Knows its own committed model `M_a`. After `H_commit`, it can publish or submit text that `M_a` compresses unusually well, such as `M_a`'s own greedy samples or text from its private training set |
| A3 | **Sybil** | Creates many identities. Bounded only by economic cost |
| A4 | **Seed grinder** | A validator who can bias the randomness seed by choosing block contents or by withholding |
| A5 | **Censor** | Proposers who refuse to include honest data contributions |

### 1.2 Security goals

| ID | Goal | Strength |
|---|---|---|
| G1 | **Proposer neutrality.** No proposer has any discretion over which bytes form the exam, beyond the censorship bound in §8 | Structural |
| G2 | **Zero I/O in consensus.** The exam is a pure function of chain data | Structural |
| G3 | **Bounded poisoning.** An adversary owning a fraction `f` of the sampled exam can raise its measured improvement by at most the bound in §6.4. The bound must stay below the mint threshold for any `f` it can economically afford | Quantitative |
| G4 | **Commit-before-content.** All Layer 1 data enters the chain strictly after `H_commit`. Layer 2 items derive from a seed that does not exist at `H_commit` | Structural |
| G5 | **Statistical power.** The exam is large enough for the SPEC-005 §3 significance test | Parametric |

### 1.3 Explicit non-goal (honesty clause)

Consensus **cannot** prove that a piece of Layer 1 content was *created* after
`H_commit`. It can prove only that the content *entered the chain* after `H_commit`. Old
text resubmitted as new, which models may have trained on, is contamination that
consensus cannot detect. This SPEC does not try to detect it. Instead it bounds the
damage any single party can do (G3).

`WHITEPAPER.md` Axiom 2 and FAQ Q9 must be reworded accordingly. Layer 1 is
"post-commit **inclusion**", not "post-commit **creation**". Only Layer 2 keeps the
strong "content did not exist at commit time" property.

---

## 2. Epoch Timeline

This refines the existing schedule. Phase boundaries require **both** the block count
and the minimum elapsed block time (Phase A9).

| Window | Heights | Actions |
|---|---|---|
| Commit | `[H_start, H_commit]` | Miners commit brains (unchanged). Committee validators submit `TxBeaconCommit` |
| Data | `(H_commit, H_data]` | Anyone may submit `TxExamData` (§3). The tx must be **included** in this window. Inclusion height is authoritative, not signing time |
| Beacon reveal | `(H_data, H_exam]` | Committee validators submit `TxBeaconReveal` (§4) |
| Exam derivation | at `H_exam` | Every node runs `DeriveExam(chain)` (§5). There is no proposer input and no fetching |
| Reveal → Final | `(H_exam, H_final]` | Unchanged (SPEC-005, Phase A7) |

Initial `FutureDelay` split (*calibrate*), with the 1,440-block / 24 h phase divided as:

| Sub-window | Blocks | Minimum duration |
|---|---|---|
| Data | 1,200 | 20 h |
| Beacon reveal | 240 | 4 h |

---

## 3. Layer 1 Data Contributions (`TxExamData`)

### 3.1 Transaction

```
TxExamData {
  Epoch        uint64
  Content      []byte      // inline, MinDocBytes <= len <= MaxDocBytes
  ContentHash  Hash        // SHA256(Domain "noegesis/v1/examdoc" ‖ Content), must match
  SourceMeta   []byte      // <= 256 B, informational only, IGNORED by consensus
  DataFee      uint64      // non-refundable, >= DataFeePerKiB * ceil(len/1024)
  // or, in bootstrap mode (§3.4): PowTicket
  Sender, Nonce, Sig       // standard SPEC-003 envelope
}
```

### 3.2 Validity rules (deterministic, checked in `applyTx`)

1. The tx is included at a height in `(H_commit, H_data]` for its `Epoch`.
2. `MinDocBytes <= len(Content) <= MaxDocBytes`.
3. `ContentHash` is correct, and **exact-duplicate free**. `ContentHash` must not equal
   any `TxExamData` hash already accepted in this epoch, or in the previous
   `DedupEpochs` epochs. The node keeps that set in state; it is committed in the state
   root.
4. Per-sender limit: at most `MaxDocsPerSender` documents per epoch. This is not a sybil
   defense; it only bounds state growth per key.
5. Fee: `DataFee` is burned 100%. Its purpose is to make sybil volume cost real money,
   not just locked capital.

### 3.3 Why inline content

Content lives inside blocks, so **data availability is guaranteed by block validity**.
No separate DA layer is needed for the exam. Pool volume is bounded by
`blocks_in_window × MaxBlockBytes` (*calibrate*). Nodes may prune exam-document bodies
after `H_final + ArchiveEpochs`. Archive nodes keep them for full replay.

### 3.4 Bootstrap mode

While circulating supply is below `GenesisBootstrapThresholdNoets` (SPEC-003 §3.2), a
`TxExamData` may carry a `PowTicket` instead of a fee. The ticket must have difficulty
of at least `DataPowBitsPerKiB × ceil(len/1024)`, so total work scales with size. The
per-document size cap and all sampling rules are unchanged.

### 3.5 What happens to `miner/reality_feed.go`

It becomes an **off-chain contributor tool**: fetch arXiv/GitHub/Atom content, then
submit it as `TxExamData`. It is no longer called from any consensus path.
`node -reality-feeds` becomes an optional contributor daemon.

### 3.6 Content licensing (informative policy pointer)

Because `TxExamData.Content` is stored inline inside blocks and replicated permanently by
archive nodes, contributors MUST submit only text whose copyright status permits public
redistribution (e.g., `CC0-1.0`, `CC-BY-4.0`, public domain, or permissive open-source
documentation), and SHOULD record source attribution / SPDX metadata in `SourceMeta`.
See [`docs/CONTENT-LICENSE.md §2.2`](../docs/CONTENT-LICENSE.md) for the full exam-text
licensing policy. Consensus nodes perform **no** legal or copyright checks in `applyTx`;
compliance rests solely with the account signing `TxExamData`.

---

## 4. Randomness Beacon

The exam seed must not be choosable by any single party.

1. **Commit.** Each committee validator `v` active at `H_commit` submits
   `TxBeaconCommit{Epoch, H(Domain ‖ secret_v)}` during the commit window.
2. **Reveal.** During `(H_data, H_exam]`, `v` submits `TxBeaconReveal{Epoch, secret_v}`.
   It must match the commitment.
3. **Seed.**
   `Seed_t = SHA256(Domain "noegesis/v1/exam-seed" ‖ Epoch ‖ XOR of all valid secret_v ‖ hash(block H_data))`.
4. **Withholding.** A committed validator that does not reveal is slashed
   `BeaconSlashNoets` (*calibrate*, at least 10× the expected one-bit bias value) and
   loses its share of that epoch's validator pool.
5. **Residual bias, stated honestly.** The last revealer can withhold. That gives it a
   choice between two seeds at the cost of a slash. `k` colluding withholders get `2^k`
   choices at the cost of `k` slashes. A future upgrade to a VDF or threshold beacon
   removes this; it is out of scope here.

The same `Seed_t` drives Layer 1 sampling (§5) and Layer 2 generation (§6.5). It
replaces `blockhash(H_commit + k)`, which a proposer can grind for free.

---

## 5. Deterministic Exam Derivation (`DeriveExam`)

Input: all valid `TxExamData` for epoch `t` (the pool `P`), `Seed_t`, and the parameters.
Output: an ordered list of exam **documents**, the canary subset, Layer 2 items, and
`ExamRoot`.

1. **Order the pool** by `ContentHash`, ascending. The pool order then does not depend
   on block order, so proposers cannot influence sampling by reordering.
2. **Weighted sampling without replacement.** Each document's weight is
   `w_i = len(Content_i)`. Use the deterministic Efraimidis–Spirakis exponential key
   `E_i / w_i` where `E_i = 64 - log2(u_i)` is computed in pure-integer Q62 fixed point
   via Turner (2010) bit-by-bit squaring, compared by exact 128-bit cross-multiplication
   (`E_i * w_j` vs `E_j * w_i`), and tie-broken on `SHA256(Seed_t || ContentHash_i)`
   ascending. The exact integer procedure is given in Appendix A.
3. Take documents in key order until `TargetL1Bytes` is reached, subject to the
   **per-sender exam cap**: no sender's documents may exceed `MaxSenderShareBps` of
   `TargetL1Bytes`. Skip documents that would breach the cap.
4. If the sampled bytes fall short of `MinL1Bytes`, or fewer than `MinDistinctSenders`
   senders are represented, the epoch is **L1-insufficient**. In that case no mint
   happens (SPEC-005 §3 fails safe), and the baseline is still re-scored for telemetry.
5. **Canary** = the first documents in sampled order until `TargetCanaryBytes` is
   reached. The canary is a strict subset of the full exam.
6. **ExamRoot** = Merkle root over `(ContentHash_i, len_i)` in sampled order, then the
   Layer 2 item hashes, then the parameter-set hash. The block header at `H_exam+1`
   carries `ExamRoot` as a **checksum only**. Every node derives it independently. A
   header whose `ExamRoot` differs from the node's own result is invalid. There is no
   "adopt the proposer's bundle" path.

---

## 6. Scoring

### 6.1 Per-document evaluation (VM change)

- Each exam document is evaluated from a **fresh VM state**. No context spills between
  documents. Per-document results are bit-exact and independent, so they can be
  evaluated in parallel across documents with no effect on determinism.
- Within a document, the byte stream is split into consecutive **batches** of
  `BatchBytes` (default `4096 B`), assigning each step `t` to batch index
  `floor(byteOff_t / BatchBytes)` where `byteOff_t = sum_{j < t} stepBytes_j`.
  **Trailing short-batch & non-empty batch rule (unified across `EvaluateDocuments`
  and `EvaluateRawBytes`)**: the final trailing batch of fewer than `BatchBytes`
  raw bytes is **preserved**, so short documents (`MinDocBytes = 1 KiB < 4 KiB`
  and Layer 2 items) never collapse to zero batches. Whenever a multi-byte token
  straddles a `BatchBytes` boundary (e.g. starting at byte `4095` with width `>= 2`)
  or a Layer 2 `ScoreMask` masks every step in a bucket, any resulting bucket with
  `ByteCount == 0` MUST be omitted and remaining batches compacted sequentially
  (`BatchIndex = 0, 1, ...`) so EVERY emitted batch strictly satisfies
  `ByteCount > 0` (preventing division by zero in §6.2). Because each token is
  attributed atomically to the bucket of its starting byte offset, a batch's
  `ByteCount` MAY exceed `BatchBytes` to accommodate a cross-batch multibyte
  token. Both `EvaluateDocuments`
  and `EvaluateRawBytes` emit per-batch `TotalMicroNats(batch)` and exact
  `ByteCount(batch)` (counting strictly scored raw bytes when a Layer 2
  `ScoreMask` is present). Batches never cross document boundaries, so every
  batch belongs to exactly one sender.
- **Native 256-byte vs BPE first-byte convention**: In BPE mode (`tok != nil`),
  the VM prepends `tok.BOS`, so all `len(rawDoc)` raw bytes (including byte `0`)
  are predicted (`sum(StepByteLens) == len(rawDoc)`). In native 256-byte mode
  (`tok == nil`), there is **no BOS token**: byte `0` serves as initial context
  and is **not** predicted (`steps = len(rawDoc) - 1`, `totalRawBytes = len(rawDoc) - 1`).
  Both `EvaluateRawBytes` and `BuildTokenizedExamDocument`/`EvaluateDocuments`
  MUST follow this exact convention.
- **Document byte cap (`MaxDocBytes`)**: Every `StepByteLens[t]` MUST be `>= 1`,
  the raw document length in BOTH native 256-byte mode (`len(rawDoc)`) and BPE
  mode (`sum(StepByteLens) == len(rawDoc)`) MUST NOT exceed `evalvm.MaxDocBytes`
  (`65536` bytes, §9; single source of truth enforced by `ExamOracleParams.Validate()`),
  preventing integer wraparound or unbounded batch allocation panics.
- Required VM API addition: `EvaluateDocuments(brain, docs, limits)`. It returns
  per-batch totals and byte counts, per-document totals, and a `TraceRoot` over
  the document trace roots in exam order. To prevent byte-attribution fraud
  (same token stream with different `StepByteLens` yielding identical roots and
  divergent per-byte loss), each document commits its canonical step-byte-length
  digest `stepLensHash_i = DomainHash("noegesis/v1/doc-step-byte-lens", be64(steps) || be64(l_0) || ... || be64(l_{steps-1}))`
  (treating omitted `StepByteLens == nil` identically to `[1, ..., 1]`) into both
  `DocEvalResult.TraceRoot = DomainHash("noegesis/v1/doc-trace", finalStepCheckpoint_i || stepLensHash_i)`
  and each `TraceRoot` Merkle leaf:
  `leaf_i = DomainHash("noegesis/v1/doc-trace-leaf", be32(i) || docRoot_i || stepLensHash_i)`,
  `TraceRoot = DomainHash("noegesis/v1/doc-trace-root", be32(len(docs)) || ComputeMerkleRoot(leaves))`.

### 6.2 Trimmed paired comparison (Layer 1)

For candidate `C` against baseline `B` on the same exam:

1. For each batch `j`, compute the per-byte difference
   `d_j = (Tot_B(j) − Tot_C(j)) / bytes_j`, as an integer floor in micro-nats/byte.
2. Rank batches by `d_j`, breaking ties by `(doc order, batch index)`. **Drop the top
   `TrimBps` and bottom `TrimBps` of batches by byte weight.** The remainder is the
   **scored set** `S_C`. It is computed per candidate.
3. Compute these on `S_C` only:
   - `L1_B` and `L1_C`: byte-weighted mean loss.
   - The SPEC-005 §3 significance statistic: batch-means LCB with `Z = 3`, using the
     `d_j` in `S_C`.
4. The full untrimmed `Loss_int64` is still computed and published for telemetry and
   leaderboard continuity. It is **not** used for minting or ranking.

### 6.3 Combined reward metric (amends SPEC-005 §2)

```
r_L1 = ln_q16( (L1_B << 16) / L1_C )        // on the trimmed set
r_L2 = ln_q16( (L2_B << 16) / L2_C )        // §6.5, answer bytes only
r    = ((10000 − L2WeightBps) * r_L1 + L2WeightBps * r_L2) / 10000
```

Both components are log ratios, so `r` stays additive across epochs. That preserves
the anti-split property of SPEC-005 §2.1.

Additional mint condition: `L2_C <= L2_B + L2RegressionToleranceMicroNats`. A model
that only gets better at Layer 1 while losing Layer 2 reasoning ability cannot mint.

Candidate ranking uses `r` (the highest wins), not the raw loss.

### 6.4 Poisoning bound (rationale for `TrimBps`)

Suppose an adversary controls a byte fraction `f < TrimBps` of the sampled exam.

- If its batches have the largest `d_j`, they are trimmed away completely.
- To survive trimming, the adversary must keep its `d_j` at or below the honest
  `(1 − TrimBps)` quantile, `q_hi`.
- Its maximum inflation of the trimmed mean improvement is therefore about
  `f · (q_hi − d̄_honest) / (1 − 2·TrimBps)`.

**Required invariant.** For the adversary fraction `f*` that costs as much as one
epoch's maximum reward, this inflation must be below the mint threshold implied by
`r_min`. Testnet calibration must measure the honest `d_j` distribution and publish
this check. If the check fails, raise `TrimBps`, `DataFeePerKiB`, or `TargetL1Bytes`.

The adversary's cost to reach `f*`: by §5.2 its sampling weight equals its byte share
of the pool, so it must submit about `f*/(1 − f*) × honest pool bytes`, each byte
paying a burned `DataFee`. Security therefore grows with **honest pool volume**. The
data-contributor share in §7.2 exists to grow that volume.

### 6.5 Layer 2: Seeded Formal Items

1. **Generator registry.** Each generator family is versioned and specified as
   bit-exact pseudocode in this SPEC's appendix (to be added per family). Candidate
   families:
   - multi-step modular arithmetic;
   - program-trace prediction (run a small generated program, predict its output);
   - symbolic algebra simplification with a canonical normal form;
   - small SAT or constraint instances with a canonical lexicographically-least
     solution;
   - sorting and permutation composition.

   The current `miner/formal_exam.go` families are **level 0 only**.
2. **Item format.** Each item is `prompt bytes ‖ "\nA: " ‖ answer bytes ‖ "\n"`. **Only
   answer bytes are scored.** Prompt bytes condition the model but are excluded from
   loss, because they are seeded noise. Required VM addition: a scoring mask.
3. **Adaptive difficulty.** Each family `k` has an integer level `ℓ_k` stored in state.
   At `H_final`, compare the baseline's mean answer loss on family `k` with the target
   band `[L2BandLow, L2BandHigh]`:
   - below the band (too easy): `ℓ_k + 1`;
   - above the band (too hard): `ℓ_k − 1`, with a floor of 0.

   Difficulty therefore ratchets with the baseline, and Layer 2 never saturates into a
   lookup table.
4. **Volume.** Generate items from `Seed_t` until the answer bytes reach
   `TargetL2AnswerBytes`. Layer 2 needs no data contributors, cannot be poisoned, and
   does not exist at `H_commit`.

---

## 7. Economics Interface (amendments to SPEC-005)

### 7.1 Data fee

`DataFeePerKiB` is burned 100% (§3.2). The fee schedule lives alongside the SPEC-005
parameters.

### 7.2 Data-contributor share (amends SPEC-005 §0.4; approved 2026-12-08)

On a successful mint, `DataShareBps` (*calibrate*, initial 500 = 5%) of `R(t,c)` goes
to the senders whose documents were in the winner's **scored set** `S_C`, pro-rata by
scored bytes. Rules:

- Senders whose batches were trimmed from `S_C` get nothing for those batches.
  Poisoned batches are typically the trimmed ones, so poisoning earns no data share.
- With no mint, there is no data share. This is still "issuance only on breakthrough",
  so it does not breach the principle that only Proof of Intelligence mints.
- Validators still receive no issuance (SPEC-005 §4.2 is unchanged).

---

## 8. Censorship Bound (A5)

Any proposer in the committee can include a `TxExamData`. A contribution is censored
only if **every** proposer during the 20 h data window refuses it. Under stake-weighted
rotation, an adversary with stake fraction `s < 1/3` proposes about `s` of the blocks.
Honest contributions are therefore included with high probability, and the remaining
risk is delay, not exclusion.

Required:

- Honest nodes gossip `TxExamData` through the mempool, using the existing `MsgTx`
  path.
- Honest proposers include valid `TxExamData` in fee-priority order, up to
  `MaxExamDataBytesPerBlock`.

---

## 9. Parameters (initial values, *calibrate*)

| Parameter | Initial value | Notes |
|---|---|---|
| `ParamSetVersion` | `1` | Canonical serialization version prefix |
| `DataWindowBlocks` / `DataWindowMinSeconds` | `1,200` / `72,000` (20 h) | Sub-window `(H_commit, H_data]` |
| `BeaconRevealBlocks` / `BeaconRevealMinSeconds` | `240` / `14,400` (4 h) | Sub-window `(H_data, H_exam]` |
| `L2GeneratorVersion` | `1` | Seeded Layer 2 generator registry version |
| `SamplingFracBits` | `62` | Appendix A Q62 Turner (2010) `log2` precision |
| `GenesisBootstrapThresholdNoets` | `1,000 NOE` | Circulating supply threshold for bootstrap PoW tickets |
| `MinDocBytes` / `MaxDocBytes` | 1 KiB / 64 KiB | |
| `MaxDocsPerSender` | 64 per epoch | State bound, not a sybil defense |
| `DedupEpochs` | 8 | |
| `DataFeePerKiB` | (set on testnet) | Burned (`>= DataFeePerKiB * ceil(len/1024)`) |
| `DataPowBitsPerKiB` | `10` | Bootstrap mode PoW difficulty per KiB (`PowTicket` binds `ContentHash`) |
| `TargetL1Bytes` / `MinL1Bytes` | 512 KiB / 128 KiB | `MinL1Bytes` = 32 batches × 4 KiB |
| `TargetCanaryBytes` | 16 KiB | |
| `MaxSenderShareBps` | 1000 (10%) | |
| `MinDistinctSenders` | 16 | |
| `BatchBytes` | 4096 | |
| `TrimBps` | 1000 (10% each side) | |
| `L2WeightBps` | 2500 | |
| `TargetL2AnswerBytes` | 32 KiB | |
| `L2RegressionToleranceMicroNats` | (set on testnet) | |
| `L2BandLow` / `L2BandHigh` | (set on testnet) | |
| `BeaconSlashNoets` | (set on testnet) | |
| `DataShareBps` | 500 | |
| `MaxExamDataBytesPerBlock` | 1 MiB | |

All parameters are hashed with version prefix `be32(1)` into `ParamSetHash` (`SPEC-003 §3.7.2`, golden v1 hex `bc099529cf7e96e42138d723dd9bda70203e15c08016e7db61f93c3aa623c595`), which is included in both `ExamRoot` and `NichePolicy.PolicyHash`.

**Verification-cost estimate (Edge tier).** About 544 KiB per evaluation, and every
node runs it twice (winner and baseline). At the measured Qwen2.5-0.5B throughput (about 49
tok/s, about 3.8 bytes/token), that is roughly 1.5–2 hours per epoch per node before
document-level parallelism. This is acceptable for Edge. Desktop and Flagship tiers still require
Phase C optimistic verification.

---

## 10. Migration From v0.9

1. Delete `ExamProvider` and the proposer-bundle adoption path
   (`p2p/bft_consensus.go:451-470`).
2. Delete `MsgGetExamBundle`/`MsgExamBundle` from consensus use. Bump the wire version.
3. Move `miner/reality_feed.go` to the contributor-tool role (§3.5).
4. Add the new transactions `TxExamData`, `TxBeaconCommit`, `TxBeaconReveal` to SPEC-003
   and `ledger/tx.go`. The pool, dedup set, beacon commits and Layer 2 levels go into
   the state root.
5. Add `EvaluateDocuments` and the scoring mask to `evalvm`, with new golden vectors.
6. Update `WHITEPAPER.md` Axiom 2, §3.3, §7.1 and FAQ Q9 (both languages) per §1.3.

---

## 11. Required Adversarial Tests

| # | Scenario | Expected result |
|---|---|---|
| T1 | Proposer is also a miner and includes extra self-generated docs in its own blocks | Sampling is ownership-blind. Its share is capped by `MaxSenderShareBps`, and the trimmed metric shows less than the §6.4 bound of inflation |
| T2 | Miner submits greedy samples from its own committed model (≤ `TrimBps` of the exam) | Those batches land in the trimmed tail. The candidate's `r` changes by less than the §6.4 bound and gets no data share |
| T3 | Sybil splits one contribution across 50 keys | Per-sender cap is bypassed, but cost equals burned `DataFee` × bytes. Sampled share equals byte share |
| T4 | Last beacon revealer withholds | Slashed. The seed is still derived (the XOR of the remaining secrets) |
| T5 | Two nodes replay the chain with no network access | Identical `ExamRoot`, exam bytes and Layer 2 items |
| T6 | Header `ExamRoot` differs from the derived value | Block rejected. No adoption path exists |
| T7 | Pool below `MinL1Bytes` or below `MinDistinctSenders` | Epoch marked L1-insufficient, zero mint |
| T8 | Candidate improves Layer 1 but regresses Layer 2 beyond tolerance | No mint |
| T9 | Exact-duplicate doc from a previous epoch | `TxExamData` rejected |
| T10 | Per-document parallel evaluation with `GOMAXPROCS=1` vs `GOMAXPROCS=N` | Bit-identical per-batch totals and `TraceRoot` |

---

## Appendix A: Integer Weighted Sampling (Q62 Turner 2010 `log2` + 128-Bit Cross-Multiplication)

For each document `i` in the pool with weight `w_i = uint64(len(Content_i))` (`MinDocBytes <= w_i <= MaxDocBytes`, i.e., `1024 <= w_i <= 65536`):

Because `ln(2^64 / u_i) = ln(2) * (64 - log2(u_i))` and `ln(2) > 0` is a common positive constant across all documents, ordering by `E_i / w_i` with base-2 exponential keys `E_i = 64 - log2(u_i)` yields the exact same weighted Efraimidis–Spirakis distribution without multiplying by `ln(2)`. We compute `E_i` in unsigned **Q62** fixed point using Turner (2010) bit-by-bit squaring (*"A fast binary logarithm algorithm"*, IEEE Signal Processing Magazine, 27(5), 2010), compare keys without division via **128-bit cross-multiplication**, and tie-break using `h_i = SHA256(Seed_t || ContentHash_i)` so tie order cannot be pre-ground before `Seed_t` is revealed.

```go
// 1. Uniform non-zero 63-bit odd draw u_i in [1, 2^64 - 1] and seed-bound tie-break hash h_i:
h_i := sha256.Sum256(append(Seed_t[:], ContentHash_i[:]...))
u_i := binary.BigEndian.Uint64(h_i[0:8]) | 1

// 2. Q62 binary logarithm via Turner (2010) bit-by-bit squaring (pure integer):
//    Compute E_i = (64 - log2(u_i)) * 2^62 as an exact 128-bit pair (eHi, eLo).
lz := uint64(bits.LeadingZeros64(u_i)) // lz in [0, 63]; floor(log2(u_i)) = 63 - lz
m  := u_i << lz                        // normalized mantissa M = m / 2^63 in [1, 2)
var fracQ62 uint64
for bit := 0; bit < 62; bit++ {
    hi, lo := bits.Mul64(m, m)         // exact 128-bit square m^2 in [2^126, 2^128)
    fracQ62 <<= 1
    if hi>>63 == 1 {
        // M^2 >= 2: output bit 1 and halve M^2 -> m_next = floor(m^2 / 2^64) = hi.
        fracQ62 |= 1
        m = hi
    } else {
        // M^2 < 2: output bit 0 and keep M^2 -> m_next = floor(m^2 / 2^63).
        m = (hi << 1) | (lo >> 63)
    }
}
// E_i = (lz + 1) - fracQ62 / 2^62, scaled by 2^62 into (eHi, eLo):
intPart := lz + 1                      // in [1, 64]
eLo, borrow := bits.Sub64(intPart<<62, fracQ62, 0)
eHi := (intPart >> 2) - borrow         // eHi in [0, 16]

// 3. Exact 128-bit cross-multiplication comparator for E_a / w_a < E_b / w_b:
//    Compare (E_a * w_b) vs (E_b * w_a); tie-break by h_a vs h_b ascending.
pHiA, pLoA := bits.Mul64(eLoA, wB)
pHiA += eHiA * wB                      // eHiA <= 16, wB <= 65536 => <= 2^20 << 2^64
pHiB, pLoB := bits.Mul64(eLoB, wA)
pHiB += eHiB * wA
// Less(a, b) iff (pHiA, pLoA) < (pHiB, pLoB), or equal and bytes.Compare(h_a[:], h_b[:]) < 0.
```

### Overflow, Precision & Statistical Validation

1. **Exact 128-bit range bounds**:
   - `u_i >= 1` guarantees `lz ∈ [0, 63]` and `m ∈ [2^63, 2^64 - 1]`. Every squaring `bits.Mul64(m, m)` stays strictly within `[2^126, 2^128 - 2^65 + 1]`, so neither `hi` nor `(hi << 1) | (lo >> 63)` can overflow.
   - `E_i` in Q62 satisfies `1 <= (eHi*2^64 + eLo) <= 64 * 2^62 = 2^68`, so `eHi ∈ [0, 16]`.
   - Cross-multiplying by `w ∈ [MinDocBytes, MaxDocBytes]` with `MaxDocBytes < 2^60` (enforced by `ExamOracleParams.Validate()` via `MaxExamDocBytesBound = 2^60 - 1` and by `RankWeightedDocs`/`SelectWeightedDocs`) keeps `pHi + eHi * w <= 16 * w < 2^64`, guaranteeing exact overflow-free 128-bit comparison for every valid parameter set (and leaving 44 bits of headroom at the default `MaxDocBytes = 65536`).
2. **Explicit quantization bounds (honest precision statement)**:
   - Setting the LSB (`u_i | 1`) uses 63 random bits from `h_i[0:8]` to guarantee `u_i > 0` without rejection loops.
   - `fracQ62` quantizes `log2(M)` to 62 fractional bits (truncation error at most `2^-62 ≈ 2.2 × 10^-19` per key, and zero division truncation because comparison uses exact cross-multiplication).
3. **Seed-bound tie-breaking (honest residual-bias statement)**:
   - If two documents produce identical 128-bit cross-products, ordering breaks on `h_i = SHA256(Seed_t || ContentHash_i)` ascending rather than raw `ContentHash_i`, preventing pre-beacon `ContentHash` grinding before `Seed_t` is revealed.
   - **Residual bias**: Because `Seed_t` comes from the validator commit-reveal beacon (§4.5), the last beacon revealer still retains a **1-bit withholding bias** (choose between revealing or withholding to flip `Seed_t`, at the cost of `BeaconSlashNoets` slashing; `k` colluding final revealers get `2^k` choices at `k` slashes). Removing that residual 1-bit bias requires a future VDF or threshold beacon.
4. **Statistical Validation (First-Draw Marginal + Multi-Select Without-Replacement Distribution)**:
   - Implemented as pure library functions in `protocol/exam_sampling.go` (`NegLog2Q62`, `CompareWeightedKeys`, `RankWeightedDocs`, `SelectWeightedDocs`; **not wired into ledger consensus** while Phase B remains frozen) and verified in `protocol/exam_oracle_params_test.go`:
   - *First-draw marginal check* (`TestSpec004AppendixAChiSquaredMillionDocs`): 250,000 independent 4-class pools (`1 KiB`, `4 KiB`, `16 KiB`, `64 KiB`, 1,000,000 draws evaluated) verify first-draw marginal class probabilities (`df = 3`). Because a single-draw marginal test only checks the top-1 draw, it is paired with the full without-replacement test below.
   - *Multi-select without-replacement permutation check* (`TestSpec004AppendixAMultiSelectWithoutReplacementDistribution`): 120,000 independent runs of `SelectWeightedDocs(seed, pool, 4)` over a 4-document pool (`[1024, 2048, 4096, 8192]` B) test Pearson $\chi^2$ against exact Plackett–Luce without-replacement probabilities across all `4! = 24` complete ordered permutations (`df = 23`, measured `32.3797 < 49.728`) and all `12` ordered `k = 2` prefix pairs (`df = 11`, measured `17.1578 < 31.264`).

> **Phase Gate**: Phase B ledger implementation (`TxExamData`, `TxBeaconCommit`, `TxBeaconReveal`, `DeriveExam`) remains frozen until Phase A acceptance closes.
