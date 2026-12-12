# SPEC-006: Optimistic Verification — Hierarchical Dissection Challenges & Brain Data Availability

> **Status:** Draft, architecture-approved design (2026-12-08). Values marked *calibrate*
> are tuned on testnet.
>
> **Supersedes:**
> - SPEC-001 §6 (single-level token bisection).
> - SPEC-002 §7.
> - The simulated in-process bisection in `protocol/epoch.go:719-780`.
> - The payload-less `TxChallenge`.
>
> **Depends on:**
> - SPEC-003: transactions, timestamps, and minimum phase durations (A9).
> - SPEC-004: per-document evaluation, batches, beacon, and trimmed scoring.
> - SPEC-005: bonds `B_i ≥ β·R_claimed`, the validator pool, and mint conditions.

---

## 1. Purpose and Scope

Phase A7 makes every node re-execute every winner (and the baseline) over the full
exam. That is affordable for the Edge tier and impossible for Desktop and Flagship. A
7B model is about one day of CPU time per full exam; a 70B+ model is weeks.

This SPEC defines **optimistic mode**:

- Validators accept claimed per-batch losses by default.
- Any claim can be disputed. A dispute is resolved by an interactive dissection game
  that narrows the disagreement down to **one output element of one instruction**.
- All validators then re-execute that single element. Its cost is bounded by
  `MaxProofBytes` of input and `MaxProofGas` of compute, **independent of model size**.

| Tier | Verification mode | Condition |
|---|---|---|
| Edge | `FullReexecution` (Phase A7) | Default. It may switch to optimistic later by a ParamSet change |
| Desktop / Flagship | `Optimistic` | **Mandatory.** These tiers must not open without this SPEC implemented |

The mode is part of the ParamSet (SPEC-004 §9), so it is hashed into `ExamRoot`.

### 1.1 Threat model

| ID | Adversary | Goal |
|---|---|---|
| V1 | Lying claimant | Posts false per-batch totals (its own or the baseline's) to inflate `r` |
| V2 | Griefing challenger | Disputes honest claims to delay or bankrupt honest miners |
| V3 | Withholding claimant | Wins with weights nobody can download, so nobody can challenge |
| V4 | Delay attacker | Opens many disputes to push back finality |
| V5 | Lazy network | Nobody checks, because checking costs money (verifier's dilemma) |
| V6 | Censoring proposers | Exclude a game party's moves so it times out |

### 1.2 Security assumptions (stated explicitly)

- **A-1. At least one honest, live, funded challenger** has the weights and recomputes
  claims within the challenge window. §7 makes this economically likely; it is not
  guaranteed.
- **A-2. BFT liveness with ≥ 2/3 honest stake.** Every valid move tx is included within
  `MoveInclusionBlocks`. This is what defends against V6.
- **A-3. Deterministic VM.** SPEC-001/002 bit-exactness, already enforced by golden
  vectors.

---

## 2. What a Claim Commits To

At reveal, for **each** exam unit `u` (each SPEC-004 Layer 1 document and each Layer 2
item), the candidate posts on-chain:

```
UnitClaim[u] = {
  BatchTotals[j]      int64   // TotalMicroNats of batch j (SPEC-004 §6.1), j = 0..nb(u)-1
  BatchEndCkpt[j]     Hash    // step checkpoint h at the last step of batch j (§3.1)
}
```

It posts this **twice**: once for the candidate brain, and once for the **baseline**
brain `M_{t-1}` (`BaselineClaim`). A full Edge exam is about 140 batches, so the claim
is about 140 × 2 × 40 B ≈ 11 KB.

That is small enough to post in full, so the trimmed scoring and the `r` computation
of SPEC-004 §6 can be computed by **every validator directly from the claims**. No
evaluation is needed for ranking.

**Baseline consistency rule.** Every candidate's `BaselineClaim` in the same tier and
epoch must be byte-identical. If they differ, every non-majority `BaselineClaim` gets
an automatic dispute, opened against it by the protocol with no challenger bond. Ties
go to the earliest reveal. Independent candidates thereby police each other's baseline
numbers.

---

## 3. Commitment Hierarchy

The dispute descends four levels. Each level has a deterministic commitment, computable
by both parties, **lazily**. Claimants do not compute instruction-level hashes unless a
dispute forces them to.

### 3.1 Level S — token steps within a batch

This redefines SPEC-001 §6. Within document `u`, the state is reset at the start of
the document, and step `t` has the checkpoint:

```
h_{u,-1} = SHA256("noegesis/v1/init" ‖ ArchHash ‖ WeightRootV2 ‖ UnitHash_u)
h_{u,t}  = SHA256("noegesis/v1/step" ‖ h_{u,t-1} ‖ be64(t) ‖ be64(BatchRunningMicroNats_t)
                  ‖ StateMerkleRoot_t)
```

- `BatchRunningMicroNats` resets to 0 at each batch boundary.
- `StateMerkleRoot_t` is the existing incremental 4 KiB-leaf tree over the persistent
  state registers and rings (`evalvm/state_merkle.go`). It replaces the raw
  `StateBytes`.
- `BatchEndCkpt[j]` = `h_{u, last step of batch j}`.

### 3.2 Level I — instructions within a step

Step `t` executes the program `P` of `I` instructions, followed by one synthetic final
instruction `LOSS`. `LOSS` computes the step's cross-entropy from the logits register
and the target token.

```
RegRoot_{t,i} = Merkle root over ALL registers (state and transient), in register-index
                order. Each register is serialized as LE int32 and split into 4 KiB leaves;
                a short final leaf is zero-padded and its length is bound in the leaf hash.
s_{t,0}   = SHA256("noegesis/v1/instr" ‖ be64(t) ‖ be32(0) ‖ RegRoot_{t,0} ‖ be32(input_token))
s_{t,i}   = SHA256("noegesis/v1/instr" ‖ be64(t) ‖ be32(i) ‖ RegRoot_{t,i} ‖ be64(StepMicroNats_i))
```

`StepMicroNats` is 0 until `LOSS` executes.

**Linking rule.** `RegRoot_{t,0}` is derived from `StateMerkleRoot_{t-1}` plus zeroed
transient registers. `h_{u,t}` is derived from `s_{t,I+1}` (the state subset and the
loss). Both derivations are normative functions, so the S and I levels cannot be
decoupled.

### 3.3 Level E — elements within one instruction

Once a dispute is narrowed to instruction `i` of step `t`, both parties agree on
`RegRoot_{t,i}` (the inputs) and disagree on `RegRoot_{t,i+1}`. Only the destination
register `dst` can differ.

1. **Leaf dissection.** The defender posts the leaf hashes of `dst` after instruction
   `i` (`ceil(len(dst)·4 / 4096)` hashes; 38 for a 152K-vocab logits vector). They must
   recompute to the committed `RegRoot_{t,i+1}`. The challenger names one leaf index
   whose hash it disputes.
2. **Element dissection.** The defender posts that leaf's 1,024 int32 values (4 KiB).
   The challenger names one element index `e` that it claims is wrong.

### 3.4 One-step proof (the leaf of the game)

The single disputed unit is `(t, i, e)`: element `e` of `dst` after instruction `i`.
The **defender** must submit `TxOneStepProof`, containing:

- the instruction (from `ArchHash`'s program, with a Merkle opening into the program
  encoding);
- every input slice that element `e` depends on, as given by the opcode's dependency
  rule (§4), each with a Merkle opening against `RegRoot_{t,i}`;
- the weight slices it depends on, each with a Merkle opening against `WeightRootV2`
  (§6.1).

Every validator executes `VerifyElement(op, e, inputs) → value` in `applyTx` and
compares the result with the defender's posted element `e`:

- **Match** → the challenger loses.
- **Mismatch, or invalid openings, or no proof before the deadline** → the defender
  loses.

For `LOSS`, the "element" is the step loss itself. Its inputs are the full logits
register and the target token.

---

## 4. Opcode Dependency Rules (normative)

Each opcode must declare which input slices output element `e` depends on. The proof
must fit within `MaxProofBytes`; tier limits (SPEC-002 §6) are tightened where needed
to guarantee that.

| Opcode | Output element `e` depends on | Worst-case proof size (Desktop) |
|---|---|---|
| `EMBED_LOOKUP` 0x01 | token id, row `token` of `W` (element `e` only) | < 1 KiB |
| `MATVEC` 0x02 | full `reg[src]` (n), row `e` of `W` | 2·n·4 B |
| `ADD_BIAS`, `VEC_ADD`, `VEC_MUL`, `RELU`, `CLAMP`, `SCALE_SHIFT`, `COPY` (0x03–0x09) | element `e` of each operand (and `W[w][e]`) | < 1 KiB |
| `QMATVEC_Q8/Q4` 0x10/0x11 | full `reg[src]` (K; activation quantization is per 32-block, so all blocks are needed), quantized row `e` of `W` | 4K + 1.13K B (Q8) |
| `RMS_NORM_Q16` 0x12 | full `reg[src]` (the sum of squares), `gain[e]` | 4·D B |
| `SILU_LUT` / `GELU_LUT` 0x13/0x14 | element `e`, LUT (a constant in the spec) | < 1 KiB |
| `ROPE_Q16` 0x15 | the pair `(2⌊e/2⌋, 2⌊e/2⌋+1)`, the cos/sin table row at `step_pos` | < 1 KiB |
| `RING_WRITE` 0x16 | `reg[src][e']` and the ring slot; handled as a write at a state-tree leaf | < 8 KiB |
| `CAUSAL_ATTN_Q16` 0x17 | head `h = ⌊e/D_h⌋`: `q[h]`, `K_ring[h]` and `V_ring[h]` over `min(step+1, cap)` slots | 2·cap·D_h·4 B |
| `SSM_SCAN_STEP` 0x18 | element `e` of `h_prev`, `decay`, `in_gate`, `x` | < 1 KiB |
| `TOPK_ROUTE` 0x19 | full logits vector (E) | 4·E B |
| `LOSS` (synthetic) | full logits register (V), target token | 4·V B |

**Tier constraint (new).** For every opcode instance in a submitted program, the
worst-case proof size must be at most `MaxProofBytes`. `Brain.Validate` checks this
statically, and a violation is an invalid brain (slashed at canary).

Example: with `MaxProofBytes` = 8 MiB, `D_h` = 128 and Q16 ring values, attention is
limited to `cap ≤ 8192`. Longer contexts need an attention-internal dissection level,
which is an **open item**, deferred to a later revision.

`GELU_LUT` (0x14) is listed in SPEC-002 but absent from `evalvm/brain.go`. It must be
implemented or removed from SPEC-002 before this SPEC ships.

---

## 5. The Game

### 5.1 Opening a dispute

```
TxDispute {
  Epoch, Tier, Defendant (miner address), Target ∈ {Candidate, Baseline},
  Unit u, Batch j,
  ChallengerTotal int64, ChallengerEndCkpt Hash,  // the challenger's own honest values
  Bond = ChallengeBondNoets(tier)
}
```

- The challenger must dispute the **earliest** batch `j` of unit `u` whose
  `(BatchTotals[j], BatchEndCkpt[j])` differs from its own computation. The game's agreed
  start is `BatchEndCkpt[j-1]` (or `h_{u,-1}` when `j = 0`).
- A `TxDispute` whose `(ChallengerTotal, ChallengerEndCkpt)` equals the claim is invalid.
- Disputes may be opened only inside the dispute window: `(H_reveal, H_reveal + DisputeOpenBlocks]`.

### 5.2 k-ary dissection (Level S, then Level I)

The game runs **k-ary dissection** with `k = 16` (*calibrate*). This cuts the number of
rounds about 4× compared with bisection. Each round has two moves, each with a deadline
of `MoveDeadlineBlocks` blocks **and** `MoveMinSeconds` of block time (Phase A9 clock).

1. **Defender move `TxDissect`.** Over the current disputed range `[a, b]`, post the
   `k−1` interior checkpoints at evenly spaced positions. Level S uses `h` values;
   Level I uses `s` values.
2. **Challenger move `TxPick`.** Name the first sub-range whose start checkpoint it
   agrees with and whose end checkpoint it disputes. The range shrinks to that sub-range.
3. When a Level S range reaches a single step `t`, the game switches to Level I over
   instructions `[0, I+1]` of step `t`.
4. When a Level I range reaches a single instruction `i`, the game switches to Level E
   (§3.3), then to the one-step proof (§3.4).

| Level | Typical size | Rounds (k = 16) |
|---|---|---|
| S (steps per batch) | 1,100–4,096 | 3 |
| I (instructions per step, including `LOSS`) | ≤ 65,536 | 4–5 |
| E (leaf, then element) | — | 2 |
| One-step proof | — | 1 |
| **Total** | | **at most 11 rounds**, about 22 moves |

At `MoveDeadlineBlocks = 30` (30 min), the worst-case game length is about 11 hours.
That is within `MaxGameBlocks = 720` (12 h).

### 5.3 Timeouts

A party that misses its deadline **loses the game**. There is no extension. Under A-2,
an honest party's valid move is included in time. Clients must submit each move
immediately, with a fee priority above `MinMoveFee`.

### 5.4 Concurrent disputes and finality (V4)

- Any number of disputes may run in parallel against the same claim. Each one is an
  independent game with its own bond.
- A **valid** dispute can be opened only during the dispute window. Every game has a
  hard maximum length (`MaxGameBlocks`). So finality is bounded:
  `H_final ≥ H_reveal + DisputeOpenBlocks + MaxGameBlocks`. The epoch schedule's
  `ChallengeBlocks` must be at least this sum. This constraint is validated in
  `EpochSchedule.Validate`.
- The defendant must play every game. Each game costs the challenger a bond, and the
  defendant's per-move work is lazy re-execution of one batch. Delay attacks are
  therefore bounded in time and cost the attacker real bonds.

### 5.5 Resolution

| Outcome | Effect |
|---|---|
| Defender loses any game | **The candidate is disqualified.** Its whole bond is slashed: 50% burned, 50% to the **first** challenger to win a game against it. Other games against the same candidate end, and their bonds are refunded. If `Target = Baseline` and the defender is the candidate, the candidate is disqualified the same way |
| Challenger loses | Its challenge bond is slashed: 50% burned, 50% to the defender as compensation for its defence cost |
| Provisional winner disqualified | The next-ranked candidate, by claimed `r`, becomes provisional winner. It must already be **free of lost games**. The dispute window is **not** reopened, so challengers must dispute every top-K candidate they doubt during the single window (K = `DisputeTopK`, *calibrate*, initial 4) |
| No lost games at `H_final` | Mint per SPEC-005 §2.3. The claims become final |

The protocol-opened baseline-consistency disputes (§2) are resolved by the same game.
Their challenger role is played by each candidate whose `BaselineClaim` matched the
majority. The first of them to reveal plays.

---

## 6. Brain Data Availability (closes V3)

### 6.1 `WeightRootV2`

The v0.9 `WeightRoot` hashed each tensor as a single leaf, preventing single-row openings. It is replaced by `WeightRootV2`, using `DomainHash(tag, parts...) = SHA256(UTF8(tag) || 0x00 || parts...)` (`SPEC-003 §1.1`) and domain-separated, odd-promotion Merkle trees (`SPEC-003 §1.2`, empty root `DomainHash("noegesis/v0/merkle-empty")`):

```text
Payload(tensor)    = row-major Values as LE int32 words, no header (byte_len = 4 * rows * cols)
Chunk_c            = Payload[c*4096 : min((c+1)*4096, byte_len)]   // final chunk may be short, never padded
ChunkLeaf(c)       = DomainHash("noegesis/v1/wchunk", be64(c) || Chunk_c)
ChunkRoot(tensor)  = ComputeMerkleRoot([ChunkLeaf(0), ..., ChunkLeaf(ceil(byte_len/4096) - 1)])
TensorLeaf(idx)    = DomainHash("noegesis/v1/tensor",
                         be32(idx) || be32(rows) || be32(cols) || uint8(format) || be64(byte_len) || ChunkRoot)
WeightRootV2       = ComputeMerkleRoot([TensorLeaf(0), ..., TensorLeaf(numTensors - 1)])
format             ∈ {0x01 DENSE_Q16, 0x02 Q8_B32, 0x03 Q4_B32}
```

- **Storage-word `cols` semantics & Wire `v11` Admission-Time Alignment**: For `DENSE_Q16 (0x01)`, `cols` is the number of `Q16.16` `int32` elements per row. For block-quantized tensors `Q8_B32 (0x02)` and `Q4_B32 (0x03)`, `cols` is the **packed storage word (`int32`) count per row** (i.e., `9 * (logical_cols / 32)` for `Q8_B32` and `5 * (logical_cols / 32)` for `Q4_B32`). Across all three formats, `len(Values) == rows * cols` and `RowBytes = 4 * cols`. Starting with Wire `v11`, block-quantized storage alignment (`cols % 9 == 0` for `Q8_B32`, `cols % 5 == 0` for `Q4_B32`) MUST be enforced **uniformly at admission** (`Brain.Validate`, `miner.DecodeBrain`, `WeightRootV2`, and `TxReveal` validation) so misaligned tensors are rejected before reveal admission and NEVER admitted only to be slashed later during canary/DAS screening.
- The header lives only in `TensorLeaf`. The chunk stream is pure payload, so row `r`
  occupies exactly `[r*RowBytes, (r+1)*RowBytes)`.
- A row opening is the chunks covering that byte range, plus their index-bound Merkle paths (`crypto.VerifyMerkleProofAt`). That is `ceil(RowBytes/4096) + 1` chunks at most.
- Empty brains (`numTensors == 0`) and empty tensors (`rows == 0 || cols == 0 || byte_len == 0`) are invalid.
- `format` is now explicit. `Brain.Validate` must reject any instruction whose opcode
  does not match the format of the tensor it reads. For example, `QMATVEC_Q8` may only
  reference `Q8_B32 (0x02)` tensors.

#### 6.1.1 Canonical `.noe` v2 Binary Container Format (`miner/codec.go`, `sdk/python/noegesis_miner.py`, `site/vm.js`)

All `.noe` brain binaries MUST conform to the canonical v2 byte layout (legacy v1 containers are rejected):

```text
Magic       : 8 bytes   = ASCII "NOEBRAIN"
Version     : be32      = 2 (version 1 rejected; any version != 2 rejected)
NameLen     : be32      (<= 1024)
Name        : [NameLen]byte (valid UTF-8; invalid UTF-8 byte sequences AND leading UTF-8 BOM 0xEF 0xBB 0xBF MUST be rejected in Wire v11)
ProgLen     : be32      (1 <= ProgLen <= MaxProgramBytes = 4 MiB)
Program     : [ProgLen]byte (canonical SPEC-001 §3 bytecode; zero trailing bytes permitted)
NumTensors  : be32      (1 <= NumTensors <= MaxBrainTensors = 65536; 0 rejected)
For i = 0 .. NumTensors - 1:
    Rows    : be32      (>= 1)
    Cols    : be32      (>= 1; storage int32 words per row)
    Format  : uint8     ∈ {0x01 DENSE_Q16, 0x02 Q8_B32, 0x03 Q4_B32}
    ValLen  : be32      (MUST equal Rows * Cols, checked without uint32 overflow, > 0)
    Values  : [ValLen]le32 (little-endian int32 words)
EOF         : EXACT END OF STREAM — trailing bytes MUST be rejected by all decoders
```

Cross-language Go, Python, and JavaScript decoders MUST enforce identical rejection on: (a) bad magic or `version != 2`, (b) `NameLen > 1024`, invalid UTF-8 `Name`, or (Wire `v11` cutover) leading UTF-8 BOM (`0xEF 0xBB 0xBF`) in `Name`, (c) `ProgLen == 0 || ProgLen > MaxProgramBytes` or truncated/trailing bytes inside `Program`, (d) `NumTensors == 0 || NumTensors > MaxBrainTensors`, (e) invalid `Format`, (f) `ValLen == 0 || ValLen != Rows * Cols` (without `uint32` overflow), and (g) trailing bytes after the last tensor. Normative golden vectors (including per-chunk leaf hashes and canonical `.noe` v2 bytes SHA-256) live in [`evalvm/testdata/weight_root_v2_golden_vectors.json`](../evalvm/testdata/weight_root_v2_golden_vectors.json).

- **Wire `v11` Non-Replay Cutover**: Chain history from Wire `v <= 10` is **NOT replayed** across the Wire `v11` cutover (`v11` starts from a fresh genesis per `SPEC-003 §3.8`), so tightening `.noe` v2 `Name` decoding to reject leading UTF-8 BOM (`0xEF 0xBB 0xBF`) cannot break replay of historical blocks.
- **Normative Cross-Language BOM-Rejection Golden Vectors** (minimal valid `OpAddBias` brain with `VocabSize = 4`, `RegisterDims = [4]`, 1 `DENSE_Q16` tensor `1×4` all zeros):
  - **Accepted (`Name = "foo"`, 96 B, `SHA-256 = 7565d2e51bc7bdfb6d1a7059ffa4925322b15d92b953309e09b6b3b07c938741`)**:
    `4e4f45425241494e0000000200000003666f6f0000002800000004000000010000000400000000000000000001030000000000000000000000000000000000000000010000000100000004010000000400000000000000000000000000000000`
  - **Rejected in Wire `v11` (`Name = "\xEF\xBB\xBFfoo"`, 99 B, `SHA-256 = dfb096c1107b2bb523e3b150a1d396ff17164d60c67752e39b179bd7d6eecbba`)**:
    `4e4f45425241494e0000000200000006efbbbf666f6f0000002800000004000000010000000400000000000000000001030000000000000000000000000000000000000000010000000100000004010000000400000000000000000000000000000000`
    Go (`miner.DecodeBrain`), Python (`sdk/python/noegesis_miner.py`), and JavaScript (`site/vm.js`) MUST ALL accept the 96 B vector and reject the 99 B vector.

`WeightRootV2` changes every commitment hash, and it also changes the SPEC-005 Epoch 0
baseline hashing. **It must land before any public genesis.**

### 6.2 Reveal carries a manifest, not weights

```
TxReveal (optimistic tiers) = {
  Program bytes, nonce, WeightRootV2, tensor table (shapes, formats, byte_len),
  UnitClaims, BaselineClaim
}
```

The weights are served over p2p chunk sync. The existing `MsgGetManifest` /
`MsgChunks` path is generalized from "baseline only" to "any revealed brain". This
removes the 16 MiB frame limit as a cap on brain size: the frame limit now applies per
chunk batch.

### 6.3 DA challenge

Anyone may post `TxDARequest{Defendant, ChunkIndices[≤ 16]}` and pay `DARequestFee` per
chunk. The defendant must answer with `TxDAResponse` (the chunks plus Merkle proofs)
within `DADeadlineBlocks`.

| Outcome | Effect |
|---|---|
| Defendant does not answer in time | Disqualified, and its bond is slashed as in §5.5. The requester gets its fee back plus the 50% challenger share |
| Defendant answers | The fee goes to the validator pool, which compensates block space. The chunks are now on-chain, hence available |

Beacon-seeded **mandatory DA sampling** applies to every top-K candidate. The protocol
issues `DASampleCount` (*calibrate*) chunk requests on its own, with no fee, at
`H_reveal + 1`. Withholding even a few percent of chunks is then detected with high
probability, before anyone has to spend money on a DA challenge.

---

## 7. Making Someone Check (V5, the verifier's dilemma)

Optimistic security fails quietly if nobody checks. Three mechanisms make checking
rational.

1. **Runner-up incentive (primary).** The runner-up gains the entire mint if the
   provisional winner falls (§5.5). Every serious miner already holds the exam (it is
   on-chain) and the winner's weights (§6). Recomputing the winner's claims costs the
   runner-up one full evaluation, which is small next to `R`.
2. **Bond-scaled slashing.** SPEC-005 requires `B_i ≥ β·R_claimed` with `β ≥ 1`. A
   successful challenger earns at least `β·R_claimed / 2`.
3. **Random audits.** At `H_reveal`, the beacon (SPEC-004 §4) selects `AuditBatches`
   (*calibrate*, initial 8) random batches from each top-K candidate's claims, for the
   candidate and for the baseline. It also selects `AuditorsPerBatch` (initial 3)
   committee validators per batch.
   - Each auditor recomputes its batch and submits commit-then-reveal
     `(total, end_ckpt)` within `AuditBlocks`.
   - An auditor result that differs from the claim automatically opens a §5 dispute,
     with the auditor as challenger. The bond is advanced from the validator pool and
     returned to it.
   - Auditors are paid from the validator pool. An auditor who does not reveal is
     treated like a beacon non-reveal (SPEC-004 §4.4).

**Why sampling is enough.** Scoring is trimmed (SPEC-004 §6.2), so a lie confined to a
few batches is trimmed away and gains nothing. To move `r` materially, a liar must
falsify a fraction `f` of batches **above** `TrimBps`. Eight random audits then catch
the lie with probability `1 − (1−f)^8`, which is 83% at `f` = 0.2. This comes **before**
mechanisms 1 and 2.

---

## 8. Parameters (initial, *calibrate*)

| Parameter | Initial value |
|---|---|
| `k` (dissection arity) | 16 |
| `MoveDeadlineBlocks` / `MoveMinSeconds` | 30 / 1,800 |
| `DisputeOpenBlocks` | 360 (6 h) |
| `MaxGameBlocks` | 720 (12 h) |
| `DisputeTopK` | 4 |
| `ChallengeBondNoets(tier)` | max(50 NOE, `R_envelope(tier)` / 10) |
| `MaxProofBytes` / `MaxProofGas` | 8 MiB / 2·10^8 |
| `DARequestFee` | (testnet) |
| `DADeadlineBlocks` | 60 |
| `DASampleCount` | 64 chunks per candidate |
| `AuditBatches` / `AuditorsPerBatch` / `AuditBlocks` | 8 / 3 / 240 |
| `MinMoveFee` | (testnet) |

Schedule constraint for optimistic tiers:
`ChallengeBlocks ≥ DisputeOpenBlocks + MaxGameBlocks = 1080 ≤ 1440` (the current 24 h
window). ✓

---

## 9. Required VM / Ledger Work

1. Change `evalvm` checkpoints to the v1 domains (§3.1). Replace `StateBytes` with
   `StateMerkleRoot`. Add the batch-local running total.
2. Add `RegRoot` (§3.2) and an `InstrCheckpoint(t, i)` API that re-executes lazily from
   a given step snapshot.
3. Add `VerifyElement(op, e, inputs)` for every opcode, plus `LOSS`, using the §4
   dependency rules. Golden vectors must cover every opcode.
4. Add the static proof-size check in `Brain.Validate` (§4).
5. Implement `WeightRootV2` with chunk openings (§6.1). Migrate `.noe` and
   `noegesis-import`.
6. Add the ledger transactions `TxDispute`, `TxDissect`, `TxPick`, `TxLeafPick`,
   `TxElementPick`, `TxOneStepProof`, `TxDARequest`, `TxDAResponse`, `TxAuditCommit`
   and `TxAuditReveal`. Specify them in SPEC-003 first. Add every game's state to the
   state root.
7. Remove `protocol/epoch.go:719-780` (the in-process simulation) and the old
   `TxChallenge`.

---

## 10. Required Adversarial Tests

| # | Scenario | Expected result |
|---|---|---|
| C1 | Claimant falsifies the total of 1 batch, honest challenger | Game descends to the exact `(t, i, e)`, and the claimant loses at the one-step proof |
| C2 | Claimant falsifies the **baseline** claim, other candidates honest | Automatic baseline-consistency dispute, and the liar is disqualified |
| C3 | Griefing challenger disputes an honest claim | Challenger loses, and its bond is split per §5.5 |
| C4 | Defender stops responding mid-game | Defender loses at the deadline |
| C5 | 50 parallel disputes against one claim | All resolve by `H_final`; finality is not delayed past the schedule |
| C6 | Winner withholds 5% of chunks | Mandatory DA sampling catches it; the winner is disqualified |
| C7 | Lie spread over 20% of batches, no external challenger | The random audit catches it with probability ≥ 80% across 1,000 seeded trials |
| C8 | One-step proof with a forged weight-row opening | Rejected; the defender loses |
| C9 | Program with an attention op exceeding `MaxProofBytes` | Rejected at `Brain.Validate` |
| C10 | `VerifyElement` vs full execution, for every opcode, on random inputs, on amd64 and arm64 | Bit-identical |
| C11 | Dispute that targets a non-earliest differing batch | `TxDispute` invalid |
| C12 | Provisional winner disqualified, runner-up has a lost game | Third-ranked candidate promoted; if none qualifies, zero mint |

---

## 11. Honest Limitations

- **A-1 is not guaranteed.** In a quiet network with no runner-up and auditors who all
  collude, a lie can pass. The audits use beacon-selected auditors, so bias is bounded
  (SPEC-004 §4.5) but not zero.
- **Long-context attention** above the §4 bound needs another dissection level. Until
  then it is disallowed.
- **Challengers must be able to run the model.** For Flagship, that means about 256 GiB
  of RAM and a full exam evaluation. This is precisely why the runner-up, who must be
  able to run a Flagship model to compete in that tier, is the primary checker.
- **Finality delay.** An optimistic tier finalizes at least
  `DisputeOpenBlocks + MaxGameBlocks` after reveal, as opposed to "immediately after
  re-execution" in Edge mode.
