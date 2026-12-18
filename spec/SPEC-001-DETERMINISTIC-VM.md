# SPEC-001: Noegesis Pure-Integer Deterministic Evaluation VM (`evalvm`)

**Status**: Reference Specification v0.2 (Implemented & Tested in `evalvm/` — Prototype `v0.9.x`)  
**Scope**: Consensus-critical deterministic inference, integer cross-entropy loss (`Loss_int64`), gas/memory accounting, binary encodings, and bisection fraud-proof checkpoints.  
**Normative Test Vectors**: `evalvm/testdata/golden_vectors.json` (verified in CI across `arm64`/`amd64`, Linux/macOS/Windows).

---

## 1. Design Objective

Any two independent implementations of `SPEC-001`—running on different ISAs (`arm64`, `amd64`, `riscv64`), operating systems, or host languages—MUST compute the exact same:

1. Output logit vectors for every token step;
2. Cumulative signed 64-bit cross-entropy loss `Loss_int64` (in micro-nats);
3. Gas consumed (`GasUsed`);
4. Per-step state checkpoint hashes (`StepCheckpoints[0..T-1]`) and overall `TraceRoot`.

**Absolute Prohibition**: No IEEE-754 floating-point type (`float32`, `float64`), hardware FMA, transcendental math library (`math.Exp`, `math.Log`), or non-deterministic parallel reduction is permitted anywhere on the verification path.

---

## 2. Fixed-Point Representation, Overflow & Endianness Rules

### 2.1 Number Format (`Q16.16`) and `int64` Accumulator Overflow Semantics

All tensor activations and `SPEC-001` dense weights use signed 32-bit two's-complement fixed-point integers (`int32`) in **`Q16.16`** format:

- Scale factor: `Scale = 65536` (`1 << 16`, `FRAC_BITS = 16`).
- Real value represented by integer $x \in [-2^{31}, 2^{31}-1]$ is $x / 65536$.
- Intermediate `MATVEC` dot-product accumulations use signed 64-bit integers (`int64`) in **`Q32.32`** before shifting right by `16` bits.

**Normative `int64` Accumulator Overflow Semantics (`evalvm/vm.go:139-145`)**:
- Because Go's signed `int64` addition wraps modulo $2^{64}$ in two's complement, any independent implementation MUST use **exact wrapping 64-bit two's-complement addition** for `MATVEC` accumulation (e.g., `i64::wrapping_add` in Rust, `(int64_t)((uint64_t)acc + (uint64_t)prod)` in C/C++ to avoid signed-overflow UB).
- **Provable Non-Overflow Bound**: Each product satisfies $|w_{i,j} \cdot x_j| \le 2^{62}$ (achieved when both inputs equal $-2^{31}$). Therefore, for unrestricted arbitrary `int32` inputs, no dimension $n \ge 2$ is universally immune to `int64` wraparound—making wrapping semantics mandatory for consensus determinism. For well-behaved weights and activations bounded by $|w_{i,j}|, |x_j| \le M$, `acc` is provably overflow-free whenever:
  $$n \cdot M^2 < 2^{63}$$
  For example, when $|w_{i,j}|, |x_j| \le 2^{24}$ (`±256.0` in `Q16.16`), any inner dimension $n \le 2^{15} = 32{,}768$ is strictly overflow-free; when $|w_{i,j}|, |x_j| \le 2^{22}$ (`±64.0`), any $n \le 2^{19} = 524{,}288$ is strictly overflow-free.

### 2.2 Rounding and Saturation

To eliminate platform/language rounding ambiguity:

- **Arithmetic right shift** (`>> 16`) on signed two's-complement `int64` (floor toward $-\infty$) is the canonical rescaling rule:
  $$\text{qmul}(a, b) = \text{sat32}\!\left( (\text{int64}(a) \cdot \text{int64}(b)) \gg 16 \right)$$
  *(In C/C++, where right-shifting negative signed integers is implementation-defined before C++20, implementers MUST ensure arithmetic shift / floor toward $-\infty$.)*
- **Saturation** `sat32(v)`:
  - If $v > 2^{31}-1$ (`2147483647`), return `2147483647`.
  - If $v < -2^{31}$ (`-2147483648`), return `-2147483648`.
  - Otherwise return `int32(v)`.
- **Addition / Subtraction**: computed in `int64` and clamped via `sat32`.
- **Reduction Order**: Every `SPEC-001` `MATVEC` and vector reduction MUST iterate strictly in ascending index order `0, 1, ..., n-1` with zero reordering.

### 2.3 Canonical Byte Order (Endianness) Summary

To prevent cross-language serialization ambiguity across `SPEC-001`–`SPEC-003`:
- **Big-Endian (`be16`, `be32`, `be64`)**: All structural counts, register dimensions, register/weight indices, `Exam.Hash()` token lists, `WeightTensor.LeafHash` metadata (`idx`, `rows`, `cols`), and `stepCheckpoint` (`step`, `runningMicroNats`).
- **Little-Endian (`le32`)**: Raw `Q16.16` numeric payloads—specifically `Instruction.MinQ16`, `Instruction.MaxQ16`, `WeightTensor.Values` inside `LeafHash`, and `StateBytes_t` inside `stepCheckpoint`.

---

## 3. Architecture-Agnostic Brain Package (`evalvm/brain.go`)

All domain-separated SHA-256 digests follow `DomainHash(domain, parts...) = SHA256(UTF8(domain) || 0x00 || parts...)`.

1. **`Program` (`arch_hash = DomainHash("noegesis/v0/arch", Encode(Program))`)**:
   Exact canonical byte layout (`evalvm/brain.go:116-141`):
   ```text
   be32(VocabSize) ||
   be32(len(RegisterDims)) || [be32(RegisterDims[0]), ...] ||
   be32(len(StateRegs))    || [be16(StateRegs[0]), ...]    ||
   be16(OutputReg) ||
   be32(len(Instructions)) ||
   for each inst in Instructions:
       uint8(Op) || be16(Dst) || be16(SrcA) || be16(SrcB) || be16(WeightID) ||
       le32(uint32(MinQ16)) || le32(uint32(MaxQ16)) || uint8(Shift)
   ```
2. **`Weights` (`WeightRootV2`, `evalvm/weight_root_v2.go`, normative definition in `SPEC-006 §6.1`)**:
   Each weight tensor is partitioned into 4,096-byte little-endian `int32` payload chunks (final chunk unpadded) hashed with `DomainHash("noegesis/v1/wchunk", be64(c), Chunk_c)` into `ChunkRoot(tensor)`, and committed into `TensorLeaf(idx) = DomainHash("noegesis/v1/tensor", be32(idx) || be32(rows) || be32(cols) || uint8(format) || be64(byte_len) || ChunkRoot)`. `WeightRootV2 = ComputeMerkleRoot([TensorLeaf(0), ..., TensorLeaf(k-1)])` per `SPEC-003 §1.2` (empty root `"noegesis/v0/merkle-empty"`; empty brains `k == 0` and empty tensors are invalid). Canonical `.noe` v2 container serialization (including strict rejection of trailing bytes) is specified in `SPEC-006 §6.1.1`.

---

## 4. Instruction Set (Core `0x01..0x09`)

Each register `reg[r]` holds a fixed-length vector of `Q16.16` `int32` values. Non-state transient registers are zeroed before every token step; `StateRegs` persist across steps. Weight tensors are immutable read-only matrices/vectors addressed by `weight_id`.

| Opcode | Name | Semantics (Exact Integer Order) | Gas Cost |
| :---: | :--- | :--- | :--- |
| `0x01` | `EMBED_LOOKUP` | Copy row `token_id` of weight matrix `W[w]` into `reg[dst]`. | `dim` |
| `0x02` | `MATVEC` | For row $i \in [0, m)$: `acc = 0`; for $j \in [0, n)$: `acc = wrapping_add(acc, int64(W[i,j]) * int64(reg[src][j]))`; `reg[dst][i] = sat32(acc >> 16)`. | `m * n` |
| `0x03` | `ADD_BIAS` | For $i \in [0, d)$: `reg[dst][i] = sat32(int64(reg[dst][i]) + int64(W[w][i]))`. | `d` |
| `0x04` | `VEC_ADD` | Element-wise saturating add: `reg[dst][i] = sat32(int64(reg[a][i]) + int64(reg[b][i]))`. | `d` |
| `0x05` | `VEC_MUL` | Element-wise `Q16.16` multiply: `reg[dst][i] = qmul(reg[a][i], reg[b][i])`. | `2 * d` |
| `0x06` | `RELU` | Element-wise `max(0, reg[dst][i])`. | `d` |
| `0x07` | `CLAMP` | Element-wise clamp to `[min_q16, max_q16]`. | `d` |
| `0x08` | `SCALE_SHIFT` | Element-wise arithmetic shift right by constant `shift` (`0..15`). | `d` |
| `0x09` | `COPY` | Copy `reg[src]` into `reg[dst]`. | `d` |

*(Extended block-quantized tensor opcodes `0x10..0x19` are defined in `SPEC-002 §3`.)*

### Hard Resource Limits (Per Niche Tier)

Before execution begins, `Brain.Validate` enforces:
- `TotalRegisterBytes + TotalWeightBytes <= Tier.MaxMemoryBytes`
- `GasPerToken <= Tier.MaxGasPerToken`
- `len(Instructions) <= Tier.MaxProgramOps`

Any violation aborts deterministically with a consensus error code.

### Per-Step Overhead Gas (Wire `v11`, `docs/WIRE-V11-PLAN.md` item 01b)

Every token step also does work that no instruction pays for: the cross-entropy loss over the whole output
vector (§5) and the step checkpoint over the persistent state (§6). Before Wire `v11`, `GasPerToken` counted
instructions only, so a brain could spend its memory on a large vocabulary declared as a state register and add
work that `MaxGasPerToken` never bounds. Measured on 2026-12-18 (Apple M5 Max, Go 1.27.2, one goroutine; load
average 84–99 on 18 cores from other processes): an Edge brain with `VocabSize = 16,128` whose output register is
a state register spends about `197 µs` per step on unmetered work, close to the slowest metered step at the full
`16,384`-gas budget (about `213 µs`).

Starting with Wire `v11`, `Brain.Validate` computes:

```text
GasPerToken     = sum over instructions of OpGas(instr) + StepOverheadGas
StepOverheadGas = 2 * VocabSize + StateElems
StateElems      = sum over r in StateRegs of RegisterDims[r]
```

- `2 * VocabSize`: one `ExpQ16` per logit plus the max scan and the sum, priced like `SILU_LUT` (`2` gas per element,
  `SPEC-002 §3`). The single `LnQ16` per step is a constant and is not charged separately.
- `StateElems`: `1` gas per `int32` committed each step. When `StateBytes_t <= 65,536 B`
  (`StateMerkleThresholdBytes`) the step hashes all of `StateBytes_t`. Above the threshold the step updates the
  state Merkle tree (`SPEC-002 §7`); that work is at most rehashing every leaf plus the internal nodes, so
  `StateElems` is an upper bound. Only Desktop and Flagship brains can exceed the threshold, and both tiers stay
  closed until Phase C; a price based on the leaves actually written MAY replace this bound then.
- Not charged: zeroing the transient registers before each step (a memory clear of at most `TotalRegisterBytes`)
  and the constant per-step cost. Both are bounded by the tier memory cap. The implementing PR MUST measure their
  share of the slowest metered step and report it.
- All sums use checked `uint64` arithmetic; overflow makes the program invalid. `GasPerToken > Tier.MaxGasPerToken`
  is rejected as before, and `EvalResult.GasPerToken` / `TotalGas` report the Wire `v11` value.
- Effect on existing brains: every brain in the repository stays valid in its current tier (test fixtures and
  `site/brains/gen0..2.noe`; the largest change is `gen2.noe`, `9,088 -> 9,632` gas against the Desktop cap of
  `131,072`). Golden vectors (§7): `uniform-baseline-v0` `gas_per_token` `4 -> 12`, `recurrent-gated-golden-v1`
  `72 -> 84` (`VocabSize = 4`, `StateElems = 0` and `4`); `loss_int64`, `arch_hash`, `weight_root` and `trace_root`
  are unchanged, because gas enters neither the loss nor the checkpoints.
- Until the Wire `v11` cutover (item 22), Wire `v10` keeps instruction-only gas; the Wire `v11` rule runs only in tests.

---

## 5. Pure-Integer Cross-Entropy Loss (`Loss_int64`, `evalvm/fixedpoint.go`)

Given logit vector $z = (z_0, \dots, z_{V-1})$ in `Q16.16` and ground-truth next token $y \in [0, V-1]$, the real cross-entropy is:

$$\ell(z, y) = \ln\!\left(\sum_{k=0}^{V-1} e^{z_k - z_{\max}}\right) - (z_y - z_{\max}), \quad z_{\max} = \max_k z_k$$

### Normative Constants

| Constant | Exact Value | Meaning |
| :--- | :---: | :--- |
| `Scale64` | `65536` | `1.0` in `Q16.16` (`1 << 16`) |
| `LN2Q16` | `45426` | `floor(65536 * ln(2))` |
| `MinExpInputQ16` | `-1048576` | `-16 * 65536` |
| `MicroNatsPerNat` | `1000000` | `1 nat = 10^6 micro-nats` |

### 5.1 Deterministic `ExpQ16(d int64) int32`

For $d = \text{int64}(z_k) - \text{int64}(z_{\max}) \le 0$:

1. If `d >= 0`, return `65536`.
2. If `d <= -1048576` (`-16 * 65536`), return `0`.
3. Let `negD = -d` (strictly positive `int64`, in `(0, 1048576)`):
   - `q = negD / 45426` (unsigned/non-negative integer division, truncating toward zero = floor).
   - `r = negD - q * 45426` (exact remainder in `[0, 45425]`).
4. Evaluate the 5th-order Horner polynomial for $e^{-r/65536}$ in **exact order** using `int64` arithmetic. Every intermediate product `r * acc` is non-negative (`<= 45425 * 65536 = 2,976,972,800 << 2^63`), so `>> 16` is floor and `/` is truncating integer division toward zero (= floor):
   ```text
   acc = 65536
   acc = 65536 - (((r * acc) >> 16) / 5)
   acc = 65536 - (((r * acc) >> 16) / 4)
   acc = 65536 - (((r * acc) >> 16) / 3)
   acc = 65536 - (((r * acc) >> 16) / 2)
   acc = 65536 -  ((r * acc) >> 16)
   ```
5. If `acc < 0` or `q >= 63`, return `0`.
6. Compute `res = acc >> uint(q)`. If `res > 65536`, return `65536`; else return `int32(res)`.

**Accuracy Bound (Verified Exhaustively)**: On $u \in [0, \ln 2)$, the analytic degree-5 Taylor remainder is $\le (\ln 2)^6 / 720 \approx 1.54 \times 10^{-4}$; exhaustively measured over all integer inputs $d \in [-45426, 0]$, the exact maximum absolute error of `ExpQ16(d)/65536` against $e^{d/65536}$ is **`1.464 × 10⁻⁴` (`~9.6 ULPs` in `Q16.16`, at `d = -45311`)**.

### 5.2 Deterministic `LnQ16(s int64) (int64, error)`

Since $z_{\max}$ contributes `ExpQ16(0) = 65536`, the integer sum $S_{\text{exp}} = \sum_{k=0}^{V-1} \text{int64}(\text{ExpQ16}(z_k - z_{\max})) \ge 65536$:

1. If `s < 65536`, return `ErrInvalidLnArgument`.
2. Let `m = bit_length(uint64(s)) - 17` ($\ge 0$, where `bit_length(65536) = 17`), and normalize `x = s >> uint(m)` (in `[65536, 131071]`).
3. Compute `t` and odd powers strictly in non-negative `int64` arithmetic (all `/` truncate toward zero = floor; all `>> 16` are floor):
   ```text
   t  = ((x - 65536) << 16) / (x + 65536)    // in [0, 21845]
   t2 = (t  * t)  >> 16
   t3 = (t2 * t)  >> 16
   t5 = (t3 * t2) >> 16
   t7 = (t5 * t2) >> 16
   lnNorm = 2 * (t + t3/3 + t5/5 + t7/7)
   return int64(m) * 45426 + lnNorm
   ```

**Accuracy Bound (Verified Exhaustively)**: On $x/65536 \in [1, 2)$ ($t/65536 \in [0, 1/3)$), the analytic truncation remainder is $2 \sum_{k=4}^\infty (1/3)^{2k+1}/(2k+1) \approx 1.27 \times 10^{-5}$. Including integer floor truncation across `t`, `t2`, `t3`, `t5`, `t7`, and divisions `/3, /5, /7`, the exact exhaustively measured maximum absolute error of `LnQ16(s)/65536` against $\ln(s/65536)$ over all $s \in [65536, 131071]$ is **`1.340 × 10⁻⁴` (`~8.8 ULPs` in `Q16.16`, at `s = 129974`)**.

### 5.3 Micro-Nat Scaling & Mean Loss

Per-token loss in `Q16.16` nats:
```text
targetDiff = int64(logits[y]) - int64(zMax)   // <= 0
lossQ16    = max(0, logSumExp - targetDiff)   // >= 0
stepLoss   = (lossQ16 * 1000000) >> 16        // non-negative floor in micro-nats
```

For an evaluation sequence of $T = \text{len}(\text{Tokens}) - 1$ prediction steps, the canonical consensus score is exact integer division (floor since non-negative):
$$\text{Loss\_int64} = \text{TotalMicroNats} / T$$

---

## 6. Bisection Fraud-Proof Checkpoints (`evalvm/vm.go:62-98`)

After every token step $t \in [0, T-1]$:

```text
ExamHash = DomainHash("noegesis/v0/exam", be32(len(Tokens)) || be32(Tokens[0]) || ...)
h_{-1}   = DomainHash("noegesis/v0/init", arch_hash || weight_root || ExamHash)
h_t      = DomainHash("noegesis/v0/step", h_{t-1} || be64(t) || be64(RunningMicroNats_t) || StateBytes_t)
```

where `StateBytes_t` is the concatenation of all registers listed in `Program.StateRegs` (in list order), with each `int32` encoded as **4-byte little-endian (`le32`)**. (When `StateBytes_t` is longer than `StateMerkleThresholdBytes = 65,536 B`, it is replaced by the 32-byte `StateMerkleRoot_t` per `SPEC-002 §7`; at or below the threshold the bytes are hashed directly, whether or not ring buffers are present. This matches `evalvm.useStateMerkle`; the previous wording tied the switch to ring buffers.)

The final checkpoint $h_{T-1}$ is `TraceRoot`. *(Status note: single-step capture and replay `CaptureStepSnapshot` / `VerifySingleStep` are implemented and tested in `evalvm/`, while multi-round on-chain `TxBisect` arbitration is scheduled for Phase C.)*

---

## 7. Normative Golden Test Vectors

Independent implementations MUST pass every vector in [`evalvm/testdata/golden_vectors.json`](../evalvm/testdata/golden_vectors.json) (locked by `TestCrossPlatformGoldenVectors` and `TestSpec001FixedPointGoldenVectors`):

- Full VM evaluations (`uniform-baseline-v0`, `recurrent-gated-golden-v1`): exact `arch_hash`, `weight_root`, `loss_int64`, `gas_per_token`, and `trace_root`.
- `ExpQ16` boundary & interior vectors (`d ∈ {0, -1, -22713, -45425, -45426, -65536, -131072, -1048575, -1048576}`).
- `LnQ16` boundary & multi-octave vectors (`s ∈ {65536, 98304, 131071, 131072, 262144, 1000000, 16777216}`).
- `CrossEntropyMicroNats` vectors (`logits = [0, 65536, -65536, 131072]`, targets `0..3` → `2440093, 1440093, 3440093, 440093`).
