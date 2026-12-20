# SPEC-002: Noegesis Deterministic Block-Quantized Tensor ISA & Open-Model Bridge

**Status**: Reference Specification v0.2 (Implemented & Tested in `evalvm/` & `miner/hf_import.go` — Prototype `v0.9.x`)  
**Builds Upon**: `SPEC-001` (`Q16.16` Fixed-Point Arithmetic, Integer `Loss_int64`, Bisection Checkpoints)  
**Normative Test Vectors**: `evalvm/testdata/spec002_golden_vectors.json` & `evalvm/testdata/golden_vectors.json`.

---

## 1. Solving the Integer-Determinism vs. Hardware-Speed Paradox

A common misconception is that bit-exact deterministic verification forces serial CPU execution. That limitation applies to IEEE-754 floating-point arithmetic, where non-associativity $(a + b) + c \neq a + (b + c)$ makes parallel reductions hardware-dependent.

**Fundamental Insight of `SPEC-002`**:  
Exact, non-overflowing two's-complement integer addition **is strictly associative and commutative**:
$$\forall a, b, c \in \mathbb{Z}:\quad (a + b) + c = a + (b + c)$$

When quantized block dot products accumulate into exact `int32` per-block sums (`|dot_b| <= 516,128 << 2^31`) and exact `int64` row accumulators in ascending block index order, parallel SIMD / GPU integer lanes (`DP4A`, `IMMA`, `AMX`, `SDOT`, `AVX-512 VPDPBUSD`, `RVV`) can execute matrix multiplications in parallel while remaining bit-identical to the reference CPU implementation. *(Note: current `v0.9` ships multi-core CPU row-parallel execution in Go; native GPU integer kernels are planned for Phase C.)*

---

## 2. Canonical Block-Quantized Tensor Formats (`B = 32`)

All block-quantized weight matrices use fixed block size $B = 32$ elements along the inner (reduction) dimension $K$ (requiring $K \bmod 32 = 0$, zero-padded at export if needed). Multi-byte integers inside packed tensor words use **little-endian** byte order (`le32`), matching `SPEC-001 §2.3`.

### 2.1 `Q8_B32` (Symmetric 8-Bit Block Quantization)

Each block of 32 weights occupies **9 `int32` words = 36 bytes** (`1.125 bytes/param`):
- `word[0] = scale_q16`: 1 × `int32` (`Q16.16`-calibrated unsigned-positive block scale, little-endian).
- `word[1..8]`: 32 × `int8` signed integers in `[-127, 127]`, packed 4 bytes per `int32` in little-endian lane order (`word[1 + k] = b0 | (b1<<8) | (b2<<16) | (b3<<24)`).

**Exact Dequantization Semantics (matching `evalvm/spec002.go:133-134` & `miner/hf_import.go:367`)**:
Because `BDOT32` applies a right shift `>> 14` (`÷ 16384`) on `Q8_B32` products while dynamic activation quantization already absorbs `÷ 127` into `x_scale_q16`, each quantized weight $w_j \in [-127, 127]$ represents real weight:
$$W_j = \frac{\text{scale\_q16}}{2^{16} \cdot 2^{14}} \cdot w_j = \frac{\text{scale\_q16}}{2^{30}} \cdot w_j$$
Accordingly, an importer quantizing a real block with $w_{\max} = \max_{j} |W_j|$ sets:
$$\text{scale\_q16} = \text{round}\!\left(w_{\max} \cdot \frac{16384}{127} \cdot 65536\right), \qquad w_j = \text{clamp}\!\left(\text{round}\!\left(\frac{W_j}{w_{\max}} \cdot 127\right), -127, 127\right)$$

### 2.2 `Q4_B32` (Symmetric 4-Bit Packed Block Quantization)

Each block of 32 weights occupies **5 `int32` words = 20 bytes** (`0.625 bytes/param`):
- `word[0] = scale_q16`: 1 × `int32` block scale, little-endian.
- `word[1..4]`: 16 × `uint8` packed 4 bytes per `int32` (little-endian), where each byte packs two signed 4-bit two's-complement nibbles (`[-8, +7]`): low nibble = `int8(p & 0x0F) << 4 >> 4` (`w[2i]`), high nibble = `int8(p) >> 4` (`w[2i+1]`).

**Exact Dequantization Semantics (matching `evalvm/spec002.go:166-167` & `miner/hf_import.go:446`)**:
Because `BDOT32` applies `>> 10` (`÷ 1024`) on `Q4_B32` products, each quantized weight $w_j \in [-8, +7]$ represents real weight:
$$W_j = \frac{\text{scale\_q16}}{2^{16} \cdot 2^{10}} \cdot w_j = \frac{\text{scale\_q16}}{2^{26}} \cdot w_j$$
Accordingly, an importer quantizing a real block with $w_{\max} = \max_{j} |W_j|$ sets:
$$\text{scale\_q16} = \text{round}\!\left(w_{\max} \cdot \frac{1024}{7} \cdot 65536\right), \qquad w_j = \text{clamp}\!\left(\text{round}\!\left(\frac{W_j}{w_{\max}} \cdot 7\right), -8, 7\right)$$

### 2.3 Dynamic Per-Block Activation Quantization & Exact `BDOT32` (`evalvm/spec002.go:102-170, 318-344`)

Given a `Q16.16` activation vector $x[0..K-1]$, each 32-element block $b$ is deterministically quantized to `Q8_B32` on the fly:
1. `amax = max_{j=0..31} |int64(x[32b + j])|`. If `amax == 0`, block contributes `0`.
2. `x_scale_q16 = sat32((amax + 126) / 127)` (ceiling division; thus $X_j = x[32b+j]/2^{16} \approx (\text{x\_scale\_q16}/2^{16}) \cdot xq_j$).
3. `xq[j] = clamp((int64(x[32b+j]) * 127) / amax, -127, 127)` (signed integer division truncating toward zero).
4. **Exact Hardware-Parallel Inner Product**:
   $$\text{dot}_b = \sum_{j=0}^{31} \text{int32}(w_{b,j}) \cdot \text{int32}(xq_j)$$
   Maximum magnitude $|\text{dot}_b| \le 32 \times 127 \times 127 = 516{,}128 \ll 2^{31}$ (`Q8_B32`) and $\le 32 \times 8 \times 127 = 32{,}512 \ll 2^{31}$ (`Q4_B32`), guaranteeing zero overflow in `int32`.
5. **Exact `int64` Row Accumulation** (accumulated strictly in ascending block index `b = 0 .. K/32 - 1` using wrapping 64-bit two's-complement addition, arithmetic floor right shifts):
   ```text
   combinedScale = (int64(w_scale_b) * int64(x_scale_b)) >> 16
   // Q8_B32:
   acc += (int64(dot_b) * combinedScale) >> 14
   // Q4_B32:
   acc += (int64(dot_b) * combinedScale) >> 10
   y_i = sat32(acc)
   ```

#### Worked Numerical Verification (Matches `evalvm/testdata/spec002_golden_vectors.json`)

Consider one 32-element block where every real weight $W_j = 1.0$ and every real activation $X_j = 1.0$ (`x[j] = 65536`), so the exact dot product is $32.0$ (`2,097,152` in `Q16.16`):
- **Activation quantization**: `amax = 65536` → `x_scale_q16 = (65536 + 126) / 127 = 517`, `xq[j] = (65536 * 127) / 65536 = 127`.
- **`Q8_B32` path**: `w_scale = round(1.0 * (16384/127) * 65536) = 8,454,659`, `w[j] = 127`.
  - `dot = 32 * 127 * 127 = 516,128`
  - `combinedScale = (8,454,659 * 517) >> 16 = 66,697`
  - `term = (516,128 * 66,697) >> 14 = 2,101,085` → `2,101,085 / 65536 = 32.0600` (within 0.19% quantization ceiling of `32.0`).
- **`Q4_B32` path**: `w_scale = round(1.0 * (1024/7) * 65536) = 9,586,981`, `w[j] = 7`.
  - `dot = 32 * 7 * 127 = 28,448`
  - `combinedScale = (9,586,981 * 517) >> 16 = 75,630`
  - `term = (28,448 * 75,630) >> 10 = 2,101,068` → `2,101,068 / 65536 = 32.0598` (within 0.19% of `32.0`).

---

## 3. Architecture-Agnostic Extended Tensor ISA (`0x10..0x19`)

Consistent with Axiom 3 and Gene 1 of `WHITEPAPER.md`, `SPEC-002` never hard-codes a monolithic Transformer layer. It extends `SPEC-001`'s 9 core opcodes with 10 composable pure-integer tensor primitives:

| Opcode | Name | Pure-Integer Deterministic Semantics | Gas Model |
| :---: | :--- | :--- | :--- |
| `0x10` | `QMATVEC_Q8` | Block-quantized `Q8_B32` matrix-vector product (`M × K`) via `BDOT32` (`>> 14`). | `(M * K) / 4` |
| `0x11` | `QMATVEC_Q4` | Block-quantized `Q4_B32` matrix-vector product (`M × K`) via `BDOT32` (`>> 10`). | `(M * K) / 6` |
| `0x12` | `RMS_NORM_Q16` | Exact integer RMSNorm using canonical `isqrt64(mean_sq + eps)` (floor integer square root) + `Q16.16` gain vector. | `4 * D` |
| `0x13` | `SILU_LUT` | 256-segment piecewise-linear pure-integer `SiLU(x)` over `[-8, +8]` in `Q16.16`. | `2 * D` |
| `0x14` | `GELU_LUT` | 256-segment piecewise-linear pure-integer `GELU(x)` over `[-8, +8]` in `Q16.16`. | `2 * D` |
| `0x15` | `ROPE_Q16` | Rotary phase pairs `(x_2k, x_2k+1)` using precomputed `Q16.16` `(cos, sin)` weight tables indexed by `step_pos`. | `4 * D` |
| `0x16` | `RING_WRITE` | Writes vector `reg[src]` into slot `step_pos % capacity` of a persistent state ring buffer. | `D` |
| `0x17` | `CAUSAL_ATTN_Q16` | Deterministic integer multi-head causal attention over ring buffers `(K_ring, V_ring)` up to `min(step_pos+1, capacity)` using `SPEC-001` `ExpQ16` softmax. | `H * L * D_h * 2` |
| `0x18` | `SSM_SCAN_STEP` | Pure-integer gated state-space update `h = qmul(decay, h) + qmul(in_gate, x)`. | `4 * D` |
| `0x19` | `TOPK_ROUTE` | Deterministic top-K expert router over `E` gating logits (ties broken strictly by lowest expert index). | `E * K + 16` |

---

## 4. Zero-Tokenizer-Lock-In Universal Byte Scoring (`evalvm/tokenizer.go`)

Every consensus exam $E_t$ is defined strictly as a **raw byte sequence** $B = (b_0, \dots, b_{N-1}) \in \{0..255\}^N$ ($N \ge 2$). A submitted `.noe` brain operates in one of two modes:

1. **Native Byte-Level (`tok == nil`, `VocabSize = 256`)**: Tokens are `[uint32(b_0), ..., uint32(b_{N-1})]` (`T = N - 1` steps), scored directly by `Evaluate`.
2. **Embedded `ByteTokenizer` Mode (`evalvm/tokenizer.go:45-166, 360-391`)**:
   - **Vocabulary Table**: Ordered list `Vocab[0..V-1]` of raw byte strings (`128 <= V <= Program.VocabSize`) plus a designated `BOS` token ID (`0 <= BOS < V`). Strict mode (`NewByteTokenizer`) requires all 256 single-byte fallbacks; UTF-8 BPE mode (`NewByteTokenizerUTF8`) requires printable ASCII `0x20..0x7E` plus lossless round-trip verification on every evaluated exam.
   - **Deterministic Duplicate Tie-Break**: When building the byte-string lookup table, iterate `id = 0 .. V-1` in ascending order and keep the **lowest `tokenID`** for any duplicate byte string (and lowest `tokenID` for single-byte `ByteFallback[b]`).
   - **Canonical Splitting Algorithm (`EncodeGreedyLongest`)**:
     ```text
     out = []
     pos = 0
     while pos < len(raw):
         maxLen = min(maxTokenLen, len(raw) - pos)
         matched = false
         for l = maxLen down to 2:
             if raw[pos : pos+l] exists in lookup:
                 append lookup[raw[pos : pos+l]] to out
                 pos += l
                 matched = true
                 break
         if not matched:
             if not HasByteFallback[raw[pos]]:
                 return ErrLossyTokenizer
             append ByteFallback[raw[pos]] to out
             pos += 1
     ```
   - **Mandatory Anti-Cheat Lossless Round-Trip**: Concatenating `Vocab[id]` for every `id` in `encoded` MUST equal `raw` byte-for-byte; otherwise reject with `ErrLossyTokenizer`.
   - **Autoregressive `BOS` Prepend & Per-Byte Normalization**: Construct `seq = [BOS] || encoded` (`T = len(encoded)` prediction steps, so *every* byte in `raw` is predicted autoregressively), run `Evaluate(brain, seq, limits)`, and compute:
     $$\text{LossPerByteMicroNats} = \text{TotalMicroNats} / N \quad (\text{exact integer floor division by raw byte count } N)$$
   - **Canonical Tokenizer Commitment (`ByteTokenizer.Hash()`)**:
     ```text
     DomainHash("noegesis/v0/tokenizer",
         be32(len(Vocab)) || be32(BOS) ||
         for id = 0..len(Vocab)-1: be32(len(Vocab[id])) || Vocab[id])
     ```

---

## 5. HuggingFace (`Safetensors` / `GGUF`) → `.noe` Absorption Pipeline

```text
HuggingFace Model (Safetensors + config.json + tokenizer.json)
        │
        ▼  [Off-Chain Compiler: cmd/noegesis-import / miner/hf_import.go]
  1. Graph Lowering  ──► Canonical SPEC-002 Program Bytecode (ArchHash)
  2. Block Quantize  ──► Calibrated Q8_B32 / Q4_B32 Tensors (WeightRoot Merkle Tree)
  3. Package         ──► Self-Contained Deterministic Brain (.noe)
```

Within each **currently active niche's** $(S_{\max}, G_{\max}, W_{\max})$ budget and verification envelope, miners may compile, quantize, distill, or fine-tune external open-weights models into `.noe` (subject to `SPEC-005 §1` Epoch 0 zero-reward baseline absorption for pre-launch models, `SPEC-005 §2` log-relative reward scaling, and upstream license compliance per `WHITEPAPER.md` FAQ Q5).

---

## 6. Target Production Niche Envelopes & Verification Paths

| Niche Tier | Weight Footprint Cap ($S_{\max}$) | Active Gas / Byte Cap ($G_{\max}$) | Representative Open Brains (Fitting $S_{\max}$) | Consensus Verification Path |
| :--- | :---: | :---: | :--- | :--- |
| **Tier 0 — Edge** | `≤ 2 GiB` | `≤ 2 × 10⁹` | `0.5B–3B` `Q4_B32` Transformers / Byte SSMs (`3B × 0.625 B ≈ 1.75 GiB`) | Full-node CPU re-verification viable (`~1.5–2h`/epoch for `0.5B` on `544 KiB` exam before doc-parallelism, `SPEC-004 §9`). **Only tier permitting `Bond == 0` free-entry full re-verification.** |
| **Tier 1 — Desktop** | `≤ 16 GiB` | `≤ 1.6 × 10¹⁰` | `7B–24B` `Q4_B32` / Sparse MoE (`24B × 0.625 B ≈ 14.0 GiB`) | **Gated on Phase C**: requires real multi-round interactive $O(\log_2 T)$ bisection + reward-scaled bonds (`B_i ≥ β·R_claimed`, `SPEC-005 §4.3`). Not viable under full-node CPU re-execution. |
| **Tier 2 — Flagship** | `≤ 256 GiB` | `≤ 1.2 × 10¹¹` | `70B–400B` `Q4_B32` Active-Sparse MoE (`400B × 0.625 B ≈ 232.8 GiB`) *(Note: a `671B` model at `Q4_B32` is `~391 GiB` and exceeds `256 GiB` unless pruned/distilled or below 4-bit)* | **Gated on Phase C**: requires interactive bisection + chunked P2P DA + GPU integer `BDOT32` kernels (`SPEC-005 §4.3`). |

### 6.1 Consensus Validity of `evalvm.Evaluate` Calls (`v0.9` Code Caps vs. Target Envelopes)

`evalvm.Evaluate(brain, exam, limits)` is a pure deterministic interpreter that validates against whichever `TierLimits` struct the caller supplies. **An `Evaluate` result has consensus validity ONLY when `limits` equals the active network's genesis-committed `NichePolicy.Tier` (`TierID ∈ {0, 1, 2}`)** and the brain fits within the active wire/DA reveal limit:

| `TierID` | Go Symbol / CLI Preset | Consensus Valid? | `v0.9` Code Cap (`evalvm/brain.go`) | `v0.9` Max Gas/Tok / Max Ops | Reward Weight (`protocol.tierLambdaQ48`) | Status in `v0.9` |
| :---: | :--- | :---: | :---: | :---: | :---: | :--- |
| **`0`** | `evalvm.TierEdge` | **Yes** | `64 KiB` | `16,384` / `64` | `25%` (`2500 bps`) | Mainnet target (`DefaultEdgePolicy`); expands to `≤ 2 GiB` with the Wire `v12` chunked distribution (`SPEC-006 §6.4`, limits in §6.2). |
| **`1`** | `evalvm.TierDesktop` | **Yes** | `512 KiB` | `131,072` / `256` | `35%` (`3500 bps`) | Active on `v0.9` devnet/testnet (`InterimDevnetDesktopPolicy`); **locked** on mainnet until Phase C `SPEC-006`. |
| **`2`** | `evalvm.TierFlagship` | **Yes** | `4 MiB` | `1,048,576` / `1,024` | `40%` (`4000 bps`) | Defined in protocol; **locked** until Phase C `SPEC-006`. |
| **`10`** | `SPEC002-Flagship` (`cmd/noegesis-eval -tier spec002`) | **No (offline CLI only)** | `2 GiB` | `4,294,967,296` (`1<<32`) / `8,192` | **`0%` (`0 NOE`, unrecognized)** | Local research benchmarking only; never accepted by consensus or `TxReveal` (`16 MiB` `MaxFrameBytes`). |

### 6.2 Wire `v12` Limits for Chunked Edge Brains (`docs/BRAIN-DISTRIBUTION-PLAN.md` D1)

> **Status: design only.** The fields below are defined now. Their first values come from the D2 measurement and are set in D8. Wire `v11` keeps the §6.1 code caps.

With chunked distribution (SPEC-006 §6.4), weights no longer travel inside a transaction, so the single `MaxMemoryBytes` is split:

| Field | Meaning | Edge ceiling in Wire `v12` | Notes |
| --- | --- | ---: | --- |
| `MaxWeightBytes` | `sum(byte_len)` over all tensors; checked on the manifest at reveal | 2 GiB | First value must hold the 0.5B model that D2 selects |
| `MaxRegisterBytes` | `4 · sum(RegisterDims)` | 64 MiB | |
| `MaxGasPerToken` | SPEC-001 §4, including the Wire `v11` per-step overhead | 2·10⁹ | |
| `MaxProgramOps` | instruction count | 4,096 | |
| `MaxManifestProgramBytes` | program bytes in the manifest; protocol constant | 262,144 | Not a policy field |

- All four policy limits are checked before execution, in `Brain.Validate`, and all enter the Wire `v12` `PolicyHash`.
- `MaxWeightBytes`, `MaxRegisterBytes` and `MaxProgramOps` are also checked on the manifest at reveal (SPEC-006 §6.4.1).

Per-epoch availability fields (SPEC-006 §6.4.6):

| Field | Edge initial value |
| --- | --- |
| `MaxCandidatesPerEpoch` | 16, free-entry reveals included |
| `MaxEpochWeightBytes` | 8 GiB |
| `AvailabilityFeeNoetsPerMiB` | *calibrate* with the Phase B tokenomics |
| `RetentionEpochs` | 2 |
| `AvailabilityBlocks` / `MinAvailabilityDurationSec`, `CanaryBlocks` / `MinCanaryDurationSec` | SPEC-003 §3.9.3 |

These values MUST satisfy SPEC-006 §6.4.6 F1–F4.

**Check against Qwen2.5-0.5B** (494M parameters, 24 layers, 2 KV heads × 64, vocabulary 151,936):

- **Weights:** about 0.29 GiB in `Q4_B32` (0.625 bytes per parameter) and 0.52 GiB in `Q8_B32` (1.125 bytes per parameter).
- **Registers:** logits take 0.6 MiB. A KV cache costs 24 KiB per context token, so 48 MiB at 2,048 tokens.
- **Gas:** about 5·10⁸ multiply-adds per token, plus the per-step overhead (`2 · 151,936` plus the state elements, at most 1.7·10⁷).

All of this fits under the ceilings. D2 measures the real values on the reference minimum machine.

---

## 7. Bisection Fraud Proofs Under Large Ring States (`evalvm/state_merkle.go`)

When persistent KV/state rings reach megabytes:
- `StateBytes_t` in `SPEC-001 §6` is replaced by `StateMerkleRoot_t`: the binary SHA-256 Merkle root over all persistent state registers and ring-buffer slots (updated incrementally in $O(\log(\text{capacity}))$ per `RING_WRITE`).
- On the single isolated disputed step $t^*$, the claimant supplies only the Merkle openings of the state slots read by step $t^*$, keeping on-chain arbitration sublinear.
- Gas: from Wire `v11`, every step is charged `StateElems` gas for the state commitment, whether it is hashed directly or through this tree (`SPEC-001 §4`, Per-Step Overhead Gas). For the tree this is an upper bound.

---

## 8. Normative Golden Test Vectors

Independent implementations MUST pass [`evalvm/testdata/spec002_golden_vectors.json`](../evalvm/testdata/spec002_golden_vectors.json) (locked by `TestSpec002GoldenVectors`) in addition to `evalvm/testdata/golden_vectors.json`:
- `QuantizeActivationBlockQ8` + `BDot32Q8` + `BDot32Q4` unit-ones scaling vectors (`2,101,085` and `2,101,068`).
- `ByteTokenizer` hash commitment (`eaa25e6a...`) and greedy longest-match encoding (`"Noegesis! Noe"` → `[258, 33, 32, 256]`).
