# SPEC-002: Noegesis Deterministic Block-Quantized Tensor ISA & Open-Model Bridge

**Status**: Draft v0.1 (Phase 1 Specification Roadmap)  
**Builds Upon**: `SPEC-001` (`Q16.16` Fixed-Point Arithmetic, Integer `Loss_int64`, Bisection Checkpoints)  
**Objective**: Enable multi-billion-parameter architectures (Transformers, GQA/MLA, Mamba/SSMs, RWKV, Sparse MoE, and future paradigms)—including imported HuggingFace `Safetensors`/`GGUF` open weights—to execute bit-identically across CPUs and GPU/NPU integer Tensor Cores with zero consensus forks.

---

## 1. Solving the Integer-Determinism vs. Hardware-Speed Paradox

A common misconception is that bit-exact deterministic verification forces serial CPU execution and sacrifices modern GPU Tensor Core throughput. That limitation applies only to IEEE-754 floating-point arithmetic, where non-associativity $(a + b) + c \neq a + (b + c)$ makes parallel tree reductions hardware-dependent.

**Fundamental Insight of `SPEC-002`**:  
Exact, non-overflowing two's-complement integer addition **is strictly associative and commutative**:
$$\forall a, b, c \in \mathbb{Z}:\quad (a + b) + c = a + (b + c)$$

Therefore, when quantized block dot products accumulate into exact `int32` per-block sums and exact `int64` row accumulators without overflow:
- NVIDIA DP4A / INT8 Tensor Cores (`IMMA`),
- Apple Silicon AMX / Metal integer SIMD,
- ARM `SDOT` / SVE,
- x86 AVX-512 `VPDPBUSD`, and
- RISC-V Vector (`RVV`)

can execute matrix multiplications in **any parallel tiling or warp schedule** and still yield the **exact same bit-identical integer result**. `SPEC-002` unlocks near-native accelerator verification speed while preserving `SPEC-001`'s zero-fork consensus guarantee.

---

## 2. Canonical Block-Quantized Tensor Formats (`B = 32`)

All large weight matrices use fixed block size $B = 32$ elements along the inner (reduction) dimension $K$ (requiring $K \bmod 32 = 0$, zero-padded at export if needed).

### 2.1 `Q8_B32` (Symmetric 8-Bit Block Quantization)
Each block of 32 weights occupies **36 bytes** (`1.125 bytes/param`):
- `scale_q16`: 1 × `int32` (`Q16.16` unsigned-positive block scale, little-endian)
- `w[0..31]`: 32 × `int8` signed integers in `[-127, 127]`

De-quantized real weight: $W_j = (\text{scale\_q16} / 2^{16}) \cdot w_j / 127$.

### 2.2 `Q4_B32` (Symmetric 4-Bit Packed Block Quantization)
Each block of 32 weights occupies **20 bytes** (`0.625 bytes/param`):
- `scale_q16`: 1 × `int32` (`Q16.16` block scale, little-endian)
- `packed[0..15]`: 16 × `uint8`, packing two signed 4-bit two's-complement nibbles (`[-8, +7]`) per byte: low nibble = `w[2i]`, high nibble = `w[2i+1]`.

### 2.3 Dynamic Per-Block Activation Quantization & Exact `BDOT32`
Given a `Q16.16` activation vector $x[0..K-1]$, each 32-element block $b$ is deterministically quantized to `Q8_B32` on the fly:
1. `amax = max_{j=0..31} |x[32b + j]|` (in `int64`). If `amax == 0`, block contributes `0`.
2. `x_scale_q16 = (amax + 126) / 127` (exact integer ceiling so every quantized activation fits in `[-127, 127]`).
3. `xq[j] = clamp((int64(x[32b+j]) * 127) / amax, -127, 127)` (integer division toward zero).
4. **Exact Hardware-Parallel Inner Product**:
   $$\text{dot}_b = \sum_{j=0}^{31} \text{int32}(w_{b,j}) \cdot \text{int32}(xq_j)$$
   Maximum magnitude $|\text{dot}_b| \le 32 \times 127 \times 127 = 516{,}128 \ll 2^{31}$, guaranteeing zero overflow in `int32` and strict associativity across every parallel hardware lane.
5. **Exact `int64` Row Accumulation** (accumulated strictly in ascending block index `b = 0 .. K/32 - 1`):
   $$\text{term}_b = \left(\text{int64}(\text{dot}_b) \cdot ((\text{int64}(w\_\text{scale}_b) \cdot \text{int64}(x\_\text{scale}_b)) \gg 16)\right) \gg 14$$
   $$\text{acc} = \sum_{b=0}^{K/32-1} \text{term}_b, \qquad y_i = \text{sat32}(\text{acc})$$

Because `dot_b` uses pure integer multiply-accumulate, a GPU can parallelize across all output rows $i$ and all 32 lanes inside every block $b$ while keeping `acc` bit-identical to a reference Go/C CPU implementation.

---

## 3. Architecture-Agnostic Extended Tensor ISA (`0x10..0x19`)

Consistent with Axiom 3 and Gene 1 of `WHITEPAPER.md`, `SPEC-002` **never hard-codes a monolithic Transformer layer**. Instead, it extends `SPEC-001`'s 9 core opcodes with 10 composable pure-integer tensor primitives capable of expressing dense Transformers, GQA/MLA, Mamba/SSMs, RWKV, Sparse MoE, and novel future architectures:

| Opcode | Name | Pure-Integer Deterministic Semantics | Gas Model |
| :---: | :--- | :--- | :--- |
| `0x10` | `QMATVEC_Q8` | Block-quantized `Q8_B32` matrix-vector product (`M × K`) via `BDOT32`. | `(M * K) / 4` |
| `0x11` | `QMATVEC_Q4` | Block-quantized `Q4_B32` matrix-vector product (`M × K`) via `BDOT32`. | `(M * K) / 6` |
| `0x12` | `RMS_NORM_Q16` | Exact integer RMSNorm using canonical `isqrt64(mean_sq + eps)` (bit-exact integer floor square root) + `Q16.16` gain vector. | `4 * D` |
| `0x13` | `SILU_LUT` | 256-segment piecewise-linear pure-integer `SiLU(x)` over `[-8, +8]` in `Q16.16` (clamped linearly outside). | `2 * D` |
| `0x14` | `GELU_LUT` | 256-segment piecewise-linear pure-integer `GELU(x)` over `[-8, +8]` in `Q16.16`. | `2 * D` |
| `0x15` | `ROPE_Q16` | Applies rotary phase pairs `(x_2k, x_2k+1)` using precomputed canonical `Q16.16` `(cos, sin)` weight tables indexed by `step_pos`. | `4 * D` |
| `0x16` | `RING_WRITE` | Writes vector `reg[src]` into slot `step_pos % capacity` of a persistent state ring buffer (unifies KV caches & conv histories). | `D` |
| `0x17` | `CAUSAL_ATTN_Q16` | Deterministic integer multi-head causal attention over ring buffers `(K_ring, V_ring)` up to `min(step_pos+1, capacity)` using `SPEC-001` `ExpQ16` softmax. | `H * L * D_h * 2` |
| `0x18` | `SSM_SCAN_STEP` | Pure-integer gated state-space update `h = qmul(decay, h) + qmul(in_gate, x)` supporting Mamba / RWKV / linear-time recurrences. | `4 * D` |
| `0x19` | `TOPK_ROUTE` | Deterministic top-K expert router over `E` gating logits (ties broken strictly by lowest expert index), enabling Sparse MoE where only active experts consume gas. | `E * K + 16` |

---

## 4. Zero-Tokenizer-Lock-In Universal Byte Scoring

HuggingFace open models use dozens of incompatible tokenizers (32k SentencePiece, 128k tiktoken/BPE, 152k Qwen BPE, pure UTF-8 bytes). Locking consensus to any single 2026 BPE vocabulary would fossilize the protocol and bias exams toward one language family.

**`SPEC-002` Canonical Compression Rule**:
1. Every post-cutoff consensus exam $E_t$ is defined strictly as a **raw byte sequence** $B = (b_0, b_1, \dots, b_{N-1}) \in \{0..255\}^N$.
2. A submitted `.noe` brain MAY operate either:
   - **Native Byte-Level (`VocabSize = 256`)**: emits 256 logits per byte step directly; or
   - **Prefix-Free Embedded Tokenizer Mode**: bundles its own immutable deterministic token table inside `Weights` (hashed into `WeightRoot`). At evaluation time, the VM feeds canonical token chunks covering the exact byte stream $B$ (with lossless byte-fallback for all 256 byte values so coverage is 100% lossless) and sums total integer cross-entropy across the exact sequence, dividing by the **byte count $N$**:
     $$\text{Loss\_int64\_per\_byte}(M; B) = \frac{\text{TotalMicroNats}(M; B)}{N}$$
3. Because total negative log-likelihood $-\sum \ln P_M(B)$ is an invariant information-theoretic measure of lossless compression (measured strictly in micro-nats per raw exam byte), a 128k-vocab Llama/Qwen model, a 152k-vocab DeepSeek model, and a pure byte-level Mamba/neural-compressor compete on **one exact, uncheatable apples-to-apples metric**.

---

## 5. HuggingFace (`Safetensors` / `GGUF`) → `.noe` Absorption Pipeline

Noegesis does not compete against the open-source ecosystem on HuggingFace—it absorbs it as its floor and ratchets upward from it:

```text
HuggingFace Model (Safetensors / GGUF + config.json + tokenizer.json)
        │
        ▼  [Off-Chain Compiler: noe-import (Python/Rust/Go)]
  1. Graph Lowering  ──► Canonical SPEC-002 Program Bytecode (ArchHash)
  2. Block Quantize  ──► Q8_B32 / Q4_B32 Weight Tensors (WeightRoot Merkle Tree)
  3. Package         ──► Self-Contained Deterministic Brain (.noe)
        │
        ▼  [On-Chain Protocol]
  Commit before H_commit ──► Unseen Post-Cutoff Byte Exam ──► Beat M_{t-1} by ΔL_min
        │
        ▼
  Mint NOE + Permanent Open Publication ──► New Global Mainline Baseline M_t
```

Whenever any lab releases a stronger open model on HuggingFace, independent miners have an immediate financial incentive to compile, quantize, prune, distill, or architecturally enhance it into `.noe` to claim the epoch's `NOE` issuance—automatically lifting the global baseline $M_t \ge \max(\text{HuggingFace})$ within a single epoch.

---

## 6. Target Production Niche Envelopes (`SPEC-002`)

| Niche Tier | Weight Footprint Cap ($S_{\max}$) | Active Gas / Byte Cap ($G_{\max}$) | Representative Open Brains |
| :--- | :---: | :---: | :--- |
| **Tier 0 — Edge** | `≤ 2 GiB` | `≤ 2 × 10^9` | 0.5B–3B `Q4_B32` Edge Transformers / Byte SSMs |
| **Tier 1 — Desktop** | `≤ 16 GiB` | `≤ 1.6 × 10^{10}` | 7B–24B `Q4_B32` / Sparse MoE Workstations |
| **Tier 2 — Flagship** | `≤ 256 GiB` | `≤ 1.2 × 10^{11}` | 70B–671B Active-Sparse Frontier MoE / Novel Paradigms |

---

## 7. Bisection Fraud Proofs Under Large Ring States

To keep interactive $O(\log_2 T)$ bisection challenges practical when persistent KV/state rings reach megabytes:
- `StateBytes_t` in `SPEC-001` §6 is replaced by `StateMerkleRoot_t`: the binary SHA-256 Merkle root over all persistent state registers and ring-buffer slots (updated incrementally in $O(\log(\text{capacity}))$ per `RING_WRITE`).
- On the single isolated disputed step $t^*$, the claimant supplies only the Merkle openings of the state slots read by step $t^*$, keeping on-chain fraud arbitration strictly sublinear even for multi-gigabyte models.
