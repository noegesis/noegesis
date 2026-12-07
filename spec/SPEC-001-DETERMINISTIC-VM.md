# SPEC-001: Noegesis Pure-Integer Deterministic Evaluation VM (`evalvm`)

**Status**: Draft v0.1 (Phase 0 Reference Specification)  
**Scope**: Consensus-critical deterministic inference, integer cross-entropy loss (`Loss_int64`), gas/memory accounting, and bisection fraud-proof checkpoints.

---

## 1. Design Objective

Any two independent implementations of `SPEC-001`—running on different ISAs (`arm64`, `amd64`, `riscv64`), operating systems, or host languages—MUST compute the exact same:

1. Output logit vectors for every token step;
2. Cumulative signed 64-bit cross-entropy loss `Loss_int64` (in micro-nats);
3. Gas consumed (`GasUsed`);
4. Per-step state checkpoint hashes (`StepCheckpoints[0..T-1]`) and overall `TraceRoot`.

**Absolute Prohibition**: No IEEE-754 floating-point type (`float32`, `float64`), hardware FMA, transcendental math library (`math.Exp`, `math.Log`), or non-deterministic parallel reduction is permitted anywhere on the verification path.

---

## 2. Fixed-Point Representation & Arithmetic Rules

### 2.1 Number Format: `Q16.16`

All tensor activations and quantized weights use signed 32-bit fixed-point numbers (`int32`) in **`Q16.16`** format:

- Scale factor: $S = 2^{16} = 65{,}536$ (`FRAC_BITS = 16`).
- Real value represented by integer $x \in [-2^{31}, 2^{31}-1]$ is $x / 65536$.
- Intermediate dot-product accumulations MUST use signed 64-bit integers (`int64`) in **`Q32.32`** before shifting right by `16` bits.

### 2.2 Rounding and Saturation

To eliminate platform/language rounding ambiguity:

- **Arithmetic right shift** (`>> 16`) on signed two's-complement `int64` (floor toward $-\infty$) is the canonical rescaling rule:
  $$\text{qmul}(a, b) = \text{sat32}\!\left( (\text{int64}(a) \cdot \text{int64}(b)) \gg 16 \right)$$
- **Saturation** `sat32(v)`:
  - If $v > 2^{31}-1$, return $2^{31}-1$.
  - If $v < -2^{31}$, return $-2^{31}$.
  - Otherwise return `int32(v)`.
- **Addition / Subtraction**: computed in `int64` and clamped via `sat32`.
- **Reduction Order**: Every matrix-vector product and vector reduction MUST iterate strictly in ascending index order `0, 1, ..., n-1` with zero reordering.

---

## 3. Architecture-Agnostic Brain Package

A submitted brain consists of two canonically hashed components:

1. **`Program` (`arch_hash = SHA256("noegesis/v0/arch" || canonical_bytecode)`)**:
   - Declares vocabulary size $V$, number of tensor registers $R$ (with fixed vector lengths), persistent recurrent state register index(es), output logit register index, and a linear sequence of deterministic integer tensor instructions.
   - Because miners control the instruction sequence, linear models, MLPs, recurrent networks (RNN/GRU-like state updates), gated residual blocks, or novel future architectures can all execute inside the same VM without protocol changes.
2. **`Weights` (`weight_merkle_root`)**:
   - A list of named/indexed `Q16.16` weight tensors (1D vectors or 2D row-major matrices), each leaf hashed as `SHA256("noegesis/v0/weight" || idx || rows || cols || le32_values...)` into a binary SHA-256 Merkle tree.

---

## 4. Instruction Set (Phase 0 Minimal Core)

Each register `reg[r]` holds a fixed-length vector of `Q16.16` `int32` values. Weight tensors are immutable read-only matrices/vectors addressed by `weight_id`.

| Opcode | Name | Semantics (Exact Integer Order) | Gas Cost |
| :---: | :--- | :--- | :--- |
| `0x01` | `EMBED_LOOKUP` | Copy row `token_id` of weight matrix `W[w]` into `reg[dst]`. | `dim` |
| `0x02` | `MATVEC` | For row $i \in [0, m)$: `acc = 0`; for $j \in [0, n)$: `acc += int64(W[i,j]) * int64(reg[src][j])`; `reg[dst][i] = sat32(acc >> 16)`. | `m * n` |
| `0x03` | `ADD_BIAS` | For $i \in [0, d)$: `reg[dst][i] = sat32(int64(reg[dst][i]) + int64(W[w][i]))`. | `d` |
| `0x04` | `VEC_ADD` | Element-wise saturating add: `reg[dst][i] = sat32(reg[a][i] + reg[b][i])`. | `d` |
| `0x05` | `VEC_MUL` | Element-wise `Q16.16` multiply (gating / residual scaling): `reg[dst][i] = qmul(reg[a][i], reg[b][i])`. | `2 * d` |
| `0x06` | `RELU` | Element-wise `max(0, reg[dst][i])`. | `d` |
| `0x07` | `CLAMP` | Element-wise clamp to `[min_q16, max_q16]` (enables bounded linear/piecewise activations). | `d` |
| `0x08` | `SCALE_SHIFT` | Element-wise arithmetic shift right by constant `shift` (`0..15`), useful for fixed decay/averaging. | `d` |
| `0x09` | `COPY` | Copy `reg[src]` into `reg[dst]` (used for persistent state carry across tokens). | `d` |

### Hard Resource Limits (Per Niche Tier)

Before execution begins and on every instruction, the VM enforces:
- `TotalRegisterBytes + TotalWeightBytes <= Tier.MaxMemoryBytes`
- `GasUsedPerToken <= Tier.MaxGasPerToken`
- `len(Instructions) <= Tier.MaxProgramOps`

Any violation aborts deterministically with a consensus-defined error code (triggering Canary slashing).

---

## 5. Pure-Integer Cross-Entropy Loss (`Loss_int64`)

Given logit vector $z = (z_0, \dots, z_{V-1})$ in `Q16.16` and ground-truth next token $y \in [0, V-1]$, the exact real cross-entropy is:

$$\ell(z, y) = \ln\!\left(\sum_{k=0}^{V-1} e^{z_k - z_{\max}}\right) - (z_y - z_{\max}), \quad z_{\max} = \max_k z_k$$

To compute $\ell(z, y)$ with **zero floating-point arithmetic**:

### 5.1 Deterministic `exp_q16(d)` for $d \le 0$

Let $d = z_k - z_{\max} \le 0$ in `Q16.16`:

1. If $d \le -16 \cdot 65536$ (i.e., $e^{-16} \approx 1.1 \times 10^{-7}$), return `0`.
2. Range reduction base 2 using exact integer constant $\text{INV\_LN2\_Q16} = \lfloor 65536 / \ln 2 \rfloor = 94548$ and $\text{LN2\_Q16} = \lfloor 65536 \cdot \ln 2 \rfloor = 45426$:
   - Compute $q = \lfloor (-d) / \text{LN2\_Q16} \rfloor \ge 0$ and remainder $r = (-d) - q \cdot \text{LN2\_Q16} \in [0, \text{LN2\_Q16})$.
   - Note $e^{d} = 2^{-q} \cdot e^{-r / 65536}$, where $u = r / 65536 \in [0, \ln 2)$.
3. Compute $e^{-u}$ in `Q16.16` using a fixed 5th-order Horner-form integer Taylor polynomial on $r \in [0, 45426)$ (truncating each intermediate product via `int64 >> 16`):
   $$p(u) = 1 - u + \frac{u^2}{2} - \frac{u^3}{6} + \frac{u^4}{24} - \frac{u^5}{120}$$
   On $[0, \ln 2)$, the truncation error of this degree-5 polynomial is $< 2 \times 10^{-5}$ (at most ~1–2 ULPs in `Q16.16`).
4. Shift right by $q$: `exp_q16(d) = p_q16 >> q` (minimum `0`, maximum `65536`).

### 5.2 Deterministic `ln_q16(s)` for $s \ge 65536$

Since $z_{\max}$ contributes `exp_q16(0) = 65536`, the integer sum $S_{\text{exp}} = \sum_{k=0}^{V-1} \text{exp\_q16}(z_k - z_{\max}) \ge 65536$:

1. Find integer $m = \lfloor \log_2(S_{\text{exp}}) \rfloor - 16 \ge 0$ via bit length (`bits.Len64`), so normalized mantissa $x = S_{\text{exp}} \gg m \in [65536, 131071]$ represents $1 + f \in [1, 2)$.
2. Using the identity $\ln(1 + f) = 2 \cdot \text{atanh}\!\left(\frac{f}{2 + f}\right)$ with $t = \frac{(x - 65536) \ll 16}{x + 65536} \in [0, 21845]$ (so $t / 65536 \in [0, 1/3]$):
   $$\ln(x / 65536) \approx 2\!\left(t + \frac{t^3}{3} + \frac{t^5}{5} + \frac{t^7}{7}\right)$$
   evaluated strictly in `int64` fixed-point arithmetic (error $< 10^{-6}$ over the entire $[1, 2)$ domain!).
3. Total $\ln_{\text{q16}}(S_{\text{exp}}) = m \cdot \text{LN2\_Q16} + \text{ln\_norm\_q16}(x)$.

### 5.3 Micro-Nat Scaling & Mean Loss

Per-token loss in `Q16.16` nats:
$$\ell_{\text{q16}} = \ln_{\text{q16}}(S_{\text{exp}}) - (z_y - z_{\max}) \ge 0$$

Convert each step's loss to **micro-nats** (`int64`, $1\text{ nat} = 1{,}000{,}000$):
$$\ell_{\mu\text{nat}} = (\text{int64}(\ell_{\text{q16}}) \cdot 1{,}000{,}000) \gg 16$$

For an evaluation sequence of $T$ prediction steps, the canonical consensus score is the integer floor mean:
$$\text{Loss\_int64} = \frac{1}{T} \sum_{t=0}^{T-1} \ell_{\mu\text{nat}}^{(t)} \quad (\text{exact integer division } \text{TotalMicroNats} / T)$$

---

## 6. Bisection Fraud-Proof Checkpoints

To enable $O(\log T)$ interactive optimistic challenges (Stage 6 of the Epoch State Machine), the VM computes a deterministic SHA-256 checkpoint after every token step $t \in [0, T-1]$:

$$h_t = \text{SHA256}(\text{"noegesis/v0/step"} \parallel h_{t-1} \parallel \text{be64}(t) \parallel \text{be64}(\text{RunningMicroNats}_t) \parallel \text{StateBytes}_t)$$

where $h_{-1} = \text{SHA256}(\text{"noegesis/v0/init"} \parallel \text{arch\_hash} \parallel \text{weight\_root} \parallel \text{exam\_hash})$ and `StateBytes_t` is the canonical little-endian serialization of all persistent state registers after step $t$.

The final checkpoint $h_{T-1}$ is the submission's `TraceRoot`. In a challenge:
1. Challenger and Claimant bisect $[0, T-1]$ in $\lceil \log_2 T \rceil$ rounds to isolate the earliest step $t^*$ where $h_{t^*-1}$ agrees but $h_{t^*}$ diverges.
2. The verifier executes **only step $t^*$** from the agreed state snapshot and checks the resulting $h_{t^*}$ and $\ell_{\mu\text{nat}}^{(t^*)}$, resolving the dispute with $O(1)$ on-chain compute.
