#!/usr/bin/env python3
"""
Noegesis HuggingFace Safetensors -> SPEC-002 .noe Compiler (Zero-Dependency Python 3)

Reads standard HuggingFace `.safetensors` model files (supporting F32, F16, and
BF16 tensors natively with zero external dependencies), block-quantizes linear
projection matrices into canonical SPEC-002 Q8_B32 (9 int32/block) and Q4_B32
(5 int32/block) weights, lowers the forward graph to SPEC-002 opcodes
(EMBED_LOOKUP, RMS_NORM_Q16, QMATVEC_Q8, SSM_SCAN_STEP, QMATVEC_Q4), and emits
a deterministic `.noe` binary verifiable bit-for-bit by Go's `evalvm`.

Usage:
  # Run built-in end-to-end Safetensors -> .noe export demo:
  python3 sdk/python/hf_to_noe.py --demo-export /tmp/hf_demo.noe

  # Convert an existing HuggingFace .safetensors checkpoint:
  python3 sdk/python/hf_to_noe.py --safetensors model.safetensors --out model.noe --name MyHFBrain
"""

import argparse
import json
import math
import os
import re
import struct
import sys
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import noegesis_miner as sdk

OP_QMATVEC_Q8 = 0x10
OP_QMATVEC_Q4 = 0x11
OP_RMS_NORM_Q16 = 0x12
OP_SILU_LUT = 0x13
OP_ROPE_Q16 = 0x15
OP_RING_WRITE = 0x16
OP_CAUSAL_ATTN_Q16 = 0x17
OP_SSM_SCAN_STEP = 0x18
OP_TOPK_ROUTE = 0x19

BLOCK_SIZE = 32


def bf16_to_f32(u16: int) -> float:
    return struct.unpack("<f", struct.pack("<I", u16 << 16))[0]


def read_safetensors(path: str) -> Dict[str, Tuple[List[int], List[float]]]:
    """
    Pure-Python parser for HuggingFace Safetensors binary format:
      [8-byte little-endian uint64 header_len][JSON header][raw tensor data]
    Supports F32, F16, and BF16 dtypes.
    """
    with open(path, "rb") as f:
        header_len, = struct.unpack("<Q", f.read(8))
        header = json.loads(f.read(header_len).decode("utf-8"))
        data_offset = 8 + header_len
        raw = f.read()

    tensors: Dict[str, Tuple[List[int], List[float]]] = {}
    for name, meta in header.items():
        if name == "__metadata__":
            continue
        dtype = meta["dtype"]
        shape = meta["shape"]
        start, end = meta["data_offsets"]
        chunk = raw[start:end]
        count = 1
        for d in shape:
            count *= d
        if dtype == "F32":
            vals = list(struct.unpack(f"<{count}f", chunk))
        elif dtype == "F16":
            vals = list(struct.unpack(f"<{count}e", chunk))
        elif dtype == "BF16":
            u16s = struct.unpack(f"<{count}H", chunk)
            vals = [bf16_to_f32(u) for u in u16s]
        else:
            raise ValueError(f"unsupported safetensors dtype {dtype} for tensor {name}")
        tensors[name] = (shape, vals)
    return tensors


def write_safetensors(path: str, tensors: Dict[str, Tuple[List[int], List[float]]]):
    """Writes a standard HuggingFace F32 .safetensors file."""
    header = {"__metadata__": {"format": "pt", "source": "noegesis-hf-demo"}}
    blobs = bytearray()
    for name, (shape, vals) in tensors.items():
        start = len(blobs)
        blobs += struct.pack(f"<{len(vals)}f", *vals)
        end = len(blobs)
        header[name] = {"dtype": "F32", "shape": shape, "data_offsets": [start, end]}
    hdr_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hdr_bytes)))
        f.write(hdr_bytes)
        f.write(blobs)


def quantize_matrix_q8_b32(rows: int, cols: int, vals: List[float]) -> Tuple[int, int, List[int]]:
    """
    Packs a (rows x cols) float matrix into SPEC-002 Q8_B32 WeightTensor words
    matching evalvm.PackQ8Matrix bit-for-bit (9 int32 words per 32-weight block),
    calibrated to evalvm BDot32Q8's exact shift (wScale = amax * 16384 / 127 in Q16.16).
    """
    if cols % BLOCK_SIZE != 0:
        raise ValueError(f"Q8_B32 inner dim {cols} must be a multiple of 32")
    blocks_per_row = cols // BLOCK_SIZE
    scale_mul = 16384.0 / 127.0
    packed: List[int] = []
    for r in range(rows):
        row_off = r * cols
        for b in range(blocks_per_row):
            seg = vals[row_off + b * BLOCK_SIZE : row_off + (b + 1) * BLOCK_SIZE]
            amax = max((abs(v) for v in seg), default=0.0)
            if amax == 0.0:
                packed.extend([0] * 9)
                continue
            scale_q16 = max(1, sdk.quantize_q16(amax * scale_mul))
            packed.append(scale_q16)
            qs = [max(-127, min(127, int(round((v / amax) * 127.0)))) for v in seg]
            for w in range(8):
                b0 = qs[4 * w] & 0xFF
                b1 = qs[4 * w + 1] & 0xFF
                b2 = qs[4 * w + 2] & 0xFF
                b3 = qs[4 * w + 3] & 0xFF
                u = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
                packed.append(struct.unpack("<i", struct.pack("<I", u))[0])
    return rows, blocks_per_row * 9, packed, sdk.TENSOR_FORMAT_Q8_B32


def quantize_matrix_q4_b32(rows: int, cols: int, vals: List[float]) -> Tuple[int, int, List[int], int]:
    """
    Packs a (rows x cols) float matrix into SPEC-002 Q4_B32 WeightTensor words
    matching evalvm.PackQ4Matrix bit-for-bit (5 int32 words per 32-weight block),
    calibrated to evalvm BDot32Q4's exact shift (wScale = amax * 1024 / 7 in Q16.16).
    """
    if cols % BLOCK_SIZE != 0:
        raise ValueError(f"Q4_B32 inner dim {cols} must be a multiple of 32")
    blocks_per_row = cols // BLOCK_SIZE
    scale_mul = 1024.0 / 7.0
    packed: List[int] = []
    for r in range(rows):
        row_off = r * cols
        for b in range(blocks_per_row):
            seg = vals[row_off + b * BLOCK_SIZE : row_off + (b + 1) * BLOCK_SIZE]
            amax = max((abs(v) for v in seg), default=0.0)
            if amax == 0.0:
                packed.extend([0] * 5)
                continue
            scale_q16 = max(1, sdk.quantize_q16(amax * scale_mul))
            packed.append(scale_q16)
            qs = [max(-8, min(7, int(round((v / amax) * 7.0)))) for v in seg]
            nibs = [(qs[2 * i] & 0x0F) | ((qs[2 * i + 1] & 0x0F) << 4) for i in range(16)]
            for w in range(4):
                u = nibs[4 * w] | (nibs[4 * w + 1] << 8) | (nibs[4 * w + 2] << 16) | (nibs[4 * w + 3] << 24)
                packed.append(struct.unpack("<i", struct.pack("<I", u))[0])
    return rows, blocks_per_row * 5, packed, sdk.TENSOR_FORMAT_Q4_B32


def compile_hf_safetensors_to_noe(sf_path: str, name: str) -> Tuple[bytes, str, str]:
    """
    Compiles a HuggingFace-style Safetensors checkpoint containing:
      - model.embed_tokens.weight : [V, D]
      - model.norm.weight         : [D]
      - model.ssm.gate_proj.weight: [D, D]  -> quantized to SPEC-002 Q8_B32
      - model.ssm.decay           : [D]
      - lm_head.weight            : [V, D]  -> quantized to SPEC-002 Q4_B32
    into a self-contained pure-integer SPEC-002 `.noe` brain binary.
    """
    st = read_safetensors(sf_path)
    emb_shape, emb_vals = st["model.embed_tokens.weight"]
    V, D = emb_shape[0], emb_shape[1]
    _, norm_vals = st["model.norm.weight"]
    _, gate_vals = st["model.ssm.gate_proj.weight"]
    _, decay_vals = st["model.ssm.decay"]
    _, head_vals = st["lm_head.weight"]

    t_embed = (V, D, [sdk.quantize_q16(v) for v in emb_vals], sdk.TENSOR_FORMAT_DENSE_Q16)
    t_norm = (1, D, [sdk.quantize_q16(v) for v in norm_vals], sdk.TENSOR_FORMAT_DENSE_Q16)
    t_gate_q8 = quantize_matrix_q8_b32(D, D, gate_vals)
    t_decay = (1, D, [sdk.quantize_q16(v) for v in decay_vals], sdk.TENSOR_FORMAT_DENSE_Q16)
    t_head_q4 = quantize_matrix_q4_b32(V, D, head_vals)

    # Register layout: r0=embed(D), r1=normed(D), r2=gate(D), r3=ssm_state(D), r4=logits(V)
    prog = sdk.encode_program(
        vocab_size=V,
        reg_dims=[D, D, D, D, V],
        state_regs=[3],
        output_reg=4,
        instructions=[
            (sdk.OP_EMBED_LOOKUP, 0, 0, 0, 0, 0, 0, 0),
            (OP_RMS_NORM_Q16,     1, 0, 0, 1, 1, 0, 0),
            (OP_QMATVEC_Q8,       2, 1, 0, 2, 0, 0, 0),
            (sdk.OP_CLAMP,        2, 0, 0, 0, 0, sdk.SCALE, 0),
            (OP_SSM_SCAN_STEP,    3, 1, 2, 3, 0, 0, 0),
            (OP_QMATVEC_Q4,       4, 3, 0, 4, 0, 0, 0),
        ],
    )
    return sdk.encode_brain_noe(name, prog, [t_embed, t_norm, t_gate_q8, t_decay, t_head_q4])


def build_demo_safetensors(sf_path: str, vocab: int = 256, dim: int = 32):
    """Generates a valid HuggingFace .safetensors checkpoint for end-to-end bridge testing."""
    embed = [math.sin((t * 17 + j * 13) * 0.1) * 0.8 for t in range(vocab) for j in range(dim)]
    norm = [1.0] * dim
    gate = [math.cos((i * 7 + j * 11) * 0.15) * 0.5 for i in range(dim) for j in range(dim)]
    decay = [0.5] * dim
    head = [math.sin((v * 5 + j * 19) * 0.12) * 0.6 for v in range(vocab) for j in range(dim)]
    write_safetensors(sf_path, {
        "model.embed_tokens.weight": ([vocab, dim], embed),
        "model.norm.weight": ([dim], norm),
        "model.ssm.gate_proj.weight": ([dim, dim], gate),
        "model.ssm.decay": ([dim], decay),
        "lm_head.weight": ([vocab, dim], head),
    })


def build_rope_table_q16(
    max_seq: int, dim: int, theta: float = 10000.0, num_heads: int = 1, head_dim: int = 0
) -> Tuple[int, int, List[int]]:
    """Precomputes canonical interleaved [cos_0, sin_0, ...] Q16.16 RoPE table per head."""
    if head_dim <= 0 or num_heads * head_dim > dim:
        num_heads = 1
        head_dim = dim
    half = head_dim // 2
    inv_freq = [1.0 / (theta ** (2.0 * k / float(head_dim))) for k in range(half)]
    vals: List[int] = [0] * (max_seq * dim)
    for pos in range(max_seq):
        row_off = pos * dim
        for h in range(num_heads):
            h_off = row_off + h * head_dim
            for k in range(half):
                ang = pos * inv_freq[k]
                vals[h_off + 2 * k] = sdk.quantize_q16(math.cos(ang))
                vals[h_off + 2 * k + 1] = sdk.quantize_q16(math.sin(ang))
        for j in range(num_heads * head_dim, dim - 1, 2):
            vals[row_off + j] = sdk.SCALE
            vals[row_off + j + 1] = 0
    return max_seq, dim, vals, sdk.TENSOR_FORMAT_DENSE_Q16


def permute_llama_half_split_rope_rows(
    vals: List[float], rows: int, cols: int, num_heads: int, head_dim: int
) -> List[float]:
    """Reorders Llama half-split RoPE rows [0..H/2-1, H/2..H-1] into interleaved pairs [0, H/2, 1, H/2+1, ...]."""
    if num_heads <= 0 or head_dim <= 2 or head_dim % 2 != 0 or num_heads * head_dim != rows:
        return vals
    out = [0.0] * (rows * cols)
    half = head_dim // 2
    for h in range(num_heads):
        base = h * head_dim
        for k in range(half):
            src_e = (base + k) * cols
            src_o = (base + half + k) * cols
            dst_e = (base + 2 * k) * cols
            dst_o = (base + 2 * k + 1) * cols
            out[dst_e : dst_e + cols] = vals[src_e : src_e + cols]
            out[dst_o : dst_o + cols] = vals[src_o : src_o + cols]
    return out


def pad32(n: int) -> int:
    return ((n + BLOCK_SIZE - 1) // BLOCK_SIZE) * BLOCK_SIZE


def pad_matrix_rows_cols(vals: List[float], rows: int, cols: int, target_rows: int, target_cols: int) -> List[float]:
    if rows == target_rows and cols == target_cols:
        return vals
    out = [0.0] * (target_rows * target_cols)
    copy_r = min(rows, target_rows)
    copy_c = min(cols, target_cols)
    for r in range(copy_r):
        src_off = r * cols
        dst_off = r * target_cols
        out[dst_off : dst_off + copy_c] = vals[src_off : src_off + copy_c]
    return out


def pad_vec(vals: List[float], target_dim: int, fill: float = 0.0) -> List[float]:
    if len(vals) >= target_dim:
        return vals[:target_dim]
    return vals + [fill] * (target_dim - len(vals))


def expand_gqa_rows(
    vals: List[float], kv_rows: int, cols: int, q_rows: int, num_kv_heads: int = 0, head_dim: int = 0
) -> List[float]:
    """Expands Grouped-Query Attention (GQA) K/V projection rows by contiguous KV head blocks."""
    if kv_rows == q_rows:
        return vals
    if q_rows % kv_rows != 0:
        raise ValueError(f"GQA q_rows {q_rows} not divisible by kv_rows {kv_rows}")
    if num_kv_heads <= 0 or head_dim <= 0 or num_kv_heads * head_dim != kv_rows:
        num_kv_heads = kv_rows
        head_dim = 1
    rep = q_rows // kv_rows
    head_elems = head_dim * cols
    out: List[float] = []
    for h in range(num_kv_heads):
        blk = vals[h * head_elems : (h + 1) * head_elems]
        for _ in range(rep):
            out.extend(blk)
    return out


def compile_hf_llama_safetensors_to_noe(
    sf_path: str, name: str, kv_cap: int = 32, max_seq: int = 64, vocab_limit: int = 0
) -> Tuple[bytes, str, str]:
    """
    Compiles multi-layer HuggingFace LlamaForCausalLM / Qwen2ForCausalLM Safetensors
    checkpoints (supporting arbitrary layer counts model.layers.0..L-1, multi-head GQA
    expansion, Llama RoPE permutation, and automatic 32-lane block padding) into a
    pure-integer SPEC-002 Causal Transformer .noe binary!
    """
    st = read_safetensors(sf_path)
    cfg = {}
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(sf_path)), "config.json")
    if os.path.exists(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as cf:
            cfg = json.load(cf)

    emb_shape, emb_vals = st["model.embed_tokens.weight"]
    raw_V, raw_D = emb_shape[0], emb_shape[1]
    V = raw_V if (vocab_limit <= 0 or vocab_limit >= raw_V) else vocab_limit
    D = pad32(raw_D)

    num_heads = int(cfg.get("num_attention_heads", 1))
    if num_heads <= 0 or num_heads > 255 or raw_D % num_heads != 0 or D % num_heads != 0:
        num_heads = 1
    num_kv_heads = int(cfg.get("num_key_value_heads", num_heads))
    if num_kv_heads <= 0 or num_heads % num_kv_heads != 0:
        num_kv_heads = num_heads
    head_dim = raw_D // num_heads
    rope_theta = float(cfg.get("rope_theta", 10000.0))

    # Auto-detect number of Transformer layers (model.layers.0 .. L-1)
    num_layers = 0
    while f"model.layers.{num_layers}.input_layernorm.weight" in st:
        num_layers += 1
    if num_layers == 0:
        raise ValueError("no model.layers.0 found in safetensors checkpoint")

    gate0_shape, _ = st["model.layers.0.mlp.gate_proj.weight"]
    raw_I = gate0_shape[0]
    I_dim = pad32(raw_I)

    tensors: List[Tuple[int, int, List[int], int]] = []
    def add_tensor(t: Tuple[int, int, List[int], int]) -> int:
        idx = len(tensors)
        tensors.append(t)
        return idx

    emb_padded = pad_matrix_rows_cols(emb_vals[: V * raw_D], V, raw_D, V, D)
    w_embed = add_tensor((V, D, [sdk.quantize_q16(v) for v in emb_padded], sdk.TENSOR_FORMAT_DENSE_Q16))
    w_rope = add_tensor(build_rope_table_q16(max_seq, D, theta=rope_theta, num_heads=num_heads, head_dim=head_dim))

    # Fixed working registers:
    #  r0: x (D), r1: norm (D), r2: Q (D), r3: K (D), r4: V (D),
    #  r5: attn/o scratch (D), r6: mlp_gate (I_dim), r7: mlp_up (I_dim), r8: logits (V)
    # Per-layer persistent KV rings start at r9:
    #  layer l -> k_ring = 9 + 2*l, v_ring = 10 + 2*l
    reg_dims = [D, D, D, D, D, D, I_dim, I_dim, V]
    state_regs: List[int] = []
    for l in range(num_layers):
        k_reg = len(reg_dims)
        reg_dims.append(kv_cap * D)
        v_reg = len(reg_dims)
        reg_dims.append(kv_cap * D)
        state_regs.extend([k_reg, v_reg])

    inv_sqrt_d = sdk.quantize_q16(1.0 / math.sqrt(float(head_dim)))
    attn_shift = num_heads if num_heads > 1 else 0
    insts: List[Tuple[int, int, int, int, int, int, int, int]] = [
        (sdk.OP_EMBED_LOOKUP, 0, 0, 0, w_embed, 0, 0, 0),
    ]

    for l in range(num_layers):
        pfx = f"model.layers.{l}"
        k_ring_reg = 9 + 2 * l
        v_ring_reg = 10 + 2 * l

        in_norm = pad_vec(st[f"{pfx}.input_layernorm.weight"][1], D, fill=1.0)
        w_in_norm = add_tensor((1, D, [sdk.quantize_q16(v) for v in in_norm], sdk.TENSOR_FORMAT_DENSE_Q16))

        q_sh, q_v = st[f"{pfx}.self_attn.q_proj.weight"]
        k_sh, k_v = st[f"{pfx}.self_attn.k_proj.weight"]
        v_sh, v_v = st[f"{pfx}.self_attn.v_proj.weight"]
        o_sh, o_v = st[f"{pfx}.self_attn.o_proj.weight"]

        k_exp = expand_gqa_rows(k_v, k_sh[0], k_sh[1], q_sh[0], num_kv_heads=num_kv_heads, head_dim=head_dim)
        v_exp = expand_gqa_rows(v_v, v_sh[0], v_sh[1], q_sh[0], num_kv_heads=num_kv_heads, head_dim=head_dim)
        q_perm = permute_llama_half_split_rope_rows(q_v, q_sh[0], q_sh[1], num_heads, head_dim)
        k_perm = permute_llama_half_split_rope_rows(k_exp, q_sh[0], k_sh[1], num_heads, head_dim)

        w_q = add_tensor(quantize_matrix_q8_b32(D, D, pad_matrix_rows_cols(q_perm, q_sh[0], q_sh[1], D, D)))
        w_k = add_tensor(quantize_matrix_q8_b32(D, D, pad_matrix_rows_cols(k_perm, q_sh[0], k_sh[1], D, D)))
        w_v = add_tensor(quantize_matrix_q8_b32(D, D, pad_matrix_rows_cols(v_exp, q_sh[0], v_sh[1], D, D)))
        w_o = add_tensor(quantize_matrix_q8_b32(D, D, pad_matrix_rows_cols(o_v, o_sh[0], o_sh[1], D, D)))

        post_norm = pad_vec(st[f"{pfx}.post_attention_layernorm.weight"][1], D, fill=1.0)
        w_post_norm = add_tensor((1, D, [sdk.quantize_q16(v) for v in post_norm], sdk.TENSOR_FORMAT_DENSE_Q16))

        g_sh, g_v = st[f"{pfx}.mlp.gate_proj.weight"]
        u_sh, u_v = st[f"{pfx}.mlp.up_proj.weight"]
        d_sh, d_v = st[f"{pfx}.mlp.down_proj.weight"]
        w_gate = add_tensor(quantize_matrix_q8_b32(I_dim, D, pad_matrix_rows_cols(g_v, g_sh[0], g_sh[1], I_dim, D)))
        w_up = add_tensor(quantize_matrix_q8_b32(I_dim, D, pad_matrix_rows_cols(u_v, u_sh[0], u_sh[1], I_dim, D)))
        w_down = add_tensor(quantize_matrix_q8_b32(D, I_dim, pad_matrix_rows_cols(d_v, d_sh[0], d_sh[1], D, I_dim)))

        insts.extend([
            (OP_RMS_NORM_Q16,    1, 0, 0, w_in_norm, 1, 0, 0),
            (OP_QMATVEC_Q8,      2, 1, 0, w_q, 0, 0, 0),
            (OP_ROPE_Q16,        2, 2, 0, w_rope, 0, 0, 0),
            (OP_QMATVEC_Q8,      3, 1, 0, w_k, 0, 0, 0),
            (OP_ROPE_Q16,        3, 3, 0, w_rope, 0, 0, 0),
            (OP_RING_WRITE,      k_ring_reg, 3, 0, 0, 0, 0, 0),
            (OP_QMATVEC_Q8,      4, 1, 0, w_v, 0, 0, 0),
            (OP_RING_WRITE,      v_ring_reg, 4, 0, 0, 0, 0, 0),
            (OP_CAUSAL_ATTN_Q16, 5, 2, k_ring_reg, 0, v_ring_reg, inv_sqrt_d, attn_shift),
            (OP_QMATVEC_Q8,      5, 5, 0, w_o, 0, 0, 0),
            (sdk.OP_VEC_ADD,     0, 0, 5, 0, 0, 0, 0),
            (OP_RMS_NORM_Q16,    1, 0, 0, w_post_norm, 1, 0, 0),
            (OP_QMATVEC_Q8,      6, 1, 0, w_gate, 0, 0, 0),
            (OP_SILU_LUT,        6, 0, 0, 0, 0, 0, 0),
            (OP_QMATVEC_Q8,      7, 1, 0, w_up, 0, 0, 0),
            (sdk.OP_VEC_MUL,     6, 6, 7, 0, 0, 0, 0),
            (OP_QMATVEC_Q8,      5, 6, 0, w_down, 0, 0, 0),
            (sdk.OP_VEC_ADD,     0, 0, 5, 0, 0, 0, 0),
        ])

    final_norm = pad_vec(st["model.norm.weight"][1], D, fill=1.0)
    w_final_norm = add_tensor((1, D, [sdk.quantize_q16(v) for v in final_norm], sdk.TENSOR_FORMAT_DENSE_Q16))

    if "lm_head.weight" in st:
        h_sh, h_v = st["lm_head.weight"]
        head_padded = pad_matrix_rows_cols(h_v[: V * h_sh[1]], V, h_sh[1], V, D)
    else:
        # Tied embeddings (e.g. SmolLM / Qwen tied lm_head)
        head_padded = emb_padded
    w_head_q4 = add_tensor(quantize_matrix_q4_b32(V, D, head_padded))

    insts.extend([
        (OP_RMS_NORM_Q16, 1, 0, 0, w_final_norm, 1, 0, 0),
        (OP_QMATVEC_Q4,   8, 1, 0, w_head_q4, 0, 0, 0),
    ])

    prog = sdk.encode_program(
        vocab_size=V,
        reg_dims=reg_dims,
        state_regs=state_regs,
        output_reg=8,
        instructions=insts,
    )
    return sdk.encode_brain_noe(name, prog, tensors)


def build_demo_llama_safetensors(sf_path: str, vocab: int = 256, dim: int = 32, inter: int = 64):
    """Generates a valid HuggingFace LlamaForCausalLM / Qwen2ForCausalLM .safetensors file."""
    gen_mat = lambda r, c, s: [math.sin((i * 11 + j * 17 + s) * 0.13) * 0.45 for i in range(r) for j in range(c)]
    write_safetensors(sf_path, {
        "model.embed_tokens.weight": ([vocab, dim], gen_mat(vocab, dim, 1)),
        "model.layers.0.input_layernorm.weight": ([dim], [1.0] * dim),
        "model.layers.0.self_attn.q_proj.weight": ([dim, dim], gen_mat(dim, dim, 2)),
        "model.layers.0.self_attn.k_proj.weight": ([dim, dim], gen_mat(dim, dim, 3)),
        "model.layers.0.self_attn.v_proj.weight": ([dim, dim], gen_mat(dim, dim, 4)),
        "model.layers.0.self_attn.o_proj.weight": ([dim, dim], gen_mat(dim, dim, 5)),
        "model.layers.0.post_attention_layernorm.weight": ([dim], [1.0] * dim),
        "model.layers.0.mlp.gate_proj.weight": ([inter, dim], gen_mat(inter, dim, 6)),
        "model.layers.0.mlp.up_proj.weight": ([inter, dim], gen_mat(inter, dim, 7)),
        "model.layers.0.mlp.down_proj.weight": ([dim, inter], gen_mat(dim, inter, 8)),
        "model.norm.weight": ([dim], [1.0] * dim),
        "lm_head.weight": ([vocab, dim], gen_mat(vocab, dim, 9)),
    })


def detect_source_license(sf_path: str) -> str:
    """
    Detects upstream license from Safetensors __metadata__, sibling README.md
    YAML frontmatter, or sibling config.json. Never defaults to MIT.
    """
    try:
        with open(sf_path, "rb") as f:
            header_len, = struct.unpack("<Q", f.read(8))
            header = json.loads(f.read(header_len).decode("utf-8"))
        meta = header.get("__metadata__") or {}
        if isinstance(meta, dict):
            lic = (meta.get("license") or "").strip()
            if lic:
                return lic
    except (OSError, struct.error, json.JSONDecodeError, UnicodeDecodeError):
        pass

    src_dir = os.path.dirname(os.path.abspath(sf_path))
    readme = os.path.join(src_dir, "README.md")
    if os.path.isfile(readme):
        try:
            with open(readme, "r", encoding="utf-8", errors="ignore") as f:
                head = f.read(4096)
            if head.startswith("---"):
                end = head.find("\n---", 3)
                if end != -1:
                    m = re.search(r"^\s*license\s*:\s*([^\s#]+)", head[3:end], flags=re.MULTILINE)
                    if m:
                        val = m.group(1).strip().strip("\"'")
                        if val:
                            return val
        except OSError:
            pass
    cfg = os.path.join(src_dir, "config.json")
    if os.path.isfile(cfg):
        try:
            with open(cfg, "r", encoding="utf-8") as f:
                data = json.load(f)
            lic = data.get("license")
            if isinstance(lic, str) and lic.strip():
                return lic.strip()
        except (OSError, json.JSONDecodeError):
            pass
    return "unknown"


def write_license_sidecar(out_noe: str, brain_name: str, arch_hash: str, weight_root: str, license_id: str, source: str) -> str:
    meta_path = out_noe + ".meta.json"
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "brain_name": brain_name,
                "source": source,
                "license": license_id or "unknown",
                "arch_hash": arch_hash,
                "weight_root_v2": weight_root,
            },
            f,
            indent=2,
        )
        f.write("\n")
    return meta_path


def main():
    ap = argparse.ArgumentParser(description="HuggingFace Safetensors -> SPEC-002 .noe Compiler")
    ap.add_argument("--safetensors", help="Input HuggingFace .safetensors file")
    ap.add_argument("--out", help="Output .noe brain file")
    ap.add_argument("--arch", choices=["ssm", "llama"], default="llama", help="Target SPEC-002 graph lowering (llama or ssm)")
    ap.add_argument("--name", default="HF-Llama-SPEC002-Q8Q4", help="Brain name inside .noe")
    ap.add_argument("--license", default="", help="Optional SPDX license override (auto-detected from source README.md/config.json/safetensors metadata; defaults to 'unknown')")
    ap.add_argument("--vocab-limit", type=int, default=0, help="Optional vocab truncation (e.g. 256 for byte-level TierDesktop)")
    ap.add_argument("--demo-export", help="Synthesize a valid .safetensors, compile to SPEC-002 .noe, and write to path")
    args = ap.parse_args()

    if args.demo_export:
        tmp_sf = args.demo_export + ".safetensors"
        if args.arch == "llama":
            build_demo_llama_safetensors(tmp_sf, vocab=256, dim=32, inter=64)
            noe, arch_h, w_root = compile_hf_llama_safetensors_to_noe(tmp_sf, args.name, vocab_limit=args.vocab_limit)
        else:
            build_demo_safetensors(tmp_sf, vocab=256, dim=32)
            noe, arch_h, w_root = compile_hf_safetensors_to_noe(tmp_sf, args.name)
        with open(args.demo_export, "wb") as f:
            f.write(noe)
        sf_size = os.path.getsize(tmp_sf)
        os.remove(tmp_sf)
        lic = args.license.strip() or "unknown"
        meta_path = write_license_sidecar(args.demo_export, args.name, arch_h, w_root, lic, "synthetic-demo")
        print(f"Compiled HuggingFace {args.arch.upper()} Safetensors ({sf_size/1024:.1f} KiB F32) -> SPEC-002 .noe ({len(noe)/1024:.1f} KiB Q8/Q4)")
        print(f"  Name      : {args.name}")
        print(f"  License   : {lic} (sidecar: {meta_path})")
        print(f"  ArchHash  : {arch_h}")
        print(f"  WeightRoot: {w_root}")
        print(f"  Output    : {args.demo_export}")
        return

    if not args.safetensors or not args.out:
        ap.error("Provide either --demo-export <out.noe> or both --safetensors and --out")

    lic = args.license.strip() or detect_source_license(args.safetensors)
    if args.arch == "llama":
        noe, arch_h, w_root = compile_hf_llama_safetensors_to_noe(args.safetensors, args.name, vocab_limit=args.vocab_limit)
    else:
        noe, arch_h, w_root = compile_hf_safetensors_to_noe(args.safetensors, args.name)
    with open(args.out, "wb") as f:
        f.write(noe)
    meta_path = write_license_sidecar(args.out, args.name, arch_h, w_root, lic, os.path.basename(args.safetensors))
    print(f"Compiled {args.safetensors} ({args.arch}) -> {args.out} ({len(noe)/1024:.1f} KiB)")
    print(f"  License   : {lic} (sidecar: {meta_path})")
    print(f"  ArchHash  : {arch_h}")
    print(f"  WeightRoot: {w_root}")


if __name__ == "__main__":
    main()
