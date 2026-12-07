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
import struct
import sys
from typing import Dict, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import noegesis_miner as sdk

OP_QMATVEC_Q8 = 0x10
OP_QMATVEC_Q4 = 0x11
OP_RMS_NORM_Q16 = 0x12
OP_SSM_SCAN_STEP = 0x18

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
    matching evalvm.PackQ8Matrix bit-for-bit (9 int32 words per 32-weight block).
    """
    if cols % BLOCK_SIZE != 0:
        raise ValueError(f"Q8_B32 inner dim {cols} must be a multiple of 32")
    blocks_per_row = cols // BLOCK_SIZE
    packed: List[int] = []
    for r in range(rows):
        row_off = r * cols
        for b in range(blocks_per_row):
            seg = vals[row_off + b * BLOCK_SIZE : row_off + (b + 1) * BLOCK_SIZE]
            amax = max((abs(v) for v in seg), default=0.0)
            if amax == 0.0:
                packed.extend([0] * 9)
                continue
            scale_q16 = max(1, sdk.quantize_q16(amax))
            packed.append(scale_q16)
            qs = [max(-127, min(127, int(round((v / amax) * 127.0)))) for v in seg]
            for w in range(8):
                b0 = qs[4 * w] & 0xFF
                b1 = qs[4 * w + 1] & 0xFF
                b2 = qs[4 * w + 2] & 0xFF
                b3 = qs[4 * w + 3] & 0xFF
                u = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
                packed.append(struct.unpack("<i", struct.pack("<I", u))[0])
    return rows, blocks_per_row * 9, packed


def quantize_matrix_q4_b32(rows: int, cols: int, vals: List[float]) -> Tuple[int, int, List[int]]:
    """
    Packs a (rows x cols) float matrix into SPEC-002 Q4_B32 WeightTensor words
    matching evalvm.PackQ4Matrix bit-for-bit (5 int32 words per 32-weight block).
    """
    if cols % BLOCK_SIZE != 0:
        raise ValueError(f"Q4_B32 inner dim {cols} must be a multiple of 32")
    blocks_per_row = cols // BLOCK_SIZE
    packed: List[int] = []
    for r in range(rows):
        row_off = r * cols
        for b in range(blocks_per_row):
            seg = vals[row_off + b * BLOCK_SIZE : row_off + (b + 1) * BLOCK_SIZE]
            amax = max((abs(v) for v in seg), default=0.0)
            if amax == 0.0:
                packed.extend([0] * 5)
                continue
            scale_q16 = max(1, sdk.quantize_q16(amax))
            packed.append(scale_q16)
            qs = [max(-8, min(7, int(round((v / amax) * 7.0)))) for v in seg]
            nibs = [(qs[2 * i] & 0x0F) | ((qs[2 * i + 1] & 0x0F) << 4) for i in range(16)]
            for w in range(4):
                u = nibs[4 * w] | (nibs[4 * w + 1] << 8) | (nibs[4 * w + 2] << 16) | (nibs[4 * w + 3] << 24)
                packed.append(struct.unpack("<i", struct.pack("<I", u))[0])
    return rows, blocks_per_row * 5, packed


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

    t_embed = (V, D, [sdk.quantize_q16(v) for v in emb_vals])
    t_norm = (1, D, [sdk.quantize_q16(v) for v in norm_vals])
    t_gate_q8 = quantize_matrix_q8_b32(D, D, gate_vals)
    t_decay = (1, D, [sdk.quantize_q16(v) for v in decay_vals])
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


def main():
    ap = argparse.ArgumentParser(description="HuggingFace Safetensors -> SPEC-002 .noe Compiler")
    ap.add_argument("--safetensors", help="Input HuggingFace .safetensors file")
    ap.add_argument("--out", help="Output .noe brain file")
    ap.add_argument("--name", default="HF-Imported-SPEC002-SSM", help="Brain name inside .noe")
    ap.add_argument("--demo-export", help="Synthesize a valid .safetensors, compile to SPEC-002 .noe, and write to path")
    args = ap.parse_args()

    if args.demo_export:
        tmp_sf = args.demo_export + ".safetensors"
        build_demo_safetensors(tmp_sf, vocab=256, dim=32)
        noe, arch_h, w_root = compile_hf_safetensors_to_noe(tmp_sf, args.name)
        with open(args.demo_export, "wb") as f:
            f.write(noe)
        sf_size = os.path.getsize(tmp_sf)
        os.remove(tmp_sf)
        print(f"Compiled HuggingFace Safetensors ({sf_size/1024:.1f} KiB F32) -> SPEC-002 .noe ({len(noe)/1024:.1f} KiB Q8/Q4)")
        print(f"  Name      : {args.name}")
        print(f"  ArchHash  : {arch_h}")
        print(f"  WeightRoot: {w_root}")
        print(f"  Output    : {args.demo_export}")
        return

    if not args.safetensors or not args.out:
        ap.error("Provide either --demo-export <out.noe> or both --safetensors and --out")

    noe, arch_h, w_root = compile_hf_safetensors_to_noe(args.safetensors, args.name)
    with open(args.out, "wb") as f:
        f.write(noe)
    print(f"Compiled {args.safetensors} -> {args.out} ({len(noe)/1024:.1f} KiB)")
    print(f"  ArchHash  : {arch_h}")
    print(f"  WeightRoot: {w_root}")


if __name__ == "__main__":
    main()
