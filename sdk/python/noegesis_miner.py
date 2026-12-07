#!/usr/bin/env python3
"""
Noegesis External Miner SDK (Zero-Dependency Python 3)

Demonstrates how ANY external researcher, PyTorch/JAX/CUDA GPU cluster, or AI
Agent connects to a live Noegesis node:
  1. Downloads the current global open-source baseline brain (M_{t-1}.noe)
  2. Trains a stronger architecture off-chain (using any Python/PyTorch code)
  3. Compiles & quantizes it into a canonical SPEC-001 Q16.16 .noe binary
  4. Anchors a blind SHA-256 commitment BEFORE H_commit (POST /api/miner/commit)
  5. Waits for H_exam (post-cutoff unseen reality exam seeded by blockhash)
  6. Uploads the compiled .noe binary at Reveal (POST /api/miner/reveal)
  7. Beats the global baseline, mints NOE, and becomes the new public brain!

Usage:
  python3 sdk/python/noegesis_miner.py --node http://127.0.0.1:8090 --train WHITEPAPER.md --arch bigram
"""

import argparse
import base64
import hashlib
import json
import math
import os
import secrets
import struct
import urllib.request
from typing import List, Tuple

SCALE = 65536
MIN_I32 = -(1 << 31)
MAX_I32 = (1 << 31) - 1

OP_EMBED_LOOKUP = 0x01
OP_MATVEC = 0x02
OP_ADD_BIAS = 0x03
OP_VEC_ADD = 0x04
OP_VEC_MUL = 0x05
OP_RELU = 0x06
OP_CLAMP = 0x07
OP_SCALE_SHIFT = 0x08
OP_COPY = 0x09


def domain_hash(domain: str, *parts: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(domain.encode("utf-8"))
    h.update(b"\x00")
    for p in parts:
        h.update(p)
    return h.digest()


def quantize_q16(x: float) -> int:
    v = int(round(x * SCALE))
    if v > MAX_I32:
        return MAX_I32
    if v < MIN_I32:
        return MIN_I32
    return v


def compute_merkle_root(leaves: List[bytes]) -> bytes:
    if not leaves:
        return domain_hash("noegesis/v0/merkle-empty")
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(domain_hash("noegesis/v0/merkle-node", left, right))
        level = nxt
    return level[0]


def encode_program(
    vocab_size: int,
    reg_dims: List[int],
    state_regs: List[int],
    output_reg: int,
    instructions: List[Tuple[int, int, int, int, int, int, int, int]],
) -> bytes:
    """Canonical SPEC-001 bytecode encoding matching evalvm.Program.Encode()."""
    out = bytearray()
    out += struct.pack(">II", vocab_size, len(reg_dims))
    for d in reg_dims:
        out += struct.pack(">I", d)
    out += struct.pack(">I", len(state_regs))
    for r in state_regs:
        out += struct.pack(">H", r)
    out += struct.pack(">HI", output_reg, len(instructions))
    for op, dst, src_a, src_b, w_id, min_q, max_q, shift in instructions:
        out += struct.pack(">BHHHH", op, dst, src_a, src_b, w_id)
        out += struct.pack("<ii", min_q, max_q)
        out += struct.pack(">B", shift)
    return bytes(out)


def encode_brain_noe(
    name: str,
    prog_bytes: bytes,
    tensors: List[Tuple[int, int, List[int]]],
) -> Tuple[bytes, str, str]:
    """
    Encodes a SPEC-001 Brain into canonical .noe binary format and returns
    (noe_bytes, arch_hash_hex, weight_root_hex) matching Go evalvm bit-for-bit.
    """
    arch_hash = domain_hash("noegesis/v0/arch", prog_bytes)

    leaves = []
    for idx, (rows, cols, values) in enumerate(tensors):
        buf = bytearray(struct.pack(">III", idx, rows, cols))
        buf += struct.pack(f"<{len(values)}i", *values)
        leaves.append(domain_hash("noegesis/v0/weight", bytes(buf)))
    weight_root = compute_merkle_root(leaves)

    # Canonical .noe file format matching miner.EncodeBrain()
    noe = bytearray()
    noe += b"NOEBRAIN"
    noe += struct.pack(">I", 1)  # format version 1
    name_b = name.encode("utf-8")
    noe += struct.pack(">I", len(name_b))
    noe += name_b
    noe += struct.pack(">I", len(prog_bytes))
    noe += prog_bytes
    noe += struct.pack(">I", len(tensors))
    for rows, cols, values in tensors:
        noe += struct.pack(">III", rows, cols, len(values))
        noe += struct.pack(f"<{len(values)}i", *values)

    return bytes(noe), arch_hash.hex(), weight_root.hex()


def decode_brain_noe(data: bytes):
    """Decodes a canonical .noe binary into (name, prog_bytes, tensors)."""
    off = 0
    if data[off:off + 8] != b"NOEBRAIN":
        raise ValueError("invalid .noe magic header")
    off += 8
    ver, = struct.unpack_from(">I", data, off)
    off += 4
    if ver != 1:
        raise ValueError(f"unsupported .noe version {ver}")
    name_len, = struct.unpack_from(">I", data, off)
    off += 4
    name = data[off:off + name_len].decode("utf-8")
    off += name_len
    prog_len, = struct.unpack_from(">I", data, off)
    off += 4
    prog_bytes = data[off:off + prog_len]
    off += prog_len
    num_tensors, = struct.unpack_from(">I", data, off)
    off += 4
    tensors = []
    for _ in range(num_tensors):
        rows, cols, val_len = struct.unpack_from(">III", data, off)
        off += 12
        vals = list(struct.unpack_from(f"<{val_len}i", data, off))
        off += val_len * 4
        tensors.append((rows, cols, vals))
    return name, prog_bytes, tensors


def train_python_kn_bigram(train_bytes: bytes, discount: float = 0.75) -> Tuple[bytes, List[Tuple[int, int, List[int]]]]:
    """
    Trains an interpolated Kneser-Ney style byte-level bigram language model in
    pure Python (replace this function with your PyTorch / JAX / CUDA trainer!)
    and quantizes it into a SPEC-001 Q16.16 Brain (258 KiB, 512 gas/byte).
    """
    V = 256
    uni = [0.5] * V
    uni_tot = V * 0.5
    for b in train_bytes:
        uni[b] += 1.0
        uni_tot += 1.0
    uni_p = [c / uni_tot for c in uni]

    bi = [[0] * V for _ in range(V)]
    row_sum = [0] * V
    unique_cont = [0] * V
    for i in range(len(train_bytes) - 1):
        a = train_bytes[i]
        b = train_bytes[i + 1]
        if bi[a][b] == 0:
            unique_cont[a] += 1
        bi[a][b] += 1
        row_sum[a] += 1

    table: List[int] = []
    for a in range(V):
        tot = row_sum[a]
        if tot == 0:
            for b in range(V):
                table.append(quantize_q16(math.log(uni_p[b])))
        else:
            lam = (discount * unique_cont[a]) / tot
            for b in range(V):
                p = max(bi[a][b] - discount, 0.0) / tot + lam * uni_p[b]
                table.append(quantize_q16(math.log(max(p, 1e-9))))

    prog = encode_program(
        vocab_size=256,
        reg_dims=[256],
        state_regs=[],
        output_reg=0,
        instructions=[
            (OP_EMBED_LOOKUP, 0, 0, 0, 0, 0, 0, 0),
            (OP_ADD_BIAS, 0, 0, 0, 1, 0, 0, 0),
        ],
    )
    tensors = [
        (256, 256, table),
        (1, 256, [0] * 256),
    ]
    return prog, tensors


def http_json(method: str, url: str, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    ap = argparse.ArgumentParser(description="Noegesis External Python Miner SDK")
    ap.add_argument("--node", default="http://127.0.0.1:8090", help="Noegesis node HTTP URL")
    ap.add_argument("--miner", default="PyTorchMiner", help="Miner account name")
    ap.add_argument("--train", default="WHITEPAPER.md", help="Local off-chain training corpus file")
    ap.add_argument("--name", default="PythonSDK-KneserNey-Bigram", help="Submitted brain name")
    ap.add_argument("--auto-advance", action="store_true", help="Advance local devnet blocks automatically")
    args = ap.parse_args()

    base = args.node.rstrip("/")

    # 1. Inspect live network & download current global open-source baseline .noe
    status = http_json("GET", f"{base}/api/status")
    print(f"[1/6] Connected to {base} | Epoch {status['epoch']} | Active Baseline: {status['baseline_name']} ({status['baseline_bits_per_byte']:.3f} bpb)")

    with urllib.request.urlopen(f"{base}/api/brain/download", timeout=15) as resp:
        incumbent_noe = resp.read()
    print(f"[2/6] Downloaded current open-source baseline weights ({len(incumbent_noe)} bytes .noe)")

    # 2. Train off-chain in Python (any PyTorch/JAX/CUDA code plugs in right here!)
    with open(args.train, "rb") as f:
        corpus = f.read()
    prog, tensors = train_python_kn_bigram(corpus)
    noe_bytes, arch_hash, weight_root = encode_brain_noe(args.name, prog, tensors)
    print(f"[3/6] Trained & quantized {args.name} ({len(noe_bytes)/1024:.1f} KiB .noe) | ArchHash={arch_hash[:16]}... WeightRoot={weight_root[:16]}...")

    # Ensure we are in Commit window if --auto-advance
    if args.auto_advance and status["height"] >= status["h_commit"]:
        rem = status["h_final"] - status["height"]
        if rem > 0:
            http_json("POST", f"{base}/api/block/produce", {"count": rem})
            status = http_json("GET", f"{base}/api/status")

    # 3. Anchor blind commitment BEFORE H_commit (zero weights exposed!)
    nonce_hex = secrets.token_bytes(32).hex()
    c_res = http_json("POST", f"{base}/api/miner/commit", {
        "miner": args.miner,
        "arch_hash": arch_hash,
        "weight_root": weight_root,
        "nonce_hex": nonce_hex,
    })
    print(f"[4/6] Blind commitment anchored in Epoch {status['epoch']} (tx={c_res['tx_id'][:16]}...)")

    if args.auto_advance:
        to_exam = status["h_exam"] - status["height"]
        if to_exam > 0:
            http_json("POST", f"{base}/api/block/produce", {"count": to_exam})

    # 4. Verify post-cutoff exam exists after H_exam
    exam = http_json("GET", f"{base}/api/exam/current")
    if not exam.get("available"):
        print("Waiting for H_exam (re-run with --auto-advance on local devnet).")
        return
    print(f"[5/6] Post-cutoff unseen exam live! FullHash={exam['full_hash'][:16]}...")

    # 5. Upload compiled .noe binary to Reveal window
    r_res = http_json("POST", f"{base}/api/miner/reveal", {
        "miner": args.miner,
        "brain_base64": base64.b64encode(noe_bytes).decode("ascii"),
        "nonce_hex": nonce_hex,
    })
    print(f"[6/6] Revealed .noe binary! Verified SPEC-001 Loss_int64={r_res['full_loss_int64']} ({r_res['bits_per_byte']:.3f} bpb)")

    if args.auto_advance:
        st2 = http_json("GET", f"{base}/api/status")
        to_final = st2["h_final"] - st2["height"]
        if to_final > 0:
            http_json("POST", f"{base}/api/block/produce", {"count": to_final})
        st_final = http_json("GET", f"{base}/api/status")
        print(f"DONE -> Active Global Brain is now Gen #{st_final['generation']}: {st_final['baseline_name']} ({st_final['baseline_bits_per_byte']:.3f} bpb) | Total Minted: {st_final['total_minted_noe']:.2f} NOE")


if __name__ == "__main__":
    main()
