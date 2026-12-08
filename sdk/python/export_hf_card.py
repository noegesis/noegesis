#!/usr/bin/env python3
"""
Noegesis -> HuggingFace Champion Model Repo Exporter (Zero-Dependency Python 3)

Packages any winning Noegesis .noe open-source brain (from local file or a live
node URL) into a ready-to-upload HuggingFace Model Hub repository containing:
  - model.noe          : Canonical pure-integer SPEC-001/002 deterministic brain
  - model.safetensors  : Standard HuggingFace Safetensors (I32 Q16.16 weights)
                         for native Hub tensor inspection without external deps
  - noegesis_proof.json: Cryptographic ArchHash, WeightRoot & SHA-256 provenance
  - README.md          : HuggingFace Model Card (YAML metadata + verification +
                         "Beat This Model to Mint NOE" miner recruitment CTA)

Usage:
  python3 sdk/python/export_hf_card.py --brain site/brains/gen3.noe --out ./hf-bundle --gen 3 --bpb 4.497 --minted 1590.59
  python3 sdk/python/export_hf_card.py --node http://127.0.0.1:8090 --out ./hf-bundle
"""

import argparse
import hashlib
import json
import os
import struct
import sys
import urllib.request
from typing import Dict, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import noegesis_miner as sdk


def compute_merkle_root(leaves: List[bytes]) -> bytes:
    if not leaves:
        return sdk.domain_hash("noegesis/v0/merkle-empty")
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(sdk.domain_hash("noegesis/v0/merkle-node", left, right))
        level = nxt
    return level[0]


def compute_brain_hashes(prog_bytes: bytes, tensors: List[Tuple[int, int, List[int]]]) -> Tuple[str, str]:
    arch_hash = sdk.domain_hash("noegesis/v0/arch", prog_bytes).hex()
    leaves = []
    for idx, (rows, cols, vals) in enumerate(tensors):
        header = struct.pack(">III", idx, rows, cols)
        payload = struct.pack(f"<{len(vals)}i", *vals)
        leaves.append(sdk.domain_hash("noegesis/v0/weight", header + payload))
    weight_root = compute_merkle_root(leaves).hex()
    return arch_hash, weight_root


def write_safetensors_i32(
    path: str,
    tensors: List[Tuple[int, int, List[int]]],
    metadata: Dict[str, str],
) -> int:
    """Writes a standard HuggingFace .safetensors binary file (dtype=I32) with zero deps."""
    header: Dict[str, object] = {"__metadata__": metadata}
    blobs = []
    offset = 0
    for idx, (rows, cols, vals) in enumerate(tensors):
        raw = struct.pack(f"<{len(vals)}i", *vals)
        end = offset + len(raw)
        header[f"tensor_{idx}"] = {
            "dtype": "I32",
            "shape": [rows, cols],
            "data_offsets": [offset, end],
        }
        blobs.append(raw)
        offset = end

    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    # Pad header to 8-byte alignment per Safetensors best practice
    pad = (8 - (len(header_bytes) % 8)) % 8
    header_bytes += b" " * pad

    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(header_bytes)))
        f.write(header_bytes)
        for b in blobs:
            f.write(b)
    return 8 + len(header_bytes) + offset


def build_model_card(
    name: str,
    tier: str,
    generation: int,
    bpb: float,
    minted_noe: float,
    arch_hash: str,
    weight_root: str,
    file_sha256: str,
    noe_bytes_len: int,
    num_tensors: int,
    total_params: int,
) -> str:
    ratio = 8.0 / max(bpb, 0.01)
    return f"""---
license: mit
language:
  - en
  - zh
  - code
tags:
  - noegesis
  - proof-of-intelligence
  - pure-integer
  - deterministic-vm
  - open-source-ratchet
  - post-quantum
  - state-space-model
library_name: noegesis
---

# {name} — Noegesis Frontier Champion (`Gen #{generation}` · `{tier}`)

> **Cryptographically Verified Open-Source Superintelligence Mainline**  
> Live Observatory: https://noegesis.com/explorer.html · Run In-Browser (0 installs): https://noegesis.com/#playground · Protocol Repo: https://github.com/noegesis/noegesis

This repository mirrors a winning **Noegesis (`NOE`)** open-source brain. Every parameter is verified bit-identically under the pure-integer deterministic virtual machine (`SPEC-001/002`) across `linux/amd64`, `linux/arm64`, `darwin/arm64`, and `linux/riscv64` with **zero floating-point drift**.

## Verified On-Chain Provenance (Zero-Trust Check)

Never trust any mirror—including HuggingFace—without verifying the 32-byte on-chain roots locally:

| Field | Value |
| :--- | :--- |
| **Brain Name** | `{name}` |
| **Compute Niche** | `{tier}` |
| **Generation** | `Gen #{generation}` |
| **Unseen Post-Cutoff Loss** | **`{bpb:.3f} bits/byte`** (`{ratio:.2f}x` lossless compression vs `8.000 bpb` Genesis) |
| **NOE Minted at Breakthrough** | `+{minted_noe:,.2f} NOE` |
| **Architecture Bytecode Hash (`ArchHash`)** | `{arch_hash}` |
| **Weight Merkle Root (`WeightRoot`)** | `{weight_root}` |
| **Canonical `.noe` File SHA-256** | `{file_sha256}` |
| **Weight Footprint / Params** | `{noe_bytes_len / 1024:.1f} KiB` · `{total_params:,}` quantized `Q16.16` `int32` params across `{num_tensors}` tensors |

## Beat This Model -> Mint `NOE`

Noegesis turns open-source research into a perpetual economic relay:

1. **Download this champion** (`model.noe`) as your free starting floor $M_{{t-1}}$.
2. **Improve it off-chain with ANY framework** (PyTorch, JAX, MLX, CUDA, Rust, evolutionary search, or a brand-new architecture—never locked to Transformers).
3. **Compile to `.noe` & submit a blind commitment** before `H_commit`.
4. **Beat this baseline on unseen post-cutoff reality** by at least $\\Delta L_{{\\min}}$ -> **mint native `NOE` directly to your post-quantum P2MR wallet** and replace this repository as the next global champion!

```bash
git clone https://github.com/noegesis/noegesis.git && cd noegesis

# 1. Verify this model bit-identically with zero floating-point math
go run ./cmd/noegesis-eval -brain model.noe -text README.md -tier desktop

# 2. Launch a persistent local node & run the autonomous RSI evolutionary miner
go run ./cmd/noegesis-node -addr 127.0.0.1:8090 -data-dir ./noe-data
python3 sdk/python/rsi_agent.py --node http://127.0.0.1:8090 --rounds 3 --auto-advance
```

## Repository Contents

- `model.noe` — Canonical Noegesis binary executable brain (architecture bytecode + `Q16.16` integer weights).
- `model.safetensors` — Standard HuggingFace Safetensors export (`I32` `Q16.16` weights) for native Hub inspection.
- `noegesis_proof.json` — Machine-readable cryptographic provenance record (`ArchHash`, `WeightRoot`, `SHA-256`).
"""


def main():
    ap = argparse.ArgumentParser(description="Package a winning Noegesis .noe brain into a HuggingFace Model Repo")
    ap.add_argument("--brain", default="", help="Path to local .noe brain binary")
    ap.add_argument("--node", default="", help="Optional live Noegesis node URL (auto-downloads active champion)")
    ap.add_argument("--out", required=True, help="Output directory for HuggingFace repository files")
    ap.add_argument("--tier", default="Tier 1 — Desktop", help="Compute niche label")
    ap.add_argument("--gen", type=int, default=-1, help="Generation index (auto-filled if --node is set)")
    ap.add_argument("--bpb", type=float, default=-1.0, help="Verified unseen exam bits/byte")
    ap.add_argument("--minted", type=float, default=0.0, help="NOE minted when this brain ratcheted")
    args = ap.parse_args()

    if not args.brain and not args.node:
        ap.error("specify either --brain <path.noe> or --node <http://host:port>")

    gen = args.gen
    bpb = args.bpb
    minted = args.minted

    if args.node:
        base_url = args.node.rstrip("/")
        st = sdk.http_json("GET", f"{base_url}/api/status")
        lin = sdk.http_json("GET", f"{base_url}/api/brain/lineage")
        latest = lin[-1]
        if gen < 0:
            gen = int(latest["generation"])
        if bpb < 0:
            bpb = float(latest["bits_per_byte"])
        if minted == 0.0:
            minted = float(latest.get("minted_noe", 0.0))
        with urllib.request.urlopen(f"{base_url}/api/brain/download", timeout=15) as resp:
            noe_bytes = resp.read()
        _ = st
    else:
        with open(args.brain, "rb") as f:
            noe_bytes = f.read()
        if gen < 0:
            gen = 0
        if bpb < 0:
            bpb = 8.0

    name, prog_bytes, tensors = sdk.decode_brain_noe(noe_bytes)
    arch_hash, weight_root = compute_brain_hashes(prog_bytes, tensors)
    file_sha256 = hashlib.sha256(noe_bytes).hexdigest()
    total_params = sum(len(vals) for _, _, vals in tensors)

    os.makedirs(args.out, exist_ok=True)
    noe_path = os.path.join(args.out, "model.noe")
    with open(noe_path, "wb") as f:
        f.write(noe_bytes)

    st_path = os.path.join(args.out, "model.safetensors")
    st_size = write_safetensors_i32(
        st_path,
        tensors,
        metadata={
            "format": "noegesis-q16.16",
            "brain_name": name,
            "arch_hash": arch_hash,
            "weight_root": weight_root,
            "generation": str(gen),
            "tier": args.tier,
        },
    )

    proof = {
        "protocol": "Noegesis (NOE)",
        "spec": "SPEC-001/002 Pure-Integer Deterministic VM",
        "brain_name": name,
        "tier": args.tier,
        "generation": gen,
        "unseen_bits_per_byte": bpb,
        "minted_noe": minted,
        "arch_hash": arch_hash,
        "weight_root": weight_root,
        "model_noe_sha256": file_sha256,
        "model_noe_bytes": len(noe_bytes),
        "tensor_count": len(tensors),
        "total_params_i32": total_params,
        "verify_command": "go run ./cmd/noegesis-eval -brain model.noe -text README.md -tier desktop",
    }
    proof_path = os.path.join(args.out, "noegesis_proof.json")
    with open(proof_path, "w", encoding="utf-8") as f:
        json.dump(proof, f, indent=2)
        f.write("\n")

    card = build_model_card(
        name=name,
        tier=args.tier,
        generation=gen,
        bpb=bpb,
        minted_noe=minted,
        arch_hash=arch_hash,
        weight_root=weight_root,
        file_sha256=file_sha256,
        noe_bytes_len=len(noe_bytes),
        num_tensors=len(tensors),
        total_params=total_params,
    )
    readme_path = os.path.join(args.out, "README.md")
    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(card)

    print(f"Exported HuggingFace Champion Repo -> {args.out}")
    print(f"  Brain       : {name} (Gen #{gen}, {bpb:.3f} bpb)")
    print(f"  ArchHash    : {arch_hash}")
    print(f"  WeightRoot  : {weight_root}")
    print(f"  Files       : model.noe ({len(noe_bytes)/1024:.1f} KiB), model.safetensors ({st_size/1024:.1f} KiB), noegesis_proof.json, README.md")
    print(f"  Publish CLI : huggingface-cli upload noegesis/desktop-latest {args.out} . --repo-type model")


if __name__ == "__main__":
    main()
