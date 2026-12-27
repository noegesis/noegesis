#!/usr/bin/env python3
"""
Noegesis External Miner SDK (Zero-Dependency Python 3)

Demonstrates how ANY external researcher, PyTorch/JAX/CUDA GPU cluster, or AI
Agent connects to a live Noegesis node:
  1. Downloads the current global open-source baseline brain (M_{t-1}.noe)
  2. Trains a stronger architecture off-chain (using any Python/PyTorch code)
  3. Compiles & quantizes it into a canonical SPEC-001 Q16.16 .noe binary
  4. Signs a blind SHA-256 commitment locally with `noegesis-wallet` (zero keys over HTTP)
     and submits via POST /api/tx/submit on all networks (devnet, testnet, mainnet)
  5. Waits for H_exam+1 (post-cutoff unseen reality exam seeded by blockhash)
  6. Reveals the compiled .noe binary and waits for H_final settlement
  7. Beats the global baseline, mints NOE, and becomes the new public brain!

Note: Off-chain training may use floating-point math (PyTorch is optional); consensus
verification runs strictly on quantized integers in the deterministic SPEC-001/002 VM.

Usage:
  # Local solo-validator devnet (start node with `-network devnet -dev-solo-validator -data-dir ./data-devnet`):
  noegesis-wallet devnet-key -name Alice -out /tmp/alice.json
  python3 sdk/python/noegesis_miner.py --node http://127.0.0.1:8090 --wallet /tmp/alice.json --train WHITEPAPER.md

  # Testnet / Mainnet (client-signed local 0600 wallet; never sends private keys over HTTP):
  python3 sdk/python/noegesis_miner.py --node http://127.0.0.1:8090 --wallet ~/.noegesis/wallet.json --train WHITEPAPER.md
"""

import argparse
import base64
import hashlib
import json
import math
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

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


TENSOR_FORMAT_DENSE_Q16 = 0x01
TENSOR_FORMAT_Q8_B32 = 0x02
TENSOR_FORMAT_Q4_B32 = 0x03
VALID_TENSOR_FORMATS = (TENSOR_FORMAT_DENSE_Q16, TENSOR_FORMAT_Q8_B32, TENSOR_FORMAT_Q4_B32)
NOE_FORMAT_VERSION = 2
WEIGHT_CHUNK_BYTES = 4096
MAX_BRAIN_NAME_BYTES = 1024
MAX_PROGRAM_BYTES = 4 * 1024 * 1024
MAX_BRAIN_TENSORS = 65536

CONTENT_LICENSE_DOC = "docs/CONTENT-LICENSE.md"
CONTENT_LICENSE_URL = "https://github.com/noegesis/noegesis/blob/main/docs/CONTENT-LICENSE.md"
PERMITTED_WEIGHT_LICENSES: Dict[str, str] = {
    "mit": "MIT",
    "apache-2.0": "Apache-2.0",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "isc": "ISC",
    "0bsd": "0BSD",
    "unlicense": "Unlicense",
    "cc0-1.0": "CC0-1.0",
    "cc-by-4.0": "CC-BY-4.0",
    "cc-by-sa-4.0": "CC-BY-SA-4.0",
}


def _is_valid_spdx_token(value: str) -> bool:
    return 1 <= len(value) <= 64 and all(0x21 <= ord(ch) <= 0x7E for ch in value)


def _read_bound_sidecar_license(brain_path: str) -> Tuple[Optional[str], str]:
    """
    Reads `<brain_path>.meta.json` and cryptographically binds its `weight_root_v2`
    to the actual `.noe` binary at `brain_path` (Round-11 P2 #8 / Round-12 P2 #9).
    Returns `(license_or_none, source_label)`:
      - Raises ValueError if a sidecar exists but is unreadable/malformed or its
        `weight_root_v2` is missing or does not match the decoded `.noe` binary.
      - Returns `(None, "missing_sidecar:...")` if no sidecar file exists.
    """
    bp = os.path.expanduser((brain_path or "").strip())
    if not bp:
        return None, ""
    meta_path = bp + ".meta.json"
    if not os.path.isfile(meta_path):
        return None, f"missing_sidecar:{os.path.basename(meta_path)}"
    try:
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"Malformed sidecar {meta_path}: {exc}. Fix or remove the corrupted sidecar before submitting."
        ) from exc
    if not isinstance(meta, dict):
        raise ValueError(f"Malformed sidecar {meta_path}: expected JSON object.")

    if not os.path.isfile(bp):
        raise ValueError(f"Brain file not found for sidecar binding: {bp}")
    try:
        _, _, _, actual_weight_root = inspect_noe_file(bp)
    except Exception as exc:
        raise ValueError(
            f"Cannot verify sidecar weight_root_v2 binding because {bp} is not a valid .noe binary: {exc}"
        ) from exc
    declared_wr = str(meta.get("weight_root_v2") or "").strip().lower()
    if not declared_wr or declared_wr != actual_weight_root.lower():
        raise ValueError(
            f"Sidecar {os.path.basename(meta_path)} weight_root_v2 mismatch "
            f"(sidecar={declared_wr or '<missing>'}, actual={actual_weight_root}): "
            f"refusing foreign/unbound sidecar. See {CONTENT_LICENSE_DOC}."
        )
    raw_lic = meta.get("license")
    if isinstance(raw_lic, str) and raw_lic.strip():
        v = raw_lic.strip()
        return PERMITTED_WEIGHT_LICENSES.get(v.lower(), v), f"sidecar:{os.path.basename(meta_path)}"
    return "unknown", f"sidecar_missing_license:{os.path.basename(meta_path)}"


def resolve_submission_license(
    brain_path: str = "",
    explicit_license: str = "",
    attested_license: str = "",
) -> Tuple[str, str, bool]:
    """
    Resolves the SPDX license for an on-chain model submission (Round-11 P2 #8 / Round-12 P2 #9):
      1. If `<brain_path>.meta.json` exists, it is ALWAYS validated and cryptographically bound
         via `weight_root_v2` against the decoded `.noe` binary (including on the attestation path).
      2. --i-have-redistribution-rights <spdx> (explicit legal attestation; rejects 'unknown')
      3. Bound `<brain_path>.meta.json` sidecar license
      4. --license <spdx> (MUST NOT silently override a conflicting sidecar license)
      5. 'unknown' (fail-closed on testnet/mainnet; never defaults to MIT)
    Returns (spdx_id, source_label, attested).
    """
    att = (attested_license or "").strip()
    if att:
        if att.lower() == "unknown" or not _is_valid_spdx_token(att):
            raise ValueError(
                f"Invalid --i-have-redistribution-rights value {attested_license!r}: "
                "must be a non-empty printable-ASCII SPDX identifier (1..64 chars) and never 'unknown'. "
                f"See {CONTENT_LICENSE_DOC} ({CONTENT_LICENSE_URL})."
            )
        # Round-12 P2 #9: Attestation MUST NOT bypass sidecar integrity / weight_root_v2 binding.
        _read_bound_sidecar_license(brain_path)
        return PERMITTED_WEIGHT_LICENSES.get(att.lower(), att), "cli:--i-have-redistribution-rights", True

    exp = (explicit_license or "").strip()
    exp_norm = ""
    if exp:
        if not _is_valid_spdx_token(exp):
            raise ValueError(
                f"Invalid --license value {explicit_license!r}: "
                f"must be a printable-ASCII SPDX identifier (1..64 chars). See {CONTENT_LICENSE_DOC}."
            )
        exp_norm = PERMITTED_WEIGHT_LICENSES.get(exp.lower(), exp)

    sidecar_lic, sidecar_src = _read_bound_sidecar_license(brain_path)
    if sidecar_lic is not None:
        if exp_norm and sidecar_lic.lower() != exp_norm.lower():
            raise ValueError(
                f"--license {exp_norm!r} conflicts with sidecar license {sidecar_lic!r} ({sidecar_src}): "
                "--license cannot silently override a model sidecar. If you hold redistribution rights, "
                f"pass --i-have-redistribution-rights {exp_norm}. See {CONTENT_LICENSE_DOC}."
            )
        return sidecar_lic, sidecar_src, False

    if exp_norm:
        return exp_norm, "cli:--license", False

    if sidecar_src:
        return "unknown", sidecar_src, False

    return "unknown", "unspecified", False


def enforce_submission_license(
    status: Dict,
    *,
    brain_path: str = "",
    explicit_license: str = "",
    attested_license: str = "",
    stream=None,
) -> Dict:
    """
    Client-side pre-submit gate enforcing docs/CONTENT-LICENSE.md §2:
      - Permitted §2 SPDX identifiers pass on all networks.
      - 'unknown' or unlisted licenses are REFUSED on testnet/mainnet (and any non-'devnet' network),
        and emit a WARNING only on exact local 'devnet'.
      - --i-have-redistribution-rights <spdx> explicitly attests redistribution rights for a
        non-'unknown' SPDX identifier (warns if outside the standard §2 table; still enforces
        sidecar `weight_root_v2` binding when a sidecar file is present).
    """
    out_stream = sys.stderr if stream is None else stream
    raw_net = (status or {}).get("network")
    network = raw_net if isinstance(raw_net, str) and raw_net else "unknown"
    is_devnet = network == "devnet"

    lic, src, attested = resolve_submission_license(
        brain_path=brain_path,
        explicit_license=explicit_license,
        attested_license=attested_license,
    )
    is_permitted = lic.lower() in PERMITTED_WEIGHT_LICENSES

    if is_permitted:
        if lic == "CC-BY-SA-4.0":
            print(
                f"[INFO] License is CC-BY-SA-4.0 (source: {src}): downstream derivatives may inherit "
                f"ShareAlike obligations; preserve CC-BY-SA-4.0 in <brain>.noe.meta.json and exported "
                f"Hugging Face model cards ({CONTENT_LICENSE_DOC}).",
                file=out_stream,
            )
        return {
            "license": lic,
            "source": src,
            "attested": attested,
            "permitted": True,
            "network": network,
            "warning": "",
        }

    if attested:
        warn = (
            f"[WARNING] Submitting weights under non-standard SPDX license {lic!r} on {network} "
            f"via explicit --i-have-redistribution-rights attestation. Submitter bears sole legal "
            f"responsibility for permanent on-chain redistribution ({CONTENT_LICENSE_DOC} / {CONTENT_LICENSE_URL})."
        )
        print(warn, file=out_stream)
        return {
            "license": lic,
            "source": src,
            "attested": True,
            "permitted": False,
            "network": network,
            "warning": warn,
        }

    allowed_list = ", ".join(PERMITTED_WEIGHT_LICENSES.values())
    detail = (
        f"Model license {lic!r} (source: {src}) is not in the permitted on-chain allowlist "
        f"[{allowed_list}]. On-chain weight submission causes permanent worldwide replication; "
        f"see {CONTENT_LICENSE_DOC} ({CONTENT_LICENSE_URL}). "
        f"Provide a permitted SPDX tag via --license <spdx> or <brain>.noe.meta.json, or pass "
        f"--i-have-redistribution-rights <spdx> if you hold legal redistribution rights."
    )
    if is_devnet:
        warn = f"[WARNING] (devnet only) {detail}"
        print(warn, file=out_stream)
        return {
            "license": lic,
            "source": src,
            "attested": False,
            "permitted": False,
            "network": network,
            "warning": warn,
        }

    raise ValueError(f"Refusing on-chain submission on {network}: {detail}")


def compute_merkle_root(leaves: List[bytes]) -> bytes:
    if not leaves:
        return domain_hash("noegesis/v0/merkle-empty")
    level = [domain_hash("noegesis/v0/merkle-leaf", leaf) for leaf in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(domain_hash("noegesis/v0/merkle-node", level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    return level[0]


def compute_tensor_chunk_root_v2(values: List[int]) -> bytes:
    if not values:
        raise ValueError("empty weight tensor is illegal under WeightRootV2")
    payload = struct.pack(f"<{len(values)}i", *values)
    chunk_leaves = []
    c = 0
    for off in range(0, len(payload), WEIGHT_CHUNK_BYTES):
        chunk = payload[off : off + WEIGHT_CHUNK_BYTES]
        chunk_leaves.append(domain_hash("noegesis/v1/wchunk", struct.pack(">Q", c), chunk))
        c += 1
    return compute_merkle_root(chunk_leaves)


def compute_tensor_leaf_v2(idx: int, rows: int, cols: int, values: List[int], fmt: int) -> Tuple[bytes, bytes]:
    if fmt not in VALID_TENSOR_FORMATS:
        raise ValueError(f"invalid tensor format 0x{fmt:02x}")
    if rows <= 0 or cols <= 0 or len(values) == 0 or len(values) != rows * cols:
        raise ValueError(f"invalid or empty tensor {idx} shape {rows}x{cols} (len={len(values)})")
    chunk_root = compute_tensor_chunk_root_v2(values)
    byte_len = len(values) * 4
    hdr = struct.pack(">IIIBQ", idx, rows, cols, fmt, byte_len)
    leaf = domain_hash("noegesis/v1/tensor", hdr, chunk_root)
    return chunk_root, leaf


def compute_weight_root_v2(tensors: List[Tuple[int, int, List[int], int]]) -> bytes:
    leaves = []
    for idx, t in enumerate(tensors):
        if len(t) != 4:
            raise ValueError(f"tensor {idx} must be a 4-tuple (rows, cols, values, format)")
        rows, cols, values, fmt = t
        _, leaf = compute_tensor_leaf_v2(idx, rows, cols, values, fmt)
        leaves.append(leaf)
    return compute_merkle_root(leaves)


def compute_brain_hashes(prog_bytes: bytes, tensors: List[Tuple[int, int, List[int], int]]) -> Tuple[str, str]:
    arch_hash = domain_hash("noegesis/v0/arch", prog_bytes).hex()
    weight_root = compute_weight_root_v2(tensors).hex()
    return arch_hash, weight_root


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


def _validate_v11_strict_fields(
    name_bytes: bytes,
    tensors: List[Tuple[int, int, List[int], int]],
) -> None:
    """Enforces Wire v11 SPEC-006 §6.1 / §6.1.1 strict rules (leading BOM + Q8/Q4 cols alignment)."""
    if name_bytes.startswith(b"\xef\xbb\xbf"):
        raise ValueError("brain name must not start with UTF-8 BOM (0xEF 0xBB 0xBF)")
    for i, (_rows, cols, _values, fmt) in enumerate(tensors):
        if fmt == TENSOR_FORMAT_Q8_B32 and (cols == 0 or cols % 9 != 0):
            raise ValueError(f"tensor {i} Q8_B32 cols={cols} must be a positive multiple of 9")
        if fmt == TENSOR_FORMAT_Q4_B32 and (cols == 0 or cols % 5 != 0):
            raise ValueError(f"tensor {i} Q4_B32 cols={cols} must be a positive multiple of 5")


def encode_brain_noe(
    name: str,
    prog_bytes: bytes,
    tensors: List[Tuple[int, int, List[int], int]],
    strict_v11: bool = False,
) -> Tuple[bytes, str, str]:
    """
    Encodes a SPEC-001/002 Brain into canonical v2 .noe binary format and returns
    (noe_bytes, arch_hash_hex, weight_root_v2_hex) matching Go evalvm bit-for-bit.
    When strict_v11=True, also enforces Wire v11 SPEC-006 §6.1 / §6.1.1 rules
    (leading UTF-8 BOM rejection and Q8_B32/Q4_B32 cols alignment).
    """
    name_b = name.encode("utf-8")
    if len(name_b) > MAX_BRAIN_NAME_BYTES:
        raise ValueError(f"brain name exceeds {MAX_BRAIN_NAME_BYTES} UTF-8 bytes")
    if strict_v11:
        _validate_v11_strict_fields(name_b, tensors)
    arch_hash_hex, weight_root_hex = compute_brain_hashes(prog_bytes, tensors)

    # Canonical v2 .noe file format matching miner.EncodeBrain()
    noe = bytearray()
    noe += b"NOEBRAIN"
    noe += struct.pack(">I", NOE_FORMAT_VERSION)  # format version 2
    if len(prog_bytes) == 0 or len(prog_bytes) > MAX_PROGRAM_BYTES:
        raise ValueError(f"invalid program length {len(prog_bytes)}")
    decode_program(prog_bytes)
    noe += struct.pack(">I", len(name_b))
    noe += name_b
    noe += struct.pack(">I", len(prog_bytes))
    noe += prog_bytes
    noe += struct.pack(">I", len(tensors))
    for rows, cols, values, fmt in tensors:
        noe += struct.pack(">IIBI", rows, cols, fmt, len(values))
        noe += struct.pack(f"<{len(values)}i", *values)

    return bytes(noe), arch_hash_hex, weight_root_hex


def decode_program(prog_bytes: bytes):
    """Decodes and validates canonical SPEC-001 §3 bytecode, rejecting truncation and trailing bytes."""
    n = len(prog_bytes)
    po = 0
    if po + 8 > n:
        raise ValueError("truncated .noe program header")
    vocab_size, reg_count = struct.unpack_from(">II", prog_bytes, po)
    po += 8
    if reg_count * 4 > n - po:
        raise ValueError("truncated .noe program register dims")
    reg_dims = list(struct.unpack_from(f">{reg_count}I", prog_bytes, po)) if reg_count else []
    po += reg_count * 4
    if po + 4 > n:
        raise ValueError("truncated .noe program state count")
    state_count, = struct.unpack_from(">I", prog_bytes, po)
    po += 4
    if state_count * 2 > n - po:
        raise ValueError("truncated .noe program state regs")
    state_regs = list(struct.unpack_from(f">{state_count}H", prog_bytes, po)) if state_count else []
    po += state_count * 2
    if po + 6 > n:
        raise ValueError("truncated .noe program output_reg/inst_count")
    output_reg, inst_count = struct.unpack_from(">HI", prog_bytes, po)
    po += 6
    if inst_count * 18 > n - po:
        raise ValueError("truncated .noe program instructions")
    instructions = []
    for _ in range(inst_count):
        op, dst, src_a, src_b, w_id = struct.unpack_from(">BHHHH", prog_bytes, po)
        po += 9
        min_q, max_q = struct.unpack_from("<ii", prog_bytes, po)
        po += 8
        shift, = struct.unpack_from(">B", prog_bytes, po)
        po += 1
        instructions.append((op, dst, src_a, src_b, w_id, min_q, max_q, shift))
    if po != n:
        raise ValueError(f"unexpected trailing program bytes in .noe: {n - po}")
    return vocab_size, reg_dims, state_regs, output_reg, instructions


def decode_brain_noe(data: bytes, strict_v11: bool = False):
    """Decodes a canonical v2 .noe binary into (name, prog_bytes, tensors) per SPEC-006 §6.1.1.

    When strict_v11=True, also enforces Wire v11 SPEC-006 §6.1 / §6.1.1 rules
    (leading UTF-8 BOM rejection and Q8_B32/Q4_B32 cols alignment). Defaults to
    False so Wire v10 behavior remains unchanged.
    """
    total = len(data)
    off = 0
    if total < 12 or data[off:off + 8] != b"NOEBRAIN":
        raise ValueError("invalid .noe magic header")
    off += 8
    ver, = struct.unpack_from(">I", data, off)
    off += 4
    if ver == 1:
        raise ValueError("v0 .noe 需要用 noegesis-import 重新编译 (legacy version 1)")
    if ver != NOE_FORMAT_VERSION:
        raise ValueError(f"unsupported .noe version {ver}")
    if off + 4 > total:
        raise ValueError("truncated .noe name length")
    name_len, = struct.unpack_from(">I", data, off)
    off += 4
    if name_len > MAX_BRAIN_NAME_BYTES or name_len > total - off:
        raise ValueError(f"invalid .noe name length {name_len}")
    name_bytes = data[off:off + name_len]
    try:
        name = name_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 name in .noe: {exc}") from exc
    off += name_len
    if off + 4 > total:
        raise ValueError("truncated .noe program length")
    prog_len, = struct.unpack_from(">I", data, off)
    off += 4
    if prog_len == 0 or prog_len > MAX_PROGRAM_BYTES or prog_len > total - off:
        raise ValueError(f"invalid .noe program length {prog_len}")
    prog_bytes = data[off:off + prog_len]
    off += prog_len
    decode_program(prog_bytes)
    if off + 4 > total:
        raise ValueError("truncated .noe tensor count")
    num_tensors, = struct.unpack_from(">I", data, off)
    off += 4
    if num_tensors == 0:
        raise ValueError("brain must contain at least 1 tensor")
    if num_tensors > MAX_BRAIN_TENSORS or num_tensors * 13 > total - off:
        raise ValueError(f"invalid .noe tensor count {num_tensors}")
    tensors = []
    for i in range(num_tensors):
        if off + 13 > total:
            raise ValueError(f"tensor {i} header truncated")
        rows, cols, fmt, val_len = struct.unpack_from(">IIBI", data, off)
        off += 13
        if fmt not in VALID_TENSOR_FORMATS:
            raise ValueError(f"tensor {i} has invalid format 0x{fmt:02x}")
        if rows == 0 or cols == 0 or val_len == 0 or val_len != rows * cols:
            raise ValueError(f"tensor {i} shape mismatch or empty")
        if val_len * 4 > total - off:
            raise ValueError(f"tensor {i} payload truncated")
        vals = list(struct.unpack_from(f"<{val_len}i", data, off))
        off += val_len * 4
        tensors.append((rows, cols, vals, fmt))
    if off != total:
        raise ValueError(f"unexpected trailing bytes in .noe: {total - off}")
    if strict_v11:
        _validate_v11_strict_fields(name_bytes, tensors)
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
        (256, 256, table, TENSOR_FORMAT_DENSE_Q16),
        (1, 256, [0] * 256, TENSOR_FORMAT_DENSE_Q16),
    ]
    return prog, tensors


class NoegesisAPIError(RuntimeError):
    """Readable error surfaced when a Noegesis node is unreachable or returns HTTP 4xx/5xx."""

    def __init__(self, message: str, status_code: Optional[int] = None, url: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.url = url


def _format_connection_hint(url: str, reason) -> str:
    return (
        f"Cannot connect to Noegesis node at {url} ({reason}).\n"
        "Please start a Noegesis node first, for example:\n"
        "  # Local interactive sandbox (single-node, works immediately with 0 peers):\n"
        "  ./noegesis-node -network devnet -addr 127.0.0.1:8090 -data-dir ./data-devnet\n"
        "  # Or zero-premine testnet (requires committee genesis.json; syncs from peers):\n"
        "  ./noegesis-node -genesis-file genesis.json -addr 127.0.0.1:8090 -data-dir ./data-testnet -peers <seed_host:9090>"
    )


def _extract_http_error_detail(raw_body: str) -> str:
    raw_body = raw_body.strip()
    if not raw_body:
        return "(empty response body)"
    try:
        parsed = json.loads(raw_body)
        if isinstance(parsed, dict):
            err_val = parsed.get("error")
            if isinstance(err_val, str) and err_val:
                return err_val
            if isinstance(err_val, dict) and err_val.get("message"):
                return str(err_val["message"])
    except Exception:
        pass
    return raw_body[:400]


def http_json(method: str, url: str, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = ""
        try:
            raw = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        detail = _extract_http_error_detail(raw)
        raise NoegesisAPIError(
            f"HTTP {e.code} on {method} {url}: {detail}",
            status_code=e.code,
            url=url,
        ) from None
    except urllib.error.URLError as e:
        raise NoegesisAPIError(_format_connection_hint(url, e.reason), url=url) from None
    except OSError as e:
        raise NoegesisAPIError(_format_connection_hint(url, e), url=url) from None


def http_bytes(url: str, timeout: int = 15) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        raw = ""
        try:
            raw = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        detail = _extract_http_error_detail(raw)
        raise NoegesisAPIError(
            f"HTTP {e.code} on GET {url}: {detail}",
            status_code=e.code,
            url=url,
        ) from None
    except urllib.error.URLError as e:
        raise NoegesisAPIError(_format_connection_hint(url, e.reason), url=url) from None
    except OSError as e:
        raise NoegesisAPIError(_format_connection_hint(url, e), url=url) from None


def get_balance(base_url: str, address: str = "", address_hex: str = "", account_name: str = "") -> float:
    """Queries live liquid NOE balance via GET /api/balance?address=<Bech32m noe1...>."""
    addr = (address or "").strip()
    if addr:
        if not addr.startswith("noe1") or addr.startswith("noe1_"):
            raise ValueError(
                f"Invalid address {addr!r}: /api/balance requires a Bech32m checksummed noe1... address "
                "(read `mldsa_address` from wallet.json or run `noegesis-wallet address`)."
            )
        q = urllib.parse.quote(addr, safe="")
        res = http_json("GET", f"{base_url}/api/balance?address={q}")
        return float(res.get("liquid_noe", res.get("balance_noe", 0.0)))
    if address_hex:
        raise ValueError(
            "Unchecksummed hex addresses are rejected by /api/balance; pass Bech32m `address='noe1...'` "
            "(from wallet.json `mldsa_address` or `noegesis-wallet address`)."
        )
    if account_name:
        accs = http_json("GET", f"{base_url}/api/accounts")
        for a in accs:
            if a.get("name") == account_name:
                return float(a.get("balance_noe", 0.0))
    return 0.0


def _resolve_wallet_address_from_cli(wallet_cmd: List[str], wallet_path: str) -> str:
    """Fallback when a wallet file lacks a Bech32m mldsa_address field: derives it via `noegesis-wallet address`."""
    proc = subprocess.run(wallet_cmd + ["address", "-wallet", wallet_path], capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise NoegesisAPIError(f"noegesis-wallet address failed (exit {proc.returncode}): {detail}")
    for line in proc.stdout.splitlines():
        for token in line.replace(":", " ").split():
            if token.startswith("noe1") and not token.startswith("noe1_") and len(token) >= 50:
                return token.strip()
    raise ValueError(f"Could not extract Bech32m noe1... address from `noegesis-wallet address` output: {proc.stdout!r}")


def _resolve_wallet_cmd(wallet_bin: str = "") -> List[str]:
    """Resolves a local `noegesis-wallet` executable (or `go run ./cmd/noegesis-wallet`) for client-side ML-DSA-65 signing."""
    if wallet_bin:
        return [wallet_bin]
    for candidate in (
        shutil.which("noegesis-wallet"),
        os.path.join(os.getcwd(), "noegesis-wallet"),
        os.path.join(os.getcwd(), "bin", "noegesis-wallet"),
    ):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return [candidate]
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if shutil.which("go") and os.path.isfile(os.path.join(repo_root, "cmd", "noegesis-wallet", "main.go")):
        return ["go", "run", os.path.join(repo_root, "cmd", "noegesis-wallet")]
    raise ValueError(
        "noegesis-wallet binary not found (required for client-side ML-DSA-65 signing; private keys are never sent over HTTP). "
        "Build with `go build -o noegesis-wallet ./cmd/noegesis-wallet` or pass --wallet-bin /path/to/noegesis-wallet."
    )


def _run_wallet_json(wallet_cmd: List[str], subcmd: str, args: List[str]) -> Dict:
    cmd = wallet_cmd + [subcmd] + args + ["-json"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise NoegesisAPIError(f"noegesis-wallet {subcmd} failed (exit {proc.returncode}): {detail}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise NoegesisAPIError(f"noegesis-wallet {subcmd} returned invalid JSON: {proc.stdout!r}") from exc


def resolve_miner_identity(
    base_url: str,
    status: Dict,
    miner_name: str = "",
    wallet_path: str = "",
    wallet_bin: str = "",
    force_bootstrap: bool = False,
) -> Dict:
    """
    Resolves the client-side ML-DSA-65 wallet identity for ALL networks (devnet,
    testnet, mainnet). Custodial HTTP signing is disabled across every network
    (AGENTS.md §2.8); transactions are always signed locally via `noegesis-wallet`
    and broadcast via POST /api/tx/submit.
    """
    zero_premine = bool(status.get("zero_premine"))
    network = str(status.get("network", "testnet"))
    wp = os.path.expanduser((wallet_path or "").strip())

    if not wp:
        default_wp = os.path.expanduser("~/.noegesis/wallet.json")
        if os.path.isfile(default_wp):
            wp = default_wp
        else:
            if network == "devnet":
                hint = (
                    "Create a local devnet demo wallet with "
                    "`noegesis-wallet devnet-key -name Alice -out /tmp/alice.json` "
                    "(or `noegesis-wallet keygen -out ~/.noegesis/wallet.json`) "
                    "and pass `--wallet /tmp/alice.json`."
                )
            else:
                hint = (
                    "Create one with `noegesis-wallet keygen -out ~/.noegesis/wallet.json` "
                    "and pass `--wallet ~/.noegesis/wallet.json`."
                )
            raise ValueError(
                f"A local ML-DSA-65 wallet file is required on {network} "
                f"(custodial HTTP signing is disabled per Consensus Invariant #8). {hint}"
            )
    if not os.path.isfile(wp):
        raise FileNotFoundError(f"Wallet file not found: {wp}")
    with open(wp, "r", encoding="utf-8") as f:
        wf = json.load(f)
    wallet_cmd = _resolve_wallet_cmd(wallet_bin)
    addr_bech32 = (wf.get("mldsa_address") or "").strip()
    if not addr_bech32.startswith("noe1") or addr_bech32.startswith("noe1_"):
        addr_bech32 = _resolve_wallet_address_from_cli(wallet_cmd, wp)
    addr_hex = (wf.get("mldsa_address_hex") or "").strip()
    return {
        "kind": "wallet",
        "wallet_path": wp,
        "wallet_cmd": wallet_cmd,
        "miner_name": "",
        "address": addr_bech32,
        "address_hex": addr_hex,
        "label": f"wallet:{addr_bech32[:18]}...",
        "force_bootstrap": bool(force_bootstrap or zero_premine),
        "zero_premine": zero_premine,
    }


def resolve_train_files(train_arg: str) -> List[str]:
    """Validates comma-separated --train file paths before starting off-chain training."""
    paths = [os.path.expanduser(p.strip()) for p in (train_arg or "").split(",") if p.strip()]
    if not paths:
        raise ValueError(
            "Missing required --train <file[,file2,...]> corpus path "
            "(for example, inside the Noegesis repo pass `--train WHITEPAPER.md`; "
            "or pass `--submit-brain <model.noe>` / `--resume`)."
        )
    missing = [p for p in paths if not os.path.isfile(p)]
    if missing:
        raise FileNotFoundError(
            f"Training corpus file(s) not found: {', '.join(missing)}. "
            "Pass an explicit path with `--train /path/to/corpus.txt`."
        )
    return paths


def preflight_miner_checks(
    base_url: str,
    status: Dict,
    identity: Dict,
    *,
    train_files: Optional[List[str]] = None,
    submit_brain: str = "",
    license_id: str = "",
    attested_license: str = "",
    resume: bool = False,
    state_file: str = "",
) -> Dict:
    """
    Runs fast preflight validation in [1/6] BEFORE off-chain training or reveal starts:
      - validates --train / --submit-brain / --resume pending reveal files exist
      - enforces docs/CONTENT-LICENSE.md weight license policy on BOTH fresh commits AND --resume
        reveals (blocks unknown/unlisted on testnet/mainnet, warns on devnet)
      - queries live Bech32m balance via /api/balance?address=noe1...
      - checks commit mode (bonded commit vs 0-NOE bootstrap free slot) & free-slot availability
      - reports current commit window status (height vs h_commit)
    """
    resolved_train: List[str] = []
    if resume:
        pending = load_pending_reveal(state_file)
        saved_brain = str(pending.get("brain_path") or "")
        saved_lic = str(pending.get("license") or "")
        saved_att = str(pending.get("attested_license") or "")
        license_info = enforce_submission_license(
            status,
            brain_path=saved_brain,
            explicit_license=license_id or saved_lic,
            attested_license=attested_license or saved_att,
        )
    else:
        if submit_brain:
            sb = os.path.expanduser(submit_brain.strip())
            if not os.path.isfile(sb):
                raise FileNotFoundError(f"Pre-compiled brain file not found: {sb}")
        else:
            resolved_train = resolve_train_files(",".join(train_files or []))
        license_info = enforce_submission_license(
            status,
            brain_path=submit_brain,
            explicit_license=license_id,
            attested_license=attested_license,
        )

    bal = get_balance(base_url, address=identity["address"])
    use_bootstrap = bool(identity.get("force_bootstrap")) or bal < 101.0
    if use_bootstrap and not status.get("bootstrap_open", True):
        free_used = status.get("free_slots_used", "?")
        free_max = status.get("free_slots_max", "?")
        print(
            f"[WARNING] Balance is {bal:.4f} NOE (< 101 NOE) and current epoch free slots are full "
            f"({free_used}/{free_max}); commit will need the next epoch's free slots or >= 101 NOE.",
            file=sys.stderr,
        )
    return {
        "balance_noe": bal,
        "commit_mode": "bootstrap_commit" if use_bootstrap else "commit",
        "train_files": resolved_train,
        "license": license_info["license"],
        "license_source": license_info["source"],
        "license_permitted": license_info["permitted"],
        "height": int(status.get("height", 0)),
        "h_commit": int(status.get("h_commit", 0)),
        "commit_blocks_remaining": int(status.get("h_commit", 0)) - int(status.get("height", 0)),
    }


def submit_commit(
    base_url: str,
    status: Dict,
    identity: Dict,
    arch_hash: str,
    weight_root: str,
    nonce_hex: str,
) -> Tuple[Dict, str]:
    """Submits a blind commitment via client-signed `noegesis-wallet` (POST /api/tx/submit)."""
    if identity["kind"] == "wallet":
        bal = get_balance(base_url, address=identity["address"])
        use_bootstrap = identity.get("force_bootstrap") or bal < 101.0
        subcmd = "bootstrap-commit" if use_bootstrap else "commit"
        res = _run_wallet_json(
            identity["wallet_cmd"],
            subcmd,
            [
                "-node", base_url,
                "-wallet", identity["wallet_path"],
                "-arch-hash", arch_hash,
                "-weight-root", weight_root,
                "-nonce", nonce_hex,
            ],
        )
        return res, ("bootstrap_commit" if use_bootstrap else "commit")

    raise RuntimeError(
        "Custodial HTTP /api/miner/commit was removed per Consensus Invariant #8; "
        "pass --wallet <wallet.json> (on devnet: `noegesis-wallet devnet-key -name Alice -out /tmp/alice.json`)."
    )


def submit_reveal(
    base_url: str,
    identity: Dict,
    noe_bytes: bytes,
    nonce_hex: str,
) -> Dict:
    if identity["kind"] == "wallet":
        tmp_path = ""
        try:
            with tempfile.NamedTemporaryFile(prefix="noegesis-brain-", suffix=".noe", delete=False) as tf:
                tf.write(noe_bytes)
                tmp_path = tf.name
            return _run_wallet_json(
                identity["wallet_cmd"],
                "reveal",
                [
                    "-node", base_url,
                    "-wallet", identity["wallet_path"],
                    "-brain", tmp_path,
                    "-nonce", nonce_hex,
                ],
            )
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    raise RuntimeError(
        "Custodial HTTP /api/miner/reveal was removed per Consensus Invariant #8; "
        "pass --wallet <wallet.json> (on devnet: `noegesis-wallet devnet-key -name Alice -out /tmp/alice.json`)."
    )


def default_pending_state_path() -> str:
    return os.path.expanduser("~/.noegesis/pending-reveal.json")


def save_pending_reveal(
    state_file: str,
    *,
    base_url: str,
    identity: Dict,
    status: Dict,
    commit_res: Dict,
    mode_used: str,
    brain_name: str,
    noe_bytes: bytes,
    arch_hash: str,
    weight_root: str,
    nonce_hex: str,
    license_id: str = "",
    attested_license: str = "",
) -> Dict:
    """
    Persists (epoch, nonce, .noe brain file, commit_hash, commit_tx_id, license)
    to disk with 0600 permissions immediately after commit so an interrupted
    miner can resume via --resume while preserving license enforcement before reveal.
    """
    sf = os.path.expanduser(state_file or default_pending_state_path())
    parent = os.path.dirname(os.path.abspath(sf))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    brain_path = os.path.join(parent, f"pending-reveal-ep{status['epoch']}-{nonce_hex[:8]}.noe")
    fd = os.open(brain_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as bf:
        bf.write(noe_bytes)
    state = {
        "node": base_url,
        "wallet_path": identity.get("wallet_path", ""),
        "miner_name": identity.get("miner_name", ""),
        "address": identity.get("address", ""),
        "address_hex": identity.get("address_hex", ""),
        "epoch": int(status["epoch"]),
        "h_commit": int(status["h_commit"]),
        "h_exam": int(status["h_exam"]),
        "h_reveal": int(status["h_reveal"]),
        "h_final": int(status["h_final"]),
        "nonce_hex": nonce_hex,
        "commit_hash": commit_res.get("commit_hash", ""),
        "commit_tx_id": commit_res.get("tx_id", ""),
        "mode_used": mode_used,
        "brain_name": brain_name,
        "brain_path": brain_path,
        "arch_hash": arch_hash,
        "weight_root": weight_root,
        "license": license_id,
        "attested_license": attested_license,
    }
    fd = os.open(sf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    return state


def load_pending_reveal(state_file: str) -> Dict:
    sf = os.path.expanduser(state_file or default_pending_state_path())
    if not os.path.isfile(sf):
        raise FileNotFoundError(f"No pending reveal state file found at {sf}")
    with open(sf, "r", encoding="utf-8") as f:
        state = json.load(f)
    if not state.get("brain_path") or not os.path.isfile(state["brain_path"]):
        raise FileNotFoundError(f"Pending brain file missing: {state.get('brain_path')}")
    return state


def clear_pending_reveal(state_file: str, state: Optional[Dict] = None) -> None:
    sf = os.path.expanduser(state_file or default_pending_state_path())
    if state and state.get("brain_path") and os.path.isfile(state["brain_path"]):
        try:
            os.unlink(state["brain_path"])
        except OSError:
            pass
    if os.path.isfile(sf):
        try:
            os.unlink(sf)
        except OSError:
            pass


def _commit_window_has_margin(st: Dict, min_blocks_remaining: int = 2) -> bool:
    """
    Returns True iff the active epoch's Commit window is open with enough remaining
    blocks (h_commit - height >= effective_min) for signing, mempool submission,
    and block inclusion without racing H_commit.
    """
    height = int(st.get("height", 0))
    h_start = int(st.get("h_start", 1))
    h_commit = int(st.get("h_commit", 0))
    window_len = max(1, h_commit - h_start + 1)
    effective_min = min(max(1, int(min_blocks_remaining)), window_len)
    return (h_commit - height) >= effective_min


def wait_for_commit_window(
    base_url: str,
    wait_seconds: float = 30.0,
    min_blocks_remaining: int = 2,
) -> Dict:
    """
    Ensures the chain is inside an open Commit window with sufficient safety margin
    (h_commit - height >= min_blocks_remaining) across ALL networks (devnet, testnet,
    mainnet). If the current epoch's Commit window is closed or too close to H_commit,
    waits until the next epoch opens (or fails non-zero if the chain is stalled).
    """
    st = http_json("GET", f"{base_url}/api/status")
    if _commit_window_has_margin(st, min_blocks_remaining):
        return st

    start_height = int(st["height"])
    last_height = start_height
    cur_ep = int(st["epoch"])
    rem_blocks = int(st["h_commit"]) - start_height
    reason = (
        f"only {rem_blocks} block(s) left before H_commit=#{st['h_commit']} (need >= {min_blocks_remaining})"
        if rem_blocks > 0
        else f"closed at H_commit=#{st['h_commit']}"
    )
    print(
        f"    [Awaiting Commit Window] Epoch {cur_ep} commit window {reason} "
        f"(current height #{start_height}); waiting for Epoch {cur_ep + 1} (height #{st['h_final']})...",
        flush=True,
    )
    deadline = time.time() + max(0.0, wait_seconds)
    while time.time() < deadline:
        time.sleep(1.0)
        st = http_json("GET", f"{base_url}/api/status")
        cur_height = int(st["height"])
        if _commit_window_has_margin(st, min_blocks_remaining):
            return st
        if cur_height > last_height:
            last_height = cur_height
            deadline = max(deadline, time.time() + 10.0)

    if last_height == start_height:
        raise NoegesisAPIError(
            f"Chain stalled at height #{last_height} while waiting for Epoch {cur_ep + 1} Commit window "
            f"(current Epoch {cur_ep} H_commit=#{st['h_commit']}). "
            "On local devnet start the node with `-dev-solo-validator -data-dir ./data-devnet`."
        )
    raise NoegesisAPIError(
        f"Timed out waiting for next Commit window (current height #{last_height}, epoch {st['epoch']})."
    )


def wait_for_tx_included(base_url: str, tx_id: str, wait_seconds: float = 20.0, label: str = "tx") -> Dict:
    """
    Polls GET /api/tx?id=<tx_id> until the transaction is included in a finalized
    block or rejected. Fails immediately with the exact rejection reason if dropped.
    """
    if not tx_id:
        return {}
    deadline = time.time() + max(0.0, wait_seconds)
    last_rec: Dict = {}
    while True:
        try:
            rec = http_json("GET", f"{base_url}/api/tx?id={tx_id}")
        except NoegesisAPIError:
            rec = {}
        last_rec = rec
        status = rec.get("status")
        if status == "included":
            return rec
        if status == "rejected":
            raise NoegesisAPIError(
                f"{label} {tx_id[:16]}... was REJECTED on-chain: {rec.get('reason', 'unknown reason')}"
            )
        if time.time() >= deadline:
            raise NoegesisAPIError(
                f"Timed out waiting for {label} {tx_id[:16]}... to be included in a block (last status: {status or 'unknown'})."
            )
        time.sleep(0.5)


def wait_for_exam_available(
    base_url: str,
    epoch: int,
    target_height: int,
    wait_seconds: float = 20.0,
) -> Dict:
    """
    Waits for H_exam+1 to finalize and expose /api/exam/current.
    If the chain is stalled (height does not advance), raises NoegesisAPIError
    so CLI tools exit non-zero instead of silently reporting success.
    """
    exam = http_json("GET", f"{base_url}/api/exam/current")
    if exam.get("available"):
        return exam

    st0 = http_json("GET", f"{base_url}/api/status")
    start_height = int(st0.get("height", 0))
    deadline = time.time() + max(0.0, wait_seconds)
    last_height = start_height

    while time.time() < deadline:
        time.sleep(1.0)
        exam = http_json("GET", f"{base_url}/api/exam/current")
        if exam.get("available"):
            return exam
        st = http_json("GET", f"{base_url}/api/status")
        cur_height = int(st.get("height", 0))
        if cur_height > last_height:
            last_height = cur_height
            # Reset a short grace window while blocks are actively advancing
            if cur_height < target_height:
                deadline = max(deadline, time.time() + 10.0)
        if int(st.get("epoch", epoch)) > epoch:
            raise NoegesisAPIError(
                f"Epoch {epoch} already closed before reveal (chain is now at Epoch {st.get('epoch')}, height #{cur_height})."
            )

    if last_height == start_height:
        raise NoegesisAPIError(
            f"Chain stalled at height #{last_height} (0 blocks produced while waiting for H_exam+1 = #{target_height} in Epoch {epoch}). "
            "No active BFT validator committee is producing blocks on this node; on local devnet start the node with "
            "`noegesis-node -network devnet -dev-solo-validator -data-dir ./data-devnet`, "
            "or start a 3-node BFT cluster (`docker compose -f docker-compose.bft.yml up --build -d`)."
        )
    raise NoegesisAPIError(
        f"Timed out waiting for Epoch {epoch} exam at H_exam+1 = #{target_height} (current height #{last_height})."
    )


def wait_for_epoch_finalize(
    base_url: str,
    epoch: int,
    h_final: int,
    wait_seconds: float = 20.0,
) -> Dict:
    """Polls until Epoch `epoch` finalizes (height >= h_final or epoch > `epoch`) on live BFT chains."""
    deadline = time.time() + max(0.0, wait_seconds)
    st = http_json("GET", f"{base_url}/api/status")
    last_height = int(st.get("height", 0))
    while time.time() < deadline:
        if int(st.get("epoch", epoch)) > epoch or int(st.get("height", 0)) >= h_final:
            return st
        time.sleep(1.0)
        st = http_json("GET", f"{base_url}/api/status")
        cur_height = int(st.get("height", 0))
        if cur_height > last_height:
            last_height = cur_height
            deadline = max(deadline, time.time() + 10.0)
    return st


def inspect_noe_file(path: str) -> Tuple[str, bytes, str, str]:
    """Reads any canonical .noe file (SPEC-001 or SPEC-002) and computes (name, raw, arch_hash, weight_root)."""
    with open(path, "rb") as f:
        raw = f.read()
    name, prog_bytes, tensors = decode_brain_noe(raw)
    _, arch_hash, weight_root = encode_brain_noe(name, prog_bytes, tensors)
    return name, raw, arch_hash, weight_root


def _baseline_score(status):
    score = status.get("baseline_bits_per_byte")
    return "unscored" if score is None else f"{score:.3f} bpb"


def run_cli():
    ap = argparse.ArgumentParser(
        description="Noegesis External Python Miner SDK",
        epilog=(
            "On-Chain Content License Policy: submitted weights are permanently replicated across the network. "
            "See docs/CONTENT-LICENSE.md (unknown or unlisted licenses are blocked on testnet/mainnet and warn-only on devnet)."
        ),
    )
    ap.add_argument("--node", default="http://127.0.0.1:8090", help="Noegesis node HTTP URL")
    ap.add_argument("--wallet", default="", help="Local 0600 ML-DSA-65 wallet JSON file for client-side signing via noegesis-wallet (required on all networks; defaults to ~/.noegesis/wallet.json if present)")
    ap.add_argument("--wallet-bin", default="", help="Optional path to noegesis-wallet binary (auto-detected from PATH or `go run`)")
    ap.add_argument("--bootstrap", action="store_true", help="Use SPEC-003 0-NOE micro-PoW free slot (auto-enabled when balance < 101 NOE)")
    ap.add_argument("--train", default="", help="Local off-chain training corpus file path (required unless --submit-brain or --resume is set)")
    ap.add_argument("--submit-brain", default="", help="Optional path to an already compiled .noe binary to submit directly (skip built-in training; reads <brain>.noe.meta.json for license)")
    ap.add_argument("--license", default="", help="SPDX license identifier for submitted weights (e.g. MIT, Apache-2.0; auto-read from <brain>.noe.meta.json when using --submit-brain). See docs/CONTENT-LICENSE.md")
    ap.add_argument("--i-have-redistribution-rights", dest="attested_license", metavar="SPDX", default="", help="Explicitly attest legal redistribution rights under a non-unknown SPDX identifier (overrides missing/unknown sidecar on testnet/mainnet; submitter bears sole responsibility)")
    ap.add_argument("--name", default="PythonSDK-KneserNey-Bigram", help="Submitted brain name")
    ap.add_argument("--state-file", default=default_pending_state_path(), help="Path to persist pending reveal state (mode 0600)")
    ap.add_argument("--resume", action="store_true", help="Resume a previously committed pending reveal from --state-file")
    ap.add_argument("--wait-timeout", type=float, default=30.0, help="Seconds to wait for BFT blocks to advance before failing")
    ap.add_argument("--min-commit-blocks", type=int, default=2, help="Minimum remaining blocks before H_commit required to submit in current epoch (otherwise waits for next epoch)")
    args = ap.parse_args()

    base = args.node.rstrip("/")

    # 1. Preflight checks BEFORE training (node reachability, wallet, license policy, Bech32m balance, --train files, window status)
    status = http_json("GET", f"{base}/api/status")
    identity = resolve_miner_identity(base, status, "", args.wallet, args.wallet_bin, args.bootstrap)
    preflight = preflight_miner_checks(
        base,
        status,
        identity,
        train_files=[args.train] if args.train else [],
        submit_brain=args.submit_brain,
        license_id=args.license,
        attested_license=args.attested_license,
        resume=args.resume,
        state_file=args.state_file,
    )
    print(
        f"[1/6] Connected to {base} | Network: {status.get('network','devnet')} | Epoch {status['epoch']} "
        f"(height #{preflight['height']}/H_commit #{preflight['h_commit']}) | Identity: {identity['label']} "
        f"| Balance: {preflight['balance_noe']:.2f} NOE ({preflight['commit_mode']}) "
        f"| Active Baseline: {status['baseline_name']} ({_baseline_score(status)})"
    )
    if status.get("isolated"):
        print(f"[WARNING] {status.get('sync_warning')}", file=sys.stderr)

    if args.resume:
        pending = load_pending_reveal(args.state_file)
        enforce_submission_license(
            status,
            brain_path=str(pending.get("brain_path") or ""),
            explicit_license=args.license or str(pending.get("license") or ""),
            attested_license=args.attested_license or str(pending.get("attested_license") or ""),
        )
        with open(pending["brain_path"], "rb") as bf:
            noe_bytes = bf.read()
        nonce_hex = pending["nonce_hex"]
        target_epoch = int(pending["epoch"])
        h_exam = int(pending["h_exam"])
        h_final = int(pending["h_final"])
        print(f"[RESUME] Loaded pending Epoch {target_epoch} commit (tx={pending['commit_tx_id'][:16]}..., brain={pending['brain_path']})")
        if pending.get("commit_tx_id"):
            wait_for_tx_included(base, pending["commit_tx_id"], wait_seconds=args.wait_timeout, label="commit")
        exam = wait_for_exam_available(base, target_epoch, h_exam + 1, wait_seconds=args.wait_timeout)
        print(f"[5/6] Post-cutoff unseen exam live! FullHash={exam['full_hash'][:16]}...")
        r_res = submit_reveal(base, identity, noe_bytes, nonce_hex)
        print(f"[6/6] Revealed .noe binary! Verified SPEC-001 Loss_int64={r_res['full_loss_int64']} ({r_res['bits_per_byte']:.3f} bpb)")
        if r_res.get("tx_id"):
            wait_for_tx_included(base, r_res["tx_id"], wait_seconds=args.wait_timeout, label="reveal")
        st_final = wait_for_epoch_finalize(base, target_epoch, h_final, wait_seconds=args.wait_timeout)
        clear_pending_reveal(args.state_file, pending)
        print(f"DONE -> Active Global Brain is now Gen #{st_final['generation']}: {st_final['baseline_name']} ({_baseline_score(st_final)}) | Total Minted: {st_final['total_minted_noe']:.2f} NOE")
        return

    # 2. Download baseline or inspect pre-compiled .noe
    if args.submit_brain:
        brain_name, noe_bytes, arch_hash, weight_root = inspect_noe_file(args.submit_brain)
        print(f"[2/6] Loaded pre-compiled .noe binary: {args.submit_brain} ({brain_name}, {len(noe_bytes)/1024:.1f} KiB)")
        print(f"[3/6] Verified hashes | ArchHash={arch_hash[:16]}... WeightRoot={weight_root[:16]}...")
    else:
        brain_name = args.name
        incumbent_noe = http_bytes(f"{base}/api/brain/download")
        print(f"[2/6] Downloaded current open-source baseline weights ({len(incumbent_noe)} bytes .noe)")

        corpus = bytearray()
        for p in preflight["train_files"]:
            with open(p, "rb") as f:
                if corpus:
                    corpus.append(10)
                corpus.extend(f.read())
        prog, tensors = train_python_kn_bigram(bytes(corpus))
        noe_bytes, arch_hash, weight_root = encode_brain_noe(args.name, prog, tensors)
        print(f"[3/6] Trained & quantized {args.name} ({len(noe_bytes)/1024:.1f} KiB .noe) | ArchHash={arch_hash[:16]}... WeightRoot={weight_root[:16]}...")

    # Ensure we are in an open Commit window with safety margin (unified across devnet/testnet/mainnet)
    status = wait_for_commit_window(base, wait_seconds=args.wait_timeout, min_blocks_remaining=args.min_commit_blocks)

    # 3. Anchor blind commitment BEFORE H_commit (auto-uses bootstrap_commit when balance < 101 NOE)
    nonce_hex = secrets.token_bytes(32).hex()
    c_res, mode_used = submit_commit(base, status, identity, arch_hash, weight_root, nonce_hex)
    pending = save_pending_reveal(
        args.state_file,
        base_url=base,
        identity=identity,
        status=status,
        commit_res=c_res,
        mode_used=mode_used,
        brain_name=brain_name,
        noe_bytes=noe_bytes,
        arch_hash=arch_hash,
        weight_root=weight_root,
        nonce_hex=nonce_hex,
        license_id=preflight.get("license", "") if preflight.get("license") != "unknown" else "",
        attested_license=args.attested_license,
    )
    if mode_used == "bootstrap_commit":
        print(
            f"[4/6] Zero-NOE Free-Slot Commitment anchored in Epoch {status['epoch']} "
            f"(miner={c_res.get('miner_short')}, {c_res.get('difficulty_bits')}-bit micro-PoW, tx={c_res['tx_id'][:16]}...)"
        )
    else:
        print(f"[4/6] Blind commitment anchored in Epoch {status['epoch']} (tx={c_res['tx_id'][:16]}...)")

    if c_res.get("tx_id"):
        inc_rec = wait_for_tx_included(base, c_res["tx_id"], wait_seconds=args.wait_timeout, label="commit")
        print(f"      Commit confirmed on-chain at block #{inc_rec.get('block_height')} (state saved to {args.state_file})")

    # 4. Wait for post-cutoff exam after H_exam+1 (fails non-zero if chain is stalled)
    exam = wait_for_exam_available(base, status["epoch"], status["h_exam"] + 1, wait_seconds=args.wait_timeout)
    print(f"[5/6] Post-cutoff unseen exam live! FullHash={exam['full_hash'][:16]}...")

    # 5. Upload compiled .noe binary to Reveal window and wait for H_final settlement
    r_res = submit_reveal(base, identity, noe_bytes, nonce_hex)
    print(f"[6/6] Revealed .noe binary! Verified SPEC-001 Loss_int64={r_res['full_loss_int64']} ({r_res['bits_per_byte']:.3f} bpb)")

    if r_res.get("tx_id"):
        rev_inc = wait_for_tx_included(base, r_res["tx_id"], wait_seconds=args.wait_timeout, label="reveal")
        print(f"      Reveal confirmed on-chain at block #{rev_inc.get('block_height')}")
    st_final = wait_for_epoch_finalize(base, status["epoch"], status["h_final"], wait_seconds=args.wait_timeout)
    clear_pending_reveal(args.state_file, pending)
    print(f"DONE -> Active Global Brain is now Gen #{st_final['generation']}: {st_final['baseline_name']} ({_baseline_score(st_final)}) | Total Minted: {st_final['total_minted_noe']:.2f} NOE")


def main():
    try:
        run_cli()
    except (NoegesisAPIError, FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
