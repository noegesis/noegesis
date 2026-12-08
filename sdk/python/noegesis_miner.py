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
import sys
import urllib.error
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
        "  # Or zero-premine testnet (syncs from peers):\n"
        "  ./noegesis-node -network testnet -addr 127.0.0.1:8090 -data-dir ./data-testnet -peers <seed_host:9090>"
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


def get_balance(base_url: str, address_hex: str = "", account_name: str = "") -> float:
    if address_hex:
        res = http_json("GET", f"{base_url}/api/balance?address={address_hex}")
        return float(res.get("liquid_noe", res.get("balance_noe", 0.0)))
    if account_name:
        accs = http_json("GET", f"{base_url}/api/accounts")
        for a in accs:
            if a.get("name") == account_name:
                return float(a.get("balance_noe", 0.0))
    return 0.0


def resolve_miner_identity(
    base_url: str,
    status: Dict,
    miner_name: str = "",
    miner_seed_hex: str = "",
    force_bootstrap: bool = False,
) -> Dict:
    """
    Determines the canonical signing & commit mode strictly from the node's live
    network spec (/api/status):
      - devnet (zero_premine=False): uses named devnet account unless --bootstrap / --miner-seed-hex is set.
      - testnet / mainnet (zero_premine=True): NEVER uses devnet demo accounts (Alice/PyTorchMiner);
        signs with explicit --miner-seed-hex or the node's own persisted 0600 ML-DSA-65 identity
        (node-identity.json), automatically selecting /api/miner/bootstrap_commit (0-NOE free slot)
        when balance < 101 NOE and /api/miner/commit (100 NOE bond) once funded.
    """
    zero_premine = bool(status.get("zero_premine"))
    seed_hex = (miner_seed_hex or "").strip()

    if seed_hex:
        return {
            "kind": "seed",
            "miner_seed_hex": seed_hex,
            "use_node_identity": False,
            "miner_name": "",
            "address_hex": "",
            "label": f"sovereign:{seed_hex[:10]}...",
            "force_bootstrap": bool(force_bootstrap),
            "zero_premine": zero_premine,
        }

    if zero_premine or force_bootstrap:
        addr_short = status.get("node_address") or "local-node"
        addr_hex = status.get("node_address_hex") or ""
        return {
            "kind": "node_identity",
            "miner_seed_hex": "",
            "use_node_identity": True,
            "miner_name": "",
            "address_hex": addr_hex,
            "label": f"node:{addr_short}",
            "force_bootstrap": bool(force_bootstrap or zero_premine),
            "zero_premine": zero_premine,
        }

    name = (miner_name or "PyTorchMiner").strip()
    return {
        "kind": "devnet_account",
        "miner_seed_hex": "",
        "use_node_identity": False,
        "miner_name": name,
        "address_hex": "",
        "label": name,
        "force_bootstrap": False,
        "zero_premine": False,
    }


def submit_commit(
    base_url: str,
    status: Dict,
    identity: Dict,
    arch_hash: str,
    weight_root: str,
    nonce_hex: str,
) -> Tuple[Dict, str]:
    """Submits a blind commitment via /api/miner/bootstrap_commit or /api/miner/commit."""
    kind = identity["kind"]
    if kind in ("node_identity", "seed"):
        bal = get_balance(base_url, address_hex=identity.get("address_hex", "")) if identity.get("address_hex") else 0.0
        use_bootstrap = identity.get("force_bootstrap") or bal < 101.0
        payload = {
            "arch_hash": arch_hash,
            "weight_root": weight_root,
            "nonce_hex": nonce_hex,
        }
        if kind == "seed":
            payload["miner_seed_hex"] = identity["miner_seed_hex"]
        else:
            payload["use_node_identity"] = True

        if use_bootstrap:
            res = http_json("POST", f"{base_url}/api/miner/bootstrap_commit", payload)
            if res.get("miner_address"):
                identity["address_hex"] = res["miner_address"]
            return res, "bootstrap_commit"
        res = http_json("POST", f"{base_url}/api/miner/commit", payload)
        if res.get("miner_address"):
            identity["address_hex"] = res["miner_address"]
        return res, "commit"

    res = http_json("POST", f"{base_url}/api/miner/commit", {
        "miner": identity["miner_name"],
        "arch_hash": arch_hash,
        "weight_root": weight_root,
        "nonce_hex": nonce_hex,
    })
    return res, "commit"


def submit_reveal(
    base_url: str,
    identity: Dict,
    noe_bytes: bytes,
    nonce_hex: str,
) -> Dict:
    payload = {
        "brain_base64": base64.b64encode(noe_bytes).decode("ascii"),
        "nonce_hex": nonce_hex,
    }
    if identity["kind"] == "seed":
        payload["miner_seed_hex"] = identity["miner_seed_hex"]
    elif identity["kind"] == "node_identity":
        payload["use_node_identity"] = True
    else:
        payload["miner"] = identity["miner_name"]
    return http_json("POST", f"{base_url}/api/miner/reveal", payload)


def maybe_auto_advance(base_url: str, status: Dict, auto_advance: bool, count: int) -> bool:
    """Advances blocks ONLY on -network devnet; refuses cleanly on testnet/mainnet."""
    if not auto_advance or count <= 0:
        return False
    if status.get("network") != "devnet":
        print(
            f"[INFO] --auto-advance is devnet-only and ignored on {status.get('network')} "
            "(blocks advance strictly via BFT consensus).",
            file=sys.stderr,
        )
        return False
    http_json("POST", f"{base_url}/api/block/produce", {"count": count})
    return True


def inspect_noe_file(path: str) -> Tuple[str, bytes, str, str]:
    """Reads any canonical .noe file (SPEC-001 or SPEC-002) and computes (name, raw, arch_hash, weight_root)."""
    with open(path, "rb") as f:
        raw = f.read()
    name, prog_bytes, tensors = decode_brain_noe(raw)
    _, arch_hash, weight_root = encode_brain_noe(name, prog_bytes, tensors)
    return name, raw, arch_hash, weight_root


def run_cli():
    ap = argparse.ArgumentParser(description="Noegesis External Python Miner SDK")
    ap.add_argument("--node", default="http://127.0.0.1:8090", help="Noegesis node HTTP URL")
    ap.add_argument("--miner", default="", help="Devnet account name (default PyTorchMiner on devnet; ignored on testnet/mainnet where local node identity is used)")
    ap.add_argument("--miner-seed-hex", default="", help="Optional 64-hex ML-DSA-65 seed (defaults to local node persisted identity on testnet/mainnet)")
    ap.add_argument("--bootstrap", action="store_true", help="Use SPEC-003 0-NOE micro-PoW free slot (auto-enabled on testnet/mainnet when balance < 101 NOE)")
    ap.add_argument("--train", default="WHITEPAPER.md", help="Local off-chain training corpus file (ignored when --submit-brain is set)")
    ap.add_argument("--submit-brain", default="", help="Optional path to an already compiled .noe binary to submit directly (skip built-in training)")
    ap.add_argument("--name", default="PythonSDK-KneserNey-Bigram", help="Submitted brain name")
    ap.add_argument("--auto-advance", action="store_true", help="Advance local devnet blocks automatically (devnet-only)")
    args = ap.parse_args()

    base = args.node.rstrip("/")

    # 1. Inspect live network & resolve network-appropriate identity/commit mode
    status = http_json("GET", f"{base}/api/status")
    identity = resolve_miner_identity(base, status, args.miner, args.miner_seed_hex, args.bootstrap)
    print(
        f"[1/6] Connected to {base} | Network: {status.get('network','devnet')} | Epoch {status['epoch']} "
        f"| Identity: {identity['label']} | Active Baseline: {status['baseline_name']} ({status['baseline_bits_per_byte']:.3f} bpb)"
    )
    if status.get("isolated"):
        print(f"[WARNING] {status.get('sync_warning')}", file=sys.stderr)

    # 2. Download baseline or inspect pre-compiled .noe
    if args.submit_brain:
        brain_name, noe_bytes, arch_hash, weight_root = inspect_noe_file(args.submit_brain)
        print(f"[2/6] Loaded pre-compiled .noe binary: {args.submit_brain} ({brain_name}, {len(noe_bytes)/1024:.1f} KiB)")
        print(f"[3/6] Verified hashes | ArchHash={arch_hash[:16]}... WeightRoot={weight_root[:16]}...")
    else:
        incumbent_noe = http_bytes(f"{base}/api/brain/download")
        print(f"[2/6] Downloaded current open-source baseline weights ({len(incumbent_noe)} bytes .noe)")

        with open(args.train, "rb") as f:
            corpus = f.read()
        prog, tensors = train_python_kn_bigram(corpus)
        noe_bytes, arch_hash, weight_root = encode_brain_noe(args.name, prog, tensors)
        print(f"[3/6] Trained & quantized {args.name} ({len(noe_bytes)/1024:.1f} KiB .noe) | ArchHash={arch_hash[:16]}... WeightRoot={weight_root[:16]}...")

    # Ensure we are in Commit window if --auto-advance (devnet-only)
    if args.auto_advance and status["height"] >= status["h_commit"]:
        rem = status["h_final"] - status["height"]
        if maybe_auto_advance(base, status, args.auto_advance, rem):
            status = http_json("GET", f"{base}/api/status")

    # 3. Anchor blind commitment BEFORE H_commit (auto-uses bootstrap_commit on zero-premine testnet/mainnet)
    nonce_hex = secrets.token_bytes(32).hex()
    c_res, mode_used = submit_commit(base, status, identity, arch_hash, weight_root, nonce_hex)
    if mode_used == "bootstrap_commit":
        print(
            f"[4/6] Zero-NOE Free-Slot Commitment anchored in Epoch {status['epoch']} "
            f"(miner={c_res.get('miner_short')}, {c_res.get('difficulty_bits')}-bit micro-PoW, tx={c_res['tx_id'][:16]}...)"
        )
    else:
        print(f"[4/6] Blind commitment anchored in Epoch {status['epoch']} (tx={c_res['tx_id'][:16]}...)")

    maybe_auto_advance(base, status, args.auto_advance, status["h_exam"] + 1 - status["height"])

    # 4. Verify post-cutoff exam exists after H_exam+1
    exam = http_json("GET", f"{base}/api/exam/current")
    if not exam.get("available"):
        print(
            f"[5/6] Commitment queued for Epoch {status['epoch']} (nonce={nonce_hex}). "
            f"Waiting for H_exam+1 (height #{status['h_exam'] + 1}); on local devnet re-run with --auto-advance."
        )
        return
    print(f"[5/6] Post-cutoff unseen exam live! FullHash={exam['full_hash'][:16]}...")

    # 5. Upload compiled .noe binary to Reveal window
    r_res = submit_reveal(base, identity, noe_bytes, nonce_hex)
    print(f"[6/6] Revealed .noe binary! Verified SPEC-001 Loss_int64={r_res['full_loss_int64']} ({r_res['bits_per_byte']:.3f} bpb)")

    if args.auto_advance:
        st2 = http_json("GET", f"{base}/api/status")
        if maybe_auto_advance(base, st2, args.auto_advance, st2["h_final"] - st2["height"]):
            st_final = http_json("GET", f"{base}/api/status")
            print(f"DONE -> Active Global Brain is now Gen #{st_final['generation']}: {st_final['baseline_name']} ({st_final['baseline_bits_per_byte']:.3f} bpb) | Total Minted: {st_final['total_minted_noe']:.2f} NOE")


def main():
    try:
        run_cli()
    except (NoegesisAPIError, FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
