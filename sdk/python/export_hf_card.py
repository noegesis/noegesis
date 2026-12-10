#!/usr/bin/env python3
"""
Noegesis -> HuggingFace Model Repo Exporter (Zero-Dependency Python 3)

Packages a Noegesis .noe brain (from a live node or local file) into a
HuggingFace Model Hub repository directory containing:
  - model.noe          : Canonical pure-integer SPEC-001/002 brain binary
  - model.safetensors  : Standard HuggingFace Safetensors export (I32 Q16.16 weights)
  - exam.bin           : Actual post-cutoff epoch exam bytes (when exported from --node)
                         so `noegesis-eval` reproduces the exact reported bits/byte
  - noegesis_proof.json: Client-verifiable on-chain provenance bundle (network, genesis_hash,
                         height, commit_tx_base64, reveal_tx_base64, finalized_header_hex,
                         finalized_qc, exam_hash; verify offline via `noegesis-verify-proof`)
  - README.md          : Honest HuggingFace Model Card (auto-labels DEVNET EXPORT / TESTNET /
                         UNVERIFIED LOCAL EXPORT; inherits upstream license instead of
                         hardcoding MIT)

Usage:
  # Recommended: export directly from a live node with on-chain provenance & exam.bin:
  python3 sdk/python/export_hf_card.py --node http://127.0.0.1:8090 --out ./hf-bundle --license apache-2.0

  # Export a local .noe file (marked UNVERIFIED — no on-chain proof):
  python3 sdk/python/export_hf_card.py --brain /tmp/hf_demo.noe --out ./hf-bundle --license apache-2.0
"""

import argparse
import base64
import hashlib
import json
import os
import re
import struct
import sys
import urllib.request
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import noegesis_miner as sdk


def compute_brain_hashes(prog_bytes: bytes, tensors: List[Tuple[int, int, List[int], int]]) -> Tuple[str, str]:
    return sdk.compute_brain_hashes(prog_bytes, tensors)


def write_safetensors_i32(
    path: str,
    tensors: List[Tuple[int, int, List[int], int]],
    metadata: Dict[str, str],
) -> int:
    """Writes a standard HuggingFace .safetensors binary file (dtype=I32) with zero deps."""
    header: Dict[str, object] = {"__metadata__": metadata}
    blobs = []
    offset = 0
    for idx, (rows, cols, vals, _fmt) in enumerate(tensors):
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
    pad = (8 - (len(header_bytes) % 8)) % 8
    header_bytes += b" " * pad

    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(header_bytes)))
        f.write(header_bytes)
        for b in blobs:
            f.write(b)
    return 8 + len(header_bytes) + offset


def detect_license_from_dir(directory: str) -> Optional[str]:
    """Extracts an upstream license identifier from README.md YAML frontmatter or config.json."""
    if not directory or not os.path.isdir(directory):
        return None
    readme = os.path.join(directory, "README.md")
    if os.path.isfile(readme):
        try:
            with open(readme, "r", encoding="utf-8", errors="ignore") as f:
                head = f.read(4096)
            if head.startswith("---"):
                end = head.find("\n---", 3)
                if end != -1:
                    fm = head[3:end]
                    m = re.search(r"^\s*license\s*:\s*([^\s#]+)", fm, flags=re.MULTILINE)
                    if m:
                        val = m.group(1).strip().strip("\"'")
                        if val:
                            return val
        except OSError:
            pass
    cfg = os.path.join(directory, "config.json")
    if os.path.isfile(cfg):
        try:
            with open(cfg, "r", encoding="utf-8") as f:
                data = json.load(f)
            lic = data.get("license")
            if isinstance(lic, str) and lic.strip():
                return lic.strip()
        except (OSError, json.JSONDecodeError):
            pass
    return None


def resolve_license(explicit: str, brain_path: str, source_dir: str) -> Tuple[str, str]:
    """
    Resolves model license without EVER hardcoding MIT for arbitrary weights.
    Returns (license_id, license_source).
    """
    if explicit and explicit.strip():
        return explicit.strip(), "cli_flag"
    if brain_path:
        meta_path = brain_path + ".meta.json"
        if os.path.isfile(meta_path):
            try:
                with open(meta_path, "r", encoding="utf-8") as f:
                    meta = json.load(f)
                lic = (meta.get("license") or "").strip()
                if lic and lic.lower() != "unknown":
                    return lic, f"sidecar:{os.path.basename(meta_path)}"
            except (OSError, json.JSONDecodeError):
                pass
        detected = detect_license_from_dir(os.path.dirname(os.path.abspath(brain_path)))
        if detected:
            return detected, "brain_dir_metadata"
    if source_dir:
        detected = detect_license_from_dir(source_dir)
        if detected:
            return detected, "source_dir_metadata"
    return "unknown", "undetected"


def build_model_card(
    *,
    name: str,
    tier: str,
    network: str,
    network_id: str,
    genesis_hash: str,
    height: Optional[int],
    epoch: Optional[int],
    generation: Optional[int],
    bpb: Optional[float],
    minted_noe: Optional[float],
    reveal_tx_id: str,
    commit_tx_id: str,
    finalized_block_hash: str,
    exam_hash: str,
    has_exam_bin: bool,
    has_qc: bool,
    verification_status: str,
    license_id: str,
    license_source: str,
    arch_hash: str,
    weight_root: str,
    file_sha256: str,
    noe_bytes_len: int,
    num_tensors: int,
    total_params: int,
    verify_command: str,
) -> str:
    yaml_lines = ["---"]
    if license_id and license_id.lower() != "unknown":
        yaml_lines.append(f"license: {license_id}")
    yaml_lines.extend([
        "tags:",
        "  - noegesis",
        "  - proof-of-intelligence",
        "  - pure-integer",
        "  - deterministic-vm",
        "library_name: noegesis",
        "---",
    ])
    yaml_header = "\n".join(yaml_lines)

    if verification_status == "unverified_local_export":
        badge = "[UNVERIFIED LOCAL EXPORT]"
        banner = (
            "> **UNVERIFIED LOCAL EXPORT**: This repository was exported from a local `.noe` file "
            "without on-chain block header, commitment transaction, or BFT QC verification. Do **not** "
            "treat any metadata below as an official Noegesis mainnet result."
        )
    else:
        badge = f"[{network.upper()} EXPORT · Gen #{generation}]"
        qc_note = (
            "On-chain `BlockHeader` hash and brain roots matched locally; verify the ML-DSA-65 `finalized_qc` "
            "and `commit_tx`/`reveal_tx` signatures offline with `noegesis-verify-proof noegesis_proof.json -genesis-file <genesis.json>` before trusting."
            if has_qc
            else "On-chain `BlockHeader` hash and brain roots matched locally (no BFT QuorumCertificate present; non-BFT/devnet export)."
        )
        banner = (
            f"> **{network.upper()} Export (`{verification_status}`)**: `{network_id}`, Genesis `{genesis_hash[:16]}...`, "
            f"Height `#{height}`. {qc_note}"
        )

    bpb_str = "Unverified (not evaluated on a verified exam)"
    if bpb is not None:
        ratio = 8.0 / max(bpb, 0.01)
        if verification_status == "unverified_local_export":
            bpb_str = f"`{bpb:.3f} bits/byte` (`{ratio:.2f}x`) — **UNVERIFIED (self-reported)**"
        else:
            bpb_str = f"**`{bpb:.3f} bits/byte`** (`{ratio:.2f}x` vs `8.000 bpb` uniform floor; reproduce with `noegesis-eval`)"

    minted_str = "N/A"
    if minted_noe is not None:
        if verification_status == "unverified_local_export":
            minted_str = f"`{minted_noe:,.2f} NOE` — **UNVERIFIED (self-reported)**"
        else:
            minted_str = f"`+{minted_noe:,.2f} NOE` (`{network}`)"

    proof_str = "None (local file export)"
    if finalized_block_hash:
        proof_str = (
            f"Block `{finalized_block_hash[:16]}...` "
            + ("(BFT QC bundled in `noegesis_proof.json`; verify ML-DSA-65 votes locally)" if has_qc else "(no BFT QC)")
        )

    license_notice = ""
    if license_id.lower() == "unknown":
        license_notice = (
            "\n> **License Notice**: Upstream license is `unknown` (omitted from YAML frontmatter so "
            "third-party weights are never mislabeled as MIT). Verify upstream redistribution and "
            "commercial terms before deploying (see `docs/CONTENT-LICENSE.md`, `WHITEPAPER.md` FAQ Q5 and Section 10).\n"
        )
    elif license_id.lower().startswith("cc-by-sa"):
        license_notice = (
            f"\n> **ShareAlike License Notice (`{license_id}`)**: This model carries a Creative Commons "
            "ShareAlike license. Downstream fine-tunes and derivative `.noe` weights may inherit ShareAlike "
            "obligations; preserve the `CC-BY-SA` license tag in both `<brain>.noe.meta.json` and downstream "
            "model cards (see `docs/CONTENT-LICENSE.md §2.1`).\n"
        )

    exam_line = (
        "- `exam.bin` — Post-cutoff epoch exam bytes exported from the node for exact local score reproduction.\n"
        if has_exam_bin
        else ""
    )

    return f"""{yaml_header}

# {name} — {badge} (`{tier}`)

{banner}
{license_notice}
This repository packages a `.noe` binary compiled for the Noegesis pure-integer deterministic virtual machine (`SPEC-001/002`). Scores are reproducible locally using `noegesis-eval` with zero floating-point arithmetic; no cross-platform benchmark claims are made beyond what you verify locally.

## Provenance Record (`noegesis_proof.json`)

| Field | Value |
| :--- | :--- |
| **Verification Status** | `{verification_status}` |
| **Network / Network ID** | `{network}` (`{network_id}`) |
| **Genesis Hash** | `{genesis_hash}` |
| **Chain Height / Epoch / Gen** | `#{height if height is not None else 'N/A'}` / `Ep {epoch if epoch is not None else 'N/A'}` / `Gen #{generation if generation is not None else 'N/A'}` |
| **Commit Tx ID** | `{commit_tx_id or 'N/A'}` |
| **Reveal Tx ID** | `{reveal_tx_id or 'N/A'}` |
| **Exam Hash** | `{exam_hash or 'N/A'}` |
| **Chain Proof (`SPEC-003 §5.3`)** | {proof_str} |
| **Reported Loss** | {bpb_str} |
| **Minted Reward** | {minted_str} |
| **License** | `{license_id}` *(source: `{license_source}`)* |
| **Architecture Hash (`ArchHash`)** | `{arch_hash}` |
| **Weight Merkle Root (`WeightRoot`)** | `{weight_root}` |
| **Canonical `.noe` SHA-256** | `{file_sha256}` |
| **Footprint / Params** | `{noe_bytes_len / 1024:.1f} KiB` · `{total_params:,}` `int32` params across `{num_tensors}` tensors |

## Reproduce Locally

```bash
git clone https://github.com/noegesis/noegesis.git && cd noegesis
{verify_command}
```

## Repository Contents

- `model.noe` — Canonical Noegesis binary executable brain (architecture bytecode + integer weights).
- `model.safetensors` — Standard HuggingFace Safetensors export (`I32` weights).
{exam_line}- `noegesis_proof.json` — Machine-readable on-chain provenance bundle (`network_id`, `genesis_hash`, `policy_hash`, `commit_tx_base64`, `reveal_tx_base64`, `finalized_header_hex`, `finalized_qc`, `ArchHash`, `WeightRoot`) for client-side verification per `SPEC-003 §5.3`.
"""


def verify_header_commitment(finalized_header_hex: str, finalized_block_hash: str, arch_hash: str, weight_root: str) -> None:
    """Independently checks canonical Wire v9 BlockHeader hash and baseline roots per SPEC-003 §5.3."""
    hdr_bytes = bytes.fromhex(finalized_header_hex)
    # Wire v9 BlockHeader.Encode() canonical layout (ledger/block.go):
    #   [0:8]     Height (be64)
    #   [8:40]    PrevHash (32)
    #   [40:48]   Epoch (be64)
    #   [48:56]   TimestampUnix (be64)
    #   [56:88]   TxRoot (32)
    #   [88:92]   TxCount (be32)
    #   [88:92]   TxCount (be32)
    #   [92:124]  EvidenceHash (32)
    #   [124:156] StateRoot (32)
    #   [156:188] ValidatorsHash (32)
    #   [188:220] NextValidatorsHash (32)
    #   [220:252] BaselineArchHash (32)
    #   [252:284] BaselineWeightRoot (32)
    #   [284:316] Proposer (32)
    #   optional  ExamRoot (32, when non-zero)
    #   optional  0xFF || be32(Round) (5, when Round > 0)
    if len(hdr_bytes) not in (316, 321, 348, 353):
        raise RuntimeError(f"Unexpected finalized_header_hex length {len(hdr_bytes)} (expected 316/321/348/353)")
    computed_hash = hashlib.sha256(b"noegesis/v0/block-header\x00" + hdr_bytes).hexdigest()
    if computed_hash != finalized_block_hash:
        raise RuntimeError(f"Header hash mismatch: computed {computed_hash} != reported {finalized_block_hash}")
    hdr_arch = hdr_bytes[220:252].hex()
    hdr_wroot = hdr_bytes[252:284].hex()
    if hdr_arch != arch_hash:
        raise RuntimeError(f"Header BaselineArchHash {hdr_arch} != model.noe ArchHash {arch_hash}")
    if hdr_wroot != weight_root:
        raise RuntimeError(f"Header BaselineWeightRoot {hdr_wroot} != model.noe WeightRoot {weight_root}")


def main():
    ap = argparse.ArgumentParser(description="Package a Noegesis .noe brain into an honest HuggingFace Model Repo")
    ap.add_argument("--brain", default="", help="Path to local .noe brain binary (exported as UNVERIFIED local export)")
    ap.add_argument("--node", default="", help="Live Noegesis node URL (exports active brain with client-verifiable on-chain header/tx/QC provenance per SPEC-003 §5.3)")
    ap.add_argument("--out", required=True, help="Output directory for HuggingFace repository files")
    ap.add_argument("--tier", default="Tier 1 — Desktop", help="Compute niche label")
    ap.add_argument("--gen", type=int, default=-1, help="Generation index to export from --node (default latest)")
    ap.add_argument("--license", default="", help="SPDX license identifier (e.g. apache-2.0, mit, llama3.1). Never defaults to MIT; auto-detected from sidecar/source-dir or marked 'unknown'")
    ap.add_argument("--source-dir", default="", help="Optional upstream HuggingFace model directory to inherit license metadata from")
    ap.add_argument("--require-license", action="store_true", help="Fail with exit code 1 if license cannot be determined")
    args = ap.parse_args()

    if not args.brain and not args.node:
        ap.error("specify either --brain <path.noe> or --node <http://host:port>")
    if args.brain and args.node:
        ap.error("specify only one of --brain or --node")

    license_id, license_source = resolve_license(args.license, args.brain, args.source_dir)
    if license_id.lower() == "unknown":
        if args.require_license:
            print("[ERROR] License could not be determined (--require-license set). Pass --license <spdx> or --source-dir <dir>.", file=sys.stderr)
            sys.exit(1)
        print("[WARNING] Upstream license could not be determined — marking license as 'unknown' (not MIT). Pass --license <spdx> if known.", file=sys.stderr)

    network = "local-unverified"
    network_id = "unverified"
    genesis_hash = "unverified"
    policy_hash = ""
    committee_mode = ""
    genesis_anchor = ""
    height: Optional[int] = None
    tip_hash = ""
    epoch: Optional[int] = None
    gen: Optional[int] = None
    bpb: Optional[float] = None
    minted: Optional[float] = None
    commit_tx_id = ""
    commit_block_height = 0
    commit_block_hash = ""
    commit_block_header_hex = ""
    commit_tx_base64 = ""
    commit_tx_proof: Optional[Dict] = None
    reveal_tx_id = ""
    reveal_block_height = 0
    reveal_block_hash = ""
    reveal_block_header_hex = ""
    reveal_tx_base64 = ""
    reveal_tx_proof: Optional[Dict] = None
    finalized_block_height = 0
    finalized_block_hash = ""
    finalized_header_hex = ""
    finalized_qc: Optional[Dict] = None
    validator_set_chain_proof: Optional[List[Dict]] = None
    exam_root = ""
    exam_hash = ""
    exam_bytes: Optional[bytes] = None
    verification_status = "unverified_local_export"

    if args.node:
        base_url = args.node.rstrip("/")
        q = f"?gen={args.gen}" if args.gen >= 0 else ""
        prov = sdk.http_json("GET", f"{base_url}/api/brain/provenance{q}")
        network = str(prov.get("network", "devnet"))
        network_id = str(prov.get("network_id", ""))
        genesis_hash = str(prov.get("genesis_hash", ""))
        policy_hash = str(prov.get("policy_hash", ""))
        committee_mode = str(prov.get("committee_mode", ""))
        genesis_anchor = str(prov.get("genesis_anchor", ""))
        height = int(prov.get("height", 0))
        tip_hash = str(prov.get("tip_hash", ""))
        epoch = int(prov.get("epoch", 0))
        gen = int(prov.get("generation", 0))
        bpb = float(prov.get("bits_per_byte", 8.0))
        minted = float(prov.get("minted_noe", 0.0))
        commit_tx_id = str(prov.get("commit_tx_id", ""))
        commit_block_height = int(prov.get("commit_block_height", 0))
        commit_block_hash = str(prov.get("commit_block_hash", ""))
        commit_block_header_hex = str(prov.get("commit_block_header_hex", ""))
        commit_tx_base64 = str(prov.get("commit_tx_base64", ""))
        commit_tx_proof = prov.get("commit_tx_proof")
        reveal_tx_id = str(prov.get("reveal_tx_id", ""))
        reveal_block_height = int(prov.get("reveal_block_height", 0))
        reveal_block_hash = str(prov.get("reveal_block_hash", ""))
        reveal_block_header_hex = str(prov.get("reveal_block_header_hex", ""))
        reveal_tx_base64 = str(prov.get("reveal_tx_base64", ""))
        reveal_tx_proof = prov.get("reveal_tx_proof")
        finalized_block_height = int(prov.get("finalized_block_height", 0))
        finalized_block_hash = str(prov.get("finalized_block_hash", ""))
        finalized_header_hex = str(prov.get("finalized_header_hex", ""))
        finalized_qc = prov.get("finalized_qc")
        validator_set_chain_proof = prov.get("validator_set_chain_proof")
        exam_root = str(prov.get("exam_root", ""))
        exam_hash = str(prov.get("exam_hash", ""))
        if prov.get("exam_base64"):
            exam_bytes = base64.b64decode(prov["exam_base64"])

        dl_q = f"?gen={gen}"
        with urllib.request.urlopen(f"{base_url}/api/brain/download{dl_q}", timeout=15) as resp:
            noe_bytes = resp.read()
    else:
        with open(args.brain, "rb") as f:
            noe_bytes = f.read()

    name, prog_bytes, tensors = sdk.decode_brain_noe(noe_bytes)
    arch_hash, weight_root = compute_brain_hashes(prog_bytes, tensors)
    file_sha256 = hashlib.sha256(noe_bytes).hexdigest()
    total_params = sum(len(vals) for _, _, vals, _ in tensors)

    if args.node:
        if prov.get("arch_hash") and prov["arch_hash"] != arch_hash:
            raise RuntimeError(f"Downloaded brain ArchHash {arch_hash} != provenance {prov['arch_hash']}")
        if prov.get("weight_root") and prov["weight_root"] != weight_root:
            raise RuntimeError(f"Downloaded brain WeightRoot {weight_root} != provenance {prov['weight_root']}")
        if not finalized_header_hex or not finalized_block_hash:
            raise RuntimeError("Provenance response missing finalized_header_hex or finalized_block_hash")
        verify_header_commitment(finalized_header_hex, finalized_block_hash, arch_hash, weight_root)
        # Pure-Python exporter verifies BlockHeader hash & brain roots locally; full ML-DSA-65
        # QC + tx signature verification requires the Go verifier against a trusted committee.
        verification_status = "header_hash_verified_qc_unverified"

    os.makedirs(args.out, exist_ok=True)
    noe_path = os.path.join(args.out, "model.noe")
    with open(noe_path, "wb") as f:
        f.write(noe_bytes)

    has_exam_bin = False
    if exam_bytes:
        exam_path = os.path.join(args.out, "exam.bin")
        with open(exam_path, "wb") as f:
            f.write(exam_bytes)
        has_exam_bin = True

    verify_command = (
        f"go run ./cmd/noegesis-eval -brain {os.path.join(args.out, 'model.noe')} -exam-file {os.path.join(args.out, 'exam.bin')} -tier desktop"
        if has_exam_bin
        else f"go run ./cmd/noegesis-eval -brain {os.path.join(args.out, 'model.noe')} -exam-file <your_eval_file> -tier desktop"
    )
    if args.node:
        verify_command += (
            f"\ngo run ./cmd/noegesis-verify-proof {os.path.join(args.out, 'noegesis_proof.json')} "
            f"-genesis-file <genesis.json>"
        )

    st_path = os.path.join(args.out, "model.safetensors")
    st_size = write_safetensors_i32(
        st_path,
        tensors,
        metadata={
            "format": "noegesis-q16.16",
            "brain_name": name,
            "network": network,
            "network_id": network_id,
            "genesis_hash": genesis_hash,
            "license": license_id,
            "arch_hash": arch_hash,
            "weight_root": weight_root,
            "generation": str(gen if gen is not None else "unknown"),
            "tier": args.tier,
        },
    )

    proof = {
        "protocol": "Noegesis (NOE)",
        "spec": "SPEC-001/002 Pure-Integer Deterministic VM",
        "verification_status": verification_status,
        "network": network,
        "network_id": network_id,
        "genesis_hash": genesis_hash,
        "policy_hash": policy_hash,
        "committee_mode": committee_mode,
        "genesis_anchor": genesis_anchor,
        "height": height,
        "tip_hash": tip_hash,
        "epoch": epoch,
        "generation": gen,
        "brain_name": name,
        "tier": args.tier,
        "license": license_id,
        "license_source": license_source,
        "unseen_bits_per_byte": bpb,
        "minted_noe": minted,
        "commit_tx_id": commit_tx_id,
        "commit_block_height": commit_block_height,
        "commit_block_hash": commit_block_hash,
        "commit_block_header_hex": commit_block_header_hex,
        "commit_tx_base64": commit_tx_base64,
        "commit_tx_proof": commit_tx_proof,
        "reveal_tx_id": reveal_tx_id,
        "reveal_block_height": reveal_block_height,
        "reveal_block_hash": reveal_block_hash,
        "reveal_block_header_hex": reveal_block_header_hex,
        "reveal_tx_base64": reveal_tx_base64,
        "reveal_tx_proof": reveal_tx_proof,
        "finalized_block_height": finalized_block_height,
        "finalized_block_hash": finalized_block_hash,
        "finalized_header_hex": finalized_header_hex,
        "finalized_qc": finalized_qc,
        "validator_set_chain_proof": validator_set_chain_proof,
        "exam_root": exam_root,
        "exam_hash": exam_hash,
        "exam_bundled": has_exam_bin,
        "arch_hash": arch_hash,
        "weight_root": weight_root,
        "model_noe_sha256": file_sha256,
        "model_noe_bytes": len(noe_bytes),
        "tensor_count": len(tensors),
        "total_params_i32": total_params,
        "verify_command": verify_command,
    }
    proof_path = os.path.join(args.out, "noegesis_proof.json")
    with open(proof_path, "w", encoding="utf-8") as f:
        json.dump(proof, f, indent=2)
        f.write("\n")

    card = build_model_card(
        name=name,
        tier=args.tier,
        network=network,
        network_id=network_id,
        genesis_hash=genesis_hash,
        height=height,
        epoch=epoch,
        generation=gen,
        bpb=bpb,
        minted_noe=minted,
        reveal_tx_id=reveal_tx_id,
        commit_tx_id=commit_tx_id,
        finalized_block_hash=finalized_block_hash,
        exam_hash=exam_hash,
        has_exam_bin=has_exam_bin,
        has_qc=finalized_qc is not None,
        verification_status=verification_status,
        license_id=license_id,
        license_source=license_source,
        arch_hash=arch_hash,
        weight_root=weight_root,
        file_sha256=file_sha256,
        noe_bytes_len=len(noe_bytes),
        num_tensors=len(tensors),
        total_params=total_params,
        verify_command=verify_command,
    )
    readme_path = os.path.join(args.out, "README.md")
    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(card)

    print(f"Exported HuggingFace Model Repo -> {args.out}")
    print(f"  Status      : {verification_status} (network={network}, license={license_id})")
    print(f"  Brain       : {name}" + (f" (Gen #{gen}, {bpb:.3f} bpb)" if bpb is not None else ""))
    print(f"  GenesisHash : {genesis_hash}")
    print(f"  ArchHash    : {arch_hash}")
    print(f"  WeightRoot  : {weight_root}")
    extra = ", exam.bin" if has_exam_bin else ""
    print(f"  Files       : model.noe ({len(noe_bytes)/1024:.1f} KiB), model.safetensors ({st_size/1024:.1f} KiB){extra}, noegesis_proof.json, README.md")
    print(f"  Verify CLI  : {verify_command}")
    print(f"  Publish CLI : huggingface-cli upload <your-hf-username>/<your-model-repo> {args.out} . --repo-type model")


if __name__ == "__main__":
    main()
