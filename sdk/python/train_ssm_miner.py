#!/usr/bin/env python3
"""
Noegesis Open-Source Ratchet Miner: Recurrent State-Space Residual Trainer
(PyTorch GPU/CPU auto-accelerated + Zero-Dependency Pure-Python 3 fallback)

Demonstrates the true Open-Source Ratchet in action:
  1. Downloads the current winning open-source baseline M_{t-1}.noe from a live node
  2. Extracts its 256x256 base transition table (if present) as a free starting floor
  3. Attaches a NEW Recurrent State-Space Residual architecture on top of it:
         logits_t = Bigram[x_t] + W_out * h_{t-1} + b_out
         h_t      = clamp((h_{t-1} >> 1) + E[x_t], -2.0, 2.0)
  4. Trains the recurrent state-space branch off-chain (PyTorch AdamW if torch is
     installed, otherwise zero-dep pure-Python mini-batch cross-entropy SGD)
  5. Quantizes to Q16.16 SPEC-001 .noe binary, commits blindly before H_commit,
     reveals after H_exam, smashes through the 5.0 bpb barrier, and mints NOE!

Usage:
  # Local solo-validator devnet (`noegesis-node -network devnet -dev-solo-validator -data-dir ./data-devnet`):
  noegesis-wallet devnet-key -name Alice -out /tmp/alice.json
  python3 sdk/python/train_ssm_miner.py --node http://127.0.0.1:8090 --wallet /tmp/alice.json --train WHITEPAPER.md,README.md
"""

import argparse
import base64
import math
import os
import random
import secrets
import sys
import time
import urllib.request
from typing import List, Tuple

# Import shared canonical SPEC-001 / .noe codec from sibling SDK module
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import noegesis_miner as sdk


def build_structured_byte_embeddings(state_dim: int = 32) -> List[List[float]]:
    """
    Constructs well-conditioned byte-level state embeddings E (256 x state_dim)
    combining semantic byte classes (ASCII letters, digits, whitespace, code
    brackets, Markdown/LaTeX syntax, UTF-8 multibyte) with high-frequency char
    indicators and deterministic orthogonal hash projections.
    """
    E = [[0.0] * state_dim for _ in range(256)]
    freq_chars = b" etaoinshrdlcumw"  # 16 most frequent English/code bytes

    rng = 0x517CC1B727220A95
    def next_f() -> float:
        nonlocal rng
        rng = (rng ^ ((rng << 13) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
        rng = (rng ^ (rng >> 7)) & 0xFFFFFFFFFFFFFFFF
        rng = (rng ^ ((rng << 17) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
        return ((rng & 0xFFFFFF) / float(0x1000000) - 0.5) * 0.45

    for b in range(256):
        vec = E[b]
        # Channels 0..7: structural byte classes
        if 97 <= b <= 122:
            vec[0] = 0.85  # lowercase
        elif 65 <= b <= 90:
            vec[1] = 0.85  # uppercase
        elif 48 <= b <= 57:
            vec[2] = 0.85  # digit
        elif b in (32, 9):
            vec[3] = 0.85  # space/tab
        elif b in (10, 13):
            vec[4] = 0.90  # newline
        elif b in b"()[]{}:;=+-*/<>.,":
            vec[5] = 0.85  # code/math punctuation
        elif b in b"#`*_|$\\":
            vec[6] = 0.85  # markdown/latex control
        elif b >= 128:
            vec[7] = 0.90  # UTF-8 multibyte (e.g. CJK)

        # Channels 8..23: top-16 high-frequency byte indicators (trigram/word context)
        idx = freq_chars.find(bytes([b]))
        if idx >= 0 and 8 + idx < state_dim:
            vec[8 + idx] = 0.95

        # Remaining channels: deterministic dense hash projections
        for j in range(24, state_dim):
            vec[j] = next_f()
    return E


def train_ssm_pytorch(
    base_bigram_q16: List[int],
    train_bytes: bytes,
    state_dim: int = 32,
    epochs: int = 4,
    lr: float = 0.02,
) -> Tuple[List[int], List[int], List[int], List[int]]:
    """PyTorch accelerated trainer (CUDA / Apple MPS / CPU) using AdamW."""
    import torch
    import torch.nn.functional as F

    device = (
        "cuda" if torch.cuda.is_available()
        else ("mps" if hasattr(torch.backends, "mps") and torch.backends.mps.is_available() else "cpu")
    )
    print(f"    [Backend] PyTorch {torch.__version__} on {device}")

    V = 256
    base_t = torch.tensor(base_bigram_q16, dtype=torch.float32, device=device).view(V, V) / float(sdk.SCALE)
    E_init = build_structured_byte_embeddings(state_dim)
    E = torch.tensor(E_init, dtype=torch.float32, device=device, requires_grad=True)
    W_out = torch.zeros((V, state_dim), dtype=torch.float32, device=device, requires_grad=True)
    b_out = torch.zeros(V, dtype=torch.float32, device=device, requires_grad=True)
    opt = torch.optim.AdamW([W_out, b_out, E], lr=lr, weight_decay=1e-3)

    data = list(train_bytes[:30000])
    # Precompute unrolled chunked states with fast vectorized BPTT
    chunk = 128
    for ep in range(epochs):
        h = torch.zeros(state_dim, dtype=torch.float32, device=device)
        for start in range(0, len(data) - 2, chunk):
            end = min(start + chunk, len(data) - 1)
            xs = data[start:end]
            ys = torch.tensor(data[start + 1:end + 1], dtype=torch.long, device=device)
            hs = []
            h_cur = h.detach()
            for x in xs:
                hs.append(h_cur)
                h_cur = torch.clamp(0.5 * h_cur + E[x], -2.0, 2.0)
            h = h_cur.detach()
            H = torch.stack(hs, dim=0)  # [T, D]
            x_idx = torch.tensor(xs, dtype=torch.long, device=device)
            logits = base_t[x_idx] + H @ W_out.T + b_out
            loss = F.cross_entropy(logits, ys)
            opt.zero_grad()
            loss.backward()
            opt.step()

    e_q16 = [sdk.quantize_q16(v) for v in E.detach().cpu().reshape(-1).tolist()]
    w_q16 = [sdk.quantize_q16(v) for v in W_out.detach().cpu().reshape(-1).tolist()]
    b_q16 = [sdk.quantize_q16(v) for v in b_out.detach().cpu().tolist()]
    return base_bigram_q16, e_q16, w_q16, b_q16


def train_ssm_pure_python(
    base_bigram_q16: List[int],
    train_bytes: bytes,
    state_dim: int = 32,
    epochs: int = 3,
    lr: float = 0.55,
    l2: float = 8e-4,
    seed: int = 0,
) -> Tuple[List[int], List[int], List[int], List[int]]:
    """
    Zero-dependency pure-Python mini-batch cross-entropy SGD trainer.
    Note: Floating-point training here is strictly off-chain and does NOT affect
    consensus determinism—weights are quantized into Q16.16 int32 before submission
    and verified bit-identically by Go's pure-integer evalvm.
    """
    print(
        "    [Backend] PyTorch not installed — using Pure Python 3 zero-dependency mini-batch SGD (~30-50s on CPU).\n"
        "              Tip: PyTorch (`pip3 install torch`) is optional (~10-20x faster); off-chain float training never affects integer VM consensus."
    )
    V = 256
    D = state_dim
    base = [q / float(sdk.SCALE) for q in base_bigram_q16]
    E = build_structured_byte_embeddings(D)

    # Focus gradient updates on bytes that actually occur in training corpus (typically ~95 ASCII + UTF-8 bytes)
    observed = sorted(set(train_bytes))
    n_obs = len(observed)
    obs_idx = {b: i for i, b in enumerate(observed)}

    # Compact weight matrices for observed targets
    W = [[0.0] * D for _ in range(n_obs)]
    B = [0.0] * n_obs
    gW = [[0.0] * D for _ in range(n_obs)]
    gB = [0.0] * n_obs

    limit = min(len(train_bytes) - 1, 24000)
    # Precompute deterministic recurrent history states h_{t-1} once!
    H_states = []
    h = [0.0] * D
    for t in range(limit):
        H_states.append(tuple(h))
        e_row = E[train_bytes[t]]
        for j in range(D):
            v = 0.5 * h[j] + e_row[j]
            if v > 2.0:
                v = 2.0
            elif v < -2.0:
                v = -2.0
            h[j] = v

    batch_size = 64
    exp_fn = math.exp

    rng = random.Random(seed) if seed else None
    indices = list(range(limit))
    for ep in range(epochs):
        if rng is not None:
            rng.shuffle(indices)
        cur_lr = lr / (1.0 + 0.3 * ep)
        bc = 0
        for t in indices:
            cur_b = train_bytes[t]
            tgt_i = obs_idx[train_bytes[t + 1]]
            ht = H_states[t]
            b_off = cur_b * V

            # Forward logits over observed vocab
            logits = [0.0] * n_obs
            max_l = -1e30
            for i in range(n_obs):
                k = observed[i]
                w_row = W[i]
                dot = base[b_off + k] + B[i]
                for j in range(D):
                    hj = ht[j]
                    if hj != 0.0:
                        dot += w_row[j] * hj
                logits[i] = dot
                if dot > max_l:
                    max_l = dot

            sum_e = 0.0
            probs = [0.0] * n_obs
            for i in range(n_obs):
                e = exp_fn(logits[i] - max_l)
                probs[i] = e
                sum_e += e
            inv_s = 1.0 / sum_e

            for i in range(n_obs):
                g = probs[i] * inv_s
                if i == tgt_i:
                    g -= 1.0
                if -2e-3 < g < 2e-3:
                    continue
                gB[i] += g
                gw_row = gW[i]
                for j in range(D):
                    hj = ht[j]
                    if hj != 0.0:
                        gw_row[j] += g * hj

            bc += 1
            if bc == batch_size:
                inv_b = 1.0 / bc
                for i in range(n_obs):
                    B[i] -= cur_lr * (gB[i] * inv_b + l2 * B[i])
                    gB[i] = 0.0
                    w_row = W[i]
                    gw_row = gW[i]
                    for j in range(D):
                        w_row[j] -= cur_lr * (gw_row[j] * inv_b + l2 * w_row[j])
                        gw_row[j] = 0.0
                bc = 0

        if bc > 0:
            inv_b = 1.0 / bc
            for i in range(n_obs):
                B[i] -= cur_lr * (gB[i] * inv_b + l2 * B[i])
                gB[i] = 0.0
                w_row = W[i]
                gw_row = gW[i]
                for j in range(D):
                    w_row[j] -= cur_lr * (gw_row[j] * inv_b + l2 * w_row[j])
                    gw_row[j] = 0.0

    # Expand back to full 256-byte Q16.16 tensors
    e_q16 = [sdk.quantize_q16(v) for row in E for v in row]
    w_full = [0] * (V * D)
    b_full = [0] * V
    for i, k in enumerate(observed):
        b_full[k] = sdk.quantize_q16(B[i])
        base_idx = k * D
        for j in range(D):
            w_full[base_idx + j] = sdk.quantize_q16(W[i][j])
    return base_bigram_q16, e_q16, w_full, b_full


def run_cli():
    ap = argparse.ArgumentParser(
        description="Noegesis Open-Source Ratchet Recurrent SSM Miner",
        epilog=(
            "On-Chain Content License Policy: submitted weights are permanently replicated across the network. "
            "See docs/CONTENT-LICENSE.md (unknown or unlisted licenses are blocked on testnet/mainnet and warn-only on devnet)."
        ),
    )
    ap.add_argument("--node", default="http://127.0.0.1:8090", help="Live Noegesis node URL")
    ap.add_argument("--wallet", default="", help="Local 0600 ML-DSA-65 wallet JSON file for client-side signing via noegesis-wallet (required on all networks; defaults to ~/.noegesis/wallet.json if present)")
    ap.add_argument("--wallet-bin", default="", help="Optional path to noegesis-wallet binary (auto-detected from PATH or `go run`)")
    ap.add_argument("--bootstrap", action="store_true", help="Use SPEC-003 0-NOE micro-PoW free slot (auto-enabled when balance < 101 NOE)")
    ap.add_argument("--train", default="", help="Comma-separated off-chain training corpus files (required unless --resume is set)")
    ap.add_argument("--license", default="", help="SPDX license identifier for the submitted weights (e.g. MIT, Apache-2.0; required on testnet/mainnet unless --i-have-redistribution-rights is set). See docs/CONTENT-LICENSE.md")
    ap.add_argument("--i-have-redistribution-rights", dest="attested_license", metavar="SPDX", default="", help="Explicitly attest legal redistribution rights under a non-unknown SPDX identifier (overrides missing/unknown license on testnet/mainnet; submitter bears sole responsibility)")
    ap.add_argument("--name", default="PythonSSM-RecurrentResidual-v2", help="New evolved brain name")
    ap.add_argument("--state-dim", type=int, default=32, help="Recurrent state vector dimension")
    ap.add_argument("--state-file", default=sdk.default_pending_state_path(), help="Path to persist pending reveal state (mode 0600)")
    ap.add_argument("--resume", action="store_true", help="Resume a previously committed pending reveal from --state-file")
    ap.add_argument("--wait-timeout", type=float, default=30.0, help="Seconds to wait for BFT blocks to advance before failing")
    ap.add_argument("--min-commit-blocks", type=int, default=2, help="Minimum remaining blocks before H_commit required to submit in current epoch (otherwise waits for next epoch)")
    args = ap.parse_args()

    t0 = time.time()
    base_url = args.node.rstrip("/")

    # 1. Preflight checks BEFORE training (wallet, license policy, Bech32m balance, --train files, window status)
    status = sdk.http_json("GET", f"{base_url}/api/status")
    identity = sdk.resolve_miner_identity(base_url, status, "", args.wallet, args.wallet_bin, args.bootstrap)
    preflight = sdk.preflight_miner_checks(
        base_url,
        status,
        identity,
        train_files=[p.strip() for p in args.train.split(",") if p.strip()],
        license_id=args.license,
        attested_license=args.attested_license,
        resume=args.resume,
    )
    print(
        f"[1/6] Live Node ({status.get('network','devnet')}): Epoch {status['epoch']} "
        f"(height #{preflight['height']}/H_commit #{preflight['h_commit']}) | Identity: {identity['label']} "
        f"| Balance: {preflight['balance_noe']:.2f} NOE ({preflight['commit_mode']}) "
        f"| Incumbent Gen #{status['generation']} {status['baseline_name']} ({status['baseline_bits_per_byte']:.3f} bpb)"
    )
    if status.get("isolated"):
        print(f"[WARNING] {status.get('sync_warning')}", file=sys.stderr)

    if args.resume:
        pending = sdk.load_pending_reveal(args.state_file)
        with open(pending["brain_path"], "rb") as bf:
            noe_bytes = bf.read()
        target_epoch = int(pending["epoch"])
        print(f"[RESUME] Loaded pending Epoch {target_epoch} commit (tx={pending['commit_tx_id'][:16]}..., brain={pending['brain_path']})")
        if pending.get("commit_tx_id"):
            sdk.wait_for_tx_included(base_url, pending["commit_tx_id"], wait_seconds=args.wait_timeout, label="commit")
        exam = sdk.wait_for_exam_available(base_url, target_epoch, int(pending["h_exam"]) + 1, wait_seconds=args.wait_timeout)
        print(f"[5/6] Post-cutoff unseen exam live! FullHash={exam['full_hash'][:16]}...")
        r_res = sdk.submit_reveal(base_url, identity, noe_bytes, pending["nonce_hex"])
        print(f"[6/6] Revealed .noe binary! Verified SPEC-001 Loss_int64={r_res['full_loss_int64']} ({r_res['bits_per_byte']:.3f} bpb)")
        if r_res.get("tx_id"):
            sdk.wait_for_tx_included(base_url, r_res["tx_id"], wait_seconds=args.wait_timeout, label="reveal")
        st_final = sdk.wait_for_epoch_finalize(base_url, target_epoch, int(pending["h_final"]), wait_seconds=args.wait_timeout)
        sdk.clear_pending_reveal(args.state_file, pending)
        print(f"DONE -> Active Global Brain is now Gen #{st_final['generation']}: {st_final['baseline_name']} ({st_final['baseline_bits_per_byte']:.3f} bpb) | Total Minted: {st_final['total_minted_noe']:.2f} NOE")
        return

    incumbent_noe = sdk.http_bytes(f"{base_url}/api/brain/download")
    inc_name, _, inc_tensors = sdk.decode_brain_noe(incumbent_noe)
    print(f"[2/6] Downloaded open-source baseline {inc_name}.noe ({len(incumbent_noe)/1024:.1f} KiB) — Open-Source Ratchet starting floor!")

    # Load off-chain training corpus (NEVER touches unseen held-out exam!)
    corpus = bytearray()
    for path in preflight["train_files"]:
        with open(path, "rb") as f:
            if corpus:
                corpus.append(10)
            corpus.extend(f.read())

    # Reuse incumbent 256x256 bigram weights if available, otherwise compute Kneser-Ney base
    if inc_tensors and inc_tensors[0][0] == 256 and inc_tensors[0][1] == 256:
        base_bigram_q16 = inc_tensors[0][2]
        print("      Reusing incumbent 256x256 weights directly from downloaded .noe!")
    else:
        _, kn_tensors = sdk.train_python_kn_bigram(bytes(corpus))
        base_bigram_q16 = kn_tensors[0][2]

    # 2. Train Recurrent State-Space Residual branch on top of incumbent weights
    print(f"[3/6] Training Recurrent State-Space Residual (state_dim={args.state_dim}) on {len(corpus)} off-chain bytes...")
    try:
        import torch  # noqa: F401
        w0, w1, w2, w3 = train_ssm_pytorch(base_bigram_q16, bytes(corpus), state_dim=args.state_dim)
    except ImportError:
        w0, w1, w2, w3 = train_ssm_pure_python(base_bigram_q16, bytes(corpus), state_dim=args.state_dim)

    D = args.state_dim
    prog = sdk.encode_program(
        vocab_size=256,
        reg_dims=[D, D, 256, 256, 256],
        state_regs=[1],
        output_reg=4,
        instructions=[
            (sdk.OP_EMBED_LOOKUP, 2, 0, 0, 0, 0, 0, 0),                       # r2 = Bigram[x_t]
            (sdk.OP_MATVEC,       3, 1, 0, 2, 0, 0, 0),                       # r3 = W_out * h_{t-1}
            (sdk.OP_VEC_ADD,      4, 2, 3, 0, 0, 0, 0),                       # r4 = Bigram + Residual
            (sdk.OP_ADD_BIAS,     4, 0, 0, 3, 0, 0, 0),                       # r4 += b_out
            (sdk.OP_EMBED_LOOKUP, 0, 0, 0, 1, 0, 0, 0),                       # r0 = E[x_t]
            (sdk.OP_SCALE_SHIFT,  1, 0, 0, 0, 0, 0, 1),                       # h = h >> 1
            (sdk.OP_VEC_ADD,      1, 1, 0, 0, 0, 0, 0),                       # h = (h>>1) + E[x_t]
            (sdk.OP_CLAMP,        1, 0, 0, 0, -2 * sdk.SCALE, 2 * sdk.SCALE, 0),
        ],
    )
    tensors = [
        (256, 256, w0, sdk.TENSOR_FORMAT_DENSE_Q16),
        (256, D, w1, sdk.TENSOR_FORMAT_DENSE_Q16),
        (256, D, w2, sdk.TENSOR_FORMAT_DENSE_Q16),
        (1, 256, w3, sdk.TENSOR_FORMAT_DENSE_Q16),
    ]
    noe_bytes, arch_hash, weight_root = sdk.encode_brain_noe(args.name, prog, tensors)
    print(f"      Compiled {args.name}.noe ({len(noe_bytes)/1024:.1f} KiB) in {time.time()-t0:.2f}s | ArchHash={arch_hash[:16]}...")

    # Ensure we are in an open Commit window with safety margin (unified across devnet/testnet/mainnet)
    status = sdk.wait_for_commit_window(base_url, wait_seconds=args.wait_timeout, min_blocks_remaining=args.min_commit_blocks)

    # 3. Blind Commitment before H_commit (auto-selects bootstrap_commit when balance < 101 NOE)
    nonce_hex = secrets.token_bytes(32).hex()
    c_res, mode_used = sdk.submit_commit(base_url, status, identity, arch_hash, weight_root, nonce_hex)
    pending = sdk.save_pending_reveal(
        args.state_file,
        base_url=base_url,
        identity=identity,
        status=status,
        commit_res=c_res,
        mode_used=mode_used,
        brain_name=args.name,
        noe_bytes=noe_bytes,
        arch_hash=arch_hash,
        weight_root=weight_root,
        nonce_hex=nonce_hex,
    )
    if mode_used == "bootstrap_commit":
        print(
            f"[4/6] Zero-NOE Free-Slot Commitment anchored in Epoch {status['epoch']} "
            f"(miner={c_res.get('miner_short')}, {c_res.get('difficulty_bits')}-bit micro-PoW, tx={c_res['tx_id'][:16]}...)"
        )
    else:
        print(f"[4/6] Blind commitment anchored in Epoch {status['epoch']} (tx={c_res['tx_id'][:16]}...)")

    if c_res.get("tx_id"):
        inc_rec = sdk.wait_for_tx_included(base_url, c_res["tx_id"], wait_seconds=args.wait_timeout, label="commit")
        print(f"      Commit confirmed on-chain at block #{inc_rec.get('block_height')} (resume state saved: {args.state_file})")

    # 4. Wait for post-cutoff unseen exam (fails non-zero if chain is stalled)
    exam = sdk.wait_for_exam_available(base_url, status["epoch"], status["h_exam"] + 1, wait_seconds=args.wait_timeout)
    print(f"[5/6] Post-cutoff unseen exam live! FullHash={exam['full_hash'][:16]}...")

    # 5. Upload compiled .noe binary to Reveal window and wait for H_final settlement
    r_res = sdk.submit_reveal(base_url, identity, noe_bytes, nonce_hex)
    print(f"[6/6] Revealed .noe binary! Verified SPEC-001 Loss_int64={r_res['full_loss_int64']} ({r_res['bits_per_byte']:.3f} bpb)")

    if r_res.get("tx_id"):
        rev_inc = sdk.wait_for_tx_included(base_url, r_res["tx_id"], wait_seconds=args.wait_timeout, label="reveal")
        print(f"      Reveal confirmed on-chain at block #{rev_inc.get('block_height')}")
    st_final = sdk.wait_for_epoch_finalize(base_url, status["epoch"], status["h_final"], wait_seconds=args.wait_timeout)
    sdk.clear_pending_reveal(args.state_file, pending)
    print(f"DONE -> Active Global Brain is now Gen #{st_final['generation']}: {st_final['baseline_name']} ({st_final['baseline_bits_per_byte']:.3f} bpb) | Total Minted: {st_final['total_minted_noe']:.2f} NOE")


def main():
    try:
        run_cli()
    except (sdk.NoegesisAPIError, FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
