#!/usr/bin/env python3
"""
Noegesis Autonomous RSI (Recursive Self-Improvement) Evolutionary Miner Agent
(Zero-Dependency Python 3)

Demonstrates a complete, autonomous multi-generation evolutionary loop on top
of a live Noegesis node without human intervention:

  Each round:
    1. SELF-INSPECT: Downloads the current global open-source champion M_{t-1}.noe
       and inspects its SPEC-001 bytecode, tensor shapes, and live NOE balance.
    2. SELF-MUTATE & ARCHITECTURAL SEARCH:
         - Gen 0 (Uniform/Unigram) -> Mutates to Kneser-Ney Bigram (256x256)
         - Gen 1 (Bigram)          -> Preserves 256 KiB Bigram tensor (for CAS
           dedup) and mutates bytecode to Single-Scale Recurrent SSM (h_t >> 1)
         - Gen 2 (Single-Scale SSM)-> Mutates bytecode to Dual-Timescale
           Multi-Horizon State-Space Brain (h_fast >> 1 + h_slow >> 2) with
           expanded latent memory, trained jointly over multi-scale history!
         - Gen 3+ (Dual-Timescale) -> Searches deeper regularization / scale
           mutations and self-disciplines (skips submission if local held-out
           validation loss does not strictly beat the incumbent!).
    3. LOCAL HELD-OUT GATE: Evaluates both incumbent and mutated candidate on a
       strictly held-out local validation slice before risking its NOE bond.
    4. COMMIT -> WAIT FOR ARROW OF TIME (H_exam) -> REVEAL -> MINT NOE -> REPEAT!

Usage:
  # Local solo-validator devnet (`noegesis-node -network devnet -dev-solo-validator -data-dir ./data-devnet`):
  noegesis-wallet devnet-key -name Alice -out /tmp/alice.json
  python3 sdk/python/rsi_agent.py --node http://127.0.0.1:8090 --wallet /tmp/alice.json --train WHITEPAPER.md,README.md --rounds 3
"""

import argparse
import base64
import math
import os
import secrets
import sys
import time
import urllib.request
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import noegesis_miner as sdk
import train_ssm_miner as ssm


def build_slow_byte_embeddings(state_dim: int = 24) -> List[List[float]]:
    """
    Constructs slow-timescale byte embeddings focused on clause/word/code-block
    structure (whitespace boundaries, punctuation, markdown/code delimiters,
    vowel/consonant clusters, and orthogonal hash projections).
    """
    E = [[0.0] * state_dim for _ in range(256)]
    markers = b" \n\t.,:;()[]{}=+-*/#`\"'<>_\\"

    rng = 0x9E3779B97F4A7C15
    def next_f() -> float:
        nonlocal rng
        rng = (rng ^ ((rng << 13) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
        rng = (rng ^ (rng >> 7)) & 0xFFFFFFFFFFFFFFFF
        rng = (rng ^ ((rng << 17) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
        return ((rng & 0xFFFFFF) / float(0x1000000) - 0.5) * 0.40

    for b in range(256):
        vec = E[b]
        if b in b"aeiouAEIOU":
            vec[0] = 0.70
        elif (65 <= b <= 90) or (97 <= b <= 122):
            vec[1] = 0.60
        elif 48 <= b <= 57:
            vec[2] = 0.85
        elif b >= 128:
            vec[3] = 0.90

        idx = markers.find(bytes([b]))
        if idx >= 0 and 4 + (idx % max(1, min(12, state_dim - 4))) < state_dim:
            vec[4 + (idx % min(12, state_dim - 4))] = 0.90

        for j in range(min(16, state_dim), state_dim):
            vec[j] = next_f()
    return E


def eval_bigram_val_bpb(base_q16: List[int], val_bytes: bytes) -> float:
    """Fast local held-out validation bits/byte for a 256x256 Bigram baseline."""
    V = 256
    inv_scale = 1.0 / float(sdk.SCALE)
    total_nats = 0.0
    n = len(val_bytes) - 1
    for t in range(n):
        off = val_bytes[t] * V
        tgt = val_bytes[t + 1]
        row = [base_q16[off + k] * inv_scale for k in range(V)]
        mx = max(row)
        s = sum(math.exp(v - mx) for v in row)
        total_nats += math.log(s) - (row[tgt] - mx)
    return (total_nats / max(1, n)) / math.log(2.0)


def eval_single_ssm_val_bpb(
    base_q16: List[int],
    e_q16: List[int],
    w_q16: List[int],
    b_q16: List[int],
    D: int,
    val_bytes: bytes,
) -> float:
    """Exact local held-out validation bits/byte for a single-scale SSM."""
    V = 256
    inv_s = 1.0 / float(sdk.SCALE)
    h = [0.0] * D
    total_nats = 0.0
    n = len(val_bytes) - 1
    for t in range(n):
        x = val_bytes[t]
        tgt = val_bytes[t + 1]
        off = x * V
        logits = [0.0] * V
        mx = -1e30
        for k in range(V):
            dot = (base_q16[off + k] + b_q16[k]) * inv_s
            w_off = k * D
            for j in range(D):
                hj = h[j]
                if hj != 0.0:
                    dot += (w_q16[w_off + j] * inv_s) * hj
            logits[k] = dot
            if dot > mx:
                mx = dot
        s = sum(math.exp(v - mx) for v in logits)
        total_nats += math.log(s) - (logits[tgt] - mx)

        e_off = x * D
        for j in range(D):
            v = 0.5 * h[j] + e_q16[e_off + j] * inv_s
            if v > 2.0:
                v = 2.0
            elif v < -2.0:
                v = -2.0
            h[j] = v
    return (total_nats / max(1, n)) / math.log(2.0)


def train_dual_timescale_ssm(
    base_bigram_q16: List[int],
    train_bytes: bytes,
    d_fast: int = 24,
    d_slow: int = 24,
    epochs: int = 3,
    lr: float = 0.50,
    l2: float = 6e-4,
) -> Tuple[List[int], List[int], List[int], List[int], List[int], List[int]]:
    """
    Trains a Dual-Timescale Multi-Horizon Recurrent State-Space Residual brain:
        logits_t = Bigram[x_t] + W_fast * h_fast_{t-1} + W_slow * h_slow_{t-1} + b
        h_fast_t = clamp((h_fast_{t-1} >> 1) + E_fast[x_t], -2.0, 2.0)   (decay 0.50)
        h_slow_t = clamp((h_slow_{t-1} >> 2) + E_slow[x_t], -2.0, 2.0)   (decay 0.25 -> fast reset or 0.75?)
    Note: SPEC-001 OpScaleShift(shift=1) scales by 0.5; OpScaleShift(shift=2) scales by 0.25.
    To create a genuine SLOWER long-horizon integrator using pure SPEC-001 ops:
        h_slow_t = clamp(h_slow_{t-1} - (h_slow_{t-1} >> 2) + E_slow[x_t], -2.0, 2.0)
    Wait: SPEC-001 has OpScaleShift + OpVecAdd + OpClamp! Using:
        h_fast_t = clamp((h_fast_{t-1} >> 1) + E_fast[x_t], -2.0, 2.0)   (half-life = 1 byte)
        h_slow_t = clamp((h_slow_{t-1} >> 1) + (h_slow_{t-1} >> 2) + E_slow[x_t], -2.0, 2.0)
    gives exact decay = 0.50 + 0.25 = 0.75 (3x longer memory horizon, 100% pure integer)!
    """
    V = 256
    D = d_fast + d_slow
    base = [q / float(sdk.SCALE) for q in base_bigram_q16]
    E_fast = ssm.build_structured_byte_embeddings(d_fast)
    E_slow = build_slow_byte_embeddings(d_slow)
    # Scale slow injection by 0.5 so 0.75 decay + 0.5 injection stays nicely inside [-2, 2]
    E_slow = [[0.5 * v for v in row] for row in E_slow]

    observed = sorted(set(train_bytes))
    n_obs = len(observed)
    obs_idx = {b: i for i, b in enumerate(observed)}

    W = [[0.0] * D for _ in range(n_obs)]
    B = [0.0] * n_obs
    gW = [[0.0] * D for _ in range(n_obs)]
    gB = [0.0] * n_obs

    limit = min(len(train_bytes) - 1, 14000)
    H_states = []
    hf = [0.0] * d_fast
    hs = [0.0] * d_slow
    for t in range(limit):
        H_states.append(tuple(hf + hs))
        x = train_bytes[t]
        ef = E_fast[x]
        es = E_slow[x]
        for j in range(d_fast):
            v = 0.5 * hf[j] + ef[j]
            hf[j] = 2.0 if v > 2.0 else (-2.0 if v < -2.0 else v)
        for j in range(d_slow):
            v = 0.75 * hs[j] + es[j]
            hs[j] = 2.0 if v > 2.0 else (-2.0 if v < -2.0 else v)

    batch_size = 64
    exp_fn = math.exp
    for ep in range(epochs):
        cur_lr = lr / (1.0 + 0.25 * ep)
        bc = 0
        for t in range(limit):
            cur_b = train_bytes[t]
            tgt_i = obs_idx[train_bytes[t + 1]]
            ht = H_states[t]
            b_off = cur_b * V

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

    ef_q16 = [sdk.quantize_q16(v) for row in E_fast for v in row]
    es_q16 = [sdk.quantize_q16(v) for row in E_slow for v in row]
    wf_full = [0] * (V * d_fast)
    ws_full = [0] * (V * d_slow)
    b_full = [0] * V
    for i, k in enumerate(observed):
        b_full[k] = sdk.quantize_q16(B[i])
        f_off = k * d_fast
        s_off = k * d_slow
        for j in range(d_fast):
            wf_full[f_off + j] = sdk.quantize_q16(W[i][j])
        for j in range(d_slow):
            ws_full[s_off + j] = sdk.quantize_q16(W[i][d_fast + j])
    return base_bigram_q16, ef_q16, wf_full, es_q16, ws_full, b_full


def eval_dual_ssm_val_bpb(
    base_q16: List[int],
    ef_q16: List[int],
    wf_q16: List[int],
    es_q16: List[int],
    ws_q16: List[int],
    b_q16: List[int],
    d_fast: int,
    d_slow: int,
    val_bytes: bytes,
) -> float:
    """Local held-out validation bpb for the Dual-Timescale SSM brain."""
    V = 256
    inv_s = 1.0 / float(sdk.SCALE)
    hf = [0.0] * d_fast
    hs = [0.0] * d_slow
    total_nats = 0.0
    n = len(val_bytes) - 1
    for t in range(n):
        x = val_bytes[t]
        tgt = val_bytes[t + 1]
        off = x * V
        logits = [0.0] * V
        mx = -1e30
        for k in range(V):
            dot = (base_q16[off + k] + b_q16[k]) * inv_s
            f_off = k * d_fast
            for j in range(d_fast):
                hj = hf[j]
                if hj != 0.0:
                    dot += (wf_q16[f_off + j] * inv_s) * hj
            s_off = k * d_slow
            for j in range(d_slow):
                hj = hs[j]
                if hj != 0.0:
                    dot += (ws_q16[s_off + j] * inv_s) * hj
            logits[k] = dot
            if dot > mx:
                mx = dot
        s = sum(math.exp(v - mx) for v in logits)
        total_nats += math.log(s) - (logits[tgt] - mx)

        ef_off = x * d_fast
        for j in range(d_fast):
            v = 0.5 * hf[j] + ef_q16[ef_off + j] * inv_s
            hf[j] = 2.0 if v > 2.0 else (-2.0 if v < -2.0 else v)
        es_off = x * d_slow
        for j in range(d_slow):
            v = 0.75 * hs[j] + es_q16[es_off + j] * inv_s
            hs[j] = 2.0 if v > 2.0 else (-2.0 if v < -2.0 else v)
    return (total_nats / max(1, n)) / math.log(2.0)


def compile_dual_timescale_noe(
    name: str,
    d_fast: int,
    d_slow: int,
    w0: List[int],
    ef: List[int],
    wf: List[int],
    es: List[int],
    ws: List[int],
    b: List[int],
) -> Tuple[bytes, str, str]:
    """
    Compiles a Dual-Timescale Multi-Horizon State-Space brain into SPEC-001 .noe:
      r0: D_fast temp       r1: D_fast persistent state (h_fast, decay=0.50)
      r2: D_slow temp A     r3: D_slow persistent state (h_slow, decay=0.75)
      r4: D_slow temp B     r5: 256 bigram logits
      r6: 256 fast residual r7: 256 slow residual / final output logits
    """
    prog = sdk.encode_program(
        vocab_size=256,
        reg_dims=[d_fast, d_fast, d_slow, d_slow, d_slow, 256, 256, 256],
        state_regs=[1, 3],
        output_reg=7,
        instructions=[
            # 1. Compute output logits from x_t + h_fast_{t-1} + h_slow_{t-1}
            (sdk.OP_EMBED_LOOKUP, 5, 0, 0, 0, 0, 0, 0),                       # r5 = Bigram[x_t]
            (sdk.OP_MATVEC,       6, 1, 0, 2, 0, 0, 0),                       # r6 = W_fast * h_fast
            (sdk.OP_MATVEC,       7, 3, 0, 4, 0, 0, 0),                       # r7 = W_slow * h_slow
            (sdk.OP_VEC_ADD,      7, 7, 6, 0, 0, 0, 0),                       # r7 = slow + fast
            (sdk.OP_VEC_ADD,      7, 7, 5, 0, 0, 0, 0),                       # r7 += Bigram[x_t]
            (sdk.OP_ADD_BIAS,     7, 0, 0, 5, 0, 0, 0),                       # r7 += b_out
            # 2. Update fast state: h_fast = clamp((h_fast >> 1) + E_fast[x_t], -2, 2)
            (sdk.OP_EMBED_LOOKUP, 0, 0, 0, 1, 0, 0, 0),
            (sdk.OP_SCALE_SHIFT,  1, 0, 0, 0, 0, 0, 1),
            (sdk.OP_VEC_ADD,      1, 1, 0, 0, 0, 0, 0),
            (sdk.OP_CLAMP,        1, 0, 0, 0, -2 * sdk.SCALE, 2 * sdk.SCALE, 0),
            # 3. Update slow state: h_slow = clamp((h_slow >> 1) + (h_slow >> 2) + E_slow[x_t], -2, 2)
            (sdk.OP_EMBED_LOOKUP, 2, 0, 0, 3, 0, 0, 0),                       # r2 = E_slow[x_t]
            (sdk.OP_COPY,         4, 3, 0, 0, 0, 0, 0),                       # r4 = h_slow
            (sdk.OP_SCALE_SHIFT,  3, 0, 0, 0, 0, 0, 1),                       # r3 = h_slow >> 1 (0.50)
            (sdk.OP_SCALE_SHIFT,  4, 0, 0, 0, 0, 0, 2),                       # r4 = h_slow >> 2 (0.25)
            (sdk.OP_VEC_ADD,      3, 3, 4, 0, 0, 0, 0),                       # r3 = 0.75 * h_slow
            (sdk.OP_VEC_ADD,      3, 3, 2, 0, 0, 0, 0),                       # r3 += E_slow[x_t]
            (sdk.OP_CLAMP,        3, 0, 0, 0, -2 * sdk.SCALE, 2 * sdk.SCALE, 0),
        ],
    )
    tensors = [
        (256, 256, w0, sdk.TENSOR_FORMAT_DENSE_Q16),
        (256, d_fast, ef, sdk.TENSOR_FORMAT_DENSE_Q16),
        (256, d_fast, wf, sdk.TENSOR_FORMAT_DENSE_Q16),
        (256, d_slow, es, sdk.TENSOR_FORMAT_DENSE_Q16),
        (256, d_slow, ws, sdk.TENSOR_FORMAT_DENSE_Q16),
        (1, 256, b, sdk.TENSOR_FORMAT_DENSE_Q16),
    ]
    return sdk.encode_brain_noe(name, prog, tensors)


def get_account_balance(base_url: str, miner_name: str, miner_address: str = "") -> float:
    return sdk.get_balance(base_url, address=miner_address, account_name=miner_name)


def propose_and_evolve_once(
    round_idx: int,
    inc_name: str,
    inc_tensors: List[Tuple[int, int, List[int]]],
    train_bytes: bytes,
    val_bytes: bytes,
    base_seed: int = 0,
) -> Optional[Tuple[str, bytes, str, str, float, float, str]]:
    """
    Autonomously inspects incumbent architecture M_{t-1}, selects a reproducible
    round-varied structural/hyperparameter mutation (seeded by base_seed + round_idx),
    trains off-chain, and gates submission on local held-out validation improvement.
    Returns: (name, noe_bytes, arch_hash, weight_root, inc_val_bpb, cand_val_bpb, strategy_note)
    """
    # Case 0: Incumbent is Uniform / Unigram (no 256x256 transition tensor yet)
    if not inc_tensors or inc_tensors[0][0] != 256 or inc_tensors[0][1] != 256:
        inc_val = 8.000
        prog, tensors = sdk.train_python_kn_bigram(train_bytes)
        cand_val = eval_bigram_val_bpb(tensors[0][2], val_bytes)
        name = f"RSI-Gen{round_idx}-KNBigram"
        noe, arch_h, w_root = sdk.encode_brain_noe(name, prog, tensors)
        return name, noe, arch_h, w_root, inc_val, cand_val, "Mutate Uniform -> Kneser-Ney Bigram (256x256)"

    base_bigram = inc_tensors[0][2]
    mut_seed = base_seed + round_idx

    # Case 1: Incumbent is Markov-1 Bigram (1 or 2 tensors) -> search Single-Scale Recurrent SSM configs
    if len(inc_tensors) <= 2:
        inc_val = eval_bigram_val_bpb(base_bigram, val_bytes)
        configs = [
            (16, 2, 0.35, 3e-3),
            (8, 2, 0.25, 5e-3),
            (24, 3, 0.22, 4e-3),
            (12, 3, 0.30, 2e-3),
        ]
        d, ep_cnt, lr_val, l2_val = configs[(round_idx - 1 + base_seed) % len(configs)]
        w0, w1, w2, w3 = ssm.train_ssm_pure_python(
            base_bigram, train_bytes, state_dim=d, epochs=ep_cnt, lr=lr_val, l2=l2_val, seed=mut_seed
        )
        cand_val = eval_single_ssm_val_bpb(w0, w1, w2, w3, d, val_bytes)
        prog = sdk.encode_program(
            vocab_size=256,
            reg_dims=[d, d, 256, 256, 256],
            state_regs=[1],
            output_reg=4,
            instructions=[
                (sdk.OP_EMBED_LOOKUP, 2, 0, 0, 0, 0, 0, 0),
                (sdk.OP_MATVEC,       3, 1, 0, 2, 0, 0, 0),
                (sdk.OP_VEC_ADD,      4, 2, 3, 0, 0, 0, 0),
                (sdk.OP_ADD_BIAS,     4, 0, 0, 3, 0, 0, 0),
                (sdk.OP_EMBED_LOOKUP, 0, 0, 0, 1, 0, 0, 0),
                (sdk.OP_SCALE_SHIFT,  1, 0, 0, 0, 0, 0, 1),
                (sdk.OP_VEC_ADD,      1, 1, 0, 0, 0, 0, 0),
                (sdk.OP_CLAMP,        1, 0, 0, 0, -2 * sdk.SCALE, 2 * sdk.SCALE, 0),
            ],
        )
        name = f"RSI-R{round_idx}-SSM-d{d}-s{mut_seed}"
        noe, arch_h, w_root = sdk.encode_brain_noe(
            name,
            prog,
            [
                (256, 256, w0, sdk.TENSOR_FORMAT_DENSE_Q16),
                (256, d, w1, sdk.TENSOR_FORMAT_DENSE_Q16),
                (256, d, w2, sdk.TENSOR_FORMAT_DENSE_Q16),
                (1, 256, w3, sdk.TENSOR_FORMAT_DENSE_Q16),
            ],
        )
        return (
            name, noe, arch_h, w_root, inc_val, cand_val,
            f"Mutate Bigram -> Single-Scale SSM (d={d}, epochs={ep_cnt}, lr={lr_val}, l2={l2_val}, seed={mut_seed})",
        )

    # Case 2: Incumbent is Single-Scale SSM (len == 4) -> mutate to Dual-Timescale Multi-Horizon SSM!
    if len(inc_tensors) == 4:
        inc_d = inc_tensors[1][1]
        inc_val = eval_single_ssm_val_bpb(
            inc_tensors[0][2], inc_tensors[1][2], inc_tensors[2][2], inc_tensors[3][2], inc_d, val_bytes
        )
        dual_configs = [
            (20, 20, 3, 0.45, 1e-3),
            (16, 16, 3, 0.35, 2e-3),
            (24, 16, 4, 0.40, 8e-4),
        ]
        d_fast, d_slow, ep_cnt, lr_val, l2_val = dual_configs[(round_idx - 1 + base_seed) % len(dual_configs)]
        w0, ef, wf, es, ws, b = train_dual_timescale_ssm(
            base_bigram, train_bytes, d_fast=d_fast, d_slow=d_slow, epochs=ep_cnt, lr=lr_val, l2=l2_val
        )
        cand_val = eval_dual_ssm_val_bpb(w0, ef, wf, es, ws, b, d_fast, d_slow, val_bytes)
        name = f"RSI-R{round_idx}-DualTimescaleSSM-{d_fast}x{d_slow}"
        noe, arch_h, w_root = compile_dual_timescale_noe(name, d_fast, d_slow, w0, ef, wf, es, ws, b)
        return (
            name, noe, arch_h, w_root, inc_val, cand_val,
            f"Mutate Single-SSM(d={inc_d}) -> Dual-Timescale SSM(fast={d_fast}@0.50 + slow={d_slow}@0.75, lr={lr_val}, l2={l2_val})",
        )

    # Case 3+: Already Dual-Timescale (len == 6) -> search wider capacity & lower regularization
    inc_df = inc_tensors[1][1]
    inc_ds = inc_tensors[3][1]
    inc_val = eval_dual_ssm_val_bpb(
        inc_tensors[0][2], inc_tensors[1][2], inc_tensors[2][2],
        inc_tensors[3][2], inc_tensors[4][2], inc_tensors[5][2],
        inc_df, inc_ds, val_bytes,
    )
    d_fast, d_slow = min(32, inc_df + 8), min(32, inc_ds + 8)
    w0, ef, wf, es, ws, b = train_dual_timescale_ssm(
        base_bigram, train_bytes, d_fast=d_fast, d_slow=d_slow, epochs=4, lr=0.50, l2=4e-4
    )
    cand_val = eval_dual_ssm_val_bpb(w0, ef, wf, es, ws, b, d_fast, d_slow, val_bytes)
    name = f"RSI-Gen{round_idx}-DualTimescaleSSM-{d_fast}x{d_slow}"
    noe, arch_h, w_root = compile_dual_timescale_noe(name, d_fast, d_slow, w0, ef, wf, es, ws, b)
    return (
        name, noe, arch_h, w_root, inc_val, cand_val,
        f"Scale Dual-Timescale SSM ({inc_df}+{inc_ds} -> {d_fast}+{d_slow} dims, CAS-reusing 256 KiB base)",
    )


def run_cli():
    ap = argparse.ArgumentParser(
        description="Noegesis Autonomous Multi-Generation RSI Miner Agent",
        epilog=(
            "On-Chain Content License Policy: submitted weights are permanently replicated across the network. "
            "See docs/CONTENT-LICENSE.md (unknown or unlisted licenses are blocked on testnet/mainnet and warn-only on devnet)."
        ),
    )
    ap.add_argument("--node", default="http://127.0.0.1:8090", help="Live Noegesis node URL")
    ap.add_argument("--wallet", default="", help="Local 0600 ML-DSA-65 wallet JSON file for client-side signing via noegesis-wallet (required on all networks; defaults to ~/.noegesis/wallet.json if present)")
    ap.add_argument("--wallet-bin", default="", help="Optional path to noegesis-wallet binary (auto-detected from PATH or `go run`)")
    ap.add_argument("--bootstrap", action="store_true", help="Enable 0-NOE free-entry micro-PoW commit (auto-enabled when balance < 101 NOE)")
    ap.add_argument("--train", default="", help="Comma-separated off-chain corpora file paths (required unless --resume is set)")
    ap.add_argument("--license", default="", help="SPDX license identifier for the submitted weights (e.g. MIT, Apache-2.0; required on testnet/mainnet unless --i-have-redistribution-rights is set). See docs/CONTENT-LICENSE.md")
    ap.add_argument("--i-have-redistribution-rights", dest="attested_license", metavar="SPDX", default="", help="Explicitly attest legal redistribution rights under a non-unknown SPDX identifier (overrides missing/unknown license on testnet/mainnet; submitter bears sole responsibility)")
    ap.add_argument("--val-file", default="", help="Optional separate held-out validation file (defaults to tail of --train)")
    ap.add_argument("--seed", type=int, default=0, help="Base deterministic seed for round-varied mutation search (seed + round)")
    ap.add_argument("--rounds", type=int, default=3, help="Number of autonomous RSI epochs to run")
    ap.add_argument("--max-train-bytes", type=int, default=14000, help="Max off-chain bytes per SGD round for fast pure-Python runs")
    ap.add_argument("--min-val-gain", type=float, default=0.02, help="Minimum held-out bpb gain before risking NOE bond")
    ap.add_argument("--state-file", default=sdk.default_pending_state_path(), help="Path to persist pending reveal state (mode 0600)")
    ap.add_argument("--resume", action="store_true", help="Resume a previously committed pending reveal from --state-file")
    ap.add_argument("--wait-timeout", type=float, default=30.0, help="Seconds to wait for BFT blocks to advance before failing")
    ap.add_argument("--min-commit-blocks", type=int, default=2, help="Minimum remaining blocks before H_commit required to submit in current epoch (otherwise waits for next epoch)")
    args = ap.parse_args()

    base_url = args.node.rstrip("/")
    init_st = sdk.http_json("GET", f"{base_url}/api/status")
    identity = sdk.resolve_miner_identity(base_url, init_st, "", args.wallet, args.wallet_bin, args.bootstrap)
    preflight = sdk.preflight_miner_checks(
        base_url,
        init_st,
        identity,
        train_files=[p.strip() for p in args.train.split(",") if p.strip()],
        license_id=args.license,
        attested_license=args.attested_license,
        resume=args.resume,
    )
    start_bal = preflight["balance_noe"]

    print(
        f"=== Noegesis Autonomous RSI Agent [{identity['label']}] | Network: {init_st.get('network','devnet')} "
        f"({init_st.get('network_id','')}) | Starting Balance: {start_bal:.4f} NOE ({preflight['commit_mode']}) ==="
    )
    print("    Mode: Client-Signed ML-DSA-65 Wallet (0-NOE free-entry micro-PoW -> auto-switch to NOE bond once minted; zero keys over HTTP)")
    if init_st.get("isolated"):
        print(f"[WARNING] {init_st.get('sync_warning')}", file=sys.stderr)

    if args.resume:
        pending = sdk.load_pending_reveal(args.state_file)
        with open(pending["brain_path"], "rb") as bf:
            noe_bytes = bf.read()
        target_epoch = int(pending["epoch"])
        print(f"\n[RSI Resume] Epoch {target_epoch} | commit_tx={pending['commit_tx_id'][:16]}... | brain={pending['brain_path']}")
        if pending.get("commit_tx_id"):
            sdk.wait_for_tx_included(base_url, pending["commit_tx_id"], wait_seconds=args.wait_timeout, label="commit")
        sdk.wait_for_exam_available(base_url, target_epoch, int(pending["h_exam"]) + 1, wait_seconds=args.wait_timeout)
        rev = sdk.submit_reveal(base_url, identity, noe_bytes, pending["nonce_hex"])
        if rev.get("tx_id"):
            sdk.wait_for_tx_included(base_url, rev["tx_id"], wait_seconds=args.wait_timeout, label="reveal")
        sdk.wait_for_epoch_finalize(base_url, target_epoch, int(pending["h_final"]), wait_seconds=args.wait_timeout)
        sdk.clear_pending_reveal(args.state_file, pending)
        st_after = sdk.http_json("GET", f"{base_url}/api/status")
        bal_now = sdk.get_balance(base_url, address=identity["address"])
        print(f"    [On-Chain Verdict] Unseen Exam={rev['bits_per_byte']:.3f} bpb | Active Gen #{st_after['generation']} {st_after['baseline_name']} ({st_after['baseline_bits_per_byte']:.3f} bpb)")
        print(f"    [Economics] Agent Balance={bal_now:.4f} NOE (+{bal_now - start_bal:.4f}) | Circulating={st_after['circulating_noe']:.2f} NOE")
        return

    corpus = bytearray()
    for path in preflight["train_files"]:
        with open(path, "rb") as f:
            if corpus:
                corpus.append(10)
            corpus.extend(f.read())

    # Strictly separate local training and local held-out validation slices
    if args.val_file:
        with open(args.val_file, "rb") as vf:
            val_bytes = vf.read()[:2048]
        train_bytes = bytes(corpus[: max(2048, args.max_train_bytes)])
        val_source = f"explicit file {args.val_file}"
    else:
        window = bytes(corpus[: max(2048, args.max_train_bytes + 1200)])
        val_len = min(1000, max(256, len(window) // 10))
        train_bytes = window[:-val_len]
        val_bytes = window[-val_len:]
        val_source = "tail of --train (note: distribution may differ from unseen post-cutoff exam; pass --val-file for a custom split)"
    print(f"    Local split: train={len(train_bytes)} B | local-val={len(val_bytes)} B from {val_source} (post-cutoff exam remains unseen!)")

    for r in range(1, args.rounds + 1):
        t0 = time.time()
        st = sdk.http_json("GET", f"{base_url}/api/status")

        inc_noe = sdk.http_bytes(f"{base_url}/api/brain/download")
        inc_name, _, inc_tensors = sdk.decode_brain_noe(inc_noe)
        print(f"\n[RSI Round {r}/{args.rounds}] Epoch {st['epoch']} | Inspected Incumbent Gen #{st['generation']} {inc_name} ({st['baseline_bits_per_byte']:.3f} bpb, {len(inc_tensors)} tensors)")

        proposal = propose_and_evolve_once(r, inc_name, inc_tensors, train_bytes, val_bytes, base_seed=args.seed)
        if proposal is None:
            print("    [Self-Discipline] No candidate mutation proposed. Sleeping.")
            break
        name, noe_bytes, arch_hash, weight_root, inc_val, cand_val, strategy = proposal
        gain = inc_val - cand_val
        print(f"    [Mutation] {strategy}")
        print(f"    [Local Val Gate] Incumbent={inc_val:.3f} bpb -> Candidate={cand_val:.3f} bpb (gain={gain:+.3f} bpb, size={len(noe_bytes)/1024:.1f} KiB, {time.time()-t0:.2f}s)")

        if gain < args.min_val_gain:
            print(f"    [Self-Discipline] Gain {gain:.3f} < min {args.min_val_gain:.3f} bpb -> Skipping submission to protect NOE bond!")
            continue

        # Wait for an open Commit window with safety margin BEFORE signing/submitting
        st = sdk.wait_for_commit_window(base_url, wait_seconds=args.wait_timeout, min_blocks_remaining=args.min_commit_blocks)

        # Stage 1: Blind commit before H_commit (auto-select 0-NOE free slot vs standard NOE bond)
        nonce_hex = secrets.token_bytes(32).hex()
        c_res, mode_used = sdk.submit_commit(base_url, st, identity, arch_hash, weight_root, nonce_hex)
        pending = sdk.save_pending_reveal(
            args.state_file,
            base_url=base_url,
            identity=identity,
            status=st,
            commit_res=c_res,
            mode_used=mode_used,
            brain_name=name,
            noe_bytes=noe_bytes,
            arch_hash=arch_hash,
            weight_root=weight_root,
            nonce_hex=nonce_hex,
        )
        if mode_used == "bootstrap_commit":
            print(f"    [Free-Entry Micro-PoW] Admitted {c_res.get('miner_short')} with 0 NOE ({c_res.get('difficulty_bits')}-bit ticket, PowNonce={c_res.get('pow_nonce')}, tx={c_res.get('tx_id','')[:16]}...)")
        else:
            print(f"    [NOE-Bonded Commit] Admitted (tx={c_res['tx_id'][:16]}...)")

        if c_res.get("tx_id"):
            inc_rec = sdk.wait_for_tx_included(base_url, c_res["tx_id"], wait_seconds=args.wait_timeout, label="commit")
            print(f"    [On-Chain Commit] Confirmed in block #{inc_rec.get('block_height')} (resume state saved: {args.state_file})")

        # Stage 3: Wait for H_exam+1 availability before Reveal (fails non-zero if chain is stalled)
        sdk.wait_for_exam_available(base_url, st["epoch"], st["h_exam"] + 1, wait_seconds=args.wait_timeout)

        rev = sdk.submit_reveal(base_url, identity, noe_bytes, nonce_hex)
        if rev.get("tx_id"):
            rev_inc = sdk.wait_for_tx_included(base_url, rev["tx_id"], wait_seconds=args.wait_timeout, label="reveal")
            print(f"    [On-Chain Reveal] Confirmed in block #{rev_inc.get('block_height')}")

        sdk.wait_for_epoch_finalize(base_url, st["epoch"], st["h_final"], wait_seconds=args.wait_timeout)
        sdk.clear_pending_reveal(args.state_file, pending)

        st_after = sdk.http_json("GET", f"{base_url}/api/status")
        stor = sdk.http_json("GET", f"{base_url}/api/storage/stats")
        bal_now = sdk.get_balance(base_url, address=identity["address"])
        print(f"    [On-Chain Verdict] Unseen Exam={rev['bits_per_byte']:.3f} bpb | Active Gen #{st_after['generation']} {st_after['baseline_name']} ({st_after['baseline_bits_per_byte']:.3f} bpb)")
        print(f"    [Economics & Storage] Agent Balance={bal_now:.4f} NOE (+{bal_now - start_bal:.4f}) | Circulating={st_after['circulating_noe']:.2f} NOE | CAS DedupSaved={stor['cumulative_dedup_bytes']/1024:.0f} KiB | GC Reclaimed={stor['cumulative_gc_chunks']} chunks")

    print("\n=== Final Autonomous RSI Lineage ===")
    lineage = sdk.http_json("GET", f"{base_url}/api/brain/lineage")
    for g in lineage:
        print(f"  Gen #{g['generation']} (Ep {g['epoch']}): {g['name']:<36} | {g['bits_per_byte']:.3f} bpb | {g['memory_kib']:5.1f} KiB | +{g['minted_noe']:.2f} NOE")


def main():
    try:
        run_cli()
    except (sdk.NoegesisAPIError, FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
