#!/usr/bin/env python3
"""Cross-language golden-vector verification for SPEC-006 §6.1 WeightRootV2 and .noe v2."""

import json
import os
import struct
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import noegesis_miner as sdk
import hf_to_noe


def deterministic_golden_values(seed: int, count: int):
    out = []
    for i in range(count):
        u = (seed * 2654435761 + i * 2246822519) & 0xFFFFFFFF
        if u >= 0x80000000:
            u -= 0x100000000
        out.append(u)
    return out


def test_weight_root_v2_golden_vectors():
    gv_path = os.path.join(REPO_ROOT, "evalvm", "testdata", "weight_root_v2_golden_vectors.json")
    with open(gv_path, "r", encoding="utf-8") as f:
        gf = json.load(f)

    tensors = []
    for spec in gf["tensors"]:
        vals = deterministic_golden_values(spec["seed"], spec["rows"] * spec["cols"])
        chunk_root, tensor_leaf = sdk.compute_tensor_leaf_v2(
            spec["index"], spec["rows"], spec["cols"], vals, spec["format"]
        )
        assert chunk_root.hex() == spec["chunk_root"], (
            f"{spec['id']} ChunkRoot mismatch: {chunk_root.hex()} != {spec['chunk_root']}"
        )
        assert tensor_leaf.hex() == spec["tensor_leaf"], (
            f"{spec['id']} TensorLeaf mismatch: {tensor_leaf.hex()} != {spec['tensor_leaf']}"
        )
        tensors.append((spec["rows"], spec["cols"], vals, spec["format"]))

    got_root = sdk.compute_weight_root_v2(tensors).hex()
    assert got_root == gf["weight_root_v2"], (
        f"WeightRootV2 mismatch: {got_root} != {gf['weight_root_v2']}"
    )

    # Round-trip encode/decode v2 .noe preserving formats & WeightRootV2
    prog = sdk.encode_program(4, [4], [], 0, [(sdk.OP_ADD_BIAS, 0, 0, 0, 0, 0, 0, 0)])
    noe_bytes, arch_h, w_root = sdk.encode_brain_noe("golden-v2", prog, tensors)
    assert w_root == gf["weight_root_v2"]
    dec_name, dec_prog, dec_tensors = sdk.decode_brain_noe(noe_bytes)
    assert dec_name == "golden-v2" and dec_prog == prog
    assert sdk.compute_weight_root_v2(dec_tensors).hex() == gf["weight_root_v2"]

    # Legacy v1 .noe MUST be rejected with explicit recompile error
    legacy_v1 = b"NOEBRAIN" + struct.pack(">II", 1, 1) + b"x"
    try:
        sdk.decode_brain_noe(legacy_v1)
        raise AssertionError("legacy v1 .noe should have raised ValueError")
    except ValueError as exc:
        assert "v0 .noe 需要用 noegesis-import 重新编译" in str(exc), str(exc)

    # Demo Safetensors -> .noe v2 smoke test (covers DENSE_Q16 + Q8_B32 + Q4_B32)
    with tempfile.TemporaryDirectory() as td:
        sf_path = os.path.join(td, "demo.safetensors")
        hf_to_noe.build_demo_safetensors(sf_path)
        demo_noe, _, demo_wroot = hf_to_noe.compile_hf_safetensors_to_noe(sf_path, "py-demo")
        _, _, demo_tensors = sdk.decode_brain_noe(demo_noe)
        assert [t[3] for t in demo_tensors] == [
            sdk.TENSOR_FORMAT_DENSE_Q16,
            sdk.TENSOR_FORMAT_DENSE_Q16,
            sdk.TENSOR_FORMAT_Q8_B32,
            sdk.TENSOR_FORMAT_DENSE_Q16,
            sdk.TENSOR_FORMAT_Q4_B32,
        ]
        assert sdk.compute_weight_root_v2(demo_tensors).hex() == demo_wroot

    print(f"PYTHON WEIGHTROOT_V2 GOLDEN OK: {got_root}")


if __name__ == "__main__":
    test_weight_root_v2_golden_vectors()
