#!/usr/bin/env python3
"""Cross-language golden-vector verification for SPEC-006 §6.1 WeightRootV2 and .noe v2."""

import hashlib
import json
import os
import shutil
import struct
import subprocess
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
        payload = struct.pack(f"<{len(vals)}i", *vals)
        got_chunk_leaves = []
        c = 0
        for off in range(0, len(payload), sdk.WEIGHT_CHUNK_BYTES):
            ch = payload[off : off + sdk.WEIGHT_CHUNK_BYTES]
            got_chunk_leaves.append(sdk.domain_hash("noegesis/v1/wchunk", struct.pack(">Q", c), ch).hex())
            c += 1
        assert got_chunk_leaves == spec["chunk_leaves"], (
            f"{spec['id']} chunk_leaves mismatch: {got_chunk_leaves} != {spec['chunk_leaves']}"
        )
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

    # Round-trip encode/decode v2 .noe preserving formats, exact bytes SHA-256 & WeightRootV2
    prog = sdk.encode_program(4, [4], [], 0, [(sdk.OP_ADD_BIAS, 0, 0, 0, 0, 0, 0, 0)])
    noe_bytes, arch_h, w_root = sdk.encode_brain_noe("golden-v2", prog, tensors)
    assert w_root == gf["weight_root_v2"]
    gnoe = gf["golden_noe_v2"]
    assert arch_h == gnoe["arch_hash"], f"ArchHash mismatch: {arch_h} != {gnoe['arch_hash']}"
    assert len(noe_bytes) == gnoe["byte_len"], f".noe len mismatch: {len(noe_bytes)} != {gnoe['byte_len']}"
    assert hashlib.sha256(noe_bytes).hexdigest() == gnoe["sha256"], (
        f".noe SHA-256 mismatch: {hashlib.sha256(noe_bytes).hexdigest()} != {gnoe['sha256']}"
    )
    assert noe_bytes[: len(gnoe["header_hex"]) // 2].hex() == gnoe["header_hex"]
    dec_name, dec_prog, dec_tensors = sdk.decode_brain_noe(noe_bytes)
    assert dec_name == "golden-v2" and dec_prog == prog
    assert sdk.compute_weight_root_v2(dec_tensors).hex() == gf["weight_root_v2"]

    # Reject trailing bytes in .noe v2
    try:
        sdk.decode_brain_noe(noe_bytes + b"\x00")
        raise AssertionError("trailing bytes in .noe v2 should have raised ValueError")
    except ValueError as exc:
        assert "trailing" in str(exc).lower(), str(exc)

    # Reject numTensors == 0 in .noe v2
    zero_tensor_noe = (
        b"NOEBRAIN"
        + struct.pack(">II", 2, 1) + b"x"
        + struct.pack(">I", len(prog)) + prog
        + struct.pack(">I", 0)
    )
    try:
        sdk.decode_brain_noe(zero_tensor_noe)
        raise AssertionError("numTensors=0 in .noe v2 should have raised ValueError")
    except ValueError as exc:
        assert "at least 1 tensor" in str(exc).lower(), str(exc)

    # Legacy v1 .noe MUST be rejected with explicit recompile error
    legacy_v1 = b"NOEBRAIN" + struct.pack(">II", 1, 1) + b"x"
    try:
        sdk.decode_brain_noe(legacy_v1)
        raise AssertionError("legacy v1 .noe should have raised ValueError")
    except ValueError as exc:
        assert "v0 .noe 需要用 noegesis-import 重新编译" in str(exc), str(exc)

    # Verify JS site/vm.js matches the exact same .noe v2 golden bytes, WeightRootV2,
    # and rejects numTensors==0 & trailing bytes when Node.js is available.
    if shutil.which("node"):
        with tempfile.TemporaryDirectory() as jtd:
            noe_path = os.path.join(jtd, "golden.noe")
            zero_path = os.path.join(jtd, "zero.noe")
            trail_path = os.path.join(jtd, "trail.noe")
            open(noe_path, "wb").write(noe_bytes)
            open(zero_path, "wb").write(zero_tensor_noe)
            open(trail_path, "wb").write(noe_bytes + b"\x00")
            js_script = r"""
const fs = require("fs");
const vm = require("vm");
const ctx = { window: {}, crypto: globalThis.crypto, TextEncoder, TextDecoder, Uint8Array, Int32Array, DataView, BigInt, Promise, Array, Math, Error };
vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), ctx);
const NoegesisVM = ctx.window.NoegesisVM;
(async () => {
  const buf = fs.readFileSync(process.argv[2]);
  const b = NoegesisVM.decodeBrainNOE(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
  const wrootBytes = await NoegesisVM.computeWeightRootV2(b.tensors);
  const wroot = Buffer.from(wrootBytes).toString("hex");
  const want = process.argv[5];
  if (wroot !== want) throw new Error("JS WeightRootV2 mismatch: " + wroot + " != " + want);
  for (const [label, p] of [["zero-tensors", process.argv[3]], ["trailing-bytes", process.argv[4]]]) {
    const raw = fs.readFileSync(p);
    let threw = false;
    try { NoegesisVM.decodeBrainNOE(raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)); }
    catch (_) { threw = true; }
    if (!threw) throw new Error("JS decodeBrainNOE accepted illegal " + label);
  }
  console.log("JS SITE/VM.JS WEIGHTROOT_V2 + .NOE V2 GOLDEN OK:", wroot);
})().catch(e => { console.error(e); process.exit(1); });
"""
            subprocess.run(
                ["node", "-e", js_script, os.path.join(REPO_ROOT, "site", "vm.js"), noe_path, zero_path, trail_path, gf["weight_root_v2"]],
                check=True,
            )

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
