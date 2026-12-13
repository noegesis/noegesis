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

    # Helper to construct raw .noe v2 containers for SPEC-006 §6.1.1 cross-language parity tests.
    valid_tensor_sec = (
        struct.pack(">IIBI", 1, 4, sdk.TENSOR_FORMAT_DENSE_Q16, 4)
        + struct.pack("<4i", 1, 2, 3, 4)
    )

    def raw_noe_v2(name_b: bytes, prog_b: bytes, n_tensors: int, tensor_sec: bytes) -> bytes:
        return (
            b"NOEBRAIN"
            + struct.pack(">II", 2, len(name_b))
            + name_b
            + struct.pack(">I", len(prog_b))
            + prog_b
            + struct.pack(">I", n_tensors)
            + tensor_sec
        )

    # Exact boundary: 1024-byte valid UTF-8 name MUST be accepted across Python & JS.
    max_name_noe = raw_noe_v2(b"a" * sdk.MAX_BRAIN_NAME_BYTES, prog, 1, valid_tensor_sec)
    dec_max_name, _, _ = sdk.decode_brain_noe(max_name_noe)
    assert len(dec_max_name) == sdk.MAX_BRAIN_NAME_BYTES

    # Reject numTensors == 0 in .noe v2
    zero_tensor_noe = raw_noe_v2(b"x", prog, 0, b"")
    try:
        sdk.decode_brain_noe(zero_tensor_noe)
        raise AssertionError("numTensors=0 in .noe v2 should have raised ValueError")
    except ValueError as exc:
        assert "at least 1 tensor" in str(exc).lower(), str(exc)

    # SPEC-006 §6.1.1 parity vectors that MUST be rejected identically by Go, Python, and JS.
    overflow_tensor_sec = (
        struct.pack(">IIBI", 65536, 65537, sdk.TENSOR_FORMAT_DENSE_Q16, 65536)
        + (b"\x00" * (65536 * 4))
    )
    bad_format_sec = (
        struct.pack(">IIBI", 1, 4, 0x04, 4)
        + struct.pack("<4i", 1, 2, 3, 4)
    )
    illegal_vectors = {
        "zero-tensors": zero_tensor_noe,
        "trailing-bytes": noe_bytes + b"\x00",
        "program-trailing-bytes": raw_noe_v2(b"ok", prog + b"\x00\xff", 1, valid_tensor_sec),
        "program-truncated": raw_noe_v2(b"ok", prog[:-1], 1, valid_tensor_sec),
        "program-empty": raw_noe_v2(b"ok", b"", 1, valid_tensor_sec),
        "name-too-long-1025": raw_noe_v2(b"a" * (sdk.MAX_BRAIN_NAME_BYTES + 1), prog, 1, valid_tensor_sec),
        "name-invalid-utf8": raw_noe_v2(b"a\xff\xfe\x80", prog, 1, valid_tensor_sec),
        "invalid-format": raw_noe_v2(b"ok", prog, 1, bad_format_sec),
        "val-len-u32-overflow": raw_noe_v2(b"ok", prog, 1, overflow_tensor_sec),
    }
    for label, payload in illegal_vectors.items():
        try:
            sdk.decode_brain_noe(payload)
            raise AssertionError(f"Python decode_brain_noe accepted illegal {label}")
        except ValueError:
            pass

    # Legacy v1 .noe MUST be rejected with explicit recompile error
    legacy_v1 = b"NOEBRAIN" + struct.pack(">II", 1, 1) + b"x"
    try:
        sdk.decode_brain_noe(legacy_v1)
        raise AssertionError("legacy v1 .noe should have raised ValueError")
    except ValueError as exc:
        assert "v0 .noe 需要用 noegesis-import 重新编译" in str(exc), str(exc)

    # Verify JS site/vm.js matches the exact same .noe v2 golden bytes, WeightRootV2,
    # accepts exact 1024B UTF-8 name, and rejects every SPEC-006 §6.1.1 illegal vector.
    if shutil.which("node"):
        with tempfile.TemporaryDirectory() as jtd:
            noe_path = os.path.join(jtd, "golden.noe")
            max_name_path = os.path.join(jtd, "max_name.noe")
            open(noe_path, "wb").write(noe_bytes)
            open(max_name_path, "wb").write(max_name_noe)
            bad_manifest = {}
            for label, payload in illegal_vectors.items():
                p = os.path.join(jtd, f"bad_{label}.noe")
                open(p, "wb").write(payload)
                bad_manifest[label] = p
            manifest_path = os.path.join(jtd, "bad_manifest.json")
            open(manifest_path, "w", encoding="utf-8").write(json.dumps(bad_manifest))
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
  const maxBuf = fs.readFileSync(process.argv[3]);
  const maxB = NoegesisVM.decodeBrainNOE(maxBuf.buffer.slice(maxBuf.byteOffset, maxBuf.byteOffset + maxBuf.byteLength));
  if (maxB.name.length !== 1024) throw new Error("JS 1024B name mismatch: " + maxB.name.length);
  const badMap = JSON.parse(fs.readFileSync(process.argv[4], "utf8"));
  for (const [label, p] of Object.entries(badMap)) {
    const raw = fs.readFileSync(p);
    let threw = false;
    try { NoegesisVM.decodeBrainNOE(raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)); }
    catch (_) { threw = true; }
    if (!threw) throw new Error("JS decodeBrainNOE accepted illegal " + label);
  }
  console.log("JS SITE/VM.JS WEIGHTROOT_V2 + .NOE V2 PARITY GOLDEN OK:", wroot, "rejected=" + Object.keys(badMap).length);
})().catch(e => { console.error(e); process.exit(1); });
"""
            subprocess.run(
                ["node", "-e", js_script, os.path.join(REPO_ROOT, "site", "vm.js"), noe_path, max_name_path, manifest_path, gf["weight_root_v2"]],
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

    # Verify site/brains/gen{0,1,2}.noe.meta.json license & provenance sidecars match exact .noe bytes and hashes,
    # and verify byte-exact decode -> encode round-trip under strict_v11=True (read-only on site/brains).
    site_brains_dir = os.path.join(REPO_ROOT, "site", "brains")
    noe_files = sorted(f for f in os.listdir(site_brains_dir) if f.endswith(".noe"))
    assert len(noe_files) >= 3, f"expected >= 3 .noe files in {site_brains_dir}, got {noe_files}"
    for fname in noe_files:
        noe_p = os.path.join(site_brains_dir, fname)
        raw_noe = open(noe_p, "rb").read()
        b_name, b_prog, b_tensors = sdk.decode_brain_noe(raw_noe, strict_v11=True)
        re_noe, _, _ = sdk.encode_brain_noe(b_name, b_prog, b_tensors, strict_v11=True)
        assert re_noe == raw_noe, f"{fname} strict_v11 decode->encode round-trip byte mismatch"

    for gen in (0, 1, 2):
        noe_p = os.path.join(site_brains_dir, f"gen{gen}.noe")
        meta_p = noe_p + ".meta.json"
        assert os.path.isfile(meta_p), f"missing license/provenance sidecar: {meta_p}"
        with open(meta_p, "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        raw_noe = open(noe_p, "rb").read()
        b_name, b_prog, b_tensors = sdk.decode_brain_noe(raw_noe)
        b_arch, b_wroot = sdk.compute_brain_hashes(b_prog, b_tensors)
        assert meta["name"] == b_name, f"gen{gen} meta name mismatch"
        assert meta["byte_len"] == len(raw_noe), f"gen{gen} meta byte_len mismatch"
        assert meta["sha256"] == hashlib.sha256(raw_noe).hexdigest(), f"gen{gen} meta sha256 mismatch"
        assert meta["arch_hash"] == b_arch, f"gen{gen} meta arch_hash mismatch"
        assert meta["weight_root_v2"] == b_wroot, f"gen{gen} meta weight_root_v2 mismatch"
        assert meta["license"] == "MIT", f"gen{gen} meta license mismatch: {meta['license']}"

    # Verify shared cross-language .noe v2 codec corpus (Plan item 01, SPEC-006 §6.1 / §6.1.1)
    # against both v10 default (strict_v11=False) and Wire v11 strict (strict_v11=True).
    corpus_path = os.path.join(REPO_ROOT, "evalvm", "testdata", "noe_v2_codec_corpus.json")
    with open(corpus_path, "r", encoding="utf-8") as cf:
        corpus = json.load(cf)
    assert len(corpus["cases"]) >= 30, f"corpus unexpectedly small: {len(corpus['cases'])}"
    for tc in corpus["cases"]:
        cid = tc["id"]
        raw = bytes.fromhex(tc["hex"])
        assert len(raw) == tc["byte_len"], f"{cid}: byte_len mismatch"
        assert hashlib.sha256(raw).hexdigest() == tc["sha256"], f"{cid}: sha256 mismatch"

        # v10 (default strict_v11=False)
        if tc["expect_v10_ok"]:
            dec10 = sdk.decode_brain_noe(raw)
        else:
            try:
                sdk.decode_brain_noe(raw)
                raise AssertionError(f"Python v10 decode_brain_noe accepted illegal {cid}")
            except ValueError:
                dec10 = None

        # v11 (strict_v11=True)
        if tc["expect_v11_ok"]:
            dec11 = sdk.decode_brain_noe(raw, strict_v11=True)
        else:
            try:
                sdk.decode_brain_noe(raw, strict_v11=True)
                raise AssertionError(f"Python v11 decode_brain_noe(strict_v11=True) accepted {cid}")
            except ValueError:
                dec11 = None

        # Byte-exact decode -> encode round-trip for valid vectors
        if tc["check_roundtrip"]:
            assert dec10 is not None and dec11 is not None
            re10, _, _ = sdk.encode_brain_noe(dec10[0], dec10[1], dec10[2])
            assert re10 == raw, f"{cid}: Python v10 round-trip byte mismatch"
            re11, _, _ = sdk.encode_brain_noe(dec11[0], dec11[1], dec11[2], strict_v11=True)
            assert re11 == raw, f"{cid}: Python v11 round-trip byte mismatch"

    # Encode-direction strict_v11 checks (default False keeps v10 behavior, True rejects BOM / misaligned Q8/Q4)
    bom_name = "\ufefffoo"
    re_v10_bom, _, _ = sdk.encode_brain_noe(bom_name, prog, [(1, 4, [0, 0, 0, 0], sdk.TENSOR_FORMAT_DENSE_Q16)])
    assert len(re_v10_bom) == 99
    for label, enc_name, enc_tensors in [
        ("leading-bom", bom_name, [(1, 4, [0, 0, 0, 0], sdk.TENSOR_FORMAT_DENSE_Q16)]),
        ("only-bom", "\ufeff", [(1, 4, [0, 0, 0, 0], sdk.TENSOR_FORMAT_DENSE_Q16)]),
        ("q8-misaligned-4", "q8-bad", [(1, 4, [1, 2, 3, 4], sdk.TENSOR_FORMAT_Q8_B32)]),
        ("q4-misaligned-4", "q4-bad", [(1, 4, [1, 2, 3, 4], sdk.TENSOR_FORMAT_Q4_B32)]),
    ]:
        # Default strict_v11=False remains permissive (v10 behavior)
        sdk.encode_brain_noe(enc_name, prog, enc_tensors)
        # strict_v11=True MUST reject
        try:
            sdk.encode_brain_noe(enc_name, prog, enc_tensors, strict_v11=True)
            raise AssertionError(f"Python encode_brain_noe(strict_v11=True) accepted {label}")
        except ValueError:
            pass

    print(f"PYTHON WEIGHTROOT_V2 + NOE_V2_CORPUS ({len(corpus['cases'])} cases) GOLDEN OK: {got_root}")


if __name__ == "__main__":
    test_weight_root_v2_golden_vectors()
