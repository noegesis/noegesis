"""Independent SPEC-006 §6.4.12 G1–G6 encoding checks. No network or SDK calls."""
import hashlib
import json
from pathlib import Path
import struct


def digest(domain, *parts):
    return hashlib.sha256(domain.encode() + b"\0" + b"".join(parts)).digest()


def nodes(leaves, key, root, expected):
    a, b, c = (digest("noegesis/v0/merkle-leaf", bytes.fromhex(x)) for x in leaves)
    left = digest("noegesis/v0/merkle-node", a, b)
    if (left.hex(), c.hex()) != (expected[key + "Left"], expected[key + "Right"]):
        raise ValueError("bad two-child or promoted node: " + key)
    if digest("noegesis/v0/merkle-node", left, c).hex() != root:
        raise ValueError("bad root: " + key)


def main():
    repo = Path(__file__).resolve().parents[2]
    src = json.loads((repo / "evalvm/testdata/weight_root_v2_golden_vectors.json").read_bytes())
    expected = json.loads((repo / "ledger/testdata/distribution_v12.json").read_bytes())
    tensors = src["tensors"]
    name = src["golden_noe_v2"]["name"].encode()
    program = struct.pack(">IIIIHI", 4, 1, 4, 0, 0, 1) + b"\x03" + bytes(17)
    manifest = (b"NOEMANIF" + struct.pack(">III", 1, 0, len(name)) + name
                + struct.pack(">I", len(program)) + program
                + struct.pack(">IQQ", len(tensors), sum(t["byte_len"] for t in tensors),
                              sum(t["num_chunks"] for t in tensors))
                + bytes.fromhex(src["weight_root_v2"]))
    mh = digest("noegesis/v1/brain-manifest", manifest)
    t = tensors[1]
    entry = (struct.pack(">IIIBQ", t["index"], t["rows"], t["cols"], t["format"], t["byte_len"])
             + bytes.fromhex(t["chunk_root"]))
    nodes([x["tensor_leaf"] for x in tensors], "Table", src["weight_root_v2"], expected)
    nodes(t["chunk_leaves"], "Weight", t["chunk_root"], expected)
    epoch = struct.pack(">Q", 7)
    a, b = (digest("noegesis/v1/avail-candidate", epoch, bytes([x]) * 32, mh)
            for x in (0x11, 0x22))
    att = epoch + struct.pack(">I", 2) + a + b
    for key, value in {
        "Manifest": manifest, "ManifestHash": mh, "TensorEntry": entry,
        "CandidateA": a, "CandidateB": b, "Attest": b"\x01" + att,
        "AttestHash": digest("noegesis/v1/tx-avail-attest", att),
    }.items():
        if value.hex() != expected[key]:
            raise ValueError("SPEC-006 golden mismatch: " + key)
    print("Python SPEC-006 G1–G6 OK")


if __name__ == "__main__":
    main()
