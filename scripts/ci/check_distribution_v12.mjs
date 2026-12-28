// Independent SPEC-006 §6.4.12 G1–G6 encoding checks, without a running node.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const load = path => JSON.parse(readFileSync(new URL("../../" + path, import.meta.url)));
const src = load("evalvm/testdata/weight_root_v2_golden_vectors.json");
const expected = load("ledger/testdata/distribution_v12.json");
const check = (key, buf) => assert.equal(buf.toString("hex"), expected[key], key);
const hex = s => Buffer.from(s, "hex");
function word(n, bytes = 4) {
  const buf = Buffer.alloc(bytes);
  if (bytes === 8) buf.writeBigUInt64BE(BigInt(n));
  else buf.writeUIntBE(n, 0, bytes);
  return buf;
}
function digest(domain, ...parts) {
  const h = createHash("sha256").update(domain + "\0");
  for (const part of parts) h.update(part);
  return h.digest();
}
function nodes(leaves, key, root) {
  const [a, b, c] = leaves.map(x => digest("noegesis/v0/merkle-leaf", hex(x)));
  const left = digest("noegesis/v0/merkle-node", a, b);
  check(key + "Left", left);
  check(key + "Right", c);
  assert.equal(digest("noegesis/v0/merkle-node", left, c).toString("hex"), root);
}

const name = Buffer.from(src.golden_noe_v2.name);
const program = Buffer.concat([word(4), word(1), word(4), word(0), word(0, 2), word(1),
                               Buffer.of(3), Buffer.alloc(17)]);
const total = field => src.tensors.reduce((a, x) => a + x[field], 0);
const manifest = Buffer.concat([Buffer.from("NOEMANIF"), word(1), word(0), word(name.length), name,
  word(program.length), program, word(src.tensors.length), word(total("byte_len"), 8),
  word(total("num_chunks"), 8), hex(src.weight_root_v2)]);
check("Manifest", manifest);
const mh = digest("noegesis/v1/brain-manifest", manifest);
check("ManifestHash", mh);
const t = src.tensors[1];
check("TensorEntry", Buffer.concat([word(t.index), word(t.rows), word(t.cols), Buffer.of(t.format),
                                    word(t.byte_len, 8), hex(t.chunk_root)]));
nodes(src.tensors.map(x => x.tensor_leaf), "Table", src.weight_root_v2);
nodes(t.chunk_leaves, "Weight", t.chunk_root);
const [a, b] = [0x11, 0x22].map(byte =>
  digest("noegesis/v1/avail-candidate", word(7, 8), Buffer.alloc(32, byte), mh));
check("CandidateA", a);
check("CandidateB", b);
const att = Buffer.concat([word(7, 8), word(2), a, b]);
check("Attest", Buffer.concat([Buffer.of(1), att]));
check("AttestHash", digest("noegesis/v1/tx-avail-attest", att));
console.log("JavaScript SPEC-006 G1–G6 OK");
