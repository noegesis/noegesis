// Run with node --test scripts/ci/model_download_test.cjs
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { createHash } = require("node:crypto");
const catalog = require("../../site/models.js");
const vm = require("../../site/vm.js");

// Reproduce the pre-b5d8799 browser verifier over decoded v2 tensors.
// This historical mapping is for the three published copies only.
function legacyRoot(tensors) {
  const hash = (domain, ...parts) =>
    createHash("sha256")
      .update("noegesis/v0/" + domain + "\0")
      .update(Buffer.concat(parts))
      .digest();
  let level = tensors.map(({ rows, cols, values }, i) => {
    const data = Buffer.alloc(12 + 4 * values.length);
    [i, rows, cols].forEach((n, j) => data.writeUInt32BE(n, 4 * j));
    values.forEach((n, j) => data.writeInt32LE(n, 12 + 4 * j));
    return hash("weight", data);
  });
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(hash("merkle-node", level[i], level[i + 1] || level[i]));
    level = next;
  }
  return level[0].toString("hex");
}

for (const m of catalog.models) {
  test("Gen " + m.id + " matches published metadata, v2 file and historical tensors", async () => {
    const path = join(__dirname, "../../site", m.file);
    const meta = JSON.parse(readFileSync(path + ".meta.json", "utf8"));
    assert.deepEqual(
      [
        meta.generation,
        meta.epoch,
        meta.network,
        meta.name,
        meta.format_version,
        meta.license,
        meta.byte_len,
        meta.sha256,
        meta.arch_hash,
        meta.weight_root_v2,
      ],
      [m.id, m.epoch, catalog.network, m.name, 2, "MIT", m.bytes, m.sha256, m.expectedArch, m.expectedWRoot]
    );
    const file = Uint8Array.from(readFileSync(path));
    const result = await catalog.verify(m, file.buffer, vm);
    assert.ok(result);
    assert.equal(legacyRoot(result.brain.tensors), m.legacyRoot);
    assert.equal(await catalog.verify(m, file.buffer.slice(1), vm), null);
    file[file.length - 1] ^= 1;
    assert.equal(await catalog.verify(m, file.buffer, vm), null);
  });

  test("Gen " + m.id + " rejects unrelated records even with a matching generation", () => {
    const status = {
      network_id: catalog.network,
      genesis_hash: catalog.genesis,
      generation: m.id,
      baseline_arch_hash: m.expectedArch,
      baseline_weight_root: m.legacyRoot,
    };
    const record = { generation: m.id, epoch: m.epoch, arch_hash: m.expectedArch, weight_root: m.legacyRoot };
    assert.equal(catalog.match(status, record), m);
    assert.equal(
      catalog.match(
        { ...status, baseline_weight_root: m.expectedWRoot },
        { ...record, weight_root: m.expectedWRoot }
      ),
      m
    );
    for (const key of Object.keys(status).filter((k) => k !== "generation"))
      assert.equal(catalog.match({ ...status, [key]: "different" }, record), null);
    for (const key of Object.keys(record))
      assert.equal(catalog.match({ ...status, generation: 99 }, { ...record, [key]: "different" }), null);
  });
}
