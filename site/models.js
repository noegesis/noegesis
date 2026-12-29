// Published .noe v2 copies, pinned to the testnet-1 lineage at height 295.
// Commit b5d8799 re-encoded the same tensors. Only these exact legacy roots
// map to the corresponding v2 files. Never resolve by generation alone.
(() => {
  "use strict";
  const network = "noegesis-testnet-1";
  const genesis = "a5f802f71b2e50dac82f1dc0cd77178106eed7ed89f282796af137595befabdc";
  const models = [
    {
      id: 0,
      epoch: 0,
      name: "ByteM0-Genesis-Uniform",
      file: "brains/gen0.noe",
      bytes: 1123,
      sha256: "972f1c2458c475ca58f1857621124f7f9640bb2232baa5f52a1fb7e498f2b88e",
      expectedArch: "c09861a2c22e138bff8f2d24ff81d6db52bb69d814211bd91b47b559d445ddc8",
      expectedWRoot: "fd56ec725d24483fae6af0a9db4004db6a5815ff18fb28786c9d8874dd2ac651",
      legacyRoot: "30b009091219b757391b703313ea983674d229af757b45d36f1cd0889bec381c",
      before: 0,
      after: 8,
    },
    {
      id: 1,
      epoch: 6,
      name: "GenesisChallenger-KN-Bigram",
      file: "brains/gen1.noe",
      bytes: 263303,
      sha256: "efdf469d349616a27f469f7556154da5e0186c53c1c75e761eaa65640e46bbdd",
      expectedArch: "cc809684964dfcda050ba92706821a6b6f2646dc75ee1e39e1c453ec70ada2e4",
      expectedWRoot: "e2023ac5774b8f248ae2044d983277fbed402ee4baad2803a914442586ca36f8",
      legacyRoot: "7fc187f986b82c06d26e2a91152156b4dd11bb6e13504b5bdc5ed0b690ebf7cd",
      before: 7.99998348910609,
      after: 4.6071283120855515,
    },
    {
      id: 2,
      epoch: 12,
      name: "NeuralSSM-RecurrentResidual-d32",
      file: "brains/gen2.noe",
      bytes: 328995,
      sha256: "44a83ea3c64b701939ab9e1727dbdc8ddf49f6e76e315445bc88170f8eb76244",
      expectedArch: "323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c",
      expectedWRoot: "589bd61b211025a92eb9a35060d952b817ded441331e524cfff34730d555e252",
      legacyRoot: "5509a19d7654dc5ce78d937897e882a1db39e32c5a9d7f44b5140fb9b671b098",
      before: 5.017491374906091,
      after: 4.800616800189416,
    },
  ];
  // Only an omitted generation selects the latest model. Preserve malformed requests for recovery.
  function requestedGeneration(params) {
    const values = params.getAll("gen");
    if (!values.length) return null;
    const id = Number(values[0]);
    if (values.length === 1 && Number.isSafeInteger(id) && id >= 0 && String(id) === values[0]) return id;
    return undefined;
  }

  function match(status, record) {
    if (status.network_id !== network || status.genesis_hash !== genesis) return null;
    const m = models.find((item) => item.id === record.generation);
    if (
      !m ||
      m.epoch !== record.epoch ||
      m.expectedArch !== record.arch_hash ||
      ![m.legacyRoot, m.expectedWRoot].includes(record.weight_root)
    )
      return null;
    if (
      m.id === status.generation &&
      (status.baseline_arch_hash !== record.arch_hash || status.baseline_weight_root !== record.weight_root)
    )
      return null;
    return m;
  }

  async function verify(m, bytes, vm) {
    if (
      bytes.byteLength !== m.bytes ||
      vm.toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))) !== m.sha256
    )
      return null;
    const brain = vm.decodeBrainNOE(bytes);
    const hashes = await vm.verifyBrainHashes(brain);
    if (hashes.archHashHex !== m.expectedArch || hashes.weightRootHex !== m.expectedWRoot) return null;
    return { brain, hashes };
  }
  const api = { network, genesis, models, requestedGeneration, match, verify };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else globalThis.NoegesisModels = api;
})();
