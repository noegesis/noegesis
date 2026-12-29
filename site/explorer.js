(() => {
  "use strict";

  function esc(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeHref(raw) {
    if (typeof raw !== "string") return "";
    const s = raw.trim();
    if (!s || /[\x00-\x1f\x7f\s]/.test(s)) return "";
    if (/^brains\/[a-zA-Z0-9._-]+$/.test(s)) return s;
    if (s.startsWith("/") && !s.startsWith("//")) return s;
    try {
      const u = new URL(s);
      if (u.protocol === "https:") return u.href;
    } catch {}
    return "";
  }

  function classifyNodeUrl(raw) {
    const trimmed = String(raw || "")
      .trim()
      .replace(/\/+$/, "");
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { ok: false, reason: "invalid_url", normalized: trimmed };
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { ok: false, reason: "unsupported_protocol", normalized: trimmed };
    }
    const host = parsed.hostname.toLowerCase();
    const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
    return { ok: true, isLoopback, host, origin: parsed.origin, normalized: trimmed };
  }

  // Public /synapse/pulse archive, 2026-12-12 05:08:09 UTC, height 295. Never present it as live.
  // Original response SHA-256: f27fc9dee43832c7034adeabeac85628542b75f10736efaa3194667495defc6f
  const SNAPSHOT = {
    data_mode: "snapshot",
    snapshot_meta: {
      snapshot_at_utc: "2026-12-12T05:08:09Z",
      snapshot_source: "Built-in fallback from noegesis-testnet-1 (Height #295, Gen #2)",
    },
    genesis_reset: null,
    pushed_at_unix: 1797052089,
    live: false,
    status: {
      network: "testnet",
      network_id: "noegesis-testnet-1",
      genesis_hash: "a5f802f71b2e50dac82f1dc0cd77178106eed7ed89f282796af137595befabdc",
      corpus_root: "b410bc104044b34b58bc43b2470198e0882967dd26776e57a52eb212de049121",
      client_version: "noegesis-node/0.9.0",
      tip_hash: "dbeaf445728d3f11c6f4319101e3b915f8eed9a9cefb248bdedc383837d8df64",
      stage: "3.REVEAL",
      baseline_name: "NeuralSSM-RecurrentResidual-d32",
      baseline_arch_hash: "323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c",
      baseline_weight_root: "5509a19d7654dc5ce78d937897e882a1db39e32c5a9d7f44b5140fb9b671b098",
      zero_premine: true,
      bootstrap_open: true,
      isolated: false,
      chain_verified: true,
      bootstrap_difficulty_bits: 14,
      free_slots_used: 0,
      free_slots_max: 8,
      protocol_version: 7,
      height: 295,
      epoch: 30,
      h_start: 291,
      h_commit: 293,
      h_exam: 295,
      h_reveal: 298,
      h_final: 300,
      mempool_count: 0,
      generation: 2,
      baseline_gas_per_token: 9088,
      storage_chunks: 4,
      storage_bytes: 328704,
      peer_count: 3,
      baseline_loss_micro_nats: 3327534,
      baseline_bits_per_byte: 4.800616800189416,
      baseline_memory_kib: 324.25,
      circulating_noe: 37331.13671767,
      total_minted_noe: 37331.13671767,
      total_burned_noe: 0,
      remaining_reserve_noe: 20962668.86328233,
      upgrade: {
        network_id: "noegesis-testnet-1",
        local_protocol_version: 7,
        local_client_version: "noegesis-node/0.9.0",
        connected_peers: 3,
        higher_version_peers: 0,
        highest_peer_protocol: 7,
        highest_peer_client: "noegesis-node/0.9.0",
        upgrade_recommended: false,
        upgrade_required: false,
      },
    },
    storage: {
      live_chunks: 4,
      live_bytes: 328704,
      total_dedup_saved: 1024,
      total_gc_chunks: 2,
      total_gc_bytes: 263168,
      das_samples_per_ep: 4,
    },
    exam_bundle: {
      epoch: 30,
      mode: "layer1-live-feeds",
      active_epoch_locked: false,
      next_h_exam: 295,
      cutoff_unix: 1733658678,
      future_block_hash: "dbeaf445728d3f11c6f4319101e3b915f8eed9a9cefb248bdedc383837d8df64",
      exam_root: "24a604a8133c1ae0a4f0a75799ead4be84c358b867eca8e32666889db4969d23",
      canary_root: "a2685e030b39395d80059c91869147c47d47b99d439efcadc4bb396bbc58eb9c",
      exam_bytes: 1536,
      source_bytes: { arxiv: 614, "github-go": 614, "github-noegesis": 308 },
    },
    formal_exam: {
      available: true,
      layer: "layer2-zero-oracle-formal",
      epoch: 30,
      active_epoch: 30,
      h_exam_height: 295,
      active_epoch_locked: false,
      next_h_exam: 295,
      future_block_hash: "dbeaf445728d3f11c6f4319101e3b915f8eed9a9cefb248bdedc383837d8df64",
      exam_root: "23696a74227a4a617bfa0683e3e234e4e87d9c15ef69d692833eb6a2a216d427",
      task_count: 28,
      byte_len: 1281,
      category_counts: { arith: 4, bitwise: 4, boolean: 4, gcd: 4, modpow: 4, recurrence: 4, sort: 4 },
      sample_tasks: [
        { category: "arith", prompt: "Compute: (51 * 15) + 80 = ", expected: "845" },
        { category: "modpow", prompt: "Compute: (9^6) mod 18 = ", expected: "9" },
        { category: "gcd", prompt: "Compute: gcd(40, 50) = ", expected: "10" },
      ],
    },
    blocks: [
      {"height":295,"round":0,"epoch":30,"hash":"dbeaf445728d3f11c6f4319101e3b915f8eed9a9cefb248bdedc383837d8df64","prev_hash":"8bb23322cc3767561aa79a8a875f573cb3bbdd8e589e893cd14058a9798a1d9f","exam_root":"0000000000000000000000000000000000000000000000000000000000000000","tx_count":0,"qc_votes":3,"proposer":"noe1_e11ed7fa912d","timestamp":1796730678,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":294,"round":0,"epoch":30,"hash":"8bb23322cc3767561aa79a8a875f573cb3bbdd8e589e893cd14058a9798a1d9f","prev_hash":"7d19c0efb8d3133d655f6eea87c4b209c64803901e418ead79607dd7fa0d497c","exam_root":"0000000000000000000000000000000000000000000000000000000000000000","tx_count":0,"qc_votes":3,"proposer":"noe1_f393454600f8","timestamp":1796730653,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":293,"round":0,"epoch":30,"hash":"7d19c0efb8d3133d655f6eea87c4b209c64803901e418ead79607dd7fa0d497c","prev_hash":"6a0f4bc5fa0c30e6cd83c347b6138f5911f503959f41c3d2484b4b0278a12939","exam_root":"0000000000000000000000000000000000000000000000000000000000000000","tx_count":0,"qc_votes":3,"proposer":"noe1_e11ed7fa912d","timestamp":1796730648,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":292,"round":0,"epoch":30,"hash":"6a0f4bc5fa0c30e6cd83c347b6138f5911f503959f41c3d2484b4b0278a12939","prev_hash":"e3810d45e0b659898582567ca2fe501996134ed1cdd0ea9cd079f109588ade16","exam_root":"0000000000000000000000000000000000000000000000000000000000000000","tx_count":0,"qc_votes":3,"proposer":"noe1_e11ed7fa912d","timestamp":1796730618,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":291,"round":0,"epoch":30,"hash":"e3810d45e0b659898582567ca2fe501996134ed1cdd0ea9cd079f109588ade16","prev_hash":"a8e3f811b3eabb7b6866e9278e72875274be433914a1fb1d1f8cb2aa69a41e56","exam_root":"0000000000000000000000000000000000000000000000000000000000000000","tx_count":0,"qc_votes":3,"proposer":"noe1_17b5d3aa38a3","timestamp":1796730613,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":290,"round":0,"epoch":29,"hash":"a8e3f811b3eabb7b6866e9278e72875274be433914a1fb1d1f8cb2aa69a41e56","prev_hash":"f4a0d356f3b92c53f0977609961b1d691db7d6bc39804cd96c899077171ddf8a","exam_root":"181dc7a01479f9fd190902e197939846d2257a26700ed47d17b68b2a0a54990c","tx_count":0,"qc_votes":3,"proposer":"noe1_36c9752f5d1a","timestamp":1796730598,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":289,"round":0,"epoch":29,"hash":"f4a0d356f3b92c53f0977609961b1d691db7d6bc39804cd96c899077171ddf8a","prev_hash":"c160755c0bb8ad01d33614cf200b125b4c628472b4bbaac135cb952a5bccc0c0","exam_root":"181dc7a01479f9fd190902e197939846d2257a26700ed47d17b68b2a0a54990c","tx_count":0,"qc_votes":3,"proposer":"noe1_f393454600f8","timestamp":1796730593,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":288,"round":0,"epoch":29,"hash":"c160755c0bb8ad01d33614cf200b125b4c628472b4bbaac135cb952a5bccc0c0","prev_hash":"261535f70101b7dc7cd0c0d93876a65b13555ae90c5153ef346440606c212798","exam_root":"181dc7a01479f9fd190902e197939846d2257a26700ed47d17b68b2a0a54990c","tx_count":0,"qc_votes":3,"proposer":"noe1_17b5d3aa38a3","timestamp":1796730583,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":287,"round":0,"epoch":29,"hash":"261535f70101b7dc7cd0c0d93876a65b13555ae90c5153ef346440606c212798","prev_hash":"bb1cbb7983091de0e083e6360c4979956d68efe3e7a994cd06d47ce6247fa126","exam_root":"181dc7a01479f9fd190902e197939846d2257a26700ed47d17b68b2a0a54990c","tx_count":0,"qc_votes":3,"proposer":"noe1_e11ed7fa912d","timestamp":1796730558,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":286,"round":0,"epoch":29,"hash":"bb1cbb7983091de0e083e6360c4979956d68efe3e7a994cd06d47ce6247fa126","prev_hash":"1edffc00461b4c930f621b6976e6e9b3c43a449578076cc3b0a7af6413d55aa2","exam_root":"181dc7a01479f9fd190902e197939846d2257a26700ed47d17b68b2a0a54990c","tx_count":0,"qc_votes":3,"proposer":"noe1_e11ed7fa912d","timestamp":1796730528,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":285,"round":0,"epoch":29,"hash":"1edffc00461b4c930f621b6976e6e9b3c43a449578076cc3b0a7af6413d55aa2","prev_hash":"7e0582a8eccc32dad97749c3a6daad0795fe0997f363ac2a7260d63910224c8a","exam_root":"0000000000000000000000000000000000000000000000000000000000000000","tx_count":0,"qc_votes":3,"proposer":"noe1_36c9752f5d1a","timestamp":1796730508,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
      {"height":284,"round":0,"epoch":29,"hash":"7e0582a8eccc32dad97749c3a6daad0795fe0997f363ac2a7260d63910224c8a","prev_hash":"f993c79750b64bcc8191ec68130d5b350ab63e0e13b6211a8a5ae01e47335ec2","exam_root":"0000000000000000000000000000000000000000000000000000000000000000","tx_count":0,"qc_votes":3,"proposer":"noe1_e11ed7fa912d","timestamp":1796730498,"baseline_arch":"323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c"},
    ],
    epochs: [
      {"Epoch":6,"TierName":"Desktop","BaselineBeforeName":"ByteM0-Genesis-Uniform","BaselineAfterName":"GenesisChallenger-KN-Bigram","BaselineFullLoss":5545166,"BaselineCanaryLoss":5545166,"Breakthrough":true,"WinnerAddr":[78,55,132,106,142,169,127,43,243,88,85,89,175,219,223,127,222,170,37,207,205,171,155,177,48,98,11,171,222,32,204,165],"WinnerBrainName":"GenesisChallenger-KN-Bigram","WinnerFullLoss":3193418,"DeltaLMicroNats":2351748,"MintedNoets":2871093750000,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":true,"DedupSavedBytes":1024,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":7,"TierName":"Desktop","BaselineBeforeName":"GenesisChallenger-KN-Bigram","BaselineAfterName":"GenesisChallenger-KN-Bigram","BaselineFullLoss":3223340,"BaselineCanaryLoss":2645908,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":8,"TierName":"Desktop","BaselineBeforeName":"GenesisChallenger-KN-Bigram","BaselineAfterName":"GenesisChallenger-KN-Bigram","BaselineFullLoss":3408428,"BaselineCanaryLoss":4445926,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":9,"TierName":"Desktop","BaselineBeforeName":"GenesisChallenger-KN-Bigram","BaselineAfterName":"GenesisChallenger-KN-Bigram","BaselineFullLoss":3272261,"BaselineCanaryLoss":3106198,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":10,"TierName":"Desktop","BaselineBeforeName":"GenesisChallenger-KN-Bigram","BaselineAfterName":"GenesisChallenger-KN-Bigram","BaselineFullLoss":3622261,"BaselineCanaryLoss":4223689,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":11,"TierName":"Desktop","BaselineBeforeName":"GenesisChallenger-KN-Bigram","BaselineAfterName":"GenesisChallenger-KN-Bigram","BaselineFullLoss":3229397,"BaselineCanaryLoss":2649485,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":12,"TierName":"Desktop","BaselineBeforeName":"GenesisChallenger-KN-Bigram","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3477860,"BaselineCanaryLoss":4494687,"Breakthrough":true,"WinnerAddr":[176,36,216,80,167,142,187,38,236,231,250,126,23,167,251,56,218,39,130,64,40,2,213,81,169,1,60,166,199,91,30,61],"WinnerBrainName":"NeuralSSM-RecurrentResidual-d32","WinnerFullLoss":3327534,"DeltaLMicroNats":150326,"MintedNoets":862019921767,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":true,"DedupSavedBytes":0,"GCReclaimedChunks":2,"GCReclaimedBytes":263168},
      {"Epoch":13,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3160129,"BaselineCanaryLoss":2748631,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":14,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3054770,"BaselineCanaryLoss":3893789,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":15,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3364424,"BaselineCanaryLoss":3723647,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":16,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3230788,"BaselineCanaryLoss":2690740,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":17,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3366251,"BaselineCanaryLoss":4500353,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":18,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3544044,"BaselineCanaryLoss":2657976,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":19,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3105263,"BaselineCanaryLoss":2541044,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":20,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3091750,"BaselineCanaryLoss":3482871,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":21,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3277567,"BaselineCanaryLoss":2652708,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":22,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":2980265,"BaselineCanaryLoss":3410393,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":23,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3082938,"BaselineCanaryLoss":3379093,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":24,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3059859,"BaselineCanaryLoss":2951124,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":25,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3362113,"BaselineCanaryLoss":3247021,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":26,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":2996769,"BaselineCanaryLoss":3166363,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":27,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3167458,"BaselineCanaryLoss":3298048,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":28,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":3528340,"BaselineCanaryLoss":4028592,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
      {"Epoch":29,"TierName":"Desktop","BaselineBeforeName":"NeuralSSM-RecurrentResidual-d32","BaselineAfterName":"NeuralSSM-RecurrentResidual-d32","BaselineFullLoss":2980829,"BaselineCanaryLoss":2557643,"Breakthrough":false,"WinnerAddr":null,"WinnerBrainName":"","WinnerFullLoss":0,"DeltaLMicroNats":0,"MintedNoets":0,"TotalBurnedInEpoch":0,"Challenges":null,"Ratcheted":false,"DedupSavedBytes":0,"GCReclaimedChunks":0,"GCReclaimedBytes":0},
    ],
    validators: {"bft_active":true,"dynamic_bft_enabled":true,"validator_count":4,"total_stake_noe":400,"quorum_power":26666666667,"min_validator_stake":100,"fee_burn_bps":5000,"fee_proposer_share_bps":5000,"total_proposer_fees":0,"next_proposer":"noe1_36c9752f5d1a8ed0b1f4f93e5e29e4e74de611441d3b5e0fae844559f6612a86","validators":[{"address":"noe1_17b5d3aa38a33a438399bce9967a8fff43d81e890de636c72061b43c6abca230","voting_power":10000000000,"stake_noe":100,"onchain_staked_noe":0,"stake_source":"genesis_bootstrap_weight","share_pct":25},{"address":"noe1_36c9752f5d1a8ed0b1f4f93e5e29e4e74de611441d3b5e0fae844559f6612a86","voting_power":10000000000,"stake_noe":100,"onchain_staked_noe":0,"stake_source":"genesis_bootstrap_weight","share_pct":25},{"address":"noe1_e11ed7fa912df4460455b916be67970a438b57539666ac85e74eb873c50b9e05","voting_power":10000000000,"stake_noe":100,"onchain_staked_noe":0,"stake_source":"genesis_bootstrap_weight","share_pct":25},{"address":"noe1_f393454600f8e9d70b8171c3377681114bee1b6b825b082171ca6b9564e9a9fb","voting_power":10000000000,"stake_noe":100,"onchain_staked_noe":0,"stake_source":"genesis_bootstrap_weight","share_pct":25}]},
    lineage: [
      {
        generation: 0,
        epoch: 0,
        name: "ByteM0-Genesis-Uniform",
        winner: "Genesis",
        incumbent_loss_micro_nats: 0,
        incumbent_bits_per_byte: 0,
        loss_micro_nats: 5545166,
        bits_per_byte: 8,
        delta_l_micro_nats: 0,
        delta_l_bits_per_byte: 0,
        gas_per_token: 256,
        memory_kib: 2,
        arch_hash: "c09861a2c22e138bff8f2d24ff81d6db52bb69d814211bd91b47b559d445ddc8",
        weight_root: "30b009091219b757391b703313ea983674d229af757b45d36f1cd0889bec381c",
        minted_noe: 0,
      },
      {
        generation: 1,
        epoch: 6,
        name: "GenesisChallenger-KN-Bigram",
        winner: "noe1_4e37846a8ea9",
        incumbent_loss_micro_nats: 5545166,
        incumbent_bits_per_byte: 7.99998348910609,
        loss_micro_nats: 3193418,
        bits_per_byte: 4.6071283120855515,
        delta_l_micro_nats: 2351748,
        delta_l_bits_per_byte: 3.3928551770205386,
        gas_per_token: 512,
        memory_kib: 258,
        arch_hash: "cc809684964dfcda050ba92706821a6b6f2646dc75ee1e39e1c453ec70ada2e4",
        weight_root: "7fc187f986b82c06d26e2a91152156b4dd11bb6e13504b5bdc5ed0b690ebf7cd",
        minted_noe: 28710.9375,
      },
      {
        generation: 2,
        epoch: 12,
        name: "NeuralSSM-RecurrentResidual-d32",
        winner: "noe1_b024d850a78e",
        incumbent_loss_micro_nats: 3477860,
        incumbent_bits_per_byte: 5.017491374906091,
        loss_micro_nats: 3327534,
        bits_per_byte: 4.800616800189416,
        delta_l_micro_nats: 150326,
        delta_l_bits_per_byte: 0.21687457471667493,
        gas_per_token: 9088,
        memory_kib: 324.25,
        arch_hash: "323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c",
        weight_root: "5509a19d7654dc5ce78d937897e882a1db39e32c5a9d7f44b5140fb9b671b098",
        minted_noe: 8620.19921767,
      },
    ],
  };

  if (typeof globalThis !== "undefined" && typeof document === "undefined") {
    globalThis.__noegesisExplorerHelpers = { esc, safeHref, classifyNodeUrl, snapshot: SNAPSHOT };
    return;
  }

  const params = new URLSearchParams(location.search);
  let lang = params.get("lang") === "en" ? "en" : "zh";
  const $ = (id) => document.getElementById(id);
  const t = (zh, en) => (lang === "zh" ? zh : en);
  const present = (n) => n !== undefined && n !== null && n !== "";
  const number = (n, digits = 0) =>
    present(n) && Number.isFinite(+n)
      ? (+n).toLocaleString("en-US", { maximumFractionDigits: digits, minimumFractionDigits: digits })
      : "—";
  const list = (a) => (Array.isArray(a) ? a.filter((x) => x && typeof x === "object") : []);
  const short = (s, len = 8) =>
    String(s || "—").length > len + 7 ? String(s).slice(0, len) + "…" + String(s).slice(-5) : String(s || "—");
  function fmtUnixUtc(ts) {
    const date = new Date(Number(ts) * 1000);
    return ts && Number.isFinite(+date) ? date.toISOString().slice(0, 19).replace("T", " ") + " UTC" : "—";
  }
  const empty = () => t("当前数据源未提供记录", "No records from this source");
  const gen = (g) => (present(g.generation) ? "Gen " + number(g.generation) : "—");
  const epoch = (n) => t("第 " + number(n) + " 期", "Epoch " + number(n));
  const shape = (g) => Math.max(0, Number(g.generation) % 3);
  const arch = (b) => b.baseline_arch || b.baseline_arch_hash;
  const titles = {
    blocks: ["区块记录", "Blocks"],
    epochs: ["纪元结算", "Epochs"],
    validators: ["验证者", "Validators"],
    accounts: ["账户", "Accounts"],
    bounties: ["悬赏", "Bounties"],
    lineage: ["模型", "Model"],
  };
  let pending = null;
  let returnToSearch = false;
  $("detail").addEventListener("close", () => {
    if (pending) setData(pending.pulse, pending.mode);
    if (returnToSearch) {
      returnToSearch = false;
      $("query").focus({ preventScroll: true });
      $("results").hidden = true;
    }
  });
  let currentData = SNAPSHOT,
    active = "blocks",
    selected = NoegesisModels.requestedGeneration(params),
    view = {},
    source = "snapshot";
  const icons = [
    "M12 2 21 7 21 17 12 22 3 17 3 7Z M3 7 12 12 21 7 M12 12V22",
    "M21 11a9 9 0 1 0-2 7 M21 4v7h-7 M12 7v5l3 2",
    "M12 2 21 6 20 15Q18 19 12 22Q6 19 4 15L3 6Z M8 12l3 3 5-6",
    "M12 2 22 8 19 19 5 19 2 8Z M12 2v11L2 8 M12 13l10-5 M12 13l-7 6 M12 13l7 6",
    "M3 6a9 4 0 1 0 18 0a9 4 0 1 0-18 0 M3 6v12c0 5 18 5 18 0V6 M3 12c0 5 18 5 18 0",
  ];
  const icon = (i) => `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[i]}"/></svg>`;
  const btn = (kind, id, label, cls = "action") =>
    `<button class="${cls}" data-kind="${kind}" data-id="${esc(id)}">${esc(label)}</button>`;
  function fields(rows) {
    return (
      "<dl>" +
      rows
        .filter(([, v]) => present(v))
        .map(
          ([label, value]) =>
            `<div><dt>${esc(label)}</dt><dd><span>${esc(value)}</span>${
              /^(?:[0-9a-f]{64}|noe1[a-z0-9_]{30,})$/i.test(value)
                ? `<button data-copy aria-label="${t("复制", "Copy")} ${esc(label)}">⧉</button>`
                : ""
            }</dd></div>`
        )
        .join("") +
      "</dl>"
    );
  }
  function stats(g) {
    const before = +g.incumbent_bits_per_byte,
      after = +g.bits_per_byte;
    if (!(before > 0) || !present(g.bits_per_byte) || !Number.isFinite(after) || after < 0 || g.generation === 0)
      return null;
    return { before, after, gain: ((before - after) / before) * 100 };
  }
  function matchModel(b) {
    const hash = arch(b);
    if (!/^[0-9a-f]{64}$/i.test(hash) || /^0+$/.test(hash)) return;
    const matches = view.lineage.filter(
      (g) => g.arch_hash === hash && (!b.baseline_weight_root || g.weight_root === b.baseline_weight_root)
    );
    if (matches.length === 1) return matches[0];
  }
  function setData(pulse, mode) {
    if (!pulse?.status || !Number.isSafeInteger(pulse.status.height) || pulse.status.height < 0) return false;
    // The first relay response for the bundled archive is a refresh, not a
    // network switch. Keep open details on screen until the reader closes them.
    const archiveRefresh = source === "snapshot" && mode === "relay" && archived(pulse.status);
    if (mode === "relay") publicUnavailable = false;
    if (
      (!archiveRefresh && (mode !== source || pulse.local_origin !== currentData.local_origin)) ||
      pulse.status.network_id !== currentData.status.network_id ||
      pulse.status.genesis_hash !== currentData.status.genesis_hash
    ) {
      // Keep an explicit generation across source changes. renderLineage checks
      // availability and archive identity before enabling its download.
      $("detail").close();
      $("query").value = "";
      $("results").hidden = true;
      active = "blocks";
    }
    // Preserve the record and its links while a visitor reads it during a new block.
    if ($("detail").open) {
      pending = { pulse, mode };
      return true;
    }
    pending = null;
    if (
      mode === "local" &&
      source === mode &&
      pulse.local_origin === currentData.local_origin &&
      pulse.status.genesis_hash === currentData.status.genesis_hash &&
      !pulse.accounts &&
      pulse.status.height === currentData.status.height
    )
      pulse.accounts = currentData.accounts;
    source = mode;
    currentData = pulse;
    view = {
      blocks: list(pulse.blocks).sort((a, b) => b.height - a.height),
      epochs: list(pulse.epochs).sort((a, b) => b.Epoch - a.Epoch),
      validators: list(pulse.validators?.validators),
      lineage: list(pulse.lineage)
        .filter((g) => Number.isSafeInteger(g.generation) && g.generation >= 0)
        .sort((a, b) => a.generation - b.generation),
      accounts: list(pulse.accounts),
      bounties: list(pulse.bounties),
    };
    render();
    if (!$("results").hidden) search();
    return true;
  }
  function archived(status = currentData.status) {
    return status.network_id === NoegesisModels.network && status.genesis_hash === NoegesisModels.genesis;
  }
  function noPublicData() {
    return t("暂无可用的公开节点数据。", "No public node data is available. ");
  }
  function renderSource() {
    const st = currentData.status,
      cached = source === "snapshot" || currentData.live === false;
    const label =
      source === "snapshot"
        ? t("历史快照", "Archived snapshot")
        : source === "local"
        ? t("本地节点", "Local node")
        : archived()
        ? t("历史测试网", "Archive")
        : st.network === "testnet"
        ? t("测试网", "Testnet")
        : st.network_id || t("公共节点", "Public feed");
    $("source-pill").textContent = label + (source !== "snapshot" && cached ? t(" · 缓存", " · Cached") : "");
    $("source").classList.toggle("cached", cached || archived());
    const note = $("archive-note");
    const unavailable = source !== "local" && publicUnavailable;
    note.hidden = !archived() && !unavailable;
    if (archived()) {
      const block = view.blocks.find(b => b.height === st.height);
      note.textContent = (source !== "local" && cached ? t("暂无实时上报。", "No live updates. ") : "") +
        t("以下为旧测试网历史快照，余额已作废。主线已切换到 Wire v11。受邀技术测试网与公开测试网均未开放。",
          "Showing a historical snapshot of the old testnet. Balances are void. The main branch now uses Wire v11. Neither the invite-only technical testnet nor the public testnet is open.") +
        (block?.timestamp ? t(" 存档最新区块时间 ", " Latest archived block ") + fmtUnixUtc(block.timestamp) : "");
    } else {
      note.textContent = unavailable ? relayNotice() : "";
    }
    $("origin").textContent = [
      st.network_id,
      currentData.local_origin,
      currentData.pushed_at_unix
        ? (source === "snapshot" ? t("快照时间 ", "Snapshot taken ") : t("中继刷新 ", "Relay updated ")) +
          fmtUnixUtc(currentData.pushed_at_unix)
        : "",
    ]
      .filter(Boolean)
      .join(" · ");
  }
  function render() {
    const st = currentData.status;
    renderSource();
    const units = [
      [t("区块高度", "Block height"), "#" + number(st.height)],
      [
        archived() ? t("存档纪元", "Archived epoch") : t("当前纪元", "Current epoch"),
        number(st.epoch),
        {
          "1.COMMIT": t("提交", "Commit"),
          "2.EXAM": t("考试", "Exam"),
          "3.REVEAL": t("揭示", "Reveal"),
          "4.FINALIZE": t("结算", "Settle"),
        }[st.stage] || st.stage,
      ],
      [
        archived() ? t("存档验证者", "Archived validators") : t("验证者", "Validators"),
        number(currentData.validators?.validator_count ?? (view.validators.length || null)),
      ],
      [archived() ? t("存档冠军", "Archived winner") : t("当前模型", "Current model"), gen(st)],
      [t("累计铸造", "Total minted"), number(st.total_minted_noe, 2), "NOE"],
    ];
    $("vitals-grid").innerHTML = units
      .map(
        ([title, value, suffix], i) => `<div class="vital-card">
      ${icon(i)}<div><span>${title}</span><strong>${value}${
          suffix ? ` <small>${esc(suffix)}</small>` : ""
        }</strong></div></div>`
      )
      .join("");
    renderLineage();
    renderRecords();
    renderNetwork();
    if (!$("results").hidden && !$("results").contains(document.activeElement)) search();
    showReset();
    if (active === "accounts" && !currentData.accounts) loadAccounts();
  }
  function model() {
    if (selected !== null) return view.lineage.find((g) => g.generation === selected);
    return view.lineage.find((g) => g.generation === currentData.status.generation) || view.lineage.at(-1);
  }
  function downloadLink(g) {
    const m = NoegesisModels.match(currentData.status, g);
    if (!m) return '<span class="no-copy">' + t("暂无匹配的公开副本", "No matching public copy") + "</span>";
    return `<a class="model-download" href="download.html?gen=${m.id}&amp;lang=${lang}">${t("下载与验证 ↓", "Download & verify ↓")}</a>`;
  }

  function syncModelLinks(g, matched) {
    for (const a of document.querySelectorAll("[data-model-link], a[href^='/']")) {
      const download = a.hasAttribute("data-model-link");
      if (download && selected !== null && !matched) {
        a.removeAttribute("href");
        a.setAttribute("aria-disabled", "true");
        continue;
      }
      a.removeAttribute("aria-disabled");
      const url = new URL(a.getAttribute("href") || "download.html", location.href);
      if (url.pathname !== "/" && !download) continue;
      url.searchParams.delete("gen");
      if (matched) url.searchParams.set("gen", matched.id);
      else if (!g) {
        for (const value of new URL(location.href).searchParams.getAll("gen")) url.searchParams.append("gen", value);
      }
      url.searchParams.set("lang", lang);
      a.setAttribute("href", url.pathname + url.search + url.hash);
    }
  }

  function renderLineage() {
    const all = view.lineage,
      g = model(),
      box = $("champions");
    const matched = g && NoegesisModels.match(currentData.status, g);
    const page = new URL(location.href);
    if (selected === null) page.searchParams.delete("gen");
    else if (selected !== undefined) page.searchParams.set("gen", selected);
    if (page.searchParams.has("lang") || lang === "en") page.searchParams.set("lang", lang);
    if (page.href !== location.href) window.history.replaceState(null, "", page.href);
    syncModelLinks(g, matched);
    $("history").disabled = !all.length;
    const i = all.indexOf(g),
      first = Math.max(0, Math.min(i - 1, all.length - 3));
    const visible = all.slice(first, first + 3);
    const html = visible
      .map(
        (m) => `<button data-model="${m.generation}" data-shape="${shape(m)}" aria-pressed="${m === g}">
      <b>${gen(m)}</b><span>${m.generation === 0 ? t("创世模型", "Genesis") : epoch(m.epoch)}</span></button>`
      )
      .join("");
    if ($("generations").innerHTML !== html) {
      const focus = document.activeElement?.dataset.model;
      $("generations").innerHTML = html;
      if (focus) $("generations").querySelector(`[data-model="${focus}"]`)?.focus({ preventScroll: true });
    }
    $("pages").innerHTML =
      g && all.length > 3
        ? `<button data-model="${all[Math.max(0, i - 1)].generation}" ${!i ? "disabled" : ""}>←</button>
      ${i + 1} / ${all.length}<button data-model="${all[Math.min(i + 1, all.length - 1)].generation}" ${
            i === all.length - 1 ? "disabled" : ""
          }>→</button>`
        : "";
    if (!g) {
      lastDetail = null;
      delete box.dataset.shape;
      box.textContent = selected === null ? empty() : all.length
        ? t("代次无效或当前记录中没有该模型。请选择上方代次。", "This generation is invalid or unavailable. Choose a model above.")
        : t("当前数据源没有所选代次的记录。", "This source has no record for the requested generation.");
      return;
    }
    const s = stats(g),
      current = g.generation === currentData.status.generation;
    box.dataset.shape = shape(g);
    const head = `<div class="model-title"><strong>${gen(g)}</strong><span>${
      current ? archived() ? t("存档冠军", "Archived winner") : t("当前模型", "Current model") : epoch(g.epoch)
    }</span></div>
      <h3>${esc(g.name)}</h3>`;
    const score = s
      ? `<div class="score">${t("预测损失（越低越好）", "Loss (lower is better)")} <strong>${
          s.gain >= 0 ? "↓" : "↑"
        } ${number(Math.abs(s.gain), 2)}%</strong></div>
      ${[
        [t("上一代", "Previous"), s.before],
        [t("这一代", "Selected"), s.after],
      ]
        .map(
          ([name, v]) =>
            `<div class="score-line"><span>${name}</span><i><b style="width:${
              (100 * v) / Math.max(s.before, s.after)
            }%"></b></i>${number(v, 3)}</div>`
        )
        .join("")}`
      : `<p>${
          g.generation === 0
            ? t(
                "所有字节的预测概率相同，后续模型从这里开始挑战。",
                "Every byte is equally likely. This is the starting point for new challengers."
              )
            : t("本期没有同卷对比数据。", "No paired scores available.")
        }</p>`;
    const trial = matched ? `/?gen=${matched.id}&amp;lang=${lang}#playground` : "/?lang=" + lang + "#playground";
    const htmlDetail =
      head +
      score +
      `<div class="model-actions">${btn("lineage", i, t("查看模型详情 →", "Model details →"))}
      ${downloadLink(g)}<a href="${trial}">${t("试跑示例 ↗", "Try models ↗")}</a></div>`;
    if (lastDetail !== htmlDetail) {
      box.innerHTML = htmlDetail;
      lastDetail = htmlDetail;
    }
  }

  let lastTable, lastDetail;
  function renderRecords() {
    const keys = ["blocks", "epochs", "validators"];
    if (view.accounts.length || source === "local") keys.push("accounts");
    keys.push("bounties");
    if (!keys.includes(active)) active = "blocks";
    const tabs = keys
      .map((k) => `<button data-tab="${k}" aria-pressed="${k === active}">${t(...titles[k])}</button>`)
      .join("");
    if ($("tabs").innerHTML !== tabs) $("tabs").innerHTML = tabs;
    const rows = view[active];
    $("scope").textContent = number(rows.length) + t(" 条记录", " records");
    let headings, cells;
    const cell = (v, idx) => (idx === 0 || (active === "blocks" && idx === 3) ? v : esc(v ?? "—"));
    if (active === "blocks") {
      headings = t(
        ["区块高度", "区块哈希", "纪元", "模型架构", "交易数", "共识票数", "出块时间 · UTC"],
        ["Height", "Block hash", "Epoch", "Model arch.", "Txs", "QC votes", "Block time · UTC"]
      );
      cells = (b, i) => {
        const g = matchModel(b);
        return [
          icon(0) + btn(active, i, "#" + number(b.height)),
          short(b.hash, 9),
          number(b.epoch),
          g ? btn("lineage", view.lineage.indexOf(g), gen(g), "tag shape" + shape(g)) : esc(short(arch(b), 5)),
          number(b.tx_count),
          number(b.qc_votes),
          fmtUnixUtc(b.timestamp).slice(5, 19) || "—",
        ];
      };
    } else if (active === "epochs") {
      headings = t(
        ["纪元", "结算结果", "结算后模型", "铸造 NOE", "挑战数"],
        ["Epoch", "Outcome", "Resulting model", "Minted NOE", "Challenges"]
      );
      cells = (e, i) => [
        btn(active, i, epoch(e.Epoch)),
        e.Ratcheted ? t("模型更新", "Advanced") : t("模型延续", "Unchanged"),
        e.BaselineAfterName,
        number(e.MintedNoets / 1e8, 2),
        list(e.Challenges).length,
      ];
    } else if (active === "validators") {
      headings = t(
        ["验证者地址", "投票权", "占比", "链上质押 NOE"],
        ["Validator", "Voting power", "Share", "Staked NOE"]
      );
      cells = (v, i) => [
        btn(active, i, short(v.address, 14)),
        number(v.voting_power),
        number(v.share_pct, 1) + "%",
        number(v.onchain_staked_noe, 2),
      ];
    } else if (active === "accounts") {
      headings = t(["账户", "地址", "可用 NOE", "Nonce"], ["Account", "Address", "Liquid NOE", "Nonce"]);
      cells = (a, i) => [
        btn(active, i, a.name || short(a.address)),
        short(a.address),
        number(a.balance_noe, 2),
        number(a.nonce),
      ];
    } else {
      headings = t(["悬赏", "方式", "奖励 NOE", "状态"], ["Bounty", "Mode", "Reward NOE", "Status"]);
      cells = (b, i) => [btn(active, i, b.title), b.mode, number(b.reward_noe, 2), b.status];
    }
    const table = rows.length
      ? `<table class="${active}"><thead><tr>${headings.map((x) => `<th>${x}</th>`).join("")}<th></th></tr></thead>
      <tbody>${rows
        .map(
          (row, i) =>
            `<tr data-index="${i}">${cells(row, i)
              .map((v, j) => `<td>${cell(v, j)}</td>`)
              .join("")}<td>›</td></tr>`
        )
        .join("")}</tbody></table>`
      : `<p class="empty">${
          active === "bounties" && Array.isArray(currentData.bounties) ? t("暂无悬赏", "No bounties listed") : empty()
        }</p>`;
    if (lastTable !== table) {
      $("records").innerHTML = table;
      lastTable = table;
    }
  }
  let activeRole = ["evolver", "cortex"].includes(params.get("role")) ? params.get("role") : "neuron";
  const localNodeCommands = `(
set -e
d="$(mktemp -d)"
./bin/noegesis-wallet keygen -out "$d/validator.json"
common=(-network devnet -anchor devnet:local -unix "$(date +%s)")
./bin/noegesis-node gentx "\${common[@]}" -validator-key "$d/validator.json" -power 20000000000 > "$d/entry"
./bin/noegesis-node genesis "\${common[@]}" -gentx "$d/entry" > "$d/genesis.json"
checked="$(./bin/noegesis-node verify-genesis -network devnet -genesis-file "$d/genesis.json")"
flags=(-network devnet -genesis-file "$d/genesis.json" -genesis-hash "\${checked##*genesis_hash=}" -data-dir "$d/data")
./bin/noegesis-node init-validator-state "\${flags[@]}"
printf 'GENESIS=%q\\n' "$d/genesis.json"
./bin/noegesis-node run "\${flags[@]}" -validator-key "$d/validator.json" -p2p-addr 127.0.0.1:9090 -http-addr 127.0.0.1:8090
)`;
  const trainCommands = `(
set -e
m="$(mktemp -d)"
./bin/noegesis-wallet keygen -out "$m/miner.json"
python3 sdk/python/noegesis_miner.py --node http://127.0.0.1:8090 --wallet "$m/miner.json" \\
  --wallet-bin ./bin/noegesis-wallet --train WHITEPAPER.md --state-file "$m/pending.json"
)`;
  const clusterCommand = "make docker-e2e";
  const ROLE_GUIDES = {
    neuron: {
      zh: {
        title: "在电脑上启动单节点开发网",
        badge: "Bash · Go 1.27+",
        desc: "先按首页指南编译主线，在 noegesis 目录用 Bash 运行。每次会在新临时目录创建独立的 Wire v11 开发网，仅供本机演示。保持终端开启，记下输出的 GENESIS 行供验真使用。在本机打开 http://127.0.0.1:8090/api/status 查看进度。",
        cmd: localNodeCommands,
        more: "首页编译步骤 →",
        path: "/#genesis",
      },
      en: {
        title: "Start a single-node devnet",
        badge: "Bash · Go 1.27+",
        desc: "Build main using the homepage guide, then run this in Bash from the noegesis directory. Each run creates a separate Wire v11 devnet in a fresh temporary directory for local use only. Keep this terminal open and save the GENESIS line for verification. Check http://127.0.0.1:8090/api/status locally.",
        cmd: localNodeCommands,
        more: "Build instructions →",
        path: "/#genesis",
      },
    },
    evolver: {
      zh: {
        title: "在本机训练并与本地基线比较",
        badge: "Python 3",
        desc: "按「运行节点」启动本地开发网后，另开终端进入 noegesis 目录。示例会创建临时钱包，用 WHITEPAPER.md 训练并提交到本机。等结算后再按代次下载。示例未声明权重许可，开发网会提示警告。只提交你有权公开的模型。",
        cmd: trainCommands,
        more: "其他训练方式与模型导入 ↗",
        path: "README.md",
      },
      en: {
        title: "Train against your local baseline",
        badge: "Python 3",
        desc: "Start the devnet under Run a node. In another terminal, open the noegesis directory. The demo creates a temporary wallet, trains on WHITEPAPER.md and submits locally. Wait for settlement before downloading. The devnet warns about the unspecified model license. Only submit models you may share.",
        cmd: trainCommands,
        more: "More training and import examples ↗",
        path: "README.md",
      },
    },
    cortex: {
      zh: {
        title: "观察本地多节点验证",
        badge: "Docker Compose",
        desc: "在主线源码目录运行三节点演练，需要 Go 1.27+、Make 和 Python 3。受邀技术测试网不设奖励，开网前还需完成四机、两个网络、连续 72 小时的实测。",
        cmd: clusterCommand,
        more: "技术测试网计划 ↗",
        path: "docs/TECH-TESTNET-PLAN.md",
      },
      en: {
        title: "Watch local validators agree on blocks",
        badge: "Docker Compose",
        desc: "Run this three-node demo from the main source directory with Go 1.27+, Make and Python 3. The invite-only technical testnet offers no rewards. It still needs a 72-hour trial on four machines across two networks.",
        cmd: clusterCommand,
        more: "Technical testnet plan ↗",
        path: "docs/TECH-TESTNET-PLAN.md",
      },
    },
  };

  function renderJoinGuide() {
    const box = document.getElementById("join-box");
    if (!box) return;
    const g = ROLE_GUIDES[activeRole][lang];
    document.querySelectorAll("#role-tabs .role-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-role") === activeRole);
    });
    box.innerHTML = `
      <div class="join-head">
        <div>
          <strong style="font-family:var(--serif);font-size:1.05rem;">${esc(g.title)}</strong>
        </div>
        <div style="display:flex;gap:0.45rem;align-items:center;">
          <span class="niche-badge">${esc(g.badge)}</span>
          <button id="btn-copy-join" class="btn-ctrl active" type="button">${
            lang === "zh" ? "复制命令" : "Copy"
          }</button>
        </div>
      </div>
      <div style="font-size:0.86rem;color:var(--ink-muted);line-height:1.55;">${esc(g.desc)}</div>
      <pre class="join-pre" id="join-cmd-pre">${esc(g.cmd)}</pre>
    `;
    if (g.more) {
      const link = document.createElement("a");
      link.href = g.path.startsWith("/") ? g.path : "https://github.com/noegesis/noegesis/blob/main/" + g.path;
      link.className = "action";
      link.textContent = g.more;
      box.append(link);
    }
    const copyBtn = document.getElementById("btn-copy-join");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard
            .writeText(g.cmd)
            .then(() => {
              copyBtn.textContent = lang === "zh" ? "✓ 已复制" : "✓ Copied";
              setTimeout(() => {
                copyBtn.textContent = lang === "zh" ? "复制命令" : "Copy";
              }, 1800);
            })
            .catch(() => {
              copyBtn.textContent = t("请手动复制", "Select text to copy");
            });
        }
      });
    }
  }

  document.querySelectorAll("#role-tabs .role-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeRole = btn.dataset.role;
      const page = new URL(location.href);
      page.searchParams.set("role", activeRole);
      window.history.replaceState(null, "", page.href);
      renderJoinGuide();
      const g = model();
      syncModelLinks(g, g && NoegesisModels.match(currentData.status, g));
    });
  });

  function showReset() {
    const gr = currentData.genesis_reset;
    $("genesis-reset-banner").hidden = !gr?.previous_genesis_hash || !gr?.new_genesis_hash;
    if (gr)
      $("genesis-reset-banner").textContent =
        t("测试网创世已重置，接入前请核对创世文件。", "Genesis reset. Verify genesis.json before connecting. ") +
        fmtUnixUtc(gr.reset_at_unix) +
        " · " +
        short(gr.previous_genesis_hash, 16) +
        " → " +
        short(gr.new_genesis_hash, 16);
  }
  function renderNetwork() {
    const {
      status: st,
      validators: v = {},
      storage: disk = {},
      exam_bundle: exam = {},
      formal_exam: formal = {},
    } = currentData;
    const groups = [
      [
        archived() ? t("存档网络与节点", "Archived network & nodes") : t("网络与节点", "Network & nodes"),
        [
          ["Network", st.network_id],
          ["Genesis", st.genesis_hash],
          ["Tip", st.tip_hash],
          ["Client", st.client_version],
          ["Protocol", st.protocol_version],
          ["Peers", st.peer_count],
          [t("活跃节点", "Active nodes"), currentData.active_neurons],
          [
            t("协议升级", "Upgrade"),
            st.upgrade?.upgrade_required
              ? t("需要升级", "Required")
              : st.upgrade?.upgrade_recommended
              ? t("建议升级", "Recommended")
              : undefined,
          ],
          ["Notice", st.upgrade?.notice],
          ["Stage", st.stage],
          ["Mempool", st.mempool_count],
          ["Isolated", st.isolated],
          ["Chain verified (node)", st.chain_verified],
          ["Baseline", st.baseline_name],
          ["ArchHash", st.baseline_arch_hash],
          ["WeightRoot", st.baseline_weight_root],
        ],
      ],
      [
        t("验证与发行", "Validation & issuance"),
        [
          ["BFT", v?.bft_active],
          ["Dynamic BFT", v?.dynamic_bft_enabled],
          ["Quorum power", v?.quorum_power],
          ["Next proposer", v?.next_proposer],
          ["Min. stake (NOE)", v?.min_validator_stake],
          ["Fee burn (bps)", v?.fee_burn_bps],
          ["Proposer share (bps)", v?.fee_proposer_share_bps],
          ["Total proposer fees", v?.total_proposer_fees],
          ["Minted (NOE)", st.total_minted_noe],
          ["Burned (NOE)", st.total_burned_noe],
          ["Reserve (NOE)", st.remaining_reserve_noe],
          ["Free slots used", st.free_slots_used],
          ["Free slots", st.free_slots_max],
          ["Bootstrap bits", st.bootstrap_difficulty_bits],
          ["Bootstrap open", st.bootstrap_open],
        ],
      ],
      [
        t("考卷与样题", "Exams & examples"),
        [
          ["Epoch", exam?.epoch],
          ["Mode", exam?.mode],
          ["Locked", exam?.active_epoch_locked],
          ["ExamRoot", exam?.exam_root],
          ["CanaryRoot", exam?.canary_root],
          ["Bytes", exam?.exam_bytes],
          ...Object.entries(exam?.source_bytes || {}),
          ["Formal exam", formal?.layer],
          ["Epoch", formal?.epoch],
          ["Locked", formal?.active_epoch_locked],
          ["Tasks", formal?.task_count],
          ["Bytes", formal?.byte_len],
          ["ExamRoot", formal?.exam_root],
          ["Seed block", formal?.future_block_hash],
          ...list(formal?.sample_tasks || formal?.tasks)
            .slice(0, 7)
            .map((x) => [x.category, String(x.prompt ?? "") + (x.expected ?? x.answer ?? "")]),
        ],
      ],
      [
        t("模型存储", "Model storage"),
        [
          ["Live chunks", disk?.live_chunks ?? st.storage_chunks],
          ["Live bytes", disk?.live_bytes ?? st.storage_bytes],
          ["Deduplicated bytes", disk?.total_dedup_saved],
          ["Reclaimed chunks", disk?.total_gc_chunks],
          ["Reclaimed bytes", disk?.total_gc_bytes],
          ["Samples / epoch", disk?.das_samples_per_ep],
        ],
      ],
    ];
    groups.forEach(([title, rows], i) => {
      let panel = $("network").children[i];
      if (!panel) {
        panel = document.createElement("details");
        panel.innerHTML = "<summary></summary><div></div>";
        $("network").append(panel);
      }
      panel.firstChild.textContent = title;
      panel.lastChild.innerHTML = rows.some(([, v]) => present(v)) ? fields(rows) : empty();
    });
  }

  function open(title, body) {
    $("results").hidden = true;
    $("detail-title").textContent = title;
    $("content").innerHTML = body;
    if (!$("detail").open) $("detail").showModal();
    $("detail").scrollTop = 0;
    $("close").focus({ preventScroll: true });
  }
  function history() {
    let total = 0;
    const rows = view.lineage
      .map((g, i) => {
        const s = stats(g);
        if (s) total += s.before - s.after;
        return `<div class="history-row" style="--gain:${s ? Math.max(0, Math.min(100, s.gain)) : 0}%">${btn(
          "lineage",
          i,
          gen(g)
        )}<span>${epoch(g.epoch)}</span>
        <span>${s ? number(s.before, 3) + " → " : ""}${number(g.bits_per_byte, 3)}</span>
        <b>${s ? number(s.gain, 2) + "%" : "—"}</b></div>`;
      })
      .join("");
    open(
      t("历代模型对比", "Model history"),
      `<p>${t(
        "每一行比较同一份考卷上的预测损失，单位为比特 / 字节（bpb），越低越好。每期题目不同，请只在同一行比较。",
        "Compare loss in bits per byte (bpb) within each row. Lower is better. Tests differ across epochs."
      )}</p>
      ${rows}<p>${t("各期同卷损失降幅之和", "Sum of paired loss reductions")} · ${number(total, 3)} bpb</p>`
    );
  }
  function showRecord(k, i) {
    const row = view[k]?.[i];
    if (!row) return;
    if (k === "lineage") {
      const g = row,
        s = stats(g);
      selected = g.generation;
      renderLineage();
      const e = view.epochs.findIndex((e) => e.Epoch === g.epoch && e.BaselineAfterName === g.name);
      const blocks = view.blocks.filter((b) => matchModel(b) === g);
      open(
        gen(g) + " · " + epoch(g.epoch),
        `<h3>${esc(g.name)}</h3><p>${t(
          "同一份考卷上，每个字节平均需要的比特数越少，预测越准。",
          "On the same test, fewer bits per byte means better prediction."
        )}</p>` +
          (e >= 0 ? btn("epochs", e, t("查看该期结算 →", "View settlement →")) : "") +
          fields([
            [t("上一代损失", "Previous loss"), s ? number(s.before, 3) + " bpb" : null],
            [t("本代损失", "Model loss"), number(g.bits_per_byte, 3) + " bpb"],
            [t("损失降低", "Reduction"), s ? number(s.gain, 2) + "%" : null],
            [t("提交者", "Submitted by"), g.winner],
            [t("本期铸造", "Minted"), number(g.minted_noe, 2) + " NOE"],
            ["Gas / token", g.gas_per_token],
            [t("内存", "Memory"), number(g.memory_kib, 2) + " KiB"],
            ["ArchHash", g.arch_hash],
            ["WeightRoot", g.weight_root],
          ]) +
          (blocks.length
            ? `<p>${t("近期使用该架构的区块", "Recent blocks using this architecture")}</p><div class="links">${blocks
                .map((b) => btn("blocks", view.blocks.indexOf(b), "#" + number(b.height)))
                .join("")}</div>`
            : "") +
          downloadLink(g)
      );
    } else if (k === "blocks") {
      const b = row,
        g = matchModel(b);
      const prev = view.blocks.findIndex((p) => p.hash && p.hash === b.prev_hash);
      open(
        t("区块 #", "Block #") + number(b.height),
        '<div class="links">' +
          (g ? btn("lineage", view.lineage.indexOf(g), gen(g) + t(" 模型架构 →", " architecture →")) : "") +
          (prev >= 0 ? btn("blocks", prev, t("父区块", "Parent") + " #" + number(view.blocks[prev].height)) : "") +
          "</div>" +
          fields([
            [t("区块哈希", "Block hash"), b.hash],
            [t("父区块", "Parent"), b.prev_hash],
            [t("出块时间", "Time"), fmtUnixUtc(b.timestamp)],
            [t("纪元", "Epoch"), b.epoch],
            [t("轮次", "Round"), b.round],
            [t("提议者", "Proposer"), b.proposer],
            [t("共识票数", "QC votes"), b.qc_votes],
            [t("交易数", "Transactions"), b.tx_count],
            ["TxRoot", b.tx_root],
            ["StateRoot", b.state_root],
            ["ExamRoot", /^0+$/.test(b.exam_root) ? "—" : b.exam_root],
            ["ArchHash", arch(b)],
            ["WeightRoot", b.baseline_weight_root],
          ]) +
          `<p>${t(
            "区块摘要只包含交易数量。仅凭架构哈希无法确认模型权重。",
            "Block summaries include transaction counts only. Architecture alone cannot identify weights."
          )}</p>`
      );
    } else if (k === "epochs") {
      const e = row;
      const m = view.lineage.findIndex((g) => g.epoch === e.Epoch && g.name === e.BaselineAfterName);
      open(
        epoch(e.Epoch),
        fields([
          [t("级别", "Tier"), e.TierName],
          [t("原模型", "Before"), e.BaselineBeforeName],
          [t("结算后模型", "After"), e.BaselineAfterName],
          [t("胜出模型", "Winner"), e.WinnerBrainName],
          [t("模型更新", "Advanced"), e.Ratcheted],
          ["ΔL (µnat)", e.DeltaLMicroNats],
          [t("铸造 NOE", "Minted NOE"), number(e.MintedNoets / 1e8, 2)],
          [t("销毁 NOE", "Burned NOE"), number(e.TotalBurnedInEpoch / 1e8, 8)],
          ["Dedup (B)", e.DedupSavedBytes],
          ["GC (B)", e.GCReclaimedBytes],
          ...list(e.Challenges).map((c, i) => [t("挑战 ", "Challenge ") + (i + 1), JSON.stringify(c)]),
        ]) + (m >= 0 ? btn("lineage", m, gen(view.lineage[m]) + " →") : "")
      );
    } else {
      const entries = {
        validators: [
          ["Address", row.address],
          ["Voting power", row.voting_power],
          ["Share (%)", row.share_pct],
          ["On-chain stake (NOE)", row.onchain_staked_noe],
          ["Weight source", row.stake_source],
        ],
        accounts: [
          ["Name", row.name],
          ["Address", row.address],
          ["Balance (NOE)", row.balance_noe],
          ["Nonce", row.nonce],
        ],
        bounties: [
          ["Title", row.title],
          ["Mode", row.mode],
          ["Status", row.status],
          ["Reward (NOE)", row.reward_noe],
          ["Winner", row.winner],
        ],
      };
      open(
        t(...titles[k]),
        fields(entries[k]) +
          (row.stake_source === "genesis_bootstrap_weight"
            ? `<p>${t("创世投票权重不能作为余额花费。", "Genesis voting weight is not spendable.")}</p>`
            : "")
      );
    }
  }

  function search() {
    const q = $("query").value.trim().toLowerCase();
    const choices = [];
    const add = (k, describe) =>
      view[k].forEach((x, i) => {
        const [label, ...values] = describe(x);
        if (values.some((v) => present(v) && String(v).toLowerCase().includes(q))) {
          choices.push([k, i, label, values.some((v) => String(v).toLowerCase() === q)]);
        }
      });
    if (q) {
      add("blocks", (b) => ["#" + number(b.height) + " · " + short(b.hash), b.height, "#" + b.height, b.hash]);
      add("lineage", (g) => [
        gen(g) + " · " + g.name,
        gen(g),
        "gen" + g.generation,
        g.name,
        g.arch_hash,
        g.weight_root,
        g.winner,
      ]);
      add("epochs", (e) => [epoch(e.Epoch), e.Epoch, epoch(e.Epoch), "epoch " + e.Epoch]);
      add("validators", (v) => [short(v.address, 15), v.address]);
      add("accounts", (a) => [short(a.address, 15), a.address, a.name]);
    }
    $("results").hidden = false;
    $("results").innerHTML =
      `<p>${t("仅搜索已载入的记录", "Search loaded records only")} · ${view.blocks.length} ${t("区块", "blocks")} · ${
        view.epochs.length
      } ${t("纪元", "epochs")}</p>` +
      (!q
        ? ""
        : choices.length
        ? choices
            .sort((a, b) => b[3] - a[3])
            .slice(0, 8)
            .map(([k, i, label]) =>
              btn(k, i, (k === "blocks" ? t("区块", "Block") : t(...titles[k])) + "   " + label, "hit")
            )
            .join("")
        : `<p>${t("当前范围内没有匹配记录", "No matches in loaded records")}</p>`);
  }
  function translate() {
    document.documentElement.lang = t("zh-CN", "en");
    document.querySelectorAll("[data-en]").forEach((el) => {
      el.dataset.zh ??= el.textContent;
      el.textContent = t(el.dataset.zh, el.dataset.en);
    });
    for (const l of ["zh", "en"]) $("lang-" + l).classList.toggle("active", lang === l);
    document.title = document.querySelector("h1").textContent + " · Noegesis";
    $("query").placeholder = t("搜索区块高度、哈希、模型或地址", "Block, hash, model or address");
    $("query").setAttribute("aria-label", $("query").placeholder);
    renderJoinGuide();
    renderConnectionNote();
    render();
  }
  $("lang-zh").onclick = () => {
    lang = "zh";
    translate();
  };
  $("lang-en").onclick = () => {
    lang = "en";
    translate();
  };
  $("query").oninput = $("query").onfocus = search;
  $("query").onkeydown = (e) => {
    if (e.key === "Enter" && !e.isComposing) {
      e.preventDefault();
      $("results").querySelector("button")?.click();
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      $("results").querySelector("button")?.focus();
    }
  };
  document.addEventListener("keydown", (e) => {
    if ($("detail").open) return;
    if (e.key === "/" && e.target.tagName !== "INPUT" && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      $("query").focus();
    }
    if (e.key === "Escape") {
      $("results").hidden = true;
      $("query").blur();
    }
  });
  document.addEventListener("focusin", (e) => {
    if (!e.target.closest(".search")) $("results").hidden = true;
  });
  document.addEventListener("click", async (e) => {
    if (!e.target.closest(".search")) $("results").hidden = true;
    const copy = e.target.closest("[data-copy]");
    if (copy) {
      const text = copy.previousElementSibling.textContent;
      try {
        await navigator.clipboard.writeText(text);
        copy.textContent = "✓";
        setTimeout(() => {
          copy.textContent = "⧉";
        }, 1600);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(copy.previousElementSibling);
        window.getSelection().removeAllRanges();
        window.getSelection().addRange(range);
      }
      return;
    }
    const button = e.target.closest("button");
    if (button) {
      const { kind, id, tab, model } = button.dataset;
      if (kind) {
        // Keep the original opener while following links inside the dialog.
        if (!$("detail").open) returnToSearch = $("results").contains(button);
        showRecord(kind, +id);
      }
      if (tab) {
        active = tab;
        if (tab === "accounts") loadAccounts();
        renderRecords();
        $("records").scrollTo(0, 0);
        $("tabs").querySelector('[aria-pressed="true"]').focus({ preventScroll: true });
      }
      if (model) {
        selected = +model;
        renderLineage();
      }
    } else if (e.target.closest("tr[data-index]")) showRecord(active, +e.target.closest("tr").dataset.index);
  });
  $("history").onclick = history;
  $("close").onclick = () => $("detail").close();
  $("detail").onclick = (e) => {
    if (e.target === $("detail")) {
      const r = $("detail").getBoundingClientRect();
      if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) $("detail").close();
    }
  };
  $("source").onclick = () => {
    $("connection").hidden = !$("connection").hidden;
    $("source").setAttribute("aria-expanded", String(!$("connection").hidden));
  };

  let stream,
    request = 0,
    publicUnavailable = false,
    connectionNotice = "";
  function relayNotice() {
    return noPublicData() + (source === "snapshot"
      ? t("正在显示历史快照。", "Showing a historical snapshot.")
      : t("保留上次显示的记录。", "Keeping previous records."));
  }
  function renderConnectionNote(kind = connectionNotice) {
    connectionNotice = kind;
    const messages = {
      connecting: t("连接中…", "Connecting…"),
      local: t("连接失败。请检查节点地址。Wire v11 节点请在本机直接查看 /api/status。",
        "Connection failed. Check the node URL. For Wire v11, open /api/status directly on the node host."),
      relay: relayNotice(),
      invalid: t("请输入 HTTP 或 HTTPS 节点地址。", "Enter an HTTP or HTTPS node URL."),
    };
    $("connect-note").textContent = messages[kind] || "";
  }
  async function get(url) {
    const response = await fetch(url, { cache: "no-store", signal: AbortSignal.timeout(9000) });
    if (!response.ok) throw new Error("No response");
    return response.json();
  }
  async function legacyNode(base) {
    const routes = {
      status: "status",
      lineage: "brain/lineage",
      blocks: "blocks",
      accounts: "accounts",
      epochs: "epochs",
      storage: "storage/stats",
      bounties: "bounties",
      exam_bundle: "exam/bundle",
      formal_exam: "exam/formal",
      validators: "validators",
    };
    const result = { live: false };
    await Promise.all(
      Object.entries(routes).map(async ([key, route]) => {
        result[key] = await get(base + "/api/" + route).catch(() => null);
      })
    );
    return result;
  }
  // The public relay does not expose balances. Only request the user's local
  // account view on demand and discard it if the connection or height changes.
  async function loadAccounts() {
    const data = currentData;
    if (source !== "local" || !data.local_origin || data.accounts) return;
    const rows = await get(data.local_origin + "/api/accounts").catch(() => null);
    if (data !== currentData || !Array.isArray(rows)) return;
    data.accounts = rows;
    view.accounts = list(rows);
    if (active === "accounts") renderRecords();
  }
  function subscribe(base, mode) {
    stream?.close();
    if (typeof EventSource === "undefined") return;
    const connection = new EventSource(base + "/synapse/stream");
    stream = connection;
    connection.addEventListener("pulse", (event) => {
      if (connection !== stream) return;
      try {
        const next = JSON.parse(event.data);
        next.local_origin = base;
        // A valid event can arrive after an empty initial GET. Keep unrelated local errors.
        if (setData(next, mode) && mode === "relay" && connectionNotice === "relay") renderConnectionNote("");
      } catch {}
    });
    connection.addEventListener("heartbeat", (event) => {
      if (connection !== stream || (source !== mode && pending?.mode !== mode)) return;
      try {
        const beat = JSON.parse(event.data);
        if (typeof beat.live !== "boolean") return;
        // A stale KV record still has an age. Only an empty relay omits it.
        if (mode === "relay" && !beat.live && beat.age_seconds === undefined) {
          publicUnavailable = true;
          if (pending?.mode === mode) pending = null;
          if (!connectionNotice) renderConnectionNote("relay");
        }
        if (pending?.mode === mode) pending.pulse.live = beat.live;
        if (source === mode) currentData.live = beat.live;
        renderSource();
      } catch {}
    });
    connection.onerror = () => {
      if (stream === connection && source === mode) {
        currentData.live = false;
        renderSource();
      }
    };
  }
  async function connect(base) {
    const mode = base ? "local" : "relay",
      serial = ++request;
    renderConnectionNote("connecting");
    try {
      let pulse = await get(base + "/synapse/pulse").catch(() => null);
      const legacy = !pulse?.status && base;
      if (legacy) pulse = await legacyNode(base);
      if (serial !== request) return;
      if (!pulse?.status) throw new Error("No pulse");
      pulse.local_origin = base;
      if (!setData(pulse, mode)) throw new Error("Invalid pulse");
      renderConnectionNote("");
      if (!legacy) subscribe(base, mode);
      else {
        stream?.close();
        stream = null;
      }
    } catch {
      if (serial !== request) return;
      if (!base && source === "snapshot") {
        publicUnavailable = true;
        renderSource();
        subscribe("", "relay");
      }
      renderConnectionNote(mode);
    }
  }
  $("relay").onclick = () => connect("");
  $("connection").onsubmit = (e) => {
    e.preventDefault();
    const info = classifyNodeUrl($("node-url").value || "http://127.0.0.1:8090");
    if (!info.ok) {
      renderConnectionNote("invalid");
      return;
    }
    if (
      !info.isLoopback &&
      !confirm(
        t(
          "远端节点将获知请求来源，返回内容未经验证。官网仅允许回环地址。仍要尝试连接？",
          "Remote nodes can see your origin and return unverified data. The site allows only loopback connections. Continue?"
        ) +
          "\n" +
          info.host
      )
    )
      return;
    connect(info.normalized);
  };
  setData(SNAPSHOT, "snapshot");
  translate();
  connect("");
})();
