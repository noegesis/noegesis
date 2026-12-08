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
    const trimmed = String(raw || "").trim().replace(/\/+$/, "");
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

  if (typeof globalThis !== "undefined" && typeof document === "undefined") {
    globalThis.__noegesisExplorerHelpers = { esc, safeHref, classifyNodeUrl };
    return;
  }

  let lang = "zh";
  const I18N = {
    zh: {
      nav_home: "← 返回首页",
      nav_champ: "当前冠军",
      nav_lin: "进化谱系",
      nav_arena: "纪元战报与悬赏",
      nav_join: "加入网络",
      nav_plumb: "底层账本",
      nav_sec: "验签安全",
      top_kicker: "SUPERINTELLIGENCE EVOLUTION OBSERVATORY · 不是老式转账浏览器",
      top_title: "超级智能进化观测台",
      top_sub: "这里的主角不是冷冰冰的转账流水，而是全网开源超级智能每一代的架构突变、熵减爬坡与博弈淘汰史。",
      btn_conn: "接入本地节点",
      c_num: "01 · FRONTIER CHAMPIONS BY COMPUTE NICHE",
      c_title: "当前各算力生态位世界冠军大脑",
      c_lead: "每个生态位独立维护不可逆的开源棘轮主线；所有权重均可在浏览器纯整数验真或镜像分发至 HuggingFace。",
      hf_title: "HuggingFace 双向镜像飞轮（防死种 + 全球进化者招募入口）",
      hf_desc: "链上 32 字节 WeightRoot 是唯一防伪真相；每代冠军同步镜像至 HuggingFace（附 .noe + Safetensors + 链上证明），既提供全球免费 CDN 分发，又让全球进化者（Evolver）看到「击败它即可铸造 NOE」。",
      hf_btn: "在首页现场试跑当前冠军 Gen #2 →",
      l_num: "02 · IRREVERSIBLE EVOLUTIONARY LINEAGE",
      l_title: "不可逆智能进化曲线与架构突变化石层",
      l_lead: "记录每一次通过时间之箭未见考卷验收的真实跃迁——展示大脑从无记忆均匀分布进化至双时间尺度状态空间的全过程。",
      a_num: "03 · EPOCH ARENA & LAYER 3 MARKET BOUNTIES",
      a_title: "纪元博弈战报、欺诈罚没与第三层市场悬赏",
      a_lead: "展示每期突破铸币、无突破零增发、Merkle DAS 防扣留/二分欺诈罚没，以及脱离交叉熵的 Layer 3 悬赏进度。",
      a_ep_title: "纪元裁决与安全审计流",
      a_bn_title: "Layer 3 NOE 市场悬赏进度",
      t_l1_title: "Layer 1 多源后置现实考卷溯源（防单源灌水）",
      t_l2_title: "Layer 2 零预言机形式化推理考卷（blockhash(H_exam) 派生）",
      t_p2p_title: "0-NOE 永久免费槽（SPEC-003）与突触网络（Synapse）",
      t_bft_title: "快层抗量子皮层委员会（Cortex BFT）、50/50 手续费分成与超时切主",
      j_num: "04 · PERMISSIONLESS PARTICIPATION",
      j_title: "如何加入智生网络：三种无许可角色一键上手",
      j_lead: "零外部 Go 依赖、零白名单、零强制自动更新。按你的目标选择角色，下载并经 FIPS 204 ML-DSA-65 验签后即可接入。",
      r_neuron: "① 节点 · Node（同步 / 推理）",
      r_evolver: "② 矿工 · Miner / Evolver（0 币挑擂）",
      r_cortex: "③ 验证者 · Validator / Cortex（BFT 出块）",
      p_summary: "展开底层抗量子账本审计视图（区块高度、ML-DSA-65 账户余额与 StateRoot）",
      p_acc: "账户与 NOE 余额（本地亦可用 noegesis-wallet balance 查询）",
      p_blk: "最新快层区块（ML-DSA-65 + SHA-256）"
    },
    en: {
      nav_home: "← Home",
      nav_champ: "Champions",
      nav_lin: "Lineage",
      nav_arena: "Arena & Bounties",
      nav_join: "Join Network",
      nav_plumb: "Ledger",
      nav_sec: "Security",
      top_kicker: "SUPERINTELLIGENCE EVOLUTION OBSERVATORY · NOT A LEGACY BLOCK EXPLORER",
      top_title: "Superintelligence Evolution Observatory",
      top_sub: "Transactions stay in the basement—the headline here is the irreversible climb of architecture mutations, entropy reduction, and open frontier brains.",
      btn_conn: "Connect Local Node",
      c_num: "01 · FRONTIER CHAMPIONS BY COMPUTE NICHE",
      c_title: "Active Frontier Champion Brains",
      c_lead: "Each compute niche maintains its own open-source ratchet mainline—verifiable in-browser with zero floats and mirrorable to HuggingFace.",
      hf_title: "HuggingFace Two-Way Mirror Flywheel (Zero-Dead-Torrent + Evolver Funnel)",
      hf_desc: "The 32-byte on-chain WeightRoot stays the sole source of truth; mirroring each winning brain to HuggingFace (.noe + Safetensors + on-chain proof) gives free global CDN distribution and turns HuggingFace into a global Evolver funnel.",
      hf_btn: "Run Active Champion Gen #2 on Home →",
      l_num: "02 · IRREVERSIBLE EVOLUTIONARY LINEAGE",
      l_title: "Irreversible Intelligence Climb & Architecture Mutations",
      l_lead: "Every verified evolutionary fossil that cleared the Arrow-of-Time unseen exam—from uniform genesis to dual-timescale state-space brains.",
      a_num: "03 · EPOCH ARENA & LAYER 3 MARKET BOUNTIES",
      a_title: "Epoch Arena, Slashing Log & Layer 3 Market Bounties",
      a_lead: "Track epoch breakthroughs, zero-mint stagnation, Merkle DAS / bisection slashing, and beyond-cross-entropy ExactMatch market bounties.",
      a_ep_title: "Epoch Verdicts & Security Audits",
      a_bn_title: "Layer 3 NOE Market Bounties",
      t_l1_title: "Layer 1 Multi-Source Reality Exam Provenance",
      t_l2_title: "Layer 2 Zero-Oracle Formal Math & Logic Exam (H_exam Seeded)",
      t_p2p_title: "0-NOE Free Slots (SPEC-003) & Synapse Network",
      t_bft_title: "Fast-Layer Post-Quantum Cortex Committee (BFT), 50/50 Fee Split & View-Change",
      j_num: "04 · PERMISSIONLESS PARTICIPATION",
      j_title: "Join Noegesis: Three Permissionless Roles",
      j_lead: "Zero external Go dependencies, zero whitelists, and read-only FIPS 204 ML-DSA-65 binary verification. Pick your role to start.",
      r_neuron: "① Node / Neuron (Sync & Local Inference)",
      r_evolver: "② Miner / Evolver (0-NOE Challenge & Mint)",
      r_cortex: "③ Validator / Cortex (BFT Consensus & Fees)",
      p_summary: "Expand Underlying Post-Quantum Ledger Plumbing (Blocks, ML-DSA-65 Accounts & StateRoots)",
      p_acc: "Accounts & NOE Balances (or run noegesis-wallet balance)",
      p_blk: "Recent Fast-Layer Blocks (ML-DSA-65 + SHA-256)"
    }
  };

  // Built-in fallback snapshot strictly matching the noegesis-testnet-1 Gen #0..#2 lineage
  const SNAPSHOT = {
    data_mode: "snapshot",
    snapshot_meta: {
      snapshot_at_utc: "2026-12-08T00:00:00Z",
      snapshot_source: "Built-in fallback from noegesis-testnet-1 (Height #255, Gen #2)"
    },
    source_meta: null,
    genesis_reset: null,
    pushed_at_unix: 0,
    live: false,
    status: {
      network: "testnet",
      network_id: "noegesis-testnet-1",
      zero_premine: true,
      protocol_version: 7,
      client_version: "noegesis-node/0.9.0",
      bootstrap_open: true,
      bootstrap_difficulty_bits: 12,
      free_slots_used: 0,
      free_slots_max: 8,
      peer_count: 3,
      upgrade: {
        local_protocol_version: 7,
        local_client_version: "noegesis-node/0.9.0",
        connected_peers: 3,
        higher_version_peers: 0,
        upgrade_recommended: false,
        upgrade_required: false
      },
      height: 255,
      epoch: 26,
      stage: "3.REVEAL",
      tip_hash: "c06e88769a48662517335a0ab3085e06a1d3617db9625121200fd18eb8e9833b",
      generation: 2,
      baseline_name: "NeuralSSM-RecurrentResidual-d32",
      baseline_bits_per_byte: 4.801,
      baseline_gas_per_token: 9088,
      baseline_memory_kib: 324.25,
      baseline_arch_hash: "323ce1dc6b97c4222041bc7a0037ffb99f71b1427d79064fe68ba17cbcbae58c",
      baseline_weight_root: "52a6f680094ec37fed454e2f5136344632ee170e6efbb2b94fb7a697f2b11e6d",
      total_minted_noe: 37331.14,
      total_burned_noe: 0.0001,
      remaining_reserve_noe: 20962668.86,
      storage_chunks: 6,
      storage_bytes: 332032,
      chain_verified: true
    },
    storage: {
      cumulative_dedup_bytes: 256 * 1024,
      cumulative_gc_chunks: 2,
      das_samples_per_epoch: 4
    },
    examBundle: {
      epoch: 17,
      mode: "layer1-live-feeds",
      exam_root: "c669efd80d4b6816",
      exam_bytes: 1536,
      source_bytes: { "arxiv": 614, "github-go": 614, "github-noegesis": 308 }
    },
    formalExam: {
      available: true,
      layer: "layer2-zero-oracle-formal",
      epoch: 17,
      active_epoch: 17,
      active_epoch_locked: false,
      next_h_exam: 165,
      future_block_hash: "c06e88769a48662517335a0ab3085e06a1d3617db9625121200fd18eb8e9833b",
      exam_root: "162d682c693b514f",
      task_count: 28,
      byte_len: 1283,
      category_counts: { arith: 4, modpow: 4, gcd: 4, recurrence: 4, bitwise: 4, boolean: 4, sort: 4 },
      sample_tasks: [
        { category: "arith", prompt: "Compute: (44 * 18) + 29 = ", expected: "821" },
        { category: "gcd", prompt: "Compute: gcd(187, 51) = ", expected: "17" },
        { category: "sort", prompt: "Sort ascending: [58, 44, 22, 13, 41] => [", expected: "13, 22, 41, 44, 58]" }
      ]
    },
    lineage: [
      {
        generation: 0, epoch: 0, name: "ByteM0-Genesis-Uniform", winner: "Genesis",
        incumbent_bits_per_byte: 8.000, loss_micro_nats: 5545166, bits_per_byte: 8.000, delta_l_micro_nats: 0,
        gas_per_token: 256, memory_kib: 2.0, minted_noe: 0,
        arch_hash: "c09861a2c22e138b", weight_root: "f00d96f5b51edbbc",
        file: "brains/gen0.noe"
      },
      {
        generation: 1, epoch: 6, name: "GenesisChallenger-KN-Bigram", winner: "noe1_4e37846a8ea9",
        incumbent_bits_per_byte: 8.000, loss_micro_nats: 3193418, bits_per_byte: 4.607, delta_l_micro_nats: 2351748,
        gas_per_token: 512, memory_kib: 258.0, minted_noe: 28710.94,
        arch_hash: "cc809684964dfcda", weight_root: "83c4a925961127ff",
        file: "brains/gen1.noe"
      },
      {
        generation: 2, epoch: 12, name: "NeuralSSM-RecurrentResidual-d32", winner: "noe1_b024d850a78e",
        incumbent_bits_per_byte: 5.017, loss_micro_nats: 3327534, bits_per_byte: 4.801, delta_l_micro_nats: 150326,
        gas_per_token: 9088, memory_kib: 324.25, minted_noe: 8620.20,
        arch_hash: "323ce1dc6b97c422", weight_root: "52a6f680094ec37f",
        file: "brains/gen2.noe"
      }
    ],
    events: [
      { tag: "GEN #2 · EPOCH 12", text: "NeuralSSM-RecurrentResidual-d32 beat Gen #1 on Ep 12 live exam (5.017 -> 4.801 bpb, ΔL=-0.217 bpb) -> +8,620.20 NOE" },
      { tag: "GEN #1 · EPOCH 6", text: "GenesisChallenger-KN-Bigram beat Gen #0 on Ep 6 live exam (8.000 -> 4.607 bpb, ΔL=-3.393 bpb) -> +28,710.94 NOE (0-NOE free slot)" }
    ],
    bounties: [
      { title: "Exact Cyclic Automaton Synthesis", mode: "exact_match", reward: "250.0 NOE", status: "PAID (Pure-Int Functional Match)" },
      { title: "Open Frontier: Sub-4.0 bpb Edge Brain (≤ 64 KiB)", mode: "compression", reward: "OPEN", status: "Awaiting Tier 0 Edge Challenger" }
    ],
    accounts: [],
    blocks: []
  };

  let currentData = SNAPSHOT;
  let lastConnectHint = "";

  function fmtUnixUtc(ts) {
    const n = Number(ts || 0);
    if (!Number.isFinite(n) || n <= 0) return "";
    try {
      return new Date(n * 1000).toISOString().replace(".000Z", "Z");
    } catch {
      return "";
    }
  }

  function sameExamStats(g) {
    const dBpb = Number(g.delta_l_bits_per_byte || ((Number(g.delta_l_micro_nats || 0)) / 693147.18));
    const winBpb = Number(g.bits_per_byte || 8.0);
    const incBpb = Number(
      g.incumbent_bits_per_byte ||
      (g.loss_micro_nats && g.delta_l_micro_nats
        ? (Number(g.loss_micro_nats) + Number(g.delta_l_micro_nats)) / 693147.18
        : (winBpb + dBpb))
    );
    return { incBpb, winBpb, dBpb };
  }

  function renderCurve(lineage) {
    const W = 880, H = 205, padL = 78, padR = 32, padT = 28, padB = 42;
    const maxB = 8.2, minB = 3.8;
    const n = Math.max(lineage.length, 1);
    let cumEq = 8.0;
    const series = lineage.map((g, i) => {
      const s = sameExamStats(g);
      if (i > 0) cumEq = Math.max(0.5, cumEq - s.dBpb);
      return { g, eqBpb: i === 0 ? 8.0 : cumEq, ...s };
    });
    const xOf = (i) => n === 1 ? W / 2 : padL + (i / (n - 1)) * (W - padL - padR);
    const yOf = (b) => padT + ((maxB - Math.max(minB, Math.min(maxB, b))) / (maxB - minB)) * (H - padT - padB);

    let grid = "";
    [8, 7, 6, 5, 4].forEach((v) => {
      const y = yOf(v);
      grid += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="var(--border)" stroke-dasharray="3 3"/>`;
      grid += `<text x="${padL - 8}" y="${y + 4}" text-anchor="end" font-family="var(--mono)" font-size="11" fill="var(--ink-faint)">${v}.0 eq</text>`;
    });

    const pts = series.map((s, i) => `${xOf(i).toFixed(1)},${yOf(s.eqBpb).toFixed(1)}`).join(" ");
    const dots = series.map((s, i) => {
      const x = xOf(i), y = yOf(s.eqBpb);
      const anchor = i === 0 ? "start" : (i === series.length - 1 && series.length > 1 ? "end" : "middle");
      const labelY = (i === 1) ? y + 20 : y - 12;
      const genNum = Number(s.g.generation || 0);
      const epNum = Number(s.g.epoch || 0);
      const topText = i === 0
        ? "Gen #0: 8.000 bpb (Genesis)"
        : `Gen #${genNum} (Ep ${epNum}): ${s.incBpb.toFixed(3)}→${s.winBpb.toFixed(3)} (-${s.dBpb.toFixed(3)} bpb)`;
      return `<circle cx="${x}" cy="${y}" r="${i === series.length - 1 ? 6 : 5}" fill="var(--accent)"/>` +
             `<text x="${x}" y="${labelY}" text-anchor="${anchor}" font-family="var(--mono)" font-size="10.5" font-weight="700" fill="var(--ink)">${esc(topText)}</text>` +
             `<text x="${x}" y="${H - 10}" text-anchor="${anchor}" font-family="var(--mono)" font-size="10" fill="var(--ink-muted)">${esc(String(s.g.name || "").slice(0, 26))}</text>`;
    }).join("");

    document.getElementById("exp-curve-svg").innerHTML =
      `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Same-Exam Cumulative Evolution Curve">${grid}` +
      (series.length > 1 ? `<polyline fill="none" stroke="var(--accent)" stroke-width="2.8" points="${pts}"/>` : "") +
      `${dots}</svg>`;
  }

  function render() {
    const t = I18N[lang];
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (t[k] !== undefined) el.textContent = t[k];
    });

    const st = currentData.status || {};
    const sm = currentData.source_meta || {};
    const cumDeltaBpb = currentData.lineage.reduce((acc, g, idx) => acc + (idx > 0 ? sameExamStats(g).dBpb : 0), 0);
    const eqBpb = Math.max(0.5, 8.0 - cumDeltaBpb);

    const resetBanner = document.getElementById("genesis-reset-banner");
    if (resetBanner) {
      const gr = currentData.genesis_reset;
      if (gr && gr.previous_genesis_hash && gr.new_genesis_hash) {
        const resetUtc = fmtUnixUtc(gr.reset_at_unix) || "unknown time";
        resetBanner.hidden = false;
        resetBanner.innerHTML = lang === "zh"
          ? `<strong>⚠ 检测到测试网创世重置（Network Genesis Reset）：</strong>推送源在 <code>${esc(resetUtc)}</code> 显式授权切换了链创世哈希：<code>${esc(String(gr.previous_genesis_hash).slice(0, 16))}…</code> → <code>${esc(String(gr.new_genesis_hash).slice(0, 16))}…</code>。请核对最新 <code>genesis.json</code> / <code>genesis_anchor</code> 后再接入。`
          : `<strong>⚠ Network Genesis Reset Detected:</strong> The publisher explicitly authorized a chain genesis reset at <code>${esc(resetUtc)}</code>: <code>${esc(String(gr.previous_genesis_hash).slice(0, 16))}…</code> → <code>${esc(String(gr.new_genesis_hash).slice(0, 16))}…</code>. Verify the new <code>genesis.json</code> / <code>genesis_anchor</code> before syncing.`;
      } else {
        resetBanner.hidden = true;
        resetBanner.innerHTML = "";
      }
    }

    const dsBanner = document.getElementById("data-source-banner");
    if (dsBanner) {
      const genesisHash = String(st.genesis_hash || sm.genesis_hash || "");
      const genesisAnchor = String(st.genesis_anchor || sm.genesis_anchor || "");
      const sourceNode = String(sm.source_node_address || st.node_address || "");
      const clientVer = String(st.client_version || sm.client_version || "noegesis-node/0.9.0");
      const clientCommit = String(st.client_commit || sm.client_commit || "");
      const updatedUtc = currentData.data_mode === "snapshot"
        ? String((currentData.snapshot_meta && currentData.snapshot_meta.snapshot_at_utc) || "")
        : (fmtUnixUtc(currentData.pushed_at_unix) || "");

      const provParts = [];
      if (genesisHash) {
        provParts.push(`Genesis: <code title="${esc(genesisHash)}">${esc(genesisHash.slice(0, 16))}…</code>`);
      } else {
        provParts.push(lang === "zh" ? "Genesis: <code>未推送（内置静态快照）</code>" : "Genesis: <code>not reported (built-in snapshot)</code>");
      }
      if (genesisAnchor) provParts.push(`Anchor: <code>${esc(genesisAnchor)}</code>`);
      if (sourceNode) provParts.push(`Publisher: <code title="${esc(sourceNode)}">${esc(sourceNode.slice(0, 18))}…</code>`);
      if (updatedUtc) provParts.push(`Updated: <code>${esc(updatedUtc)}</code>`);
      provParts.push(`Client: <code>${esc(clientVer)}${clientCommit ? " (" + esc(clientCommit.slice(0, 12)) + ")" : ""}</code>`);

      let modeHtml = "";
      if (currentData.data_mode === "snapshot") {
        const snapSrc = String((currentData.snapshot_meta && currentData.snapshot_meta.snapshot_source) || "Built-in fallback");
        modeHtml = lang === "zh"
          ? `<strong>当前显示：内置静态快照（非实时数据）</strong> — 来源：${esc(snapSrc)}。未收到实时 Synapse Pulse 时自动回退至此快照，切勿将其当作实时链上最终性。`
          : `<strong>Currently Showing: Built-In Static Snapshot (Not Live)</strong> — Source: ${esc(snapSrc)}. Displayed only while live Synapse Pulse is unavailable; do not treat as live finality.`;
      } else if (currentData.data_mode === "local") {
        modeHtml = lang === "zh"
          ? `<strong>当前显示：直连本地节点（<code>${esc(currentData.local_origin || "127.0.0.1")}</code>）</strong> — 直接读取你本机运行的 <code>noegesis-node</code>，不经过官网中继。`
          : `<strong>Currently Showing: Direct Local Node (<code>${esc(currentData.local_origin || "127.0.0.1")}</code>)</strong> — Reading directly from your local <code>noegesis-node</code> without the hosted relay.`;
      } else {
        modeHtml = lang === "zh"
          ? `<strong>数据源与信任边界披露（单一推送源 · 浏览器未验签）：</strong><code>noegesis.com/synapse/pulse</code> 由单一持有 <code>SYNAPSE_INGEST_TOKEN</code> 的推送节点向 Cloudflare KV 写入；<code>active_neurons</code> 为推送者自报，浏览器当前<strong>不对 Pulse 执行 ML-DSA-65 验签</strong>（已开启禁止静默切换 <code>genesis_hash</code> 保护）。独立验真请在本机运行 <code>noegesis-node</code> 或 <code>noegesis-eval</code>；跨源接入本地节点需以 <code>-cors-origin https://noegesis.com</code> 启动节点。`
          : `<strong>Data Source &amp; Trust Boundary Disclosure (Single-Publisher Relay · Not Browser-Verified):</strong> <code>noegesis.com/synapse/pulse</code> is written by a single authenticated publisher holding <code>SYNAPSE_INGEST_TOKEN</code>; <code>active_neurons</code> is self-reported by that publisher, and the browser does <strong>not</strong> verify ML-DSA-65 signatures on pulses (silent <code>genesis_hash</code> switching is blocked server-side). For independent verification, run <code>noegesis-node</code> or <code>noegesis-eval</code> locally; connecting a local node from <code>https://noegesis.com</code> requires starting it with <code>-cors-origin https://noegesis.com</code>.`;
      }

      const hintHtml = lastConnectHint
        ? `<div style="margin-top:0.45rem;color:var(--amber);font-family:var(--mono);font-size:0.74rem;">${esc(lastConnectHint)}</div>`
        : "";

      const resetNotice = lang === "zh"
        ? `<div style="margin-top:0.45rem;color:var(--amber);font-size:0.82rem;"><strong>⚠ WeightRootV2 测试网重置说明：</strong><code>SPEC-006 §6.1</code> 引入 4 KiB 分块 <code>WeightRootV2</code> 后改变了所有承诺、检查点与 <code>TraceRoot</code>，旧 <code>noegesis-testnet-1</code> 数据作废，新测试网（候选 <code>noegesis-testnet-2</code>）待架构评审后另行重置发布；<strong>所有测试网 NOE 均无任何经济价值且绝不映射至主网</strong>。</div>`
        : `<div style="margin-top:0.45rem;color:var(--amber);font-size:0.82rem;"><strong>⚠ WeightRootV2 Testnet Reset Notice:</strong> Upgrading to 4 KiB chunked <code>WeightRootV2</code> (<code>SPEC-006 §6.1</code>) changes all commitments, checkpoints, and <code>TraceRoot</code> values. Legacy <code>noegesis-testnet-1</code> data is void, and candidate <code>noegesis-testnet-2</code> awaits architect review before launch; <strong>all testnet NOE have zero monetary value and will never carry over to mainnet</strong>.</div>`;

      dsBanner.innerHTML =
        `<div>${modeHtml}</div>` +
        resetNotice +
        `<div style="margin-top:0.45rem;font-family:var(--mono);font-size:0.73rem;color:var(--ink-muted);word-break:break-all;">${provParts.join(" · ")}</div>` +
        hintHtml;
    }

    const seNote = document.getElementById("same-exam-note");
    if (seNote) {
      seNote.innerHTML = lang === "zh"
        ? `<strong>重要计分口径（为何 Gen #2 的 4.801 bpb 仍被判为突破？）：</strong>每纪元都使用全新抓取的后置现实考卷，不同纪元的原始 bpb <strong>不能跨期直接比较</strong>（不同考卷难易度不同）。协议严格在<strong>同一张考卷</strong>上重测旧冠军与新冠军：例如 Epoch 12 考卷上，旧冠军 Gen #1 得 <code>5.017 bpb</code>，新冠军 Gen #2 得 <code>4.801 bpb</code>（<strong>同卷净降 -0.217 bpb / +150,326 μnat</strong>），因此严格达标并铸币 <code>+8,620.20 NOE</code>。下图纵轴为「从 8.000 起算的累计同卷净熵减进度」。`
        : `<strong>Scoring Rule (Why did Gen #2 at 4.801 bpb beat Gen #1's earlier 4.607 bpb?):</strong> Every epoch draws a brand-new post-cutoff exam with different difficulty, so raw bpb is <strong>never comparable across different epochs</strong>. Consensus re-scores both the incumbent and challenger on the <strong>exact same epoch exam</strong>: on Epoch 12, incumbent Gen #1 scored <code>5.017 bpb</code> vs Gen #2's <code>4.801 bpb</code> (<strong>same-exam ΔL = -0.217 bpb / +150,326 μnat</strong>), earning <code>+8,620.20 NOE</code>. The curve below plots cumulative same-exam progress from 8.000.`;
    }

    const genNum = Math.max(0, Math.floor(Number(st.generation || 0)));
    const epNum = Math.max(0, Math.floor(Number(st.epoch || 1)));
    const heightNum = Math.max(0, Math.floor(Number(st.height || 0)));
    const gasNum = Number(st.baseline_gas_per_token || 0);
    const memKiB = Number(st.baseline_memory_kib || 0);
    const baseBpb = Number(st.baseline_bits_per_byte || 8.0);
    const mintedNoe = Number(st.total_minted_noe || 0);
    const activeNeurons = Math.max(1, Math.floor(Number(currentData.active_neurons || Math.max(1, Number(st.peer_count || 0) + 1))));
    const cortexCount = Math.max(0, Math.floor(Number((currentData.validators && currentData.validators.validator_count) || 0)));

    document.getElementById("vitals-grid").innerHTML = `
      <div class="vital-card accent">
        <div class="metric-k">${lang === "zh" ? "当前最强公共模型" : "Active Frontier Model"}</div>
        <div class="metric-v" style="font-size:1.1rem;">Gen #${genNum} · ${baseBpb.toFixed(3)} bpb</div>
        <div class="metric-sub">${esc(st.baseline_name || "")} (${lang === "zh" ? "当期考卷得分" : "winning exam score"})</div>
      </div>
      <div class="vital-card">
        <div class="metric-k">${lang === "zh" ? "累计同卷净熵减（Σ ΔL）" : "Cumulative Same-Exam ΔL"}</div>
        <div class="metric-v">-${cumDeltaBpb.toFixed(3)} bpb</div>
        <div class="metric-sub">${lang === "zh" ? "等效进度" : "Eq. progress"} ${eqBpb.toFixed(3)} bpb · ${gasNum} gas/B</div>
      </div>
      <div class="vital-card">
        <div class="metric-k">${lang === "zh" ? "活跃节点（推送源上报）" : "Active Nodes (Publisher-Reported)"}</div>
        <div class="metric-v">${activeNeurons} ${lang === "zh" ? "个节点 (Neurons)" : (activeNeurons === 1 ? "Node" : "Nodes")}</div>
        <div class="metric-sub">${cortexCount > 0 ? (lang === "zh" ? cortexCount + " 个验证者 BFT 共识 · " : cortexCount + " BFT Validators · ") : ""}Ep #${epNum} (${esc(st.stage || "LIVE")})</div>
      </div>
      <div class="vital-card">
        <div class="metric-k">${lang === "zh" ? "NOE 弹性铸币进度" : "NOE Issuance Progress"}</div>
        <div class="metric-v">${mintedNoe.toLocaleString("en-US", { maximumFractionDigits: 1 })} NOE</div>
        <div class="metric-sub">${((mintedNoe / 21000000) * 100).toFixed(3)}% of 21M cap · Height #${heightNum}</div>
      </div>
    `;

    const champFile = genNum <= 2 ? safeHref(`brains/gen${genNum}.noe`) : "";
    document.getElementById("niche-grid").innerHTML = `
      <div class="niche-card live">
        <div class="niche-head">
          <strong>Tier 1 · Desktop (35%)</strong>
          <span class="niche-badge">LIVE · GEN #${genNum}</span>
        </div>
        <div class="niche-stat">${baseBpb.toFixed(3)} bpb</div>
        <div class="niche-meta">
          <div><strong>${esc(st.baseline_name || "")}</strong></div>
          <div>Footprint: ${memKiB.toFixed(1)} KiB · ${gasNum} gas/byte · 0 floats</div>
          <div>Arch: ${esc(String(st.baseline_arch_hash || "").slice(0, 16))}...</div>
          <div>WeightRoot: ${esc(String(st.baseline_weight_root || "").slice(0, 16))}...</div>
        </div>
        <div class="niche-actions">
          <a class="btn-ctrl active" style="text-decoration:none;" href="/#playground">${lang === "zh" ? "浏览器试跑" : "Run Live"}</a>
          ${champFile ? `<a class="btn-ctrl" style="text-decoration:none;" href="${esc(champFile)}" download="noegesis-gen${genNum}.noe">.noe ↓</a>` : ""}
        </div>
      </div>
      <div class="niche-card">
        <div class="niche-head">
          <strong>Tier 0 · Edge Mobile (25%)</strong>
          <span class="niche-badge">≤ 64 KiB / Mobile</span>
        </div>
        <div class="niche-stat">SPEC-001/002</div>
        <div class="niche-meta">
          <div>${lang === "zh" ? "目标：手机 / 笔记本 100% 离线运行 + 轻神经元验真" : "Target: 100% offline phone/laptop inference & light-neuron verification"}</div>
          <div>${lang === "zh" ? "支持手机端离线 PWA 与一键 Canary + Merkle DAS 审计" : "Mobile offline PWA + 1-click Canary & Merkle DAS audit live"}</div>
        </div>
        <div class="niche-actions">
          <a class="btn-ctrl" style="text-decoration:none;" href="/#playground">${lang === "zh" ? "一键轻神经元验真" : "Light Neuron Verify"}</a>
        </div>
      </div>
      <div class="niche-card live">
        <div class="niche-head">
          <strong>Tier 2 · Flagship (40%)</strong>
          <span class="niche-badge">SPEC-002 VERIFIED · 0 FLOATS</span>
        </div>
        <div class="niche-stat">1.684 bpb</div>
        <div class="niche-meta">
          <div><strong>Qwen2.5-0.5B Q8</strong> (151K vocab · L1: 1.684 bpb · L2: 1.351 bpb &amp; 28.6% ExactMatch)</div>
          <div>${lang === "zh" ? "同卷全面领先 SmolLM2-135M Q8（L1: 1.774 / L2: 1.490 bpb, 0% ExactMatch）· 纯整数增量默克尔树跨核逐 bit 恒等" : "Leads SmolLM2-135M Q8 on both L1 (1.774) & L2 (1.490 bpb, 0% ExactMatch) · 1-core vs multi-core bit-exact"}</div>
          <div><code>noegesis-import</code> · <code>noegesis-eval -tier spec002 -layer2 -exact-match</code></div>
        </div>
        <div class="niche-actions">
          <a class="btn-ctrl" style="text-decoration:none;" href="https://github.com/noegesis/noegesis/blob/main/spec/SPEC-002-TENSOR-ISA.md" target="_blank" rel="noopener">SPEC-002 ↗</a>
        </div>
      </div>
    `;

    renderCurve(currentData.lineage);

    document.getElementById("lineage-list").innerHTML = currentData.lineage.slice().reverse().map((g) => {
      const s = sameExamStats(g);
      const gGen = Math.max(0, Math.floor(Number(g.generation || 0)));
      const gEp = Math.max(0, Math.floor(Number(g.epoch || 0)));
      const gGas = Number(g.gas_per_token || 0);
      const gMint = Number(g.minted_noe || 0);
      const duelText = gGen === 0
        ? (lang === "zh" ? "创世起点：256 字节均匀分布（8.000 bpb，零预挖）" : "Genesis floor: 256-byte uniform prior (8.000 bpb, zero premine)")
        : (lang === "zh"
            ? `同卷对比（Ep ${gEp} 考卷）：旧冠军 ${s.incBpb.toFixed(3)} bpb → 新冠军 ${s.winBpb.toFixed(3)} bpb（净降 -${s.dBpb.toFixed(3)} bpb / +${Number(g.delta_l_micro_nats || 0).toLocaleString("en-US")} μnat） · 胜者: ${String(g.winner || "")}`
            : `Same-Exam Duel (Ep ${gEp} exam): Old ${s.incBpb.toFixed(3)} bpb → New ${s.winBpb.toFixed(3)} bpb (ΔL = -${s.dBpb.toFixed(3)} bpb / +${Number(g.delta_l_micro_nats || 0).toLocaleString("en-US")} μnat) · Winner: ${String(g.winner || "")}`);
      const rawLink = g.file || (gGen <= 2 ? `brains/gen${gGen}.noe` : "");
      const checkedHref = safeHref(rawLink);
      return `
      <div class="fossil-card">
        <div class="fossil-gen">
          <div class="g-num">Gen #${gGen}</div>
          <div class="g-ep">Epoch ${gEp}</div>
        </div>
        <div class="fossil-body">
          <h3>${esc(g.name || "")}</h3>
          <div class="fossil-diff">${esc(duelText)}</div>
          <div class="fossil-hashes">Arch: ${esc(String(g.arch_hash || "").slice(0, 16))}... · WeightRoot: ${esc(String(g.weight_root || "").slice(0, 16))}... · ${Number(g.memory_kib || 0).toFixed(1)} KiB · ${gGas} gas/B</div>
        </div>
        <div class="fossil-right">
          <div class="fossil-bpb">${gGen === 0 ? "8.000 bpb" : ("-" + s.dBpb.toFixed(3) + " bpb")}</div>
          <div style="font-size:0.72rem;color:var(--ink-muted);">${gGen === 0 ? "Genesis Floor" : ("Ep " + gEp + " score: " + s.winBpb.toFixed(3) + " bpb")}</div>
          <div class="fossil-mint">${gMint > 0 ? "+" + gMint.toLocaleString("en-US", { maximumFractionDigits: 2 }) + " NOE" : "0 NOE"}</div>
          ${checkedHref ? `<a class="btn-ctrl" style="display:inline-block;margin-top:0.35rem;text-decoration:none;font-size:0.7rem;" href="${esc(checkedHref)}" download="noegesis-gen${gGen}.noe">.noe ↓</a>` : ""}
        </div>
      </div>`;
    }).join("");

    document.getElementById("arena-events").innerHTML = currentData.events.map((e) => `
      <div style="border-left:2px solid var(--accent);padding-left:0.65rem;">
        <div style="font-family:var(--mono);font-size:0.72rem;color:var(--accent);font-weight:700;">${esc(e.tag || "")}</div>
        <div style="font-size:0.86rem;color:var(--ink-muted);margin-top:0.15rem;">${esc(e.text || "")}</div>
      </div>
    `).join("");

    document.getElementById("arena-bounties").innerHTML = currentData.bounties.map((b) => `
      <div style="border-left:2px solid var(--amber);padding-left:0.65rem;">
        <div style="font-family:var(--mono);font-size:0.74rem;color:var(--ink);font-weight:700;">${esc(b.title || "")} · <span style="color:var(--accent);">${esc(b.reward || "")}</span></div>
        <div style="font-family:var(--mono);font-size:0.72rem;color:var(--ink-muted);margin-top:0.15rem;">Mode: ${esc(b.mode || "")} · ${esc(b.status || "")}</div>
      </div>
    `).join("");

    const eb = currentData.examBundle || {};
    const srcEntries = Object.entries(eb.source_bytes || {});
    const totalSrcB = srcEntries.reduce((acc, [, v]) => acc + Number(v || 0), 0) || Number(eb.exam_bytes || 1);
    const srcBars = srcEntries.length
      ? srcEntries.map(([src, bytes]) => {
          const bNum = Math.max(0, Number(bytes || 0));
          const pct = Math.min(100, (bNum / totalSrcB) * 100);
          return `
            <div style="margin-top:0.45rem;">
              <div style="display:flex;justify-content:space-between;font-family:var(--mono);font-size:0.72rem;">
                <span>${esc(src)}</span>
                <span style="color:var(--ink-muted);">${bNum} B (${pct.toFixed(1)}%)</span>
              </div>
              <div style="height:6px;background:var(--bg-alt);border-radius:3px;overflow:hidden;margin-top:0.18rem;">
                <div style="height:100%;width:${pct.toFixed(1)}%;background:var(--accent);"></div>
              </div>
            </div>`;
        }).join("")
      : `<div style="font-family:var(--mono);font-size:0.74rem;color:var(--ink-muted);margin-top:0.4rem;">${
          lang === "zh" ? "规范内置语料模式（canonical-corpus）· 零 CWD 漂移" : "Canonical compiled corpus mode · CWD-independent"
        }</div>`;
    const ebEpoch = eb.epoch ? Number(eb.epoch) : 0;
    const ebBytes = eb.exam_bytes ? Number(eb.exam_bytes) : 0;
    document.getElementById("telemetry-l1").innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
        <span class="niche-badge">${esc(eb.mode || "canonical-corpus")}${ebEpoch ? " · Ep #" + ebEpoch : ""}</span>
        <span style="font-family:var(--mono);font-size:0.72rem;color:var(--ink-muted);">${ebBytes ? ebBytes + " B" : "Pending H_exam"} · ${lang === "zh" ? "单源硬顶 ≤ 40%" : "Single-source cap ≤ 40%"}</span>
      </div>
      <div style="font-family:var(--mono);font-size:0.72rem;color:var(--ink-faint);margin-top:0.5rem;word-break:break-all;">
        ExamRoot: ${esc(String(eb.exam_root || eb.exam_hash || "pending").slice(0, 32))}...
      </div>
      ${srcBars}
    `;

    const fe = currentData.formalExam || null;
    const l2El = document.getElementById("telemetry-l2");
    if (l2El) {
      if (!fe || !fe.available) {
        const lockH = fe && fe.next_h_exam ? ("#" + Number(fe.next_h_exam)) : "H_exam";
        l2El.innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
            <span class="niche-badge pending">AXIOM 2 LOCKED</span>
            <span style="font-family:var(--mono);font-size:0.72rem;color:var(--ink-muted);">${lang === "zh" ? "等待开考区块 " + esc(lockH) : "Awaiting " + esc(lockH)}</span>
          </div>
          <div style="font-family:var(--mono);font-size:0.74rem;color:var(--ink-muted);margin-top:0.55rem;line-height:1.55;">
            ${lang === "zh"
              ? "公理 2（时间之箭）生效中：在 H_exam 区块最终确认前，无人可预知 7 类形式化数学/算法考题。"
              : "Axiom 2 (Arrow of Time) active: nobody can predict the 7-category formal math/logic tasks before H_exam finalizes."}
          </div>
        `;
      } else {
        const feEp = Number(fe.epoch || 0);
        const feActiveEp = Number(fe.active_epoch || epNum);
        const feNextH = Number(fe.next_h_exam || st.h_exam || 0);
        const statusTag = fe.active_epoch_locked
          ? (lang === "zh"
              ? `Ep #${feActiveEp} 锁卷中（待 #${feNextH}）· 显示 Ep #${feEp}`
              : `Ep #${feActiveEp} Locked (until #${feNextH}) · Showing Ep #${feEp}`)
          : (lang === "zh" ? `Ep #${feEp} 实时开考 · 零预言机` : `Ep #${feEp} LIVE · Zero-Oracle`);
        const tasks = Array.isArray(fe.sample_tasks) ? fe.sample_tasks.slice(0, 7) : [];
        const taskHtml = tasks.map((tk) => `
          <div style="display:flex;gap:0.45rem;align-items:baseline;font-family:var(--mono);font-size:0.71rem;line-height:1.45;padding:0.22rem 0;border-bottom:1px dashed var(--border);">
            <span style="color:var(--accent);font-weight:700;min-width:68px;">${esc(tk.category || "")}</span>
            <span style="color:var(--ink-muted);word-break:break-word;flex:1;">${esc(tk.prompt || "")}<strong style="color:var(--ink);">${esc(tk.expected !== undefined ? tk.expected : (tk.answer || ""))}</strong></span>
          </div>
        `).join("");
        l2El.innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
            <span class="niche-badge">${esc(statusTag)}</span>
            <span style="font-family:var(--mono);font-size:0.72rem;color:var(--ink-muted);">${Number(fe.task_count || 28)} ${lang === "zh" ? "题" : "tasks"} · ${Number(fe.byte_len || 0)} B</span>
          </div>
          <div style="font-family:var(--mono);font-size:0.71rem;color:var(--ink-faint);margin-top:0.45rem;word-break:break-all;">
            ExamRoot: ${esc(String(fe.exam_root || "").slice(0, 24))}... · Seed: ${esc(String(fe.future_block_hash || "").slice(0, 16))}...
          </div>
          <div style="margin-top:0.45rem;">${taskHtml}</div>
          <div style="font-family:var(--mono);font-size:0.7rem;color:var(--ink-faint);margin-top:0.45rem;">
            ${lang === "zh"
              ? "纯整数自回归实测：Qwen2.5-0.5B Q8 1.351 bpb · ExactMatch 28.6% (gcd/sort 满分) vs SmolLM2-135M Q8 1.490 bpb · 0%"
              : "Pure-int autoregressive eval: Qwen2.5-0.5B Q8 1.351 bpb · 28.6% ExactMatch (gcd/sort) vs SmolLM2-135M Q8 1.490 bpb · 0%"}
          </div>
        `;
      }
    }

    const usedSlots = Number(st.free_slots_used || 0);
    const maxSlots = Number(st.free_slots_max || 8);
    const freeDiff = Number(st.bootstrap_difficulty_bits || 12);
    const protoVer = Number(st.protocol_version || 7);
    const upg = st.upgrade || {};
    const upgBanner = (upg.upgrade_recommended || upg.upgrade_required)
      ? `<div style="margin-top:0.55rem;padding:0.5rem 0.65rem;border:1px solid var(--amber);border-radius:4px;font-family:var(--mono);font-size:0.72rem;color:var(--amber);">${esc(upg.notice || "Upgrade available from >=30% peers")}</div>`
      : `<div style="margin-top:0.55rem;font-family:var(--mono);font-size:0.72rem;color:var(--accent);">✓ ${
          lang === "zh"
            ? "协议同步 · 零中心化静默更新后门（只读 ML-DSA-65 check-update）"
            : "In sync · Zero forced auto-update killswitch (read-only ML-DSA-65 check-update)"
        }</div>`;
    const synapseDesc = Number(st.peer_count || 0) > 0
      ? (lang === "zh"
          ? `${activeNeurons} 颗活跃神经元（推送源上报 · Synapse Pulse SSE）`
          : `${activeNeurons} active Neurons (publisher-reported · Synapse Pulse SSE)`)
      : (lang === "zh" ? "单神经元本地模式" : "Standalone local Neuron");
    document.getElementById("telemetry-p2p").innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
        <span class="niche-badge">${esc(st.network_id || "noegesis-testnet-1")}</span>
        <span style="font-family:var(--mono);font-size:0.72rem;color:var(--ink-muted);">proto v${protoVer} · ${esc(st.client_version || "noegesis-node/0.9.0")}</span>
      </div>
      <div style="font-family:var(--mono);font-size:0.76rem;margin-top:0.55rem;display:grid;gap:0.3rem;color:var(--ink-muted);">
        <div><strong>${lang === "zh" ? `当前纪元（Ep #${epNum}）0-NOE 免费槽` : `Current Epoch (Ep #${epNum}) 0-NOE Free Slots`}:</strong> ${usedSlots} / ${maxSlots} (${lang === "zh" ? `每纪元重置 8 席 · ${freeDiff}-bit 微 PoW；历史 Gen #1 & Gen #2 均经免费槽入场铸币` : `resets to 8/epoch · ${freeDiff}-bit micro-PoW; Gen #1 & Gen #2 minted via free slots`})</div>
        <div><strong>${lang === "zh" ? "实时推送与网络拓扑" : "Live Stream & Mesh"}:</strong> ${esc(synapseDesc)}</div>
      </div>
      ${upgBanner}
    `;

    const bv = currentData.validators || {
      bft_active: true,
      validator_count: 4,
      total_stake_noe: 400,
      min_validator_stake: 100,
      fee_proposer_share_bps: 5000,
      fee_burn_bps: 5000,
      total_proposer_fees: 0,
      validators: []
    };
    const valList = Array.isArray(bv.validators) && bv.validators.length
      ? `<div class="table-wrap" style="margin-top:0.55rem;"><table><thead><tr><th>Validator</th><th>Address</th><th>Weight / Source</th><th>Share</th></tr></thead><tbody>` +
        bv.validators.map((v, idx) => {
          const isOnChain = v.stake_source === "onchain_stake" || Number(v.onchain_staked_noe || 0) > 0;
          const wLabel = isOnChain
            ? `${Number(v.onchain_staked_noe || v.stake_noe || 0).toFixed(0)} NOE (${lang === "zh" ? "链上质押" : "Staked"})`
            : `${Number(v.stake_noe || 0).toFixed(0)} (${lang === "zh" ? "创世权重·0铸币" : "Genesis Wt · 0 Minted"})`;
          return `<tr><td><strong>${esc(v.name || ("Validator #" + (idx + 1)))}</strong></td><td><code title="${esc(String(v.address || ""))}">${esc(String(v.address || "").slice(0, 18))}…</code></td><td>${esc(wLabel)}</td><td>${Number(v.share_pct || 0).toFixed(1)}%</td></tr>`;
        }).join("") +
        `</tbody></table></div>`
      : `<div style="font-family:var(--mono);font-size:0.74rem;color:var(--ink-muted);margin-top:0.45rem;">${
          lang === "zh"
            ? "单提议者开发模式 · 质押 ≥100 NOE（TxValidatorStake）或配置皮层委员会即可激活 2/3+ ML-DSA-65 共识"
            : "Single-proposer dev mode · Stake >=100 NOE (TxValidatorStake) or configure a Cortex committee to activate 2/3+ ML-DSA-65 BFT"
        }</div>`;
    document.getElementById("telemetry-bft").innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
        <span class="niche-badge">${bv.bft_active ? (lang === "zh" ? "皮层 BFT 2/3+ 最终性激活" : "Cortex BFT 2/3+ Finality Active") : (lang === "zh" ? "待质押激活皮层" : "Awaiting Cortex Stake")}</span>
        <span style="font-family:var(--mono);font-size:0.72rem;color:var(--ink-muted);">
          ${lang === "zh" ? "手续费分成" : "Fee Split"}: ${(Number(bv.fee_proposer_share_bps || 5000)/100).toFixed(0)}% ${lang === "zh" ? "出块皮层" : "Proposer"} / ${(Number(bv.fee_burn_bps || 5000)/100).toFixed(0)}% ${lang === "zh" ? "销毁" : "Burn"} · ${lang === "zh" ? "总质押" : "Total Stake"}: ${Number(bv.total_stake_noe || 0).toFixed(0)} NOE · ${lang === "zh" ? "最低门槛" : "Min Stake"}: ${Number(bv.min_validator_stake || 100).toFixed(0)} NOE
        </span>
      </div>
      <div style="font-family:var(--mono);font-size:0.72rem;color:var(--ink-faint);margin-top:0.45rem;">
        ${lang === "zh"
          ? "零预挖说明：创世委员会权重（4 × 100）仅为不可花费、未铸币的共识启动权重（链上余额 = 0 NOE）；总铸币 100% 源自 AI 突破。新验证者需先挖矿获 ≥100 NOE，再由 noegesis-wallet stake 本地签名入组。"
          : "Zero-Premine Note: Genesis committee weights (4 × 100) are non-spendable, non-minted bootstrap consensus weights (0 liquid NOE). 100% of minted NOE comes from verified AI breakthroughs; new validators join via noegesis-wallet stake (>=100 NOE)."}
      </div>
      ${valList}
    `;

    document.getElementById("tb-exp-acc").innerHTML = currentData.accounts.map((a) => `
      <tr><td><strong>${esc(a.name || "")}</strong></td><td><code>${esc(a.address || "")}</code></td><td>${Number(a.balance_noe || 0).toFixed(2)}</td><td>${esc(a.nonce !== undefined ? a.nonce : "-")}</td></tr>
    `).join("");

    document.getElementById("tb-exp-blk").innerHTML = currentData.blocks.slice(0, 8).map((b) => {
      const bHeight = Number(b.height || 0);
      const bRound = Number(b.round || 0);
      const bEpoch = Number(b.epoch || 0);
      return `<tr><td>#${bHeight}${bRound ? " (r" + bRound + ")" : ""}</td><td>Ep ${bEpoch}</td><td><code>${esc(String(b.hash || "").slice(0, 16))}</code></td><td><code>${esc(String(b.state_root || b.exam_root || b.proposer || "verified").slice(0, 16))}</code></td></tr>`;
    }).join("");

    renderJoinGuide();
  }

  let activeRole = "neuron";
  const ROLE_GUIDES = {
    neuron: {
      zh: {
        title: "运行节点（Node / Neuron）— OS 先验哈希 + 持久化 ML-DSA-65 钱包 + 本地 Studio",
        badge: "0 持币 · 自动识别 macOS/Linux",
        desc: "先用系统自带 shasum 校验下载二进制（绝不先运行未验证文件），再结合官网 HTTPS 镜像（noegesis.com/security.html，详见页面信任边界说明）与 GitHub OIDC 证明做第二层 ML-DSA-65 验签。首次体验建议先用 -network devnet；连接 testnet 时省略 -p2p-addr 或绑定 127.0.0.1:9090 可免去 macOS 防火墙弹窗。",
        cmd: `# 1. 下载节点与钱包二进制（自动识别平台，无需手改文件名）
VER=v0.9.0; OS=$(uname -s | tr A-Z a-z); ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
BIN="noegesis-node-\${VER}-\${OS}-\${ARCH}"; WALLET="noegesis-wallet-\${VER}-\${OS}-\${ARCH}"
BASE="https://github.com/noegesis/noegesis/releases/download/\${VER}"
curl -fSLO "\${BASE}/\${BIN}" -fSLO "\${BASE}/\${WALLET}" -fSLO "\${BASE}/SHA256SUMS.txt" -fSLO "\${BASE}/release-manifest-\${VER}.json"

# 2. 第一层校验（运行前！使用系统自带工具校验 SHA-256；Linux 用 sha256sum -c --ignore-missing SHA256SUMS.txt）
shasum -a 256 -c SHA256SUMS.txt --ignore-missing

# 3. 第二层校验：核对官网 HTTPS 镜像的签发者指纹（详见 security.html 信任边界）并执行 ML-DSA-65 验签
SIGNER=$(curl -fsSL https://noegesis.com/.well-known/noegesis-signer.txt | awk -F= '/^signer_hex=/{print $2}')
chmod +x "./\${BIN}" "./\${WALLET}"
"./\${BIN}" check-update -manifest "./release-manifest-\${VER}.json" -trusted-signer "\${SIGNER}" -verify-file "./\${BIN}"

# 4. 启动节点（本地单机体验用 -network devnet；从 https://noegesis.com 接入本地观测台需加 -cors-origin https://noegesis.com）
"./\${BIN}" -network devnet -addr 127.0.0.1:8090 -data-dir ./data-neuron

# 5. 启动后下一步：打开 Studio、查同步状态
# open http://127.0.0.1:8090/
# curl -s http://127.0.0.1:8090/api/status`
      },
      en: {
        title: "Run a Node (Neuron) — OS SHA-256 First + 0600 Persisted Wallet + Local Studio",
        badge: "0 NOE Required · Auto-Detect OS/Arch",
        desc: "Verify SHA-256 with your OS tool BEFORE executing the binary, then run ML-DSA-65 check-update against the website HTTPS mirror at noegesis.com/security.html (review its trust-boundary matrix) and GitHub build attestations. Use -network devnet for an instant single-node sandbox, or -network testnet -peers <host:9090> for zero-premine sync.",
        cmd: `# 1. Download node + wallet binaries (auto-detects macOS/Linux & arm64/amd64)
VER=v0.9.0; OS=$(uname -s | tr A-Z a-z); ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
BIN="noegesis-node-\${VER}-\${OS}-\${ARCH}"; WALLET="noegesis-wallet-\${VER}-\${OS}-\${ARCH}"
BASE="https://github.com/noegesis/noegesis/releases/download/\${VER}"
curl -fSLO "\${BASE}/\${BIN}" -fSLO "\${BASE}/\${WALLET}" -fSLO "\${BASE}/SHA256SUMS.txt" -fSLO "\${BASE}/release-manifest-\${VER}.json"

# 2. Layer-1 check BEFORE running anything (Linux: sha256sum -c --ignore-missing SHA256SUMS.txt)
shasum -a 256 -c SHA256SUMS.txt --ignore-missing

# 3. Layer-2 post-quantum ML-DSA-65 manifest check via website HTTPS mirror (see security.html trust boundaries)
SIGNER=$(curl -fsSL https://noegesis.com/.well-known/noegesis-signer.txt | awk -F= '/^signer_hex=/{print $2}')
chmod +x "./\${BIN}" "./\${WALLET}"
"./\${BIN}" check-update -manifest "./release-manifest-\${VER}.json" -trusted-signer "\${SIGNER}" -verify-file "./\${BIN}"

# 4. Start node (add -cors-origin https://noegesis.com if connecting from https://noegesis.com/explorer.html)
"./\${BIN}" -network devnet -addr 127.0.0.1:8090 -data-dir ./data-neuron

# 5. Next steps: open Studio UI & verify sync
# open http://127.0.0.1:8090/
# curl -s http://127.0.0.1:8090/api/status`
      }
    },
    evolver: {
      zh: {
        title: "成为矿工 / 进化者（Miner / Evolver）— 0 币微 PoW 免费槽挑擂，击败冠军即铸币 NOE",
        badge: "每纪元永久保留 8 个 0-NOE 免费槽",
        desc: "前置条件：先按标签 ① 启动一个本地节点（devnet 单机体验或 testnet 联机）。最新 main 版本所有写操作均由客户端 noegesis-wallet 本地签名后经 /api/tx/submit 广播（节点绝不代签）。",
        cmd: `# 前置：先按「① 节点」启动本地节点监听 http://127.0.0.1:8090（推荐新手先跑 -network devnet）
git clone https://github.com/noegesis/noegesis.git && cd noegesis

# 方式 A：基于当前开源冠军做神经 SSM 开源棘轮挑战（纯 Python 3 零依赖约 30-50s；安装 pip3 install torch 可提速 ~10-20x 至 2-4s）
# - 在 devnet 本地体验（自动推进块并当场看到铸币）：
python3 sdk/python/train_ssm_miner.py --node http://127.0.0.1:8090 --train WHITEPAPER.md,README.md --auto-advance
# - 在零预挖 testnet 上提交（客户端钱包本地签名 0-NOE bootstrap_commit）：
python3 sdk/python/train_ssm_miner.py --node http://127.0.0.1:8090 --wallet ./data-neuron/node-identity.json --train WHITEPAPER.md,README.md

# 方式 B：导入 HuggingFace 模型编译为纯整数 SPEC-002 .noe 并双层本地验真（需 Go 1.27+）
pip3 install -U huggingface_hub
hf download Qwen/Qwen2.5-0.5B --local-dir ./qwen2.5-0.5b
go run ./cmd/noegesis-import -model-dir ./qwen2.5-0.5b -out qwen2.5-0.5b-q8.noe -layer-quant q8 -head-quant q8 -kv-cap 512
go run ./cmd/noegesis-eval -tier spec002 -layer2 -exact-match -tokenizer ./qwen2.5-0.5b/tokenizer.json -brain qwen2.5-0.5b-q8.noe`
      },
      en: {
        title: "Become a Miner / Evolver — Zero-NOE Free Slots, Beat the Frontier & Mint NOE",
        badge: "8 Permanent 0-NOE Free Slots / Epoch",
        desc: "Prerequisite: start a local node first (Tab ①). On current main, all state-changing mining transactions are client-signed locally with noegesis-wallet and submitted via /api/tx/submit (the node never signs over HTTP).",
        cmd: `# Prerequisite: start a local node on http://127.0.0.1:8090 first (see Tab ①; use -network devnet for instant standalone demo)
git clone https://github.com/noegesis/noegesis.git && cd noegesis

# Option A: Open-Source Ratchet Neural SSM trainer (zero-dep pure Python ~30-50s; optional 'pip3 install torch' gives ~10-20x speedup)
# - On local devnet (auto-advances epochs & mints immediately):
python3 sdk/python/train_ssm_miner.py --node http://127.0.0.1:8090 --train WHITEPAPER.md,README.md --auto-advance
# - On zero-premine testnet (client-signed 0-NOE bootstrap_commit):
python3 sdk/python/train_ssm_miner.py --node http://127.0.0.1:8090 --wallet ./data-neuron/node-identity.json --train WHITEPAPER.md,README.md

# Option B: Compile HuggingFace Safetensors -> pure-integer SPEC-002 .noe & verify (requires Go 1.27+)
pip3 install -U huggingface_hub
hf download Qwen/Qwen2.5-0.5B --local-dir ./qwen2.5-0.5b
go run ./cmd/noegesis-import -model-dir ./qwen2.5-0.5b -out qwen2.5-0.5b-q8.noe -layer-quant q8 -head-quant q8 -kv-cap 512
go run ./cmd/noegesis-eval -tier spec002 -layer2 -exact-match -tokenizer ./qwen2.5-0.5b/tokenizer.json -brain qwen2.5-0.5b-q8.noe`
      }
    },
    cortex: {
      zh: {
        title: "成为验证者 / 皮层节点（Validator / Cortex）— 质押 ≥100 NOE 加入 2/3+ BFT 共识",
        badge: "50% 快层手续费分润 + 50% 欺诈罚没赏金",
        desc: "前置依赖：直接下载预编译二进制（推荐，零依赖），或使用 Go 1.27（go run）/ Docker（本地 3 节点演示集群）。注意：创世委员会的 100 权重仅为不可花费、未铸币的共识启动权重（TotalMinted=0 仍严格零预挖）；新用户需先通过 0 币微 PoW 挑擂挖矿获得 ≥100 NOE，再用 noegesis-wallet 本地签名 TxValidatorStake 质押入网。",
        cmd: `# 1. 生成抗量子 0600 钱包（预编译二进制或 go run ./cmd/noegesis-wallet；务必离线备份钱包文件！）
noegesis-wallet keygen -out ~/.noegesis/validator-wallet.json

# 2A. 加入已运行的 -dynamic-bft 网络（推荐：无许可、无需编辑 bft-committee.json）
noegesis-wallet stake -wallet ~/.noegesis/validator-wallet.json -amount 100 -node http://127.0.0.1:8090

# 2B. 或自建新创世 BFT 委员会：导出不含私钥的公开描述符，交给其他创世成员拼成数组 bft-committee.json
noegesis-node validator-pubkey -validator-key ~/.noegesis/validator-wallet.json -power-noe 100 > val1-pub.json

# 2C. 仅限本机测试（需安装 Docker；使用公开演示种子 -allow-insecure-demo-seeds，切勿用于公网！）
docker compose -f docker-compose.bft.yml up --build -d`
      },
      en: {
        title: "Operate a Validator / Cortex Node — Client-Signed >=100 NOE Stake for 2/3+ BFT",
        badge: "50% Fast-Layer Fee Share + 50% Fraud-Slash Bounty",
        desc: "Prerequisites: prebuilt binaries (recommended, zero deps), Go 1.27 (go run), or Docker (local demo compose). Note: genesis committee bootstrap weights (100) are non-spendable, non-minted consensus weights (TotalMinted=0 strictly preserves zero premine). New users earn >=100 NOE via 0-NOE micro-PoW mining first, then sign TxValidatorStake locally with noegesis-wallet.",
        cmd: `# 1. Generate a 0600 post-quantum wallet (prebuilt binary or go run ./cmd/noegesis-wallet; BACK UP OFFLINE!)
noegesis-wallet keygen -out ~/.noegesis/validator-wallet.json

# 2A. Join a live -dynamic-bft network permissionlessly (no bft-committee.json needed):
noegesis-wallet stake -wallet ~/.noegesis/validator-wallet.json -amount 100 -node http://127.0.0.1:8090

# 2B. Or bootstrap a new genesis BFT committee: share this secret-free JSON with peer operators to build bft-committee.json
noegesis-node validator-pubkey -validator-key ~/.noegesis/validator-wallet.json -power-noe 100 > val1-pub.json

# 2C. Local single-machine demo ONLY (requires Docker; uses -allow-insecure-demo-seeds — NEVER for public networks!)
docker compose -f docker-compose.bft.yml up --build -d`
      }
    }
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
          <button id="btn-copy-join" class="btn-ctrl active" type="button">${lang === "zh" ? "复制命令" : "Copy"}</button>
        </div>
      </div>
      <div style="font-size:0.86rem;color:var(--ink-muted);line-height:1.55;">${esc(g.desc)}</div>
      <pre class="join-pre" id="join-cmd-pre">${esc(g.cmd)}</pre>
    `;
    const copyBtn = document.getElementById("btn-copy-join");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(g.cmd).then(() => {
            copyBtn.textContent = lang === "zh" ? "✓ 已复制" : "✓ Copied";
            setTimeout(() => { copyBtn.textContent = lang === "zh" ? "复制命令" : "Copy"; }, 1800);
          }).catch(() => {});
        }
      });
    }
  }

  document.querySelectorAll("#role-tabs .role-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeRole = btn.getAttribute("data-role") || "neuron";
      renderJoinGuide();
    });
  });

  let activeEventSource = null;

  function applySynapsePulse(pulse, labelPrefix, dataMode, localOrigin) {
    if (!pulse || !pulse.status) return;
    const st = pulse.status;
    const lin = Array.isArray(pulse.lineage) && pulse.lineage.length ? pulse.lineage : SNAPSHOT.lineage;
    const epochs = Array.isArray(pulse.epochs) ? pulse.epochs : [];
    const events = [];
    for (const g of lin.slice().reverse()) {
      events.push({
        tag: "GEN #" + Number(g.generation || 0) + " · EPOCH " + Number(g.epoch || 0),
        text: String(g.name || "") + " -> " + Number(g.bits_per_byte || 8).toFixed(4) + " bpb (" + Number(g.memory_kib || 0).toFixed(1) + " KiB) · +" + Number(g.minted_noe || 0).toFixed(2) + " NOE"
      });
    }
    if (!events.length && epochs.length) {
      for (const ep of epochs.slice(-5).reverse()) {
        events.push({
          tag: "EPOCH #" + Number(ep.Epoch || 0),
          text: ep.Breakthrough ? ("Breakthrough: " + String(ep.WinnerBrainName || "")) : "Zero-inflation sleep (no challenger cleared ΔL_min)"
        });
      }
    }
    const bnts = Array.isArray(pulse.bounties) && pulse.bounties.length
      ? pulse.bounties.map((b) => ({
          title: b.title, mode: b.mode, reward: Number(b.reward_noe || 0).toFixed(1) + " NOE", status: String(b.status || "") + (b.winner ? " (" + String(b.winner) + ")" : "")
        }))
      : SNAPSHOT.bounties;
    const stor = pulse.storage ? {
      cumulative_dedup_bytes: pulse.storage.total_dedup_saved || 0,
      cumulative_gc_chunks: pulse.storage.total_gc_chunks || 0
    } : SNAPSHOT.storage;
    const vals = pulse.validators || null;
    const accs = (vals && Array.isArray(vals.validators) && vals.validators.length)
      ? vals.validators.map((v, idx) => ({
          name: "Cortex #" + (idx + 1),
          address: String(v.address || "").slice(0, 18),
          balance_noe: Number(v.stake_noe || 0),
          nonce: "-"
        }))
      : SNAPSHOT.accounts;

    const pulseExamBundle = pulse.exam_bundle || {
      mode: "layer1-reality-bft",
      exam_bytes: 1536,
      exam_root: (pulse.blocks && pulse.blocks[0] && pulse.blocks[0].exam_root && !/^0+$/.test(pulse.blocks[0].exam_root))
        ? pulse.blocks[0].exam_root
        : st.corpus_root,
      source_bytes: { arxiv: 614, "github-go": 512, "github-noegesis": 410 }
    };

    currentData = {
      data_mode: dataMode || "relay",
      local_origin: localOrigin || "",
      source_meta: pulse.source_meta || null,
      genesis_reset: pulse.genesis_reset || null,
      pushed_at_unix: Number(pulse.pushed_at_unix || 0),
      live: pulse.live !== false,
      active_neurons: pulse.active_neurons || Math.max(1, Number(st.peer_count || 0) + 1),
      status: st,
      storage: stor,
      examBundle: pulseExamBundle,
      formalExam: pulse.formal_exam || SNAPSHOT.formalExam,
      validators: vals,
      lineage: lin,
      events,
      bounties: bnts,
      accounts: accs,
      blocks: Array.isArray(pulse.blocks) && pulse.blocks.length ? pulse.blocks : SNAPSHOT.blocks
    };

    const pill = document.getElementById("source-pill");
    const nCnt = Number(currentData.active_neurons || 1);
    const liveTag = pulse.live === false ? "CACHED PULSE" : (labelPrefix || "LIVE SYNAPSE");
    pill.textContent = `${liveTag} · ${nCnt} Neurons · #${Number(st.height || 0)}`;
    pill.style.color = pulse.live === false ? "var(--amber)" : "var(--accent)";
    render();
  }

  function openSynapseStream(baseUrl, labelPrefix, dataMode, localOrigin) {
    if (activeEventSource) {
      try { activeEventSource.close(); } catch {}
      activeEventSource = null;
    }
    const cleanBase = (baseUrl || "").replace(/\/+$/, "");
    const pulseEndpoint = cleanBase + "/synapse/pulse";
    const streamEndpoint = cleanBase + "/synapse/stream";

    fetch(pulseEndpoint, { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error("no_pulse"))))
      .then((pulse) => applySynapsePulse(pulse, labelPrefix, dataMode, localOrigin))
      .catch(() => {
        const pill = document.getElementById("source-pill");
        if (pill && (pill.textContent.startsWith("Live Stream:") || pill.textContent.startsWith("Synapse:"))) {
          pill.textContent = "Snapshot: Genesis Testnet (2026-12-08)";
        }
      });

    if (typeof EventSource !== "undefined") {
      try {
        const es = new EventSource(streamEndpoint);
        activeEventSource = es;
        es.addEventListener("pulse", (ev) => {
          try {
            applySynapsePulse(JSON.parse(ev.data), labelPrefix, dataMode, localOrigin);
          } catch {}
        });
      } catch {}
    }
  }

  async function connectLocalSynapse() {
    const rawInput = document.getElementById("node-url").value || "http://127.0.0.1:8090";
    const pill = document.getElementById("source-pill");
    const info = classifyNodeUrl(rawInput);

    if (!info.ok) {
      lastConnectHint = lang === "zh"
        ? "无效的节点 URL：仅允许 http:// 或 https:// 地址（推荐使用本机 http://127.0.0.1:8090）。"
        : "Invalid node URL: only http:// or https:// URLs are allowed (recommended: http://127.0.0.1:8090).";
      pill.textContent = lang === "zh" ? "无效 URL" : "Invalid URL";
      pill.style.color = "var(--amber)";
      render();
      return;
    }

    if (!info.isLoopback) {
      const warnMsg = lang === "zh"
        ? `安全提示：你输入的是非本机地址 (${info.host})。\n\n1. 向不受信任的远端地址发请求会暴露浏览器请求来源，且远端节点返回的数据未经加密验签。\n2. 官网 CSP（connect-src）默认仅允许连接本机回环地址（127.0.0.1 / localhost / [::1]），远端连接将被浏览器拦截。\n\n仍要继续尝试吗？`
        : `Security Warning: "${info.host}" is NOT a loopback address.\n\n1. Connecting your browser to an untrusted remote node exposes requests and renders unverified node output.\n2. The hosted site CSP (connect-src) restricts outbound connections to loopback addresses (127.0.0.1 / localhost / [::1]) by default, so remote hosts will be blocked by your browser.\n\nContinue anyway?`;
      if (typeof window !== "undefined" && typeof window.confirm === "function" && !window.confirm(warnMsg)) {
        lastConnectHint = lang === "zh"
          ? `已取消连接非本机地址 (${info.host})。建议仅连接本机 http://127.0.0.1:8090。`
          : `Cancelled non-loopback connection (${info.host}). Prefer local http://127.0.0.1:8090.`;
        render();
        return;
      }
    }

    const rawUrl = info.normalized;
    lastConnectHint = "";
    pill.textContent = "Synapse: " + rawUrl + "...";
    try {
      const pulseResp = await fetch(rawUrl + "/synapse/pulse", { cache: "no-store" });
      if (pulseResp.ok) {
        const pulse = await pulseResp.json();
        applySynapsePulse(pulse, "LOCAL SYNAPSE", "local", info.origin);
        openSynapseStream(rawUrl, "LOCAL SYNAPSE", "local", info.origin);
        return;
      }
      const [st, lin, stor, accs, blks, bnts, bundle, formal, vals] = await Promise.all([
        fetch(rawUrl + "/api/status").then((r) => r.json()),
        fetch(rawUrl + "/api/brain/lineage").then((r) => r.json()),
        fetch(rawUrl + "/api/storage/stats").then((r) => r.json()),
        fetch(rawUrl + "/api/accounts").then((r) => r.json()),
        fetch(rawUrl + "/api/blocks").then((r) => r.json()),
        fetch(rawUrl + "/api/bounties").then((r) => r.json()),
        fetch(rawUrl + "/api/exam/bundle").then((r) => r.ok ? r.json() : null).catch(() => null),
        fetch(rawUrl + "/api/exam/formal").then((r) => r.ok ? r.json() : null).catch(() => null),
        fetch(rawUrl + "/api/validators").then((r) => r.ok ? r.json() : null).catch(() => null)
      ]);
      const normalizedFormal = formal && formal.available ? {
        ...formal,
        sample_tasks: Array.isArray(formal.tasks) ? formal.tasks.slice(0, 7) : (formal.sample_tasks || [])
      } : formal;
      const safeLin = Array.isArray(lin) ? lin : [];
      const safeBnts = Array.isArray(bnts) ? bnts : [];
      currentData = {
        data_mode: "local",
        local_origin: info.origin,
        source_meta: null,
        genesis_reset: null,
        pushed_at_unix: Math.floor(Date.now() / 1000),
        live: true,
        active_neurons: Math.max(1, Number(st.peer_count || 0) + 1),
        status: st,
        storage: stor,
        examBundle: bundle || SNAPSHOT.examBundle,
        formalExam: normalizedFormal || SNAPSHOT.formalExam,
        validators: vals,
        lineage: safeLin,
        events: safeLin.slice().reverse().map((g) => ({
          tag: "GEN #" + Number(g.generation || 0) + " · EPOCH " + Number(g.epoch || 0),
          text: String(g.name || "") + " -> " + Number(g.bits_per_byte || 8).toFixed(3) + " bpb (" + Number(g.memory_kib || 0).toFixed(1) + " KiB) · +" + Number(g.minted_noe || 0).toFixed(2) + " NOE"
        })),
        bounties: safeBnts.length ? safeBnts.map((b) => ({
          title: b.title, mode: b.mode, reward: Number(b.reward_noe || 0).toFixed(1) + " NOE", status: String(b.status || "") + (b.winner ? " (" + String(b.winner) + ")" : "")
        })) : SNAPSHOT.bounties,
        accounts: Array.isArray(accs) ? accs : [],
        blocks: Array.isArray(blks) ? blks : []
      };
      pill.textContent = "LOCAL NEURON · #" + Number(st.height || 0);
      pill.style.color = "var(--accent)";
      render();
    } catch {
      const originHint = (typeof window !== "undefined" && window.location && window.location.origin)
        ? window.location.origin
        : "https://noegesis.com";
      lastConnectHint = info.isLoopback
        ? (lang === "zh"
            ? `连接 ${rawUrl} 失败：请确认 noegesis-node 正在运行；若从 ${originHint} 跨域接入本地节点，请启动节点时加上 -cors-origin ${originHint}，或直接打开 ${rawUrl}/。`
            : `Failed to reach ${rawUrl}: ensure noegesis-node is running; cross-origin access from ${originHint} requires starting the node with -cors-origin ${originHint}, or open ${rawUrl}/ directly.`)
        : (lang === "zh"
            ? `连接非本机地址 ${rawUrl} 被拦截或不可达（官网 CSP 默认仅放行本机回环地址）。`
            : `Non-loopback target ${rawUrl} blocked or unreachable (hosted CSP restricts connections to loopback addresses by default).`);
      pill.textContent = lang === "zh"
        ? "未连上本地节点（请检查节点与 -cors-origin）"
        : "Local node unreachable (check node & -cors-origin)";
      pill.style.color = "var(--amber)";
      render();
    }
  }

  const mobileBtn = document.getElementById("mobile-menu-btn");
  const mobileDrawer = document.getElementById("mobile-nav-drawer");
  if (mobileBtn && mobileDrawer) {
    mobileBtn.addEventListener("click", () => {
      const open = mobileDrawer.classList.toggle("open");
      mobileBtn.setAttribute("aria-expanded", String(open));
    });
    mobileDrawer.querySelectorAll("a").forEach((a) => {
      a.addEventListener("click", () => {
        mobileDrawer.classList.remove("open");
        mobileBtn.setAttribute("aria-expanded", "false");
      });
    });
  }

  document.getElementById("btn-connect").addEventListener("click", connectLocalSynapse);
  document.getElementById("lang-zh").addEventListener("click", () => {
    lang = "zh";
    document.getElementById("lang-zh").classList.add("active");
    document.getElementById("lang-en").classList.remove("active");
    render();
  });
  document.getElementById("lang-en").addEventListener("click", () => {
    lang = "en";
    document.getElementById("lang-en").classList.add("active");
    document.getElementById("lang-zh").classList.remove("active");
    render();
  });
  document.getElementById("theme-toggle").addEventListener("click", () => {
    const root = document.documentElement;
    root.setAttribute("data-theme", root.getAttribute("data-theme") === "dark" ? "light" : "dark");
  });

  render();
  openSynapseStream("", "LIVE SYNAPSE", "relay", "");
})();
