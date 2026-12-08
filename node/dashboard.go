package node

const dashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Noegesis — Living Open Superintelligence Studio</title>
<style>
  :root {
    --bg: #f8f7f3; --elev: #ffffff; --subtle: #f1efe9; --ink: #14171f; --muted: #555c69;
    --border: #e2dfd7; --accent: #1d4ed8; --accent-soft: #eff6ff;
    --ok: #15803d; --ok-soft: #f0fdf4; --danger: #b91c1c; --danger-soft: #fef2f2;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--ink); line-height: 1.55; }
  header { background: var(--elev); border-bottom: 1px solid var(--border); padding: 0.9rem 1.5rem; display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }
  .brand { display: flex; align-items: baseline; gap: 0.6rem; }
  .brand-name { font-weight: 700; font-size: 1.08rem; letter-spacing: -0.015em; }
  .brand-sub { font-family: var(--mono); font-size: 0.74rem; color: var(--muted); }
  .ledger-pill { font-family: var(--mono); font-size: 0.74rem; padding: 0.25rem 0.65rem; border-radius: 999px; background: var(--subtle); color: var(--muted); border: 1px solid var(--border); }
  main { max-width: 1120px; margin: 1.4rem auto; padding: 0 1.25rem 3.5rem; display: grid; gap: 1.25rem; }
  .hero { background: var(--elev); border: 1px solid var(--border); border-radius: 10px; padding: 1.35rem 1.5rem; display: grid; grid-template-columns: 1.4fr 1fr; gap: 1.25rem; align-items: center; }
  .eyebrow { font-family: var(--mono); font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--accent); font-weight: 600; }
  .brain-title { font-size: 1.45rem; font-weight: 750; margin: 0.2rem 0 0.35rem; letter-spacing: -0.02em; }
  .brain-meta { font-family: var(--mono); font-size: 0.78rem; color: var(--muted); }
  .hero-stats { display: grid; grid-template-columns: repeat(2, 1fr); gap: 0.75rem; }
  .stat-box { background: var(--subtle); border: 1px solid var(--border); border-radius: 8px; padding: 0.75rem 0.9rem; }
  .k { font-family: var(--mono); font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  .v { font-family: var(--mono); font-size: 1.18rem; font-weight: 700; margin-top: 0.15rem; }
  .sub { font-family: var(--mono); font-size: 0.73rem; color: var(--muted); margin-top: 0.15rem; overflow-wrap: break-word; }
  .grid-2 { display: grid; grid-template-columns: 1.15fr 1fr; gap: 1.15rem; }
  .card { background: var(--elev); border: 1px solid var(--border); border-radius: 10px; padding: 1.2rem 1.35rem; }
  .card h2 { margin: 0.15rem 0 0.75rem; font-size: 1.05rem; letter-spacing: -0.01em; }
  textarea, input[type="text"], select { width: 100%; font-family: var(--mono); font-size: 0.82rem; padding: 0.65rem 0.75rem; border-radius: 6px; border: 1px solid var(--border); background: var(--bg); color: var(--ink); }
  textarea { resize: vertical; min-height: 76px; }
  .row { display: flex; flex-wrap: wrap; gap: 0.55rem; align-items: center; margin-top: 0.7rem; }
  button, a.btn { font-family: var(--mono); font-size: 0.78rem; padding: 0.48rem 0.85rem; border-radius: 6px; border: 1px solid var(--border); background: var(--elev); color: var(--ink); cursor: pointer; text-decoration: none; display: inline-flex; align-items: center; gap: 0.35rem; }
  button:hover, a.btn:hover { border-color: var(--accent); color: var(--accent); }
  button.primary, a.btn.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
  button.primary:hover, a.btn.primary:hover { opacity: 0.92; color: #fff; }
  button:disabled { opacity: 0.55; cursor: wait; }
  .infer-out { margin-top: 0.85rem; background: var(--subtle); border: 1px solid var(--border); border-radius: 7px; padding: 0.85rem 1rem; font-family: var(--mono); font-size: 0.82rem; }
  .gen-text { background: var(--elev); border: 1px solid var(--border); border-radius: 5px; padding: 0.65rem 0.75rem; margin-top: 0.5rem; white-space: pre-wrap; word-break: break-word; }
  .prompt-hl { color: var(--muted); }
  .cont-hl { color: var(--accent); font-weight: 600; }
  .code-box { margin-top: 0.75rem; background: #14171f; color: #e2e8f0; border-radius: 6px; padding: 0.75rem 0.9rem; font-family: var(--mono); font-size: 0.75rem; overflow-x: auto; line-height: 1.55; }
  .status-log { font-family: var(--mono); font-size: 0.78rem; margin-top: 0.7rem; padding: 0.5rem 0.7rem; border-radius: 6px; background: var(--accent-soft); color: var(--accent); border: 1px solid #bfdbfe; }
  .warn-banner { font-family: var(--mono); font-size: 0.8rem; padding: 0.85rem 1.05rem; border-radius: 8px; background: #fffbeb; color: #92400e; border: 1px solid #f59e0b; line-height: 1.55; }
  .info-banner { font-family: var(--mono); font-size: 0.78rem; padding: 0.75rem 0.9rem; border-radius: 6px; background: var(--subtle); color: var(--ink); border: 1px solid var(--border); line-height: 1.55; }
  table { width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 0.78rem; }
  th, td { text-align: left; padding: 0.52rem 0.6rem; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-size: 0.72rem; }
  details.plumbing { background: var(--elev); border: 1px solid var(--border); border-radius: 10px; padding: 0.9rem 1.25rem; }
  details.plumbing summary { cursor: pointer; font-family: var(--mono); font-size: 0.8rem; color: var(--muted); font-weight: 600; }
  .svg-wrap { margin: 0.6rem 0 0.8rem; background: var(--subtle); border: 1px solid var(--border); border-radius: 8px; padding: 0.65rem; }
  @media (max-width: 880px) { .hero, .grid-2 { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span class="brand-name">Noegesis</span>
    <span class="brand-sub">Living Open Superintelligence Studio · SPEC-001 TierDesktop (256-Byte Universal)</span>
  </div>
  <div class="ledger-pill" id="hdr-pill">Loading...</div>
</header>

<main>
  <div id="isolated-banner" class="warn-banner" style="display:none;"></div>

  <!-- HERO: THE LIVING EVOLVING BRAIN -->
  <section class="hero">
    <div>
      <div class="eyebrow" id="h-gen">Generation #0 · Active Global Open-Source Brain</div>
      <div class="brain-title" id="h-name">ByteM0-Genesis-Uniform</div>
      <div class="brain-meta" id="h-hashes">ArchHash: - · WeightRoot: -</div>
      <div class="brain-meta" id="h-identity" style="margin-top:0.25rem;">Node Identity (ML-DSA-65): -</div>
      <div class="row" style="margin-top:0.9rem;">
        <a class="btn primary" href="/api/brain/download">Download Active Open .noe Weights</a>
        <a class="btn" href="/api/brain/lineage" target="_blank">Lineage JSON</a>
        <a class="btn" href="/api/exam/current" target="_blank">Post-Cutoff Exam API</a>
      </div>
    </div>
    <div class="hero-stats">
      <div class="stat-box">
        <div class="k">Intelligence (Lower = Smarter)</div>
        <div class="v" id="h-bpb">8.000 bpb</div>
        <div class="sub" id="h-ratio">1.00x compression (random)</div>
      </div>
      <div class="stat-box">
        <div class="k">Deterministic Footprint</div>
        <div class="v" id="h-mem">2.0 KiB</div>
        <div class="sub" id="h-gas">256 gas/byte · 0 floats</div>
      </div>
      <div class="stat-box">
        <div class="k">Incentive Issued (PoI)</div>
        <div class="v" id="h-minted">0.00 NOE</div>
        <div class="sub" id="h-burned">Burned: 0.0000 NOE</div>
      </div>
      <div class="stat-box">
        <div class="k">Consensus Status</div>
        <div class="v" id="h-ver" style="color:var(--ok);">VERIFIED</div>
        <div class="sub" id="h-ep">Epoch 1 · Height #0</div>
      </div>
    </div>
  </section>

  <!-- LIVE INFERENCE & EVOLUTION ARENA -->
  <div class="grid-2">
    <!-- 1. TEST THE LIVING BRAIN -->
    <section class="card">
      <div class="eyebrow">Live Pure-Integer SPEC-001 Inference</div>
      <h2>Probe &amp; Compare the Evolving Brain</h2>
      <div class="row" style="margin-top:0; margin-bottom:0.55rem;">
        <select id="infer-gen" style="flex:1;"></select>
        <button class="primary" id="btn-infer" onclick="runInfer()">Run Pure-Int Inference</button>
      </div>
      <textarea id="infer-prompt">Noegesis: Proof of Intelligence uses deterministic </textarea>
      <div class="infer-out" id="infer-box">
        <div>Click <strong>Run Pure-Int Inference</strong> to score bits/byte &amp; generate live continuation from the open-source brain.</div>
      </div>
    </section>

    <!-- 2. EVOLVE THE BRAIN (BUILT-IN OR EXTERNAL PYTHON/PYTORCH MINER) -->
    <section class="card">
      <div class="eyebrow">Unconstrained Off-Chain Training → SPEC-001 Ratchet</div>
      <h2>Evolve the Global Brain</h2>
      <div id="devnet-train-controls">
        <div class="sub" style="margin-bottom:0.55rem;">Train a real 256-byte model off-chain, commit before H_commit, evaluate on unseen post-cutoff SPEC-001 reality bytes, and ratchet the global brain if ΔL ≥ 20,000 μnat:</div>
        <div class="row">
          <button class="primary" onclick="trainEpoch('Alice','unigram',this)">Train Gen 1: Unigram</button>
          <button class="primary" onclick="trainEpoch('Alice','bigram',this)">Train Gen 2: Bigram (258 KiB)</button>
          <button class="primary" onclick="trainEpoch('Carol','recurrent',this)">Train Gen 3: Recurrent State-Space</button>
          <button onclick="trainEpoch('Spammer','spam',this)">Submit Garbage (Watch Canary Slash)</button>
        </div>
        <div style="margin-top:0.65rem;">
          <div class="k" style="margin-bottom:0.25rem;">Optional extra off-chain training corpus text:</div>
          <input id="custom-train" type="text" placeholder="Paste extra text/code for off-chain training (never leaks into unseen exam)..." />
        </div>
      </div>
      <div id="testnet-train-notice" class="info-banner" style="display:none;"></div>
      <div class="status-log" id="train-log">Ready. Watch bits/byte drop across generations as the open brain learns real language &amp; code structure.</div>

      <div class="code-box"># Plug ANY external Python / PyTorch / GPU miner directly into this node:
python3 sdk/python/noegesis_miner.py --node http://127.0.0.1:8090 --train WHITEPAPER.md</div>
    </section>
  </div>

  <!-- 3. INTELLIGENCE COMPRESSION CURVE & OPEN WEIGHTS LINEAGE -->
  <section class="card">
    <div class="eyebrow">The Open-Source Ratchet (Irreversible Intelligence Compounding)</div>
    <h2>Intelligence Curve (Bits/Byte) &amp; Permanent Open Weights Registry</h2>
    <div class="svg-wrap" id="curve-svg"></div>
    <table>
      <thead><tr><th>Gen</th><th>Epoch</th><th>Open-Source Brain</th><th>Contributor</th><th>Bits/Byte</th><th>ΔL (μnat)</th><th>Footprint</th><th>NOE Minted</th><th>Weights</th></tr></thead>
      <tbody id="tb-lineage"></tbody>
    </table>
  </section>

  <!-- 3B. LAYER 3 NOE MARKET BOUNTIES (BEYOND CROSS-ENTROPY) -->
  <section class="card">
    <h2>3. Layer 3 · NOE Market Bounties (Steering Intelligence Beyond Cross-Entropy)</h2>
    <div class="sub" style="margin-bottom:0.75rem;">Escrow NOE behind a committed hidden test suite (compression target or pure-integer functional ExactMatch), then reveal &amp; settle atomically against all open-source brains in Lineage.</div>
    <div id="devnet-bounty-controls" class="row" style="margin-bottom:0.65rem;">
      <input id="b-title" type="text" value="Domain Compression Bounty (NOE)" style="max-width:240px;" />
      <select id="b-mode">
        <option value="compression">Compression (Loss ≤ Threshold)</option>
        <option value="exact_match">ExactMatch (Pure-Int Functional)</option>
      </select>
      <input id="b-reward" type="text" value="50" style="max-width:72px;" title="Reward NOE" />
      <input id="b-text" type="text" value="Noegesis: Proof of Intelligence open-source ratchet" style="min-width:220px;" />
      <button class="primary" onclick="postAndSettleBounty()">Post Escrow &amp; Settle Bounty</button>
    </div>
    <div id="bounty-log" class="sub" style="margin-bottom:0.6rem;">Ready — escrowed NOE pays out strictly if an open-source brain passes the hidden verifier.</div>
    <table>
      <thead><tr><th>ID</th><th>Title</th><th>Sponsor</th><th>Mode</th><th>Escrow</th><th>Status</th><th>Winner Brain</th></tr></thead>
      <tbody id="tb-bounties"></tbody>
    </table>
  </section>

  <!-- 4. COLLAPSIBLE UNDERLYING LEDGER PLUMBING -->
  <details class="plumbing">
    <summary>Underlying Post-Quantum Ledger Plumbing (ML-DSA-65 Accounts, Blocks &amp; Manual Epoch Controls)</summary>
    <div id="devnet-plumbing-controls" class="row" style="margin:0.85rem 0;">
      <button onclick="produce(1)">+1 Fast Block</button>
      <button onclick="produce(5)">+5 Blocks</button>
      <button onclick="transfer()">Fast Transfer (Alice → Bob 10 NOE)</button>
    </div>
    <div class="grid-2" style="margin-top:0.8rem;">
      <div>
        <div class="k" style="margin-bottom:0.4rem;">ML-DSA-65 Accounts</div>
        <table><thead><tr><th>Miner</th><th>Address</th><th>Liquid NOE</th><th>Locked</th><th>Nonce</th></tr></thead><tbody id="tb-acc"></tbody></table>
      </div>
      <div>
        <div class="k" style="margin-bottom:0.4rem;">Recent Fast-Layer Blocks</div>
        <table><thead><tr><th>Height</th><th>Ep</th><th>Block Hash</th><th>Txs</th><th>StateRoot</th></tr></thead><tbody id="tb-blk"></tbody></table>
      </div>
    </div>
  </details>
</main>

<script>
async function api(method, url, body) {
  const opts = { method, headers: { 'Content-Type': 'application/json' } };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(url, opts);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}
function esc(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

function renderCurve(lineage) {
  const W = 980, H = 165, padL = 88, padR = 96, padT = 22, padB = 28;
  const maxB = 8.2, minB = 3.5;
  const n = Math.max(lineage.length, 1);
  const xOf = (i) => n === 1 ? padL + (W - padL - padR)/2 : padL + (i/(n-1))*(W - padL - padR);
  const yOf = (b) => padT + ((maxB - Math.max(minB, Math.min(maxB, b))) / (maxB - minB)) * (H - padT - padB);

  let grid = '';
  [8, 7, 6, 5, 4].forEach(v => {
    const y = yOf(v);
    grid += '<line x1="'+padL+'" y1="'+y+'" x2="'+(W-padR)+'" y2="'+y+'" stroke="#e2dfd7" stroke-dasharray="3 3"/>';
    grid += '<text x="'+(padL-8)+'" y="'+(y+4)+'" text-anchor="end" font-family="monospace" font-size="11" fill="#555c69">'+v+'.0</text>';
  });

  let pts = lineage.map((g, i) => xOf(i).toFixed(1) + ',' + yOf(g.bits_per_byte).toFixed(1)).join(' ');
  let dots = lineage.map((g, i) => {
    const x = xOf(i), y = yOf(g.bits_per_byte);
    return '<circle cx="'+x+'" cy="'+y+'" r="5" fill="#1d4ed8"/>' +
           '<text x="'+x+'" y="'+(y-10)+'" text-anchor="middle" font-family="monospace" font-size="11" font-weight="700" fill="#14171f">Gen '+g.generation+': '+g.bits_per_byte.toFixed(2)+' bpb</text>' +
           '<text x="'+x+'" y="'+(H-8)+'" text-anchor="middle" font-family="monospace" font-size="10" fill="#555c69">'+esc(g.name.slice(0,18))+'</text>';
  }).join('');

  document.getElementById('curve-svg').innerHTML =
    '<svg viewBox="0 0 '+W+' '+H+'" width="100%" height="165">' + grid +
    (lineage.length > 1 ? '<polyline fill="none" stroke="#1d4ed8" stroke-width="2.5" points="'+pts+'"/>' : '') +
    dots + '</svg>';
}

async function refresh() {
  const [st, lin, blks, accs, bnts] = await Promise.all([
    api('GET','/api/status'), api('GET','/api/brain/lineage'), api('GET','/api/blocks'), api('GET','/api/accounts'), api('GET','/api/bounties')
  ]);
  document.getElementById('hdr-pill').textContent = (st.network || 'devnet').toUpperCase() + ' · Ep ' + st.epoch + ' · #' + st.height + ' · Peers ' + (st.peer_count || 0) + ' · ' + st.circulating_noe.toFixed(1) + ' NOE';
  document.getElementById('h-gen').textContent = 'Generation #' + st.generation + ' · Active Global Open-Source Brain';
  document.getElementById('h-name').textContent = st.baseline_name;
  document.getElementById('h-hashes').textContent = 'ArchHash: ' + st.baseline_arch_hash.slice(0,16) + '... · WeightRoot: ' + st.baseline_weight_root.slice(0,16) + '...';
  document.getElementById('h-identity').textContent = 'Node Identity (ML-DSA-65): ' + (st.node_address || '-') + (st.identity_file ? (' · Wallet: ' + st.identity_file) : ' · Ephemeral');
  const isoBanner = document.getElementById('isolated-banner');
  if (st.isolated && st.sync_warning) {
    isoBanner.style.display = 'block';
    isoBanner.innerHTML = '<strong>ISOLATED NODE WARNING:</strong> ' + esc(st.sync_warning);
  } else {
    isoBanner.style.display = 'none';
  }
  const devTrain = document.getElementById('devnet-train-controls');
  const testTrain = document.getElementById('testnet-train-notice');
  const devBounty = document.getElementById('devnet-bounty-controls');
  const devPlumb = document.getElementById('devnet-plumbing-controls');
  if (st.zero_premine) {
    devTrain.style.display = 'none';
    devBounty.style.display = 'none';
    devPlumb.style.display = 'none';
    testTrain.style.display = 'block';
    testTrain.innerHTML =
      '<strong>Zero-Premine ' + esc(st.network) + ' mode:</strong> One-click devnet demo accounts (Alice/Carol/Spammer) are disabled by design.<br/>' +
      'Your node identity: <code>' + esc(st.node_address || '-') + '</code>' + (st.identity_file ? (' (saved to <code>' + esc(st.identity_file) + '</code>, 0600)') : '') + '<br/>' +
      'To challenge the active brain with 0 NOE (SPEC-003 free micro-PoW slot), run an off-chain miner against <code>/api/miner/bootstrap_commit</code> + <code>/api/miner/reveal</code>, or restart with <code>-network devnet</code> for one-click local demos.';
  } else {
    devTrain.style.display = 'block';
    devBounty.style.display = 'flex';
    devPlumb.style.display = 'flex';
    testTrain.style.display = 'none';
  }
  document.getElementById('h-bpb').textContent = st.baseline_bits_per_byte.toFixed(3) + ' bpb';
  document.getElementById('h-ratio').textContent = (8.0 / Math.max(st.baseline_bits_per_byte, 0.01)).toFixed(2) + 'x lossless compression';
  document.getElementById('h-mem').textContent = st.baseline_memory_kib.toFixed(1) + ' KiB';
  document.getElementById('h-gas').textContent = st.baseline_gas_per_token + ' gas/byte · 0 floats';
  document.getElementById('h-minted').textContent = st.total_minted_noe.toFixed(2) + ' NOE';
  document.getElementById('h-burned').textContent = 'Burned: ' + st.total_burned_noe.toFixed(4) + ' NOE';
  document.getElementById('h-ver').textContent = st.chain_verified ? 'VERIFIED' : 'ERR';
  document.getElementById('h-ep').textContent = 'Epoch ' + st.epoch + ' · Height #' + st.height;

  const sel = document.getElementById('infer-gen');
  const prevVal = sel.value;
  sel.innerHTML = lin.map(g => '<option value="'+g.generation+'">Gen '+g.generation+': '+esc(g.name)+' ('+g.bits_per_byte.toFixed(3)+' bpb)</option>').join('');
  sel.value = (prevVal !== '' && Number(prevVal) < lin.length) ? prevVal : String(lin[lin.length-1].generation);

  renderCurve(lin);

  document.getElementById('tb-lineage').innerHTML = lin.slice().reverse().map(g =>
    '<tr><td>#'+g.generation+'</td><td>Ep '+g.epoch+'</td><td><strong>'+esc(g.name)+'</strong></td><td>'+esc(g.winner)+'</td>' +
    '<td>'+g.bits_per_byte.toFixed(3)+'</td><td>'+(g.delta_l_micro_nats > 0 ? '+'+g.delta_l_micro_nats : '-')+'</td>' +
    '<td>'+g.memory_kib.toFixed(1)+' KiB / '+g.gas_per_token+'g</td><td>'+g.minted_noe.toFixed(2)+' NOE</td>' +
    '<td><a class="btn" style="padding:0.2rem 0.5rem;font-size:0.72rem;" href="/api/brain/download?gen='+g.generation+'">.noe</a></td></tr>'
  ).join('');

  document.getElementById('tb-acc').innerHTML = accs.map(a =>
    '<tr><td>'+esc(a.name)+'</td><td>'+a.address+'</td><td>'+a.balance_noe.toFixed(2)+'</td><td>'+a.locked_noe.toFixed(1)+'</td><td>'+a.nonce+'</td></tr>'
  ).join('');
  document.getElementById('tb-blk').innerHTML = blks.slice(0,8).map(b =>
    '<tr><td>#'+b.height+'</td><td>'+b.epoch+'</td><td>'+b.hash+'</td><td>'+b.tx_count+'</td><td>'+b.state_root+'</td></tr>'
  ).join('');
  document.getElementById('tb-bounties').innerHTML = bnts.length ? bnts.slice().reverse().map(b =>
    '<tr><td>#'+b.id+'</td><td><strong>'+esc(b.title)+'</strong></td><td>'+esc(b.sponsor)+'</td><td>'+esc(b.mode)+'</td><td>'+b.reward_noe.toFixed(1)+' NOE</td><td>'+esc(b.status)+'</td><td>'+esc(b.winner ? b.winner+' ('+b.winner_brain+')' : '-')+'</td></tr>'
  ).join('') : '<tr><td colspan="7" class="sub">No Layer 3 bounties posted yet.</td></tr>';
}

async function runInfer() {
  const prompt = document.getElementById('infer-prompt').value;
  const gen = Number(document.getElementById('infer-gen').value);
  const box = document.getElementById('infer-box');
  try {
    const r = await api('POST', '/api/brain/infer', { prompt, max_tokens: 64, generation: gen });
    const topStr = r.top_next.map(t => esc(t.char) + ' (' + (t.logit_q16/65536).toFixed(2) + ')').join(' · ');
    const contHtml = r.notice
      ? '<div class="gen-text" style="color:#92400e;background:#fffbeb;border-color:#f59e0b;">' + esc(r.notice) + '</div>'
      : '<div class="gen-text"><span class="prompt-hl">' + esc(prompt) + '</span><span class="cont-hl">' + esc(r.continuation) + '</span></div>';
    box.innerHTML =
      '<div><strong>' + esc(r.brain_name) + '</strong> · Prompt Loss: <strong>' + r.prompt_bits_per_byte.toFixed(3) + ' bits/byte</strong> (' + r.compression_ratio.toFixed(2) + 'x compression, ' + r.prompt_loss_micro_nats + ' μnat) · Gas/byte: ' + r.gas_per_token + '</div>' +
      contHtml +
      '<div class="sub" style="margin-top:0.45rem;">Top-5 Next Bytes (Q16.16 logits): ' + topStr + '</div>';
  } catch (e) {
    box.textContent = 'Inference error: ' + e.message;
  }
}

async function trainEpoch(miner, arch, btn) {
  const log = document.getElementById('train-log');
  if (btn) btn.disabled = true;
  log.textContent = 'Training ' + arch + ' off-chain -> Commit -> H_exam (unseen reality bytes) -> Reveal .noe -> SPEC-001 Ratchet...';
  try {
    const customText = document.getElementById('custom-train').value;
    const sum = await api('POST', '/api/miner/train_epoch', { miner, arch, custom_text: customText });
    if (sum.Breakthrough) {
      log.textContent = 'BREAKTHROUGH (Ep ' + sum.Epoch + ')! ' + sum.BaselineBeforeName + ' -> ' + sum.BaselineAfterName + ' | ΔL=+' + sum.DeltaLMicroNats + ' μnat | Minted ' + (sum.MintedNoets/1e8).toFixed(2) + ' NOE & permanently open-sourced!';
    } else {
      log.textContent = 'NO BREAKTHROUGH (Ep ' + sum.Epoch + '): Minted 0 NOE | Burned ' + (sum.TotalBurnedInEpoch/1e8).toFixed(2) + ' NOE | Baseline remains ' + sum.BaselineAfterName;
    }
    await refresh();
    await runInfer();
  } catch (e) {
    log.textContent = 'Error: ' + e.message;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function postAndSettleBounty() {
  const log = document.getElementById('bounty-log');
  const title = document.getElementById('b-title').value;
  const mode = document.getElementById('b-mode').value;
  const reward_noe = Number(document.getElementById('b-reward').value) || 50;
  const text = document.getElementById('b-text').value;
  try {
    const payload = mode === 'compression'
      ? { sponsor: 'VerifierBob', title, mode, reward_noe, max_loss_micro_nats: 4500000, exam_text: text }
      : { sponsor: 'VerifierBob', title, mode, reward_noe, prompt: text.slice(0, Math.max(1, text.length - 2)), expected: text.slice(-2) };
    const created = await api('POST', '/api/bounties/create', payload);
    log.textContent = 'Escrowed #' + created.id + ' (' + created.reward_noe + ' NOE, commit=' + created.suite_commitment + ') -> Revealing & verifying...';
    try {
      const paid = await api('POST', '/api/bounties/settle', { id: created.id });
      log.textContent = 'BOUNTY #' + paid.id + ' PAID! Winner: ' + paid.winner + ' (' + paid.winner_brain + ') received ' + paid.reward_noe.toFixed(1) + ' NOE from escrow.';
    } catch (se) {
      log.textContent = 'Bounty #' + created.id + ' escrowed & revealed, awaiting stronger brain: ' + se.message;
    }
    await refresh();
  } catch (e) {
    log.textContent = 'Bounty error: ' + e.message;
  }
}

async function produce(c) { await api('POST','/api/block/produce',{count:c}); await refresh(); }
async function transfer() { await api('POST','/api/tx/transfer',{from:'Alice',to:'VerifierBob',amount_noe:10}); await produce(1); }

refresh().then(runInfer);
</script>
</body>
</html>`
