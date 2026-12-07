package node

const dashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Noegesis (NOE) — Local Devnet Node</title>
<style>
  :root {
    --bg: #faf9f6; --elev: #fff; --ink: #16181d; --muted: #5a606c;
    --border: #e4e2dc; --accent: #1d4ed8; --ok: #15803d; --warn: #b45309;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--ink); line-height: 1.5; }
  header { background: var(--elev); border-bottom: 1px solid var(--border); padding: 1rem 1.5rem; display: flex; justify-content: space-between; align-items: center; }
  .brand { font-weight: 700; font-size: 1.05rem; letter-spacing: -0.01em; }
  .badge { font-family: var(--mono); font-size: 0.74rem; padding: 0.2rem 0.55rem; border-radius: 4px; background: #eff6ff; color: var(--accent); border: 1px solid #bfdbfe; }
  main { max-width: 1120px; margin: 1.5rem auto; padding: 0 1.25rem 3rem; display: grid; gap: 1.25rem; }
  .grid-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.9rem; }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }
  .card { background: var(--elev); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.2rem; }
  .k { font-family: var(--mono); font-size: 0.72rem; text-transform: uppercase; color: var(--muted); }
  .v { font-family: var(--mono); font-size: 1.2rem; font-weight: 700; margin-top: 0.25rem; }
  .sub { font-family: var(--mono); font-size: 0.74rem; color: var(--muted); margin-top: 0.2rem; overflow-wrap: break-word; }
  .actions { display: flex; flex-wrap: wrap; gap: 0.55rem; margin-top: 0.65rem; }
  button { font-family: var(--mono); font-size: 0.78rem; padding: 0.45rem 0.8rem; border-radius: 5px; border: 1px solid var(--border); background: var(--elev); color: var(--ink); cursor: pointer; }
  button:hover { border-color: var(--accent); color: var(--accent); }
  button.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
  button.primary:hover { opacity: 0.92; color: #fff; }
  table { width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 0.78rem; }
  th, td { text-align: left; padding: 0.5rem 0.6rem; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-size: 0.72rem; letter-spacing: 0.03em; }
  #log { font-family: var(--mono); font-size: 0.78rem; color: var(--muted); margin-top: 0.6rem; min-height: 1.2rem; }
  @media (max-width: 820px) { .grid-4, .grid-2 { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<header>
  <div class="brand">Noegesis (NOE) · Local Devnet Node</div>
  <div class="badge" id="hdr-stage">Loading...</div>
</header>
<main>
  <div class="grid-4">
    <div class="card"><div class="k">Block Height / Epoch</div><div class="v" id="s-height">-</div><div class="sub" id="s-window">-</div></div>
    <div class="card"><div class="k">Active Open Baseline</div><div class="v" id="s-base" style="font-size:0.95rem;">-</div><div class="sub" id="s-arch">-</div></div>
    <div class="card"><div class="k">Circulating / Minted</div><div class="v" id="s-supply">-</div><div class="sub" id="s-burned">-</div></div>
    <div class="card"><div class="k">Mempool / Verification</div><div class="v" id="s-mempool">-</div><div class="sub" id="s-tip">-</div></div>
  </div>

  <div class="card">
    <div class="k">Interactive Fast + Slow Layer Controls (FIPS 204 ML-DSA-65)</div>
    <div class="actions">
      <button class="primary" onclick="produce(1)">+1 Block</button>
      <button onclick="produce(10)">+10 Blocks (1 Epoch)</button>
      <button onclick="transfer()">Fast Transfer (Alice -> Bob 10 NOE)</button>
      <button onclick="commit('Alice','bigram')">Commit Alice (Bigram)</button>
      <button onclick="commit('Carol','recurrent')">Commit Carol (Recurrent)</button>
      <button onclick="commit('Spammer','spam')">Commit Spammer (Garbage)</button>
      <button onclick="commit('Mallory','fraud')">Commit Mallory (Fraud)</button>
      <button onclick="reveal('Alice')">Reveal Alice</button>
      <button onclick="reveal('Carol')">Reveal Carol</button>
      <button onclick="reveal('Spammer')">Reveal Spammer</button>
      <button onclick="reveal('Mallory')">Reveal Mallory</button>
      <button onclick="challenge('VerifierBob')">Challenge Fraud (VerifierBob)</button>
    </div>
    <div id="log">Ready. Commit during [H_start..H_commit], wait for H_exam, Reveal during (H_exam..H_reveal], Challenge during (H_reveal..H_final].</div>
  </div>

  <div class="grid-2">
    <div class="card">
      <div class="k" style="margin-bottom:0.5rem;">Accounts (Post-Quantum ML-DSA-65)</div>
      <table><thead><tr><th>Name</th><th>Address</th><th>Liquid NOE</th><th>Locked</th><th>Nonce</th></tr></thead><tbody id="tb-acc"></tbody></table>
    </div>
    <div class="card">
      <div class="k" style="margin-bottom:0.5rem;">Epoch Ratchet History</div>
      <table><thead><tr><th>Ep</th><th>Baseline Ratchet</th><th>ΔL (μnat)</th><th>Minted</th><th>Burned</th></tr></thead><tbody id="tb-ep"></tbody></table>
    </div>
  </div>

  <div class="card">
    <div class="k" style="margin-bottom:0.5rem;">Recent Fast-Layer Blocks</div>
    <table><thead><tr><th>Height</th><th>Epoch</th><th>Block Hash</th><th>Txs</th><th>StateRoot</th><th>Baseline ArchHash</th></tr></thead><tbody id="tb-blk"></tbody></table>
  </div>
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
function setLog(msg) { document.getElementById('log').textContent = msg; }
async function refresh() {
  const [st, blks, accs, eps] = await Promise.all([
    api('GET','/api/status'), api('GET','/api/blocks'), api('GET','/api/accounts'), api('GET','/api/epochs')
  ]);
  document.getElementById('hdr-stage').textContent = 'Epoch ' + st.epoch + ' · ' + st.stage;
  document.getElementById('s-height').textContent = '#' + st.height + ' / Ep ' + st.epoch;
  document.getElementById('s-window').textContent = 'Commit:' + st.h_start + '..' + st.h_commit + ' Exam:' + st.h_exam + ' Rev:' + st.h_reveal + ' Fin:' + st.h_final;
  document.getElementById('s-base').textContent = st.baseline_name;
  document.getElementById('s-arch').textContent = 'Arch: ' + st.baseline_arch_hash.slice(0,16) + '...';
  document.getElementById('s-supply').textContent = st.circulating_noe.toFixed(2) + ' NOE';
  document.getElementById('s-burned').textContent = 'Minted: ' + st.total_minted_noe.toFixed(2) + ' | Burned: ' + st.total_burned_noe.toFixed(4);
  document.getElementById('s-mempool').textContent = st.mempool_count + ' tx | ' + (st.chain_verified ? 'VERIFIED' : 'ERR');
  document.getElementById('s-tip').textContent = 'Tip: ' + st.tip_hash.slice(0,16) + '...';

  document.getElementById('tb-acc').innerHTML = accs.map(a =>
    '<tr><td>' + a.name + '</td><td>' + a.address + '</td><td>' + a.balance_noe.toFixed(4) + '</td><td>' + a.locked_noe.toFixed(2) + '</td><td>' + a.nonce + '</td></tr>'
  ).join('');
  document.getElementById('tb-ep').innerHTML = (eps || []).map(e =>
    '<tr><td>' + e.Epoch + '</td><td>' + e.BaselineBeforeName + ' -> ' + e.BaselineAfterName + '</td><td>' + e.DeltaLMicroNats + '</td><td>' + (e.MintedNoets/1e8).toFixed(2) + '</td><td>' + (e.TotalBurnedInEpoch/1e8).toFixed(2) + '</td></tr>'
  ).join('') || '<tr><td colspan="5" style="color:var(--muted);">No finalized epochs yet.</td></tr>';
  document.getElementById('tb-blk').innerHTML = blks.map(b =>
    '<tr><td>#' + b.height + '</td><td>' + b.epoch + '</td><td>' + b.hash + '</td><td>' + b.tx_count + '</td><td>' + b.state_root + '</td><td>' + b.baseline_arch_hash + '</td></tr>'
  ).join('');
}
async function produce(c) { try { const r = await api('POST','/api/block/produce',{count:c}); setLog('Sealed ' + r.produced + ' block(s) -> height #' + r.height); await refresh(); } catch(e){ setLog('Error: ' + e.message); } }
async function transfer() { try { const r = await api('POST','/api/tx/transfer',{from:'Alice',to:'VerifierBob',amount_noe:10}); setLog('Queued transfer tx ' + r.tx_id.slice(0,16) + '... (seal a block to confirm)'); await refresh(); } catch(e){ setLog('Error: ' + e.message); } }
async function commit(m,b) { try { const r = await api('POST','/api/demo/commit',{miner:m,brain:b}); setLog('Queued ' + m + ' commit (' + b + ') tx ' + r.tx_id.slice(0,16) + '...'); await refresh(); } catch(e){ setLog('Error: ' + e.message); } }
async function reveal(m) { try { const r = await api('POST','/api/demo/reveal',{miner:m}); setLog('Queued ' + m + ' reveal tx ' + r.tx_id.slice(0,16) + '...'); await refresh(); } catch(e){ setLog('Error: ' + e.message); } }
async function challenge(c) { try { const r = await api('POST','/api/demo/challenge',{challenger:c}); setLog('Queued bisection challenge tx ' + r.tx_id.slice(0,16) + '...'); await refresh(); } catch(e){ setLog('Error: ' + e.message); } }
refresh();
</script>
</body>
</html>`
