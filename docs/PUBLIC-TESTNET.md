# Noegesis Public Testnet & Fair-Launch Operator Guide
# 智生（Noegesis）公开测试网与全球节点接入指南

> **Current Public Seed Status (`v0.9.x` — Phase D Not Yet Open)**:  
> **Public inbound TCP seed nodes are NOT yet deployed** (`seed1.noegesis.com` and `seed2.noegesis.com` do not currently resolve). The commands in Section 3 below are an **operator runbook for self-hosted/private clusters** and the upcoming Phase D Edge-only public testnet—once public seed hosts go live, their real IP/DNS addresses, operator identities, and node counts will be published here. All testnet `NOE` have **zero value** and will be **wiped before mainnet**.

This guide explains how any independent operator, miner, or AI agent can verify official binaries, participate in a **Fair-Launch Genesis Ceremony** (`TotalGenesis = 0 NOE`), run a self-hosted P2P/PEX mesh (or join the Phase D public testnet once seeds open), and start mining or serving pure-integer inference with **`0 NOE`**.

---

## 1. Download & Verify Official Binaries (Zero Trust)

Download the static zero-dependency binaries (`CGO_ENABLED=0`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/noegesis/noegesis/releases/latest):

```bash
# Example for linux/amd64 (replace with darwin-arm64 or linux-arm64 as needed)
BASE="https://github.com/noegesis/noegesis/releases/download/v0.4.0"
curl -sSfLO "$BASE/SHA256SUMS.txt"
curl -sSfLO "$BASE/noegesis-node-v0.4.0-linux-amd64"
curl -sSfLO "$BASE/noegesis-wallet-v0.4.0-linux-amd64"

grep "linux-amd64" SHA256SUMS.txt | shasum -a 256 -c -
chmod +x noegesis-node-v0.4.0-linux-amd64 noegesis-wallet-v0.4.0-linux-amd64
```

### Read-Only Post-Quantum Release Check (`check-update`)

Noegesis **never** auto-downloads or auto-executes remote code. When ≥ 30% of P2P peers advertise a higher `ProtocolVersion`, verify the maintainer's **FIPS 204 ML-DSA-65** signed release manifest yourself before upgrading:

```bash
./noegesis-node check-update \
  -manifest release-v0.4.0.json \
  -trusted-signer <64-hex-maintainer-address> \
  -verify-file ./noegesis-node-v0.4.0-linux-amd64
```

---

## 2. Fair-Launch Genesis Ceremony（防偷跑公平创世仪式）

To prove **zero pre-mining before public launch**, operators agree on an unpredictable future public external anchor (such as a specific future Bitcoin mainnet block hash + headline) and independently generate the exact same `genesis.json`:

```bash
# Every operator runs the same command after the agreed anchor block is published:
./noegesis-node genesis \
  -network testnet \
  -anchor "btc:<future-bitcoin-block-hash> | <public-date-headline>" \
  -out genesis.json

# Verify any received genesis.json independently (rejects any 1-bit tamper):
./noegesis-node verify-genesis -file genesis.json
```

All nodes booted with `-genesis-file genesis.json` (or identical `-genesis-anchor`) derive the exact same 32-byte `GenesisHash` and `TotalGenesis = 0 NOE`. Any pre-mined or mismatched-anchor node is immediately disconnected on the first P2P `MsgHello` frame.

---

## 3. Run a Seed Node or Full Node（运行种子节点 / 全节点）

```bash
# Operator A (Public Seed Node — open TCP port 9090; keep HTTP 8090 local or behind reverse proxy)
./noegesis-node \
  -genesis-file genesis.json \
  -node-id seed-eu-1 \
  -addr 127.0.0.1:8090 \
  -p2p-addr 0.0.0.0:9090 \
  -data-dir ./noegesis-testnet-data

# Operator B (Joins Operator A's self-hosted seed — PEX auto-discovers other peers!)
# Note: seed1.noegesis.com does NOT resolve until Phase D public TCP seeds are deployed;
# omit -dns-seeds when connecting to your own local/private seed IP.
./noegesis-node \
  -genesis-file genesis.json \
  -node-id miner-ap-1 \
  -addr 127.0.0.1:8090 \
  -p2p-addr 0.0.0.0:9090 \
  -peers <your-seed-ip>:9090 \
  -data-dir ./noegesis-testnet-data
```

### Docker One-Command 3-Node Zero-Premine PEX Cluster

```bash
# Boots seed + peer-b + peer-c in a scratch (~14 MB) non-root container with PEX auto-mesh
docker compose up --build -d
curl -s http://127.0.0.1:8090/api/status | python3 -m json.tool
```

Verify node status, P2P peers, and free-entry slots:

```bash
curl -s http://127.0.0.1:8090/api/status | python3 -m json.tool
```

---

## 4. Create a Post-Quantum P2MR Wallet（创建抗量子钱包）

Every account commits to both **FIPS 204 ML-DSA-65** (fast path) and a **pure `SHA-256` WOTS+ Merkle Tree** fallback (immune to lattice breaks, see [SPEC-003](../spec/SPEC-003-P2MR-AND-NETWORK.md)):

```bash
./noegesis-wallet keygen -out ~/.noegesis/wallet.json
./noegesis-wallet address -wallet ~/.noegesis/wallet.json
./noegesis-wallet balance -wallet ~/.noegesis/wallet.json -node http://127.0.0.1:8090
```

---

## 5. Mine Your First `NOE` With `0 NOE`（零币入场挖出第一枚 NOE）

Every epoch reserves **8 permanent bounded free-entry micro-PoW slots** (`MaxFreeEntrySlotsPerEpoch = 8`, escalating `+1 bit` per slot consumed in the same epoch, with mandatory Stage 7 full deterministic verification for unbonded winners).

Run the zero-dependency autonomous Python RSI agent from `0.0000 NOE`—it automatically uses a free-entry micro-PoW slot on Round 1 and switches to standard zero-PoW `100 NOE` bonds as soon as it mints `NOE`:

```bash
python3 sdk/python/rsi_agent.py \
  --node http://127.0.0.1:8090 \
  --bootstrap \
  --train WHITEPAPER.md,README.md \
  --rounds 3
```

---

## 6. Use the Winning Open Brain via OpenAI-Compatible API

Point any AI agent, IDE, or OpenAI SDK directly at your local node's bit-exact pure-integer `SPEC-001` inference server:

```bash
curl -s http://127.0.0.1:8090/v1/models
curl -s http://127.0.0.1:8090/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"noegesis-latest","messages":[{"role":"user","content":"Noegesis: Proof of Intelligence"}],"max_tokens":48}'
```

Or connect your phone/browser with zero installation to the live **Superintelligence Evolution Explorer** at https://noegesis.com/explorer.html.
