# Noegesis Python SDK (`sdk/python`)

Zero-dependency Python 3.9+ SDK for training, compiling, submitting, and exporting pure-integer `.noe` brains (`SPEC-001` / `SPEC-002`).

## Installation (Optional)

All scripts run directly with `python3 sdk/python/<script>.py` (zero third-party dependencies).
To install as importable modules with CLI entry points:

```bash
pip install -e sdk/python
```

> Note: the Python CLI entry point is named `noegesis-py-miner` (not `noegesis-miner`) to avoid colliding with the Go `cmd/noegesis-miner` binary on `PATH`.

### PyTorch Is Optional (Zero Effect on Consensus Determinism)

`torch` is **not required**. Installing it (`pip install -e "sdk/python[torch]"` or `pip install torch`) accelerates off-chain SGD in `train_ssm_miner.py` by ~10–20× on CPU/MPS/CUDA (pure-Python 3 SSM training takes ~2 minutes on modern CPUs). Floating-point arithmetic during off-chain training has **zero effect on consensus determinism**: every candidate is quantized into pure-integer `Q16.16` / `Q8_B32` / `Q4_B32` weights before submission and evaluated bit-identically by Go's pure-integer `evalvm`.

## Security: Client-Side ML-DSA-65 Signing (All Networks)

Private keys and seeds are **never** sent over HTTP or passed as CLI arguments (Consensus Invariant #8). Custodial HTTP signing and `--auto-advance` have been removed on **all** networks (`devnet`, `testnet`, `mainnet`):
- On **local `devnet`**: start a single-validator block-producing node in one command, export a local demo wallet, and pass `--wallet`:
  ```bash
  ./noegesis-node -network devnet -dev-solo-validator -addr 127.0.0.1:8090 -data-dir ./data-devnet
  ./noegesis-wallet devnet-key -name Alice -out /tmp/alice.json
  ```
- On **`testnet` / `mainnet`**: generate a local `0600` wallet with `noegesis-wallet keygen -out ~/.noegesis/wallet.json` and pass `--wallet ~/.noegesis/wallet.json`.
- All balance queries use canonical BIP-350 Bech32m checksummed `noe1...` addresses (`mldsa_address`), and all transactions are signed locally by `noegesis-wallet` and broadcast via `POST /api/tx/submit`.

## Scripts (Recommended Order)

> **On-Chain Content License Policy**: Submitting a `.noe` brain broadcasts weights permanently across the network. Before committing on `testnet` or `mainnet`, `noegesis_miner.py`, `train_ssm_miner.py`, and `rsi_agent.py` check `<brain>.noe.meta.json` (or `--license <spdx>`) against the redistributable allowlist in [`docs/CONTENT-LICENSE.md`](../../docs/CONTENT-LICENSE.md) (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unlicense`, `CC0-1.0`, `CC-BY-4.0`, `CC-BY-SA-4.0`). Unknown or unlisted licenses are **blocked on `testnet`/`mainnet`** (override only if you hold legal redistribution rights via `--i-have-redistribution-rights <spdx>`) and **warn-only on `devnet`**.

| Order | Script / CLI | Purpose | Quick Example |
| :---: | :--- | :--- | :--- |
| 1 | [`noegesis_miner.py`](noegesis_miner.py) (`noegesis-py-miner`) | Core SPEC-001 codec + fast Kneser-Ney Bigram trainer & client-signed commit/reveal client | `python3 sdk/python/noegesis_miner.py --node http://127.0.0.1:8090 --wallet /tmp/alice.json --train WHITEPAPER.md` |
| 2 | [`train_ssm_miner.py`](train_ssm_miner.py) (`noegesis-train-ssm`) | Downloads incumbent `.noe` and trains a Recurrent State-Space Residual layer on top (optional `torch`) | `python3 sdk/python/train_ssm_miner.py --node http://127.0.0.1:8090 --wallet /tmp/alice.json --train WHITEPAPER.md,README.md` |
| 3 | [`rsi_agent.py`](rsi_agent.py) (`noegesis-rsi-agent`) | Multi-round autonomous mutation search with local validation gate, round-varied seeds (`--seed`), and `--resume` crash recovery | `python3 sdk/python/rsi_agent.py --node http://127.0.0.1:8090 --wallet /tmp/alice.json --train WHITEPAPER.md,README.md --rounds 2` |
| 4 | [`hf_to_noe.py`](hf_to_noe.py) (`noegesis-hf-to-noe`) | Compiles HuggingFace `.safetensors` (Llama/Qwen/SSM) to SPEC-002 `Q8_B32`/`Q4_B32` `.noe` and writes a `<out>.meta.json` license sidecar | `python3 sdk/python/hf_to_noe.py --demo-export /tmp/hf_demo.noe` |
| 5 | [`export_hf_card.py`](export_hf_card.py) (`noegesis-export-hf`) | Packages a `.noe` brain into a HuggingFace repo (`model.noe`, `model.safetensors`, `exam.bin`, `noegesis_proof.json`, `README.md`) with client-verifiable on-chain header/tx/QC provenance (`noegesis-verify-proof`) and upstream license preservation | `python3 sdk/python/export_hf_card.py --node http://127.0.0.1:8090 --out ./hf-bundle --license apache-2.0` |

## Verifying Exported Provenance Offline (`SPEC-003 §5.3`)

`export_hf_card.py` does **not** rely on node-signed attestations. Verify `noegesis_proof.json` (`BlockHeader`, `model.noe`, ML-DSA-65 `commit_tx`/`reveal_tx`, and 2/3+ BFT `finalized_qc`) offline against a trusted `genesis.json` (or local devnet committee):

```bash
go run ./cmd/noegesis-verify-proof ./hf-bundle/noegesis_proof.json -genesis-file ./genesis.json
# Or for a local -dev-solo-validator devnet export:
go run ./cmd/noegesis-verify-proof ./hf-bundle/noegesis_proof.json -bft-committee-seeds devnet-solo-validator
```

## Resuming Interrupted Reveals

Committing saves `(epoch, nonce_hex, commit_tx_id, .noe path)` to `~/.noegesis/pending-reveal.json` (mode `0600`). If the process is interrupted before reveal, resume without losing your slot or bond:

```bash
python3 sdk/python/rsi_agent.py --node http://127.0.0.1:8090 --wallet ~/.noegesis/wallet.json --resume
```

## Unit & End-to-End Tests

```bash
python3 sdk/python/test_weight_root_v2.py
python3 -m unittest discover -s sdk/python -p "test_*.py" -v
```
