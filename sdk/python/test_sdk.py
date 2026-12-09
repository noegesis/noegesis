#!/usr/bin/env python3
"""
Unit and end-to-end tests for the zero-dependency Noegesis Python SDK.

Covers:
  1. .noe v2 codec round-trip, ArchHash/WeightRootV2 determinism, and rejection of
     legacy v1, bad magic, 0-tensor, and trailing-byte payloads.
  2. Bech32m wallet address resolution (`mldsa_address`) and `/api/balance?address=noe1...`
     validation (rejecting unchecksummed hex addresses).
  3. Commit window safety margin (`_commit_window_has_margin`, `wait_for_commit_window`)
     applied uniformly across devnet, testnet, and mainnet (no devnet bypass).
  4. Preflight validation catching missing `--train` / missing `--wallet` before training.
  5. End-to-end test against a real single-validator devnet (`noegesis-node -network devnet
     -dev-solo-validator`), verifying live `/api/balance`, full commit->reveal->mint flow,
     HuggingFace provenance export, and offline ML-DSA-65 verification with `noegesis-verify-proof`.
"""

import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from unittest import mock

SDK_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(SDK_DIR, "..", ".."))
sys.path.insert(0, SDK_DIR)

import noegesis_miner as sdk  # noqa: E402


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestSDKCodecAndHelpers(unittest.TestCase):
    def test_noe_v2_codec_roundtrip_and_strict_rejection(self):
        prog, tensors = sdk.train_python_kn_bigram(b"Noegesis Proof of Intelligence " * 20)
        raw, arch_h, weight_root = sdk.encode_brain_noe("UnitTest-Bigram", prog, tensors)

        name, dec_prog, dec_tensors = sdk.decode_brain_noe(raw)
        self.assertEqual(name, "UnitTest-Bigram")
        self.assertEqual(dec_prog, prog)
        self.assertEqual(len(dec_tensors), len(tensors))
        arch_h2, weight_root2 = sdk.compute_brain_hashes(dec_prog, dec_tensors)
        self.assertEqual(arch_h, arch_h2)
        self.assertEqual(weight_root, weight_root2)

        # Trailing garbage MUST be rejected
        with self.assertRaises(ValueError):
            sdk.decode_brain_noe(raw + b"\x00")

        # Bad magic MUST be rejected
        with self.assertRaises(ValueError):
            sdk.decode_brain_noe(b"BADMAGIC" + raw[8:])

        # Legacy v1 MUST be rejected
        v1_raw = b"NOEBRAIN" + struct.pack(">I", 1) + raw[12:]
        with self.assertRaises(ValueError):
            sdk.decode_brain_noe(v1_raw)

        # Zero tensors MUST be rejected
        zero_t = b"NOEBRAIN" + struct.pack(">IIII", 2, 1, 0, 0)  # ver=2, name_len=1, ...
        zero_t = b"NOEBRAIN" + struct.pack(">II", 2, 1) + b"x" + struct.pack(">II", 1, 0)
        zero_t = b"NOEBRAIN" + struct.pack(">II", 2, 1) + b"x" + struct.pack(">I", 1) + b"\x00" + struct.pack(">I", 0)
        with self.assertRaises(ValueError):
            sdk.decode_brain_noe(zero_t)

    def test_bech32m_address_validation_and_wallet_resolution(self):
        valid_addr = "noe1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq52x3p7"
        with tempfile.TemporaryDirectory() as td:
            wp = os.path.join(td, "wallet.json")
            with open(wp, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "mldsa_address": valid_addr,
                        "mldsa_address_hex": "00" * 32,
                    },
                    f,
                )

            with mock.patch.object(sdk, "_resolve_wallet_cmd", return_value=["/bin/true"]):
                ident = sdk.resolve_miner_identity(
                    "http://127.0.0.1:8090",
                    {"network": "devnet", "zero_premine": False},
                    wallet_path=wp,
                )
            self.assertEqual(ident["kind"], "wallet")
            self.assertEqual(ident["address"], valid_addr)

            # get_balance MUST send Bech32m address in query string
            with mock.patch.object(sdk, "http_json", return_value={"liquid_noe": 123.5}) as m_http:
                bal = sdk.get_balance("http://127.0.0.1:8090", address=ident["address"])
            self.assertEqual(bal, 123.5)
            m_http.assert_called_once_with("GET", f"http://127.0.0.1:8090/api/balance?address={valid_addr}")

        # Unchecksummed hex and legacy noe1_ addresses MUST be rejected locally before HTTP
        with self.assertRaises(ValueError):
            sdk.get_balance("http://127.0.0.1:8090", address_hex="aa" * 32)
        with self.assertRaises(ValueError):
            sdk.get_balance("http://127.0.0.1:8090", address="aa" * 32)
        with self.assertRaises(ValueError):
            sdk.get_balance("http://127.0.0.1:8090", address="noe1_" + "aa" * 32)

        # Missing wallet MUST fail on devnet too (no custodial HTTP fallback)
        with mock.patch("os.path.isfile", return_value=False):
            with self.assertRaises(ValueError) as ctx:
                sdk.resolve_miner_identity(
                    "http://127.0.0.1:8090",
                    {"network": "devnet", "zero_premine": False},
                    wallet_path="",
                )
            self.assertIn("devnet-key", str(ctx.exception))

    def test_commit_window_margin_and_unified_devnet_wait(self):
        # Default 3-block commit window [1..3]:
        self.assertTrue(sdk._commit_window_has_margin({"height": 0, "h_start": 1, "h_commit": 3}, 2))
        self.assertTrue(sdk._commit_window_has_margin({"height": 1, "h_start": 1, "h_commit": 3}, 2))
        # Only 1 block left -> MUST NOT race H_commit!
        self.assertFalse(sdk._commit_window_has_margin({"height": 2, "h_start": 1, "h_commit": 3}, 2))
        self.assertFalse(sdk._commit_window_has_margin({"height": 3, "h_start": 1, "h_commit": 3}, 2))
        self.assertFalse(sdk._commit_window_has_margin({"height": 7, "h_start": 1, "h_commit": 3}, 2))

        # wait_for_commit_window MUST wait on devnet too (no devnet bypass)
        seq = [
            {"network": "devnet", "epoch": 1, "height": 2, "h_start": 1, "h_commit": 3, "h_final": 10},
            {"network": "devnet", "epoch": 1, "height": 9, "h_start": 1, "h_commit": 3, "h_final": 10},
            {"network": "devnet", "epoch": 2, "height": 10, "h_start": 11, "h_commit": 13, "h_final": 20},
        ]
        with mock.patch.object(sdk, "http_json", side_effect=seq), mock.patch.object(sdk.time, "sleep"):
            st = sdk.wait_for_commit_window("http://127.0.0.1:8090", wait_seconds=5.0, min_blocks_remaining=2)
        self.assertEqual(st["epoch"], 2)
        self.assertEqual(st["height"], 10)

    def test_preflight_requires_train_files_before_training(self):
        with self.assertRaises(ValueError):
            sdk.resolve_train_files("")
        with self.assertRaises(FileNotFoundError):
            sdk.resolve_train_files("/nonexistent/noegesis_missing_corpus.txt")


class TestSDKSingleValidatorDevnetE2E(unittest.TestCase):
    @unittest.skipUnless(shutil.which("go") or os.environ.get("NOEGESIS_TEST_NODE_BIN"), "go toolchain required")
    def test_e2e_single_validator_devnet_balance_mine_export_verify(self):
        with tempfile.TemporaryDirectory(prefix="noegesis-sdk-e2e-") as td:
            node_bin = os.environ.get("NOEGESIS_TEST_NODE_BIN") or os.path.join(td, "noegesis-node")
            wallet_bin = os.environ.get("NOEGESIS_TEST_WALLET_BIN") or os.path.join(td, "noegesis-wallet")
            verify_bin = os.environ.get("NOEGESIS_TEST_VERIFY_BIN") or os.path.join(td, "noegesis-verify-proof")

            if not os.path.isfile(node_bin):
                subprocess.run(["go", "build", "-o", node_bin, "./cmd/noegesis-node"], cwd=REPO_ROOT, check=True)
            if not os.path.isfile(wallet_bin):
                subprocess.run(["go", "build", "-o", wallet_bin, "./cmd/noegesis-wallet"], cwd=REPO_ROOT, check=True)
            if not os.path.isfile(verify_bin):
                subprocess.run(["go", "build", "-o", verify_bin, "./cmd/noegesis-verify-proof"], cwd=REPO_ROOT, check=True)

            port = _free_tcp_port()
            node_url = f"http://127.0.0.1:{port}"
            data_dir = os.path.join(td, "devnet-data")
            wallet_path = os.path.join(td, "alice.json")
            state_path = os.path.join(td, "pending-reveal.json")
            export_dir = os.path.join(td, "hf-bundle")
            node_log = os.path.join(td, "node.log")

            # Export devnet Alice demo wallet (1000 NOE balance on devnet)
            subprocess.run(
                [wallet_bin, "devnet-key", "-name", "Alice", "-out", wallet_path],
                check=True,
                capture_output=True,
                text=True,
            )

            # Start single-command solo-validator devnet (producing BFT blocks every 2s)
            log_fh = open(node_log, "w", encoding="utf-8")
            proc = subprocess.Popen(
                [
                    node_bin,
                    "-network", "devnet",
                    "-dev-solo-validator",
                    "-bft-interval", "2s",
                    "-addr", f"127.0.0.1:{port}",
                    "-data-dir", data_dir,
                ],
                stdout=log_fh,
                stderr=subprocess.STDOUT,
            )
            try:
                # Wait for HTTP /api/status to become ready
                ready = False
                for _ in range(40):
                    try:
                        with urllib.request.urlopen(f"{node_url}/api/status", timeout=2) as r:
                            if r.status == 200:
                                ready = True
                                break
                    except Exception:
                        time.sleep(0.25)
                if not ready:
                    log_fh.flush()
                    with open(node_log, "r", encoding="utf-8") as rf:
                        self.fail(f"solo-validator devnet did not become ready:\n{rf.read()}")

                # P0-1 verification: SDK Bech32m /api/balance query against real node
                st0 = sdk.http_json("GET", f"{node_url}/api/status")
                ident = sdk.resolve_miner_identity(node_url, st0, wallet_path=wallet_path, wallet_bin=wallet_bin)
                self.assertTrue(ident["address"].startswith("noe1"))
                start_bal = sdk.get_balance(node_url, address=ident["address"])
                self.assertAlmostEqual(start_bal, 1000.0, places=2)

                # P0-2 / P1-5 / P1-6 verification: run noegesis_miner.py end-to-end (commit -> reveal -> finalize -> mint)
                train_file = os.path.join(REPO_ROOT, "WHITEPAPER.md")
                mine_proc = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(SDK_DIR, "noegesis_miner.py"),
                        "--node", node_url,
                        "--wallet", wallet_path,
                        "--wallet-bin", wallet_bin,
                        "--train", train_file,
                        "--state-file", state_path,
                        "--wait-timeout", "45",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
                self.assertEqual(
                    mine_proc.returncode,
                    0,
                    f"noegesis_miner.py failed:\nSTDOUT:\n{mine_proc.stdout}\nSTDERR:\n{mine_proc.stderr}",
                )
                self.assertIn("DONE -> Active Global Brain is now Gen #1", mine_proc.stdout)
                self.assertFalse(os.path.exists(state_path), "pending-reveal.json should be cleaned up after finalize")

                end_bal = sdk.get_balance(node_url, address=ident["address"])
                self.assertGreater(end_bal, start_bal, "winning miner balance should increase after epoch mint")

                # Export HuggingFace bundle and verify offline with noegesis-verify-proof (ML-DSA-65 QC + txs + header)
                exp_proc = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(SDK_DIR, "export_hf_card.py"),
                        "--node", node_url,
                        "--out", export_dir,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(exp_proc.returncode, 0, f"export_hf_card.py failed:\n{exp_proc.stdout}\n{exp_proc.stderr}")
                self.assertTrue(os.path.isfile(os.path.join(export_dir, "exam.bin")))
                with open(os.path.join(export_dir, "README.md"), "r", encoding="utf-8") as rf:
                    card = rf.read()
                self.assertIn("DEVNET EXPORT", card)
                self.assertNotIn("\nlicense: mit\n", card)

                proof_path = os.path.join(export_dir, "noegesis_proof.json")
                with open(proof_path, "r", encoding="utf-8") as pf:
                    proof = json.load(pf)
                self.assertEqual(proof["verification_status"], "header_hash_verified_qc_unverified")
                self.assertEqual(proof["license"], "unknown")
                self.assertIsNotNone(proof["finalized_qc"])
                self.assertGreaterEqual(len(proof["finalized_qc"]["votes"]), 1)

                vp_proc = subprocess.run(
                    [
                        verify_bin,
                        proof_path,
                        "-bft-committee-seeds", "devnet-solo-validator",
                        "-json",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(vp_proc.returncode, 0, f"noegesis-verify-proof failed:\n{vp_proc.stdout}\n{vp_proc.stderr}")
                rep = json.loads(vp_proc.stdout)
                self.assertTrue(rep["ok"])
                self.assertTrue(rep["header_verified"])
                self.assertTrue(rep["brain_verified"])
                self.assertTrue(rep["commit_tx_verified"])
                self.assertTrue(rep["reveal_tx_verified"])
                self.assertTrue(rep["commitment_binding_verified"])
                self.assertTrue(rep["qc_verified"])
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                log_fh.close()


if __name__ == "__main__":
    unittest.main()
