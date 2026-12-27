#!/usr/bin/env python3
"""
Unit and end-to-end tests for the zero-dependency Noegesis Python SDK.

Historical HTTP and proof scenarios build test-only legacy fixtures.
The release binaries run separately in scripts/ci/devnet_v11.py.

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

    def _write_valid_noe(self, path: str, name: str = "LicenseTestBrain") -> str:
        prog, tensors = sdk.train_python_kn_bigram(b"noegesis license test corpus 0123456789")
        raw, _, weight_root = sdk.encode_brain_noe(name, prog, tensors)
        with open(path, "wb") as f:
            f.write(raw)
        return weight_root

    def test_content_license_enforcement_unknown_blocked_on_testnet_mainnet(self):
        with tempfile.TemporaryDirectory() as td:
            brain_path = os.path.join(td, "hf_demo.noe")
            wr = self._write_valid_noe(brain_path, "Demo")
            # Bound sidecar with license=unknown
            with open(brain_path + ".meta.json", "w", encoding="utf-8") as f:
                json.dump({"brain_name": "Demo", "license": "unknown", "weight_root_v2": wr}, f)

            for net in ("testnet", "mainnet", "", "DevNet "):
                with self.assertRaises(ValueError) as ctx:
                    sdk.enforce_submission_license(
                        {"network": net},
                        brain_path=brain_path,
                    )
                msg = str(ctx.exception)
                self.assertIn("unknown", msg)
                self.assertIn("docs/CONTENT-LICENSE.md", msg)
                self.assertIn("--i-have-redistribution-rights", msg)

            # Restricted / non-commercial licenses MUST also be blocked on testnet/mainnet
            for restricted in ("llama3.1", "CC-BY-NC-4.0", "qwen-research"):
                with open(brain_path + ".meta.json", "w", encoding="utf-8") as f:
                    json.dump({"brain_name": "Restricted", "license": restricted, "weight_root_v2": wr}, f)
                with self.assertRaises(ValueError) as ctx:
                    sdk.enforce_submission_license({"network": "testnet"}, brain_path=brain_path)
                self.assertIn(restricted, str(ctx.exception))
                self.assertIn("docs/CONTENT-LICENSE.md", str(ctx.exception))

            # Missing sidecar on testnet MUST fail closed as unknown
            os.unlink(brain_path + ".meta.json")
            with self.assertRaises(ValueError) as ctx:
                sdk.enforce_submission_license({"network": "testnet"}, brain_path=brain_path)
            self.assertIn("unknown", str(ctx.exception))

    def test_content_license_sidecar_weight_root_binding_and_no_silent_override(self):
        with tempfile.TemporaryDirectory() as td:
            brain_path = os.path.join(td, "bound.noe")
            wr = self._write_valid_noe(brain_path, "Bound")

            # 1. Foreign/mismatched weight_root_v2 sidecar claiming MIT MUST be refused
            with open(brain_path + ".meta.json", "w", encoding="utf-8") as f:
                json.dump({"brain_name": "Other", "license": "MIT", "weight_root_v2": "00" * 32}, f)
            with self.assertRaises(ValueError) as ctx:
                sdk.enforce_submission_license({"network": "testnet"}, brain_path=brain_path)
            self.assertIn("weight_root_v2 mismatch", str(ctx.exception))

            # 1b. Attestation path MUST NOT bypass foreign/mismatched sidecar binding (Round-12 P2 #9)
            with self.assertRaises(ValueError) as ctx:
                sdk.enforce_submission_license(
                    {"network": "testnet"},
                    brain_path=brain_path,
                    attested_license="MIT",
                )
            self.assertIn("weight_root_v2 mismatch", str(ctx.exception))

            # 2. Missing weight_root_v2 (including legacy-only weight_root key) MUST be refused
            with open(brain_path + ".meta.json", "w", encoding="utf-8") as f:
                json.dump({"brain_name": "Unbound", "license": "MIT", "weight_root": wr}, f)
            with self.assertRaises(ValueError) as ctx:
                sdk.enforce_submission_license({"network": "testnet"}, brain_path=brain_path)
            self.assertIn("weight_root_v2 mismatch", str(ctx.exception))

            # 2b. Malformed sidecar JSON MUST also be refused even with attestation
            with open(brain_path + ".meta.json", "w", encoding="utf-8") as f:
                f.write("{broken json")
            with self.assertRaises(ValueError) as ctx:
                sdk.enforce_submission_license(
                    {"network": "testnet"},
                    brain_path=brain_path,
                    attested_license="MIT",
                )
            self.assertIn("Malformed sidecar", str(ctx.exception))

            # 3. --license MIT MUST NOT silently override a bound restricted sidecar
            with open(brain_path + ".meta.json", "w", encoding="utf-8") as f:
                json.dump({"brain_name": "Bound", "license": "Llama-3-community", "weight_root_v2": wr}, f)
            with self.assertRaises(ValueError) as ctx:
                sdk.enforce_submission_license(
                    {"network": "testnet"},
                    brain_path=brain_path,
                    explicit_license="MIT",
                )
            self.assertIn("conflicts with sidecar license", str(ctx.exception))

            # 4. --resume MUST enforce the license gate before reveal (never hardcode permitted=True)
            state_path = os.path.join(td, "pending-reveal.json")
            with open(state_path, "w", encoding="utf-8") as f:
                json.dump({"epoch": 1, "brain_path": brain_path, "nonce_hex": "aa" * 32}, f)
            with mock.patch.object(sdk, "get_balance", return_value=500.0) as m_bal:
                with self.assertRaises(ValueError) as ctx:
                    sdk.preflight_miner_checks(
                        "http://127.0.0.1:8090",
                        {"network": "testnet", "height": 5, "h_commit": 10},
                        {"address": "noe1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq52x3p7"},
                        resume=True,
                        state_file=state_path,
                    )
                self.assertIn("Llama-3-community", str(ctx.exception))
                m_bal.assert_not_called()

    def test_content_license_official_site_brain_sidecars_pass_gate(self):
        # Round-12 P2 #9: all 3 official site/brains/gen{0,1,2}.noe + .meta.json sidecars
        # MUST pass the unified weight_root_v2 license gate on testnet and mainnet.
        repo_root = REPO_ROOT
        for gen in (0, 1, 2):
            brain_path = os.path.join(repo_root, "site", "brains", f"gen{gen}.noe")
            self.assertTrue(os.path.isfile(brain_path), f"missing {brain_path}")
            self.assertTrue(os.path.isfile(brain_path + ".meta.json"), f"missing {brain_path}.meta.json")
            for net in ("testnet", "mainnet"):
                res = sdk.enforce_submission_license({"network": net}, brain_path=brain_path)
                self.assertEqual(res["license"], "MIT")
                self.assertTrue(res["permitted"])
                self.assertFalse(res["attested"])
                self.assertEqual(res["source"], f"sidecar:gen{gen}.noe.meta.json")

        # hf_to_noe.write_license_sidecar also emits weight_root_v2 and passes the gate
        import hf_to_noe
        with tempfile.TemporaryDirectory() as td:
            brain_path = os.path.join(td, "compiled.noe")
            wr = self._write_valid_noe(brain_path, "Compiled")
            meta_p = hf_to_noe.write_license_sidecar(brain_path, "Compiled", "00" * 32, wr, "Apache-2.0", "unit-test")
            with open(meta_p, "r", encoding="utf-8") as f:
                meta = json.load(f)
            self.assertEqual(meta.get("weight_root_v2"), wr)
            self.assertNotIn("weight_root", meta)
            res = sdk.enforce_submission_license({"network": "testnet"}, brain_path=brain_path)
            self.assertEqual(res["license"], "Apache-2.0")
            self.assertTrue(res["permitted"])

    def test_content_license_enforcement_apache_2_allowed_on_testnet_mainnet(self):
        with tempfile.TemporaryDirectory() as td:
            brain_path = os.path.join(td, "qwen_open.noe")
            wr = self._write_valid_noe(brain_path, "QwenOpen")
            with open(brain_path + ".meta.json", "w", encoding="utf-8") as f:
                json.dump({"brain_name": "QwenOpen", "license": "apache-2.0", "weight_root_v2": wr}, f)

            for net in ("testnet", "mainnet"):
                buf = []
                class _Cap:
                    def write(self, s): buf.append(s)
                    def flush(self): pass
                res = sdk.enforce_submission_license(
                    {"network": net},
                    brain_path=brain_path,
                    stream=_Cap(),
                )
                self.assertEqual(res["license"], "Apache-2.0")
                self.assertTrue(res["permitted"])
                self.assertEqual(res["warning"], "")
                self.assertEqual("".join(buf), "")

            # CC-BY-SA-4.0 is allowed and emits a ShareAlike preservation info note
            with open(brain_path + ".meta.json", "w", encoding="utf-8") as f:
                json.dump({"brain_name": "ShareAlikeBrain", "license": "CC-BY-SA-4.0", "weight_root_v2": wr}, f)
            sa_buf = []
            class _CapSA:
                def write(self, s): sa_buf.append(s)
                def flush(self): pass
            sa_res = sdk.enforce_submission_license({"network": "testnet"}, brain_path=brain_path, stream=_CapSA())
            self.assertEqual(sa_res["license"], "CC-BY-SA-4.0")
            self.assertTrue(sa_res["permitted"])
            self.assertIn("ShareAlike", "".join(sa_buf))

    def test_content_license_enforcement_devnet_warns_only(self):
        with tempfile.TemporaryDirectory() as td:
            brain_path = os.path.join(td, "dev_demo.noe")
            wr = self._write_valid_noe(brain_path, "DevDemo")
            with open(brain_path + ".meta.json", "w", encoding="utf-8") as f:
                json.dump({"brain_name": "DevDemo", "license": "unknown", "weight_root_v2": wr}, f)

            warn_buf = []
            class _CapWarn:
                def write(self, s): warn_buf.append(s)
                def flush(self): pass

            res = sdk.enforce_submission_license(
                {"network": "devnet"},
                brain_path=brain_path,
                stream=_CapWarn(),
            )
            self.assertEqual(res["license"], "unknown")
            self.assertFalse(res["permitted"])
            self.assertEqual(res["network"], "devnet")
            captured = "".join(warn_buf)
            self.assertIn("[WARNING]", captured)
            self.assertIn("devnet only", captured)
            self.assertIn("docs/CONTENT-LICENSE.md", captured)

    def test_content_license_i_have_redistribution_rights_override(self):
        with tempfile.TemporaryDirectory() as td:
            brain_path = os.path.join(td, "custom.noe")
            wr = self._write_valid_noe(brain_path, "Custom")
            with open(brain_path + ".meta.json", "w", encoding="utf-8") as f:
                json.dump({"brain_name": "Custom", "license": "unknown", "weight_root_v2": wr}, f)

            # Attesting 'unknown' MUST still be rejected
            with self.assertRaises(ValueError):
                sdk.enforce_submission_license(
                    {"network": "testnet"},
                    brain_path=brain_path,
                    attested_license="unknown",
                )

            # Attesting a §2 SPDX ID overrides a bound unknown sidecar cleanly on testnet
            res = sdk.enforce_submission_license(
                {"network": "testnet"},
                brain_path=brain_path,
                attested_license="MIT",
            )
            self.assertEqual(res["license"], "MIT")
            self.assertTrue(res["attested"])
            self.assertTrue(res["permitted"])

            # Attesting a non-table SPDX ID emits a responsibility warning and proceeds
            att_buf = []
            class _CapAtt:
                def write(self, s): att_buf.append(s)
                def flush(self): pass
            res2 = sdk.enforce_submission_license(
                {"network": "testnet"},
                brain_path=brain_path,
                attested_license="MPL-2.0",
                stream=_CapAtt(),
            )
            self.assertEqual(res2["license"], "MPL-2.0")
            self.assertTrue(res2["attested"])
            self.assertIn("[WARNING]", "".join(att_buf))
            self.assertIn("sole legal responsibility", "".join(att_buf))

    def test_preflight_and_cli_scripts_wire_license_gate_and_help(self):
        # preflight_miner_checks blocks before get_balance/training on testnet when license is unknown
        with tempfile.TemporaryDirectory() as td:
            corpus = os.path.join(td, "corpus.txt")
            with open(corpus, "w", encoding="utf-8") as f:
                f.write("sample training corpus")
            with mock.patch.object(sdk, "get_balance", return_value=500.0) as m_bal:
                with self.assertRaises(ValueError) as ctx:
                    sdk.preflight_miner_checks(
                        "http://127.0.0.1:8090",
                        {"network": "testnet", "height": 1, "h_commit": 10},
                        {"address": "noe1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq52x3p7"},
                        train_files=[corpus],
                    )
                self.assertIn("docs/CONTENT-LICENSE.md", str(ctx.exception))
                m_bal.assert_not_called()

                # Providing --license Apache-2.0 passes preflight on testnet
                pf = sdk.preflight_miner_checks(
                    "http://127.0.0.1:8090",
                    {"network": "testnet", "height": 1, "h_commit": 10},
                    {"address": "noe1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq52x3p7"},
                    train_files=[corpus],
                    license_id="Apache-2.0",
                )
                self.assertEqual(pf["license"], "Apache-2.0")
                self.assertTrue(pf["license_permitted"])

        # All 3 miner CLIs expose --license, --i-have-redistribution-rights, and docs/CONTENT-LICENSE.md in --help
        for script in ("noegesis_miner.py", "train_ssm_miner.py", "rsi_agent.py"):
            proc = subprocess.run(
                [sys.executable, os.path.join(SDK_DIR, script), "--help"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("--license", proc.stdout, f"{script} missing --license")
            self.assertIn("--i-have-redistribution-rights", proc.stdout, f"{script} missing --i-have-redistribution-rights")
            self.assertIn("docs/CONTENT-LICENSE.md", proc.stdout, f"{script} missing docs/CONTENT-LICENSE.md pointer")


class TestSDKSingleValidatorDevnetE2E(unittest.TestCase):
    @unittest.skipUnless(shutil.which("go") or os.environ.get("NOEGESIS_TEST_NODE_BIN"), "go toolchain required")
    def test_e2e_single_validator_devnet_balance_mine_export_verify(self):
        with tempfile.TemporaryDirectory(prefix="noegesis-sdk-e2e-") as td:
            node_bin = os.environ.get("NOEGESIS_TEST_NODE_BIN") or os.path.join(td, "noegesis-node")
            wallet_bin = os.environ.get("NOEGESIS_TEST_WALLET_BIN") or os.path.join(td, "noegesis-wallet")
            verify_bin = os.environ.get("NOEGESIS_TEST_VERIFY_BIN") or os.path.join(td, "noegesis-verify-proof")

            if not os.path.isfile(node_bin):
                subprocess.run(["go", "test", "-c", "-tags=legacyfixture", "-o", node_bin, "./cmd/noegesis-node"], cwd=REPO_ROOT, check=True)
            if not os.path.isfile(wallet_bin):
                subprocess.run(["go", "build", "-o", wallet_bin, "./cmd/noegesis-wallet"], cwd=REPO_ROOT, check=True)
            if not os.path.isfile(verify_bin):
                subprocess.run(["go", "test", "-c", "-tags=legacyfixture", "-o", verify_bin, "./cmd/noegesis-verify-proof"], cwd=REPO_ROOT, check=True)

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
