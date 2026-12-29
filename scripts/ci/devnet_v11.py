"""Exercise release binaries on disposable devnets only. Never reuse existing state."""
import contextlib
import json
from pathlib import Path
import subprocess
import sys
import time
import urllib.request


def prepare(bins, root, count):
    root.mkdir(mode=0o700)
    node = bins / "noegesis-node"
    common = ["-network", "devnet", "-anchor", "devnet:local-ci", "-unix", str(int(time.time()) - 60)]
    entries = []
    for i in range(count):
        directory = root / f"val{i+1}"
        directory.mkdir(mode=0o700)
        key = directory / "key.json"
        subprocess.run([bins / "noegesis-wallet", "keygen", "-out", key], check=True, stdout=subprocess.DEVNULL)
        entry = directory / "entry"
        entry.write_bytes(subprocess.check_output([node, "gentx", *common, "-validator-key", key, "-power", "20000000000"]))
        entries.extend(["-gentx", entry])
    genesis = root / "genesis.json"
    genesis.write_bytes(subprocess.check_output([node, "genesis", *common, *entries]))
    flags = ["-network", "devnet", "-genesis-file", genesis]
    checked = subprocess.check_output([node, "verify-genesis", *flags], text=True)
    digest = checked.strip().split("genesis_hash=")[1]
    flags.extend(["-genesis-hash", digest])
    (root / "hash").write_text(digest)
    for i in range(count):
        subprocess.run([node, "init-validator-state", *flags, "-data-dir", root / f"val{i+1}/data"], check=True)
    return flags


@contextlib.contextmanager
def running(node, flags, directory, *extra):
    args = [node, "run", *flags, "-data-dir", directory, "-p2p-addr", "127.0.0.1:0",
            "-http-addr", "127.0.0.1:0", *extra]
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
        try:
            for line in proc.stdout:
                if line.startswith("p2p_addr="):
                    ready = dict(item.split("=", 1) for item in line.split())
                    yield ready["p2p_addr"], "http://" + ready["http_addr"]
                    break
            else:
                raise RuntimeError("node exited before readiness")
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                code = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            if code:
                raise subprocess.CalledProcessError(code, args)


def get(url):
    with urllib.request.urlopen(url, timeout=5) as response:
        return json.load(response)


def wait_height(url, height, digest):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        status = get(url + "/api/status")
        assert status["protocol_version"] == 11 and status["genesis_hash"] == digest and status["chain_verified"]
        if status["height"] >= height:
            return status
        time.sleep(0.2)
    raise RuntimeError(status)


def check(bins):
    root = bins / "network"
    node = bins / "noegesis-node"
    flags = prepare(bins, root, 1)
    old = root / "old"
    old.mkdir()
    (old / "blocks.log").write_bytes(b"old network")
    orphan = root / "unbound"
    orphan.mkdir()
    (orphan / "priv_validator_state.json").write_bytes(b"foreign")
    for args, reason in [
        (["run", *flags, "-data-dir", orphan, "-p2p-addr", "127.0.0.1:0"], "validator state without a v11 genesis binding"),
        (["-dev-solo-validator"], "unknown subcommand"),
        (["run", *flags, "-genesis-hash", "0"*64, "-data-dir", root / "bad"], "matching trusted genesis"),
        (["run", *flags, "-data-dir", old, "-p2p-addr", "127.0.0.1:0"], "existing v10 history"),
    ]:
        result = subprocess.run([node, *args], capture_output=True, text=True, timeout=10)
        assert result.returncode != 0 and reason in result.stderr, result.stderr
    validator = [node, flags, root / "val1/data", "-validator-key", root / "val1/key.json"]
    wallet = bins / "noegesis-wallet"
    miner = root / "miner.json"
    subprocess.run([wallet, "keygen", "-out", miner], check=True, stdout=subprocess.DEVNULL)
    with running(*validator) as (_, url):
        subprocess.run([sys.executable, "sdk/python/noegesis_miner.py", "--node", url,
                        "--wallet", miner, "--wallet-bin", wallet, "--train", "WHITEPAPER.md",
                        "--state-file", root / "pending.json", "--wait-timeout", "100"], check=True, timeout=200)
        assert get(url + "/api/status")["generation"] == 1
        original = wait_height(url, 2, flags[-1])
        subprocess.run([node, "healthcheck", "-url", url + "/api/status"], check=True)
    bundle = root / "bundle"
    subprocess.run([node, "export", *flags, "-data-dir", root / "val1/data", "-gen", "1", "-out", bundle], check=True)
    proof = [bins / "noegesis-verify-proof", bundle / "noegesis_proof.json", "-genesis-file", root / "genesis.json"]
    assert subprocess.check_output(proof, text=True).strip() == "unverified_long_range"
    with running(*validator) as (addr, url):
        height = original["height"]
        wait_height(url, height + 1, flags[-1])
        with running(node, flags, root / "late", "-peer", addr) as (_, late):
            wait_height(late, height + 1, flags[-1])
            for endpoint in (url, late):
                block = get(endpoint + f"/api/block?height={height}")
                assert block["hash"] == original["tip_hash"] and block["state_root"] == original["state_root"]
            # Independently replayed by the late observer, not taken from the proof.
            checkpoint = get(late + "/api/block?height=" + str(json.loads((bundle / "noegesis_proof.json").read_text())["checkpoint_height"]))
            trusted = [*proof, "-trusted-checkpoint-height", str(checkpoint["height"]), "-trusted-checkpoint-hash", checkpoint["hash"]]
            assert subprocess.check_output(trusted, text=True).strip() == "verified"
            wrong = [*trusted[:-1], "1" * 64]
            assert subprocess.run(wrong, capture_output=True, timeout=10).returncode == 1
            assert get(late + "/api/status")["generation"] == 1
            print("Verified v11 restart and authenticated late join at", height, original["tip_hash"])


if __name__ == "__main__":
    directory = Path(sys.argv[1]).resolve()
    if len(sys.argv) == 2:
        check(directory)
    else:
        prepare(directory, Path(sys.argv[2]), 3)
