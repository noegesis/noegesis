#!/usr/bin/env python3
"""Compare per-platform ledger deterministic replay StateRoot reports in CI.

Asserts that every required platform (linux/amd64, linux/arm64, darwin/arm64,
darwin/amd64, windows/amd64) produced bit-identical block-by-block StateRoots,
BlockHashes, ValidatorsHashes, NextValidatorsHashes, TxRoots, EvidenceHashes,
ExamRoots, and supply totals — and matches ledger/testdata/deterministic_replay_golden.json.
"""

import argparse
import glob
import json
import os
import sys

REQUIRED_PLATFORMS = {
    "linux/amd64",
    "linux/arm64",
    "darwin/arm64",
    "darwin/amd64",
    "windows/amd64",
}

COMPARE_KEYS = ("genesis_hash", "policy_hash", "blocks")


def load_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--golden", required=True, help="Path to committed ledger golden JSON")
    parser.add_argument("--reports-dir", required=True, help="Directory containing downloaded platform JSON artifacts")
    parser.add_argument(
        "--require-platforms",
        default=",".join(sorted(REQUIRED_PLATFORMS)),
        help="Comma-separated required GOOS/GOARCH platforms",
    )
    args = parser.parse_args()

    golden = load_json(args.golden)
    required = {p.strip() for p in args.require_platforms.split(",") if p.strip()}

    report_files = sorted(glob.glob(os.path.join(args.reports_dir, "**", "*.json"), recursive=True))
    if not report_files:
        print(f"ERROR: no replay report JSON files found under {args.reports_dir}", file=sys.stderr)
        return 1

    seen_platforms = {}
    for path in report_files:
        data = load_json(path)
        plat = f"{data.get('goos', '')}/{data.get('goarch', '')}"
        if plat in seen_platforms:
            print(f"ERROR: duplicate replay report for platform {plat}: {path}", file=sys.stderr)
            return 1
        seen_platforms[plat] = (path, data)

    missing = sorted(required - set(seen_platforms.keys()))
    if missing:
        print(f"ERROR: missing replay StateRoot reports for required platforms: {missing}", file=sys.stderr)
        return 1

    for plat, (path, data) in sorted(seen_platforms.items()):
        for key in COMPARE_KEYS:
            if data.get(key) != golden.get(key):
                print(
                    f"ERROR: cross-platform consensus drift detected on {plat} ({path}) for field '{key}'!",
                    file=sys.stderr,
                )
                return 1

    tip = golden["blocks"][-1]
    print(
        f"CROSS-PLATFORM DETERMINISTIC REPLAY OK ({len(seen_platforms)} platforms: "
        f"{', '.join(sorted(seen_platforms.keys()))}; heights 0..{tip['height']}; "
        f"tip StateRoot={tip['state_root']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
