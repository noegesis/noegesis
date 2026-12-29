#!/usr/bin/env bash
set -euo pipefail

# Dedicated runner for T5 and T9 multi-process fault tests.
# Enforces that EVERY required extended fault test actually executes and emits
# `--- PASS: <TestName>`; any missing or skipped test fails with exit code 1.

REQUIRED_TESTS=(
  "TestT5_WireV11ProcessFaults"
  "TestT5A_SimultaneousKillAllRestart5x"
  "TestT5B_RandomTimingSingleValidatorKill20x"
  "TestT5C_HighLatency300msSustained30s"
  "TestT9_WireV11DataDirLock"
  "TestT9_WireV11InterruptedPublication"
  "TestT9A_SingleValidatorTornLogRecoversAndCatchesUp"
  "TestT9B_AllFourValidatorsMidWriteCrashSameHeightRecoversLockedHash"
)

python3 - "${REQUIRED_TESTS[@]}" <<'PY'
import os, re, shlex, subprocess, sys

required = sys.argv[1:]
if not required:
    sys.stderr.write("ERROR: [fault-test] required test list is empty\n")
    sys.exit(2)

if sys.platform != "win32":
    required.append("TestT9_WireV11GracefulShutdown")

extra_flags = shlex.split(os.environ.get("GOTESTFLAGS", ""))
if "-v" not in extra_flags:
    extra_flags.append("-v")

run_re = "^(" + "|".join(required) + ")$"
cmd = ["go", "test", "-race"] + extra_flags + ["-count=1", "-timeout", "22m", "-run", run_re, "./cmd/noegesis-node"]

env = os.environ.copy()
env["NOEGESIS_RUN_FAULT_TESTS"] = "1"

print(f"=== [fault-test] NOEGESIS_RUN_FAULT_TESTS=1 {' '.join(cmd)} ===", flush=True)
proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
lines = []
assert proc.stdout is not None
for line in proc.stdout:
    sys.stdout.write(line)
    sys.stdout.flush()
    lines.append(line)
rc = proc.wait()
if rc != 0:
    sys.stderr.write(f"ERROR: [fault-test] go test failed with exit code {rc}\n")
    sys.exit(rc)

passed = set()
skipped = set()
for line in lines:
    m_pass = re.match(r"^--- PASS: (Test[A-Za-z0-9_]+) \(", line)
    if m_pass:
        passed.add(m_pass.group(1))
    m_skip = re.match(r"^--- SKIP: (Test[A-Za-z0-9_]+) \(", line)
    if m_skip:
        skipped.add(m_skip.group(1))

missing = [n for n in required if n not in passed]
was_skipped = [n for n in required if n in skipped]
if was_skipped or missing:
    sys.stderr.write(
        f"ERROR: [fault-test] coverage guard failed: "
        f"missing={missing} skipped={was_skipped}\n"
    )
    sys.exit(1)

print(f"fault-test coverage guard verified {len(passed & set(required))}/{len(required)} extended fault tests PASSED (0 missing, 0 skipped).")
PY
