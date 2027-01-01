#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if [[ $# != 2 ]]; then
    echo "Usage: $0 MODEL_DIR OUTPUT_DIR" >&2
    exit 2
fi
model=$(cd "$1" && pwd -P)
profile=${D2_PROFILE:-default}
case "$profile" in
    default) compact=false; output=$2 ;;
    compact) compact=true; output=$2/compact ;;
    *) echo "Invalid D2_PROFILE (expected default or compact)" >&2; exit 2 ;;
esac
[[ -n "$2" ]] || { echo "Missing output directory" >&2; exit 2; }
mkdir -p "$output"
out=$(cd "$output" && pwd -P)
cd "$(dirname "$0")/../.."

role=${D2_ROLE:-developer}
part=${D2_PART:-all}
choice=${D2_FULL544_QUANT:-q8}
choice_kv=${D2_FULL544_KV:-2048}
reference_provider=${D2_PROVIDER:-}
reference_instance=${D2_INSTANCE:-}
corpus=1faec13d3f95dddf1dba62964034d9388e29d53e
revision=060db6499f32faf8b98477b0a26969ef7d8b9987
host_os=$(uname -s)
host_arch=$(uname -m)

case "$part" in all|quick|m123|canary|full128|full544) ;; *) echo "Invalid D2_PART" >&2; exit 2 ;; esac
case "$choice/$choice_kv" in q8/512|q8/2048|q4/512|q4/2048) ;; *) echo "Invalid full-544 configuration" >&2; exit 2 ;; esac
case "$role" in
    developer) ;;
    reference)
        if [[ "$host_os/$host_arch" != Linux/x86_64 || -z "$reference_provider" || -z "$reference_instance" ]]; then
            echo "Reference runs require project-provided bare or cloud Linux/x86_64, provider, and instance." >&2
            exit 2
        fi
        if [[ $(getconf _NPROCESSORS_ONLN) != 2 ]] ||
          ! awk '/^MemTotal:/ {exit !($2 >= 3*1024*1024 && $2 <= 4*1024*1024)}' /proc/meminfo; then
            echo "Reference runs require 2 vCPU and 4 GiB (allowing kernel-reserved memory)." >&2
            exit 2
        fi
        ;;
    *) echo "Invalid D2_ROLE" >&2; exit 2 ;;
esac

tmp=$(mktemp -d "${TMPDIR:-/tmp}/noegesis-d2.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
head=$(git rev-parse HEAD)
git cat-file -e "$corpus^{commit}"
export GOCACHE=${GOCACHE:-"$tmp/go-cache"}
export GOMODCACHE=${GOMODCACHE:-"$tmp/go-mod-cache"}

case "$host_os" in
    Linux) time_opt=-v ;;
    Darwin) time_opt=-l ;;
    *) echo "Unsupported OS $host_os" >&2; exit 2 ;;
esac

python3 - "$model" "$revision" "$tmp/model.json" <<'PY'
import hashlib, json, pathlib, sys

model, revision, manifest = sys.argv[1:]
pinned = {
    'model.safetensors': '88c142557820ccad55bb59756bfcfcf891de9cc6202816bd346445188a0ed342',
    'tokenizer.json': 'c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539',
    'config.json': '479dcf0c5286339e41ad3992cd08ae88a467c4187587936248e2b7c96283484b',
    'LICENSE': '832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e',
}
root = pathlib.Path(model)
files = list(root.glob('*.safetensors'))
if sorted(f.name for f in files) != ['model.safetensors'] or (root / 'model.safetensors.index.json').exists():
    raise SystemExit('Expected exactly the single safetensors file at the pinned revision')
for file, expected in pinned.items():
    digest = hashlib.sha256()
    with (root / file).open('rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            digest.update(block)
    actual = digest.hexdigest()
    if actual != expected:
        raise SystemExit(f'{file}: unexpected SHA-256 {actual}')
pathlib.Path(manifest).write_text(json.dumps({
    'repository': 'Qwen/Qwen2.5-0.5B', 'revision': revision,
    'license': 'Apache-2.0', 'sha256': pinned,
}))
PY

python3 - "$tmp/machine.json" "$tmp" "$role" "$host_os" "$host_arch" "$reference_provider" "$reference_instance" <<'PY'
import json, os, pathlib, subprocess, sys

path, disk, role, host_os, arch, provider, instance = sys.argv[1:]
def cmd(*args):
    return subprocess.check_output(args, text=True).strip()

def optional(*args):
    try:
        return cmd(*args)
    except (OSError, subprocess.CalledProcessError):
        return None

d = os.statvfs(disk)
sample = {
    'role': role, 'machine_id': os.environ.get('D2_MACHINE_ID', f'{role}-{host_os.lower()}-{arch}'),
    'os': host_os, 'architecture': arch, 'kernel': cmd('uname', '-srv'),
    'go_version': cmd('go', 'version'), 'disk_capacity_bytes': d.f_blocks * d.f_frsize,
    'disk_available_bytes': d.f_bavail * d.f_frsize,
}
if host_os == 'Linux':
    sample.update(provider=provider or None, instance=instance or None, lscpu=cmd('lscpu'),
                  meminfo=pathlib.Path('/proc/meminfo').read_text(), df_bytes=cmd('df', '-B1', disk),
                  disk_type=cmd('lsblk', '-o', 'NAME,TYPE,TRAN,ROTA,SIZE'))
else:
    info = optional('diskutil', 'info', '/System/Volumes/Data') or ''
    disk_keys = ('Device Location:', 'Solid State:', 'Protocol:', 'File System Personality:', 'Disk Size:')
    sample.update(model=cmd('sysctl', '-n', 'hw.model'), ncpu=int(cmd('sysctl', '-n', 'hw.ncpu')),
                  memory_bytes=int(cmd('sysctl', '-n', 'hw.memsize')), df_kib=cmd('df', '-k', disk),
                  disk_type=[line.strip() for line in info.splitlines() if line.strip().startswith(disk_keys)])
pathlib.Path(path).write_text(json.dumps(sample))
PY

go build -o "$tmp/import" ./cmd/noegesis-import
go build -o "$tmp/bench" ./tools/d2bench

measure() {
    local kind=$1 quant=$2 kv=$3 exam=$4 procs=$5 workers=$6 trial=$7
    shift 7
    local label="${role}-${kind}-${quant}-${kv}-${exam}-p${procs}-w${workers}-r${trial}"
    local before after load_before load_after started finished
    before=$(git rev-parse HEAD)
    [[ "$before" == "$head" ]] || { echo "HEAD changed before $label" >&2; exit 1; }
    if [[ -e "$out/$label.json" ]]; then
        python3 - "$out/$label.json" "$before" "$tmp/machine.json" "$tmp/model.json" "$profile" "$label" <<'PYRESUME'
import json, pathlib, sys

record, head, machine, model, profile, label = sys.argv[1:]
record, machine, model = [json.loads(pathlib.Path(p).read_text()) for p in (record, machine, model)]
identity = ('machine_id', 'role', 'os', 'architecture', 'kernel', 'go_version', 'provider', 'instance')
expected = ('{measurement}-{quantization}-{kv_cap}-{exam}-p{gomaxprocs}-w{workers}-r{trial}').format(**record)
if record.get('profile', 'default') != profile or label != machine['role'] + '-' + expected:
    raise SystemExit('Existing record does not match the requested D2 profile or trial.')
if (record['head_before'] != head or record['head_after'] != head or record['model'] != model
        or any(record['machine'].get(key) != machine.get(key) for key in identity)):
    raise SystemExit('Existing record uses another checkout, model, or machine. Choose a new output directory.')
PYRESUME
        echo "Reusing completed $label" >&2
        if [[ "$kind" == m1 && ! -e "$tmp/$quant-$kv.noe" ]]; then
            "$@" >"$tmp/stdout" 2>"$tmp/stderr" || { cat "$tmp/stderr" >&2; return 1; }
        fi
        "$tmp/bench" verify -require-realtime -corpus-rev "$corpus" -tokenizer "$model/tokenizer.json" "$out/$role-$kind-$quant-$kv-$exam-"*.json
        return 0
    fi
    echo "[$(date -u +%FT%TZ)] $label" >&2
    load_before=$(python3 -c 'import os; print(os.getloadavg()[0])')
    started=$(date -u +%FT%TZ)
    if ! GOMAXPROCS="$procs" /usr/bin/time "$time_opt" -o "$tmp/time" "$@" >"$tmp/stdout" 2>"$tmp/stderr"; then
        cat "$tmp/stderr" "$tmp/time" >&2
        return 1
    fi
    load_after=$(python3 -c 'import os; print(os.getloadavg()[0])')
    after=$(git rev-parse HEAD)
    finished=$(date -u +%FT%TZ)
    [[ "$before" == "$after" ]] || { echo "Discarded $label because HEAD changed" >&2; exit 1; }

    if [[ "$kind" == m1 ]]; then
        # Separate process so M1 conversion RSS/time exclude loading and inspection.
        GOMAXPROCS="$procs" "$tmp/bench" inspect -brain "$tmp/$quant-$kv.noe" >"$tmp/result"
        [[ $(git rev-parse HEAD) == "$before" ]] || { echo "HEAD changed during inspection" >&2; exit 1; }
    else
        mv "$tmp/stdout" "$tmp/result"
    fi
    python3 - "$tmp" "$out/$label.json" "$kind" "$quant" "$kv" "$exam" "$procs" "$workers" "$trial" "$before" "$after" "$load_before" "$load_after" "$started" "$finished" "$profile" <<'PY'
import json, os, pathlib, re, sys, tempfile

tmp, out, kind, quant, kv, exam, procs, workers, trial, before, after, load_before, load_after, started, finished, profile = sys.argv[1:]
d = pathlib.Path(tmp)
metrics = (d / 'time').read_text()
machine = json.loads((d / 'machine.json').read_text())
if machine['os'] == 'Darwin':
    rss = int(re.search(r'(\d+)\s+maximum resident set size', metrics)[1])
    elapsed = float(re.search(r'([0-9.]+)\s+real', metrics)[1])
else:
    rss = 1024 * int(re.search(r'Maximum resident set size \(kbytes\):\s*(\d+)', metrics)[1])
    elapsed_text = re.search(r'Elapsed \(wall clock\) time \(h:mm:ss or m:ss\):\s*([0-9:.]+)', metrics)[1]
    elapsed = sum(60 ** i * float(v) for i, v in enumerate(reversed(elapsed_text.split(':'))))

result = json.loads((d / 'result').read_text())
if kind == 'm1':
    result['wall_seconds'] = elapsed
record = {
    'measurement': kind, 'profile': profile, 'machine': machine, 'model': json.loads((d / 'model.json').read_text()),
    'head_before': before, 'head_after': after,
    'load_1m_before': float(load_before), 'load_1m_after': float(load_after),
    'started_utc': started, 'finished_utc': finished,
    'quantization': quant, 'kv_cap': int(kv), 'exam': exam, 'gomaxprocs': int(procs),
    'workers': int(workers), 'trial': int(trial), 'process_wall_seconds': elapsed,
    'peak_rss_bytes': rss, 'result': result,
}
out = pathlib.Path(out)
with tempfile.NamedTemporaryFile(mode='w', dir=out.parent, delete=False) as f:
    try:
        json.dump(record, f, ensure_ascii=False, indent=2)
        f.write('\n')
        f.close()
        os.link(f.name, out)
    finally:
        os.unlink(f.name)
PY

    "$tmp/bench" verify -require-realtime -corpus-rev "$corpus" -tokenizer "$model/tokenizer.json" "$out/$role-$kind-$quant-$kv-$exam-"*.json
}

import_model() {
    local quant=$1 kv=$2 trial=${3:-}
    set -- "$tmp/import" -compact-gqa="$compact" -model-dir "$model" -name Qwen2.5-0.5B-D2 -layer-quant "$quant" -head-quant "$quant" \
        -kv-cap "$kv" -max-seq "$kv" -out "$tmp/$quant-$kv.noe"
    if [[ -n "$trial" ]]; then
        measure m1 "$quant" "$kv" none 2 0 "$trial" "$@"
    else
        "$@"
    fi
}

eval_run() {
    local quant=$1 kv=$2 exam=$3 procs=$4 workers=$5 trial=$6
    shift 6
    # A canary has one document even in the 2/2 mode.
    if [[ "$profile" == compact && "$workers" == 2 && "$exam" != canary ]]; then
        set -- -balance "$@"
    fi
    measure m5 "$quant" "$kv" "$exam" "$procs" "$workers" "$trial" \
        "$tmp/bench" eval -brain "$tmp/$quant-$kv.noe" -tokenizer "$model/tokenizer.json" \
        -corpus-rev "$corpus" -exam "$exam" -workers "$workers" "$@"
}

modes() {
    local quant=$1 kv=$2 exam=$3 trials=$4
    shift 4
    local mode p w trial
    for mode in 1:1 2:1 2:2; do
        p=${mode%:*}
        w=${mode#*:}
        for ((trial=1; trial<=trials; trial++)); do
            eval_run "$quant" "$kv" "$exam" "$p" "$w" "$trial" "$@"
        done
    done
}

for quant in q8 q4; do
    for kv in 512 2048; do
        if [[ "$part" == quick && "$quant/$kv" != q8/512 ]]; then continue; fi
        if [[ "$part" == full128 && "$kv" != 2048 ]]; then continue; fi
        if [[ "$part" == full544 && "$quant/$kv" != "$choice/$choice_kv" ]]; then continue; fi
        case "$part" in
            all|quick|m123)
                for trial in 1 2 3; do
                    import_model "$quant" "$kv" "$trial"
                done ;;
            *) import_model "$quant" "$kv" ;;
        esac
        if [[ "$part" == all || "$part" == m123 ]]; then
            for p in 1 2; do
                for trial in 1 2 3; do
                    measure m2 "$quant" "$kv" none "$p" 0 "$trial" "$tmp/bench" hash -brain "$tmp/$quant-$kv.noe"
                done
            done
            if [[ "$quant/$kv" == q8/2048 ]]; then
                for layout in chunks tensors; do
                    measure m3 "$quant" "$kv" "$layout" 1 0 1 "$tmp/bench" disk -brain "$tmp/$quant-$kv.noe" -dir "$tmp" -layout "$layout"
                done
            fi
        fi
        case "$part" in
            all|canary) modes "$quant" "$kv" canary 3 ;;
            quick) eval_run "$quant" "$kv" canary 1 1 1 ;;
        esac
        if [[ ( "$part" == all || "$part" == full128 ) && "$kv" == 2048 ]]; then
            modes "$quant" "$kv" full-128 3
        fi
        if [[ ( "$part" == all || "$part" == full544 ) && "$quant/$kv" == "$choice/$choice_kv" ]]; then
            modes "$quant" "$kv" full-544 1 -document-timing
        fi
    done
done

# Check the relationships between stages too, including resumed samples.
"$tmp/bench" verify -require-realtime -corpus-rev "$corpus" -tokenizer "$model/tokenizer.json" "$out/$role-"*.json

# Validate the three selected records as a set, after per-file resume checks.
if [[ "$part" == full544 || "$part" == all ]]; then
    prefix="$out/$role-m5-$choice-$choice_kv-full-544"
    "$tmp/bench" verify -require-full544 -corpus-rev "$corpus" -tokenizer "$model/tokenizer.json" \
        "$prefix-p1-w1-r1.json" "$prefix-p2-w1-r1.json" "$prefix-p2-w2-r1.json"
fi
