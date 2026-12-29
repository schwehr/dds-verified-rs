#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_JSON="${1:-$REPO_ROOT/papers/dds_verification/data/esbmc_results.json}"
mkdir -p "$(dirname "$OUT_JSON")"

python3 - "$REPO_ROOT" "$OUT_JSON" <<'PY'
import json
import os
import subprocess
import sys
import tempfile
import time

repo_root, out_json = sys.argv[1], sys.argv[2]
esbmc_dir = os.path.join(repo_root, "verify", "esbmc")
ver = subprocess.run(["esbmc", "--version"], capture_output=True, text=True).stdout.strip()

with tempfile.NamedTemporaryFile(suffix=".rs", mode="w", delete=False) as tf:
    tf.write("fn main() { assert!(1u32 + 1 == 2); }\n")
    probe_rs = tf.name
try:
    probe_proc = subprocess.run(["esbmc", probe_rs, "--z3"], capture_output=True, text=True, timeout=20)
    probe_out = (probe_proc.stdout + "\n" + probe_proc.stderr).strip()
finally:
    os.unlink(probe_rs)

cases = [
    {
        "name": "seq_num_set_z3",
        "file": "verify/esbmc/seq_num_set.c",
        "solver": "z3",
        "args": [os.path.join(esbmc_dir, "seq_num_set.c"), "--z3", "--overflow-check"],
    },
    {
        "name": "rtps_ports_bitwuzla",
        "file": "verify/esbmc/rtps_ports.c",
        "solver": "bitwuzla",
        "args": [os.path.join(esbmc_dir, "rtps_ports.c"), "--bitwuzla", "--overflow-check"],
    },
    {
        "name": "rtps_ports_boolector",
        "file": "verify/esbmc/rtps_ports.c",
        "solver": "boolector",
        "args": [os.path.join(esbmc_dir, "rtps_ports.c"), "--boolector", "--overflow-check"],
    },
    {
        "name": "frer_window_z3",
        "file": "verify/esbmc/frer_window.c",
        "solver": "z3",
        "args": [os.path.join(esbmc_dir, "frer_window.c"), "--z3", "--overflow-check"],
    },
]

results = []
passed = 0
for c in cases:
    t0 = time.monotonic()
    proc = subprocess.run(["esbmc", *c["args"]], capture_output=True, text=True, timeout=60)
    wall_s = round(time.monotonic() - t0, 3)
    out = proc.stdout + "\n" + proc.stderr
    status = "SUCCESSFUL" if "VERIFICATION SUCCESSFUL" in out else "FAILED"
    if status == "SUCCESSFUL":
        passed += 1
    print(f"ESBMC [{c['name']}]: {status} ({wall_s}s)")
    results.append({
        "name": c["name"],
        "file": c["file"],
        "solver": c["solver"],
        "status": status,
        "wall_time_s": wall_s,
    })

report = {
    "esbmc_version": ver,
    "rust_frontend_available": "frontend for Rust was not built" not in probe_out,
    "rust_probe_message": probe_out.splitlines()[-1] if probe_out else "",
    "total_checks": len(results),
    "passed": passed,
    "results": results,
}
with open(out_json, "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)
    f.write("\n")

if passed != len(results):
    sys.exit(1)
PY
