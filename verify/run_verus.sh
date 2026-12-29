#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/opt/verus:$HOME/.local/bin:$HOME/.elan/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_JSON="${1:-$REPO_ROOT/papers/dds_verification/data/verus_results.json}"
mkdir -p "$(dirname "$OUT_JSON")"

python3 - "$REPO_ROOT" "$OUT_JSON" <<'PY'
import json
import os
import re
import subprocess
import sys
import time

repo_root, out_json = sys.argv[1], sys.argv[2]
ver_proc = subprocess.run(["verus", "--version"], capture_output=True, text=True)
verus_version = ver_proc.stdout.strip()

crates = [
    ("dds-primitives", os.path.join(repo_root, "crates/dds-primitives/src/lib.rs")),
]

results = []
total_verified = 0
total_errors = 0
total_wall_s = 0.0

for crate_name, lib_rs in crates:
    crate_mod = crate_name.replace("-", "_")
    t0 = time.monotonic()
    proc = subprocess.run(
        [
            "verus",
            "--crate-name", crate_mod,
            "--crate-type", "lib",
            "--edition", "2024",
            "-Z", "crate-attr=feature(proc_macro_hygiene)",
            lib_rs,
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )
    wall_s = round(time.monotonic() - t0, 3)
    total_wall_s += wall_s
    out = proc.stdout + "\n" + proc.stderr
    m = re.search(r"verification results::\s*(\d+)\s*verified,\s*(\d+)\s*errors", out)
    verified = int(m.group(1)) if m else 0
    errors = int(m.group(2)) if m else (0 if proc.returncode == 0 else 1)
    total_verified += verified
    total_errors += errors
    print(f"Verus [{crate_name}]: {verified} verified, {errors} errors ({wall_s}s)")
    if proc.returncode != 0 or errors != 0:
        print(out)
        sys.exit(1)
    results.append({
        "crate": crate_name,
        "verified_vcs": verified,
        "errors": errors,
        "wall_time_s": wall_s,
    })

# Audit zero admit() / assume() in production files (excluding verus_std_specs & tests)
admit_hits = 0
assume_hits = 0
for root, _, files in os.walk(os.path.join(repo_root, "crates")):
    for fname in files:
        if not fname.endswith(".rs") or fname in ("verus_std_specs.rs", "kani_proofs.rs", "ffi_kani.rs"):
            continue
        txt = open(os.path.join(root, fname), encoding="utf-8").read()
        admit_hits += len(re.findall(r"\badmit\s*\(", txt))
        assume_hits += len(re.findall(r"(?<!kani::)\bassume\s*\(", txt))

report = {
    "verus_version": verus_version,
    "total_verified_vcs": total_verified,
    "total_errors": total_errors,
    "total_wall_time_s": round(total_wall_s, 3),
    "admit_calls": admit_hits,
    "assume_calls": assume_hits,
    "crates": results,
}
with open(out_json, "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)
    f.write("\n")

if admit_hits > 0 or assume_hits > 0:
    raise SystemExit(f"ERROR: Found {admit_hits} admit() and {assume_hits} assume() calls")
PY
