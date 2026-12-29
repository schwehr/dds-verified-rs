#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_JSON="${1:-$REPO_ROOT/papers/dds_verification/data/kani_results.json}"
BENCH_JSON="${2:-$REPO_ROOT/papers/dds_verification/data/kani_solver_bench.json}"
TARGET_DIR="${KANI_TARGET_DIR:-/tmp/dds_kani_target}"
mkdir -p "$TARGET_DIR" "$(dirname "$OUT_JSON")"

python3 - "$REPO_ROOT" "$TARGET_DIR" "$OUT_JSON" "$BENCH_JSON" <<'PY'
import json, os, re, subprocess, sys, time

repo_root, target_dir, out_json, bench_json = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

# Discover #[kani::proof] harnesses across workspace crates
harnesses = []
for root, _, files in os.walk(os.path.join(repo_root, "crates")):
    for fn in sorted(files):
        if not fn.endswith(".rs"):
            continue
        fpath = os.path.join(root, fn)
        lines = open(fpath, encoding="utf-8").read().splitlines()
        rel = os.path.relpath(fpath, repo_root)
        crate_name = rel.split(os.sep)[1]
        for i, line in enumerate(lines):
            if "#[kani::proof]" in line:
                j = i + 1
                while j < len(lines) and (lines[j].strip().startswith("#[") or not lines[j].strip()):
                    j += 1
                m = re.search(r"fn\s+(kani_[A-Za-z0-9_]+)\s*\(", lines[j])
                if m:
                    harnesses.append({"crate": crate_name, "harness": m.group(1), "file": rel, "line": j + 1})

results = []
passed = 0
failed = 0
total_verif_s = 0.0
total_wall_s = 0.0

for idx, h in enumerate(harnesses, 1):
    cmd = [
        "cargo", "kani", "-p", h["crate"],
        "--target-dir", target_dir,
        "--solver", "cadical",
        "--harness", h["harness"],
    ]
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, timeout=180)
    wall_s = round(time.monotonic() - t0, 3)
    total_wall_s += wall_s
    out = proc.stdout + "\n" + proc.stderr
    m_st = re.search(r"VERIFICATION:-\s*(SUCCESSFUL|FAILED)", out)
    status = m_st.group(1) if m_st else ("ERROR" if proc.returncode != 0 else "UNKNOWN")
    m_tm = re.search(r"Verification Time:\s*([0-9.]+)s", out)
    verif_s = float(m_tm.group(1)) if m_tm else None
    if verif_s is not None:
        total_verif_s += verif_s
    if status == "SUCCESSFUL" and proc.returncode == 0:
        passed += 1
    else:
        failed += 1
        print(out[-1000:])
    print(f"[{idx}/{len(harnesses)}] {h['crate']}::{h['harness']}: {status} verif={verif_s}s wall={wall_s}s", flush=True)
    results.append({**h, "status": status, "verification_time_s": verif_s, "wall_time_s": wall_s})

ver = subprocess.run(["cargo", "kani", "--version"], capture_output=True, text=True).stdout.strip()
report = {
    "kani_version": ver,
    "solver": "cadical",
    "unwinding_assertions": True,
    "total_harnesses": len(harnesses),
    "passed": passed,
    "failed": failed,
    "total_verification_time_s": round(total_verif_s, 3),
    "total_wall_time_s": round(total_wall_s, 3),
    "results": results,
}
with open(out_json, "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)
    f.write("\n")

# Solver comparison benchmark on representative kernels
bench_harnesses = [
    ("dds-primitives", "kani_seq_num_and_bitmap_exact"),
    ("dds-primitives", "kani_cdr_roundtrip_arbitrary_values"),
    ("dds-primitives", "kani_qos_rxo_all_8_policies_and_reflexive"),
    ("dds-primitives", "kani_tsn_vlan_ethernet_frer_and_priority"),
]
solvers = ["cadical", "kissat", "minisat", "z3"]
bench_rows = []
for crate, hname in bench_harnesses:
    for slv in solvers:
        cmd = [
            "cargo", "kani", "-p", crate,
            "--target-dir", target_dir,
            "--solver", slv,
            "--harness", hname,
        ]
        t0 = time.monotonic()
        try:
            proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, timeout=60)
            wall_s = round(time.monotonic() - t0, 3)
            out = proc.stdout + "\n" + proc.stderr
            m_st = re.search(r"VERIFICATION:-\s*(SUCCESSFUL|FAILED)", out)
            st = m_st.group(1) if m_st else ("ERROR" if proc.returncode != 0 else "UNKNOWN")
            m_tm = re.search(r"Verification Time:\s*([0-9.]+)s", out)
            vt = float(m_tm.group(1)) if m_tm else None
        except subprocess.TimeoutExpired:
            wall_s = 60.0
            st = "TIMEOUT"
            vt = None
        print(f"Bench [{hname} | {slv}]: {st} verif={vt}s wall={wall_s}s", flush=True)
        bench_rows.append({"harness": hname, "solver": slv, "status": st, "verification_time_s": vt, "wall_time_s": wall_s})

with open(bench_json, "w", encoding="utf-8") as f:
    json.dump({"timeout_s": 60, "solvers": solvers, "results": bench_rows}, f, indent=2)
    f.write("\n")

if failed > 0:
    sys.exit(1)
PY
