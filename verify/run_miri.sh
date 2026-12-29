#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_JSON="${1:-$REPO_ROOT/papers/dds_verification/data/miri_results.json}"
mkdir -p "$(dirname "$OUT_JSON")"

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT
export CARGO_TARGET_DIR="$TMP_DIR/target"

MIRI_VER="$(cargo +nightly miri --version)"
NIGHTLY_VER="$(rustc +nightly --version)"
PKG_ARGS="${MIRI_PKG_ARGS:--p dds-primitives -p dds-core -p dds-rpc -p dds-monitoring -p dds-ffi}"

run_model() {
  local name="$1"
  local flags="$2"
  local log="$TMP_DIR/$name.log"
  local t0 t1
  t0=$(date +%s.%N)
  MIRIFLAGS="$flags" cargo +nightly miri test --manifest-path "$REPO_ROOT/Cargo.toml" $PKG_ARGS >"$log" 2>&1
  t1=$(date +%s.%N)
  cat "$log" | tail -n 15
  python3 -c "print(round($t1 - $t0, 3))" >"$TMP_DIR/$name.time"
}

run_model "stacked_borrows" "-Zmiri-disable-isolation -Zmiri-strict-provenance"
run_model "tree_borrows" "-Zmiri-disable-isolation -Zmiri-strict-provenance -Zmiri-tree-borrows"

python3 - "$TMP_DIR" "$MIRI_VER" "$NIGHTLY_VER" "$OUT_JSON" <<'PY'
import json, pathlib, re, sys
tmp, miri_v, nightly_v, out_json = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], pathlib.Path(sys.argv[4])

runs = []
for name, flags in [
    ("stacked_borrows", "-Zmiri-disable-isolation -Zmiri-strict-provenance"),
    ("tree_borrows", "-Zmiri-disable-isolation -Zmiri-strict-provenance -Zmiri-tree-borrows"),
]:
    txt = (tmp / f"{name}.log").read_text(encoding="utf-8")
    wall = float((tmp / f"{name}.time").read_text(encoding="utf-8").strip())
    passed = sum(int(m.group(1)) for m in re.finditer(r"test result: ok\.\s*(\d+)\s*passed;\s*0\s*failed", txt))
    failed = sum(int(m.group(1)) for m in re.finditer(r"test result: \w+\.\s*\d+\s*passed;\s*(\d+)\s*failed", txt))
    runs.append({"model": name, "flags": flags, "passed": passed, "failed": failed, "wall_s": wall})

report = {
    "miri_version": miri_v,
    "nightly_rustc": nightly_v,
    "total_passed": sum(r["passed"] for r in runs),
    "total_failed": sum(r["failed"] for r in runs),
    "total_wall_s": round(sum(r["wall_s"] for r in runs), 3),
    "runs": runs,
}
out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(f"Miri summary: {report['total_passed']} passed, {report['total_failed']} failed ({report['total_wall_s']}s)")
if report["total_failed"] > 0:
    sys.exit(1)
PY
