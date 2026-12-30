#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_JSON="${1:-$REPO_ROOT/papers/dds_verification/data/llvm_cov.json}"
mkdir -p "$(dirname "$OUT_JSON")"

SYSROOT="$(rustc --print sysroot)"
HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
LLVM_BIN="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin"
LLVM_PROFDATA="$LLVM_BIN/llvm-profdata"
LLVM_COV="$LLVM_BIN/llvm-cov"

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT
mkdir -p "$TMP_DIR/prof"

export CARGO_TARGET_DIR="$TMP_DIR/target"
export RUSTFLAGS="-C instrument-coverage"
export LLVM_PROFILE_FILE="$TMP_DIR/prof/%p-%m.profraw"

cd "$REPO_ROOT"
cargo test --manifest-path "$REPO_ROOT/Cargo.toml" --workspace --no-run --message-format=json > "$TMP_DIR/msgs.json"

mapfile -t BINS < <(python3 - "$TMP_DIR/msgs.json" <<'PY'
import json, sys
seen = set()
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.strip()
    if not line.startswith("{"):
        continue
    msg = json.loads(line)
    if msg.get("reason") == "compiler-artifact" and msg.get("profile", {}).get("test"):
        exe = msg.get("executable")
        if exe and exe not in seen:
            seen.add(exe)
            print(exe)
PY
)

if [[ ${#BINS[@]} -eq 0 ]]; then
  echo "ERROR: Zero test binaries produced for coverage collection." >&2
  exit 1
fi

for exe in "${BINS[@]}"; do
  "$exe"
done

"$LLVM_PROFDATA" merge -sparse "$TMP_DIR/prof/"*.profraw -o "$TMP_DIR/merged.profdata"

COV_ARGS=()
for i in "${!BINS[@]}"; do
  if [[ $i -eq 0 ]]; then
    COV_ARGS+=("${BINS[$i]}")
  else
    COV_ARGS+=("--object" "${BINS[$i]}")
  fi
done

"$LLVM_COV" export "${COV_ARGS[@]}" \
  --instr-profile="$TMP_DIR/merged.profdata" \
  --summary-only > "$TMP_DIR/cov_raw.json"

python3 - "$TMP_DIR/cov_raw.json" "$REPO_ROOT" "$("$LLVM_COV" --version)" "$OUT_JSON" <<'PY'
import json, pathlib, sys
raw = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
repo_root = str(pathlib.Path(sys.argv[2]).resolve())
llvm_ver = sys.argv[3].strip()
out_path = pathlib.Path(sys.argv[4])

excluded_exact = {
    "crates/dds-primitives/src/verus_std_specs.rs",
    "crates/dds-primitives/src/kani_proofs.rs",
    "crates/dds-core/src/kani_proofs.rs",
    "crates/dds-rpc/src/kani_proofs.rs",
    "crates/dds-monitoring/src/kani_proofs.rs",
    "crates/dds-ffi/src/ffi_kani.rs",
}
totals = {"lines_count": 0, "lines_covered": 0, "regions_count": 0, "regions_covered": 0, "functions_count": 0, "functions_covered": 0}
files = []

for entry in raw["data"][0]["files"]:
    fname = entry["filename"]
    if not fname.startswith(repo_root + "/crates/"):
        continue
    rel = fname[len(repo_root) + 1:]
    if "/dds-bench/" in rel or rel in excluded_exact:
        continue
    s = entry["summary"]
    for k in ("lines", "regions", "functions"):
        totals[f"{k}_count"] += s[k]["count"]
        totals[f"{k}_covered"] += s[k]["covered"]
    files.append({
        "file": rel,
        "lines_count": s["lines"]["count"],
        "lines_covered": s["lines"]["covered"],
        "lines_pct": round(s["lines"]["percent"], 2),
        "functions_count": s["functions"]["count"],
        "functions_covered": s["functions"]["covered"],
        "functions_pct": round(s["functions"]["percent"], 2),
    })

files.sort(key=lambda x: x["file"])
pct = lambda c, t: round(100.0 * c / t, 2) if t else 0.0
summary = {
    "files": len(files),
    "lines_count": totals["lines_count"],
    "lines_covered": totals["lines_covered"],
    "lines_pct": pct(totals["lines_covered"], totals["lines_count"]),
    "regions_count": totals["regions_count"],
    "regions_covered": totals["regions_covered"],
    "regions_pct": pct(totals["regions_covered"], totals["regions_count"]),
    "functions_count": totals["functions_count"],
    "functions_covered": totals["functions_covered"],
    "functions_pct": pct(totals["functions_covered"], totals["functions_count"]),
}
out = {"llvm_cov_version": llvm_ver, "production_summary": summary, "files": files}
out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
print(f"llvm-cov: {summary['files']} prod files, lines {summary['lines_covered']}/{summary['lines_count']} ({summary['lines_pct']}%), functions {summary['functions_covered']}/{summary['functions_count']} ({summary['functions_pct']}%)")
if (totals["lines_covered"] * 1000 <= totals["lines_count"] * 990) or (totals["functions_covered"] * 1000 <= totals["functions_count"] * 990):
    raise SystemExit("ERROR: Coverage fell below strict >99.0% gate!")
PY
