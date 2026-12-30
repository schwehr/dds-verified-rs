#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_JSON="${1:-$REPO_ROOT/papers/dds_verification/data/fuzz_results.json}"
FUZZ_SECONDS="${FUZZ_SECONDS:-60}"

FUZZ_DIR="$REPO_ROOT/verify/fuzz"
BIN_DIR="$FUZZ_DIR/bin"
FUZZ_RUST_TARGET="$BIN_DIR/rust_asan_sancov"
BIN="$BIN_DIR/fuzz_dds_ffi"
CORPUS="$FUZZ_DIR/corpus"
ARTIFACTS="$FUZZ_DIR/artifacts"
HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"

rm -rf "$CORPUS" "$ARTIFACTS"
mkdir -p "$BIN_DIR" "$CORPUS" "$ARTIFACTS" "$(dirname "$OUT_JSON")"

# Build libdds_ffi.so with nightly Rust ASan + LLVM SanitizerCoverage (8bit-counters + pc-table + cmp)
RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=4 -C llvm-args=-sanitizer-coverage-inline-8bit-counters -C llvm-args=-sanitizer-coverage-pc-table -C llvm-args=-sanitizer-coverage-trace-compares -Zsanitizer=address" \
  cargo +nightly build \
  --manifest-path "$REPO_ROOT/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  --target-dir "$FUZZ_RUST_TARGET" \
  -p dds-ffi \
  --release

FUZZ_LIB_DIR="$FUZZ_RUST_TARGET/$HOST_TRIPLE/release"

clang -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror \
  -I"$REPO_ROOT/crates/dds-ffi/include" \
  "$FUZZ_DIR/fuzz_dds_ffi.c" \
  -Wl,-rpath,"$FUZZ_LIB_DIR" \
  "$FUZZ_LIB_DIR/libdds_ffi.so" \
  -Wl,--export-dynamic \
  -o "$BIN"

python3 - "$CORPUS" <<'PY'
import pathlib, struct, sys
corpus = pathlib.Path(sys.argv[1])
# Format: [mode, hint, payload...]
expr = b"temp > 10 AND temp < 50"
(corpus / "seed_sql").write_bytes(bytes([0, len(expr)]) + expr + b"temp")
(corpus / "seed_xml").write_bytes(
    b"\x01\x00<dds><deployment_library name=\"D\"><deployment name=\"X\"><configuration><tsn>"
    b"<tsn_listener name=\"L1\" stream_name=\"S1\" datareader_ref=\"App::DR1\"/>"
    b"</tsn></configuration></deployment></deployment_library></dds>"
)
(corpus / "seed_pubsub").write_bytes(b"\x02\x13hello-fuzz-payload")
(corpus / "seed_robot").write_bytes(b"\x03\x00" + struct.pack("<ff", 10.0, 5.0))
(corpus / "seed_stat").write_bytes(b"\x04\x19" + struct.pack("<iiii", -5, 0, 10, 42))
PY

LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT

t0=$(date +%s.%N)
set +e
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
  "$BIN" "$CORPUS" \
  -artifact_prefix="$ARTIFACTS/" \
  -max_total_time="$FUZZ_SECONDS" \
  -print_final_stats=1 >"$LOG" 2>&1
fuzz_rc=$?
set -e
t1=$(date +%s.%N)
cat "$LOG" | tail -n 30

python3 - "$LOG" "$FUZZ_SECONDS" "$t0" "$t1" "$CORPUS" "$ARTIFACTS" "$OUT_JSON" "$fuzz_rc" <<'PY'
import json, pathlib, re, sys

txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
configured_s = int(sys.argv[2])
wall_s = round(float(sys.argv[4]) - float(sys.argv[3]), 3)
corpus_dir = pathlib.Path(sys.argv[5])
artifacts_dir = pathlib.Path(sys.argv[6])
out_json = pathlib.Path(sys.argv[7])
fuzz_rc = int(sys.argv[8])

def grab(pattern):
    matches = re.findall(pattern, txt)
    return int(matches[-1]) if matches else None

crashes = [p.name for p in artifacts_dir.iterdir() if p.is_file()] if artifacts_dir.exists() else []
corpus_files = sum(1 for p in corpus_dir.iterdir() if p.is_file())
cov_matches = re.findall(r"cov:\s*(\d+)\s+ft:\s*(\d+)\s+corp:\s*(\d+)/(\d+\w*)", txt)
last_cov = int(cov_matches[-1][0]) if cov_matches else None
last_ft = int(cov_matches[-1][1]) if cov_matches else None

report = {
    "target": "verify/fuzz/fuzz_dds_ffi.c + Rust libdds_ffi.so (ASan+LSan+SanCov across all 5 crates)",
    "sanitizers": ["fuzzer", "address", "leak", "undefined", "rust_sancov_8bit_counters"],
    "exit_code": fuzz_rc,
    "configured_seconds": configured_s,
    "wall_time_s": wall_s,
    "total_execs": grab(r"stat::number_of_executed_units:\s*(\d+)"),
    "avg_exec_per_sec": grab(r"stat::average_exec_per_sec:\s*(\d+)"),
    "peak_rss_mb": grab(r"stat::peak_rss_mb:\s*(\d+)"),
    "new_units_added": grab(r"stat::new_units_added:\s*(\d+)"),
    "final_cov_edges": last_cov,
    "final_features": last_ft,
    "corpus_files": corpus_files,
    "crash_artifacts": len(crashes),
}
out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print("Fuzz summary:", json.dumps(report))
if fuzz_rc != 0 or crashes:
    raise SystemExit(f"ERROR: Fuzz run failed (rc={fuzz_rc}, crashes={crashes})")
PY
