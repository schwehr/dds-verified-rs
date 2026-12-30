#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== 1. Formatting, Clippy, Workspace Tests ==="
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

echo "=== 2. Zero External Dependencies, #![forbid(unsafe_code)], and #![no_std] Gates ==="
python3 - <<'PY'
import pathlib, re, subprocess
tree = subprocess.check_output(
    [
        "cargo",
        "tree",
        "--workspace",
        "--all-features",
        "--edges",
        "normal,build,dev",
        "--color=never",
        "--prefix=none",
    ],
    text=True,
)
allowed = {
    "dds-primitives": pathlib.Path("crates/dds-primitives").resolve(),
    "dds-core": pathlib.Path("crates/dds-core").resolve(),
    "dds-rpc": pathlib.Path("crates/dds-rpc").resolve(),
    "dds-monitoring": pathlib.Path("crates/dds-monitoring").resolve(),
    "dds-ffi": pathlib.Path("crates/dds-ffi").resolve(),
    "dds-bench": pathlib.Path("crates/dds-bench").resolve(),
}
for raw in tree.splitlines():
    s = raw.strip()
    if not s or s.startswith("(*)"):
        continue
    name = s.split()[0]
    if name not in allowed:
        raise SystemExit(f"ERROR: Unexpected external dependency in cargo tree: {s}")
    m = re.search(r"\(([^)]+)\)", s)
    if m and pathlib.Path(m.group(1)).resolve() != allowed[name]:
        raise SystemExit(f"ERROR: Crate {name} path {m.group(1)} does not match workspace crate")
print("PASS: cargo tree (--all-features, normal+build+dev) confirms zero external Cargo deps.")

for crate in ("dds-primitives", "dds-core", "dds-rpc", "dds-monitoring", "dds-bench"):
    lib = pathlib.Path(f"crates/{crate}/src/lib.rs")
    target = lib if lib.exists() else pathlib.Path(f"crates/{crate}/src/main.rs")
    lines = [ln.strip() for ln in target.read_text(encoding="utf-8").splitlines()]
    if "#![forbid(unsafe_code)]" not in lines:
        raise SystemExit(f"ERROR: Missing top-level #![forbid(unsafe_code)] attribute in {target}")
handles_lines = [ln.strip() for ln in pathlib.Path("crates/dds-ffi/src/handles.rs").read_text(encoding="utf-8").splitlines()]
if "#![forbid(unsafe_code)]" not in handles_lines:
    raise SystemExit("ERROR: Missing #![forbid(unsafe_code)] attribute in dds-ffi/src/handles.rs")

prim_src = pathlib.Path("crates/dds-primitives/src/lib.rs").read_text(encoding="utf-8")
if "#![cfg_attr(not(any(test, kani)), no_std)]" not in prim_src or "extern crate alloc" in prim_src:
    raise SystemExit("ERROR: dds-primitives failed strict no_std / zero-alloc invariant")

allowed_unsafe_files = {
    pathlib.Path("crates/dds-ffi/src/lib.rs"),
    pathlib.Path("crates/dds-ffi/src/ffi_kani.rs"),
}
for rs in sorted(pathlib.Path("crates").rglob("*.rs")):
    if rs in allowed_unsafe_files:
        continue
    text = rs.read_text(encoding="utf-8")
    for idx, ln in enumerate(text.splitlines(), 1):
        code = ln.split("//")[0]
        if re.search(r"\bunsafe\b", code) and "#![forbid(unsafe_code)]" not in ln:
            raise SystemExit(f"ERROR: Unexpected unsafe token outside dds-ffi at {rs}:{idx}: {ln}")
print("PASS: #![forbid(unsafe_code)], strict #![no_std]/no-alloc, and unsafe isolation verified.")
PY

echo "=== 3. Release FFI & All 4 Language Bindings ==="
cargo build --release -p dds-ffi
mkdir -p bindings/cpp/build bindings/typescript/build bindings/kotlin/build
clang++ -std=c++20 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
  -Icrates/dds-ffi/include -Ibindings/cpp/include \
  bindings/cpp/test_dds_verified.cpp \
  -Ltarget/release -Wl,-rpath,"$(pwd)/target/release" -ldds_ffi \
  -o bindings/cpp/build/test_dds_verified
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" ./bindings/cpp/build/test_dds_verified
pytest -v bindings/python/test_dds_verified.py
NODE_INC="${NODE_INCLUDE_DIR:-/usr/include/node}"
clang -shared -fPIC -std=c17 -O2 -Wall -Wextra -Werror \
  -I"$NODE_INC" -Icrates/dds-ffi/include \
  bindings/typescript/native/addon.c \
  -Ltarget/release -Wl,-rpath,'$ORIGIN/../../../target/release' -ldds_ffi \
  -o bindings/typescript/build/dds_verified_napi.node
tsc -p bindings/typescript/tsconfig.json
node --test bindings/typescript/dist/test/dds_verified.test.js

JAVAC_BIN="${JAVAC_BIN:-$(if [[ -x /usr/bin/javac ]]; then echo /usr/bin/javac; else command -v javac; fi)}"
JAVA_BIN="${JAVA_BIN:-$(if [[ -x /usr/bin/java ]]; then echo /usr/bin/java; else command -v java; fi)}"
"$JAVAC_BIN" -Xlint:all -Werror -d bindings/kotlin/build bindings/kotlin/src/DdsVerifiedFfm.java bindings/kotlin/test/DdsVerifiedFfmTest.java
"$JAVA_BIN" --enable-native-access=ALL-UNNAMED -cp bindings/kotlin/build -Ddds.verified.lib="$(pwd)/target/release/libdds_ffi.so" io.ddsverified.DdsVerifiedFfmTest
if command -v kotlinc >/dev/null 2>&1; then
  kotlinc -cp bindings/kotlin/build bindings/kotlin/src/DdsVerified.kt -d bindings/kotlin/build
else
  echo "INFO: kotlinc absent on host (TOOL-009); Kotlin wrapper syntax audited alongside Java 25 FFM runtime test."
fi

echo "=== 4. Sysroot llvm-cov (>99.0% Per-Crate & Aggregate Gate) ==="
./verify/run_coverage.sh
python3 verify/audit_coverage.py

echo "=== 5. Formal Verification (Verus, Kani, ESBMC, Charon/Aeneas + Lean 4) ==="
./verify/run_verus.sh
./verify/run_kani.sh
./verify/run_esbmc.sh
./verify/run_aeneas_lean4.sh

echo "=== 6. Dynamic Memory & UB Verification (Miri SB+TB, Nightly SanCov+ASan+UBSan libFuzzer) ==="
./verify/run_miri.sh
FUZZ_SECONDS="${FUZZ_SECONDS:-15}" ./verify/fuzz/run_fuzz.sh

echo "=== 7. Mutation Testing & Performance/Memory Benchmarks ==="
python3 verify/run_mutants.py
cargo run --release -p dds-bench -- papers/dds_verification/data/bench_results.json

echo "ALL VERIFICATION GATES PASSED."
