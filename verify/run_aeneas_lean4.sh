#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/.elan/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LEAN_DIR="$REPO_ROOT/verify/lean4"
OUT_LEAN_JSON="${1:-$REPO_ROOT/papers/dds_verification/data/lean4_results.json}"
OUT_AENEAS_JSON="${2:-$REPO_ROOT/papers/dds_verification/data/aeneas_results.json}"
mkdir -p "$(dirname "$OUT_LEAN_JSON")" "$(dirname "$OUT_AENEAS_JSON")"

echo "=== Lean 4 Init-Only Build & Axiom Audit ==="
T0=$(date +%s.%N)
(cd "$LEAN_DIR" && lake build)
T1=$(date +%s.%N)
AUDIT_OUT=$(cd "$LEAN_DIR" && lake env lean DdsProofs/AuditAxioms.lean 2>&1)
echo "$AUDIT_OUT"

python3 - "$OUT_LEAN_JSON" "$T0" "$T1" "$AUDIT_OUT" <<'PY'
import json, re, subprocess, sys
out_json, t0, t1, audit = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
lean_ver = subprocess.run(["lean", "--version"], capture_output=True, text=True).stdout.strip()
forbidden = ["sorryAx", "Lean.ofReduceBool", "Lean.trustCompiler"]
hits = [f for f in forbidden if f in audit]
theorems = re.findall(r"'(DdsProofs\.[^']+)'", audit)
if hits:
    raise SystemExit(f"Forbidden Lean axioms found: {hits}")
data = {
    "lean_version": lean_ver,
    "dependencies": "Init-only (0 external Lake packages)",
    "theorem_count": len(theorems),
    "theorems": theorems,
    "sorry_count": audit.count("sorry"),
    "forbidden_axioms": hits,
    "build_wall_s": round(t1 - t0, 3),
}
with open(out_json, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
print(f"Lean 4: {len(theorems)} theorems, 0 sorry, 0 forbidden axioms ({data['build_wall_s']}s)")
PY

echo "=== Charon + Aeneas Direct Extraction on crates/dds-primitives ==="
TMP_AE=$(mktemp -d)
trap 'rm -rf "$TMP_AE"' EXIT
C0=$(date +%s.%N)
(cd "$REPO_ROOT/crates/dds-primitives" && charon cargo --preset=aeneas --dest-file "$TMP_AE/dds_primitives.llbc") >/dev/null 2>&1
C1=$(date +%s.%N)
A0=$(date +%s.%N)
set +e
AE_LOG=$(aeneas -backend lean -dest "$TMP_AE" "$TMP_AE/dds_primitives.llbc" 2>&1)
AE_RC=$?
set -e
A1=$(date +%s.%N)

python3 - "$OUT_AENEAS_JSON" "$TMP_AE" "$C0" "$C1" "$A0" "$A1" "$AE_LOG" "$AE_RC" <<'PY'
import json, os, re, sys
out_json, tmp = sys.argv[1], sys.argv[2]
c0, c1, a0, a1 = float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]), float(sys.argv[6])
raw_log, ae_rc = sys.argv[7], int(sys.argv[8])
clean_log = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw_log)
llbc_size = os.path.getsize(os.path.join(tmp, "dds_primitives.llbc"))
lean_path = os.path.join(tmp, "DdsPrimitives.lean")
lean_text = open(lean_path, encoding="utf-8").read() if os.path.exists(lean_path) else ""

m_trans = re.findall(r"Translated transparent functions:.*?(\d+)/(\d+)", clean_log)
trans_done, trans_total = (int(m_trans[-1][0]), int(m_trans[-1][1])) if m_trans else (0, 0)
m_errs = re.findall(r"\[Error\s*\]\s*(.+)", clean_log)
m_partial = re.search(r"Generated the partial file \(because of (\d+) errors", clean_log)
defs = len(re.findall(r"^(?:def|partial def)\s+", lean_text, re.M))
axiom_names = re.findall(r"^axiom\s+([^\s:]+)", lean_text, re.M)

data = {
    "target": "crates/dds-primitives (full #![no_std], zero-alloc crate)",
    "charon_wall_s": round(c1 - c0, 3),
    "llbc_bytes": llbc_size,
    "llbc_mib": round(llbc_size / (1024 * 1024), 2),
    "aeneas_exit_code": ae_rc,
    "aeneas_wall_s": round(a1 - a0, 3),
    "lean_bytes": len(lean_text.encode("utf-8")),
    "lean_lines": len(lean_text.splitlines()),
    "transparent_translated": trans_done,
    "transparent_total": trans_total,
    "translated_defs": defs,
    "external_axioms": len(axiom_names),
    "external_axiom_names": axiom_names,
    "error_count": int(m_partial.group(1)) if m_partial else len(m_errs),
    "errors": [e.strip() for e in m_errs],
}
with open(out_json, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
print(json.dumps(data, indent=2))
PY
