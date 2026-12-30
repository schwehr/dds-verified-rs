#!/usr/bin/env python3
# Copyright 2026 Kurt Schwehr & Contributors
# SPDX-License-Identifier: Apache-2.0
"""Audits sysroot llvm-cov JSON telemetry against strict >99.0% per-crate & aggregate gates."""

from __future__ import annotations

import json
import pathlib
import sys
from collections import defaultdict


EXPECTED_EXCLUDED = {
    "crates/dds-primitives/src/lib.rs",
    "crates/dds-primitives/src/verus_std_specs.rs",
    "crates/dds-primitives/src/kani_proofs.rs",
    "crates/dds-core/src/lib.rs",
    "crates/dds-core/src/kani_proofs.rs",
    "crates/dds-rpc/src/lib.rs",
    "crates/dds-rpc/src/kani_proofs.rs",
    "crates/dds-monitoring/src/lib.rs",
    "crates/dds-monitoring/src/kani_proofs.rs",
    "crates/dds-ffi/src/ffi_kani.rs",
}


def main() -> int:
    repo = pathlib.Path(__file__).resolve().parent.parent
    cov_path = (
        pathlib.Path(sys.argv[1])
        if len(sys.argv) > 1
        else repo / "papers/dds_verification/data/llvm_cov.json"
    )
    data = json.loads(cov_path.read_text(encoding="utf-8"))
    files = data["files"]
    covered_set = {f["file"] for f in files}

    expected_prod = set()
    for crate in ("dds-primitives", "dds-core", "dds-rpc", "dds-monitoring", "dds-ffi"):
        for p in sorted((repo / "crates" / crate / "src").glob("*.rs")):
            rel = p.relative_to(repo).as_posix()
            if rel not in EXPECTED_EXCLUDED:
                expected_prod.add(rel)

    missing = sorted(expected_prod - covered_set)
    if missing:
        print(f"FAIL: Production source files missing from llvm_cov report: {missing}", file=sys.stderr)
        return 1

    by_crate: dict[str, dict[str, int]] = defaultdict(
        lambda: {"lc": 0, "lt": 0, "fc": 0, "ft": 0, "files": 0}
    )
    total_lc = total_lt = total_fc = total_ft = 0
    for f in files:
        parts = pathlib.Path(f["file"]).parts
        crate = parts[1] if len(parts) > 1 else "unknown"
        by_crate[crate]["files"] += 1
        by_crate[crate]["lc"] += f["lines_covered"]
        by_crate[crate]["lt"] += f["lines_count"]
        by_crate[crate]["fc"] += f["functions_covered"]
        by_crate[crate]["ft"] += f["functions_count"]
        total_lc += f["lines_covered"]
        total_lt += f["lines_count"]
        total_fc += f["functions_covered"]
        total_ft += f["functions_count"]

    print(f"Tool: {data.get('llvm_cov_version', 'unknown')}")
    failed = False
    for crate in sorted(by_crate):
        s = by_crate[crate]
        lp = 100.0 * s["lc"] / s["lt"] if s["lt"] else 0.0
        fp = 100.0 * s["fc"] / s["ft"] if s["ft"] else 0.0
        print(
            f"  {crate:18s}: {s['files']:2d} files | lines {s['lc']:5d}/{s['lt']:5d} ({lp:6.2f}%) "
            f"| funcs {s['fc']:3d}/{s['ft']:3d} ({fp:6.2f}%)"
        )
        if s["lc"] * 1000 <= s["lt"] * 990 or s["fc"] * 1000 <= s["ft"] * 990:
            print(f"FAIL: Crate {crate} below >99.0% line/function gate.", file=sys.stderr)
            failed = True

    total_lp = 100.0 * total_lc / total_lt if total_lt else 0.0
    total_fp = 100.0 * total_fc / total_ft if total_ft else 0.0
    print(
        f"TOTAL ({len(files)} prod files): lines {total_lc}/{total_lt} ({total_lp:.2f}%), "
        f"functions {total_fc}/{total_ft} ({total_fp:.2f}%)"
    )

    if total_lc * 1000 <= total_lt * 990 or total_fc * 1000 <= total_ft * 990:
        print("FAIL: Aggregate coverage below >99.0% gate.", file=sys.stderr)
        return 1
    if failed:
        return 1
    print("PASS: All 5 crates and aggregate satisfy strict >99.0% line and function gates.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
