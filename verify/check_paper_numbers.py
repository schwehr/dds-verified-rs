#!/usr/bin/env python3
# Copyright 2026 Kurt Schwehr & Contributors
# SPDX-License-Identifier: Apache-2.0
"""Audits that every metric, pass/fail gate, FFI count, ref, and ID in paper.qmd matches ground truth."""

from __future__ import annotations

import json
import pathlib
import re
import sys
from collections import defaultdict


def require_substring(text: str, needle: str, label: str, errors: list[str]) -> None:
    if needle not in text:
        errors.append(f"MISSING in paper.qmd ({label}): expected substring {needle!r}")


def half_up_2dp(val: float) -> str:
    return f"{val + 1e-9:.2f}"


def main() -> int:
    repo = pathlib.Path(__file__).resolve().parent.parent
    paper_path = repo / "papers/dds_verification/paper.qmd"
    data_dir = repo / "papers/dds_verification/data"
    paper = paper_path.read_text(encoding="utf-8")
    errors: list[str] = []

    # 1. llvm_cov (aggregate + per-crate >99.0% + regions)
    cov = json.loads((data_dir / "llvm_cov.json").read_text(encoding="utf-8"))
    s = cov["production_summary"]
    require_substring(paper, str(s["files"]), "llvm_cov file count", errors)
    require_substring(paper, f"{s['lines_pct']:.2f}%", "aggregate line pct", errors)
    require_substring(paper, f"{s['lines_covered']} / {s['lines_count']}", "aggregate lines", errors)
    require_substring(paper, f"{s['regions_covered']} / {s['regions_count']}", "aggregate regions", errors)
    require_substring(paper, f"{s['regions_pct']:.2f}%", "aggregate region pct", errors)
    require_substring(paper, f"{s['functions_pct']:.1f}%", "aggregate func pct", errors)
    require_substring(paper, f"{s['functions_covered']} / {s['functions_count']}", "aggregate funcs", errors)
    if s["lines_covered"] * 1000 <= s["lines_count"] * 990:
        errors.append("llvm_cov.json aggregate lines below >99.0% gate")
    if s["functions_covered"] * 1000 <= s["functions_count"] * 990:
        errors.append("llvm_cov.json aggregate functions below >99.0% gate")

    by_crate: dict[str, dict[str, int]] = defaultdict(lambda: {"lc": 0, "lt": 0, "fc": 0, "ft": 0})
    for f in cov["files"]:
        crate = pathlib.Path(f["file"]).parts[1]
        by_crate[crate]["lc"] += f["lines_covered"]
        by_crate[crate]["lt"] += f["lines_count"]
        by_crate[crate]["fc"] += f["functions_covered"]
        by_crate[crate]["ft"] += f["functions_count"]
    for crate, counts in by_crate.items():
        if counts["lc"] * 1000 <= counts["lt"] * 990 or counts["fc"] * 1000 <= counts["ft"] * 990:
            errors.append(f"llvm_cov.json crate {crate} below >99.0% gate")
        pct = 100.0 * counts["lc"] / counts["lt"]
        require_substring(paper, f"{counts['lc']}/{counts['lt']}", f"{crate} lines", errors)
        require_substring(paper, f"{pct:.2f}%", f"{crate} line pct", errors)

    # 2. Verus
    verus = json.loads((data_dir / "verus_results.json").read_text(encoding="utf-8"))
    if verus["total_errors"] != 0 or verus["admit_calls"] != 0 or verus["assume_calls"] != 0:
        errors.append(f"verus_results.json non-zero error/admit/assume: {verus}")
    require_substring(paper, str(verus["total_verified_vcs"]), "verus VCs", errors)
    require_substring(paper, f"{verus['total_wall_time_s']:.2f} s", "verus wall time", errors)

    # 3. Kani & solver comparison
    kani = json.loads((data_dir / "kani_results.json").read_text(encoding="utf-8"))
    if kani["failed"] != 0 or kani["passed"] != kani["total_harnesses"]:
        errors.append(f"kani_results.json has failures: {kani['passed']}/{kani['total_harnesses']}")
    if kani["solver"] != "cadical" or kani["unwinding_assertions"] is not True:
        errors.append("kani_results.json solver/unwinding_assertions policy mismatch")
    for hr in kani["results"]:
        if hr["status"] != "SUCCESSFUL":
            errors.append(f"kani_results.json failed harness {hr['harness']}: {hr['status']}")
    require_substring(paper, f"{kani['passed']} / {kani['total_harnesses']}", "kani pass count", errors)
    require_substring(paper, f"{kani['total_verification_time_s']:.2f} s", "kani verif time", errors)
    require_substring(paper, f"{kani['total_wall_time_s']:.2f} s", "kani wall time", errors)

    kbench = json.loads((data_dir / "kani_solver_bench.json").read_text(encoding="utf-8"))
    require_substring(paper, f"{kbench['timeout_s']} s", "kani solver timeout", errors)
    for row in kbench["results"]:
        expected_status = (
            "FAILED"
            if row["solver"] == "z3" and row["harness"] == "kani_tsn_vlan_ethernet_frer_and_priority"
            else "SUCCESSFUL"
        )
        if row["status"] != expected_status:
            errors.append(f"kani_solver_bench {row['solver']} {row['harness']} unexpected status {row['status']}")
        require_substring(
            paper,
            f"{row['verification_time_s']:.2f} s",
            f"kani solver {row['solver']} {row['harness']}",
            errors,
        )

    # 4. ESBMC, Aeneas, Lean 4, Miri
    esbmc = json.loads((data_dir / "esbmc_results.json").read_text(encoding="utf-8"))
    if esbmc["passed"] != esbmc["total_checks"] or any(r["status"] != "SUCCESSFUL" for r in esbmc["results"]):
        errors.append(f"esbmc_results.json failed checks: {esbmc}")
    esbmc_total_s = sum(r["wall_time_s"] for r in esbmc["results"])
    require_substring(paper, f"{esbmc['passed']} / {esbmc['total_checks']}", "esbmc pass", errors)
    require_substring(paper, f"{esbmc_total_s:.2f} s", "esbmc total wall time", errors)

    aeneas = json.loads((data_dir / "aeneas_results.json").read_text(encoding="utf-8"))
    require_substring(paper, f"{aeneas['charon_wall_s']:.2f} s", "charon wall time", errors)
    require_substring(paper, f"{aeneas['llbc_mib']:.2f} MiB", "charon llbc mib", errors)
    require_substring(paper, half_up_2dp(aeneas["aeneas_wall_s"]) + " s", "aeneas wall time", errors)
    require_substring(paper, f"{aeneas['transparent_translated']} / {aeneas['transparent_total']}", "aeneas transparent", errors)
    require_substring(paper, f"{aeneas['lean_lines']:,}", "aeneas lean lines", errors)
    require_substring(paper, f"{aeneas['external_axioms']} external axioms", "aeneas external axioms", errors)

    lean4 = json.loads((data_dir / "lean4_results.json").read_text(encoding="utf-8"))
    if lean4["sorry_count"] != 0 or lean4["forbidden_axioms"] or len(lean4["theorems"]) != lean4["theorem_count"]:
        errors.append(f"lean4_results.json invalid audit: {lean4}")
    require_substring(paper, f"**{lean4['theorem_count']}** theorems", "lean4 theorems", errors)
    require_substring(paper, f"{lean4['build_wall_s']:.2f} s", "lean4 build time", errors)

    miri = json.loads((data_dir / "miri_results.json").read_text(encoding="utf-8"))
    if miri["total_failed"] != 0:
        errors.append(f"miri_results.json non-zero total_failed: {miri['total_failed']}")
    for run in miri["runs"]:
        if run["failed"] != 0:
            errors.append(f"miri_results.json run {run['model']} failed={run['failed']}")
        require_substring(paper, f"({run['passed']})", f"miri {run['model']} count", errors)
    miri_total = miri["total_passed"] + miri["total_failed"]
    require_substring(paper, f"{miri['total_passed']} / {miri_total}", "miri total", errors)
    require_substring(paper, f"{miri['total_wall_s']:.2f} s", "miri wall time", errors)

    # 5. Fuzz & Mutation
    fuzz = json.loads((data_dir / "fuzz_results.json").read_text(encoding="utf-8"))
    if fuzz["exit_code"] != 0 or fuzz["crash_artifacts"] != 0:
        errors.append(f"fuzz_results.json failed/crashed: {fuzz}")
    require_substring(paper, f"{fuzz['configured_seconds']} s", "fuzz configured s", errors)
    require_substring(paper, f"{fuzz['wall_time_s']:.2f} s", "fuzz wall time", errors)
    require_substring(paper, f"{fuzz['total_execs']:,}", "fuzz total execs", errors)
    require_substring(paper, f"{fuzz['avg_exec_per_sec']:,}", "fuzz avg exec/s", errors)
    require_substring(paper, f"{fuzz['peak_rss_mb']} MB", "fuzz peak RSS", errors)
    require_substring(paper, f"{fuzz['final_cov_edges']:,}", "fuzz cov edges", errors)
    require_substring(paper, f"{fuzz['final_features']:,}", "fuzz features", errors)
    require_substring(paper, f"{fuzz['new_units_added']:,}", "fuzz new units", errors)
    require_substring(paper, f"{fuzz['corpus_files']:,}", "fuzz corpus files", errors)

    mut = json.loads((data_dir / "mutation_results.json").read_text(encoding="utf-8"))
    if mut["survived"] != 0 or mut["compile_errors"] != 0 or mut["killed"] != mut["total_mutants"]:
        errors.append(f"mutation_results.json incomplete kill rate: {mut}")
    require_substring(paper, f"{mut['killed']} / {mut['total_mutants']}", "mutation kill ratio", errors)
    require_substring(paper, f"{mut['kill_score_pct']:.1f}%", "mutation score", errors)
    require_substring(paper, f"{mut['total_wall_s']:.2f} s", "mutation wall time", errors)

    # 6. Benchmarks, size_of_bytes & Memory scaling
    bench = json.loads((data_dir / "bench_results.json").read_text(encoding="utf-8"))
    require_substring(paper, bench["environment"]["cpu"], "bench CPU", errors)
    bmap = {b["name"]: b for b in bench["benchmarks"]}
    for name in (
        "tsn_frer_accept_window",
        "monitoring_stat_i32_record",
        "tsn_cbs_step_nanobits",
        "seq_num_set_insert_contains",
        "qos_check_rxo_8_policies",
        "cdr_roundtrip_64b",
        "cdr_roundtrip_1kb",
        "rpc_md5_hash_and_header",
        "sql_filter_parse_and_eval",
    ):
        b = bmap[name]
        require_substring(paper, f"{b['p50_ns']:.2f} ns", f"micro {name} p50", errors)
        require_substring(paper, f"{b['p99_ns']:.2f} ns", f"micro {name} p99", errors)
        ops = b["ops_per_sec"]
        ops_str = f"{ops / 1e6:.2f}M" if ops >= 1e6 and name == "cdr_roundtrip_64b" else ""
        if not ops_str:
            ops_str = f"{ops / 1e6:.1f}M" if name != "cdr_roundtrip_64b" and name != "cdr_roundtrip_1kb" and name != "rpc_md5_hash_and_header" and name != "sql_filter_parse_and_eval" else f"{ops / 1e6:.2f}M"
        require_substring(paper, ops_str, f"micro {name} ops/s", errors)

    for name in (
        "inproc_reliable_pubsub_64b",
        "inproc_reliable_pubsub_1kb",
        "inproc_reliable_pubsub_16kb",
        "udp_loopback_reliable_pubsub_64b",
        "rpc_robot_and_monitoring_cycle",
    ):
        b = bmap[name]
        require_substring(paper, f"{b['p50_ns'] / 1000.0:.2f} us", f"macro {name} p50", errors)
        require_substring(paper, f"{b['p99_ns'] / 1000.0:.2f} us", f"macro {name} p99", errors)
        require_substring(paper, f"{b['ops_per_sec'] / 1000.0:.1f}k", f"macro {name} ops/s", errors)

    for tname, sz in bench["size_of_bytes"].items():
        require_substring(paper, str(sz), f"size_of {tname}", errors)

    base = bench["memory_baseline_kib"]
    require_substring(paper, f"{base['vm_rss_kib']:,} KiB", "baseline VmRSS", errors)
    require_substring(paper, f"{base['vm_data_kib']:,} KiB", "baseline VmData", errors)
    for sc in bench["memory_scaling"]:
        require_substring(paper, f"{sc['vm_rss_kib']:,} KiB", f"{sc['participant_pairs']}-pair VmRSS", errors)
        require_substring(paper, f"+{sc['delta_rss_kib']:,} KiB", f"{sc['participant_pairs']}-pair delta RSS", errors)
        if sc["participant_pairs"] >= 10:
            require_substring(paper, f"{sc['per_pair_rss_kib']:.2f} KiB", f"{sc['participant_pairs']}-pair per-pair RSS", errors)
    last_scale = bench["memory_scaling"][-1]
    require_substring(paper, f"{last_scale['vm_data_kib']:,} KiB", "100-pair VmData", errors)

    # 7. FFI export count against C header
    hdr = (repo / "crates/dds-ffi/include/dds_verified.h").read_text(encoding="utf-8")
    ffi_fns = re.findall(r"^\s*int32_t\s+(dds_[a-z0-9_]+)\s*\(", hdr, flags=re.MULTILINE)
    require_substring(paper, f"{len(ffi_fns)} C17 exports", "FFI C17 export count (arch)", errors)
    require_substring(paper, f"{len(ffi_fns)} C17 functions", "FFI C17 function count (bindings)", errors)

    # 8. BUGS.md contiguous IDs & LEDGER.md JSONL
    bugs_text = (repo / "BUGS.md").read_text(encoding="utf-8")
    for prefix in ("BUG", "SPEC", "TOOL"):
        nums = sorted({int(x) for x in re.findall(rf"{prefix}-(\d+)", bugs_text)})
        if not nums or nums != list(range(1, len(nums) + 1)):
            errors.append(f"Non-contiguous {prefix} IDs in BUGS.md: {nums}")
        else:
            require_substring(paper, f"{prefix}-001`--`{prefix}-{nums[-1]:03d}", f"{prefix} range", errors)

    for ln_no, line in enumerate((repo / "LEDGER.md").read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"LEDGER.md line {ln_no} invalid JSON: {exc}")

    # 9. Structural checks: no doubled Quarto refs, valid anchors, valid bibtex keys, figure files
    if m := re.search(r"\b(Table|Figure)\s+@(tbl|fig)-", paper):
        errors.append(f"Doubled Quarto cross-reference found: {m.group(0)!r}")
    anchors = set(re.findall(r"#((?:sec|tbl|fig)-[a-z0-9_-]+)", paper))
    for ref in re.findall(r"@((?:sec|tbl|fig)-[a-z0-9_-]+)", paper):
        if ref not in anchors:
            errors.append(f"Broken Quarto cross-reference @{ref}")

    bib = (repo / "papers/dds_verification/references.bib").read_text(encoding="utf-8")
    bib_keys = set(re.findall(r"@\w+\{([^,\s]+),", bib))
    prose_no_code = re.sub(r"`[^`\n]+`", "", paper)
    ref_tags = set(re.findall(r"@((?:sec|tbl|fig)-[a-z0-9_-]+)", prose_no_code))
    cited_keys = set(re.findall(r"(?<![A-Za-z0-9_-])@([a-z][a-z0-9_]+)(?![a-z0-9_-])", prose_no_code))
    missing_bib = sorted((cited_keys - ref_tags) - bib_keys)
    if missing_bib:
        errors.append(f"Citations missing from references.bib: {missing_bib}")

    for stem in re.findall(r"\(figures/(fig[a-z0-9_]+)\)", paper):
        for ext in ("pdf", "svg"):
            fpath = repo / "papers/dds_verification/figures" / f"{stem}.{ext}"
            if not fpath.exists():
                errors.append(f"Missing generated figure asset: {fpath}")

    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(
        f"PASS: All telemetry, gates, {len(ffi_fns)} FFI symbols, BUG/SPEC/TOOL IDs, LEDGER JSONL, refs, and figures verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())