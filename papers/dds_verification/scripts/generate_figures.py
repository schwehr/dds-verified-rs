#!/usr/bin/env python3
# Copyright 2026 Kurt Schwehr & Contributors
# SPDX-License-Identifier: Apache-2.0
"""Generates publication-grade PDF and SVG figures directly from verified telemetry JSONs."""

from __future__ import annotations

import json
import pathlib
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


DATA_DIR = pathlib.Path(__file__).resolve().parent.parent / "data"
FIG_DIR = pathlib.Path(__file__).resolve().parent.parent / "figures"

# Colorblind-safe Okabe-Ito palette
OKABE_BLUE = "#0072B2"
OKABE_ORANGE = "#E69F00"
OKABE_GREEN = "#009E73"
OKABE_VERMILION = "#D55E00"
OKABE_SLATE = "#4D4D4D"


def configure_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 8.5,
            "axes.titlesize": 9.5,
            "axes.titleweight": "bold",
            "axes.labelsize": 8.5,
            "xtick.labelsize": 8.0,
            "ytick.labelsize": 8.0,
            "legend.fontsize": 7.6,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.alpha": 0.28,
            "grid.linestyle": "--",
            "savefig.bbox": "tight",
            "savefig.pad_inches": 0.06,
        }
    )


def save_both(fig: plt.Figure, stem: str) -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "svg"):
        fig.savefig(FIG_DIR / f"{stem}.{ext}", format=ext)
    plt.close(fig)


def plot_fig1_coverage() -> None:
    cov = json.loads((DATA_DIR / "llvm_cov.json").read_text(encoding="utf-8"))
    by_crate: dict[str, dict[str, int]] = defaultdict(lambda: {"lc": 0, "lt": 0, "fc": 0, "ft": 0})
    for entry in cov["files"]:
        crate = pathlib.Path(entry["file"]).parts[1]
        by_crate[crate]["lc"] += entry["lines_covered"]
        by_crate[crate]["lt"] += entry["lines_count"]
        by_crate[crate]["fc"] += entry["functions_covered"]
        by_crate[crate]["ft"] += entry["functions_count"]

    order = ["dds-primitives", "dds-core", "dds-rpc", "dds-monitoring", "dds-ffi"]
    labels = [*order, "Aggregate"]
    line_pcts = [100.0 * by_crate[c]["lc"] / by_crate[c]["lt"] for c in order]
    line_pcts.append(cov["production_summary"]["lines_pct"])
    func_pcts = [100.0 * by_crate[c]["fc"] / by_crate[c]["ft"] for c in order]
    func_pcts.append(cov["production_summary"]["functions_pct"])

    lc_pairs = [(by_crate[c]["lc"], by_crate[c]["lt"]) for c in order] + [
        (cov["production_summary"]["lines_covered"], cov["production_summary"]["lines_count"])
    ]
    fc_pairs = [(by_crate[c]["fc"], by_crate[c]["ft"]) for c in order] + [
        (
            cov["production_summary"]["functions_covered"],
            cov["production_summary"]["functions_count"],
        )
    ]

    n_files = cov["production_summary"]["files"]
    x = np.arange(len(labels))
    w = 0.36
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    b1 = ax.bar(x - w / 2, line_pcts, w, label="Line Coverage (%)", color=OKABE_BLUE, zorder=3)
    b2 = ax.bar(x + w / 2, func_pcts, w, label="Function Coverage (%)", color=OKABE_GREEN, zorder=3)

    ax.axhline(99.0, color=OKABE_VERMILION, linestyle="--", linewidth=1.2, zorder=4, label="99.0% Gate")
    ax.set_ylim(97.5, 102.7)
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Sysroot llvm-cov Coverage (%)")
    ax.set_title(f"Per-Crate and Aggregate Production Code Coverage ({n_files} Production Modules)")
    ax.legend(loc="lower right", frameon=True)

    for rect, (cov_n, tot_n), pct_v in zip(b1, lc_pairs, line_pcts):
        ax.text(
            rect.get_x() + rect.get_width() / 2,
            rect.get_height() + 0.08,
            f"{pct_v:.2f}% ({cov_n}/{tot_n})",
            ha="center",
            va="bottom",
            fontsize=6.5,
            rotation=90,
            color=OKABE_BLUE,
            fontweight="bold",
        )
    for rect, (cov_n, tot_n), pct_v in zip(b2, fc_pairs, func_pcts):
        ax.text(
            rect.get_x() + rect.get_width() / 2,
            rect.get_height() + 0.08,
            f"{pct_v:.1f}% ({cov_n}/{tot_n})",
            ha="center",
            va="bottom",
            fontsize=6.5,
            rotation=90,
            color=OKABE_GREEN,
            fontweight="bold",
        )

    save_both(fig, "fig1_coverage_by_crate")


def plot_fig2_kani_solvers() -> None:
    kani = json.loads((DATA_DIR / "kani_results.json").read_text(encoding="utf-8"))
    bench = json.loads((DATA_DIR / "kani_solver_bench.json").read_text(encoding="utf-8"))
    cbmc_ver = next(
        (ln.strip() for ln in kani["kani_version"].splitlines() if "CBMC" in ln),
        "CBMC",
    )
    timeout_s = float(bench["timeout_s"])
    solvers = bench["solvers"]
    harnesses = []
    for r in bench["results"]:
        if r["harness"] not in harnesses:
            harnesses.append(r["harness"])

    short_names = {
        "kani_seq_num_and_bitmap_exact": "SeqNumSet\nBitmap",
        "kani_cdr_roundtrip_arbitrary_values": "CDR Scalar\nRoundtrip",
        "kani_qos_rxo_all_8_policies_and_reflexive": "QoS RxO\n(8 Policies)",
        "kani_tsn_vlan_ethernet_frer_and_priority": "TSN FRER +\nVLAN Tag",
    }
    colors = {
        "cadical": OKABE_BLUE,
        "kissat": OKABE_ORANGE,
        "minisat": OKABE_GREEN,
        "z3": OKABE_VERMILION,
    }
    lookup = {(r["harness"], r["solver"]): r for r in bench["results"]}

    x = np.arange(len(harnesses))
    w = 0.19
    fig, ax = plt.subplots(figsize=(7.2, 3.6))

    all_vals: list[float] = []
    for i, solver in enumerate(solvers):
        vals = [
            float(lookup[(h, solver)]["verification_time_s"])
            if lookup[(h, solver)]["verification_time_s"] is not None
            else timeout_s
            for h in harnesses
        ]
        all_vals.extend(vals)
        statuses = [lookup[(h, solver)]["status"] for h in harnesses]
        offset = (i - 1.5) * w
        bars = ax.bar(
            x + offset,
            vals,
            w,
            label=f"--solver {solver}",
            color=colors[solver],
            zorder=3,
        )
        for bar, st, v in zip(bars, statuses, vals):
            if st != "SUCCESSFUL":
                bar.set_hatch("///")
                bar.set_edgecolor("#111111")
                label_txt = "TIMEOUT" if st == "TIMEOUT" else f"{v:.2f}s\nFAIL*"
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    v + 0.35,
                    label_txt,
                    ha="center",
                    va="bottom",
                    fontsize=6.5,
                    color=OKABE_VERMILION,
                    fontweight="bold",
                )
            else:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    v + 0.25,
                    f"{v:.2f}s",
                    ha="center",
                    va="bottom",
                    fontsize=6.3,
                    rotation=90,
                )

    max_v = max(all_vals) if all_vals else 20.0
    ax.set_ylim(0, max_v + 5.8)
    ax.set_xticks(x)
    ax.set_xticklabels([short_names.get(h, h) for h in harnesses])
    ax.set_ylabel("Solver Verification Time (s)")
    ax.set_title(f"AWS Kani ({cbmc_ver}) Backend Comparison Across 4 Primitives Harnesses", pad=22)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.005), ncol=4, frameon=True)
    ax.text(
        0.02,
        0.95,
        "*TOOL-007: CBMC --solver z3 emits spurious SMT2 64-bit shift failure on TSN FRER;\nCaDiCaL, Kissat, MiniSat, and Verus all prove safe.",
        transform=ax.transAxes,
        ha="left",
        va="top",
        fontsize=6.8,
        bbox={"boxstyle": "round,pad=0.3", "facecolor": "#FFF7EC", "edgecolor": OKABE_VERMILION},
    )

    save_both(fig, "fig2_kani_solver_bench")


def plot_fig3_microbenchmarks() -> None:
    bench = json.loads((DATA_DIR / "bench_results.json").read_text(encoding="utf-8"))
    micros = [b for b in bench["benchmarks"] if b["category"] == "micro"]
    micros.sort(key=lambda b: b["p50_ns"])

    labels_map = {
        "tsn_frer_accept_window": "TSN FRER accept()",
        "monitoring_stat_i32_record": "Monitoring stat record()",
        "tsn_cbs_step_nanobits": "TSN CBS step()",
        "seq_num_set_insert_contains": "SeqNumSet insert+contains",
        "qos_check_rxo_8_policies": "QoS RxO check (8 policies)",
        "cdr_roundtrip_64b": "CDR roundtrip (64 B)",
        "cdr_roundtrip_1kb": "CDR roundtrip (1 KiB)",
        "rpc_md5_hash_and_header": "RPC MD5 hash + header",
        "sql_filter_parse_and_eval": "SQL Filter parse + eval",
    }

    y = np.arange(len(micros))
    p50 = np.array([b["p50_ns"] for b in micros])
    p95 = np.array([b["p95_ns"] for b in micros])
    p99 = np.array([b["p99_ns"] for b in micros])

    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    ax.barh(y, p50, height=0.55, color=OKABE_BLUE, label="p50 Latency (ns)", zorder=3)
    ax.scatter(p95, y, color=OKABE_ORANGE, marker="o", s=34, zorder=4, label="p95 Latency (ns)")
    ax.scatter(p99, y, color=OKABE_VERMILION, marker="D", s=28, zorder=5, label="p99 Latency (ns)")
    for yi, lo, hi in zip(y, p50, p99):
        ax.plot([lo, hi], [yi, yi], color=OKABE_SLATE, linewidth=1.0, zorder=2)
    for yi, v50, v99 in zip(y, p50, p99):
        anchor = max(v50, v99)
        ax.text(
            anchor * 1.12,
            yi,
            f"p50={v50:.2f} ns  (p99={v99:.2f} ns)",
            va="center",
            ha="left",
            fontsize=7.0,
        )

    ax.set_xscale("log")
    ax.set_xlim(2.0, float(np.max(p99)) * 12.0)
    ax.set_yticks(y)
    ax.set_yticklabels([labels_map.get(b["name"], b["name"]) for b in micros])
    ax.set_xlabel("Per-Operation Latency (ns, log scale)")
    ax.set_title("Release Microbenchmark Latency Distribution (LCG PRNG + black_box)")
    ax.legend(loc="lower right", frameon=True)

    save_both(fig, "fig3_microbenchmarks")


def plot_fig4_macro_and_memory() -> None:
    bench = json.loads((DATA_DIR / "bench_results.json").read_text(encoding="utf-8"))
    macros = [b for b in bench["benchmarks"] if b["category"] == "macro"]
    macros.sort(key=lambda b: b["p50_ns"])

    m_labels = {
        "inproc_reliable_pubsub_64b": "InProc 64 B (1-way)",
        "inproc_reliable_pubsub_1kb": "InProc 1 KiB (1-way)",
        "rpc_robot_and_monitoring_cycle": "RPC+Mon Cycle (2-way)",
        "inproc_reliable_pubsub_16kb": "InProc 16 KiB (1-way)",
        "udp_loopback_reliable_pubsub_64b": "UDP Loop 64 B (1-way)",
    }

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.4, 3.4))

    # Panel A: Macrobenchmark latency (p50 / p95 in us)
    y = np.arange(len(macros))
    p50_us = np.array([b["p50_ns"] / 1000.0 for b in macros])
    p95_us = np.array([b["p95_ns"] / 1000.0 for b in macros])
    ax1.barh(y, p50_us, height=0.52, color=OKABE_GREEN, label="p50 (µs)", zorder=3)
    ax1.scatter(p95_us, y, color=OKABE_VERMILION, marker="o", s=30, zorder=4, label="p95 (µs)")
    for yi, lo, hi in zip(y, p50_us, p95_us):
        ax1.plot([lo, hi], [yi, yi], color=OKABE_SLATE, linewidth=1.0, zorder=2)
        ax1.text(hi * 1.12, yi, f"{lo:.2f} µs", va="center", ha="left", fontsize=7.0)
    ax1.set_xscale("log")
    ax1.set_xlim(0.8, float(np.max(p95_us)) * 4.8)
    ax1.set_yticks(y)
    ax1.set_yticklabels([m_labels.get(b["name"], b["name"]) for b in macros])
    ax1.set_xlabel("Delivery / Cycle Latency (µs, log)")
    ax1.set_title("(a) Macro Delivery & Cycle Latency (batch=1)")
    ax1.legend(loc="lower right", frameon=True)

    # Panel B: Cold-heap VmRSS and VmData scaling
    base = bench["memory_baseline_kib"]
    scaling = bench["memory_scaling"]
    xs = [0] + [s["participant_pairs"] for s in scaling]
    rss_mib = [base["vm_rss_kib"] / 1024.0] + [s["vm_rss_kib"] / 1024.0 for s in scaling]
    data_mib = [base["vm_data_kib"] / 1024.0] + [s["vm_data_kib"] / 1024.0 for s in scaling]
    xp = np.arange(len(xs))

    ax2.plot(xp, rss_mib, marker="s", linewidth=1.8, color=OKABE_BLUE, label="VmRSS (MiB)", zorder=4)
    ax2.plot(xp, data_mib, marker="o", linewidth=1.8, color=OKABE_ORANGE, label="VmData (MiB)", zorder=4)
    ax2.set_xticks(xp)
    ax2.set_xticklabels([str(v) for v in xs])
    ax2.set_ylim(-0.4, max(rss_mib) * 1.25)
    ax2.set_xlabel("Live Matched Pairs (Pre-Bench Heap)")
    ax2.set_ylabel("Process Memory (MiB)")
    ax2.set_title("(b) Cold-Heap Memory Scaling")
    ax2.legend(loc="upper left", frameon=True)

    for xi, r_v, d_v in zip(xp, rss_mib, data_mib):
        ax2.annotate(
            f"{r_v:.2f}",
            (xi, r_v),
            xytext=(0, 6),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=6.8,
            color=OKABE_BLUE,
        )
        y_off = 6 if xi == len(xp) - 1 else -9
        va_val = "bottom" if xi == len(xp) - 1 else "top"
        ax2.annotate(
            f"{d_v:.2f}",
            (xi, d_v),
            xytext=(0, y_off),
            textcoords="offset points",
            ha="center",
            va=va_val,
            fontsize=6.8,
            color="#B26B00",
        )

    last = scaling[-1]
    ax2.text(
        0.04,
        0.34,
        f"100 pairs delta: +{last['delta_rss_kib']} KiB\n({last['per_pair_rss_kib']:.2f} KiB/pair)",
        transform=ax2.transAxes,
        ha="left",
        va="bottom",
        fontsize=6.8,
        bbox={"boxstyle": "round,pad=0.25", "facecolor": "#F4F8FB", "edgecolor": OKABE_BLUE},
    )

    fig.tight_layout(w_pad=1.6)
    save_both(fig, "fig4_macro_and_memory")


def main() -> int:
    configure_style()
    plot_fig1_coverage()
    plot_fig2_kani_solvers()
    plot_fig3_microbenchmarks()
    plot_fig4_macro_and_memory()
    print(f"Generated 4 PDF+SVG figure pairs in {FIG_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())