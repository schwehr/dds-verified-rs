#!/usr/bin/env python3
# Copyright 2026 Kurt Schwehr & Contributors
# SPDX-License-Identifier: Apache-2.0
"""Deterministic source mutation runner across all 5 production crates."""

from __future__ import annotations

import json
import pathlib
import signal
import subprocess
import sys
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class Mutant:
    mutant_id: str
    crate: str
    rel_path: str
    target: str
    replacement: str
    description: str


MUTANTS: list[Mutant] = [
    # --- dds-primitives (10) ---
    Mutant(
        "MUT-001", "dds-primitives", "crates/dds-primitives/src/cdr.rs",
        "pub const fn align_up(offset: usize, align: usize) -> DdsResult<usize> {\n    if !(align == 1 || align == 2 || align == 4 || align == 8) {",
        "pub const fn align_up(offset: usize, align: usize) -> DdsResult<usize> {\n    if !(align == 1 || align == 2 || align == 4) {",
        "Reject 8-byte alignment in cdr::align_up",
    ),
    Mutant(
        "MUT-002", "dds-primitives", "crates/dds-primitives/src/cdr.rs",
        "        matches!(self, Self::CdrLe | Self::PlCdrLe)",
        "        matches!(self, Self::CdrBe | Self::PlCdrLe)",
        "Invert is_little_endian encoding check",
    ),
    Mutant(
        "MUT-003", "dds-primitives", "crates/dds-primitives/src/time.rs",
        "    /// Constructs a normalized non-negative [`Duration`].\n    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>\n        ensures\n            match ret {\n                Ok(d) => d.spec_is_finite_valid()\n                    && d.sec == sec && d.nanosec == nanosec\n                    && sec >= 0i32 && nanosec < 1_000_000_000u32,\n                Err(rc) => rc == ReturnCode::BadParameter\n                    && (sec < 0i32 || nanosec >= 1_000_000_000u32),\n            }\n    ))]\n    pub const fn new(sec: i32, nanosec: u32) -> DdsResult<Self> {\n        if sec < 0 || nanosec >= 1_000_000_000 {",
        "    /// Constructs a normalized non-negative [`Duration`].\n    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>\n        ensures\n            match ret {\n                Ok(d) => d.spec_is_finite_valid()\n                    && d.sec == sec && d.nanosec == nanosec\n                    && sec >= 0i32 && nanosec < 1_000_000_000u32,\n                Err(rc) => rc == ReturnCode::BadParameter\n                    && (sec < 0i32 || nanosec >= 1_000_000_000u32),\n            }\n    ))]\n    pub const fn new(sec: i32, nanosec: u32) -> DdsResult<Self> {\n        if sec < 0 || nanosec > 1_000_000_000 {",
        "Off-by-one boundary on Duration::new nanosec == 1e9",
    ),
    Mutant(
        "MUT-004", "dds-primitives", "crates/dds-primitives/src/time.rs",
        "        if secs > i32::MAX as u64 {",
        "        if secs >= i32::MAX as u64 {",
        "Off-by-one boundary in Duration::from_millis",
    ),
    Mutant(
        "MUT-005", "dds-primitives", "crates/dds-primitives/src/seq_num.rs",
        "        self.high > 0 || (self.high == 0 && self.low > 0)",
        "        self.high > 0 || (self.high == 0 && self.low >= 0)",
        "Treat SequenceNumber::ZERO as positive",
    ),
    Mutant(
        "MUT-006", "dds-primitives", "crates/dds-primitives/src/seq_num.rs",
        "        if !base.is_positive() || num_bits > 256 {",
        "        if !base.is_positive() || num_bits > 255 {",
        "Off-by-one cap on SequenceNumberSet num_bits == 256",
    ),
    Mutant(
        "MUT-007", "dds-primitives", "crates/dds-primitives/src/qos.rs",
        "    let b_dur = (offered.durability.kind as u8) < (requested.durability.kind as u8);",
        "    let b_dur = (offered.durability.kind as u8) <= (requested.durability.kind as u8);",
        "Reject equal Durability QoS in RxO check",
    ),
    Mutant(
        "MUT-008", "dds-primitives", "crates/dds-primitives/src/qos.rs",
        "    let b_own = (offered.ownership.kind as u8) != (requested.ownership.kind as u8);",
        "    let b_own = (offered.ownership.kind as u8) < (requested.ownership.kind as u8);",
        "Asymmetric Ownership QoS check in RxO",
    ),
    Mutant(
        "MUT-009", "dds-primitives", "crates/dds-primitives/src/qos.rs",
        "    let b_rel = (offered.reliability.kind as u8) < (requested.reliability.kind as u8);",
        "    let b_rel = false;",
        "Bypass Reliability RxO check",
    ),
    Mutant(
        "MUT-010", "dds-primitives", "crates/dds-primitives/src/tsn.rs",
        "            if shift >= self.history_len as u32 {\n                // IEEE 802.1CB §7.4.3.4.3: discard rogue packet without altering state",
        "            if shift > self.history_len as u32 {\n                // IEEE 802.1CB §7.4.3.4.3: discard rogue packet without altering state",
        "Off-by-one FRER rogue threshold check",
    ),
    # --- dds-core (10) ---
    Mutant(
        "MUT-011", "dds-core", "crates/dds-core/src/rtps.rs",
        "        let gs = gap.gap_start.to_i64();\n        let base = gap.gap_list.base().to_i64();\n        if gs < base {",
        "        let gs = gap.gap_start.to_i64();\n        let base = gap.gap_list.base().to_i64();\n        if gs > base {",
        "Invert RTPS 8.3.8.4 GAP [gap_start, base-1] condition",
    ),
    Mutant(
        "MUT-012", "dds-core", "crates/dds-core/src/rtps.rs",
        "        if ack.count <= proxy.last_acknack_count {\n            return Ok(Vec::new());",
        "        if ack.count < proxy.last_acknack_count {\n            return Ok(Vec::new());",
        "Accept duplicate AckNack count on writer",
    ),
    Mutant(
        "MUT-013", "dds-core", "crates/dds-core/src/rtps.rs",
        "        if nf.writer_sn.to_i64() <= 0 {",
        "        if nf.writer_sn.to_i64() < 0 {",
        "Accept writer_sn == 0 in NackFragSubmessage decode",
    ),
    Mutant(
        "MUT-014", "dds-core", "crates/dds-core/src/rtps.rs",
        "        if hf.writer_sn.to_i64() <= 0 || hf.last_fragment_num < 1 {",
        "        if hf.writer_sn.to_i64() <= 0 || hf.last_fragment_num == 0 && false {",
        "Allow last_fragment_num == 0 in HeartbeatFrag",
    ),
    Mutant(
        "MUT-015", "dds-core", "crates/dds-core/src/filter.rs",
        "        if ident.split('.').any(|seg| {",
        "        if false && ident.split('.').any(|seg| {",
        "Skip dotted identifier segment validation in SQL lexer",
    ),
    Mutant(
        "MUT-016", "dds-core", "crates/dds-core/src/filter.rs",
        "                        if order_by.len() >= MAX_ORDER_BY_FIELDS {",
        "                        if order_by.len() > MAX_ORDER_BY_FIELDS {",
        "Off-by-one cap on ORDER BY field list",
    ),
    Mutant(
        "MUT-017", "dds-core", "crates/dds-core/src/tsn_runtime.rs",
        "        if self.num_seamless_trees == Some(0) {",
        "        if false && self.num_seamless_trees == Some(0) {",
        "Permit zero FRER seamless trees in strict TSN validation",
    ),
    Mutant(
        "MUT-018", "dds-core", "crates/dds-core/src/tsn_runtime.rs",
        "        if schedule.is_empty() {\n            return Err(ReturnCode::BadParameter);\n        }\n        let mut total = 0u64;",
        "        if schedule.is_empty() {\n            return Err(ReturnCode::BadParameter);\n        }\n        let mut total = 1u64;",
        "Corrupt TAS cycle_time_ns accumulator init",
    ),
    Mutant(
        "MUT-019", "dds-core", "crates/dds-core/src/dcps.rs",
        "        if self.domain_id != peer.domain_id {",
        "        if false && self.domain_id != peer.domain_id {",
        "Bypass domain isolation during participant discovery",
    ),
    Mutant(
        "MUT-020", "dds-core", "crates/dds-core/src/transport.rs",
        "            if q.len() >= MAX_BUS_QUEUE_PER_ENDPOINT {",
        "            if q.len() > MAX_BUS_QUEUE_PER_ENDPOINT {",
        "Off-by-one on InProcessBus queue capacity limit",
    ),
    # --- dds-rpc (4) ---
    Mutant(
        "MUT-021", "dds-rpc", "crates/dds-rpc/src/robot.rs",
        "            Self::SetSpeed(speed) => {\n                if !speed.is_finite() {",
        "            Self::SetSpeed(speed) => {\n                if false && !speed.is_finite() {",
        "Allow NaN/Inf on RobotCall::SetSpeed wire encode",
    ),
    Mutant(
        "MUT-022", "dds-rpc", "crates/dds-rpc/src/robot.rs",
        "        if !max_speed.is_finite() || max_speed < 0.0 {\n            return Err(ReturnCode::BadParameter);\n        }\n        Ok(Self {\n            max_speed,",
        "        if !max_speed.is_finite() || max_speed <= 0.0 {\n            return Err(ReturnCode::BadParameter);\n        }\n        Ok(Self {\n            max_speed,",
        "Reject zero max_speed in RobotControlServer::try_new",
    ),
    Mutant(
        "MUT-023", "dds-rpc", "crates/dds-rpc/src/protocol.rs",
        "        if body.len() > MAX_RPC_PAYLOAD_LEN {",
        "        if body.len() >= MAX_RPC_PAYLOAD_LEN {",
        "Off-by-one on MAX_RPC_PAYLOAD_LEN",
    ),
    Mutant(
        "MUT-024", "dds-rpc", "crates/dds-rpc/src/robot.rs",
        "                        if disc == RemoteExceptionCode::Ok.to_i32() || disc == TOO_FAST_EX_HASH {",
        "                        if disc == RemoteExceptionCode::Ok.to_i32() {",
        "Allow TOO_FAST_EX_HASH inside UnknownException branch",
    ),
    # --- dds-monitoring (4) ---
    Mutant(
        "MUT-025", "dds-monitoring", "crates/dds-monitoring/src/stats.rs",
        "        if self.mean > 100 || self.min > 100 || self.max > 100 {",
        "        if self.mean > 100 || self.min > 100 || self.max >= 100 {",
        "Reject valid 100% max in PercentStat::validate",
    ),
    Mutant(
        "MUT-026", "dds-monitoring", "crates/dds-monitoring/src/stats.rs",
        "        if self.count == u32::MAX {\n            return;\n        }\n        if self.count == 0 {",
        "        if self.count == u32::MAX - 1 {\n            return;\n        }\n        if self.count == 0 {",
        "Off-by-one freeze bound in Int32StatAccumulator::record",
    ),
    Mutant(
        "MUT-027", "dds-monitoring", "crates/dds-monitoring/src/agent.rs",
        "        if severity > self.facility_level(facility) {",
        "        if severity >= self.facility_level(facility) {",
        "Drop equal-verbosity log messages in MonitoringAgent",
    ),
    Mutant(
        "MUT-028", "dds-monitoring", "crates/dds-monitoring/src/agent.rs",
        "        if !self.resources.contains_key(&resource.guid) && self.resources.len() >= MAX_RESOURCES {",
        "        if !self.resources.contains_key(&resource.guid) && self.resources.len() > MAX_RESOURCES {",
        "Off-by-one bound on MonitoringAgent::register_resource",
    ),
    # --- dds-ffi (4) ---
    Mutant(
        "MUT-029", "dds-ffi", "crates/dds-ffi/src/handles.rs",
        "        if slot.gen_id != gen_id || slot.value.is_none() {",
        "        if slot.value.is_none() {",
        "Bypass ABA generation equality check in HandleTable::decode_idx",
    ),
    Mutant(
        "MUT-030", "dds-ffi", "crates/dds-ffi/src/handles.rs",
        "    if pad > 0 && (pad > 3 || !raw.len().is_multiple_of(4) || !raw[end..].iter().all(|&b| b == 0)) {",
        "    if pad > 0 && (pad > 3 || !raw.len().is_multiple_of(4)) {",
        "Ignore non-zero trailing RTPS padding bytes in extract_ffi_payload",
    ),
    Mutant(
        "MUT-031", "dds-ffi", "crates/dds-ffi/src/handles.rs",
        "        if h1 == h2 {",
        "        if false && h1 == h2 {",
        "Bypass identical-handle check in HandleTable::get_two_mut",
    ),
    Mutant(
        "MUT-032", "dds-ffi", "crates/dds-ffi/src/lib.rs",
        "    if ptr.is_null() || len > MAX_FFI_PAYLOAD_LEN || len > isize::MAX as usize {",
        "    if ptr.is_null() || len >= MAX_FFI_PAYLOAD_LEN || len > isize::MAX as usize {",
        "Off-by-one rejection of MAX_FFI_PAYLOAD_LEN in read_byte_slice",
    ),
]


def main() -> int:
    repo = pathlib.Path(__file__).resolve().parent.parent
    out_json = (
        pathlib.Path(sys.argv[1])
        if len(sys.argv) > 1
        else repo / "papers/dds_verification/data/mutation_results.json"
    )
    out_json.parent.mkdir(parents=True, exist_ok=True)

    # Pre-validate all targets exist uniquely before mutating anything.
    originals: dict[str, str] = {}
    for m in MUTANTS:
        fpath = repo / m.rel_path
        src = originals.setdefault(m.rel_path, fpath.read_text(encoding="utf-8"))
        cnt = src.count(m.target)
        if cnt != 1:
            print(f"ERROR: {m.mutant_id} target matched {cnt} times in {m.rel_path}", file=sys.stderr)
            return 2

    # Pre-verify clean baseline passes before mutating anything.
    base_proc = subprocess.run(
        ["cargo", "test", "--manifest-path", str(repo / "Cargo.toml"), "--workspace", "--lib", "--quiet"],
        cwd=repo,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if base_proc.returncode != 0:
        print("ERROR: Unmutated baseline tests failed:\n" + base_proc.stdout + base_proc.stderr, file=sys.stderr)
        return 2

    active_restore: tuple[pathlib.Path, str] | None = None

    def restore_active(signum: int | None = None, _frame: object = None) -> None:
        if active_restore is not None:
            p, orig = active_restore
            p.write_text(orig, encoding="utf-8")
        if signum is not None:
            raise SystemExit(128 + signum)

    signal.signal(signal.SIGINT, restore_active)
    signal.signal(signal.SIGTERM, restore_active)

    results = []
    killed = 0
    survived = 0
    errored = 0
    t_all = time.monotonic()

    try:
        for idx, m in enumerate(MUTANTS, 1):
            fpath = repo / m.rel_path
            orig = originals[m.rel_path]
            mutated = orig.replace(m.target, m.replacement, 1)
            active_restore = (fpath, orig)
            fpath.write_text(mutated, encoding="utf-8")
            t0 = time.monotonic()
            evidence = ""
            try:
                proc = subprocess.run(
                    ["cargo", "test", "--manifest-path", str(repo / "Cargo.toml"), "-p", m.crate, "--lib"],
                    cwd=repo,
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
                rc = proc.returncode
                out = proc.stdout + "\n" + proc.stderr
                if rc == 0:
                    status = "SURVIVED"
                    survived += 1
                elif "error: could not compile" in out or "error[E" in out:
                    status = "COMPILE_ERROR"
                    errored += 1
                    print(out[-500:], file=sys.stderr)
                elif "test result: FAILED" in out or "panicked at" in out:
                    status = "KILLED"
                    killed += 1
                    for ln in out.splitlines():
                        if ln.startswith("---- ") or "panicked at" in ln:
                            evidence = ln.strip()
                            break
                else:
                    status = "COMPILE_ERROR"
                    errored += 1
                    print(out[-500:], file=sys.stderr)
            except subprocess.TimeoutExpired:
                status = "KILLED_TIMEOUT"
                killed += 1
                evidence = "timeout >90s"
            finally:
                fpath.write_text(orig, encoding="utf-8")
                active_restore = None
            dt = round(time.monotonic() - t0, 2)
            print(f"[{idx:02d}/{len(MUTANTS)}] {m.mutant_id} ({m.crate}): {status} ({dt}s) - {m.description}", flush=True)
            results.append({
                "id": m.mutant_id,
                "crate": m.crate,
                "file": m.rel_path,
                "description": m.description,
                "status": status,
                "evidence": evidence,
                "wall_s": dt,
            })
    finally:
        restore_active()

    total_wall = round(time.monotonic() - t_all, 2)
    tested = killed + survived
    kill_pct = round(100.0 * killed / tested, 2) if tested else 0.0
    report = {
        "total_mutants": len(MUTANTS),
        "killed": killed,
        "survived": survived,
        "compile_errors": errored,
        "kill_score_pct": kill_pct,
        "total_wall_s": total_wall,
        "results": results,
    }
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Mutation summary: {killed}/{tested} killed ({kill_pct}%), {survived} survived, {errored} compile_errors ({total_wall}s)")
    return 0 if (survived == 0 and errored == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
