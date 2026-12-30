// Copyright 2026 Kurt Schwehr & Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Pure-Rust, zero-external-dependency release microbenchmarks, end-to-end
//! macrobenchmarks, and cumulative cold-heap memory footprint profiler.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dds_core::{
    CreditBasedShaper, DataReader, DataWriter, DomainParticipant, DomainParticipantFactory,
    FieldMap, FilterExpression, HistoryCache, InProcessBus, Publisher, SqlValue, Subscriber,
};
use dds_monitoring::{
    Int32StatAccumulator, LoggingFacilityLevel, LoggingLevel, MonitoringAgent, MonitoringCollector,
    SYSLOG_FACILITY_USER,
};
use dds_primitives::{
    DomainId, EncapsulationKind, FrerRecoveryWindow, Guid, OfferedEndpointQos, ReliabilityKind,
    ReliabilityQos, RequestedEndpointQos, SequenceNumber, SequenceNumberSet, SliceReader,
    SliceWriter, Time, check_rxo_compatibility,
};
use dds_rpc::{
    RequestHeader, RobotCall, RobotControlClient, RobotControlServer, SampleIdentity, rpc_hash,
};
use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

struct BenchStat {
    name: &'static str,
    category: &'static str,
    payload_bytes: usize,
    samples: usize,
    batch: usize,
    p50_ns: f64,
    p95_ns: f64,
    p99_ns: f64,
    mean_ns: f64,
    ops_per_sec: f64,
}

struct ProcMem {
    vm_rss_kib: u64,
    vm_hwm_kib: u64,
    vm_data_kib: u64,
}

fn lcg_next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

fn read_proc_mem() -> Result<ProcMem, String> {
    let txt = fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("failed to read /proc/self/status: {e}"))?;
    let mut rss = None;
    let mut hwm = None;
    let mut data = None;
    let parse_kib = |rest: &str| -> Option<u64> {
        rest.split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
    };
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = parse_kib(rest);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = parse_kib(rest);
        } else if let Some(rest) = line.strip_prefix("VmData:") {
            data = parse_kib(rest);
        }
    }
    Ok(ProcMem {
        vm_rss_kib: rss.ok_or_else(|| "missing VmRSS in /proc/self/status".to_owned())?,
        vm_hwm_kib: hwm.ok_or_else(|| "missing VmHWM in /proc/self/status".to_owned())?,
        vm_data_kib: data.ok_or_else(|| "missing VmData in /proc/self/status".to_owned())?,
    })
}

fn read_cpu_model() -> String {
    if let Ok(txt) = fs::read_to_string("/proc/cpuinfo") {
        for line in txt.lines() {
            if let Some(rest) = line.strip_prefix("model name")
                && let Some((_, val)) = rest.split_once(':')
            {
                return val.trim().replace('"', "'");
            }
        }
    }
    "unknown".to_owned()
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn run_bench<F>(
    name: &'static str,
    category: &'static str,
    payload_bytes: usize,
    warmup: usize,
    samples: usize,
    batch: usize,
    mut f: F,
) -> Result<BenchStat, String>
where
    F: FnMut() -> Result<(), String>,
{
    for _ in 0..warmup {
        f()?;
    }
    let mut per_op_ns = Vec::with_capacity(samples);
    let mut sum_ns = 0.0f64;
    for _ in 0..samples {
        let t0 = Instant::now();
        for _ in 0..batch {
            f()?;
        }
        let elapsed_ns = t0.elapsed().as_nanos() as f64 / (batch as f64);
        sum_ns += elapsed_ns;
        per_op_ns.push(elapsed_ns);
    }
    per_op_ns.sort_by(|a, b| a.total_cmp(b));
    let mean_ns = sum_ns / (samples as f64);
    let ops_per_sec = if mean_ns > 0.0 {
        1_000_000_000.0 / mean_ns
    } else {
        0.0
    };
    Ok(BenchStat {
        name,
        category,
        payload_bytes,
        samples,
        batch,
        p50_ns: percentile_sorted(&per_op_ns, 0.50),
        p95_ns: percentile_sorted(&per_op_ns, 0.95),
        p99_ns: percentile_sorted(&per_op_ns, 0.99),
        mean_ns,
        ops_per_sec,
    })
}

fn setup_inproc_pair(
    domain_raw: i32,
    port_base: u32,
) -> Result<
    (
        InProcessBus,
        DomainParticipant,
        DomainParticipant,
        dds_primitives::EntityId,
        dds_primitives::EntityId,
    ),
    String,
> {
    let bus = InProcessBus::new();
    let domain = DomainId::new(domain_raw).map_err(|e| format!("{e:?}"))?;
    let mut p1 = DomainParticipantFactory::create_inprocess_participant(domain, &bus, port_base);
    let mut p2 =
        DomainParticipantFactory::create_inprocess_participant(domain, &bus, port_base + 1);
    let t = p1
        .create_topic("BenchTopic", "BenchBytes")
        .map_err(|e| format!("{e:?}"))?;
    let w = p1
        .create_datawriter(
            &Publisher::default(),
            t.clone(),
            OfferedEndpointQos::default(),
            0,
            256,
        )
        .map_err(|e| format!("{e:?}"))?;
    let rqos = RequestedEndpointQos {
        reliability: ReliabilityQos {
            kind: ReliabilityKind::Reliable,
            max_blocking_time: dds_primitives::Duration::from_millis(100)
                .map_err(|e| format!("{e:?}"))?,
        },
        ..Default::default()
    };
    let r = p2
        .create_datareader(&Subscriber::default(), t, rqos)
        .map_err(|e| format!("{e:?}"))?;
    p1.discover_participant(&mut p2);
    Ok((bus, p1, p2, w, r))
}

fn run_all_benches() -> Result<String, String> {
    // 1. Measure cold-heap cumulative memory scaling FIRST before warmup allocations inflate VmHWM/free-lists.
    let size_rows: [(&str, usize); 9] = [
        (
            "SequenceNumberSet",
            core::mem::size_of::<SequenceNumberSet>(),
        ),
        (
            "OfferedEndpointQos",
            core::mem::size_of::<OfferedEndpointQos>(),
        ),
        (
            "RequestedEndpointQos",
            core::mem::size_of::<RequestedEndpointQos>(),
        ),
        (
            "FrerRecoveryWindow",
            core::mem::size_of::<FrerRecoveryWindow>(),
        ),
        (
            "CreditBasedShaper",
            core::mem::size_of::<CreditBasedShaper>(),
        ),
        ("HistoryCache", core::mem::size_of::<HistoryCache>()),
        ("DataWriter", core::mem::size_of::<DataWriter>()),
        ("DataReader", core::mem::size_of::<DataReader>()),
        (
            "Int32StatAccumulator",
            core::mem::size_of::<Int32StatAccumulator>(),
        ),
    ];

    let mem_base = read_proc_mem()?;
    let mut mem_scaling: Vec<(usize, u64, i64, u64)> = Vec::new();
    {
        let bus = InProcessBus::new();
        let d = DomainId::new(3).map_err(|e| format!("{e:?}"))?;
        let mut live_pairs: Vec<(DomainParticipant, DomainParticipant)> = Vec::with_capacity(100);
        let active_ts = Time::new(1, 0).map_err(|e| format!("{e:?}"))?;
        let rel_rqos = RequestedEndpointQos {
            reliability: ReliabilityQos {
                kind: ReliabilityKind::Reliable,
                max_blocking_time: dds_primitives::Duration::from_millis(100)
                    .map_err(|e| format!("{e:?}"))?,
            },
            ..Default::default()
        };
        for &target_pairs in &[1usize, 10, 100] {
            while live_pairs.len() < target_pairs {
                let idx = live_pairs.len();
                let mut p1 = DomainParticipantFactory::create_inprocess_participant(
                    d,
                    &bus,
                    8000 + (idx as u32) * 2,
                );
                let mut p2 = DomainParticipantFactory::create_inprocess_participant(
                    d,
                    &bus,
                    8001 + (idx as u32) * 2,
                );
                let t = p1
                    .create_topic("Scale", "Bytes")
                    .map_err(|e| format!("{e:?}"))?;
                let w = p1
                    .create_datawriter(
                        &Publisher::default(),
                        t.clone(),
                        OfferedEndpointQos::default(),
                        0,
                        32,
                    )
                    .map_err(|e| format!("{e:?}"))?;
                let r = p2
                    .create_datareader(&Subscriber::default(), t, rel_rqos)
                    .map_err(|e| format!("{e:?}"))?;
                p1.discover_participant(&mut p2);
                // Exercise one sample roundtrip so endpoint caches allocate steady-state state.
                p1.writers
                    .get_mut(&w)
                    .ok_or_else(|| "missing writer".to_owned())?
                    .write(vec![0x11; 64], active_ts)
                    .map_err(|e| format!("{e:?}"))?;
                let _ = p1.drive(active_ts).map_err(|e| format!("{e:?}"))?;
                let _ = p2.drive(active_ts).map_err(|e| format!("{e:?}"))?;
                let _ = p2
                    .readers
                    .get_mut(&r)
                    .ok_or_else(|| "missing reader".to_owned())?
                    .take_raw(1);
                live_pairs.push((p1, p2));
            }
            let m = read_proc_mem()?;
            let delta = m.vm_rss_kib as i64 - mem_base.vm_rss_kib as i64;
            mem_scaling.push((target_pairs, m.vm_rss_kib, delta, m.vm_data_kib));
        }
        let _ = black_box(live_pairs.len());
    }

    let mut stats: Vec<BenchStat> = Vec::new();
    let mut prng = 0x9E37_79B9_7F4A_7C15u64;

    // 2. Microbenchmarks (PRNG inputs + black_box inputs & outputs prevent LLVM DCE/constant-folding)
    let mut data64 = [0x5Au8; 64];
    let mut wire64 = [0u8; 96];
    stats.push(run_bench(
        "cdr_roundtrip_64b",
        "micro",
        64,
        500,
        200,
        200,
        || {
            let seq = (lcg_next(&mut prng) & 0xFFFF) as u32;
            data64[0] = (seq & 0xFF) as u8;
            let p_in = black_box(&data64);
            let s_in = black_box(seq);
            let mut w = SliceWriter::new(&mut wire64, true);
            w.write_encapsulation(EncapsulationKind::CdrLe)
                .map_err(|e| format!("{e:?}"))?;
            w.write_u32(s_in).map_err(|e| format!("{e:?}"))?;
            w.write_i64(i64::from(s_in)).map_err(|e| format!("{e:?}"))?;
            w.write_bytes(p_in).map_err(|e| format!("{e:?}"))?;
            let end = w.position();
            let mut r = SliceReader::new(black_box(&wire64[..end]), true);
            let enc = r.read_encapsulation().map_err(|e| format!("{e:?}"))?;
            let ds = r.read_u32().map_err(|e| format!("{e:?}"))?;
            let di = r.read_i64().map_err(|e| format!("{e:?}"))?;
            let out = r.read_bytes(64).map_err(|e| format!("{e:?}"))?;
            let _ = black_box((enc, ds, di, out[0]));
            Ok(())
        },
    )?);

    let mut data1k = vec![0x3Cu8; 1024];
    let mut wire1k = vec![0u8; 1100];
    stats.push(run_bench(
        "cdr_roundtrip_1kb",
        "micro",
        1024,
        300,
        200,
        100,
        || {
            let seq = (lcg_next(&mut prng) & 0xFFFF) as u32;
            data1k[0] = (seq & 0xFF) as u8;
            let p_in = black_box(data1k.as_slice());
            let mut w = SliceWriter::new(&mut wire1k, true);
            w.write_encapsulation(EncapsulationKind::CdrLe)
                .map_err(|e| format!("{e:?}"))?;
            w.write_u32(black_box(seq)).map_err(|e| format!("{e:?}"))?;
            w.write_bytes(p_in).map_err(|e| format!("{e:?}"))?;
            let end = w.position();
            let mut r = SliceReader::new(black_box(&wire1k[..end]), true);
            let enc = r.read_encapsulation().map_err(|e| format!("{e:?}"))?;
            let ds = r.read_u32().map_err(|e| format!("{e:?}"))?;
            let out = r.read_bytes(1024).map_err(|e| format!("{e:?}"))?;
            let _ = black_box((enc, ds, out[0], out[1023]));
            Ok(())
        },
    )?);

    stats.push(run_bench(
        "seq_num_set_insert_contains",
        "micro",
        32,
        500,
        200,
        200,
        || {
            let rnd = lcg_next(&mut prng);
            let base_v = ((rnd & 0xFFF) as i64) + 1;
            let mut s = SequenceNumberSet::new(black_box(SequenceNumber::from_i64(base_v)));
            let offsets = [
                0i64,
                ((rnd >> 8) & 31) as i64,
                32 + (((rnd >> 16) & 63) as i64),
                128 + (((rnd >> 24) & 63) as i64),
                200 + (((rnd >> 32) & 31) as i64),
            ];
            for off in offsets {
                s.insert(SequenceNumber::from_i64(base_v + off))
                    .map_err(|e| format!("{e:?}"))?;
            }
            let probe = base_v + 32 + (((rnd >> 16) & 63) as i64);
            let hit = s.contains(SequenceNumber::from_i64(probe));
            let _ = black_box((hit, s.num_bits(), s.bitmap()[0]));
            Ok(())
        },
    )?);

    let o_def = OfferedEndpointQos::default();
    let r_ok = RequestedEndpointQos::default();
    let mut r_bad = RequestedEndpointQos::default();
    r_bad.reliability.kind = ReliabilityKind::Reliable;
    r_bad.ownership.kind = dds_primitives::OwnershipKind::Exclusive;
    stats.push(run_bench(
        "qos_check_rxo_8_policies",
        "micro",
        0,
        500,
        200,
        500,
        || {
            let flip = (lcg_next(&mut prng) & 1) == 0;
            let rq = if flip { &r_ok } else { &r_bad };
            let res = check_rxo_compatibility(black_box(&o_def), black_box(rq));
            let _ = black_box((res.compatible, res.incompatible_policy_mask));
            Ok(())
        },
    )?);

    let mut frer = FrerRecoveryWindow::new(16).map_err(|e| format!("{e:?}"))?;
    let mut fseq = 100u16;
    stats.push(run_bench(
        "tsn_frer_accept_window",
        "micro",
        2,
        500,
        200,
        500,
        || {
            let kind = lcg_next(&mut prng) & 7;
            let seq = match kind {
                0 => fseq,                  // duplicate
                1 => fseq.wrapping_sub(1),  // out-of-order
                2 => fseq.wrapping_add(40), // rogue
                _ => {
                    fseq = fseq.wrapping_add(1);
                    fseq
                }
            };
            let ok = frer.accept(black_box(seq));
            let _ = black_box((ok, frer.passed_frames(), frer.rogue_packets()));
            Ok(())
        },
    )?);

    let mut cbs = CreditBasedShaper::new(100_000_000, 1_000_000_000, 1_000_000_000, -1_000_000_000)
        .map_err(|e| format!("{e:?}"))?;
    stats.push(run_bench(
        "tsn_cbs_step_nanobits",
        "micro",
        0,
        500,
        200,
        500,
        || {
            let r = lcg_next(&mut prng);
            let tx = (r & 1) != 0;
            let dt = 500 + (r & 0x3FF); // 500..1523 ns: stays strictly within (-lo, +hi)
            cbs.step(black_box(tx), true, black_box(dt));
            let _ = black_box(cbs.credit);
            Ok(())
        },
    )?);

    let mut fields = FieldMap::new();
    fields.insert("code", SqlValue::Str("R2D2".into()));
    stats.push(run_bench(
        "sql_filter_parse_and_eval",
        "micro",
        27,
        200,
        150,
        20,
        || {
            let v = if (lcg_next(&mut prng) & 1) == 0 {
                25
            } else {
                5
            };
            fields.insert("temp", SqlValue::Int(black_box(v)));
            let f = FilterExpression::parse(black_box("temp > 10 AND code LIKE 'R%'"))
                .map_err(|e| format!("{e:?}"))?;
            let ok = f
                .eval(black_box(&fields), &[])
                .map_err(|e| format!("{e:?}"))?;
            let _ = black_box(ok);
            Ok(())
        },
    )?);

    let mut rpc_buf = [0u8; 64];
    stats.push(run_bench(
        "rpc_md5_hash_and_header",
        "micro",
        32,
        300,
        200,
        50,
        || {
            let seq = (lcg_next(&mut prng) & 0xFFFF) as i64 + 1;
            let hdr = RequestHeader {
                request_id: SampleIdentity {
                    writer_guid: Guid::UNKNOWN,
                    sequence_number: SequenceNumber::from_i64(seq),
                },
                instance_name: "robot0".into(),
            };
            let h = rpc_hash(black_box("robot::RobotControl::set_speed"));
            let mut w = SliceWriter::new(&mut rpc_buf, true);
            w.write_encapsulation(EncapsulationKind::CdrLe)
                .map_err(|e| format!("{e:?}"))?;
            hdr.encode(&mut w).map_err(|e| format!("{e:?}"))?;
            let end = w.position();
            let mut r = SliceReader::new(black_box(&rpc_buf[..end]), true);
            let _ = r.read_encapsulation().map_err(|e| format!("{e:?}"))?;
            let dec = RequestHeader::decode(&mut r).map_err(|e| format!("{e:?}"))?;
            let _ = black_box((h, dec.request_id.sequence_number.to_i64()));
            Ok(())
        },
    )?);

    let mut acc = Int32StatAccumulator::new(250);
    stats.push(run_bench(
        "monitoring_stat_i32_record",
        "micro",
        4,
        500,
        200,
        500,
        || {
            let r = lcg_next(&mut prng);
            let s = ((r & 0xFF) as i32) - 128;
            acc.record(black_box(s));
            let snap = acc.snapshot();
            let _ = black_box((snap.count, snap.mean, snap.min, snap.max));
            Ok(())
        },
    )?);

    // 3. Macrobenchmarks (batch=1 for true per-operation p50/p95/p99 + strict delivery/content assertions)
    for &(label, plen) in &[
        ("inproc_reliable_pubsub_64b", 64usize),
        ("inproc_reliable_pubsub_1kb", 1024usize),
        ("inproc_reliable_pubsub_16kb", 16384usize),
    ] {
        let (_bus, mut p1, mut p2, w, r) = setup_inproc_pair(0, 7400)?;
        let mut payload = vec![0xABu8; plen];
        let mut seq_i = 0i32;
        stats.push(run_bench(label, "macro", plen, 50, 100, 1, || {
            seq_i += 1;
            let tag = (seq_i & 0xFF) as u8;
            payload[0] = tag;
            let ts = Time::new(seq_i, 0).map_err(|e| format!("{e:?}"))?;
            p1.writers
                .get_mut(&w)
                .ok_or_else(|| "missing writer".to_owned())?
                .write(payload.clone(), ts)
                .map_err(|e| format!("{e:?}"))?;
            let _ = p1.drive(ts).map_err(|e| format!("{e:?}"))?;
            let _ = p2.drive(ts).map_err(|e| format!("{e:?}"))?;
            let out = p2
                .readers
                .get_mut(&r)
                .ok_or_else(|| "missing reader".to_owned())?
                .take_raw(1);
            if out.len() != 1 || out[0].payload.len() != plen || out[0].payload[0] != tag {
                return Err(format!(
                    "{label}: delivery mismatch (got {} samples)",
                    out.len()
                ));
            }
            let _ = black_box(out[0].payload[plen - 1]);
            Ok(())
        })?);
    }

    // UDP loopback reliable pub/sub (64 B) with hard arrival assertion
    {
        let d1 = DomainId::new(1).map_err(|e| format!("{e:?}"))?;
        let mut u1 = DomainParticipantFactory::create_udp_participant(d1, [127, 0, 0, 1], 0)
            .map_err(|e| format!("{e:?}"))?;
        let mut u2 = DomainParticipantFactory::create_udp_participant(d1, [127, 0, 0, 1], 0)
            .map_err(|e| format!("{e:?}"))?;
        let t = u1
            .create_topic("UdpBench", "UdpBytes")
            .map_err(|e| format!("{e:?}"))?;
        let w = u1
            .create_datawriter(
                &Publisher::default(),
                t.clone(),
                OfferedEndpointQos::default(),
                0,
                256,
            )
            .map_err(|e| format!("{e:?}"))?;
        let rqos_rel = RequestedEndpointQos {
            reliability: ReliabilityQos {
                kind: ReliabilityKind::Reliable,
                max_blocking_time: dds_primitives::Duration::from_millis(100)
                    .map_err(|e| format!("{e:?}"))?,
            },
            ..Default::default()
        };
        let r = u2
            .create_datareader(&Subscriber::default(), t, rqos_rel)
            .map_err(|e| format!("{e:?}"))?;
        u1.discover_participant(&mut u2);
        let mut payload = vec![0x7Eu8; 64];
        let mut seq_i = 0i32;
        stats.push(run_bench(
            "udp_loopback_reliable_pubsub_64b",
            "macro",
            64,
            20,
            80,
            1,
            || {
                seq_i += 1;
                let tag = (seq_i & 0xFF) as u8;
                payload[0] = tag;
                let ts = Time::new(seq_i, 0).map_err(|e| format!("{e:?}"))?;
                u1.writers
                    .get_mut(&w)
                    .ok_or_else(|| "missing writer".to_owned())?
                    .write(payload.clone(), ts)
                    .map_err(|e| format!("{e:?}"))?;
                let _ = u1.drive(ts).map_err(|e| format!("{e:?}"))?;
                let mut got = None;
                for spin in 0..500 {
                    let _ = u2.drive(ts).map_err(|e| format!("{e:?}"))?;
                    let mut taken = u2
                        .readers
                        .get_mut(&r)
                        .ok_or_else(|| "missing reader".to_owned())?
                        .take_raw(1);
                    if let Some(s) = taken.pop() {
                        got = Some(s);
                        break;
                    }
                    if spin >= 4 {
                        std::thread::yield_now();
                    }
                }
                let sample =
                    got.ok_or_else(|| "udp_loopback timed out waiting for packet".to_owned())?;
                if sample.payload.len() != 64 || sample.payload[0] != tag {
                    return Err("udp_loopback payload mismatch".to_owned());
                }
                let _ = black_box(sample.payload[63]);
                Ok(())
            },
        )?);
    }

    // End-to-end RobotControl RPC roundtrip + MonitoringAgent emit_log -> Collector cycle
    {
        let bus = InProcessBus::new();
        let d = DomainId::new(2).map_err(|e| format!("{e:?}"))?;
        let mut p_cli = DomainParticipantFactory::create_inprocess_participant(d, &bus, 7500);
        let mut p_srv = DomainParticipantFactory::create_inprocess_participant(d, &bus, 7501);
        let pub_e = Publisher::default();
        let sub_e = Subscriber::default();
        let mut client =
            RobotControlClient::attach(&mut p_cli, &pub_e, &sub_e).map_err(|e| format!("{e:?}"))?;
        let mut replier = dds_rpc::RpcReplier::attach(
            &mut p_srv,
            &pub_e,
            &sub_e,
            &RobotControlClient::default_topics(),
            "robot::RobotControl_Request",
            "robot::RobotControl_Reply",
        )
        .map_err(|e| format!("{e:?}"))?;
        let mut server = RobotControlServer::try_new(20.0).map_err(|e| format!("{e:?}"))?;
        let mut agent = MonitoringAgent::attach(&mut p_srv, &pub_e, &sub_e, [9u8; 16])
            .map_err(|e| format!("{e:?}"))?;
        agent.set_facility_level(LoggingFacilityLevel {
            facility: SYSLOG_FACILITY_USER,
            verbosity: LoggingLevel::Debug,
        });
        let collector =
            MonitoringCollector::attach(&mut p_cli, &sub_e).map_err(|e| format!("{e:?}"))?;
        p_cli.discover_participant(&mut p_srv);
        let mut seq_i = 0i32;
        stats.push(run_bench("rpc_robot_and_monitoring_cycle", "macro", 64, 30, 100, 1, || {
            seq_i += 1;
            let ts = Time::new(seq_i, 0).map_err(|e| format!("{e:?}"))?;
            let req_id = client
                .call(&mut p_cli, "r0", &RobotCall::SetSpeed(5.0), ts)
                .map_err(|e| format!("{e:?}"))?;
            let _ = p_cli.drive(ts).map_err(|e| format!("{e:?}"))?;
            let _ = p_srv.drive(ts).map_err(|e| format!("{e:?}"))?;
            let n_disp = server
                .dispatch_once(&mut replier, &mut p_srv, 4, ts)
                .map_err(|e| format!("{e:?}"))?;
            let emitted = agent
                .emit_log(
                    &mut p_srv,
                    SYSLOG_FACILITY_USER,
                    LoggingLevel::Informational,
                    "SPEED",
                    "ok",
                    ts,
                )
                .map_err(|e| format!("{e:?}"))?;
            let _ = p_srv.drive(ts).map_err(|e| format!("{e:?}"))?;
            let _ = p_cli.drive(ts).map_err(|e| format!("{e:?}"))?;
            let reps = client
                .poll_returns(&mut p_cli, 4)
                .map_err(|e| format!("{e:?}"))?;
            let logs = collector
                .take_logs(&mut p_cli, 4)
                .map_err(|e| format!("{e:?}"))?;
            p_cli.events.clear();
            p_srv.events.clear();
            if !emitted
                || n_disp != 1
                || reps.len() != 1
                || reps[0].0 != req_id
                || logs.len() != 1
            {
                return Err(format!(
                    "rpc+monitoring cycle mismatch: emitted={emitted} disp={n_disp} reps={} logs={}",
                    reps.len(),
                    logs.len()
                ));
            }
            let _ = black_box(logs[0].sn);
            Ok(())
        })?);
    }

    let profile_str = if cfg!(debug_assertions) {
        "debug (unoptimized)"
    } else {
        "release (opt-level=3, lto=thin)"
    };
    let cpu_model = read_cpu_model();
    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;

    // Emit clean JSON
    let mut j = String::with_capacity(4096);
    j.push_str("{\n");
    let _ = writeln!(j, "  \"profile\": \"{profile_str}\",");
    let _ = writeln!(
        j,
        "  \"environment\": {{\"arch\": \"{arch}\", \"os\": \"{os}\", \"cpu\": \"{cpu_model}\"}},"
    );
    j.push_str("  \"benchmarks\": [\n");
    for (i, s) in stats.iter().enumerate() {
        let comma = if i + 1 < stats.len() { "," } else { "" };
        let _ = writeln!(
            j,
            "    {{\"name\": \"{}\", \"category\": \"{}\", \"payload_bytes\": {}, \"samples\": {}, \"batch\": {}, \"p50_ns\": {:.2}, \"p95_ns\": {:.2}, \"p99_ns\": {:.2}, \"mean_ns\": {:.2}, \"ops_per_sec\": {:.2}}}{}",
            s.name,
            s.category,
            s.payload_bytes,
            s.samples,
            s.batch,
            s.p50_ns,
            s.p95_ns,
            s.p99_ns,
            s.mean_ns,
            s.ops_per_sec,
            comma
        );
    }
    j.push_str("  ],\n  \"size_of_bytes\": {\n");
    for (i, &(k, v)) in size_rows.iter().enumerate() {
        let comma = if i + 1 < size_rows.len() { "," } else { "" };
        let _ = writeln!(j, "    \"{k}\": {v}{comma}");
    }
    j.push_str("  },\n  \"memory_baseline_kib\": {\n");
    let _ = writeln!(
        j,
        "    \"vm_rss_kib\": {},\n    \"vm_hwm_kib\": {},\n    \"vm_data_kib\": {}",
        mem_base.vm_rss_kib, mem_base.vm_hwm_kib, mem_base.vm_data_kib
    );
    j.push_str("  },\n  \"memory_scaling\": [\n");
    for (i, &(pairs, rss, delta, data_kib)) in mem_scaling.iter().enumerate() {
        let comma = if i + 1 < mem_scaling.len() { "," } else { "" };
        let per_pair = if delta > 0 {
            (delta as f64) / (pairs as f64)
        } else {
            0.0
        };
        let _ = writeln!(
            j,
            "    {{\"participant_pairs\": {pairs}, \"vm_rss_kib\": {rss}, \"delta_rss_kib\": {delta}, \"per_pair_rss_kib\": {per_pair:.2}, \"vm_data_kib\": {data_kib}}}{comma}"
        );
    }
    j.push_str("  ]\n}\n");
    Ok(j)
}

fn main() -> ExitCode {
    let out_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "papers/dds_verification/data/bench_results.json".to_owned());
    match run_all_benches() {
        Ok(json) => {
            if let Some(parent) = std::path::Path::new(&out_path).parent()
                && !parent.as_os_str().is_empty()
                && let Err(e) = fs::create_dir_all(parent)
            {
                eprintln!("Failed to create output directory: {e}");
                return ExitCode::FAILURE;
            }
            if let Err(e) = fs::write(&out_path, &json) {
                eprintln!("Failed to write {out_path}: {e}");
                return ExitCode::FAILURE;
            }
            println!(
                "Wrote benchmark telemetry to {out_path} ({} bytes)",
                json.len()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Benchmark error: {err}");
            ExitCode::FAILURE
        }
    }
}
