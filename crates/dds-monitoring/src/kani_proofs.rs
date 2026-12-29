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

//! Bounded non-allocating AWS Kani formal proofs for `dds-monitoring`.

use crate::stats::{Int32Stat, Int32StatAccumulator, PercentStat, PercentStatAccumulator};
use crate::types::{LoggingLevel, MonitoringTime};
use dds_primitives::{SliceReader, SliceWriter, Time};

#[kani::proof]
#[kani::unwind(9)]
fn kani_monitoring_time_and_logging_level_safe() {
    let sec: i64 = kani::any();
    let ns: u32 = kani::any();
    let mt_res = MonitoringTime::new(sec, ns);
    assert_eq!(mt_res.is_ok(), ns < 1_000_000_000);
    if let Ok(mt) = mt_res {
        let le = kani::any::<bool>();
        let mut buf = [0u8; MonitoringTime::WIRE_LEN];
        mt.encode(&mut SliceWriter::new(&mut buf, le)).unwrap();
        let dec = MonitoringTime::decode(&mut SliceReader::new(&buf, le)).unwrap();
        assert_eq!(dec, mt);
    } else {
        let mut buf = [0u8; MonitoringTime::WIRE_LEN];
        let mt_bad = MonitoringTime { sec, nanosec: ns };
        assert!(
            mt_bad
                .encode(&mut SliceWriter::new(&mut buf, true))
                .is_err()
        );
    }

    // Arbitrary wire bytes decode must never panic and validates nanosec bound
    let raw_wire: [u8; MonitoringTime::WIRE_LEN] = kani::any();
    let le2 = kani::any::<bool>();
    if let Ok(dec2) = MonitoringTime::decode(&mut SliceReader::new(&raw_wire, le2)) {
        assert!(dec2.nanosec < 1_000_000_000);
    }

    let d_sec: i32 = kani::any();
    let d_ns: u32 = kani::any();
    let dds_t = Time {
        sec: d_sec,
        nanosec: d_ns,
    };
    let conv = MonitoringTime::from_dds_time(dds_t);
    assert_eq!(conv.is_ok(), dds_t.is_valid());
    if let Ok(mt_conv) = conv {
        assert_eq!(mt_conv.sec, d_sec as i64);
        assert_eq!(mt_conv.nanosec, d_ns);
    }

    let raw_lvl: i32 = kani::any();
    let lvl_res = LoggingLevel::from_i32(raw_lvl);
    assert_eq!(lvl_res.is_ok(), (0..=7).contains(&raw_lvl));
    if let Ok(lvl) = lvl_res {
        assert_eq!(lvl.to_i32(), raw_lvl);
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_monitoring_stat_accumulators_bounds() {
    let period: u32 = kani::any();
    let mut ia = Int32StatAccumulator::new(period);
    let a: i32 = kani::any();
    let b: i32 = kani::any();
    let c: i32 = kani::any();
    ia.record(a);
    ia.record(b);
    ia.record(c);
    let is = ia.snapshot();
    assert_eq!(is.count, 3);
    assert!(is.min <= is.mean && is.mean <= is.max);
    assert!(is.min <= a && is.min <= b && is.min <= c);
    assert!(is.max >= a && is.max >= b && is.max >= c);

    // Near-u32::MAX saturation: frozen at u32::MAX, no drift or overflow
    let init_count: u32 = kani::any();
    kani::assume(init_count >= u32::MAX - 1);
    let mut pa = PercentStatAccumulator {
        period_ms: period,
        count: init_count,
        sum: (init_count as u64) * 50,
        min: 50,
        max: 50,
    };
    let p: u8 = kani::any();
    let r = pa.record(p);
    assert_eq!(r.is_ok(), p <= 100 && init_count < u32::MAX);
    let ps = pa.snapshot();
    assert!(ps.min <= ps.mean && ps.mean <= ps.max && ps.max <= 100);

    // CDR roundtrip of exact 11-byte PercentStat and 20-byte Int32Stat
    let le = kani::any::<bool>();
    let mut pbuf = [0u8; PercentStat::WIRE_LEN];
    ps.encode(&mut SliceWriter::new(&mut pbuf, le)).unwrap();
    assert_eq!(
        PercentStat::decode(&mut SliceReader::new(&pbuf, le)).unwrap(),
        ps
    );
    let mut ibuf = [0u8; Int32Stat::WIRE_LEN];
    is.encode(&mut SliceWriter::new(&mut ibuf, le)).unwrap();
    assert_eq!(
        Int32Stat::decode(&mut SliceReader::new(&ibuf, le)).unwrap(),
        is
    );
}
