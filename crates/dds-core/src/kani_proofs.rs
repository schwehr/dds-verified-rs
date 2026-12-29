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

//! Bounded AWS Kani formal proofs for `dds-core` (`HistoryConfig`, Annex B SQL
//! relational laws / LIKE matcher, RTPS locators & wire mappings, DDS-TSN
//! TAS/CBS arithmetic, and DCPS condition/discovery bitmasks).

use crate::dcps::{GuardCondition, StatusCondition};
use crate::discovery::{BuiltinEndpointSet, ParticipantLease, SpdpDiscoveredParticipantData};
use crate::filter::{RelOp, SqlValue, eval_cmp};
use crate::history::HistoryConfig;
use crate::rtps::{
    Locator, durability_to_rtps_wire, liveliness_to_rtps_wire, ownership_to_rtps_wire,
    reliability_to_rtps_wire, rtps_wire_to_reliability,
};
use crate::tsn_runtime::{CreditBasedShaper, GateControlEntry, TimeAwareShaper};
use dds_primitives::{
    DurabilityKind, Duration, EntityId, Guid, GuidPrefix, HistoryKind, HistoryQos, LivelinessKind,
    OwnershipKind, ProtocolVersion, ReliabilityKind, ResourceLimitsQos, SliceReader, SliceWriter,
    StatusMask, Time, VendorId,
};

#[kani::proof]
#[kani::unwind(6)]
fn kani_history_config_limits_consistent() {
    let kind = if kani::any::<bool>() {
        HistoryKind::KeepLast
    } else {
        HistoryKind::KeepAll
    };
    let depth: i32 = kani::any();
    let max_samples: i32 = kani::any();
    let max_instances: i32 = kani::any();
    let max_per: i32 = kani::any();
    let cfg = HistoryConfig {
        history: HistoryQos { kind, depth },
        resource_limits: ResourceLimitsQos {
            max_samples,
            max_instances,
            max_samples_per_instance: max_per,
        },
        ..Default::default()
    };
    if cfg.validate().is_ok() {
        assert!(max_samples == -1 || max_samples > 0);
        assert!(max_instances == -1 || max_instances > 0);
        assert!(max_per == -1 || max_per > 0);
        if max_samples != -1 && max_per != -1 {
            assert!(max_per <= max_samples);
        }
        if matches!(kind, HistoryKind::KeepLast) {
            assert!(depth > 0);
            if max_per != -1 {
                assert!(depth <= max_per);
            }
        }
    }
    let sec: i32 = kani::any();
    let nsec: u32 = kani::any();
    let mut cfg_dur = HistoryConfig::default();
    let choice: u8 = kani::any::<u8>() & 3;
    let d = Duration { sec, nanosec: nsec };
    match choice {
        0 => cfg_dur.lifespan.duration = d,
        1 => cfg_dur.time_based_filter.minimum_separation = d,
        2 => {
            cfg_dur
                .reader_data_lifecycle
                .autopurge_nowriter_samples_delay = d
        }
        _ => {
            cfg_dur
                .reader_data_lifecycle
                .autopurge_disposed_samples_delay = d
        }
    }
    assert_eq!(cfg_dur.validate().is_ok(), d.is_valid());
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_filter_cmp_laws_safe() {
    let a: i64 = kani::any();
    let b: i64 = kani::any();
    let va = SqlValue::Int(a);
    let vb = SqlValue::Int(b);

    // Reflexivity and complement laws over i64.
    assert_eq!(eval_cmp(&va, RelOp::Eq, &va), Ok(true));
    assert_eq!(eval_cmp(&va, RelOp::Ge, &va), Ok(true));
    assert_eq!(eval_cmp(&va, RelOp::Le, &va), Ok(true));
    assert_eq!(eval_cmp(&va, RelOp::Gt, &va), Ok(false));
    assert_eq!(eval_cmp(&va, RelOp::Lt, &va), Ok(false));

    let eq = eval_cmp(&va, RelOp::Eq, &vb).unwrap();
    let ne = eval_cmp(&va, RelOp::Ne, &vb).unwrap();
    let gt = eval_cmp(&va, RelOp::Gt, &vb).unwrap();
    let le = eval_cmp(&va, RelOp::Le, &vb).unwrap();
    let lt = eval_cmp(&va, RelOp::Lt, &vb).unwrap();
    let ge = eval_cmp(&va, RelOp::Ge, &vb).unwrap();
    assert_eq!(eq, !ne);
    assert_eq!(gt, !le);
    assert_eq!(lt, !ge);
    assert_eq!(gt, eval_cmp(&vb, RelOp::Lt, &va).unwrap());

    // Bool equality & mismatched type rejection.
    let bx: bool = kani::any();
    let by: bool = kani::any();
    assert_eq!(
        eval_cmp(&SqlValue::Bool(bx), RelOp::Eq, &SqlValue::Bool(by)),
        Ok(bx == by)
    );
    assert!(eval_cmp(&va, RelOp::Eq, &SqlValue::Bool(bx)).is_err());
    assert!(eval_cmp(&va, RelOp::Like, &vb).is_err());
}

#[kani::proof]
#[kani::unwind(17)]
fn kani_rtps_locator_and_wire_bijection_safe() {
    let le = kani::any::<bool>();
    let port: u32 = kani::any();

    if kani::any::<bool>() {
        let ip: [u8; 4] = kani::any();
        let loc = Locator::from_ipv4(ip, port);
        assert_eq!(loc.ipv4_octets(), Some(ip));
        let mut lb = [0u8; Locator::WIRE_LEN];
        let mut lw = SliceWriter::new(&mut lb, le);
        loc.encode(&mut lw).unwrap();
        let mut lr = SliceReader::new(&lb, le);
        assert_eq!(Locator::decode(&mut lr).unwrap(), loc);
    } else {
        let ip6: [u8; 16] = kani::any();
        let loc = Locator::from_ipv6(ip6, port);
        assert_eq!(loc.ipv4_octets(), None);
        let mut lb = [0u8; Locator::WIRE_LEN];
        let mut lw = SliceWriter::new(&mut lb, le);
        loc.encode(&mut lw).unwrap();
        let mut lr = SliceReader::new(&lb, le);
        assert_eq!(Locator::decode(&mut lr).unwrap(), loc);
    }

    let rel = if kani::any::<bool>() {
        ReliabilityKind::BestEffort
    } else {
        ReliabilityKind::Reliable
    };
    let rel_wire = reliability_to_rtps_wire(rel);
    assert_eq!(rtps_wire_to_reliability(rel_wire), Some(rel));
    let other_wire: i32 = kani::any();
    if other_wire != 1 && other_wire != 2 {
        assert_eq!(rtps_wire_to_reliability(other_wire), None);
    }

    let dur = match kani::any::<u8>() & 3 {
        0 => (DurabilityKind::Volatile, 0i32),
        1 => (DurabilityKind::TransientLocal, 1i32),
        2 => (DurabilityKind::Transient, 2i32),
        _ => (DurabilityKind::Persistent, 3i32),
    };
    assert_eq!(durability_to_rtps_wire(dur.0), dur.1);

    let own = if kani::any::<bool>() {
        (OwnershipKind::Shared, 0i32)
    } else {
        (OwnershipKind::Exclusive, 1i32)
    };
    assert_eq!(ownership_to_rtps_wire(own.0), own.1);

    let liv = match kani::any::<u8>() % 3 {
        0 => (LivelinessKind::Automatic, 0i32),
        1 => (LivelinessKind::ManualByParticipant, 1i32),
        _ => (LivelinessKind::ManualByTopic, 2i32),
    };
    assert_eq!(liveliness_to_rtps_wire(liv.0), liv.1);

    // Overflow-safe ParticipantLease expiry semantics without heap allocation.
    let lease_sec: i32 = kani::any();
    let lease_ns: u32 = kani::any();
    let lease = ParticipantLease {
        data: SpdpDiscoveredParticipantData {
            protocol_version: ProtocolVersion::V2_5,
            vendor_id: VendorId::DDS_VERIFIED_RS,
            guid: Guid::new(GuidPrefix([0; 12]), EntityId::PARTICIPANT),
            builtin_endpoints: BuiltinEndpointSet::FULL_DEFAULT,
            metatraffic_unicast_locators: Vec::new(),
            default_unicast_locators: Vec::new(),
            lease_duration: Duration {
                sec: lease_sec,
                nanosec: lease_ns,
            },
        },
        last_seen: Time {
            sec: kani::any(),
            nanosec: kani::any(),
        },
    };
    let now = Time {
        sec: kani::any(),
        nanosec: kani::any(),
    };
    let expired = lease.is_expired(now);
    if lease.data.lease_duration.is_infinite() {
        assert!(!expired);
    } else if !lease.data.lease_duration.is_valid() {
        assert!(expired);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_tsn_tas_schedule_safe() {
    let t1: u64 = kani::any();
    let t2: u64 = kani::any();
    let m1: u8 = kani::any();
    let m2: u8 = kani::any();
    let res = TimeAwareShaper::new(vec![
        GateControlEntry {
            gate_mask: m1,
            time_interval_ns: t1,
        },
        GateControlEntry {
            gate_mask: m2,
            time_interval_ns: t2,
        },
    ]);
    assert_eq!(
        res.is_ok(),
        t1 > 0 && t2 > 0 && t1.checked_add(t2).is_some()
    );
    if let Ok(tas) = res {
        assert_eq!(tas.cycle_time_ns(), t1 + t2);
        let mode: u8 = kani::any::<u8>() & 3;
        let q = match mode {
            0 => 0,
            1 => t1 - 1,
            2 => t1,
            _ => kani::any::<u64>(),
        };
        let mask = tas.active_gate_mask(q);
        match mode {
            0 | 1 => assert_eq!(mask, m1),
            2 => assert_eq!(mask, m2),
            _ => assert!(mask == m1 || mask == m2),
        }
        let pcp: u8 = kani::any();
        if pcp > 7 {
            assert!(!tas.is_traffic_class_open(pcp, q));
        }
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_tsn_cbs_arithmetic_safe() {
    let link: u64 = kani::any();
    let idle: u64 = kani::any();
    let hi: i128 = kani::any::<i64>() as i128;
    let lo: i128 = kani::any::<i64>() as i128;
    if let Ok(mut cbs) = CreditBasedShaper::new(idle, link, hi, lo) {
        let tx = kani::any::<bool>();
        let qne = kani::any::<bool>();
        let dt: u64 = kani::any();
        let init_c: i128 = (kani::any::<i64>() as i128).clamp(lo, hi);
        cbs.credit = init_c;
        cbs.step(tx, qne, dt);
        assert!(cbs.credit >= lo && cbs.credit <= hi);
        if !tx && !qne {
            if init_c > 0 {
                assert_eq!(cbs.credit, 0);
            } else {
                assert!(cbs.credit <= 0 && cbs.credit >= init_c);
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_dcps_conditions_and_builtin_bits_safe() {
    let id: u64 = kani::any();
    let v: bool = kani::any();
    let mut guard = GuardCondition::new(id);
    assert!(!guard.get_trigger_value());
    guard.set_trigger_value(v);
    assert_eq!(guard.get_trigger_value(), v);

    let enabled: u32 = kani::any();
    let changes: u32 = kani::any();
    let mut status = StatusCondition::new(id);
    status.enabled_statuses = StatusMask(enabled);
    status.status_changes = StatusMask(changes);
    assert_eq!(status.get_trigger_value(), (enabled & changes) != 0);

    // Normative RTPS 2.5 Table 9.15 exact BuiltinEndpointSet bit positions (0..=5, 10..=11, 28..=29).
    let full = BuiltinEndpointSet::FULL_DEFAULT.0;
    assert_eq!(BuiltinEndpointSet::PARTICIPANT_ANNOUNCER, 1u32 << 0);
    assert_eq!(BuiltinEndpointSet::PARTICIPANT_DETECTOR, 1u32 << 1);
    assert_eq!(BuiltinEndpointSet::PUBLICATIONS_ANNOUNCER, 1u32 << 2);
    assert_eq!(BuiltinEndpointSet::PUBLICATIONS_DETECTOR, 1u32 << 3);
    assert_eq!(BuiltinEndpointSet::SUBSCRIPTIONS_ANNOUNCER, 1u32 << 4);
    assert_eq!(BuiltinEndpointSet::SUBSCRIPTIONS_DETECTOR, 1u32 << 5);
    assert_eq!(
        BuiltinEndpointSet::PARTICIPANT_MESSAGE_DATA_WRITER,
        1u32 << 10
    );
    assert_eq!(
        BuiltinEndpointSet::PARTICIPANT_MESSAGE_DATA_READER,
        1u32 << 11
    );
    assert_eq!(BuiltinEndpointSet::TOPICS_ANNOUNCER, 1u32 << 28);
    assert_eq!(BuiltinEndpointSet::TOPICS_DETECTOR, 1u32 << 29);
    assert_eq!(full, 0x0000_0c3fu32);
    assert_eq!(full & BuiltinEndpointSet::TOPICS_ANNOUNCER, 0);
    assert_eq!(full & BuiltinEndpointSet::TOPICS_DETECTOR, 0);
}
