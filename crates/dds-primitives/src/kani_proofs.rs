// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! AWS Kani bounded model checking harnesses for `dds-primitives`.

use crate::cdr::{EncapsulationKind, SliceReader, SliceWriter, align_up};
use crate::error::ReturnCode;
use crate::guid::{DomainId, EntityId, Guid, GuidPrefix};
use crate::qos::{
    DeadlineQos, DestinationOrderKind, DestinationOrderQos, DurabilityKind, DurabilityQos,
    LatencyBudgetQos, LivelinessKind, LivelinessQos, OfferedEndpointQos, OwnershipKind,
    OwnershipQos, PresentationAccessScope, PresentationQos, QosPolicyId, ReliabilityKind,
    ReliabilityQos, RequestedEndpointQos, check_rxo_compatibility, partition_matches,
    validate_reader_qos, validate_writer_qos,
};
use crate::rtps_wire::{RtpsHeader, SubmessageHeader, SubmessageId, UdpPortConfig};
use crate::seq_num::{FragmentNumberSet, SequenceNumber, SequenceNumberSet};
use crate::status::StatusMask;
use crate::time::{Duration, Time};
use crate::tsn::{
    EthernetVlanHeader, FrerRecoveryWindow, MacAddress, NetworkRequirements, TimeAware,
    TrafficSpecification, TransmissionSelectionAlgorithm, VlanTag, priority_to_pcp_dscp,
};

#[kani::proof]
fn kani_return_code_bijection() {
    let code: i32 = kani::any();
    if let Some(rc) = ReturnCode::from_i32(code) {
        assert_eq!(rc.as_i32(), code);
        assert!((0..=12).contains(&code));
    } else {
        assert!(!(0..=12).contains(&code));
    }
}

#[kani::proof]
fn kani_status_mask_normalized() {
    let raw: u32 = kani::any();
    let norm = StatusMask::from_raw(raw).normalized();
    assert_eq!(norm.raw(), raw & 0x7fe7);
    assert_eq!(norm.raw() & (1 << 3), 0);
    assert_eq!(norm.raw() & (1 << 4), 0);
    assert_eq!(norm.raw() >> 15, 0);
}

#[kani::proof]
fn kani_duration_checked_add_safe() {
    let d1 = Duration {
        sec: kani::any(),
        nanosec: kani::any(),
    };
    let d2 = Duration {
        sec: kani::any(),
        nanosec: kani::any(),
    };
    match d1.checked_add(d2) {
        Ok(sum) => {
            assert!(d1.is_valid() && d2.is_valid() && sum.is_valid());
            if d1.is_infinite() || d2.is_infinite() {
                assert!(sum.is_infinite());
            } else {
                let ns_sum = d1.nanosec + d2.nanosec;
                if ns_sum >= 1_000_000_000 {
                    assert_eq!(sum.nanosec, ns_sum - 1_000_000_000);
                    assert_eq!(sum.sec, d1.sec + d2.sec + 1);
                } else {
                    assert_eq!(sum.nanosec, ns_sum);
                    assert_eq!(sum.sec, d1.sec + d2.sec);
                }
            }
        }
        Err(ReturnCode::BadParameter) => {
            assert!(!d1.is_valid() || !d2.is_valid());
        }
        Err(ReturnCode::OutOfResources) => {
            assert!(d1.is_valid() && d2.is_valid());
            assert!(!d1.is_infinite() && !d2.is_infinite());
        }
        Err(_) => unreachable!(),
    }
}

#[kani::proof]
fn kani_time_rtps_fraction_bounds() {
    let sec: i32 = kani::any();
    let ns: u32 = kani::any();
    if let Ok(t) = Time::new(sec, ns) {
        let frac = t.to_rtps_fraction().unwrap();
        let rt = Time::from_rtps(sec, frac).unwrap();
        assert!(rt.is_valid());
    } else {
        assert!(Time { sec, nanosec: ns }.to_rtps_fraction().is_err());
    }
    let inf_d = Duration::INFINITE.to_rtps_wire().unwrap();
    assert_eq!(
        Duration::from_rtps_wire(inf_d.0, inf_d.1).unwrap(),
        Duration::INFINITE
    );
}

#[kani::proof]
fn kani_seq_num_and_bitmap_exact() {
    let base_val: i64 = kani::any();
    let base = SequenceNumber::from_i64(base_val);
    assert_eq!(base.to_i64(), base_val);

    let mut set = SequenceNumberSet::new(base);
    let sn1 = SequenceNumber::from_i64(kani::any());
    let sn2 = SequenceNumber::from_i64(kani::any());

    let r1 = set.insert(sn1);
    if let Some(d) = sn1.to_i64().checked_sub(base_val)
        && (0..256).contains(&d)
    {
        assert!(r1.is_ok());
        assert!(set.contains(sn1));
        assert!(set.num_words() <= 8);
        if sn2 != sn1 {
            assert!(!set.contains(sn2));
        }
        set.remove(sn1);
        assert!(!set.contains(sn1));
    } else {
        assert_eq!(r1, Err(ReturnCode::BadParameter));
        assert!(!set.contains(sn1));
    }

    let nb: u32 = kani::any();
    let w0: u32 = kani::any();
    let words = [w0];
    if let Ok(parsed) = SequenceNumberSet::from_parts(base, nb, &words) {
        assert!(base.is_positive());
        assert!(parsed.num_bits() <= 32);
    }
}

#[kani::proof]
fn kani_frag_set_bounds() {
    let base: u32 = kani::any();
    let Ok(mut fset) = FragmentNumberSet::new(base) else {
        assert_eq!(base, 0);
        return;
    };
    let frag: u32 = kani::any();
    if frag >= base && frag - base < 256 {
        assert!(fset.insert(frag).is_ok());
        assert!(fset.contains(frag));
        fset.remove(frag);
        assert!(!fset.contains(frag));
    } else {
        assert_eq!(fset.insert(frag), Err(ReturnCode::BadParameter));
        assert!(!fset.contains(frag));
    }
}

#[kani::proof]
fn kani_cdr_roundtrip_arbitrary_values() {
    let le: bool = kani::any();
    let enc = if le {
        EncapsulationKind::CdrLe
    } else {
        EncapsulationKind::CdrBe
    };
    let a: bool = kani::any();
    let b: i16 = kani::any();
    let c: u32 = kani::any();
    let d: i64 = kani::any();

    let mut buf = [0u8; 64];
    let mut w = SliceWriter::new(&mut buf, true);
    w.write_encapsulation(enc).unwrap();
    w.write_bool(a).unwrap();
    w.write_i16(b).unwrap();
    w.write_u32(c).unwrap();
    w.write_i64(d).unwrap();
    let used = w.position();

    let mut r = SliceReader::new(&buf[..used], false);
    assert_eq!(r.read_encapsulation().unwrap(), enc);
    assert_eq!(r.read_bool().unwrap(), a);
    assert_eq!(r.read_i16().unwrap(), b);
    assert_eq!(r.read_u32().unwrap(), c);
    assert_eq!(r.read_i64().unwrap(), d);
    assert_eq!(r.remaining(), 0);
}

#[kani::proof]
fn kani_align_up_power_of_two() {
    let off: usize = kani::any();
    let align: usize = kani::any();
    match align_up(off, align) {
        Ok(a) => {
            assert!(matches!(align, 1 | 2 | 4 | 8));
            assert!(a >= off);
            assert_eq!(a % align, 0);
            assert!(a - off < align);
        }
        Err(ReturnCode::BadParameter) => {
            assert!(!matches!(align, 1 | 2 | 4 | 8));
        }
        Err(ReturnCode::OutOfResources) => {
            assert!(matches!(align, 2 | 4 | 8));
        }
        Err(_) => unreachable!(),
    }
}

#[kani::proof]
fn kani_rtps_header_arbitrary_bytes_no_panic() {
    let raw: [u8; 24] = kani::any();
    let mut r = SliceReader::new(&raw, true);
    if let Ok(hdr) = RtpsHeader::decode(&mut r) {
        assert_eq!(hdr.version.major, 2);
        let mut out = [0u8; 20];
        let mut w = SliceWriter::new(&mut out, true);
        hdr.encode(&mut w).unwrap();
        assert_eq!(out, raw[..20]);
    } else {
        assert_eq!(r.position(), 0);
    }
    let mut r2 = SliceReader::new(&raw, true);
    if let Ok(sh) = SubmessageHeader::decode(&mut r2) {
        assert!(sh.octets_to_next_header == 0 || sh.octets_to_next_header % 4 == 0);
        let _ = SubmessageId::from_u8(sh.id_raw);
    }
}

#[kani::proof]
fn kani_udp_ports_no_overflow() {
    let dom: i32 = kani::any();
    let part: u16 = kani::any();
    let cfg = UdpPortConfig::DEFAULT;
    if let Ok(p) = cfg.discovery_multicast_port(dom) {
        assert!(dom >= 0 && p >= cfg.pb);
    }
    if let Ok(p) = cfg.discovery_unicast_port(dom, part) {
        assert!(dom >= 0 && p >= cfg.pb + cfg.d1);
    }
    if let Ok(p) = cfg.user_multicast_port(dom) {
        assert!(dom >= 0 && p >= cfg.pb + cfg.d2);
    }
    if let Ok(p) = cfg.user_unicast_port(dom, part) {
        assert!(dom >= 0 && p >= cfg.pb + cfg.d3);
    }
    let _ = DomainId::new(dom);
}

#[kani::proof]
fn kani_qos_rxo_all_8_policies_and_reflexive() {
    let dur_o = match kani::any::<u8>() & 3 {
        0 => DurabilityKind::Volatile,
        1 => DurabilityKind::TransientLocal,
        2 => DurabilityKind::Transient,
        _ => DurabilityKind::Persistent,
    };
    let dur_r = match kani::any::<u8>() & 3 {
        0 => DurabilityKind::Volatile,
        1 => DurabilityKind::TransientLocal,
        2 => DurabilityKind::Transient,
        _ => DurabilityKind::Persistent,
    };
    let pres_o = match kani::any::<u8>() % 3 {
        0 => PresentationAccessScope::Instance,
        1 => PresentationAccessScope::Topic,
        _ => PresentationAccessScope::Group,
    };
    let pres_r = match kani::any::<u8>() % 3 {
        0 => PresentationAccessScope::Instance,
        1 => PresentationAccessScope::Topic,
        _ => PresentationAccessScope::Group,
    };
    let liv_o = match kani::any::<u8>() % 3 {
        0 => LivelinessKind::Automatic,
        1 => LivelinessKind::ManualByParticipant,
        _ => LivelinessKind::ManualByTopic,
    };
    let liv_r = match kani::any::<u8>() % 3 {
        0 => LivelinessKind::Automatic,
        1 => LivelinessKind::ManualByParticipant,
        _ => LivelinessKind::ManualByTopic,
    };
    let rel_o = if kani::any::<bool>() {
        ReliabilityKind::Reliable
    } else {
        ReliabilityKind::BestEffort
    };
    let rel_r = if kani::any::<bool>() {
        ReliabilityKind::Reliable
    } else {
        ReliabilityKind::BestEffort
    };
    let own_o = if kani::any::<bool>() {
        OwnershipKind::Exclusive
    } else {
        OwnershipKind::Shared
    };
    let own_r = if kani::any::<bool>() {
        OwnershipKind::Exclusive
    } else {
        OwnershipKind::Shared
    };
    let ord_o = if kani::any::<bool>() {
        DestinationOrderKind::BySourceTimestamp
    } else {
        DestinationOrderKind::ByReceptionTimestamp
    };
    let ord_r = if kani::any::<bool>() {
        DestinationOrderKind::BySourceTimestamp
    } else {
        DestinationOrderKind::ByReceptionTimestamp
    };
    let dl_o = if kani::any::<bool>() {
        Duration::INFINITE
    } else {
        Duration {
            sec: kani::any::<i32>() & 0x7fff_ffff,
            nanosec: 0,
        }
    };
    let dl_r = if kani::any::<bool>() {
        Duration::INFINITE
    } else {
        Duration {
            sec: kani::any::<i32>() & 0x7fff_ffff,
            nanosec: 0,
        }
    };

    let off = OfferedEndpointQos {
        durability: DurabilityQos { kind: dur_o },
        presentation: PresentationQos {
            access_scope: pres_o,
            coherent_access: kani::any(),
            ordered_access: kani::any(),
        },
        deadline: DeadlineQos { period: dl_o },
        latency_budget: LatencyBudgetQos {
            duration: Duration {
                sec: kani::any::<i32>() & 0x7fff_ffff,
                nanosec: 0,
            },
        },
        ownership: OwnershipQos { kind: own_o },
        liveliness: LivelinessQos {
            kind: liv_o,
            lease_duration: dl_o,
        },
        reliability: ReliabilityQos {
            kind: rel_o,
            ..Default::default()
        },
        destination_order: DestinationOrderQos { kind: ord_o },
        ..Default::default()
    };
    let req = RequestedEndpointQos {
        durability: DurabilityQos { kind: dur_r },
        presentation: PresentationQos {
            access_scope: pres_r,
            coherent_access: kani::any(),
            ordered_access: kani::any(),
        },
        deadline: DeadlineQos { period: dl_r },
        latency_budget: LatencyBudgetQos {
            duration: Duration {
                sec: kani::any::<i32>() & 0x7fff_ffff,
                nanosec: 0,
            },
        },
        ownership: OwnershipQos { kind: own_r },
        liveliness: LivelinessQos {
            kind: liv_r,
            lease_duration: dl_r,
        },
        reliability: ReliabilityQos {
            kind: rel_r,
            ..Default::default()
        },
        destination_order: DestinationOrderQos { kind: ord_r },
        ..Default::default()
    };

    let res = check_rxo_compatibility(&off, &req);
    assert_eq!(res.compatible, res.incompatible_policy_mask == 0);
    assert_eq!(
        res.compatible,
        res.first_incompatible == QosPolicyId::Invalid
    );
    if res.compatible {
        assert!((dur_o as u8) >= (dur_r as u8));
        assert!((pres_o as u8) >= (pres_r as u8));
        assert!((rel_o as u8) >= (rel_r as u8));
        assert!((liv_o as u8) >= (liv_r as u8));
        assert!((ord_o as u8) >= (ord_r as u8));
        assert_eq!(own_o, own_r);
    }
    assert!(validate_writer_qos(&off).is_ok());
    let _ = validate_reader_qos(&req);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_partition_matches_wildcards() {
    let s = match kani::any::<u8>() & 3 {
        0 => "a",
        1 => "0",
        2 => "ab",
        _ => "a1",
    };
    let pat = match kani::any::<u8>() & 3 {
        0 => "*",
        1 => "a?",
        2 => "*1",
        _ => s,
    };
    assert!(partition_matches(s, s));
    assert!(partition_matches("*", s));
    let _ = partition_matches(pat, s);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_partition_bracket_class() {
    let cidx = kani::any::<u8>() & 3;
    let pidx = kani::any::<u8>() % 3;
    let ch = match cidx {
        0 => "0",
        1 => "9",
        2 => "a",
        _ => "b",
    };
    let pat = match pidx {
        0 => "[0-9]",
        1 => "[!0-9]",
        _ => "[a-c]",
    };
    let expected = match pidx {
        0 => cidx <= 1,
        1 => cidx >= 2,
        _ => cidx >= 2,
    };
    assert_eq!(partition_matches(pat, ch), expected);
}

#[kani::proof]
fn kani_tsn_vlan_ethernet_frer_and_priority() {
    let pcp: u8 = kani::any();
    let dei: bool = kani::any();
    let vid: u16 = kani::any();
    if let Ok(tag) = VlanTag::new(pcp, dei, vid) {
        assert!(vid <= 4094);
        assert_eq!(VlanTag::from_tci(tag.to_tci()), tag);
        let hdr = EthernetVlanHeader {
            dst_mac: MacAddress([1, 2, 3, 4, 5, 6]),
            src_mac: MacAddress([6, 5, 4, 3, 2, 1]),
            vlan: tag,
            inner_ethertype: 0x88b5,
        };
        let mut buf = [0u8; 18];
        let mut w = SliceWriter::new(&mut buf, false);
        hdr.encode(&mut w).unwrap();
        let mut r = SliceReader::new(&buf, false);
        assert_eq!(EthernetVlanHeader::decode(&mut r).unwrap(), hdr);
    } else {
        assert!(pcp > 7 || vid > 4094);
    }

    let prio: i32 = kani::any();
    let (mpcp, dscp) = priority_to_pcp_dscp(prio);
    assert!(mpcp <= 7 && dscp.0 <= 63 && mpcp == dscp.0 / 8);

    let hlen: u8 = kani::any();
    let Ok(mut frer) = FrerRecoveryWindow::new(hlen) else {
        assert!(!(2..=64).contains(&hlen));
        return;
    };
    let s1: u16 = kani::any();
    let s2: u16 = kani::any();
    assert!(frer.accept(s1));
    assert!(!frer.accept(s1));
    // Rogue packet >= history_len ahead MUST be rejected
    if (hlen as u16) < 32768 {
        assert!(!frer.accept(s1.wrapping_add(hlen as u16)));
        assert_eq!(frer.rogue_packets(), 1);
    }
    let _ = frer.accept(s2);

    let ts = TrafficSpecification {
        periodicity: Duration {
            sec: 0,
            nanosec: 1_000_000,
        },
        samples_per_period: kani::any(),
        max_bytes_per_sample: kani::any(),
        transmission_selection: TransmissionSelectionAlgorithm::CreditBasedShaper,
        time_aware: Some(TimeAware {
            earliest_transmit_offset_ns: kani::any(),
            latest_transmit_offset_ns: kani::any(),
            jitter_ns: kani::any(),
        }),
    };
    if let Ok(bps) = ts.validate_and_bps() {
        assert!(bps >= 1);
    }
    let nr = NetworkRequirements {
        num_seamless_trees: kani::any(),
        max_latency_ns: kani::any(),
    };
    assert_eq!(nr.validate().is_ok(), nr.num_seamless_trees >= 1);
    let _ = Guid::new(GuidPrefix::UNKNOWN, EntityId::PARTICIPANT);
}
