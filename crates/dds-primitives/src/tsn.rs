// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! Normative OMG DDS-TSN 1.0 (`dds-tsn_definitions_nonamespace.xsd`) primitives,
//! IEEE 802.1Q VLAN tagging, IEEE 802.1Qcc time-aware offsets, and IEEE 802.1CB FRER recovery.

#![forbid(unsafe_code)]

use crate::cdr::{SliceReader, SliceWriter};
use crate::error::{DdsResult, ReturnCode};
use crate::time::Duration;
#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ETHERTYPE_8021Q: u16 = 0x8100;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ETHERTYPE_8021CB_RTAG: u16 = 0xf1c1;
/// Provisional IEEE local/experimental EtherType for raw Ethernet RTPS encapsulation.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ETHERTYPE_RTPS_RAW: u16 = 0x88b5;

/// IEEE 802 MAC address (`6` octets).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct MacAddress(pub [u8; 6]);

/// IEEE 802.1Q VLAN tag (`pcp: 0..=7`, `dei: bool`, `vid: 0..=4094`; `4095 / 0xFFF` is reserved).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct VlanTag {
    pub pcp: u8,
    pub dei: bool,
    pub vid: u16,
}

#[cfg(verus_keep_ghost)]
verus! {
    proof fn lemma_tci_roundtrip(pcp: u8, dei: bool, vid: u16)
        requires
            pcp <= 7u8,
            vid <= 4094u16,
        ensures ({
            let tci: u16 = (((pcp as u16) & 0x07u16) << 13)
                | (if dei { 1u16 << 12 } else { 0u16 })
                | (vid & 0x0fffu16);
            ((tci >> 13) & 0x07u16) as u8 == pcp
                && (((tci >> 12) & 0x01u16) != 0u16) == dei
                && (tci & 0x0fffu16) == vid
        })
    {
        let tci: u16 = (((pcp as u16) & 0x07u16) << 13)
            | (if dei { 1u16 << 12 } else { 0u16 })
            | (vid & 0x0fffu16);
        assert(((tci >> 13) & 0x07u16) as u8 == pcp) by (bit_vector)
            requires pcp <= 7u8, vid <= 4094u16,
                tci == ((((pcp as u16) & 0x07u16) << 13) | (if dei { 1u16 << 12 } else { 0u16 }) | (vid & 0x0fffu16));
        assert((((tci >> 12) & 0x01u16) != 0u16) == dei) by (bit_vector)
            requires pcp <= 7u8, vid <= 4094u16,
                tci == ((((pcp as u16) & 0x07u16) << 13) | (if dei { 1u16 << 12 } else { 0u16 }) | (vid & 0x0fffu16));
        assert((tci & 0x0fffu16) == vid) by (bit_vector)
            requires pcp <= 7u8, vid <= 4094u16,
                tci == ((((pcp as u16) & 0x07u16) << 13) | (if dei { 1u16 << 12 } else { 0u16 }) | (vid & 0x0fffu16));
    }

    proof fn lemma_tci_bounds(tci: u16)
        ensures
            ((tci >> 13) & 0x07u16) as u8 <= 7u8,
            (tci & 0x0fffu16) <= 4095u16,
    {
        assert(((tci >> 13) & 0x07u16) as u8 <= 7u8) by (bit_vector);
        assert((tci & 0x0fffu16) <= 4095u16) by (bit_vector);
    }

    proof fn lemma_bps_no_overflow(sp: u128, mb: u128, p: u128)
        requires
            sp >= 1u128 && sp <= 65535u128,
            mb >= 1u128 && mb <= 65535u128,
            p >= 1u128,
        ensures
            sp * mb * 8u128 * 1_000_000_000u128 <= 65535u128 * 65535u128 * 8_000_000_000u128,
            ((sp as int) * (mb as int) * 8_000_000_000int + ((p as int) - 1int)) / (p as int) >= 1int,
    {
        assert(sp * mb * 8u128 * 1_000_000_000u128 <= 65535u128 * 65535u128 * 8_000_000_000u128)
            by (nonlinear_arith)
            requires sp <= 65535u128, mb <= 65535u128;
        assert(((sp as int) * (mb as int) * 8_000_000_000int + ((p as int) - 1int)) / (p as int) >= 1int)
            by (nonlinear_arith)
            requires sp >= 1u128, mb >= 1u128, p >= 1u128;
    }

    proof fn lemma_history_mask(hlen: u8)
        requires 2u8 <= hlen && hlen < 64u8,
        ensures (1u64 << hlen) >= 4u64,
    {
        assert((1u64 << hlen) >= 4u64) by (bit_vector)
            requires 2u8 <= hlen && hlen < 64u8;
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl VlanTag {
    /// Constructs a validated IEEE 802.1Q VLAN tag (`pcp <= 7`, `vid <= 4094`).
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(t) => t.pcp <= 7u8 && t.vid <= 4094u16
                    && t.pcp == pcp && t.dei == dei && t.vid == vid,
                Err(rc) => rc == ReturnCode::BadParameter && (pcp > 7u8 || vid > 4094u16),
            }
    ))]
    pub const fn new(pcp: u8, dei: bool, vid: u16) -> DdsResult<Self> {
        if pcp > 7 || vid > 4094 {
            Err(ReturnCode::BadParameter)
        } else {
            Ok(Self { pcp, dei, vid })
        }
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.pcp <= 7u8 && self.vid <= 4094u16,
        ensures
            ((ret >> 13) & 0x07u16) as u8 == self.pcp,
            (((ret >> 12) & 0x01u16) != 0u16) == self.dei,
            (ret & 0x0fffu16) == self.vid,
    ))]
    pub const fn to_tci(self) -> u16 {
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_tci_roundtrip(self.pcp, self.dei, self.vid);
        }
        (((self.pcp as u16) & 0x07) << 13)
            | (if self.dei { 1u16 << 12 } else { 0 })
            | (self.vid & 0x0fff)
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret.pcp <= 7u8 && ret.vid <= 4095u16
    ))]
    pub const fn from_tci(tci: u16) -> Self {
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_tci_bounds(tci);
        }
        Self {
            pcp: ((tci >> 13) & 0x07) as u8,
            dei: ((tci >> 12) & 0x01) != 0,
            vid: tci & 0x0fff,
        }
    }
}

/// Differentiated Services Code Point (`0..=63`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Dscp(pub u8);

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Dscp {
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(d) => d.0 == val && val <= 63u8,
                Err(rc) => rc == ReturnCode::BadParameter && val > 63u8,
            }
    ))]
    pub const fn new(val: u8) -> DdsResult<Self> {
        if val > 63 {
            Err(ReturnCode::BadParameter)
        } else {
            Ok(Self(val))
        }
    }
}

/// DDS-TSN 1.0 `ipv4Tuple` data frame identification.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Ipv4Tuple {
    pub source_ip: [u8; 4],
    pub destination_ip: [u8; 4],
    pub dscp: Dscp,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
}

/// DDS-TSN 1.0 `ipv6Tuple` data frame identification.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Ipv6Tuple {
    pub source_ip: [u8; 16],
    pub destination_ip: [u8; 16],
    pub dscp: Dscp,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
}

/// DDS-TSN 1.0 `data_frame_specification` variant.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum TsnStreamMapping {
    Ethernet {
        dst_mac: MacAddress,
        src_mac: MacAddress,
        vlan: VlanTag,
    },
    UdpIpv4(Ipv4Tuple),
    UdpIpv6(Ipv6Tuple),
}

/// DDS-TSN 1.0 `transmissionSelectionAlgorithm` (IEEE 802.1Q §8.6.8).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum TransmissionSelectionAlgorithm {
    StrictPriority = 0,
    CreditBasedShaper = 1,
    EnhancedTransmissionSelection = 2,
    AtsTransmissionSelection = 3,
}

/// DDS-TSN 1.0 `timeAware` offsets in nanoseconds within a cycle (IEEE 802.1Qcc §46.2.3.5.4).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct TimeAware {
    pub earliest_transmit_offset_ns: u32,
    pub latest_transmit_offset_ns: u32,
    pub jitter_ns: u32,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl TimeAware {
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(()) => self.earliest_transmit_offset_ns <= self.latest_transmit_offset_ns
                    && (self.latest_transmit_offset_ns as u64) < periodicity_ns
                    && self.jitter_ns <= self.latest_transmit_offset_ns - self.earliest_transmit_offset_ns,
                Err(rc) => rc == ReturnCode::InconsistentPolicy,
            }
    ))]
    pub const fn validate(&self, periodicity_ns: u64) -> DdsResult<()> {
        if self.earliest_transmit_offset_ns > self.latest_transmit_offset_ns {
            return Err(ReturnCode::InconsistentPolicy);
        }
        if (self.latest_transmit_offset_ns as u64) >= periodicity_ns {
            return Err(ReturnCode::InconsistentPolicy);
        }
        if self.jitter_ns > self.latest_transmit_offset_ns - self.earliest_transmit_offset_ns {
            return Err(ReturnCode::InconsistentPolicy);
        }
        Ok(())
    }
}

/// DDS-TSN 1.0 `trafficSpecification`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct TrafficSpecification {
    pub periodicity: Duration,
    pub samples_per_period: u16,
    pub max_bytes_per_sample: u16,
    pub transmission_selection: TransmissionSelectionAlgorithm,
    pub time_aware: Option<TimeAware>,
}

impl TrafficSpecification {
    /// Validates traffic spec consistency and returns ceiling bits-per-second bandwidth.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(bps) => bps >= 1u64,
                Err(rc) => rc == ReturnCode::BadParameter
                    || rc == ReturnCode::InconsistentPolicy
                    || rc == ReturnCode::OutOfResources,
            }
    ))]
    pub const fn validate_and_bps(&self) -> DdsResult<u64> {
        let Some(period_ns) = self.periodicity.to_nanos() else {
            return Err(ReturnCode::BadParameter);
        };
        if period_ns == 0 || self.samples_per_period == 0 || self.max_bytes_per_sample == 0 {
            return Err(ReturnCode::BadParameter);
        }
        #[allow(clippy::single_match)]
        match self.time_aware {
            Some(ta) => {
                if let Err(e) = ta.validate(period_ns) {
                    return Err(e);
                }
            }
            None => {}
        }
        let sp = self.samples_per_period as u128;
        let mb = self.max_bytes_per_sample as u128;
        let p = period_ns as u128;
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_bps_no_overflow(sp, mb, p);
        }
        let bits_per_sec_num = sp * mb * 8u128 * 1_000_000_000u128;
        // Ceiling division without overflow: num >= 8e9 and p >= 1
        #[allow(clippy::manual_div_ceil)]
        let bps = (bits_per_sec_num + (p - 1)) / p;
        if bps > u64::MAX as u128 {
            Err(ReturnCode::OutOfResources)
        } else {
            Ok(bps as u64)
        }
    }
}

/// DDS-TSN 1.0 `networkRequirements`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct NetworkRequirements {
    pub num_seamless_trees: u8,
    pub max_latency_ns: u32,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl NetworkRequirements {
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(()) => self.num_seamless_trees >= 1u8,
                Err(rc) => rc == ReturnCode::BadParameter && self.num_seamless_trees == 0u8,
            }
    ))]
    pub const fn validate(&self) -> DdsResult<()> {
        if self.num_seamless_trees == 0 {
            Err(ReturnCode::BadParameter)
        } else {
            Ok(())
        }
    }
}

/// IEEE 802.1Q tagged Ethernet L2 header (`18` bytes: dst[6], src[6], 0x8100, TCI, inner ethertype).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct EthernetVlanHeader {
    pub dst_mac: MacAddress,
    pub src_mac: MacAddress,
    pub vlan: VlanTag,
    pub inner_ethertype: u16,
}

impl EthernetVlanHeader {
    pub const WIRE_LEN: usize = 18;

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        if self.vlan.pcp > 7 || self.vlan.vid > 4094 {
            return Err(ReturnCode::BadParameter);
        }
        w.write_bytes(&self.dst_mac.0)?;
        w.write_bytes(&self.src_mac.0)?;
        w.write_bytes(&ETHERTYPE_8021Q.to_be_bytes())?;
        w.write_bytes(&self.vlan.to_tci().to_be_bytes())?;
        w.write_bytes(&self.inner_ethertype.to_be_bytes())
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let saved = r.position();
        let dst = r.read_array::<6>()?;
        let Ok(src) = r.read_array::<6>() else {
            r.rewind(saved);
            return Err(ReturnCode::BadParameter);
        };
        let Ok(tpid_bytes) = r.read_array::<2>() else {
            r.rewind(saved);
            return Err(ReturnCode::BadParameter);
        };
        let tpid = u16::from_be_bytes(tpid_bytes);
        if tpid != ETHERTYPE_8021Q {
            r.rewind(saved);
            return Err(ReturnCode::BadParameter);
        }
        let Ok(tci_bytes) = r.read_array::<2>() else {
            r.rewind(saved);
            return Err(ReturnCode::BadParameter);
        };
        let vlan = VlanTag::from_tci(u16::from_be_bytes(tci_bytes));
        if vlan.vid > 4094 {
            r.rewind(saved);
            return Err(ReturnCode::BadParameter);
        }
        let Ok(inner_bytes) = r.read_array::<2>() else {
            r.rewind(saved);
            return Err(ReturnCode::BadParameter);
        };
        Ok(Self {
            dst_mac: MacAddress(dst),
            src_mac: MacAddress(src),
            vlan,
            inner_ethertype: u16::from_be_bytes(inner_bytes),
        })
    }
}

/// IEEE 802.1CB FRER (Frame Replication and Elimination for Reliability)
/// Vector Recovery Algorithm (`2 <= history_len <= 64`, zero heap allocation).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct FrerRecoveryWindow {
    recov_seq_num: u16,
    history: u64,
    history_len: u8,
    initialized: bool,
    passed_frames: u64,
    discarded_duplicates: u64,
    out_of_order_frames: u64,
    rogue_packets: u64,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl FrerRecoveryWindow {
        pub closed spec fn spec_valid(&self) -> bool {
            2u8 <= self.history_len && self.history_len <= 64u8
        }

        pub closed spec fn spec_history_len(&self) -> u8 {
            self.history_len
        }

        pub closed spec fn spec_passed(&self) -> u64 {
            self.passed_frames
        }

        pub closed spec fn spec_rogue(&self) -> u64 {
            self.rogue_packets
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl FrerRecoveryWindow {
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(w) => w.spec_valid() && w.spec_history_len() == history_len,
                Err(rc) => rc == ReturnCode::BadParameter && (history_len < 2u8 || history_len > 64u8),
            }
    ))]
    pub const fn new(history_len: u8) -> DdsResult<Self> {
        if history_len < 2 || history_len > 64 {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            recov_seq_num: 0,
            history: 0,
            history_len,
            initialized: false,
            passed_frames: 0,
            discarded_duplicates: 0,
            out_of_order_frames: 0,
            rogue_packets: 0,
        })
    }

    /// Resets the recovery window (`frerSeqRcvyReset`), e.g., on `TAKE_ANY` sequence recovery timeout.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).spec_valid(),
        ensures
            final(self).spec_valid(),
            final(self).spec_history_len() == old(self).spec_history_len(),
    ))]
    pub fn reset(&mut self) {
        self.initialized = false;
        self.recov_seq_num = 0;
        self.history = 0;
    }

    /// Processes an incoming 16-bit R-TAG sequence number per IEEE 802.1CB-2017 §7.4.3.4.3:
    /// discards both stale duplicates (`delta <= -history_len`) and forward rogue packets
    /// (`delta >= history_len`) without advancing `recov_seq_num`.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_valid(),
        ensures
            final(self).spec_valid(),
            final(self).spec_history_len() == old(self).spec_history_len(),
            final(self).spec_passed() >= old(self).spec_passed(),
            final(self).spec_rogue() >= old(self).spec_rogue(),
    ))]
    pub fn accept(&mut self, seq: u16) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.recov_seq_num = seq;
            self.history = 1;
            self.passed_frames = self.passed_frames.saturating_add(1);
            return true;
        }
        // Modular signed 16-bit difference relative to recov_seq_num
        #[cfg(verus_keep_ghost)]
        let delta = #[verifier::truncate]
        (seq.wrapping_sub(self.recov_seq_num) as i16);
        #[cfg(not(verus_keep_ghost))]
        let delta = seq.wrapping_sub(self.recov_seq_num) as i16;
        if delta > 0 {
            let shift = delta as u32;
            if shift >= self.history_len as u32 {
                // IEEE 802.1CB §7.4.3.4.3: discard rogue packet without altering state
                self.rogue_packets = self.rogue_packets.saturating_add(1);
                return false;
            }
            if delta > 1 {
                self.out_of_order_frames = self.out_of_order_frames.saturating_add(1);
            }
            let mut next_hist = (self.history << shift) | 1;
            if self.history_len < 64 {
                #[cfg(verus_keep_ghost)]
                proof! {
                    lemma_history_mask(self.history_len);
                }
                next_hist &= (1u64 << self.history_len) - 1;
            }
            self.history = next_hist;
            self.recov_seq_num = seq;
            self.passed_frames = self.passed_frames.saturating_add(1);
            true
        } else {
            let back = delta.unsigned_abs() as u32;
            if back >= self.history_len as u32 {
                self.rogue_packets = self.rogue_packets.saturating_add(1);
                false
            } else {
                let mask = 1u64 << back;
                if (self.history & mask) != 0 {
                    self.discarded_duplicates = self.discarded_duplicates.saturating_add(1);
                    false
                } else {
                    self.history |= mask;
                    self.out_of_order_frames = self.out_of_order_frames.saturating_add(1);
                    self.passed_frames = self.passed_frames.saturating_add(1);
                    true
                }
            }
        }
    }

    #[must_use]
    pub const fn passed_frames(&self) -> u64 {
        self.passed_frames
    }

    #[must_use]
    pub const fn discarded_duplicates(&self) -> u64 {
        self.discarded_duplicates
    }

    #[must_use]
    pub const fn out_of_order_frames(&self) -> u64 {
        self.out_of_order_frames
    }

    #[must_use]
    pub const fn rogue_packets(&self) -> u64 {
        self.rogue_packets
    }
}

/// Maps a DDS `TransportPriorityQos` (`i32`) to an IEEE 802.1Q PCP (`0..=7`) and DSCP (`0..=63`).
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret.0 <= 7u8,
        ret.1.0 <= 63u8,
        ret.0 == ret.1.0 / 8u8,
        transport_priority < 0i32 ==> ret.1.0 == 0u8,
        transport_priority > 63i32 ==> ret.1.0 == 63u8,
        0i32 <= transport_priority && transport_priority <= 63i32 ==> ret.1.0 == transport_priority as u8,
))]
pub const fn priority_to_pcp_dscp(transport_priority: i32) -> (u8, Dscp) {
    let clamped = if transport_priority < 0 {
        0u8
    } else if transport_priority > 63 {
        63u8
    } else {
        transport_priority as u8
    };
    let pcp = clamped / 8;
    (pcp, Dscp(clamped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlan_dscp_and_ethernet_roundtrip() {
        assert_eq!(VlanTag::new(8, false, 10), Err(ReturnCode::BadParameter));
        assert_eq!(VlanTag::new(5, false, 4095), Err(ReturnCode::BadParameter));
        assert_eq!(Dscp::new(64), Err(ReturnCode::BadParameter));
        let dscp = Dscp::new(46).unwrap();
        assert_eq!(dscp.0, 46);

        let tag = VlanTag::new(6, true, 123).unwrap();
        assert_eq!(VlanTag::from_tci(tag.to_tci()), tag);

        let hdr = EthernetVlanHeader {
            dst_mac: MacAddress([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]),
            src_mac: MacAddress([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            vlan: tag,
            inner_ethertype: ETHERTYPE_RTPS_RAW,
        };
        let mut buf = [0u8; 32];
        let mut w = SliceWriter::new(&mut buf, false);
        hdr.encode(&mut w).unwrap();
        assert_eq!(w.position(), EthernetVlanHeader::WIRE_LEN);
        let mut r = SliceReader::new(w.written(), false);
        assert_eq!(EthernetVlanHeader::decode(&mut r).unwrap(), hdr);

        // Error paths: reserved VID 4095 on encode/decode, wrong TPID, truncated buffer
        let bad_vid = EthernetVlanHeader {
            vlan: VlanTag {
                pcp: 0,
                dei: false,
                vid: 4095,
            },
            ..hdr
        };
        assert_eq!(
            bad_vid.encode(&mut SliceWriter::new(&mut buf, false)),
            Err(ReturnCode::BadParameter)
        );
        buf[14] = 0x0f;
        buf[15] = 0xff;
        assert_eq!(
            EthernetVlanHeader::decode(&mut SliceReader::new(&buf[..18], false)),
            Err(ReturnCode::BadParameter)
        );
        let bad = [0u8; 18];
        assert_eq!(
            EthernetVlanHeader::decode(&mut SliceReader::new(&bad, false)),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            EthernetVlanHeader::decode(&mut SliceReader::new(&[0u8; 8], false)),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            EthernetVlanHeader::decode(&mut SliceReader::new(&[0u8; 12], false)),
            Err(ReturnCode::BadParameter)
        );
        let mut short_tpid = [0u8; 14];
        short_tpid[12] = 0x81;
        short_tpid[13] = 0x00;
        assert_eq!(
            EthernetVlanHeader::decode(&mut SliceReader::new(&short_tpid, false)),
            Err(ReturnCode::BadParameter)
        );
        let mut short_tci = [0u8; 16];
        short_tci[12] = 0x81;
        short_tci[13] = 0x00;
        assert_eq!(
            EthernetVlanHeader::decode(&mut SliceReader::new(&short_tci, false)),
            Err(ReturnCode::BadParameter)
        );
    }

    #[test]
    fn traffic_spec_and_network_reqs() {
        let mut ts = TrafficSpecification {
            periodicity: Duration::new(0, 2_000_000).unwrap(),
            samples_per_period: 1,
            max_bytes_per_sample: 1000,
            transmission_selection: TransmissionSelectionAlgorithm::StrictPriority,
            time_aware: Some(TimeAware {
                earliest_transmit_offset_ns: 0,
                latest_transmit_offset_ns: 1_999_999,
                jitter_ns: 5000,
            }),
        };
        assert_eq!(ts.validate_and_bps().unwrap(), 4_000_000);

        // latest == periodicity_ns must be rejected (IEEE 802.1Qcc)
        ts.time_aware.as_mut().unwrap().latest_transmit_offset_ns = 2_000_000;
        assert_eq!(ts.validate_and_bps(), Err(ReturnCode::InconsistentPolicy));
        // jitter > (latest - earliest) must be rejected
        ts.time_aware = Some(TimeAware {
            earliest_transmit_offset_ns: 100,
            latest_transmit_offset_ns: 500,
            jitter_ns: 500,
        });
        assert_eq!(ts.validate_and_bps(), Err(ReturnCode::InconsistentPolicy));
        ts.time_aware = Some(TimeAware {
            earliest_transmit_offset_ns: 200,
            latest_transmit_offset_ns: 100,
            jitter_ns: 0,
        });
        assert_eq!(ts.validate_and_bps(), Err(ReturnCode::InconsistentPolicy));
        ts.time_aware = None;
        ts.samples_per_period = 0;
        assert_eq!(ts.validate_and_bps(), Err(ReturnCode::BadParameter));
        ts.samples_per_period = 1;
        ts.periodicity = Duration::INFINITE;
        assert_eq!(ts.validate_and_bps(), Err(ReturnCode::BadParameter));
        // Low-rate stream rounds up to >= 1 bps (ceiling division)
        ts.periodicity = Duration::new(100, 0).unwrap();
        assert_eq!(ts.validate_and_bps().unwrap(), 80);

        ts.periodicity = Duration::new(0, 1).unwrap();
        ts.max_bytes_per_sample = u16::MAX;
        ts.samples_per_period = u16::MAX;
        assert_eq!(ts.validate_and_bps(), Err(ReturnCode::OutOfResources));

        assert_eq!(
            NetworkRequirements {
                num_seamless_trees: 0,
                max_latency_ns: 100
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );
        assert!(
            NetworkRequirements {
                num_seamless_trees: 2,
                max_latency_ns: 2_000_000
            }
            .validate()
            .is_ok()
        );

        assert_eq!(priority_to_pcp_dscp(-10), (0, Dscp(0)));
        assert_eq!(priority_to_pcp_dscp(46), (5, Dscp(46)));
        assert_eq!(priority_to_pcp_dscp(200), (7, Dscp(63)));
    }

    #[test]
    fn frer_vector_recovery_ieee_8021cb_compliance() {
        assert_eq!(FrerRecoveryWindow::new(1), Err(ReturnCode::BadParameter));
        assert_eq!(FrerRecoveryWindow::new(65), Err(ReturnCode::BadParameter));

        let mut win = FrerRecoveryWindow::new(16).unwrap();
        assert!(win.accept(100));
        assert!(!win.accept(100)); // dup from tree 2
        assert!(win.accept(102)); // forward gap (delta=2) -> out_of_order++
        assert!(win.accept(101)); // late out-of-order accepted -> out_of_order++
        assert!(!win.accept(101)); // dup
        // Rogue packets (both stale <= -16 and forward >= +16) must be discarded without teleporting!
        assert!(!win.accept(50));
        assert!(!win.accept(200));
        assert!(!win.accept(100u16.wrapping_add(32768))); // BUG-001 i16::MIN regression
        // Normal frame 103 must STILL be accepted (recov_seq_num was NOT corrupted by rogue 200!)
        assert!(win.accept(103));
        assert!(!win.accept(103u16 + 16)); // exact shift == history_len boundary is rogue
        assert!(win.accept(103u16 + 15)); // max valid shift == history_len - 1 (now recov = 118)
        assert!(win.accept(118u16 - 14)); // unseen backward delta 14 accepted
        assert!(!win.accept(118u16 - 16)); // exact stale rogue boundary
        assert_eq!(win.passed_frames(), 6);
        assert_eq!(win.discarded_duplicates(), 2);
        assert_eq!(win.out_of_order_frames(), 4);
        assert_eq!(win.rogue_packets(), 5);

        // Reset + u16 wraparound + history_len = 64 branch
        win.reset();
        assert!(win.accept(65_534));
        assert!(win.accept(65_535));
        assert!(win.accept(0));
        assert!(!win.accept(65_535));

        let mut win64 = FrerRecoveryWindow::new(64).unwrap();
        assert!(win64.accept(1));
        assert!(win64.accept(2));
    }
}
