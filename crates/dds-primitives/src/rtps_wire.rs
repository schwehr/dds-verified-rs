// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! Normative DDSI-RTPS 2.5 (`formal/22-09-01`) wire header, submessage header,
//! `SubmessageId`, and UDP port-mapping arithmetic (§9.6.2).

#![forbid(unsafe_code)]

use crate::cdr::{SliceReader, SliceWriter};
use crate::error::{DdsResult, ReturnCode};
use crate::guid::GuidPrefix;
#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RTPS_MAGIC: [u8; 4] = *b"RTPS";
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DEFAULT_PB: u16 = 7400;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DEFAULT_DG: u16 = 250;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DEFAULT_PG: u16 = 2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DEFAULT_D0: u16 = 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DEFAULT_D1: u16 = 10;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DEFAULT_D2: u16 = 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DEFAULT_D3: u16 = 11;

/// RTPS `ProtocolVersion_t`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ProtocolVersion {
    pub major: u8,
    pub minor: u8,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl ProtocolVersion {
    pub const V2_5: Self = Self { major: 2, minor: 5 };
}

/// RTPS `VendorId_t` (2 octets).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct VendorId(pub [u8; 2]);

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl VendorId {
    pub const UNKNOWN: Self = Self([0x00, 0x00]);
    /// Experimental / unassigned vendor ID `0x01ff` for `dds-verified-rs`.
    pub const DDS_VERIFIED_RS: Self = Self([0x01, 0xff]);
}

/// Normative 20-byte RTPS 2.5 `Header` (§9.4.5.1).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct RtpsHeader {
    pub version: ProtocolVersion,
    pub vendor_id: VendorId,
    pub guid_prefix: GuidPrefix,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl RtpsHeader {
    pub const WIRE_LEN: usize = 20;

    #[must_use]
    pub const fn new(guid_prefix: GuidPrefix) -> Self {
        Self {
            version: ProtocolVersion::V2_5,
            vendor_id: VendorId::DDS_VERIFIED_RS,
            guid_prefix,
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(w).spec_inv(),
        ensures
            final(w).spec_inv(),
            match ret {
                Ok(()) => final(w).spec_pos() == old(w).spec_pos() + 20usize,
                Err(_) => final(w).spec_pos() == old(w).spec_pos(),
            }
    ))]
    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        let p = self.guid_prefix.0;
        let raw = [
            RTPS_MAGIC[0],
            RTPS_MAGIC[1],
            RTPS_MAGIC[2],
            RTPS_MAGIC[3],
            self.version.major,
            self.version.minor,
            self.vendor_id.0[0],
            self.vendor_id.0[1],
            p[0],
            p[1],
            p[2],
            p[3],
            p[4],
            p[5],
            p[6],
            p[7],
            p[8],
            p[9],
            p[10],
            p[11],
        ];
        w.write_bytes(&raw)
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(r).spec_inv(),
        ensures
            final(r).spec_inv(),
            match ret {
                Ok(h) => h.version.major == 2u8
                    && final(r).spec_pos() == old(r).spec_pos() + 20usize,
                Err(_) => final(r).spec_pos() == old(r).spec_pos(),
            }
    ))]
    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let saved = r.position();
        let raw = r.read_array::<20>()?;
        if raw[0] != RTPS_MAGIC[0]
            || raw[1] != RTPS_MAGIC[1]
            || raw[2] != RTPS_MAGIC[2]
            || raw[3] != RTPS_MAGIC[3]
        {
            r.rewind(saved);
            return Err(ReturnCode::BadParameter);
        }
        // RTPS 2.5 §8.3.6.2: major version must match 2; minor versions are backward-compatible.
        if raw[4] != 2 {
            r.rewind(saved);
            return Err(ReturnCode::Unsupported);
        }
        Ok(Self {
            version: ProtocolVersion {
                major: raw[4],
                minor: raw[5],
            },
            vendor_id: VendorId([raw[6], raw[7]]),
            guid_prefix: GuidPrefix([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15], raw[16],
                raw[17], raw[18], raw[19],
            ]),
        })
    }
}

/// Normative RTPS 2.5 `SubmessageKind` (§9.4.5.1.1).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum SubmessageId {
    Pad = 0x01,
    AckNack = 0x06,
    Heartbeat = 0x07,
    Gap = 0x08,
    InfoTs = 0x09,
    InfoSrc = 0x0c,
    InfoReplyIp4 = 0x0d,
    InfoDst = 0x0e,
    InfoReply = 0x0f,
    NackFrag = 0x12,
    HeartbeatFrag = 0x13,
    Data = 0x15,
    DataFrag = 0x16,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl SubmessageId {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Pad),
            0x06 => Some(Self::AckNack),
            0x07 => Some(Self::Heartbeat),
            0x08 => Some(Self::Gap),
            0x09 => Some(Self::InfoTs),
            0x0c => Some(Self::InfoSrc),
            0x0d => Some(Self::InfoReplyIp4),
            0x0e => Some(Self::InfoDst),
            0x0f => Some(Self::InfoReply),
            0x12 => Some(Self::NackFrag),
            0x13 => Some(Self::HeartbeatFrag),
            0x15 => Some(Self::Data),
            0x16 => Some(Self::DataFrag),
            _ => None,
        }
    }
}

/// 4-byte RTPS `SubmessageHeader` (`submessageId`, `flags`, `octetsToNextHeader`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct SubmessageHeader {
    pub id_raw: u8,
    pub flags: u8,
    pub octets_to_next_header: u16,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl SubmessageHeader {
    pub const WIRE_LEN: usize = 4;
    pub const FLAG_ENDIANNESS: u8 = 0x01;

    #[must_use]
    pub const fn new(id: SubmessageId, flags: u8, octets_to_next_header: u16) -> Self {
        Self {
            id_raw: id as u8,
            flags,
            octets_to_next_header,
        }
    }

    #[must_use]
    pub const fn kind(self) -> Option<SubmessageId> {
        SubmessageId::from_u8(self.id_raw)
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret <==> ((self.flags & 0x01u8) != 0u8)
    ))]
    pub const fn is_little_endian(self) -> bool {
        (self.flags & Self::FLAG_ENDIANNESS) != 0
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(w).spec_inv(),
        ensures
            final(w).spec_inv(),
            match ret {
                Ok(()) => (self.octets_to_next_header == 0u16 || self.octets_to_next_header % 4u16 == 0u16)
                    && final(w).spec_pos() == old(w).spec_pos() + 4usize,
                Err(_) => final(w).spec_pos() == old(w).spec_pos(),
            }
    ))]
    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        #[allow(clippy::manual_is_multiple_of)]
        if self.octets_to_next_header != 0 && (self.octets_to_next_header % 4) != 0 {
            return Err(ReturnCode::BadParameter);
        }
        let len_bytes = if self.is_little_endian() {
            self.octets_to_next_header.to_le_bytes()
        } else {
            self.octets_to_next_header.to_be_bytes()
        };
        w.write_bytes(&[self.id_raw, self.flags, len_bytes[0], len_bytes[1]])
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(r).spec_inv(),
        ensures
            final(r).spec_inv(),
            match ret {
                Ok(sh) => (sh.octets_to_next_header == 0u16 || sh.octets_to_next_header % 4u16 == 0u16)
                    && final(r).spec_pos() == old(r).spec_pos() + 4usize,
                Err(_) => final(r).spec_pos() == old(r).spec_pos(),
            }
    ))]
    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let saved = r.position();
        let b = r.read_array::<4>()?;
        let le = (b[1] & Self::FLAG_ENDIANNESS) != 0;
        let len = if le {
            u16::from_le_bytes([b[2], b[3]])
        } else {
            u16::from_be_bytes([b[2], b[3]])
        };
        // RTPS §9.4.5.1.3: octetsToNextHeader must be a multiple of 4 (or 0 meaning end of msg)
        if len != 0 && (len % 4) != 0 {
            r.rewind(saved);
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            id_raw: b[0],
            flags: b[1],
            octets_to_next_header: len,
        })
    }
}

/// Normative RTPS 2.5 §9.6.2 UDP port-numbering parameters and overflow-checked calculators.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct UdpPortConfig {
    pub pb: u16,
    pub dg: u16,
    pub pg: u16,
    pub d0: u16,
    pub d1: u16,
    pub d2: u16,
    pub d3: u16,
}

impl Default for UdpPortConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    proof fn lemma_port_u64_bound(pb: u16, dg: u16, dom: i32, d_off: u16, pg: u16, part: u16)
        requires
            dom >= 0i32,
        ensures
            (pb as u64) + (dg as u64) * (dom as u64) + (d_off as u64) + (pg as u64) * (part as u64)
                <= 65535u64 + 65535u64 * 2_147_483_647u64 + 65535u64 + 65535u64 * 65535u64,
    {
        assert((pb as u64) + (dg as u64) * (dom as u64) + (d_off as u64) + (pg as u64) * (part as u64)
            <= 65535u64 + 65535u64 * 2_147_483_647u64 + 65535u64 + 65535u64 * 65535u64)
            by (nonlinear_arith)
            requires dom >= 0i32;
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl UdpPortConfig {
    pub const DEFAULT: Self = Self {
        pb: DEFAULT_PB,
        dg: DEFAULT_DG,
        pg: DEFAULT_PG,
        d0: DEFAULT_D0,
        d1: DEFAULT_D1,
        d2: DEFAULT_D2,
        d3: DEFAULT_D3,
    };

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(port) => domain_id >= 0i32
                    && port as int == (self.pb as int) + (self.dg as int) * (domain_id as int) + (self.d0 as int),
                Err(rc) => (rc == ReturnCode::BadParameter && domain_id < 0i32)
                    || (rc == ReturnCode::OutOfResources && domain_id >= 0i32
                        && (self.pb as int) + (self.dg as int) * (domain_id as int) + (self.d0 as int) > u16::MAX as int),
            }
    ))]
    pub const fn discovery_multicast_port(self, domain_id: i32) -> DdsResult<u16> {
        if domain_id < 0 {
            return Err(ReturnCode::BadParameter);
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_port_u64_bound(self.pb, self.dg, domain_id, self.d0, 0u16, 0u16);
        }
        let sum = (self.pb as u64) + (self.dg as u64) * (domain_id as u64) + (self.d0 as u64);
        if sum > u16::MAX as u64 {
            Err(ReturnCode::OutOfResources)
        } else {
            Ok(sum as u16)
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(port) => domain_id >= 0i32
                    && port as int == (self.pb as int)
                        + (self.dg as int) * (domain_id as int)
                        + (self.d1 as int)
                        + (self.pg as int) * (participant_id as int),
                Err(rc) => (rc == ReturnCode::BadParameter && domain_id < 0i32)
                    || (rc == ReturnCode::OutOfResources && domain_id >= 0i32
                        && (self.pb as int) + (self.dg as int) * (domain_id as int) + (self.d1 as int) + (self.pg as int) * (participant_id as int) > u16::MAX as int),
            }
    ))]
    pub const fn discovery_unicast_port(
        self,
        domain_id: i32,
        participant_id: u16,
    ) -> DdsResult<u16> {
        if domain_id < 0 {
            return Err(ReturnCode::BadParameter);
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_port_u64_bound(self.pb, self.dg, domain_id, self.d1, self.pg, participant_id);
        }
        let sum = (self.pb as u64)
            + (self.dg as u64) * (domain_id as u64)
            + (self.d1 as u64)
            + (self.pg as u64) * (participant_id as u64);
        if sum > u16::MAX as u64 {
            Err(ReturnCode::OutOfResources)
        } else {
            Ok(sum as u16)
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(port) => domain_id >= 0i32
                    && port as int == (self.pb as int) + (self.dg as int) * (domain_id as int) + (self.d2 as int),
                Err(rc) => (rc == ReturnCode::BadParameter && domain_id < 0i32)
                    || (rc == ReturnCode::OutOfResources && domain_id >= 0i32
                        && (self.pb as int) + (self.dg as int) * (domain_id as int) + (self.d2 as int) > u16::MAX as int),
            }
    ))]
    pub const fn user_multicast_port(self, domain_id: i32) -> DdsResult<u16> {
        if domain_id < 0 {
            return Err(ReturnCode::BadParameter);
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_port_u64_bound(self.pb, self.dg, domain_id, self.d2, 0u16, 0u16);
        }
        let sum = (self.pb as u64) + (self.dg as u64) * (domain_id as u64) + (self.d2 as u64);
        if sum > u16::MAX as u64 {
            Err(ReturnCode::OutOfResources)
        } else {
            Ok(sum as u16)
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(port) => domain_id >= 0i32
                    && port as int == (self.pb as int)
                        + (self.dg as int) * (domain_id as int)
                        + (self.d3 as int)
                        + (self.pg as int) * (participant_id as int),
                Err(rc) => (rc == ReturnCode::BadParameter && domain_id < 0i32)
                    || (rc == ReturnCode::OutOfResources && domain_id >= 0i32
                        && (self.pb as int) + (self.dg as int) * (domain_id as int) + (self.d3 as int) + (self.pg as int) * (participant_id as int) > u16::MAX as int),
            }
    ))]
    pub const fn user_unicast_port(self, domain_id: i32, participant_id: u16) -> DdsResult<u16> {
        if domain_id < 0 {
            return Err(ReturnCode::BadParameter);
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_port_u64_bound(self.pb, self.dg, domain_id, self.d3, self.pg, participant_id);
        }
        let sum = (self.pb as u64)
            + (self.dg as u64) * (domain_id as u64)
            + (self.d3 as u64)
            + (self.pg as u64) * (participant_id as u64);
        if sum > u16::MAX as u64 {
            Err(ReturnCode::OutOfResources)
        } else {
            Ok(sum as u16)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtps_header_and_submessage_roundtrip() {
        let hdr = RtpsHeader::new(GuidPrefix([0xaa; 12]));
        let mut buf = [0u8; 32];
        let mut w = SliceWriter::new(&mut buf, true);
        hdr.encode(&mut w).unwrap();
        assert_eq!(w.position(), RtpsHeader::WIRE_LEN);

        let sub_le =
            SubmessageHeader::new(SubmessageId::Data, SubmessageHeader::FLAG_ENDIANNESS, 24);
        sub_le.encode(&mut w).unwrap();
        let sub_be = SubmessageHeader::new(SubmessageId::Heartbeat, 0, 28);
        sub_be.encode(&mut w).unwrap();

        let mut r = SliceReader::new(w.written(), false);
        assert_eq!(RtpsHeader::decode(&mut r).unwrap(), hdr);
        let d_le = SubmessageHeader::decode(&mut r).unwrap();
        assert_eq!(d_le.kind(), Some(SubmessageId::Data));
        assert!(d_le.is_little_endian());
        assert_eq!(d_le.octets_to_next_header, 24);
        let d_be = SubmessageHeader::decode(&mut r).unwrap();
        assert_eq!(d_be.kind(), Some(SubmessageId::Heartbeat));
        assert!(!d_be.is_little_endian());
        assert_eq!(d_be.octets_to_next_header, 28);

        // Bad magic, old version (<2), future major (>2), short buffer, unaligned submessage
        let mut r_bad = SliceReader::new(b"NOPE1234567890123456", true);
        assert_eq!(
            RtpsHeader::decode(&mut r_bad),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(r_bad.position(), 0);
        assert_eq!(
            RtpsHeader::decode(&mut SliceReader::new(
                b"RTPS\x01\x00\x00\x00aaaaaaaaaaaa",
                true
            )),
            Err(ReturnCode::Unsupported)
        );
        assert_eq!(
            RtpsHeader::decode(&mut SliceReader::new(
                b"RTPS\x03\x00\x00\x00aaaaaaaaaaaa",
                true
            )),
            Err(ReturnCode::Unsupported)
        );
        assert_eq!(
            RtpsHeader::decode(&mut SliceReader::new(b"RTPS", true)),
            Err(ReturnCode::BadParameter)
        );
        let mut tiny = [0u8; 3];
        assert_eq!(
            hdr.encode(&mut SliceWriter::new(&mut tiny, true)),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            SubmessageHeader::new(SubmessageId::Data, 1, 3)
                .encode(&mut SliceWriter::new(&mut buf, true)),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            sub_le.encode(&mut SliceWriter::new(&mut tiny, true)),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            SubmessageHeader::decode(&mut SliceReader::new(&[0x15, 0x01, 0x03, 0x00], true)),
            Err(ReturnCode::BadParameter)
        );
        for raw in [
            0x01u8, 0x06, 0x07, 0x08, 0x09, 0x0c, 0x0d, 0x0e, 0x0f, 0x12, 0x13, 0x15, 0x16,
        ] {
            assert!(SubmessageId::from_u8(raw).is_some());
        }
        assert_eq!(SubmessageId::from_u8(0xff), None);
    }

    #[test]
    fn rtps_udp_port_formulas() {
        let cfg = UdpPortConfig::default();
        assert_eq!(cfg.discovery_multicast_port(0).unwrap(), 7400);
        assert_eq!(cfg.discovery_unicast_port(0, 0).unwrap(), 7410);
        assert_eq!(cfg.discovery_unicast_port(0, 1).unwrap(), 7412);
        assert_eq!(cfg.user_multicast_port(0).unwrap(), 7401);
        assert_eq!(cfg.user_unicast_port(0, 0).unwrap(), 7411);
        assert_eq!(cfg.user_unicast_port(1, 2).unwrap(), 7400 + 250 + 11 + 4);

        assert_eq!(
            cfg.discovery_multicast_port(-1),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            cfg.discovery_unicast_port(-1, 0),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(cfg.user_multicast_port(-1), Err(ReturnCode::BadParameter));
        assert_eq!(cfg.user_unicast_port(-1, 0), Err(ReturnCode::BadParameter));

        assert_eq!(
            cfg.discovery_multicast_port(300),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            cfg.discovery_unicast_port(300, 0),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            cfg.user_multicast_port(300),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            cfg.user_unicast_port(300, 0),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            cfg.discovery_multicast_port(i32::MAX),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            cfg.discovery_unicast_port(i32::MAX, 0),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            cfg.user_multicast_port(i32::MAX),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            cfg.user_unicast_port(i32::MAX, 0),
            Err(ReturnCode::OutOfResources)
        );
        let huge = UdpPortConfig {
            pg: u16::MAX,
            ..cfg
        };
        assert_eq!(
            huge.discovery_unicast_port(0, 100),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            huge.user_unicast_port(0, 100),
            Err(ReturnCode::OutOfResources)
        );
        let huge_pb = UdpPortConfig {
            pb: u16::MAX,
            d0: 10,
            d1: 10,
            d2: 10,
            d3: 10,
            ..cfg
        };
        assert_eq!(
            huge_pb.discovery_multicast_port(0),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            huge_pb.discovery_unicast_port(0, 0),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            huge_pb.user_multicast_port(0),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            huge_pb.user_unicast_port(0, 0),
            Err(ReturnCode::OutOfResources)
        );
    }
}
