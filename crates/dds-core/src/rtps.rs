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

//! Full DDSI-RTPS 2.5 (`formal/22-09-01` §8.4 & §9.4) wire message codec (`SliceReader` /
//! `SliceWriter`), `ParameterList`, `Locator`, and `Stateless` / `Stateful` endpoints.

#![forbid(unsafe_code)]

use dds_primitives::{
    DdsResult, DurabilityKind, Duration, EntityId, FragmentNumberSet, Guid, GuidPrefix,
    LivelinessKind, OwnershipKind, ParameterHeader, ProtocolVersion, ReliabilityKind, ReturnCode,
    RtpsHeader, SequenceNumber, SequenceNumberSet, SliceReader, SliceWriter, SubmessageHeader,
    SubmessageId, Time, VendorId, align_up,
};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum parameters decoded in a single PL_CDR `ParameterList` (bounds untrusted wire input).
pub const MAX_PARAMETER_LIST_ITEMS: usize = 128;

/// Maximum submessages decoded from a single RTPS datagram.
pub const MAX_RTPS_SUBMESSAGES: usize = 256;

/// RTPS 2.5 Table 9.6 `PID_FLAG_MUST_UNDERSTAND` bit.
pub const PID_FLAG_MUST_UNDERSTAND: u16 = 0x4000;

/// Normative RTPS 2.5 `ParameterId` values (§9.6.2, Table 9.14 & 9.18).
pub mod pid {
    pub const PAD: u16 = 0x0000;
    pub const SENTINEL: u16 = 0x0001;
    pub const PARTICIPANT_LEASE_DURATION: u16 = 0x0002;
    pub const TOPIC_NAME: u16 = 0x0005;
    pub const TYPE_NAME: u16 = 0x0007;
    pub const PROTOCOL_VERSION: u16 = 0x0015;
    pub const VENDOR_ID: u16 = 0x0016;
    pub const RELIABILITY: u16 = 0x001a;
    pub const LIVELINESS: u16 = 0x001b;
    pub const DURABILITY: u16 = 0x001d;
    pub const OWNERSHIP: u16 = 0x001f;
    pub const PRESENTATION: u16 = 0x0021;
    pub const DEADLINE: u16 = 0x0023;
    pub const DESTINATION_ORDER: u16 = 0x0025;
    pub const LATENCY_BUDGET: u16 = 0x0027;
    pub const OWNERSHIP_STRENGTH: u16 = 0x0006;
    pub const UNICAST_LOCATOR: u16 = 0x002f;
    pub const MULTICAST_LOCATOR: u16 = 0x0030;
    pub const DEFAULT_UNICAST_LOCATOR: u16 = 0x0031;
    pub const METATRAFFIC_UNICAST_LOCATOR: u16 = 0x0032;
    pub const METATRAFFIC_MULTICAST_LOCATOR: u16 = 0x0033;
    pub const PARTICIPANT_GUID: u16 = 0x0050;
    pub const BUILTIN_ENDPOINT_SET: u16 = 0x0058;
    pub const ENDPOINT_GUID: u16 = 0x005a;
    pub const ENTITY_NAME: u16 = 0x0062;
    pub const KEY_HASH: u16 = 0x0070;
    pub const STATUS_INFO: u16 = 0x0071;
    pub const PARTITION: u16 = 0x0029;
}

/// Normative RTPS 2.5 `Locator_t` (`kind: i32, port: u32, address: [u8; 16]`, 24 bytes).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Locator {
    pub kind: i32,
    pub port: u32,
    pub address: [u8; 16],
}

impl Locator {
    pub const KIND_INVALID: i32 = -1;
    pub const KIND_RESERVED: i32 = 0;
    pub const KIND_UDPV4: i32 = 1;
    pub const KIND_UDPV6: i32 = 2;
    pub const WIRE_LEN: usize = 24;

    pub const INVALID: Self = Self {
        kind: Self::KIND_INVALID,
        port: 0,
        address: [0u8; 16],
    };

    /// Constructs a `LOCATOR_KIND_UDPV4` with IPv4 octets in the last 4 bytes (`address[12..16]`).
    #[must_use]
    pub const fn from_ipv4(ip: [u8; 4], port: u32) -> Self {
        Self {
            kind: Self::KIND_UDPV4,
            port,
            address: [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, ip[0], ip[1], ip[2], ip[3],
            ],
        }
    }

    #[must_use]
    pub const fn from_ipv6(ip: [u8; 16], port: u32) -> Self {
        Self {
            kind: Self::KIND_UDPV6,
            port,
            address: ip,
        }
    }

    #[must_use]
    pub const fn ipv4_octets(&self) -> Option<[u8; 4]> {
        if self.kind == Self::KIND_UDPV4 {
            Some([
                self.address[12],
                self.address[13],
                self.address[14],
                self.address[15],
            ])
        } else {
            None
        }
    }

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        w.write_i32(self.kind)?;
        w.write_u32(self.port)?;
        w.write_bytes(&self.address)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let kind = r.read_i32()?;
        let port = r.read_u32()?;
        let address = r.read_array::<16>()?;
        Ok(Self {
            kind,
            port,
            address,
        })
    }
}

/// Typed `ParameterList` entry encoded in PL_CDR (`pid: u16, length: u16, value_bytes`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParameterValue {
    pub pid: u16,
    pub value: Vec<u8>,
}

/// Bounded RTPS 2.5 `ParameterList` (PL_CDR) container terminated by `PID_SENTINEL`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ParameterList {
    pub params: Vec<ParameterValue>,
}

impl ParameterList {
    #[must_use]
    pub fn new() -> Self {
        Self { params: Vec::new() }
    }

    pub fn push(&mut self, pid_val: u16, value: Vec<u8>) -> DdsResult<()> {
        if pid_val == pid::SENTINEL {
            return Err(ReturnCode::BadParameter);
        }
        let aligned = align_up(value.len(), 4)?;
        if aligned > 65_532 || self.params.len() >= MAX_PARAMETER_LIST_ITEMS {
            return Err(ReturnCode::OutOfResources);
        }
        self.params.push(ParameterValue {
            pid: pid_val,
            value,
        });
        Ok(())
    }

    #[must_use]
    pub fn find(&self, pid_val: u16) -> Option<&[u8]> {
        self.params
            .iter()
            .find(|p| p.pid == pid_val)
            .map(|p| p.value.as_slice())
    }

    /// Rejects any parameter bearing `PID_FLAG_MUST_UNDERSTAND` (`0x4000`) not in `known_pids`.
    pub fn reject_unknown_must_understand(&self, known_pids: &[u16]) -> DdsResult<()> {
        for p in &self.params {
            if (p.pid & PID_FLAG_MUST_UNDERSTAND) != 0 && !known_pids.contains(&p.pid) {
                return Err(ReturnCode::BadParameter);
            }
        }
        Ok(())
    }

    pub fn push_guid(&mut self, pid_val: u16, guid: Guid) -> DdsResult<()> {
        self.push(pid_val, guid.to_bytes().to_vec())
    }

    pub fn push_string(&mut self, pid_val: u16, s: &str, le: bool) -> DdsResult<()> {
        let Ok(str_len) = u32::try_from(s.len().saturating_add(1)) else {
            return Err(ReturnCode::BadParameter);
        };
        let aligned = align_up(4usize.saturating_add(str_len as usize), 4)?;
        let mut buf = vec![0u8; aligned];
        let mut w = SliceWriter::new(&mut buf, le);
        w.write_str(s)?;
        w.align(4)?;
        self.push(pid_val, buf)
    }

    pub fn push_locator(&mut self, pid_val: u16, loc: Locator, le: bool) -> DdsResult<()> {
        let mut buf = [0u8; Locator::WIRE_LEN];
        let mut w = SliceWriter::new(&mut buf, le);
        loc.encode(&mut w)?;
        self.push(pid_val, buf.to_vec())
    }

    /// Encodes `Duration_t` per RTPS 2.5 §9.3.2.3 as NTP `(seconds: i32, fraction: u32)`.
    pub fn push_duration(&mut self, pid_val: u16, d: Duration, le: bool) -> DdsResult<()> {
        let (sec, frac) = d.to_rtps_wire()?;
        let mut buf = [0u8; 8];
        let mut w = SliceWriter::new(&mut buf, le);
        w.write_i32(sec)?;
        w.write_u32(frac)?;
        self.push(pid_val, buf.to_vec())
    }

    /// Decodes an 8-byte RTPS 2.5 §9.3.2.3 `Duration_t` NTP `(seconds, fraction)` payload.
    pub fn decode_duration(bytes: &[u8], le: bool) -> DdsResult<Duration> {
        if bytes.len() < 8 {
            return Err(ReturnCode::BadParameter);
        }
        let mut r = SliceReader::new(bytes, le);
        let sec = r.read_i32()?;
        let frac = r.read_u32()?;
        Duration::from_rtps_wire(sec, frac)
    }

    /// Encodes all parameters (padded to 4-byte multiples) + `PID_SENTINEL` into `out`.
    pub fn encode(&self, out: &mut Vec<u8>, le: bool) -> DdsResult<()> {
        for p in &self.params {
            let aligned_len = align_up(p.value.len(), 4)?;
            let Ok(wire_len) = u16::try_from(aligned_len) else {
                return Err(ReturnCode::OutOfResources);
            };
            let mut hbuf = [0u8; 4];
            let mut hw = SliceWriter::new(&mut hbuf, le);
            hw.write_u16(p.pid)?;
            hw.write_u16(wire_len)?;
            out.extend_from_slice(&hbuf);
            out.extend_from_slice(&p.value);
            let pad = aligned_len - p.value.len();
            if pad > 0 {
                out.resize(out.len() + pad, 0);
            }
        }
        let mut sent = [0u8; 4];
        let mut sw = SliceWriter::new(&mut sent, le);
        sw.write_u16(pid::SENTINEL)?;
        sw.write_u16(0)?;
        out.extend_from_slice(&sent);
        Ok(())
    }

    /// Decodes a `PID_SENTINEL`-terminated `ParameterList`.
    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let mut list = Self::new();
        let mut count = 0usize;
        while r.remaining() > 0 {
            if count >= MAX_PARAMETER_LIST_ITEMS {
                return Err(ReturnCode::OutOfResources);
            }
            let pid_val = r.read_u16()?;
            let length = r.read_u16()?;
            let hdr = ParameterHeader {
                pid: pid_val,
                length,
            };
            if hdr.pid == pid::SENTINEL {
                let skip = (hdr.length as usize).min(r.remaining());
                if skip > 0 {
                    let _ = r.read_bytes(skip)?;
                }
                return Ok(list);
            }
            let len = hdr.length as usize;
            if hdr.pid == pid::PAD {
                let _ = r.read_bytes(len)?;
                r.align(4)?;
            } else {
                if !len.is_multiple_of(4) {
                    return Err(ReturnCode::BadParameter);
                }
                let bytes = r.read_bytes(len)?.to_vec();
                list.params.push(ParameterValue {
                    pid: hdr.pid,
                    value: bytes,
                });
            }
            count += 1;
        }
        Err(ReturnCode::BadParameter)
    }
}

/// Encodes DDS `ReliabilityKind` using RTPS 2.5 Table 9.20 wire codes (`1=BestEffort, 2=Reliable`).
#[must_use]
pub const fn reliability_to_rtps_wire(kind: ReliabilityKind) -> i32 {
    match kind {
        ReliabilityKind::BestEffort => 1,
        ReliabilityKind::Reliable => 2,
    }
}

#[must_use]
pub const fn rtps_wire_to_reliability(code: i32) -> Option<ReliabilityKind> {
    match code {
        1 => Some(ReliabilityKind::BestEffort),
        2 => Some(ReliabilityKind::Reliable),
        _ => None,
    }
}

#[must_use]
pub const fn durability_to_rtps_wire(kind: DurabilityKind) -> i32 {
    kind as i32
}

#[must_use]
pub const fn ownership_to_rtps_wire(kind: OwnershipKind) -> i32 {
    kind as i32
}

#[must_use]
pub const fn liveliness_to_rtps_wire(kind: LivelinessKind) -> i32 {
    kind as i32
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AckNackSubmessage {
    pub final_flag: bool,
    pub reader_id: EntityId,
    pub writer_id: EntityId,
    pub reader_sn_state: SequenceNumberSet,
    pub count: i32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeartbeatSubmessage {
    pub final_flag: bool,
    pub liveliness_flag: bool,
    pub reader_id: EntityId,
    pub writer_id: EntityId,
    pub first_sn: SequenceNumber,
    pub last_sn: SequenceNumber,
    pub count: i32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GapSubmessage {
    pub reader_id: EntityId,
    pub writer_id: EntityId,
    pub gap_start: SequenceNumber,
    pub gap_list: SequenceNumberSet,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InfoTsSubmessage {
    pub timestamp: Option<Time>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InfoSrcSubmessage {
    pub protocol_version: ProtocolVersion,
    pub vendor_id: VendorId,
    pub guid_prefix: GuidPrefix,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InfoReplyIp4Submessage {
    pub unicast_locator: Locator,
    pub multicast_locator: Option<Locator>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InfoDstSubmessage {
    pub guid_prefix: GuidPrefix,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataSubmessage {
    pub extra_flags: u16,
    pub reader_id: EntityId,
    pub writer_id: EntityId,
    pub writer_sn: SequenceNumber,
    pub inline_qos: Option<ParameterList>,
    pub serialized_payload: Vec<u8>,
    pub data_flag: bool,
    pub key_flag: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataFragSubmessage {
    pub extra_flags: u16,
    pub reader_id: EntityId,
    pub writer_id: EntityId,
    pub writer_sn: SequenceNumber,
    pub fragment_starting_num: u32,
    pub fragments_in_submessage: u16,
    pub data_size: u32,
    pub fragment_size: u16,
    pub inline_qos: Option<ParameterList>,
    pub serialized_payload: Vec<u8>,
    pub key_flag: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NackFragSubmessage {
    pub reader_id: EntityId,
    pub writer_id: EntityId,
    pub writer_sn: SequenceNumber,
    pub fragment_number_state: FragmentNumberSet,
    pub count: i32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeartbeatFragSubmessage {
    pub reader_id: EntityId,
    pub writer_id: EntityId,
    pub writer_sn: SequenceNumber,
    pub last_fragment_num: u32,
    pub count: i32,
}

/// Normative DDSI-RTPS 2.5 submessage variants (§9.4.5).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RtpsSubmessage {
    Pad(Vec<u8>),
    AckNack(AckNackSubmessage),
    Heartbeat(HeartbeatSubmessage),
    Gap(GapSubmessage),
    InfoTs(InfoTsSubmessage),
    InfoSrc(InfoSrcSubmessage),
    InfoReplyIp4(InfoReplyIp4Submessage),
    InfoDst(InfoDstSubmessage),
    Data(DataSubmessage),
    DataFrag(DataFragSubmessage),
    NackFrag(NackFragSubmessage),
    HeartbeatFrag(HeartbeatFragSubmessage),
}

fn write_seq_num(w: &mut SliceWriter<'_>, sn: SequenceNumber) -> DdsResult<()> {
    w.write_i32(sn.high)?;
    w.write_u32(sn.low)
}

fn read_seq_num(r: &mut SliceReader<'_>) -> DdsResult<SequenceNumber> {
    let high = r.read_i32()?;
    let low = r.read_u32()?;
    Ok(SequenceNumber::new(high, low))
}

fn encode_seq_set(out: &mut Vec<u8>, set: &SequenceNumberSet, le: bool) -> DdsResult<()> {
    let words = set.words();
    let byte_len = 12usize + words.len() * 4;
    let mut buf = vec![0u8; byte_len];
    let mut w = SliceWriter::new(&mut buf, le);
    write_seq_num(&mut w, set.base())?;
    w.write_u32(set.num_bits())?;
    for &word in words {
        w.write_u32(word)?;
    }
    out.extend_from_slice(&buf);
    Ok(())
}

fn decode_seq_set(r: &mut SliceReader<'_>) -> DdsResult<SequenceNumberSet> {
    let base = read_seq_num(r)?;
    let num_bits = r.read_u32()?;
    if num_bits > 256 {
        return Err(ReturnCode::BadParameter);
    }
    let word_count = num_bits.div_ceil(32) as usize;
    let mut words = [0u32; 8];
    for word in words.iter_mut().take(word_count) {
        *word = r.read_u32()?;
    }
    SequenceNumberSet::from_parts(base, num_bits, &words[..word_count])
}

fn encode_frag_set(out: &mut Vec<u8>, set: &FragmentNumberSet, le: bool) -> DdsResult<()> {
    let n = set.num_words();
    let words = &set.bitmap()[..n];
    let byte_len = 8usize + words.len() * 4;
    let mut buf = vec![0u8; byte_len];
    let mut w = SliceWriter::new(&mut buf, le);
    w.write_u32(set.base())?;
    w.write_u32(set.num_bits())?;
    for &word in words {
        w.write_u32(word)?;
    }
    out.extend_from_slice(&buf);
    Ok(())
}

fn decode_frag_set(r: &mut SliceReader<'_>) -> DdsResult<FragmentNumberSet> {
    let base = r.read_u32()?;
    let num_bits = r.read_u32()?;
    if num_bits > 256 {
        return Err(ReturnCode::BadParameter);
    }
    let word_count = num_bits.div_ceil(32) as usize;
    let mut words = [0u32; 8];
    for word in words.iter_mut().take(word_count) {
        *word = r.read_u32()?;
    }
    FragmentNumberSet::from_parts(base, num_bits, &words[..word_count])
}

fn append_fixed<const N: usize>(
    out: &mut Vec<u8>,
    le: bool,
    f: impl FnOnce(&mut SliceWriter<'_>) -> DdsResult<()>,
) -> DdsResult<()> {
    let mut buf = [0u8; N];
    let written = {
        let mut w = SliceWriter::new(&mut buf, le);
        f(&mut w)?;
        w.position()
    };
    out.extend_from_slice(&buf[..written]);
    Ok(())
}

/// Complete RTPS 2.5 datagram (`RtpsHeader` + sequence of `RtpsSubmessage`s).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RtpsMessage {
    pub header: RtpsHeader,
    pub submessages: Vec<RtpsSubmessage>,
}

impl RtpsMessage {
    /// Serializes the full RTPS message with little-endian submessage payloads.
    pub fn encode(&self, little_endian: bool) -> DdsResult<Vec<u8>> {
        let mut out = Vec::with_capacity(128);
        let mut hbuf = [0u8; RtpsHeader::WIRE_LEN];
        let mut hw = SliceWriter::new(&mut hbuf, false);
        self.header.encode(&mut hw)?;
        out.extend_from_slice(&hbuf);

        let e_flag = if little_endian {
            SubmessageHeader::FLAG_ENDIANNESS
        } else {
            0
        };

        for (idx, sub) in self.submessages.iter().enumerate() {
            let is_last = idx + 1 == self.submessages.len();
            let mut body = Vec::new();
            let (id, flags): (SubmessageId, u8) = match sub {
                RtpsSubmessage::Pad(bytes) => {
                    if !bytes.len().is_multiple_of(4) {
                        return Err(ReturnCode::BadParameter);
                    }
                    body.extend_from_slice(bytes);
                    (SubmessageId::Pad, e_flag)
                }
                RtpsSubmessage::AckNack(m) => {
                    let f = e_flag | if m.final_flag { 0x02 } else { 0 };
                    append_fixed::<8>(&mut body, little_endian, |w| {
                        w.write_bytes(&m.reader_id.0)?;
                        w.write_bytes(&m.writer_id.0)
                    })?;
                    encode_seq_set(&mut body, &m.reader_sn_state, little_endian)?;
                    append_fixed::<4>(&mut body, little_endian, |w| w.write_i32(m.count))?;
                    (SubmessageId::AckNack, f)
                }
                RtpsSubmessage::Heartbeat(m) => {
                    let f = e_flag
                        | if m.final_flag { 0x02 } else { 0 }
                        | if m.liveliness_flag { 0x04 } else { 0 };
                    append_fixed::<28>(&mut body, little_endian, |w| {
                        w.write_bytes(&m.reader_id.0)?;
                        w.write_bytes(&m.writer_id.0)?;
                        write_seq_num(w, m.first_sn)?;
                        write_seq_num(w, m.last_sn)?;
                        w.write_i32(m.count)
                    })?;
                    (SubmessageId::Heartbeat, f)
                }
                RtpsSubmessage::Gap(m) => {
                    append_fixed::<16>(&mut body, little_endian, |w| {
                        w.write_bytes(&m.reader_id.0)?;
                        w.write_bytes(&m.writer_id.0)?;
                        write_seq_num(w, m.gap_start)
                    })?;
                    encode_seq_set(&mut body, &m.gap_list, little_endian)?;
                    (SubmessageId::Gap, e_flag)
                }
                RtpsSubmessage::InfoTs(m) => {
                    if let Some(ts) = m.timestamp {
                        let frac = ts.to_rtps_fraction()?;
                        append_fixed::<8>(&mut body, little_endian, |w| {
                            w.write_i32(ts.sec)?;
                            w.write_u32(frac)
                        })?;
                        (SubmessageId::InfoTs, e_flag)
                    } else {
                        (SubmessageId::InfoTs, e_flag | 0x02)
                    }
                }
                RtpsSubmessage::InfoSrc(m) => {
                    append_fixed::<20>(&mut body, little_endian, |w| {
                        w.write_u32(0)?;
                        w.write_u8(m.protocol_version.major)?;
                        w.write_u8(m.protocol_version.minor)?;
                        w.write_bytes(&m.vendor_id.0)?;
                        w.write_bytes(&m.guid_prefix.0)
                    })?;
                    (SubmessageId::InfoSrc, e_flag)
                }
                RtpsSubmessage::InfoReplyIp4(m) => {
                    let Some(uc_ip) = m.unicast_locator.ipv4_octets() else {
                        return Err(ReturnCode::BadParameter);
                    };
                    let mut f = e_flag;
                    if let Some(mc) = m.multicast_locator {
                        if mc.ipv4_octets().is_none() {
                            return Err(ReturnCode::BadParameter);
                        }
                        f |= 0x02;
                    }
                    append_fixed::<16>(&mut body, little_endian, |w| {
                        w.write_u32(u32::from_be_bytes(uc_ip))?;
                        w.write_u32(m.unicast_locator.port)?;
                        if let Some(mc) = m.multicast_locator
                            && let Some(mc_ip) = mc.ipv4_octets()
                        {
                            w.write_u32(u32::from_be_bytes(mc_ip))?;
                            w.write_u32(mc.port)?;
                        }
                        Ok(())
                    })?;
                    (SubmessageId::InfoReplyIp4, f)
                }
                RtpsSubmessage::InfoDst(m) => {
                    body.extend_from_slice(&m.guid_prefix.0);
                    (SubmessageId::InfoDst, e_flag)
                }
                RtpsSubmessage::Data(m) => {
                    if (m.data_flag && m.key_flag)
                        || (!m.data_flag && !m.key_flag && !m.serialized_payload.is_empty())
                    {
                        return Err(ReturnCode::BadParameter);
                    }
                    let octets_to_inline_qos: u16 = 16;
                    let f = e_flag
                        | if m.inline_qos.is_some() { 0x02 } else { 0 }
                        | if m.data_flag { 0x04 } else { 0 }
                        | if m.key_flag { 0x08 } else { 0 };
                    append_fixed::<20>(&mut body, little_endian, |w| {
                        w.write_u16(m.extra_flags)?;
                        w.write_u16(octets_to_inline_qos)?;
                        w.write_bytes(&m.reader_id.0)?;
                        w.write_bytes(&m.writer_id.0)?;
                        write_seq_num(w, m.writer_sn)
                    })?;
                    if let Some(ref qos) = m.inline_qos {
                        qos.encode(&mut body, little_endian)?;
                    }
                    if (m.data_flag || m.key_flag) && !m.serialized_payload.is_empty() {
                        body.extend_from_slice(&m.serialized_payload);
                        let aligned = align_up(body.len(), 4)?;
                        body.resize(aligned, 0);
                    }
                    (SubmessageId::Data, f)
                }
                RtpsSubmessage::DataFrag(m) => {
                    let octets_to_inline_qos: u16 = 28;
                    let f = e_flag
                        | if m.inline_qos.is_some() { 0x02 } else { 0 }
                        | if m.key_flag { 0x04 } else { 0 };
                    append_fixed::<32>(&mut body, little_endian, |w| {
                        w.write_u16(m.extra_flags)?;
                        w.write_u16(octets_to_inline_qos)?;
                        w.write_bytes(&m.reader_id.0)?;
                        w.write_bytes(&m.writer_id.0)?;
                        write_seq_num(w, m.writer_sn)?;
                        w.write_u32(m.fragment_starting_num)?;
                        w.write_u16(m.fragments_in_submessage)?;
                        w.write_u16(m.fragment_size)?;
                        w.write_u32(m.data_size)
                    })?;
                    if let Some(ref qos) = m.inline_qos {
                        qos.encode(&mut body, little_endian)?;
                    }
                    if !m.serialized_payload.is_empty() {
                        body.extend_from_slice(&m.serialized_payload);
                        let aligned = align_up(body.len(), 4)?;
                        body.resize(aligned, 0);
                    }
                    (SubmessageId::DataFrag, f)
                }
                RtpsSubmessage::NackFrag(m) => {
                    append_fixed::<16>(&mut body, little_endian, |w| {
                        w.write_bytes(&m.reader_id.0)?;
                        w.write_bytes(&m.writer_id.0)?;
                        write_seq_num(w, m.writer_sn)
                    })?;
                    encode_frag_set(&mut body, &m.fragment_number_state, little_endian)?;
                    append_fixed::<4>(&mut body, little_endian, |w| w.write_i32(m.count))?;
                    (SubmessageId::NackFrag, e_flag)
                }
                RtpsSubmessage::HeartbeatFrag(m) => {
                    append_fixed::<24>(&mut body, little_endian, |w| {
                        w.write_bytes(&m.reader_id.0)?;
                        w.write_bytes(&m.writer_id.0)?;
                        write_seq_num(w, m.writer_sn)?;
                        w.write_u32(m.last_fragment_num)?;
                        w.write_i32(m.count)
                    })?;
                    (SubmessageId::HeartbeatFrag, e_flag)
                }
            };

            let octets = if let Ok(v) = u16::try_from(body.len()) {
                v
            } else if is_last {
                0
            } else {
                return Err(ReturnCode::OutOfResources);
            };
            let sh = SubmessageHeader::new(id, flags, octets);
            let mut sh_buf = [0u8; 4];
            let mut sh_w = SliceWriter::new(&mut sh_buf, little_endian);
            sh.encode(&mut sh_w)?;
            out.extend_from_slice(&sh_buf);
            out.extend_from_slice(&body);
        }
        Ok(out)
    }

    /// Decodes a validated RTPS 2.5 datagram.
    pub fn decode(bytes: &[u8]) -> DdsResult<Self> {
        let mut r = SliceReader::new(bytes, false);
        let header = RtpsHeader::decode(&mut r)?;
        let mut submessages = Vec::new();

        while r.remaining() > 0 {
            if submessages.len() >= MAX_RTPS_SUBMESSAGES {
                return Err(ReturnCode::OutOfResources);
            }
            let hdr = SubmessageHeader::decode(&mut r)?;
            let le = hdr.is_little_endian();
            let body_slice = if hdr.octets_to_next_header == 0 {
                // RTPS 2.5 §9.4.5.1.3: octetsToNextHeader == 0 means 0 body bytes for PAD / INFO_TS
                if hdr.id_raw == SubmessageId::Pad as u8 || hdr.id_raw == SubmessageId::InfoTs as u8
                {
                    &[][..]
                } else {
                    r.read_bytes(r.remaining())?
                }
            } else {
                r.read_bytes(hdr.octets_to_next_header as usize)?
            };
            let mut sr = SliceReader::new(body_slice, le);
            let Some(kind) = hdr.kind() else {
                // Unknown vendor-specific submessages are skipped cleanly per RTPS §9.4.5.1.1
                continue;
            };
            let decoded = match kind {
                SubmessageId::Pad => RtpsSubmessage::Pad(body_slice.to_vec()),
                SubmessageId::AckNack => RtpsSubmessage::AckNack(AckNackSubmessage {
                    final_flag: (hdr.flags & 0x02) != 0,
                    reader_id: EntityId(sr.read_array::<4>()?),
                    writer_id: EntityId(sr.read_array::<4>()?),
                    reader_sn_state: decode_seq_set(&mut sr)?,
                    count: sr.read_i32()?,
                }),
                SubmessageId::Heartbeat => {
                    let hb = HeartbeatSubmessage {
                        final_flag: (hdr.flags & 0x02) != 0,
                        liveliness_flag: (hdr.flags & 0x04) != 0,
                        reader_id: EntityId(sr.read_array::<4>()?),
                        writer_id: EntityId(sr.read_array::<4>()?),
                        first_sn: read_seq_num(&mut sr)?,
                        last_sn: read_seq_num(&mut sr)?,
                        count: sr.read_i32()?,
                    };
                    if hb.first_sn.to_i64() <= 0
                        || hb.last_sn.to_i64() < 0
                        || hb.last_sn.to_i64() < hb.first_sn.to_i64().saturating_sub(1)
                    {
                        return Err(ReturnCode::BadParameter);
                    }
                    RtpsSubmessage::Heartbeat(hb)
                }
                SubmessageId::Gap => {
                    let gap = GapSubmessage {
                        reader_id: EntityId(sr.read_array::<4>()?),
                        writer_id: EntityId(sr.read_array::<4>()?),
                        gap_start: read_seq_num(&mut sr)?,
                        gap_list: decode_seq_set(&mut sr)?,
                    };
                    if gap.gap_start.to_i64() <= 0 || gap.gap_list.base() < gap.gap_start {
                        return Err(ReturnCode::BadParameter);
                    }
                    RtpsSubmessage::Gap(gap)
                }
                SubmessageId::InfoTs => {
                    if (hdr.flags & 0x02) != 0 {
                        RtpsSubmessage::InfoTs(InfoTsSubmessage { timestamp: None })
                    } else {
                        let sec = sr.read_i32()?;
                        let frac = sr.read_u32()?;
                        RtpsSubmessage::InfoTs(InfoTsSubmessage {
                            timestamp: Some(Time::from_rtps(sec, frac)?),
                        })
                    }
                }
                SubmessageId::InfoSrc => {
                    let _unused = sr.read_u32()?;
                    let major = sr.read_u8()?;
                    let minor = sr.read_u8()?;
                    let vendor = VendorId(sr.read_array::<2>()?);
                    let gp = GuidPrefix(sr.read_array::<12>()?);
                    RtpsSubmessage::InfoSrc(InfoSrcSubmessage {
                        protocol_version: ProtocolVersion { major, minor },
                        vendor_id: vendor,
                        guid_prefix: gp,
                    })
                }
                SubmessageId::InfoReplyIp4 => {
                    let ip = sr.read_u32()?.to_be_bytes();
                    let port = sr.read_u32()?;
                    let mc = if (hdr.flags & 0x02) != 0 {
                        let mip = sr.read_u32()?.to_be_bytes();
                        let mport = sr.read_u32()?;
                        Some(Locator::from_ipv4(mip, mport))
                    } else {
                        None
                    };
                    RtpsSubmessage::InfoReplyIp4(InfoReplyIp4Submessage {
                        unicast_locator: Locator::from_ipv4(ip, port),
                        multicast_locator: mc,
                    })
                }
                SubmessageId::InfoDst => RtpsSubmessage::InfoDst(InfoDstSubmessage {
                    guid_prefix: GuidPrefix(sr.read_array::<12>()?),
                }),
                SubmessageId::InfoReply => continue,
                SubmessageId::Data => {
                    let extra_flags = sr.read_u16()?;
                    let octets_to_inline_qos = sr.read_u16()?;
                    if octets_to_inline_qos < 16 {
                        return Err(ReturnCode::BadParameter);
                    }
                    let reader_id = EntityId(sr.read_array::<4>()?);
                    let writer_id = EntityId(sr.read_array::<4>()?);
                    let writer_sn = read_seq_num(&mut sr)?;
                    if writer_sn.to_i64() <= 0 && writer_sn != SequenceNumber::UNKNOWN {
                        return Err(ReturnCode::BadParameter);
                    }
                    let skip = (octets_to_inline_qos - 16) as usize;
                    if skip > 0 {
                        sr.read_bytes(skip)?;
                    }
                    let inline_qos = if (hdr.flags & 0x02) != 0 {
                        Some(ParameterList::decode(&mut sr)?)
                    } else {
                        None
                    };
                    let data_flag = (hdr.flags & 0x04) != 0;
                    let key_flag = (hdr.flags & 0x08) != 0;
                    if data_flag && key_flag {
                        return Err(ReturnCode::BadParameter);
                    }
                    let payload = if data_flag || key_flag {
                        sr.read_bytes(sr.remaining())?.to_vec()
                    } else {
                        Vec::new()
                    };
                    RtpsSubmessage::Data(DataSubmessage {
                        extra_flags,
                        reader_id,
                        writer_id,
                        writer_sn,
                        inline_qos,
                        serialized_payload: payload,
                        data_flag,
                        key_flag,
                    })
                }
                SubmessageId::DataFrag => {
                    let extra_flags = sr.read_u16()?;
                    let octets_to_inline_qos = sr.read_u16()?;
                    if octets_to_inline_qos < 28 {
                        return Err(ReturnCode::BadParameter);
                    }
                    let reader_id = EntityId(sr.read_array::<4>()?);
                    let writer_id = EntityId(sr.read_array::<4>()?);
                    let writer_sn = read_seq_num(&mut sr)?;
                    let fragment_starting_num = sr.read_u32()?;
                    let fragments_in_submessage = sr.read_u16()?;
                    let fragment_size = sr.read_u16()?;
                    let data_size = sr.read_u32()?;
                    if writer_sn.to_i64() <= 0
                        || fragment_starting_num < 1
                        || fragments_in_submessage < 1
                        || fragment_size == 0
                        || u32::from(fragment_size) > data_size
                    {
                        return Err(ReturnCode::BadParameter);
                    }
                    let total_frags = u64::from(data_size).div_ceil(u64::from(fragment_size));
                    let end_frag = u64::from(fragment_starting_num)
                        .saturating_add(u64::from(fragments_in_submessage))
                        - 1;
                    if end_frag > total_frags {
                        return Err(ReturnCode::BadParameter);
                    }
                    let skip = (octets_to_inline_qos - 28) as usize;
                    if skip > 0 {
                        sr.read_bytes(skip)?;
                    }
                    let inline_qos = if (hdr.flags & 0x02) != 0 {
                        Some(ParameterList::decode(&mut sr)?)
                    } else {
                        None
                    };
                    let payload = sr.read_bytes(sr.remaining())?.to_vec();
                    let max_frag_bytes =
                        (fragments_in_submessage as usize) * (fragment_size as usize);
                    if payload.len() > align_up(max_frag_bytes, 4)? {
                        return Err(ReturnCode::BadParameter);
                    }
                    RtpsSubmessage::DataFrag(DataFragSubmessage {
                        extra_flags,
                        reader_id,
                        writer_id,
                        writer_sn,
                        fragment_starting_num,
                        fragments_in_submessage,
                        data_size,
                        fragment_size,
                        inline_qos,
                        serialized_payload: payload,
                        key_flag: (hdr.flags & 0x04) != 0,
                    })
                }
                SubmessageId::NackFrag => {
                    let nf = NackFragSubmessage {
                        reader_id: EntityId(sr.read_array::<4>()?),
                        writer_id: EntityId(sr.read_array::<4>()?),
                        writer_sn: read_seq_num(&mut sr)?,
                        fragment_number_state: decode_frag_set(&mut sr)?,
                        count: sr.read_i32()?,
                    };
                    if nf.writer_sn.to_i64() <= 0 {
                        return Err(ReturnCode::BadParameter);
                    }
                    RtpsSubmessage::NackFrag(nf)
                }
                SubmessageId::HeartbeatFrag => {
                    let hf = HeartbeatFragSubmessage {
                        reader_id: EntityId(sr.read_array::<4>()?),
                        writer_id: EntityId(sr.read_array::<4>()?),
                        writer_sn: read_seq_num(&mut sr)?,
                        last_fragment_num: sr.read_u32()?,
                        count: sr.read_i32()?,
                    };
                    if hf.writer_sn.to_i64() <= 0 || hf.last_fragment_num < 1 {
                        return Err(ReturnCode::BadParameter);
                    }
                    RtpsSubmessage::HeartbeatFrag(hf)
                }
            };
            submessages.push(decoded);
        }
        Ok(Self {
            header,
            submessages,
        })
    }
}

/// RTPS 2.5 Best-Effort `StatelessWriter` (§8.4.8).
#[derive(Clone, Debug)]
pub struct StatelessWriter {
    pub guid: Guid,
    pub next_sn: SequenceNumber,
    pub reader_locators: Vec<Locator>,
}

impl StatelessWriter {
    #[must_use]
    pub fn new(guid: Guid) -> Self {
        Self {
            guid,
            next_sn: SequenceNumber::ONE,
            reader_locators: Vec::new(),
        }
    }

    pub fn add_locator(&mut self, loc: Locator) {
        if !self.reader_locators.contains(&loc) {
            self.reader_locators.push(loc);
        }
    }

    pub fn write_data(
        &mut self,
        reader_id: EntityId,
        payload: Vec<u8>,
        timestamp: Option<Time>,
    ) -> DdsResult<RtpsMessage> {
        let sn = self.next_sn;
        self.next_sn = self.next_sn.checked_next()?;
        let mut submessages = Vec::new();
        if let Some(ts) = timestamp {
            submessages.push(RtpsSubmessage::InfoTs(InfoTsSubmessage {
                timestamp: Some(ts),
            }));
        }
        submessages.push(RtpsSubmessage::Data(DataSubmessage {
            extra_flags: 0,
            reader_id,
            writer_id: self.guid.entity_id,
            writer_sn: sn,
            inline_qos: None,
            serialized_payload: payload,
            data_flag: true,
            key_flag: false,
        }));
        Ok(RtpsMessage {
            header: RtpsHeader::new(self.guid.prefix),
            submessages,
        })
    }
}

/// RTPS 2.5 Best-Effort `StatelessReader` (§8.4.11).
#[derive(Clone, Debug)]
pub struct StatelessReader {
    pub guid: Guid,
    pub received_count: u64,
}

impl StatelessReader {
    #[must_use]
    pub fn new(guid: Guid) -> Self {
        Self {
            guid,
            received_count: 0,
        }
    }

    pub fn accept_data(&mut self, data: &DataSubmessage) -> Option<Vec<u8>> {
        if data.reader_id != EntityId::UNKNOWN && data.reader_id != self.guid.entity_id {
            return None;
        }
        self.received_count += 1;
        Some(data.serialized_payload.clone())
    }
}

/// Per-reader proxy state tracked by [`StatefulWriter`].
#[derive(Clone, Debug)]
pub struct ReaderProxyState {
    pub remote_reader_guid: Guid,
    pub acked_highest_sn: SequenceNumber,
    pub requested_sns: BTreeSet<i64>,
    pub last_acknack_count: i32,
}

/// RTPS 2.5 Reliable `StatefulWriter` (§8.4.9) with bounded history and NACK repair.
#[derive(Clone, Debug)]
pub struct StatefulWriter {
    pub guid: Guid,
    pub next_sn: SequenceNumber,
    pub max_history: usize,
    pub history: BTreeMap<i64, Vec<u8>>,
    pub reader_proxies: BTreeMap<Guid, ReaderProxyState>,
    pub heartbeat_count: i32,
}

impl StatefulWriter {
    #[must_use]
    pub fn new(guid: Guid, max_history: usize) -> Self {
        Self {
            guid,
            next_sn: SequenceNumber::ONE,
            max_history: max_history.max(1),
            history: BTreeMap::new(),
            reader_proxies: BTreeMap::new(),
            heartbeat_count: 0,
        }
    }

    pub fn match_reader(&mut self, remote_reader_guid: Guid) {
        self.reader_proxies
            .entry(remote_reader_guid)
            .or_insert_with(|| ReaderProxyState {
                remote_reader_guid,
                acked_highest_sn: SequenceNumber::ZERO,
                requested_sns: BTreeSet::new(),
                last_acknack_count: -1,
            });
    }

    pub fn unmatch_reader(&mut self, remote_reader_guid: Guid) {
        self.reader_proxies.remove(&remote_reader_guid);
    }

    #[must_use]
    pub fn lowest_available_sn(&self) -> SequenceNumber {
        self.history
            .keys()
            .next()
            .map_or(self.next_sn, |&k| SequenceNumber::from_i64(k))
    }

    #[must_use]
    pub fn highest_sent_sn(&self) -> SequenceNumber {
        SequenceNumber::from_i64(self.next_sn.to_i64() - 1)
    }

    pub fn write_sample(&mut self, payload: Vec<u8>) -> DdsResult<RtpsMessage> {
        self.write_sample_with_ts(payload, None)
    }

    pub fn write_sample_with_ts(
        &mut self,
        payload: Vec<u8>,
        timestamp: Option<Time>,
    ) -> DdsResult<RtpsMessage> {
        if let Some(ts) = timestamp
            && !ts.is_valid()
        {
            return Err(ReturnCode::BadParameter);
        }
        let sn = self.next_sn;
        self.next_sn = self.next_sn.checked_next()?;
        self.history.insert(sn.to_i64(), payload.clone());
        while self.history.len() > self.max_history {
            if let Some(&oldest) = self.history.keys().next() {
                self.history.remove(&oldest);
            }
        }
        let mut submessages = Vec::with_capacity(2);
        if let Some(ts) = timestamp {
            submessages.push(RtpsSubmessage::InfoTs(InfoTsSubmessage {
                timestamp: Some(ts),
            }));
        }
        submessages.push(RtpsSubmessage::Data(DataSubmessage {
            extra_flags: 0,
            reader_id: EntityId::UNKNOWN,
            writer_id: self.guid.entity_id,
            writer_sn: sn,
            inline_qos: None,
            serialized_payload: payload,
            data_flag: true,
            key_flag: false,
        }));
        Ok(RtpsMessage {
            header: RtpsHeader::new(self.guid.prefix),
            submessages,
        })
    }

    pub fn build_heartbeat(&mut self, reader_id: EntityId, final_flag: bool) -> RtpsSubmessage {
        self.heartbeat_count = self.heartbeat_count.saturating_add(1);
        RtpsSubmessage::Heartbeat(HeartbeatSubmessage {
            final_flag,
            liveliness_flag: false,
            reader_id,
            writer_id: self.guid.entity_id,
            first_sn: self.lowest_available_sn(),
            last_sn: self.highest_sent_sn(),
            count: self.heartbeat_count,
        })
    }

    /// Processes an incoming `AckNack` and produces repair `Data`, `Gap`, and/or `Heartbeat` submessages.
    pub fn on_acknack(
        &mut self,
        remote_prefix: GuidPrefix,
        ack: &AckNackSubmessage,
    ) -> DdsResult<Vec<RtpsSubmessage>> {
        if ack.writer_id != self.guid.entity_id && ack.writer_id != EntityId::UNKNOWN {
            return Ok(Vec::new());
        }
        let reader_guid = Guid::new(remote_prefix, ack.reader_id);
        let Some(proxy) = self.reader_proxies.get_mut(&reader_guid) else {
            return Ok(Vec::new());
        };
        if ack.count <= proxy.last_acknack_count {
            return Ok(Vec::new());
        }
        proxy.last_acknack_count = ack.count;
        proxy.requested_sns.clear();

        let base = ack.reader_sn_state.base().to_i64();
        let acked_up_to = SequenceNumber::from_i64(base.saturating_sub(1).max(0));
        if acked_up_to > proxy.acked_highest_sn {
            proxy.acked_highest_sn = acked_up_to;
        }
        let mut repaired = Vec::new();
        let mut repair_data = Vec::new();
        let mut missing_from_history: Vec<SequenceNumber> = Vec::new();

        for offset in 0..ack.reader_sn_state.num_bits() {
            let Some(sn_val) = base.checked_add(offset as i64) else {
                break;
            };
            let sn = SequenceNumber::from_i64(sn_val);
            if ack.reader_sn_state.contains(sn) {
                if let Some(payload) = self.history.get(&sn.to_i64()) {
                    proxy.requested_sns.insert(sn.to_i64());
                    repair_data.push(RtpsSubmessage::Data(DataSubmessage {
                        extra_flags: 0,
                        reader_id: ack.reader_id,
                        writer_id: self.guid.entity_id,
                        writer_sn: sn,
                        inline_qos: None,
                        serialized_payload: payload.clone(),
                        data_flag: true,
                        key_flag: false,
                    }));
                } else if sn < self.next_sn {
                    missing_from_history.push(sn);
                }
            }
        }
        if let Some(&gap_start) = missing_from_history.first() {
            let mut gap_set = SequenceNumberSet::new(gap_start);
            for sn in &missing_from_history {
                let _ = gap_set.insert(*sn);
            }
            repaired.push(RtpsSubmessage::Gap(GapSubmessage {
                reader_id: ack.reader_id,
                writer_id: self.guid.entity_id,
                gap_start,
                gap_list: gap_set,
            }));
        }
        repaired.extend(repair_data);
        let acked = proxy.acked_highest_sn;
        let highest = self.highest_sent_sn();
        if !ack.final_flag && repaired.is_empty() && highest > acked {
            repaired.push(self.build_heartbeat(ack.reader_id, true));
        }
        Ok(repaired)
    }
}

/// Default bounded capacity for [`StatefulReader`] out-of-order reassembly buffers.
pub const DEFAULT_MAX_OO_SAMPLES: usize = 1024;
pub const DEFAULT_MAX_OO_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_MAX_OO_WINDOW: i64 = 4096;
const MAX_GAPPED_RANGES_PER_WRITER: usize = 256;

/// RTPS 2.5 Reliable `StatefulReader` (§8.4.12) tracking gaps and generating `AckNack`.
#[derive(Clone, Debug)]
pub struct StatefulReader {
    pub guid: Guid,
    pub writer_expected_sn: BTreeMap<Guid, SequenceNumber>,
    pub buffered: BTreeMap<Guid, BTreeMap<i64, Vec<u8>>>,
    pub writer_gapped_ranges: BTreeMap<Guid, Vec<(i64, i64)>>,
    pub writer_last_hb_count: BTreeMap<Guid, i32>,
    pub acknack_count: i32,
    pub max_buffered_samples: usize,
    pub max_buffered_bytes: usize,
    pub max_oo_window: i64,
    pub buffered_samples: usize,
    pub buffered_bytes: usize,
}

impl StatefulReader {
    #[must_use]
    pub fn new(guid: Guid) -> Self {
        Self {
            guid,
            writer_expected_sn: BTreeMap::new(),
            buffered: BTreeMap::new(),
            writer_gapped_ranges: BTreeMap::new(),
            writer_last_hb_count: BTreeMap::new(),
            acknack_count: 0,
            max_buffered_samples: DEFAULT_MAX_OO_SAMPLES,
            max_buffered_bytes: DEFAULT_MAX_OO_BYTES,
            max_oo_window: DEFAULT_MAX_OO_WINDOW,
            buffered_samples: 0,
            buffered_bytes: 0,
        }
    }

    pub fn match_writer(&mut self, writer_guid: Guid) {
        self.writer_expected_sn
            .entry(writer_guid)
            .or_insert(SequenceNumber::ONE);
        self.buffered.entry(writer_guid).or_default();
        self.writer_gapped_ranges.entry(writer_guid).or_default();
        self.writer_last_hb_count.entry(writer_guid).or_insert(-1);
    }

    pub fn unmatch_writer(&mut self, writer_guid: Guid) {
        self.writer_expected_sn.remove(&writer_guid);
        if let Some(removed) = self.buffered.remove(&writer_guid) {
            self.buffered_samples = self.buffered_samples.saturating_sub(removed.len());
            let bytes: usize = removed.values().map(Vec::len).sum();
            self.buffered_bytes = self.buffered_bytes.saturating_sub(bytes);
        }
        self.writer_gapped_ranges.remove(&writer_guid);
        self.writer_last_hb_count.remove(&writer_guid);
    }

    fn insert_gapped_range(ranges: &mut Vec<(i64, i64)>, start: i64, end_incl: i64) {
        if start > end_incl {
            return;
        }
        ranges.push((start, end_incl));
        ranges.sort_unstable_by_key(|&(s, _)| s);
        let mut merged: Vec<(i64, i64)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges.drain(..) {
            if let Some(last) = merged.last_mut()
                && s <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        if merged.len() > MAX_GAPPED_RANGES_PER_WRITER {
            merged.truncate(MAX_GAPPED_RANGES_PER_WRITER);
        }
        *ranges = merged;
    }

    fn is_sn_gapped(ranges: &[(i64, i64)], sn: i64) -> bool {
        ranges.iter().any(|&(s, e)| sn >= s && sn <= e)
    }

    /// Accepts an incoming `DATA` submessage and returns ordered ready `(sn, payload)` pairs.
    pub fn on_data(
        &mut self,
        writer_prefix: GuidPrefix,
        data: &DataSubmessage,
    ) -> Vec<(SequenceNumber, Vec<u8>)> {
        let writer_guid = Guid::new(writer_prefix, data.writer_id);
        let expected = self
            .writer_expected_sn
            .entry(writer_guid)
            .or_insert(SequenceNumber::ONE);
        let buf = self.buffered.entry(writer_guid).or_default();
        let ranges = self.writer_gapped_ranges.entry(writer_guid).or_default();
        let sn_val = data.writer_sn.to_i64();
        let max_sn_allowed = expected.to_i64().saturating_add(self.max_oo_window);
        if data.writer_sn >= *expected
            && sn_val <= max_sn_allowed
            && !Self::is_sn_gapped(ranges, sn_val)
            && !buf.contains_key(&sn_val)
        {
            let can_buffer = self.buffered_samples < self.max_buffered_samples
                && self
                    .buffered_bytes
                    .saturating_add(data.serialized_payload.len())
                    <= self.max_buffered_bytes;
            if data.writer_sn == *expected || can_buffer {
                self.buffered_samples += 1;
                self.buffered_bytes = self
                    .buffered_bytes
                    .saturating_add(data.serialized_payload.len());
                buf.insert(sn_val, data.serialized_payload.clone());
            }
        }
        Self::drain_contiguous(
            expected,
            buf,
            ranges,
            &mut self.buffered_samples,
            &mut self.buffered_bytes,
        )
    }

    /// Accepts an incoming `GAP` submessage per RTPS 2.5 §8.3.8.4 and returns newly contiguous samples.
    pub fn on_gap(
        &mut self,
        writer_prefix: GuidPrefix,
        gap: &GapSubmessage,
    ) -> Vec<(SequenceNumber, Vec<u8>)> {
        let writer_guid = Guid::new(writer_prefix, gap.writer_id);
        let expected = self
            .writer_expected_sn
            .entry(writer_guid)
            .or_insert(SequenceNumber::ONE);
        let buf = self.buffered.entry(writer_guid).or_default();
        let ranges = self.writer_gapped_ranges.entry(writer_guid).or_default();

        // RTPS §8.3.8.4: [gap_start, gap_list.base - 1] + set bits in gap_list are irrelevant.
        let gs = gap.gap_start.to_i64();
        let base = gap.gap_list.base().to_i64();
        if gs < base {
            let end_incl = base - 1;
            Self::insert_gapped_range(ranges, gs, end_incl);
        }
        for off in 0..gap.gap_list.num_bits() {
            let Some(sn_val) = base.checked_add(off as i64) else {
                break;
            };
            let sn = SequenceNumber::from_i64(sn_val);
            if gap.gap_list.contains(sn) {
                Self::insert_gapped_range(ranges, sn_val, sn_val);
            }
        }
        buf.retain(|&sn_val, payload| {
            if Self::is_sn_gapped(ranges, sn_val) {
                self.buffered_samples = self.buffered_samples.saturating_sub(1);
                self.buffered_bytes = self.buffered_bytes.saturating_sub(payload.len());
                false
            } else {
                true
            }
        });
        Self::drain_contiguous(
            expected,
            buf,
            ranges,
            &mut self.buffered_samples,
            &mut self.buffered_bytes,
        )
    }

    /// Drains any contiguous buffered or gapped sequence numbers starting at `expected`.
    pub fn drain_ready(&mut self, writer_guid: Guid) -> Vec<(SequenceNumber, Vec<u8>)> {
        let Some(expected) = self.writer_expected_sn.get_mut(&writer_guid) else {
            return Vec::new();
        };
        let Some(buf) = self.buffered.get_mut(&writer_guid) else {
            return Vec::new();
        };
        let ranges = self.writer_gapped_ranges.entry(writer_guid).or_default();
        Self::drain_contiguous(
            expected,
            buf,
            ranges,
            &mut self.buffered_samples,
            &mut self.buffered_bytes,
        )
    }

    fn drain_contiguous(
        expected: &mut SequenceNumber,
        buf: &mut BTreeMap<i64, Vec<u8>>,
        ranges: &mut Vec<(i64, i64)>,
        buffered_samples: &mut usize,
        buffered_bytes: &mut usize,
    ) -> Vec<(SequenceNumber, Vec<u8>)> {
        let mut ready = Vec::new();
        loop {
            let cur = expected.to_i64();
            if let Some(&(_, end_incl)) = ranges.iter().find(|&&(s, e)| cur >= s && cur <= e) {
                if end_incl == i64::MAX {
                    *expected = SequenceNumber::from_i64(i64::MAX);
                    break;
                }
                *expected = SequenceNumber::from_i64(end_incl + 1);
                ranges.retain(|&(_, e)| e >= expected.to_i64());
                continue;
            }
            if let Some(payload) = buf.remove(&cur) {
                *buffered_samples = buffered_samples.saturating_sub(1);
                *buffered_bytes = buffered_bytes.saturating_sub(payload.len());
                ready.push((*expected, payload));
                let Ok(next) = expected.checked_next() else {
                    break;
                };
                *expected = next;
                ranges.retain(|&(_, e)| e >= expected.to_i64());
            } else {
                break;
            }
        }
        ready
    }

    /// Processes a `Heartbeat`, updates lost SNs up to `hb.first_sn`, and builds an `AckNack` if needed.
    pub fn on_heartbeat(
        &mut self,
        writer_prefix: GuidPrefix,
        hb: &HeartbeatSubmessage,
    ) -> Option<RtpsSubmessage> {
        if hb.reader_id != EntityId::UNKNOWN && hb.reader_id != self.guid.entity_id {
            return None;
        }
        let writer_guid = Guid::new(writer_prefix, hb.writer_id);
        let last_count = self.writer_last_hb_count.entry(writer_guid).or_insert(-1);
        if hb.count <= *last_count {
            return None;
        }
        *last_count = hb.count;

        let expected = self
            .writer_expected_sn
            .entry(writer_guid)
            .or_insert(SequenceNumber::ONE);
        let buf = self.buffered.entry(writer_guid).or_default();
        let ranges = self.writer_gapped_ranges.entry(writer_guid).or_default();

        if hb.first_sn > *expected {
            *expected = hb.first_sn;
            let exp_val = expected.to_i64();
            buf.retain(|&sn, payload| {
                if sn < exp_val {
                    self.buffered_samples = self.buffered_samples.saturating_sub(1);
                    self.buffered_bytes = self.buffered_bytes.saturating_sub(payload.len());
                    false
                } else {
                    true
                }
            });
            ranges.retain(|&(_, e)| e >= exp_val);
        }

        let mut sn_set = SequenceNumberSet::new(*expected);
        let mut any_missing = false;
        let limit = hb
            .last_sn
            .to_i64()
            .min(expected.to_i64().saturating_add(255));
        for off in 0..=255i64 {
            let Some(cur) = expected.to_i64().checked_add(off) else {
                break;
            };
            if cur > limit {
                break;
            }
            if !buf.contains_key(&cur) && !Self::is_sn_gapped(ranges, cur) {
                let _ = sn_set.insert(SequenceNumber::from_i64(cur));
                any_missing = true;
            }
        }
        if hb.final_flag && !any_missing {
            return None;
        }
        self.acknack_count = self.acknack_count.saturating_add(1);
        Some(RtpsSubmessage::AckNack(AckNackSubmessage {
            final_flag: !any_missing,
            reader_id: self.guid.entity_id,
            writer_id: hb.writer_id,
            reader_sn_state: sn_set,
            count: self.acknack_count,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_prefix(tag: u8) -> GuidPrefix {
        GuidPrefix([tag; 12])
    }

    #[test]
    fn submessage_encode_decode_roundtrip_all_variants() {
        let mut sn_set = SequenceNumberSet::new(SequenceNumber::from_i64(3));
        sn_set.insert(SequenceNumber::from_i64(5)).unwrap();
        let mut frag_set = FragmentNumberSet::new(1).unwrap();
        frag_set.insert(2).unwrap();

        let mut pl = ParameterList::new();
        pl.push_guid(
            pid::PARTICIPANT_GUID,
            Guid::new(test_prefix(1), EntityId::PARTICIPANT),
        )
        .unwrap();
        pl.push_string(pid::TOPIC_NAME, "Square", true).unwrap();
        pl.push_locator(
            pid::DEFAULT_UNICAST_LOCATOR,
            Locator::from_ipv4([127, 0, 0, 1], 7410),
            true,
        )
        .unwrap();
        pl.push_duration(
            pid::PARTICIPANT_LEASE_DURATION,
            Duration::new(10, 0).unwrap(),
            true,
        )
        .unwrap();

        let msg = RtpsMessage {
            header: RtpsHeader::new(test_prefix(1)),
            submessages: vec![
                RtpsSubmessage::Pad(vec![0, 0, 0, 0]),
                RtpsSubmessage::InfoTs(InfoTsSubmessage {
                    timestamp: Some(Time::new(100, 500_000_000).unwrap()),
                }),
                RtpsSubmessage::InfoTs(InfoTsSubmessage { timestamp: None }),
                RtpsSubmessage::InfoSrc(InfoSrcSubmessage {
                    protocol_version: ProtocolVersion::V2_5,
                    vendor_id: VendorId::DDS_VERIFIED_RS,
                    guid_prefix: test_prefix(2),
                }),
                RtpsSubmessage::InfoReplyIp4(InfoReplyIp4Submessage {
                    unicast_locator: Locator::from_ipv4([10, 0, 0, 1], 7410),
                    multicast_locator: Some(Locator::from_ipv4([239, 255, 0, 1], 7400)),
                }),
                RtpsSubmessage::InfoDst(InfoDstSubmessage {
                    guid_prefix: test_prefix(3),
                }),
                RtpsSubmessage::Heartbeat(HeartbeatSubmessage {
                    final_flag: true,
                    liveliness_flag: false,
                    reader_id: EntityId::SEDP_BUILTIN_PUBLICATIONS_DETECTOR,
                    writer_id: EntityId::SEDP_BUILTIN_PUBLICATIONS_ANNOUNCER,
                    first_sn: SequenceNumber::ONE,
                    last_sn: SequenceNumber::from_i64(4),
                    count: 7,
                }),
                RtpsSubmessage::AckNack(AckNackSubmessage {
                    final_flag: false,
                    reader_id: EntityId::SEDP_BUILTIN_PUBLICATIONS_DETECTOR,
                    writer_id: EntityId::SEDP_BUILTIN_PUBLICATIONS_ANNOUNCER,
                    reader_sn_state: sn_set,
                    count: 2,
                }),
                RtpsSubmessage::Gap(GapSubmessage {
                    reader_id: EntityId::UNKNOWN,
                    writer_id: EntityId::SEDP_BUILTIN_PUBLICATIONS_ANNOUNCER,
                    gap_start: SequenceNumber::from_i64(2),
                    gap_list: sn_set,
                }),
                RtpsSubmessage::Data(DataSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: EntityId::SEDP_BUILTIN_PUBLICATIONS_ANNOUNCER,
                    writer_sn: SequenceNumber::from_i64(4),
                    inline_qos: Some(pl.clone()),
                    serialized_payload: vec![1, 2, 3, 4, 5],
                    data_flag: true,
                    key_flag: false,
                }),
                RtpsSubmessage::DataFrag(DataFragSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: EntityId::SEDP_BUILTIN_PUBLICATIONS_ANNOUNCER,
                    writer_sn: SequenceNumber::from_i64(6),
                    fragment_starting_num: 1,
                    fragments_in_submessage: 1,
                    data_size: 100,
                    fragment_size: 100,
                    inline_qos: None,
                    serialized_payload: vec![9, 8, 7],
                    key_flag: false,
                }),
                RtpsSubmessage::NackFrag(NackFragSubmessage {
                    reader_id: EntityId::SEDP_BUILTIN_PUBLICATIONS_DETECTOR,
                    writer_id: EntityId::SEDP_BUILTIN_PUBLICATIONS_ANNOUNCER,
                    writer_sn: SequenceNumber::from_i64(6),
                    fragment_number_state: frag_set,
                    count: 1,
                }),
                RtpsSubmessage::HeartbeatFrag(HeartbeatFragSubmessage {
                    reader_id: EntityId::UNKNOWN,
                    writer_id: EntityId::SEDP_BUILTIN_PUBLICATIONS_ANNOUNCER,
                    writer_sn: SequenceNumber::from_i64(6),
                    last_fragment_num: 1,
                    count: 3,
                }),
            ],
        };

        for le in [true, false] {
            let wire = msg.encode(le).unwrap();
            let decoded = RtpsMessage::decode(&wire).unwrap();
            assert_eq!(decoded.header, msg.header);
            assert_eq!(decoded.submessages.len(), msg.submessages.len());
            assert_eq!(
                Locator::from_ipv4([127, 0, 0, 1], 7410).ipv4_octets(),
                Some([127, 0, 0, 1])
            );
            assert_eq!(Locator::from_ipv6([1u8; 16], 7410).ipv4_octets(), None);
            assert!(pl.find(pid::TOPIC_NAME).is_some());
        }
    }

    #[test]
    fn stateful_retransmission_and_gap_recovery() {
        let wp = test_prefix(1);
        let rp = test_prefix(2);
        let w_eid = EntityId::from_key_and_kind([0, 0, 1], EntityId::KIND_USER_WRITER_NO_KEY);
        let r_eid = EntityId::from_key_and_kind([0, 0, 1], EntityId::KIND_USER_READER_NO_KEY);
        let mut sw = StatefulWriter::new(Guid::new(wp, w_eid), 2);
        let mut sr = StatefulReader::new(Guid::new(rp, r_eid));
        sw.match_reader(sr.guid);
        sr.match_writer(sw.guid);

        let m1 = sw.write_sample(vec![1]).unwrap();
        let _m2 = sw.write_sample(vec![2]).unwrap(); // lost in transit
        let m3 = sw.write_sample(vec![3]).unwrap(); // evicts m1 from writer history (max=2)

        if let RtpsSubmessage::Data(d3) = &m3.submessages[0] {
            assert!(sr.on_data(wp, d3).is_empty());
        }
        if let RtpsSubmessage::Heartbeat(hb) = sw.build_heartbeat(r_eid, false)
            && let Some(RtpsSubmessage::AckNack(ack)) = sr.on_heartbeat(wp, &hb)
        {
            // Heartbeat carries first_sn=2 so reader already advances expected past lost SN=1
            let repairs = sw.on_acknack(rp, &ack).unwrap();
            assert_eq!(repairs.len(), 1); // Data(2)
            for rep in &repairs {
                if let RtpsSubmessage::Data(d) = rep {
                    let ready = sr.on_data(wp, d);
                    assert_eq!(ready.len(), 2);
                    assert_eq!(ready[0].0, SequenceNumber::from_i64(2));
                    assert_eq!(ready[1].0, SequenceNumber::from_i64(3));
                }
            }
            assert!(sw.on_acknack(rp, &ack).unwrap().is_empty());
        }
        let _ = m1;
        if let RtpsSubmessage::Heartbeat(hb2) = sw.build_heartbeat(r_eid, true) {
            assert!(sr.on_heartbeat(wp, &hb2).is_none());
        }
    }

    #[test]
    fn stateless_endpoints_and_error_paths() {
        let mut sw = StatelessWriter::new(Guid::new(
            test_prefix(1),
            EntityId::SPDP_BUILTIN_PARTICIPANT_ANNOUNCER,
        ));
        let mut sr = StatelessReader::new(Guid::new(
            test_prefix(2),
            EntityId::SPDP_BUILTIN_PARTICIPANT_DETECTOR,
        ));
        sw.add_locator(Locator::from_ipv4([127, 0, 0, 1], 7400));
        sw.add_locator(Locator::from_ipv4([127, 0, 0, 1], 7400));
        assert_eq!(sw.reader_locators.len(), 1);
        let msg = sw
            .write_data(
                EntityId::SPDP_BUILTIN_PARTICIPANT_DETECTOR,
                vec![42],
                Some(Time::ZERO),
            )
            .unwrap();
        if let RtpsSubmessage::Data(ref d) = msg.submessages[1] {
            assert_eq!(sr.accept_data(d), Some(vec![42]));
            assert_eq!(sr.received_count, 1);
        }
        assert!(
            sr.accept_data(&DataSubmessage {
                extra_flags: 0,
                reader_id: EntityId::PARTICIPANT,
                writer_id: EntityId::UNKNOWN,
                writer_sn: SequenceNumber::ONE,
                inline_qos: None,
                serialized_payload: vec![],
                data_flag: false,
                key_flag: false,
            })
            .is_none()
        );
        assert_eq!(reliability_to_rtps_wire(ReliabilityKind::Reliable), 2);
        assert_eq!(
            rtps_wire_to_reliability(1),
            Some(ReliabilityKind::BestEffort)
        );
        assert_eq!(rtps_wire_to_reliability(99), None);
        assert_eq!(durability_to_rtps_wire(DurabilityKind::Volatile), 0);
        assert_eq!(ownership_to_rtps_wire(OwnershipKind::Exclusive), 1);
        assert_eq!(liveliness_to_rtps_wire(LivelinessKind::Automatic), 0);

        // Truncated/invalid decodes fail cleanly without panicking
        assert_eq!(
            RtpsMessage::decode(&[0u8; 4]),
            Err(ReturnCode::BadParameter)
        );
        let mut pl = ParameterList::new();
        assert_eq!(
            pl.push(pid::PAD, vec![0u8; 70000]),
            Err(ReturnCode::OutOfResources)
        );
        let mut empty_r = SliceReader::new(&[], true);
        assert_eq!(
            ParameterList::decode(&mut empty_r),
            Err(ReturnCode::BadParameter)
        );
    }

    #[test]
    fn edge_cases_padding_inline_qos_and_malformed_wires() {
        let mut pl = ParameterList::new();
        pl.push(pid::ENTITY_NAME, vec![1, 2, 3]).unwrap(); // non-4-aligned triggers padding
        let mut encoded = Vec::new();
        pl.encode(&mut encoded, true).unwrap();
        assert_eq!(encoded.len() % 4, 0);
        let decoded_pl = ParameterList::decode(&mut SliceReader::new(&encoded, true)).unwrap();
        assert_eq!(decoded_pl.params[0].value, vec![1, 2, 3, 0]);

        let gp = test_prefix(9);
        let msg = RtpsMessage {
            header: RtpsHeader::new(gp),
            submessages: vec![
                RtpsSubmessage::InfoReplyIp4(InfoReplyIp4Submessage {
                    unicast_locator: Locator::from_ipv4([10, 0, 0, 1], 7410),
                    multicast_locator: None,
                }),
                RtpsSubmessage::Data(DataSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: EntityId::PARTICIPANT,
                    writer_sn: SequenceNumber::ONE,
                    inline_qos: None,
                    serialized_payload: vec![],
                    data_flag: false,
                    key_flag: false,
                }),
                RtpsSubmessage::DataFrag(DataFragSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: EntityId::PARTICIPANT,
                    writer_sn: SequenceNumber::from_i64(2),
                    fragment_starting_num: 1,
                    fragments_in_submessage: 1,
                    data_size: 4,
                    fragment_size: 4,
                    inline_qos: Some(pl.clone()),
                    serialized_payload: vec![1, 2, 3, 4],
                    key_flag: true,
                }),
            ],
        };
        let wire = msg.encode(true).unwrap();
        let dec = RtpsMessage::decode(&wire).unwrap();
        assert_eq!(dec.submessages.len(), 3);

        // Append an unknown submessage + InfoReply (skipped safely per RTPS spec)
        let mut with_extra = wire.clone();
        with_extra.extend_from_slice(&[SubmessageId::InfoReply as u8, 0x01, 4, 0, 0, 0, 0, 0]);
        with_extra.extend_from_slice(&[0xfe, 0x01, 0, 0]); // octets_to_next_header == 0 trailing
        assert_eq!(
            RtpsMessage::decode(&with_extra).unwrap().submessages.len(),
            3
        );

        // Invalid Pad length & over-limit ParameterList
        assert_eq!(
            RtpsMessage {
                header: RtpsHeader::new(gp),
                submessages: vec![RtpsSubmessage::Pad(vec![1, 2])],
            }
            .encode(true),
            Err(ReturnCode::BadParameter)
        );
        let mut huge_pl = ParameterList::new();
        for _ in 0..MAX_PARAMETER_LIST_ITEMS {
            huge_pl.push(pid::PAD, vec![0; 4]).unwrap();
        }
        assert_eq!(
            huge_pl.push(pid::PAD, vec![0; 4]),
            Err(ReturnCode::OutOfResources)
        );

        // Corrupt Data octetsToInlineQos (<16) and DataFrag (<28)
        let mut bad_data = RtpsMessage {
            header: RtpsHeader::new(gp),
            submessages: vec![msg.submessages[1].clone()],
        }
        .encode(true)
        .unwrap();
        bad_data[26] = 8; // octetsToInlineQos = 8 < 16
        assert_eq!(
            RtpsMessage::decode(&bad_data),
            Err(ReturnCode::BadParameter)
        );

        let mut bad_frag = RtpsMessage {
            header: RtpsHeader::new(gp),
            submessages: vec![msg.submessages[2].clone()],
        }
        .encode(true)
        .unwrap();
        bad_frag[26] = 16; // octetsToInlineQos = 16 < 28
        assert_eq!(
            RtpsMessage::decode(&bad_frag),
            Err(ReturnCode::BadParameter)
        );

        assert_eq!(reliability_to_rtps_wire(ReliabilityKind::BestEffort), 1);
        let mut nf_r = SliceReader::new(&[1, 0, 0, 0, 200, 1, 0, 0], true);
        assert_eq!(decode_frag_set(&mut nf_r), Err(ReturnCode::BadParameter));
        let mut ss_r = SliceReader::new(&[0, 0, 0, 0, 1, 0, 0, 0, 200, 1, 0, 0], true);
        assert_eq!(decode_seq_set(&mut ss_r), Err(ReturnCode::BadParameter));

        // Data & DataFrag with extra non-zero octetsToInlineQos skip bytes
        let mut extra_data = [0u8; 48];
        let _ = RtpsHeader::new(gp).encode(&mut SliceWriter::new(&mut extra_data[..20], false));
        extra_data[20] = SubmessageId::Data as u8;
        extra_data[21] = 0x05; // LE + dataFlag
        extra_data[22] = 24;
        extra_data[26] = 20; // octetsToInlineQos = 16 + 4 skip
        extra_data[40..44].copy_from_slice(&1u32.to_le_bytes()); // sn.low = 1
        assert_eq!(
            RtpsMessage::decode(&extra_data).unwrap().submessages.len(),
            1
        );

        let mut extra_frag = [0u8; 60];
        let _ = RtpsHeader::new(gp).encode(&mut SliceWriter::new(&mut extra_frag[..20], false));
        extra_frag[20] = SubmessageId::DataFrag as u8;
        extra_frag[21] = 0x01; // LE
        extra_frag[22] = 36;
        extra_frag[26] = 32; // octetsToInlineQos = 28 + 4 skip
        extra_frag[40..44].copy_from_slice(&1u32.to_le_bytes()); // writerSN.low = 1
        extra_frag[44..48].copy_from_slice(&1u32.to_le_bytes()); // fragmentStartingNum = 1
        extra_frag[48..50].copy_from_slice(&1u16.to_le_bytes()); // fragmentsInSubmessage = 1
        extra_frag[50..52].copy_from_slice(&4u16.to_le_bytes()); // fragmentSize = 4
        extra_frag[52..56].copy_from_slice(&4u32.to_le_bytes()); // dataSize = 4
        assert_eq!(
            RtpsMessage::decode(&extra_frag).unwrap().submessages.len(),
            1
        );

        // Large Data submessage (> 65535 B) uses octets_to_next_header == 0 when last, errors otherwise
        let big_data = RtpsSubmessage::Data(DataSubmessage {
            extra_flags: 0,
            reader_id: EntityId::UNKNOWN,
            writer_id: EntityId::PARTICIPANT,
            writer_sn: SequenceNumber::ONE,
            inline_qos: None,
            serialized_payload: vec![0xab; 66_000],
            data_flag: true,
            key_flag: false,
        });
        let big_wire = RtpsMessage {
            header: RtpsHeader::new(gp),
            submessages: vec![big_data.clone()],
        }
        .encode(true)
        .unwrap();
        assert_eq!(RtpsMessage::decode(&big_wire).unwrap().submessages.len(), 1);
        assert_eq!(
            RtpsMessage {
                header: RtpsHeader::new(gp),
                submessages: vec![big_data, RtpsSubmessage::Pad(vec![0; 4])],
            }
            .encode(true),
            Err(ReturnCode::OutOfResources)
        );

        // Over-limit submessages (> MAX_RTPS_SUBMESSAGES) and over-limit ParameterList decode
        let mut many_subs = vec![RtpsSubmessage::Pad(vec![0; 4]); MAX_RTPS_SUBMESSAGES + 1];
        let many_wire = {
            let mut w = RtpsMessage {
                header: RtpsHeader::new(gp),
                submessages: many_subs.split_off(1),
            }
            .encode(true)
            .unwrap();
            w.extend_from_slice(&[SubmessageId::Pad as u8, 0x01, 4, 0, 0, 0, 0, 0]);
            w
        };
        assert_eq!(
            RtpsMessage::decode(&many_wire),
            Err(ReturnCode::OutOfResources)
        );

        let mut many_pl_bytes = Vec::new();
        for _ in 0..=MAX_PARAMETER_LIST_ITEMS {
            many_pl_bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // PID_PAD len=0
        }
        many_pl_bytes.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        assert_eq!(
            ParameterList::decode(&mut SliceReader::new(&many_pl_bytes, true)),
            Err(ReturnCode::OutOfResources)
        );

        // Gap advancing multiple expected sequence numbers (> 1)
        let mut sr_gap = StatefulReader::new(Guid::new(gp, EntityId::UNKNOWN));
        let w_gp = test_prefix(4);
        sr_gap.match_writer(Guid::new(w_gp, EntityId::PARTICIPANT));
        let mut gset = SequenceNumberSet::new(SequenceNumber::from_i64(4));
        gset.insert(SequenceNumber::from_i64(4)).unwrap();
        assert!(
            sr_gap
                .on_gap(
                    w_gp,
                    &GapSubmessage {
                        reader_id: EntityId::UNKNOWN,
                        writer_id: EntityId::PARTICIPANT,
                        gap_start: SequenceNumber::from_i64(4),
                        gap_list: gset,
                    }
                )
                .is_empty()
        );

        // ParameterList encode when aligned length > u16::MAX (65535 -> aligned 65536)
        assert_eq!(
            pl.push(pid::ENTITY_NAME, vec![0u8; 65_533]),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            pl.push(pid::SENTINEL, vec![0u8; 4]),
            Err(ReturnCode::BadParameter)
        );
        let edge_pl = ParameterList {
            params: vec![ParameterValue {
                pid: pid::ENTITY_NAME,
                value: vec![0u8; 65_535],
            }],
        };
        let mut tmp_out = Vec::new();
        assert_eq!(
            edge_pl.encode(&mut tmp_out, true),
            Err(ReturnCode::OutOfResources)
        );

        // SequenceNumber::MAX saturation checks in StatelessWriter / StatefulWriter
        let mut sw_max = StatefulWriter::new(Guid::new(gp, EntityId::PARTICIPANT), 2);
        sw_max.next_sn = SequenceNumber::from_i64(i64::MAX);
        assert_eq!(
            sw_max.write_sample(vec![1]),
            Err(ReturnCode::OutOfResources)
        );
        let mut slw_max = StatelessWriter::new(Guid::new(gp, EntityId::PARTICIPANT));
        slw_max.next_sn = SequenceNumber::from_i64(i64::MAX);
        assert_eq!(
            slw_max.write_data(EntityId::UNKNOWN, vec![1], None),
            Err(ReturnCode::OutOfResources)
        );

        // Unknown submessage ID skips cleanly without error
        let mut unk_wire = [0u8; 24];
        let _ = RtpsHeader::new(gp).encode(&mut SliceWriter::new(&mut unk_wire[..20], false));
        unk_wire[20] = 0x7f;
        unk_wire[21] = 0x01;
        assert!(
            RtpsMessage::decode(&unk_wire)
                .unwrap()
                .submessages
                .is_empty()
        );
        let mut sw = StatefulWriter::new(Guid::new(gp, EntityId::PARTICIPANT), 4);
        assert!(
            sw.on_acknack(
                test_prefix(1),
                &AckNackSubmessage {
                    final_flag: false,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: EntityId::PARTICIPANT,
                    reader_sn_state: SequenceNumberSet::new(SequenceNumber::ONE),
                    count: 1,
                }
            )
            .unwrap()
            .is_empty()
        );

        // StatefulReader saturates cleanly at i64::MAX during drain & Gap
        let mut sr_max = StatefulReader::new(Guid::new(gp, EntityId::UNKNOWN));
        let max_sn = SequenceNumber::from_i64(i64::MAX);
        let w_prefix = test_prefix(6);
        sr_max
            .writer_expected_sn
            .insert(Guid::new(w_prefix, EntityId::PARTICIPANT), max_sn);
        let delivered = sr_max.on_data(
            w_prefix,
            &DataSubmessage {
                extra_flags: 0,
                reader_id: EntityId::UNKNOWN,
                writer_id: EntityId::PARTICIPANT,
                writer_sn: max_sn,
                inline_qos: None,
                serialized_payload: vec![7],
                data_flag: true,
                key_flag: false,
            },
        );
        assert_eq!(delivered.len(), 1);
        sr_max.writer_expected_sn.insert(
            Guid::new(test_prefix(7), EntityId::PARTICIPANT),
            SequenceNumber::from_i64(i64::MAX - 1),
        );
        let mut gap_set = SequenceNumberSet::new(max_sn);
        gap_set.insert(max_sn).unwrap();
        assert!(
            sr_max
                .on_gap(
                    test_prefix(7),
                    &GapSubmessage {
                        reader_id: EntityId::UNKNOWN,
                        writer_id: EntityId::PARTICIPANT,
                        gap_start: max_sn,
                        gap_list: gap_set,
                    }
                )
                .is_empty()
        );

        // AckNack requesting unsent future sequence number (>= next_sn) yields no repairs
        let mut sw_fut = StatefulWriter::new(Guid::new(gp, EntityId::PARTICIPANT), 4);
        let r_fut = test_prefix(8);
        sw_fut.match_reader(Guid::new(r_fut, EntityId::UNKNOWN));
        let mut fut_set = SequenceNumberSet::new(SequenceNumber::from_i64(5));
        fut_set.insert(SequenceNumber::from_i64(5)).unwrap();
        assert!(
            sw_fut
                .on_acknack(
                    r_fut,
                    &AckNackSubmessage {
                        final_flag: false,
                        reader_id: EntityId::UNKNOWN,
                        writer_id: EntityId::PARTICIPANT,
                        reader_sn_state: fut_set,
                        count: 1,
                    }
                )
                .unwrap()
                .is_empty()
        );

        // ParameterList strings with 1/2/3/4 byte lengths + invalid InfoTs time on wire
        let mut str_pl = ParameterList::new();
        str_pl.push_string(pid::TOPIC_NAME, "a", true).unwrap();
        str_pl.push_string(pid::TYPE_NAME, "ab", true).unwrap();
        let mut spl_wire = Vec::new();
        str_pl.encode(&mut spl_wire, true).unwrap();
        assert_eq!(
            ParameterList::decode(&mut SliceReader::new(&spl_wire, true))
                .unwrap()
                .params
                .len(),
            2
        );

        let mut bad_ts = [0u8; 32];
        let _ = RtpsHeader::new(gp).encode(&mut SliceWriter::new(&mut bad_ts[..20], false));
        bad_ts[20] = SubmessageId::InfoTs as u8;
        bad_ts[21] = 0x01; // LE
        bad_ts[22] = 8;
        bad_ts[24..28].copy_from_slice(&(-1i32).to_le_bytes()); // TIME_INVALID sec
        assert_eq!(RtpsMessage::decode(&bad_ts), Err(ReturnCode::BadParameter));
    }

    #[test]
    fn adversarial_rtps_wire_validation_gap_dos_and_endianness() {
        let gp = test_prefix(11);

        // 1. PAD with octetsToNextHeader == 0 precedes INFO_DST cleanly (§9.4.5.1.3)
        let pad_zero_wire = RtpsMessage {
            header: RtpsHeader::new(gp),
            submessages: vec![
                RtpsSubmessage::Pad(vec![]),
                RtpsSubmessage::InfoDst(InfoDstSubmessage {
                    guid_prefix: test_prefix(99),
                }),
            ],
        }
        .encode(true)
        .unwrap();
        let pad_dec = RtpsMessage::decode(&pad_zero_wire).unwrap();
        assert_eq!(pad_dec.submessages.len(), 2);
        assert_eq!(
            pad_dec.submessages[1],
            RtpsSubmessage::InfoDst(InfoDstSubmessage {
                guid_prefix: test_prefix(99)
            })
        );

        // 2. InfoTs with I=0 and octetsToNextHeader == 0 errors instead of eating next header
        let mut infots_zero = [0u8; 40];
        let _ = RtpsHeader::new(gp).encode(&mut SliceWriter::new(&mut infots_zero[..20], false));
        infots_zero[20] = SubmessageId::InfoTs as u8;
        infots_zero[21] = 0x01; // LE, I=0
        infots_zero[24] = SubmessageId::InfoDst as u8;
        assert_eq!(
            RtpsMessage::decode(&infots_zero),
            Err(ReturnCode::BadParameter)
        );

        // 3. InfoReplyIp4 rejects non-UDPV4 locators and roundtrips IPv4 octets in both LE and BE
        assert_eq!(
            RtpsMessage {
                header: RtpsHeader::new(gp),
                submessages: vec![RtpsSubmessage::InfoReplyIp4(InfoReplyIp4Submessage {
                    unicast_locator: Locator::from_ipv6([1; 16], 7400),
                    multicast_locator: None,
                })],
            }
            .encode(true),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            RtpsMessage {
                header: RtpsHeader::new(gp),
                submessages: vec![RtpsSubmessage::InfoReplyIp4(InfoReplyIp4Submessage {
                    unicast_locator: Locator::from_ipv4([10, 1, 2, 3], 7400),
                    multicast_locator: Some(Locator::from_ipv6([1; 16], 7400)),
                })],
            }
            .encode(true),
            Err(ReturnCode::BadParameter)
        );
        for le in [true, false] {
            let ip_msg = RtpsMessage {
                header: RtpsHeader::new(gp),
                submessages: vec![RtpsSubmessage::InfoReplyIp4(InfoReplyIp4Submessage {
                    unicast_locator: Locator::from_ipv4([192, 168, 10, 20], 7411),
                    multicast_locator: Some(Locator::from_ipv4([239, 255, 0, 1], 7400)),
                })],
            };
            let w = ip_msg.encode(le).unwrap();
            let d = RtpsMessage::decode(&w).unwrap();
            assert_eq!(d.submessages, ip_msg.submessages);
        }

        // 4. ParameterList NTP duration INFINITE, unaligned param length, MUST_UNDERSTAND, SENTINEL length
        let mut pl = ParameterList::new();
        pl.push_duration(pid::PARTICIPANT_LEASE_DURATION, Duration::INFINITE, true)
            .unwrap();
        let ld =
            ParameterList::decode_duration(pl.find(pid::PARTICIPANT_LEASE_DURATION).unwrap(), true)
                .unwrap();
        assert_eq!(ld, Duration::INFINITE);
        assert_eq!(
            ParameterList::decode_duration(&[0u8; 4], true),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            ParameterList::decode(&mut SliceReader::new(
                &[0x05, 0x00, 0x03, 0x00, 1, 2, 3, 0x01, 0x00, 0x00, 0x00],
                true
            )),
            Err(ReturnCode::BadParameter)
        );
        pl.push(0x4000 | 0x0099, vec![1, 2, 3, 4]).unwrap();
        assert_eq!(
            pl.reject_unknown_must_understand(&[pid::PARTICIPANT_LEASE_DURATION]),
            Err(ReturnCode::BadParameter)
        );
        assert!(
            ParameterList::decode(&mut SliceReader::new(
                &[0x01, 0x00, 0x04, 0x00, 0, 0, 0, 0],
                true
            ))
            .is_ok()
        );

        // 5. Normative Data, Heartbeat, Gap, DataFrag, NackFrag, HeartbeatFrag validation
        assert_eq!(
            RtpsMessage {
                header: RtpsHeader::new(gp),
                submessages: vec![RtpsSubmessage::Data(DataSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: EntityId::PARTICIPANT,
                    writer_sn: SequenceNumber::ONE,
                    inline_qos: None,
                    serialized_payload: vec![1, 2, 3, 4],
                    data_flag: true,
                    key_flag: true,
                })],
            }
            .encode(true),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            RtpsMessage {
                header: RtpsHeader::new(gp),
                submessages: vec![RtpsSubmessage::Data(DataSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: EntityId::PARTICIPANT,
                    writer_sn: SequenceNumber::ONE,
                    inline_qos: None,
                    serialized_payload: vec![1],
                    data_flag: false,
                    key_flag: false,
                })],
            }
            .encode(true),
            Err(ReturnCode::BadParameter)
        );
        let mut bad_dk = RtpsMessage {
            header: RtpsHeader::new(gp),
            submessages: vec![RtpsSubmessage::Data(DataSubmessage {
                extra_flags: 0,
                reader_id: EntityId::UNKNOWN,
                writer_id: EntityId::PARTICIPANT,
                writer_sn: SequenceNumber::ONE,
                inline_qos: None,
                serialized_payload: vec![1, 2, 3, 4],
                data_flag: true,
                key_flag: false,
            })],
        }
        .encode(true)
        .unwrap();
        bad_dk[21] |= 0x0c; // set both D and K bits
        assert_eq!(RtpsMessage::decode(&bad_dk), Err(ReturnCode::BadParameter));
        bad_dk[21] &= !0x08;
        bad_dk[40..44].copy_from_slice(&0u32.to_le_bytes()); // sn == 0 invalid
        assert_eq!(RtpsMessage::decode(&bad_dk), Err(ReturnCode::BadParameter));

        let bad_hb = RtpsMessage {
            header: RtpsHeader::new(gp),
            submessages: vec![RtpsSubmessage::Heartbeat(HeartbeatSubmessage {
                final_flag: false,
                liveliness_flag: false,
                reader_id: EntityId::UNKNOWN,
                writer_id: EntityId::PARTICIPANT,
                first_sn: SequenceNumber::from_i64(5),
                last_sn: SequenceNumber::from_i64(2),
                count: 1,
            })],
        }
        .encode(true)
        .unwrap();
        assert_eq!(RtpsMessage::decode(&bad_hb), Err(ReturnCode::BadParameter));

        let mut gset = SequenceNumberSet::new(SequenceNumber::from_i64(1));
        let _ = gset.insert(SequenceNumber::from_i64(1));
        let bad_gap = RtpsMessage {
            header: RtpsHeader::new(gp),
            submessages: vec![RtpsSubmessage::Gap(GapSubmessage {
                reader_id: EntityId::UNKNOWN,
                writer_id: EntityId::PARTICIPANT,
                gap_start: SequenceNumber::from_i64(5),
                gap_list: gset,
            })],
        }
        .encode(true)
        .unwrap();
        assert_eq!(RtpsMessage::decode(&bad_gap), Err(ReturnCode::BadParameter));

        for invalid_sub in [
            RtpsSubmessage::DataFrag(DataFragSubmessage {
                extra_flags: 0,
                reader_id: EntityId::UNKNOWN,
                writer_id: EntityId::PARTICIPANT,
                writer_sn: SequenceNumber::ZERO,
                fragment_starting_num: 1,
                fragments_in_submessage: 1,
                data_size: 4,
                fragment_size: 4,
                inline_qos: None,
                serialized_payload: vec![1; 4],
                key_flag: false,
            }),
            RtpsSubmessage::DataFrag(DataFragSubmessage {
                extra_flags: 0,
                reader_id: EntityId::UNKNOWN,
                writer_id: EntityId::PARTICIPANT,
                writer_sn: SequenceNumber::ONE,
                fragment_starting_num: 5,
                fragments_in_submessage: 1,
                data_size: 4,
                fragment_size: 4,
                inline_qos: None,
                serialized_payload: vec![1; 4],
                key_flag: false,
            }),
            RtpsSubmessage::DataFrag(DataFragSubmessage {
                extra_flags: 0,
                reader_id: EntityId::UNKNOWN,
                writer_id: EntityId::PARTICIPANT,
                writer_sn: SequenceNumber::ONE,
                fragment_starting_num: 1,
                fragments_in_submessage: 1,
                data_size: 4,
                fragment_size: 4,
                inline_qos: None,
                serialized_payload: vec![1; 12],
                key_flag: false,
            }),
            RtpsSubmessage::NackFrag(NackFragSubmessage {
                reader_id: EntityId::UNKNOWN,
                writer_id: EntityId::PARTICIPANT,
                writer_sn: SequenceNumber::ZERO,
                fragment_number_state: FragmentNumberSet::new(1).unwrap(),
                count: 1,
            }),
            RtpsSubmessage::HeartbeatFrag(HeartbeatFragSubmessage {
                reader_id: EntityId::UNKNOWN,
                writer_id: EntityId::PARTICIPANT,
                writer_sn: SequenceNumber::ONE,
                last_fragment_num: 0,
                count: 1,
            }),
        ] {
            let w = RtpsMessage {
                header: RtpsHeader::new(gp),
                submessages: vec![invalid_sub],
            }
            .encode(true)
            .unwrap();
            assert_eq!(RtpsMessage::decode(&w), Err(ReturnCode::BadParameter));
        }

        // 6. StatefulReader on_gap: preserves earlier SN=1, future gap 2..5 + huge i64::MAX jump O(1)
        let wp = test_prefix(21);
        let rp = test_prefix(22);
        let w_eid = EntityId::from_key_and_kind([0, 0, 1], EntityId::KIND_USER_WRITER_NO_KEY);
        let r_eid = EntityId::from_key_and_kind([0, 0, 1], EntityId::KIND_USER_READER_NO_KEY);
        let mut sr = StatefulReader::new(Guid::new(rp, r_eid));
        let w_guid = Guid::new(wp, w_eid);
        sr.match_writer(w_guid);

        // Future gap [2, 4] before SN=1 arrives; SN=1 must NOT be discarded!
        let gset2 = SequenceNumberSet::new(SequenceNumber::from_i64(5));
        assert!(
            sr.on_gap(
                wp,
                &GapSubmessage {
                    reader_id: r_eid,
                    writer_id: w_eid,
                    gap_start: SequenceNumber::from_i64(2),
                    gap_list: gset2,
                }
            )
            .is_empty()
        );
        assert_eq!(sr.writer_expected_sn[&w_guid], SequenceNumber::ONE);
        let d1 = sr.on_data(
            wp,
            &DataSubmessage {
                extra_flags: 0,
                reader_id: r_eid,
                writer_id: w_eid,
                writer_sn: SequenceNumber::ONE,
                inline_qos: None,
                serialized_payload: vec![11],
                data_flag: true,
                key_flag: false,
            },
        );
        assert_eq!(d1, vec![(SequenceNumber::ONE, vec![11])]);
        // Expected jumped cleanly past [2, 4] to 5!
        assert_eq!(sr.writer_expected_sn[&w_guid], SequenceNumber::from_i64(5));

        // Huge anti-DoS jump near i64::MAX
        let max_base = SequenceNumber::from_i64(i64::MAX);
        let mut big_set = SequenceNumberSet::new(max_base);
        let _ = big_set.insert(max_base);
        let _ = sr.on_gap(
            wp,
            &GapSubmessage {
                reader_id: r_eid,
                writer_id: w_eid,
                gap_start: SequenceNumber::from_i64(5),
                gap_list: big_set,
            },
        );
        assert_eq!(
            sr.writer_expected_sn[&w_guid],
            SequenceNumber::from_i64(i64::MAX)
        );
        // Safe heartbeat at i64::MAX without overflow
        let _ = sr.on_heartbeat(
            wp,
            &HeartbeatSubmessage {
                final_flag: false,
                liveliness_flag: false,
                reader_id: r_eid,
                writer_id: w_eid,
                first_sn: max_base,
                last_sn: max_base,
                count: 10,
            },
        );
        sr.unmatch_writer(w_guid);
        assert_eq!(sr.buffered_samples, 0);

        // 7. StatefulReader buffer bounds, Heartbeat first_sn advance & drain_ready, StatefulWriter acknack hb
        let mut sw = StatefulWriter::new(w_guid, 4);
        assert_eq!(sw.highest_sent_sn(), SequenceNumber::ZERO);
        sw.match_reader(sr.guid);
        let _ = sw.write_sample_with_ts(vec![1], Some(Time::ZERO)).unwrap();
        assert_eq!(
            sw.write_sample_with_ts(vec![1], Some(Time::INVALID)),
            Err(ReturnCode::BadParameter)
        );
        // Non-final empty AckNack when unacked sample exists emits final Heartbeat
        let hbreply = sw
            .on_acknack(
                rp,
                &AckNackSubmessage {
                    final_flag: false,
                    reader_id: r_eid,
                    writer_id: w_eid,
                    reader_sn_state: SequenceNumberSet::new(SequenceNumber::ONE),
                    count: 1,
                },
            )
            .unwrap();
        assert!(matches!(
            hbreply.first(),
            Some(RtpsSubmessage::Heartbeat(_))
        ));
        // Wrong writer_id ignored
        assert!(
            sw.on_acknack(
                rp,
                &AckNackSubmessage {
                    final_flag: false,
                    reader_id: r_eid,
                    writer_id: EntityId::PARTICIPANT,
                    reader_sn_state: SequenceNumberSet::new(SequenceNumber::ONE),
                    count: 2,
                },
            )
            .unwrap()
            .is_empty()
        );
        sw.unmatch_reader(sr.guid);

        let mut sr2 = StatefulReader::new(Guid::new(rp, r_eid));
        sr2.max_buffered_samples = 1;
        sr2.match_writer(w_guid);
        assert!(
            sr2.on_data(
                wp,
                &DataSubmessage {
                    extra_flags: 0,
                    reader_id: r_eid,
                    writer_id: w_eid,
                    writer_sn: SequenceNumber::from_i64(2),
                    inline_qos: None,
                    serialized_payload: vec![2],
                    data_flag: true,
                    key_flag: false,
                },
            )
            .is_empty()
        );
        // Exceeds max_buffered_samples = 1 -> dropped
        assert!(
            sr2.on_data(
                wp,
                &DataSubmessage {
                    extra_flags: 0,
                    reader_id: r_eid,
                    writer_id: w_eid,
                    writer_sn: SequenceNumber::from_i64(3),
                    inline_qos: None,
                    serialized_payload: vec![3],
                    data_flag: true,
                    key_flag: false,
                },
            )
            .is_empty()
        );
        // Heartbeat with first_sn=2 advances expected to 2; drain_ready yields sample 2
        let _ = sr2.on_heartbeat(
            wp,
            &HeartbeatSubmessage {
                final_flag: true,
                liveliness_flag: false,
                reader_id: r_eid,
                writer_id: w_eid,
                first_sn: SequenceNumber::from_i64(2),
                last_sn: SequenceNumber::from_i64(2),
                count: 1,
            },
        );
        let ready = sr2.drain_ready(w_guid);
        assert_eq!(ready, vec![(SequenceNumber::from_i64(2), vec![2])]);
        // Duplicate/older heartbeat count and wrong reader_id ignored
        assert!(
            sr2.on_heartbeat(
                wp,
                &HeartbeatSubmessage {
                    final_flag: false,
                    liveliness_flag: false,
                    reader_id: r_eid,
                    writer_id: w_eid,
                    first_sn: SequenceNumber::from_i64(2),
                    last_sn: SequenceNumber::from_i64(2),
                    count: 1,
                },
            )
            .is_none()
        );
        assert!(
            sr2.on_heartbeat(
                wp,
                &HeartbeatSubmessage {
                    final_flag: false,
                    liveliness_flag: false,
                    reader_id: EntityId::PARTICIPANT,
                    writer_id: w_eid,
                    first_sn: SequenceNumber::from_i64(2),
                    last_sn: SequenceNumber::from_i64(2),
                    count: 5,
                },
            )
            .is_none()
        );

        // 8. Additional coverage: sw.on_acknack emitting Gap without Heartbeat,
        // sr.on_gap pruning already-buffered SN + max range truncation,
        // sr.on_heartbeat pruning buffered < first_sn, drain_ready on unknown writer
        let mut sw_gap = StatefulWriter::new(w_guid, 1);
        sw_gap.match_reader(sr.guid);
        let _ = sw_gap.write_sample(vec![1]).unwrap();
        let _ = sw_gap.write_sample(vec![2]).unwrap(); // SN=1 evicted from history
        let mut gap_req = SequenceNumberSet::new(SequenceNumber::ONE);
        let _ = gap_req.insert(SequenceNumber::ONE);
        let gap_repairs = sw_gap
            .on_acknack(
                rp,
                &AckNackSubmessage {
                    final_flag: false,
                    reader_id: r_eid,
                    writer_id: w_eid,
                    reader_sn_state: gap_req,
                    count: 1,
                },
            )
            .unwrap();
        assert!(matches!(gap_repairs.first(), Some(RtpsSubmessage::Gap(_))));

        let mut sr_cov = StatefulReader::new(Guid::new(rp, r_eid));
        sr_cov.match_writer(w_guid);
        assert!(sr_cov.drain_ready(Guid::UNKNOWN).is_empty());
        assert!(
            sr_cov
                .on_data(
                    wp,
                    &DataSubmessage {
                        extra_flags: 0,
                        reader_id: r_eid,
                        writer_id: w_eid,
                        writer_sn: SequenceNumber::from_i64(2),
                        inline_qos: None,
                        serialized_payload: vec![2],
                        data_flag: true,
                        key_flag: false,
                    },
                )
                .is_empty()
        );
        let mut prune_set = SequenceNumberSet::new(SequenceNumber::from_i64(3));
        let _ = prune_set.insert(SequenceNumber::from_i64(3));
        let _ = sr_cov.on_gap(
            wp,
            &GapSubmessage {
                reader_id: r_eid,
                writer_id: w_eid,
                gap_start: SequenceNumber::from_i64(2),
                gap_list: prune_set,
            },
        );
        assert_eq!(sr_cov.buffered_samples, 0);

        // Buffer SN=5 then advance first_sn=6 via heartbeat to exercise heartbeat prune
        let _ = sr_cov.on_data(
            wp,
            &DataSubmessage {
                extra_flags: 0,
                reader_id: r_eid,
                writer_id: w_eid,
                writer_sn: SequenceNumber::from_i64(5),
                inline_qos: None,
                serialized_payload: vec![5],
                data_flag: true,
                key_flag: false,
            },
        );
        let _ = sr_cov.on_heartbeat(
            wp,
            &HeartbeatSubmessage {
                final_flag: false,
                liveliness_flag: false,
                reader_id: r_eid,
                writer_id: w_eid,
                first_sn: SequenceNumber::from_i64(6),
                last_sn: SequenceNumber::from_i64(6),
                count: 1,
            },
        );
        assert_eq!(sr_cov.buffered_samples, 0);

        // Gapped range truncation (> MAX_GAPPED_RANGES_PER_WRITER) & empty/invalid range no-op
        let mut tmp_ranges = Vec::new();
        StatefulReader::insert_gapped_range(&mut tmp_ranges, 10, 5);
        assert!(tmp_ranges.is_empty());
        for i in 0..=MAX_GAPPED_RANGES_PER_WRITER + 2 {
            let s = (i as i64) * 3 + 10;
            StatefulReader::insert_gapped_range(&mut tmp_ranges, s, s);
        }
        assert_eq!(tmp_ranges.len(), MAX_GAPPED_RANGES_PER_WRITER);
    }
}
