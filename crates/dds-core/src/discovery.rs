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

//! RTPS 2.5 Simple Participant Discovery Protocol (SPDP, §8.5.3) and Simple Endpoint
//! Discovery Protocol (SEDP, §8.5.4) wire payloads and QoS/Partition RxO matchers.

#![forbid(unsafe_code)]

use crate::rtps::{
    Locator, ParameterList, durability_to_rtps_wire, liveliness_to_rtps_wire,
    ownership_to_rtps_wire, pid, reliability_to_rtps_wire, rtps_wire_to_reliability,
};
use dds_primitives::{
    DdsResult, DestinationOrderKind, DurabilityKind, Duration, EntityId, Guid, GuidPrefix,
    LivelinessKind, OfferedEndpointQos, OwnershipKind, PresentationAccessScope, ProtocolVersion,
    RequestedEndpointQos, ReturnCode, RxoResult, SliceReader, SliceWriter, Time, VendorId,
    align_up, check_rxo_compatibility, partition_matches,
};

const MAX_SEDP_PARTITIONS: usize = 64;

const SPDP_KNOWN_PIDS: &[u16] = &[
    pid::PROTOCOL_VERSION,
    pid::VENDOR_ID,
    pid::PARTICIPANT_GUID,
    pid::BUILTIN_ENDPOINT_SET,
    pid::METATRAFFIC_UNICAST_LOCATOR,
    pid::DEFAULT_UNICAST_LOCATOR,
    pid::PARTICIPANT_LEASE_DURATION,
];

const SEDP_KNOWN_PIDS: &[u16] = &[
    pid::ENDPOINT_GUID,
    pid::TOPIC_NAME,
    pid::TYPE_NAME,
    pid::RELIABILITY,
    pid::DURABILITY,
    pid::OWNERSHIP,
    pid::OWNERSHIP_STRENGTH,
    pid::LIVELINESS,
    pid::DEADLINE,
    pid::LATENCY_BUDGET,
    pid::DESTINATION_ORDER,
    pid::PRESENTATION,
    pid::PARTITION,
    pid::UNICAST_LOCATOR,
];

/// Normative RTPS 2.5 §9.6.1.3 `BuiltinEndpointSet_t` bitmask constants.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct BuiltinEndpointSet(pub u32);

impl BuiltinEndpointSet {
    pub const PARTICIPANT_ANNOUNCER: u32 = 1 << 0;
    pub const PARTICIPANT_DETECTOR: u32 = 1 << 1;
    pub const PUBLICATIONS_ANNOUNCER: u32 = 1 << 2;
    pub const PUBLICATIONS_DETECTOR: u32 = 1 << 3;
    pub const SUBSCRIPTIONS_ANNOUNCER: u32 = 1 << 4;
    pub const SUBSCRIPTIONS_DETECTOR: u32 = 1 << 5;
    pub const PARTICIPANT_MESSAGE_DATA_WRITER: u32 = 1 << 10;
    pub const PARTICIPANT_MESSAGE_DATA_READER: u32 = 1 << 11;
    pub const TOPICS_ANNOUNCER: u32 = 1 << 28;
    pub const TOPICS_DETECTOR: u32 = 1 << 29;

    pub const FULL_DEFAULT: Self = Self(
        Self::PARTICIPANT_ANNOUNCER
            | Self::PARTICIPANT_DETECTOR
            | Self::PUBLICATIONS_ANNOUNCER
            | Self::PUBLICATIONS_DETECTOR
            | Self::SUBSCRIPTIONS_ANNOUNCER
            | Self::SUBSCRIPTIONS_DETECTOR
            | Self::PARTICIPANT_MESSAGE_DATA_WRITER
            | Self::PARTICIPANT_MESSAGE_DATA_READER,
    );
}

/// SPDP `SPDPdiscoveredParticipantData` (§8.5.3.2 / §9.6.2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpdpDiscoveredParticipantData {
    pub protocol_version: ProtocolVersion,
    pub vendor_id: VendorId,
    pub guid: Guid,
    pub builtin_endpoints: BuiltinEndpointSet,
    pub metatraffic_unicast_locators: Vec<Locator>,
    pub default_unicast_locators: Vec<Locator>,
    pub lease_duration: Duration,
}

impl SpdpDiscoveredParticipantData {
    #[must_use]
    pub fn new(prefix: GuidPrefix, metatraffic_unicast: Locator, default_unicast: Locator) -> Self {
        Self {
            protocol_version: ProtocolVersion::V2_5,
            vendor_id: VendorId::DDS_VERIFIED_RS,
            guid: Guid::new(prefix, EntityId::PARTICIPANT),
            builtin_endpoints: BuiltinEndpointSet::FULL_DEFAULT,
            metatraffic_unicast_locators: vec![metatraffic_unicast],
            default_unicast_locators: vec![default_unicast],
            lease_duration: Duration {
                sec: 100,
                nanosec: 0,
            },
        }
    }

    pub fn to_parameter_list(&self, le: bool) -> DdsResult<ParameterList> {
        let mut pl = ParameterList::new();
        pl.push(
            pid::PROTOCOL_VERSION,
            vec![
                self.protocol_version.major,
                self.protocol_version.minor,
                0,
                0,
            ],
        )?;
        pl.push(
            pid::VENDOR_ID,
            vec![self.vendor_id.0[0], self.vendor_id.0[1], 0, 0],
        )?;
        pl.push_guid(pid::PARTICIPANT_GUID, self.guid)?;
        let mut be = [0u8; 4];
        let mut bew = SliceWriter::new(&mut be, le);
        bew.write_u32(self.builtin_endpoints.0)?;
        pl.push(pid::BUILTIN_ENDPOINT_SET, be.to_vec())?;
        for &loc in &self.metatraffic_unicast_locators {
            pl.push_locator(pid::METATRAFFIC_UNICAST_LOCATOR, loc, le)?;
        }
        for &loc in &self.default_unicast_locators {
            pl.push_locator(pid::DEFAULT_UNICAST_LOCATOR, loc, le)?;
        }
        pl.push_duration(pid::PARTICIPANT_LEASE_DURATION, self.lease_duration, le)?;
        Ok(pl)
    }

    pub fn from_parameter_list(pl: &ParameterList, le: bool) -> DdsResult<Self> {
        pl.reject_unknown_must_understand(SPDP_KNOWN_PIDS)?;
        let Some(pguid) = pl.find(pid::PARTICIPANT_GUID) else {
            return Err(ReturnCode::BadParameter);
        };
        if pguid.len() < 16 {
            return Err(ReturnCode::BadParameter);
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&pguid[..16]);
        let guid = Guid::from_bytes(arr);

        let pv = pl
            .find(pid::PROTOCOL_VERSION)
            .filter(|b| b.len() >= 2)
            .map_or(ProtocolVersion::V2_5, |b| ProtocolVersion {
                major: b[0],
                minor: b[1],
            });
        let vid = pl
            .find(pid::VENDOR_ID)
            .filter(|b| b.len() >= 2)
            .map_or(VendorId::UNKNOWN, |b| VendorId([b[0], b[1]]));

        let mut endpoints = BuiltinEndpointSet::default();
        if let Some(be) = pl.find(pid::BUILTIN_ENDPOINT_SET)
            && be.len() >= 4
        {
            let mut r = SliceReader::new(be, le);
            endpoints = BuiltinEndpointSet(r.read_u32()?);
        }

        let mut lease_duration = Duration {
            sec: 100,
            nanosec: 0,
        };
        if let Some(ld) = pl.find(pid::PARTICIPANT_LEASE_DURATION) {
            lease_duration = ParameterList::decode_duration(ld, le)?;
        }

        let mut meta = Vec::new();
        let mut def = Vec::new();
        for p in &pl.params {
            if (p.pid == pid::METATRAFFIC_UNICAST_LOCATOR || p.pid == pid::DEFAULT_UNICAST_LOCATOR)
                && p.value.len() >= Locator::WIRE_LEN
            {
                let mut r = SliceReader::new(&p.value, le);
                let loc = Locator::decode(&mut r)?;
                if p.pid == pid::METATRAFFIC_UNICAST_LOCATOR {
                    meta.push(loc);
                } else {
                    def.push(loc);
                }
            }
        }
        Ok(Self {
            protocol_version: pv,
            vendor_id: vid,
            guid,
            builtin_endpoints: endpoints,
            metatraffic_unicast_locators: meta,
            default_unicast_locators: def,
            lease_duration,
        })
    }
}

/// Lease table entry tracking participant liveness (`last_seen + lease_duration`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParticipantLease {
    pub data: SpdpDiscoveredParticipantData,
    pub last_seen: Time,
}

impl ParticipantLease {
    #[must_use]
    pub fn is_expired(&self, now: Time) -> bool {
        if self.data.lease_duration.is_infinite() {
            return false;
        }
        let Some(dur_ns) = self.data.lease_duration.to_nanos() else {
            // Treat invalid/negative lease durations as immediately expired rather than immortal.
            return true;
        };
        let last_ns =
            (self.last_seen.sec as i128) * 1_000_000_000 + (self.last_seen.nanosec as i128);
        let now_ns = (now.sec as i128) * 1_000_000_000 + (now.nanosec as i128);
        now_ns.saturating_sub(last_ns) >= dur_ns as i128
    }
}

/// SEDP publication/subscription discovery record (§8.5.4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SedpDiscoveredEndpointData {
    pub endpoint_guid: Guid,
    pub topic_name: String,
    pub type_name: String,
    pub is_writer: bool,
    pub offered_qos: OfferedEndpointQos,
    pub requested_qos: RequestedEndpointQos,
    pub partitions: Vec<String>,
    pub ownership_strength: i32,
    pub unicast_locators: Vec<Locator>,
}

impl SedpDiscoveredEndpointData {
    pub fn to_parameter_list(&self, le: bool) -> DdsResult<ParameterList> {
        let mut pl = ParameterList::new();
        pl.push_guid(pid::ENDPOINT_GUID, self.endpoint_guid)?;
        pl.push_string(pid::TOPIC_NAME, &self.topic_name, le)?;
        pl.push_string(pid::TYPE_NAME, &self.type_name, le)?;
        let (rel, dur, own, liv, deadline, latency, dest_order, pres) = if self.is_writer {
            (
                self.offered_qos.reliability,
                self.offered_qos.durability.kind,
                self.offered_qos.ownership.kind,
                self.offered_qos.liveliness,
                self.offered_qos.deadline.period,
                self.offered_qos.latency_budget.duration,
                self.offered_qos.destination_order.kind,
                self.offered_qos.presentation,
            )
        } else {
            (
                self.requested_qos.reliability,
                self.requested_qos.durability.kind,
                self.requested_qos.ownership.kind,
                self.requested_qos.liveliness,
                self.requested_qos.deadline.period,
                self.requested_qos.latency_budget.duration,
                self.requested_qos.destination_order.kind,
                self.requested_qos.presentation,
            )
        };
        let (mb_sec, mb_frac) = rel.max_blocking_time.to_rtps_wire()?;
        let mut rel_b = [0u8; 12];
        let mut rw = SliceWriter::new(&mut rel_b, le);
        rw.write_i32(reliability_to_rtps_wire(rel.kind))?;
        rw.write_i32(mb_sec)?;
        rw.write_u32(mb_frac)?;
        pl.push(pid::RELIABILITY, rel_b.to_vec())?;

        let mut dur_b = [0u8; 4];
        SliceWriter::new(&mut dur_b, le).write_i32(durability_to_rtps_wire(dur))?;
        pl.push(pid::DURABILITY, dur_b.to_vec())?;

        let mut own_b = [0u8; 4];
        SliceWriter::new(&mut own_b, le).write_i32(ownership_to_rtps_wire(own))?;
        pl.push(pid::OWNERSHIP, own_b.to_vec())?;

        let mut str_b = [0u8; 4];
        SliceWriter::new(&mut str_b, le).write_i32(self.ownership_strength)?;
        pl.push(pid::OWNERSHIP_STRENGTH, str_b.to_vec())?;

        let (liv_sec, liv_frac) = liv.lease_duration.to_rtps_wire()?;
        let mut liv_b = [0u8; 12];
        let mut lw = SliceWriter::new(&mut liv_b, le);
        lw.write_i32(liveliness_to_rtps_wire(liv.kind))?;
        lw.write_i32(liv_sec)?;
        lw.write_u32(liv_frac)?;
        pl.push(pid::LIVELINESS, liv_b.to_vec())?;

        pl.push_duration(pid::DEADLINE, deadline, le)?;
        pl.push_duration(pid::LATENCY_BUDGET, latency, le)?;

        let mut do_b = [0u8; 4];
        SliceWriter::new(&mut do_b, le).write_i32(dest_order as i32)?;
        pl.push(pid::DESTINATION_ORDER, do_b.to_vec())?;

        let mut pres_b = [0u8; 8];
        let mut pw = SliceWriter::new(&mut pres_b, le);
        pw.write_i32(pres.access_scope as i32)?;
        pw.write_u8(u8::from(pres.coherent_access))?;
        pw.write_u8(u8::from(pres.ordered_access))?;
        pl.push(pid::PRESENTATION, pres_b.to_vec())?;

        if !self.partitions.is_empty() {
            if self.partitions.len() > MAX_SEDP_PARTITIONS {
                return Err(ReturnCode::OutOfResources);
            }
            let mut total_bytes = 4usize;
            for part in &self.partitions {
                let s_bytes = 4usize.saturating_add(part.len()).saturating_add(1);
                total_bytes = total_bytes.saturating_add(align_up(s_bytes, 4)?);
            }
            let mut pbuf = vec![0u8; total_bytes];
            let mut part_w = SliceWriter::new(&mut pbuf, le);
            part_w.write_u32(self.partitions.len() as u32)?;
            for part in &self.partitions {
                part_w.write_str(part)?;
                part_w.align(4)?;
            }
            pl.push(pid::PARTITION, pbuf)?;
        }

        for &loc in &self.unicast_locators {
            pl.push_locator(pid::UNICAST_LOCATOR, loc, le)?;
        }
        Ok(pl)
    }

    pub fn from_parameter_list(pl: &ParameterList, le: bool) -> DdsResult<Self> {
        pl.reject_unknown_must_understand(SEDP_KNOWN_PIDS)?;
        let Some(eg) = pl.find(pid::ENDPOINT_GUID) else {
            return Err(ReturnCode::BadParameter);
        };
        if eg.len() < 16 {
            return Err(ReturnCode::BadParameter);
        }
        let mut gbytes = [0u8; 16];
        gbytes.copy_from_slice(&eg[..16]);
        let endpoint_guid = Guid::from_bytes(gbytes);
        let is_writer = endpoint_guid.entity_id.is_writer();

        let topic_name = read_pid_string(pl, pid::TOPIC_NAME, le)?;
        let type_name = read_pid_string(pl, pid::TYPE_NAME, le)?;

        let mut offered = OfferedEndpointQos::default();
        let mut requested = RequestedEndpointQos::default();
        if let Some(rb) = pl.find(pid::RELIABILITY) {
            if rb.len() < 4 {
                return Err(ReturnCode::BadParameter);
            }
            let mut rr = SliceReader::new(rb, le);
            let code = rr.read_i32()?;
            let rk = rtps_wire_to_reliability(code).ok_or(ReturnCode::BadParameter)?;
            offered.reliability.kind = rk;
            requested.reliability.kind = rk;
            if rb.len() >= 12 {
                let mb = ParameterList::decode_duration(&rb[4..12], le)?;
                offered.reliability.max_blocking_time = mb;
                requested.reliability.max_blocking_time = mb;
            }
        }
        if let Some(db) = pl.find(pid::DURABILITY) {
            if db.len() < 4 {
                return Err(ReturnCode::BadParameter);
            }
            let dk = match SliceReader::new(db, le).read_i32()? {
                0 => DurabilityKind::Volatile,
                1 => DurabilityKind::TransientLocal,
                2 => DurabilityKind::Transient,
                3 => DurabilityKind::Persistent,
                _ => return Err(ReturnCode::BadParameter),
            };
            offered.durability.kind = dk;
            requested.durability.kind = dk;
        }
        if let Some(ob) = pl.find(pid::OWNERSHIP) {
            if ob.len() < 4 {
                return Err(ReturnCode::BadParameter);
            }
            let ok = match SliceReader::new(ob, le).read_i32()? {
                0 => OwnershipKind::Shared,
                1 => OwnershipKind::Exclusive,
                _ => return Err(ReturnCode::BadParameter),
            };
            offered.ownership.kind = ok;
            requested.ownership.kind = ok;
        }
        let ownership_strength = if let Some(sb) = pl.find(pid::OWNERSHIP_STRENGTH)
            && sb.len() >= 4
        {
            SliceReader::new(sb, le).read_i32()?
        } else {
            0
        };
        if let Some(lb) = pl.find(pid::LIVELINESS) {
            if lb.len() < 12 {
                return Err(ReturnCode::BadParameter);
            }
            let mut lr = SliceReader::new(lb, le);
            let lk = match lr.read_i32()? {
                0 => LivelinessKind::Automatic,
                1 => LivelinessKind::ManualByParticipant,
                2 => LivelinessKind::ManualByTopic,
                _ => return Err(ReturnCode::BadParameter),
            };
            let ld = ParameterList::decode_duration(&lb[4..12], le)?;
            offered.liveliness.kind = lk;
            offered.liveliness.lease_duration = ld;
            requested.liveliness.kind = lk;
            requested.liveliness.lease_duration = ld;
        }
        if let Some(dl) = pl.find(pid::DEADLINE) {
            let period = ParameterList::decode_duration(dl, le)?;
            offered.deadline.period = period;
            requested.deadline.period = period;
        }
        if let Some(lat) = pl.find(pid::LATENCY_BUDGET) {
            let dur = ParameterList::decode_duration(lat, le)?;
            offered.latency_budget.duration = dur;
            requested.latency_budget.duration = dur;
        }
        if let Some(dob) = pl.find(pid::DESTINATION_ORDER) {
            if dob.len() < 4 {
                return Err(ReturnCode::BadParameter);
            }
            let dk = match SliceReader::new(dob, le).read_i32()? {
                0 => DestinationOrderKind::ByReceptionTimestamp,
                1 => DestinationOrderKind::BySourceTimestamp,
                _ => return Err(ReturnCode::BadParameter),
            };
            offered.destination_order.kind = dk;
            requested.destination_order.kind = dk;
        }
        if let Some(pb) = pl.find(pid::PRESENTATION) {
            if pb.len() < 6 {
                return Err(ReturnCode::BadParameter);
            }
            let mut pr = SliceReader::new(pb, le);
            let scope = match pr.read_i32()? {
                0 => PresentationAccessScope::Instance,
                1 => PresentationAccessScope::Topic,
                2 => PresentationAccessScope::Group,
                _ => return Err(ReturnCode::BadParameter),
            };
            let coherent = pr.read_u8()? != 0;
            let ordered = pr.read_u8()? != 0;
            offered.presentation.access_scope = scope;
            offered.presentation.coherent_access = coherent;
            offered.presentation.ordered_access = ordered;
            requested.presentation = offered.presentation;
        }
        let mut partitions = Vec::new();
        if let Some(part_b) = pl.find(pid::PARTITION) {
            let mut pr = SliceReader::new(part_b, le);
            let count = pr.read_u32()? as usize;
            if count > MAX_SEDP_PARTITIONS {
                return Err(ReturnCode::OutOfResources);
            }
            for _ in 0..count {
                partitions.push(pr.read_str()?.to_owned());
                pr.align(4)?;
            }
        }
        let mut unicast_locators = Vec::new();
        for p in &pl.params {
            if p.pid == pid::UNICAST_LOCATOR && p.value.len() >= Locator::WIRE_LEN {
                unicast_locators.push(Locator::decode(&mut SliceReader::new(&p.value, le))?);
            }
        }
        Ok(Self {
            endpoint_guid,
            topic_name,
            type_name,
            is_writer,
            offered_qos: offered,
            requested_qos: requested,
            partitions,
            ownership_strength,
            unicast_locators,
        })
    }

    /// Evaluates DDS 1.4 §2.2.3 endpoint matching (topic, type, partition intersection, and 8 RxO policies).
    #[must_use]
    pub fn matches(&self, other: &Self) -> Option<RxoResult> {
        if self.is_writer == other.is_writer
            || self.topic_name != other.topic_name
            || self.type_name != other.type_name
        {
            return None;
        }
        if !partitions_intersect(&self.partitions, &other.partitions) {
            return None;
        }
        let (writer, reader) = if self.is_writer {
            (&self.offered_qos, &other.requested_qos)
        } else {
            (&other.offered_qos, &self.requested_qos)
        };
        Some(check_rxo_compatibility(writer, reader))
    }
}

fn read_pid_string(pl: &ParameterList, pid_val: u16, le: bool) -> DdsResult<String> {
    let Some(bytes) = pl.find(pid_val) else {
        return Err(ReturnCode::BadParameter);
    };
    let mut r = SliceReader::new(bytes, le);
    Ok(r.read_str()?.to_owned())
}

/// Evaluates symmetric POSIX glob intersection of two DDS Partition lists (empty = `[""]`).
#[must_use]
pub fn partitions_intersect(offered: &[String], requested: &[String]) -> bool {
    let eff_o: &[String] = if offered.is_empty() { &[] } else { offered };
    let eff_r: &[String] = if requested.is_empty() { &[] } else { requested };
    if eff_o.is_empty() && eff_r.is_empty() {
        return true;
    }
    if eff_o.is_empty() {
        return eff_r.iter().any(|r| partition_matches("", r));
    }
    if eff_r.is_empty() {
        return eff_o.iter().any(|o| partition_matches(o, ""));
    }
    for o in eff_o {
        for r in eff_r {
            if partition_matches(o, r) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use dds_primitives::ReliabilityKind;

    #[test]
    fn spdp_parameter_list_roundtrip_and_lease_expiry() {
        let spdp = SpdpDiscoveredParticipantData::new(
            GuidPrefix([7u8; 12]),
            Locator::from_ipv4([127, 0, 0, 1], 7410),
            Locator::from_ipv4([127, 0, 0, 1], 7411),
        );
        for le in [true, false] {
            let pl = spdp.to_parameter_list(le).unwrap();
            let decoded = SpdpDiscoveredParticipantData::from_parameter_list(&pl, le).unwrap();
            assert_eq!(decoded, spdp);
        }
        let lease = ParticipantLease {
            data: spdp,
            last_seen: Time::new(10, 0).unwrap(),
        };
        assert!(!lease.is_expired(Time::new(50, 0).unwrap()));
        assert!(lease.is_expired(Time::new(110, 0).unwrap()));
    }

    #[test]
    fn sedp_roundtrip_and_matching_rxo_plus_partitions() {
        let wp = GuidPrefix([1u8; 12]);
        let rp = GuidPrefix([2u8; 12]);
        let mut off = OfferedEndpointQos::default();
        off.reliability.kind = ReliabilityKind::Reliable;
        off.durability.kind = DurabilityKind::TransientLocal;
        off.ownership.kind = OwnershipKind::Exclusive;
        off.liveliness.kind = LivelinessKind::ManualByTopic;

        let writer = SedpDiscoveredEndpointData {
            endpoint_guid: Guid::new(
                wp,
                EntityId::from_key_and_kind([0, 0, 1], EntityId::KIND_USER_WRITER_WITH_KEY),
            ),
            topic_name: "Square".into(),
            type_name: "ShapeType".into(),
            is_writer: true,
            offered_qos: off,
            requested_qos: RequestedEndpointQos::default(),
            partitions: vec!["lab/*".into()],
            ownership_strength: 10,
            unicast_locators: vec![Locator::from_ipv4([127, 0, 0, 1], 7411)],
        };
        let pl = writer.to_parameter_list(true).unwrap();
        let decoded = SedpDiscoveredEndpointData::from_parameter_list(&pl, true).unwrap();
        assert_eq!(decoded.topic_name, "Square");
        assert_eq!(
            decoded.offered_qos.reliability.kind,
            ReliabilityKind::Reliable
        );
        assert_eq!(
            decoded.offered_qos.durability.kind,
            DurabilityKind::TransientLocal
        );
        assert_eq!(decoded.partitions, vec!["lab/*".to_string()]);
        assert_eq!(decoded.ownership_strength, 10);

        let mut reader = SedpDiscoveredEndpointData {
            endpoint_guid: Guid::new(
                rp,
                EntityId::from_key_and_kind([0, 0, 2], EntityId::KIND_USER_READER_WITH_KEY),
            ),
            topic_name: "Square".into(),
            type_name: "ShapeType".into(),
            is_writer: false,
            offered_qos: OfferedEndpointQos::default(),
            requested_qos: RequestedEndpointQos::default(),
            partitions: vec!["lab/robot1".into()],
            ownership_strength: 0,
            unicast_locators: vec![],
        };
        reader.requested_qos.ownership.kind = OwnershipKind::Exclusive;
        assert!(writer.matches(&reader).unwrap().compatible);
        assert!(reader.matches(&writer).unwrap().compatible);

        // Incompatible QoS detected
        reader.requested_qos.durability.kind = DurabilityKind::Persistent;
        assert!(!writer.matches(&reader).unwrap().compatible);

        // Partition mismatch -> None (not matched)
        reader.partitions = vec!["prod/*".into()];
        assert!(writer.matches(&reader).is_none());
    }

    #[test]
    fn partition_empty_and_missing_pid_errors() {
        assert!(partitions_intersect(&[], &[]));
        assert!(partitions_intersect(&[], &["*".into()]));
        assert!(partitions_intersect(&["*".into()], &[]));
        assert!(!partitions_intersect(&[], &["prod".into()]));

        let empty = ParameterList::new();
        assert_eq!(
            SpdpDiscoveredParticipantData::from_parameter_list(&empty, true),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            SedpDiscoveredEndpointData::from_parameter_list(&empty, true),
            Err(ReturnCode::BadParameter)
        );
    }

    #[test]
    fn reader_roundtrip_all_qos_variants_and_truncations() {
        let mut req = RequestedEndpointQos::default();
        req.durability.kind = DurabilityKind::Persistent;
        req.ownership.kind = OwnershipKind::Shared;
        req.liveliness.kind = LivelinessKind::ManualByParticipant;
        req.reliability.kind = ReliabilityKind::Reliable;
        let reader_ep = SedpDiscoveredEndpointData {
            endpoint_guid: Guid::new(
                GuidPrefix([3u8; 12]),
                EntityId::from_key_and_kind([0, 0, 9], EntityId::KIND_USER_READER_NO_KEY),
            ),
            topic_name: "T1".into(),
            type_name: "Ty1".into(),
            is_writer: false,
            offered_qos: OfferedEndpointQos::default(),
            requested_qos: req,
            partitions: vec![],
            ownership_strength: 0,
            unicast_locators: vec![],
        };
        let pl = reader_ep.to_parameter_list(true).unwrap();
        let dec = SedpDiscoveredEndpointData::from_parameter_list(&pl, true).unwrap();
        assert!(!dec.is_writer);
        assert_eq!(
            dec.requested_qos.durability.kind,
            DurabilityKind::Persistent
        );
        assert_eq!(
            dec.requested_qos.liveliness.kind,
            LivelinessKind::ManualByParticipant
        );

        // Topic mismatch -> None
        let mut other = reader_ep.clone();
        other.is_writer = true;
        other.topic_name = "Other".into();
        assert!(reader_ep.matches(&other).is_none());

        // Infinite lease never expires
        let mut spdp = SpdpDiscoveredParticipantData::new(
            GuidPrefix([4u8; 12]),
            Locator::from_ipv4([127, 0, 0, 1], 7400),
            Locator::from_ipv4([127, 0, 0, 1], 7401),
        );
        spdp.lease_duration = Duration::INFINITE;
        assert!(
            !ParticipantLease {
                data: spdp,
                last_seen: Time::ZERO
            }
            .is_expired(Time::new(999, 0).unwrap())
        );

        // Short/truncated GUID parameters rejected cleanly
        let mut short_spdp = ParameterList::new();
        short_spdp
            .push(pid::PARTICIPANT_GUID, vec![1, 2, 3])
            .unwrap();
        assert_eq!(
            SpdpDiscoveredParticipantData::from_parameter_list(&short_spdp, true),
            Err(ReturnCode::BadParameter)
        );
        let mut short_sedp = ParameterList::new();
        short_sedp.push(pid::ENDPOINT_GUID, vec![1, 2, 3]).unwrap();
        assert_eq!(
            SedpDiscoveredEndpointData::from_parameter_list(&short_sedp, true),
            Err(ReturnCode::BadParameter)
        );

        // Exercise remaining Durability & Liveliness variants in roundtrip
        let mut ep2 = reader_ep.clone();
        ep2.requested_qos.durability.kind = DurabilityKind::Transient;
        ep2.requested_qos.liveliness.kind = LivelinessKind::Automatic;
        let dec2 = SedpDiscoveredEndpointData::from_parameter_list(
            &ep2.to_parameter_list(true).unwrap(),
            true,
        )
        .unwrap();
        assert_eq!(
            dec2.requested_qos.durability.kind,
            DurabilityKind::Transient
        );
        assert_eq!(
            dec2.requested_qos.liveliness.kind,
            LivelinessKind::Automatic
        );

        ep2.requested_qos.durability.kind = DurabilityKind::Volatile;
        let dec3 = SedpDiscoveredEndpointData::from_parameter_list(
            &ep2.to_parameter_list(true).unwrap(),
            true,
        )
        .unwrap();
        assert_eq!(dec3.requested_qos.durability.kind, DurabilityKind::Volatile);

        // Invalid lease duration expires immediately rather than becoming immortal
        let mut bad_lease = SpdpDiscoveredParticipantData::new(
            GuidPrefix([4u8; 12]),
            Locator::from_ipv4([127, 0, 0, 1], 7400),
            Locator::from_ipv4([127, 0, 0, 1], 7401),
        );
        bad_lease.lease_duration = Duration {
            sec: -1,
            nanosec: 0,
        };
        assert!(
            ParticipantLease {
                data: bad_lease,
                last_seen: Time::ZERO
            }
            .is_expired(Time::ZERO)
        );

        let mut min_pl = ParameterList::new();
        min_pl
            .push_guid(pid::ENDPOINT_GUID, reader_ep.endpoint_guid)
            .unwrap();
        assert_eq!(
            SedpDiscoveredEndpointData::from_parameter_list(&min_pl, true),
            Err(ReturnCode::BadParameter)
        );
        min_pl.push_string(pid::TOPIC_NAME, "T", true).unwrap();
        min_pl.push_string(pid::TYPE_NAME, "Y", true).unwrap();
        assert_eq!(
            SedpDiscoveredEndpointData::from_parameter_list(&min_pl, true)
                .unwrap()
                .ownership_strength,
            0
        );

        // Full RxO QoS PIDs roundtrip + invalid wire discriminant / MUST_UNDERSTAND rejections
        let mut full_ep = reader_ep.clone();
        full_ep.requested_qos.deadline.period = Duration::new(5, 0).unwrap();
        full_ep.requested_qos.latency_budget.duration = Duration::new(1, 0).unwrap();
        full_ep.requested_qos.destination_order.kind = DestinationOrderKind::BySourceTimestamp;
        full_ep.requested_qos.presentation.access_scope = PresentationAccessScope::Group;
        full_ep.requested_qos.presentation.coherent_access = true;
        full_ep.requested_qos.presentation.ordered_access = true;
        full_ep.requested_qos.reliability.max_blocking_time = Duration::new(2, 0).unwrap();
        full_ep.partitions = vec!["alpha".into(), "beta".into()];
        let full_pl = full_ep.to_parameter_list(true).unwrap();
        let full_dec = SedpDiscoveredEndpointData::from_parameter_list(&full_pl, true).unwrap();
        assert_eq!(full_dec.partitions, full_ep.partitions);
        assert_eq!(
            full_dec.requested_qos.destination_order.kind,
            DestinationOrderKind::BySourceTimestamp
        );
        assert_eq!(
            full_dec.requested_qos.presentation.access_scope,
            PresentationAccessScope::Group
        );
        assert_eq!(
            full_dec.requested_qos.deadline.period,
            Duration::new(5, 0).unwrap()
        );
        assert_eq!(
            full_dec.requested_qos.reliability.max_blocking_time,
            Duration::new(2, 0).unwrap()
        );

        let mut bad_enum = full_pl.clone();
        bad_enum
            .params
            .iter_mut()
            .find(|p| p.pid == pid::DURABILITY)
            .unwrap()
            .value = 99i32.to_le_bytes().to_vec();
        assert_eq!(
            SedpDiscoveredEndpointData::from_parameter_list(&bad_enum, true),
            Err(ReturnCode::BadParameter)
        );
        for (bad_pid, bad_val) in [
            (pid::RELIABILITY, 99i32.to_le_bytes().to_vec()),
            (pid::OWNERSHIP, 99i32.to_le_bytes().to_vec()),
            (pid::LIVELINESS, vec![99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            (pid::DESTINATION_ORDER, 99i32.to_le_bytes().to_vec()),
            (pid::PRESENTATION, vec![99, 0, 0, 0, 0, 0, 0, 0]),
            (pid::RELIABILITY, vec![1, 0]),
            (pid::DURABILITY, vec![1, 0]),
            (pid::OWNERSHIP, vec![1, 0]),
            (pid::LIVELINESS, vec![1, 0]),
            (pid::DESTINATION_ORDER, vec![1, 0]),
            (pid::PRESENTATION, vec![1, 0]),
        ] {
            let mut m = min_pl.clone();
            m.push(bad_pid, bad_val).unwrap();
            assert_eq!(
                SedpDiscoveredEndpointData::from_parameter_list(&m, true),
                Err(ReturnCode::BadParameter)
            );
        }
        let mut too_many_parts = full_ep.clone();
        too_many_parts.partitions = vec!["p".into(); MAX_SEDP_PARTITIONS + 1];
        assert_eq!(
            too_many_parts.to_parameter_list(true),
            Err(ReturnCode::OutOfResources)
        );
        let mut bad_dec_parts = min_pl.clone();
        bad_dec_parts
            .push(pid::PARTITION, 99u32.to_le_bytes().to_vec())
            .unwrap();
        assert_eq!(
            SedpDiscoveredEndpointData::from_parameter_list(&bad_dec_parts, true),
            Err(ReturnCode::OutOfResources)
        );
        let mut topic_pres = full_ep.clone();
        topic_pres.requested_qos.presentation.access_scope = PresentationAccessScope::Topic;
        let dec_tp = SedpDiscoveredEndpointData::from_parameter_list(
            &topic_pres.to_parameter_list(true).unwrap(),
            true,
        )
        .unwrap();
        assert_eq!(
            dec_tp.requested_qos.presentation.access_scope,
            PresentationAccessScope::Topic
        );
    }
}
