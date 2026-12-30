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

//! Safe DDS 1.4 DCPS entity hierarchy (`DomainParticipantFactory`, `DomainParticipant`,
//! `Topic`, `ContentFilteredTopic`, `Publisher`, `Subscriber`, `DataWriter`, `DataReader`,
//! `WaitSet`, Conditions, and `Listener` events) wired over RTPS 2.5 and pluggable transports.

#![forbid(unsafe_code)]

use crate::discovery::{SedpDiscoveredEndpointData, SpdpDiscoveredParticipantData};
use crate::filter::{FieldResolver, FilterExpression, QueryExpression, compare_values};
use crate::history::{HistoryCache, HistoryConfig, HistorySample, SampleInfo};
use crate::rtps::{
    DataSubmessage, Locator, RtpsMessage, RtpsSubmessage, StatefulReader, StatefulWriter,
    StatelessReader, StatelessWriter, pid,
};
use crate::transport::{InProcessBus, Transport, UdpTransport};
use dds_primitives::{
    DdsResult, DomainId, EntityId, Guid, GuidPrefix, InstanceHandle, InstanceStateMask,
    OfferedEndpointQos, ReliabilityKind, RequestedEndpointQos, ReturnCode, RtpsHeader,
    SampleStateMask, SequenceNumber, StatusKind, StatusMask, Time, ViewStateMask,
    validate_reader_qos, validate_writer_qos,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_EVENTS: usize = 1024;
const MAX_OUTBOUND_QUEUE: usize = 1024;
const MAX_DRIVE_PACKETS: usize = 256;
const MAX_REPAIR_BATCH_BYTES: usize = 56_000;

static NEXT_PARTICIPANT_ID: AtomicU64 = AtomicU64::new(1);

/// Opaque typed sample returned by [`DataReader`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sample<T> {
    pub data: T,
    pub info: SampleInfo,
}

/// Recorded DDS listener notification event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ListenerEvent {
    DataAvailable {
        reader_guid: Guid,
    },
    PublicationMatched {
        writer_guid: Guid,
        reader_guid: Guid,
    },
    SubscriptionMatched {
        reader_guid: Guid,
        writer_guid: Guid,
    },
    OfferedIncompatibleQos {
        writer_guid: Guid,
        mask: u32,
    },
    RequestedIncompatibleQos {
        reader_guid: Guid,
        mask: u32,
    },
}

/// DDS 1.4 `GuardCondition`.
#[derive(Clone, Debug, Default)]
pub struct GuardCondition {
    pub id: u64,
    triggered: bool,
}

impl GuardCondition {
    #[must_use]
    pub fn new(id: u64) -> Self {
        Self {
            id,
            triggered: false,
        }
    }

    pub fn set_trigger_value(&mut self, value: bool) {
        self.triggered = value;
    }

    #[must_use]
    pub fn get_trigger_value(&self) -> bool {
        self.triggered
    }
}

/// DDS 1.4 `StatusCondition`.
#[derive(Clone, Debug)]
pub struct StatusCondition {
    pub id: u64,
    pub enabled_statuses: StatusMask,
    pub status_changes: StatusMask,
}

impl StatusCondition {
    #[must_use]
    pub fn new(id: u64) -> Self {
        Self {
            id,
            enabled_statuses: StatusKind::ALL,
            status_changes: StatusKind::NONE,
        }
    }

    #[must_use]
    pub fn get_trigger_value(&self) -> bool {
        self.enabled_statuses.intersects(self.status_changes)
    }
}

/// DDS 1.4 `ReadCondition`.
#[derive(Clone, Debug)]
pub struct ReadCondition {
    pub id: u64,
    pub sample_mask: SampleStateMask,
    pub view_mask: ViewStateMask,
    pub instance_mask: InstanceStateMask,
}

impl ReadCondition {
    #[must_use]
    pub fn is_triggered(&self, cache: &HistoryCache) -> bool {
        cache.has_matching_sample(self.sample_mask, self.view_mask, self.instance_mask)
    }
}

/// DDS 1.4 `QueryCondition`.
#[derive(Clone, Debug)]
pub struct QueryCondition {
    pub read: ReadCondition,
    pub query: QueryExpression,
    pub params: Vec<String>,
}

/// Tagged condition attached to a [`WaitSet`].
#[derive(Clone, Debug)]
pub enum WaitSetCondition {
    Guard(GuardCondition),
    Status(StatusCondition),
    Read(ReadCondition),
    Query(QueryCondition),
}

impl WaitSetCondition {
    #[must_use]
    pub fn id(&self) -> u64 {
        match self {
            Self::Guard(c) => c.id,
            Self::Status(c) => c.id,
            Self::Read(c) => c.id,
            Self::Query(c) => c.read.id,
        }
    }
}

/// DDS 1.4 `WaitSet` dispatching triggered attached conditions.
#[derive(Clone, Debug, Default)]
pub struct WaitSet {
    conditions: Vec<WaitSetCondition>,
}

impl WaitSet {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attach(&mut self, cond: WaitSetCondition) -> DdsResult<()> {
        if self.conditions.iter().any(|c| c.id() == cond.id()) {
            // DDS 1.4 §2.2.2.1.6.1: attaching an already-attached condition succeeds as no-op.
            return Ok(());
        }
        self.conditions.push(cond);
        Ok(())
    }

    pub fn detach(&mut self, id: u64) -> DdsResult<()> {
        let Some(pos) = self.conditions.iter().position(|c| c.id() == id) else {
            return Err(ReturnCode::PreconditionNotMet);
        };
        self.conditions.remove(pos);
        Ok(())
    }

    #[must_use]
    pub fn condition_count(&self) -> usize {
        self.conditions.len()
    }

    #[must_use]
    pub fn evaluate(&self, cache: Option<&HistoryCache>) -> Vec<u64> {
        self.evaluate_with_decoder(cache, |_| Ok(crate::filter::FieldMap::new()))
    }

    /// Evaluates all attached conditions, using `decode_fields` for [`QueryCondition`] predicates.
    #[must_use]
    pub fn evaluate_with_decoder<F>(
        &self,
        cache: Option<&HistoryCache>,
        decode_fields: F,
    ) -> Vec<u64>
    where
        F: Fn(&[u8]) -> DdsResult<crate::filter::FieldMap>,
    {
        let mut active = Vec::new();
        for c in &self.conditions {
            let triggered = match c {
                WaitSetCondition::Guard(g) => g.get_trigger_value(),
                WaitSetCondition::Status(s) => s.get_trigger_value(),
                WaitSetCondition::Read(r) => cache.is_some_and(|hc| r.is_triggered(hc)),
                WaitSetCondition::Query(q) => cache.is_some_and(|hc| {
                    let matching = hc.peek_matching_samples(
                        q.read.sample_mask,
                        q.read.view_mask,
                        q.read.instance_mask,
                    );
                    let Some(ref filter) = q.query.filter else {
                        return !matching.is_empty();
                    };
                    let refs: Vec<&str> = q.params.iter().map(String::as_str).collect();
                    matching.iter().any(|s| {
                        s.info.valid_data
                            && decode_fields(&s.payload)
                                .is_ok_and(|fm| filter.eval(&fm, &refs).unwrap_or(false))
                    })
                }),
            };
            if triggered {
                active.push(c.id());
            }
        }
        active
    }
}

/// DDS 1.4 `Topic`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Topic {
    pub name: String,
    pub type_name: String,
}

/// DDS 1.4 `ContentFilteredTopic` wrapping a [`Topic`] and SQL [`FilterExpression`].
#[derive(Clone, Debug, PartialEq)]
pub struct ContentFilteredTopic {
    pub name: String,
    pub related_topic: Topic,
    pub filter: FilterExpression,
    pub parameters: Vec<String>,
}

impl ContentFilteredTopic {
    pub fn new(
        name: impl Into<String>,
        related_topic: Topic,
        expression: &str,
        parameters: Vec<String>,
    ) -> DdsResult<Self> {
        let filter = FilterExpression::parse(expression)?;
        Ok(Self {
            name: name.into(),
            related_topic,
            filter,
            parameters,
        })
    }

    pub fn matches_fields(&self, fields: &impl FieldResolver) -> DdsResult<bool> {
        let refs: Vec<&str> = self.parameters.iter().map(String::as_str).collect();
        self.filter.eval(fields, &refs)
    }
}

/// DDS 1.4 `Publisher` partition and QoS holder.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Publisher {
    pub name: String,
    pub partitions: Vec<String>,
}

/// DDS 1.4 `Subscriber` partition and QoS holder.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Subscriber {
    pub name: String,
    pub partitions: Vec<String>,
}

/// DDS 1.4 `DataWriter` backed by RTPS [`StatefulWriter`] or [`StatelessWriter`].
#[derive(Clone, Debug)]
pub struct DataWriter {
    pub guid: Guid,
    pub topic: Topic,
    pub qos: OfferedEndpointQos,
    pub partitions: Vec<String>,
    pub ownership_strength: i32,
    pub stateful: StatefulWriter,
    pub stateless: StatelessWriter,
    pub matched_readers: Vec<(Guid, Locator)>,
    outbound_queue: Vec<(Locator, RtpsMessage)>,
}

impl DataWriter {
    pub fn new(
        guid: Guid,
        topic: Topic,
        qos: OfferedEndpointQos,
        partitions: Vec<String>,
        ownership_strength: i32,
        max_history: usize,
    ) -> DdsResult<Self> {
        validate_writer_qos(&qos)?;
        Ok(Self {
            guid,
            topic,
            qos,
            partitions,
            ownership_strength,
            stateful: StatefulWriter::new(guid, max_history),
            stateless: StatelessWriter::new(guid),
            matched_readers: Vec::new(),
            outbound_queue: Vec::new(),
        })
    }

    /// Serializes and queues a payload sample for matched remote readers.
    pub fn write(&mut self, payload: Vec<u8>, timestamp: Time) -> DdsResult<SequenceNumber> {
        if !timestamp.is_valid() {
            return Err(ReturnCode::BadParameter);
        }
        let msg = if self.qos.reliability.kind == ReliabilityKind::Reliable {
            self.stateful
                .write_sample_with_ts(payload, Some(timestamp))?
        } else {
            self.stateless
                .write_data(EntityId::UNKNOWN, payload, Some(timestamp))?
        };
        let sn = msg
            .submessages
            .iter()
            .rev()
            .find_map(|s| match s {
                RtpsSubmessage::Data(d) => Some(d.writer_sn),
                _ => None,
            })
            .unwrap_or(SequenceNumber::ZERO);

        if self
            .outbound_queue
            .len()
            .saturating_add(self.matched_readers.len())
            > MAX_OUTBOUND_QUEUE
        {
            return Err(ReturnCode::OutOfResources);
        }
        for &(_, loc) in &self.matched_readers {
            let mut directed = msg.clone();
            if self.qos.reliability.kind == ReliabilityKind::Reliable {
                let hb = self.stateful.build_heartbeat(EntityId::UNKNOWN, false);
                directed.submessages.push(hb);
            }
            self.outbound_queue.push((loc, directed));
        }
        Ok(sn)
    }

    /// Emits discovery metadata for SEDP announcement.
    #[must_use]
    pub fn discovery_data(&self, local_locator: Locator) -> SedpDiscoveredEndpointData {
        SedpDiscoveredEndpointData {
            endpoint_guid: self.guid,
            topic_name: self.topic.name.clone(),
            type_name: self.topic.type_name.clone(),
            is_writer: true,
            offered_qos: self.qos,
            requested_qos: RequestedEndpointQos::default(),
            partitions: self.partitions.clone(),
            ownership_strength: self.ownership_strength,
            unicast_locators: vec![local_locator],
        }
    }
}

/// DDS 1.4 `DataReader` backed by [`HistoryCache`] + RTPS [`StatefulReader`]/[`StatelessReader`].
#[derive(Clone, Debug)]
pub struct DataReader {
    pub guid: Guid,
    pub topic: Topic,
    pub qos: RequestedEndpointQos,
    pub partitions: Vec<String>,
    pub cache: HistoryCache,
    pub stateful: StatefulReader,
    pub stateless: StatelessReader,
    pub matched_writers: BTreeMap<Guid, (i32, Locator)>,
    pub content_filter: Option<ContentFilteredTopic>,
    outbound_queue: Vec<(Locator, RtpsMessage)>,
}

impl DataReader {
    pub fn new(
        guid: Guid,
        topic: Topic,
        qos: RequestedEndpointQos,
        partitions: Vec<String>,
    ) -> DdsResult<Self> {
        validate_reader_qos(&qos)?;
        let hcfg = HistoryConfig {
            history: qos.history,
            resource_limits: qos.resource_limits,
            lifespan: dds_primitives::LifespanQos::default(),
            time_based_filter: qos.time_based_filter,
            ownership: qos.ownership,
            destination_order: qos.destination_order,
            reader_data_lifecycle: dds_primitives::ReaderDataLifecycleQos::default(),
        };
        let cache = HistoryCache::new(hcfg)?;
        Ok(Self {
            guid,
            topic,
            qos,
            partitions,
            cache,
            stateful: StatefulReader::new(guid),
            stateless: StatelessReader::new(guid),
            matched_writers: BTreeMap::new(),
            content_filter: None,
            outbound_queue: Vec::new(),
        })
    }

    pub fn take_raw(&mut self, max_samples: usize) -> Vec<HistorySample> {
        self.cache.take(
            SampleStateMask::ANY,
            ViewStateMask::ANY,
            InstanceStateMask::ANY,
            max_samples,
        )
    }

    #[must_use]
    pub fn peek_next_raw(&self) -> Option<&crate::history::HistorySample> {
        self.cache.peek_next_any()
    }

    pub fn read_raw(&mut self, max_samples: usize) -> Vec<HistorySample> {
        self.cache.read(
            SampleStateMask::ANY,
            ViewStateMask::ANY,
            InstanceStateMask::ANY,
            max_samples,
        )
    }

    /// Filters a set of decoded samples using an attached [`ContentFilteredTopic`] if present.
    pub fn filter_samples<T, F>(
        &self,
        samples: Vec<HistorySample>,
        decode: F,
    ) -> DdsResult<Vec<Sample<T>>>
    where
        F: Fn(&[u8]) -> DdsResult<(T, crate::filter::FieldMap)>,
    {
        let mut out = Vec::new();
        for s in samples {
            let (data, fields) = decode(&s.payload)?;
            if let Some(ref cft) = self.content_filter
                && !cft.matches_fields(&fields)?
            {
                continue;
            }
            out.push(Sample { data, info: s.info });
        }
        Ok(out)
    }

    /// Evaluates a DDS 1.4 [`QueryExpression`] (`filter` + `order_by`) over raw cache samples.
    pub fn query_samples<T, F>(
        &mut self,
        max_samples: usize,
        query: &QueryExpression,
        params: &[&str],
        decode: F,
    ) -> DdsResult<Vec<Sample<T>>>
    where
        F: Fn(&[u8]) -> DdsResult<(T, crate::filter::FieldMap)>,
    {
        let samples = self.read_raw(max_samples);
        let mut with_fields = Vec::new();
        for s in samples {
            if !s.info.valid_data {
                continue;
            }
            let (data, fields) = decode(&s.payload)?;
            if let Some(ref flt) = query.filter
                && !flt.eval(&fields, params)?
            {
                continue;
            }
            with_fields.push((Sample { data, info: s.info }, fields));
        }
        if !query.order_by.is_empty() {
            with_fields.sort_by(|(_, fa), (_, fb)| {
                for key in &query.order_by {
                    if let (Some(va), Some(vb)) = (fa.get_field(key), fb.get_field(key))
                        && let Some(ord) = compare_values(&va, &vb)
                        && ord != std::cmp::Ordering::Equal
                    {
                        return ord;
                    }
                }
                std::cmp::Ordering::Equal
            });
        }
        Ok(with_fields.into_iter().map(|(s, _)| s).collect())
    }

    #[must_use]
    pub fn discovery_data(&self, local_locator: Locator) -> SedpDiscoveredEndpointData {
        SedpDiscoveredEndpointData {
            endpoint_guid: self.guid,
            topic_name: self.topic.name.clone(),
            type_name: self.topic.type_name.clone(),
            is_writer: false,
            offered_qos: OfferedEndpointQos::default(),
            requested_qos: self.qos,
            partitions: self.partitions.clone(),
            ownership_strength: 0,
            unicast_locators: vec![local_locator],
        }
    }
}

/// Entry point creating isolated or networked [`DomainParticipant`]s.
pub struct DomainParticipantFactory;

impl DomainParticipantFactory {
    pub fn create_inprocess_participant(
        domain_id: DomainId,
        bus: &InProcessBus,
        port_hint: u32,
    ) -> DomainParticipant {
        let loc = Locator::from_ipv4([127, 0, 0, 1], port_hint);
        let tr = bus.create_transport(loc);
        DomainParticipant::new(domain_id, Box::new(tr))
    }

    pub fn create_udp_participant(
        domain_id: DomainId,
        bind_ip: [u8; 4],
        port: u16,
    ) -> DdsResult<DomainParticipant> {
        let tr = UdpTransport::bind_ipv4(bind_ip, port)?;
        Ok(DomainParticipant::new(domain_id, Box::new(tr)))
    }
}

/// DDS 1.4 `DomainParticipant` managing discovery, local endpoints, listeners, and RTPS step loop.
pub struct DomainParticipant {
    pub domain_id: DomainId,
    pub guid_prefix: GuidPrefix,
    pub transport: Box<dyn Transport>,
    pub writers: BTreeMap<EntityId, DataWriter>,
    pub readers: BTreeMap<EntityId, DataReader>,
    pub discovered_participants: BTreeMap<GuidPrefix, SpdpDiscoveredParticipantData>,
    pub events: Vec<ListenerEvent>,
    next_entity_num: u32,
    spdp_peers: Vec<Locator>,
}

impl DomainParticipant {
    #[must_use]
    pub fn new(domain_id: DomainId, transport: Box<dyn Transport>) -> Self {
        let seq = NEXT_PARTICIPANT_ID.fetch_add(1, Ordering::Relaxed);
        let mut prefix = [0u8; 12];
        prefix[0..4].copy_from_slice(&(domain_id.value() as u32).to_be_bytes());
        prefix[4..12].copy_from_slice(&seq.to_be_bytes());
        Self {
            domain_id,
            guid_prefix: GuidPrefix(prefix),
            transport,
            writers: BTreeMap::new(),
            readers: BTreeMap::new(),
            discovered_participants: BTreeMap::new(),
            events: Vec::new(),
            next_entity_num: 1,
            spdp_peers: Vec::new(),
        }
    }

    fn push_event(&mut self, ev: ListenerEvent) {
        if self.events.len() >= MAX_EVENTS {
            self.events.remove(0);
        }
        self.events.push(ev);
    }

    pub fn add_spdp_peer(&mut self, locator: Locator) {
        if !self.spdp_peers.contains(&locator) {
            self.spdp_peers.push(locator);
        }
    }

    fn alloc_entity_id(&mut self, kind: u8) -> DdsResult<EntityId> {
        if self.next_entity_num > 0x00ff_ffff {
            return Err(ReturnCode::OutOfResources);
        }
        let id = self.next_entity_num;
        self.next_entity_num += 1;
        let b = id.to_be_bytes();
        Ok(EntityId::from_key_and_kind([b[1], b[2], b[3]], kind))
    }

    pub fn create_topic(&self, name: &str, type_name: &str) -> DdsResult<Topic> {
        if name.is_empty() || type_name.is_empty() {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Topic {
            name: name.to_owned(),
            type_name: type_name.to_owned(),
        })
    }

    pub fn create_datawriter(
        &mut self,
        pub_entity: &Publisher,
        topic: Topic,
        qos: OfferedEndpointQos,
        ownership_strength: i32,
        max_history: usize,
    ) -> DdsResult<EntityId> {
        let eid = self.alloc_entity_id(EntityId::KIND_USER_WRITER_WITH_KEY)?;
        let guid = Guid::new(self.guid_prefix, eid);
        let dw = DataWriter::new(
            guid,
            topic,
            qos,
            pub_entity.partitions.clone(),
            ownership_strength,
            max_history,
        )?;
        self.writers.insert(eid, dw);
        Ok(eid)
    }

    pub fn create_datareader(
        &mut self,
        sub_entity: &Subscriber,
        topic: Topic,
        qos: RequestedEndpointQos,
    ) -> DdsResult<EntityId> {
        let eid = self.alloc_entity_id(EntityId::KIND_USER_READER_WITH_KEY)?;
        let guid = Guid::new(self.guid_prefix, eid);
        let dr = DataReader::new(guid, topic, qos, sub_entity.partitions.clone())?;
        self.readers.insert(eid, dr);
        Ok(eid)
    }

    /// Directly matches a local or remote peer's discovery endpoints (SEDP) and logs events.
    pub fn match_remote_endpoint(&mut self, remote: &SedpDiscoveredEndpointData) {
        let Some(&remote_loc) = remote.unicast_locators.first() else {
            return;
        };
        let mut new_events = Vec::new();
        if remote.is_writer {
            for dr in self.readers.values_mut() {
                let local_meta = dr.discovery_data(self.transport.local_locator());
                if let Some(rxo) = local_meta.matches(remote) {
                    if rxo.compatible {
                        let is_new = dr
                            .matched_writers
                            .insert(
                                remote.endpoint_guid,
                                (remote.ownership_strength, remote_loc),
                            )
                            .is_none();
                        dr.stateful.match_writer(remote.endpoint_guid);
                        if is_new {
                            new_events.push(ListenerEvent::SubscriptionMatched {
                                reader_guid: dr.guid,
                                writer_guid: remote.endpoint_guid,
                            });
                        }
                    } else {
                        new_events.push(ListenerEvent::RequestedIncompatibleQos {
                            reader_guid: dr.guid,
                            mask: rxo.incompatible_policy_mask,
                        });
                    }
                }
            }
        } else {
            for dw in self.writers.values_mut() {
                let local_meta = dw.discovery_data(self.transport.local_locator());
                if let Some(rxo) = local_meta.matches(remote) {
                    if rxo.compatible {
                        let is_new = !dw
                            .matched_readers
                            .iter()
                            .any(|(g, _)| *g == remote.endpoint_guid);
                        if is_new {
                            dw.matched_readers.push((remote.endpoint_guid, remote_loc));
                            dw.stateful.match_reader(remote.endpoint_guid);
                            new_events.push(ListenerEvent::PublicationMatched {
                                writer_guid: dw.guid,
                                reader_guid: remote.endpoint_guid,
                            });
                        }
                    } else {
                        new_events.push(ListenerEvent::OfferedIncompatibleQos {
                            writer_guid: dw.guid,
                            mask: rxo.incompatible_policy_mask,
                        });
                    }
                }
            }
        }
        for ev in new_events {
            self.push_event(ev);
        }
    }

    /// Performs mutual SEDP endpoint matching between two live same-domain participants.
    pub fn discover_participant(&mut self, peer: &mut DomainParticipant) {
        if self.domain_id != peer.domain_id {
            return;
        }
        let local_loc = self.transport.local_locator();
        let peer_loc = peer.transport.local_locator();
        let spdp_self = SpdpDiscoveredParticipantData::new(self.guid_prefix, local_loc, local_loc);
        let spdp_peer = SpdpDiscoveredParticipantData::new(peer.guid_prefix, peer_loc, peer_loc);
        self.discovered_participants
            .insert(peer.guid_prefix, spdp_peer);
        peer.discovered_participants
            .insert(self.guid_prefix, spdp_self);

        let local_endpoints: Vec<SedpDiscoveredEndpointData> = self
            .writers
            .values()
            .map(|w| w.discovery_data(local_loc))
            .chain(self.readers.values().map(|r| r.discovery_data(local_loc)))
            .collect();
        let peer_endpoints: Vec<SedpDiscoveredEndpointData> = peer
            .writers
            .values()
            .map(|w| w.discovery_data(peer_loc))
            .chain(peer.readers.values().map(|r| r.discovery_data(peer_loc)))
            .collect();

        for ep in &peer_endpoints {
            self.match_remote_endpoint(ep);
        }
        for ep in &local_endpoints {
            peer.match_remote_endpoint(ep);
        }
    }

    /// Flushes outbound writer/reader RTPS packets and processes up to `MAX_DRIVE_PACKETS` incoming datagrams.
    pub fn drive(&mut self, now: Time) -> DdsResult<usize> {
        let mut processed = 0usize;
        self.flush_outbound()?;

        while processed < MAX_DRIVE_PACKETS
            && let Some((src_loc, bytes)) = self.transport.recv()?
        {
            let Ok(msg) = RtpsMessage::decode(&bytes) else {
                continue;
            };
            processed += 1;
            let mut src_prefix = msg.header.guid_prefix;
            let mut dest_prefix: Option<GuidPrefix> = None;
            let mut rx_timestamp: Option<Time> = None;
            let mut reply_locator = src_loc;

            for sub in &msg.submessages {
                match sub {
                    RtpsSubmessage::InfoSrc(info) => {
                        src_prefix = info.guid_prefix;
                    }
                    RtpsSubmessage::InfoDst(info) => {
                        dest_prefix = Some(info.guid_prefix);
                    }
                    RtpsSubmessage::InfoTs(info) => {
                        rx_timestamp = info.timestamp;
                    }
                    RtpsSubmessage::InfoReplyIp4(info) => {
                        reply_locator = info.unicast_locator;
                    }
                    _ if dest_prefix
                        .is_some_and(|p| p != GuidPrefix::UNKNOWN && p != self.guid_prefix) =>
                    {
                        continue;
                    }
                    RtpsSubmessage::Data(d) => {
                        let ts = rx_timestamp.unwrap_or(now);
                        self.handle_incoming_data(src_prefix, d, ts, now)?;
                    }
                    RtpsSubmessage::Heartbeat(hb) => {
                        let mut pending_events = Vec::new();
                        for dr in self.readers.values_mut() {
                            if dr.qos.reliability.kind != ReliabilityKind::Reliable {
                                continue;
                            }
                            let w_guid = Guid::new(src_prefix, hb.writer_id);
                            if let Some(&(strength, wloc)) = dr.matched_writers.get(&w_guid) {
                                if let Some(ack_sub) = dr.stateful.on_heartbeat(src_prefix, hb)
                                    && dr.outbound_queue.len() < MAX_OUTBOUND_QUEUE
                                {
                                    dr.outbound_queue.push((
                                        wloc,
                                        RtpsMessage {
                                            header: RtpsHeader::new(self.guid_prefix),
                                            submessages: vec![ack_sub],
                                        },
                                    ));
                                }
                                for (sn, payload) in dr.stateful.drain_ready(w_guid) {
                                    let (stored, _) = dr.cache.insert_sample_checked(
                                        InstanceHandle::NIL,
                                        payload,
                                        rx_timestamp.unwrap_or(now),
                                        now,
                                        w_guid,
                                        strength,
                                        sn,
                                    )?;
                                    if stored {
                                        pending_events.push(ListenerEvent::DataAvailable {
                                            reader_guid: dr.guid,
                                        });
                                    }
                                }
                            }
                        }
                        for ev in pending_events {
                            self.push_event(ev);
                        }
                    }
                    RtpsSubmessage::AckNack(ack) => {
                        if let Some(dw) = self.writers.get_mut(&ack.writer_id) {
                            let repairs = dw.stateful.on_acknack(src_prefix, ack)?;
                            let mut batch = Vec::new();
                            let mut batch_bytes = 0usize;
                            for rep in repairs {
                                let est = match &rep {
                                    RtpsSubmessage::Data(d) => 32 + d.serialized_payload.len(),
                                    _ => 64,
                                };
                                if !batch.is_empty() && batch_bytes + est > MAX_REPAIR_BATCH_BYTES {
                                    if dw.outbound_queue.len() < MAX_OUTBOUND_QUEUE {
                                        dw.outbound_queue.push((
                                            reply_locator,
                                            RtpsMessage {
                                                header: RtpsHeader::new(self.guid_prefix),
                                                submessages: core::mem::take(&mut batch),
                                            },
                                        ));
                                    }
                                    batch_bytes = 0;
                                }
                                batch_bytes += est;
                                batch.push(rep);
                            }
                            if !batch.is_empty() && dw.outbound_queue.len() < MAX_OUTBOUND_QUEUE {
                                dw.outbound_queue.push((
                                    reply_locator,
                                    RtpsMessage {
                                        header: RtpsHeader::new(self.guid_prefix),
                                        submessages: batch,
                                    },
                                ));
                            }
                        }
                    }
                    RtpsSubmessage::Gap(gap) => {
                        let ts = rx_timestamp.unwrap_or(now);
                        let mut pending_events = Vec::new();
                        for dr in self.readers.values_mut() {
                            if dr.qos.reliability.kind != ReliabilityKind::Reliable {
                                continue;
                            }
                            let w_guid = Guid::new(src_prefix, gap.writer_id);
                            if let Some(&(strength, _)) = dr.matched_writers.get(&w_guid) {
                                let ready = dr.stateful.on_gap(src_prefix, gap);
                                for (sn, payload) in ready {
                                    let (stored, _) = dr.cache.insert_sample_checked(
                                        InstanceHandle::NIL,
                                        payload,
                                        ts,
                                        now,
                                        w_guid,
                                        strength,
                                        sn,
                                    )?;
                                    if stored {
                                        pending_events.push(ListenerEvent::DataAvailable {
                                            reader_guid: dr.guid,
                                        });
                                    }
                                }
                            }
                        }
                        for ev in pending_events {
                            self.push_event(ev);
                        }
                    }
                    _ => {}
                }
            }
        }

        // Flush any AckNack / retransmission responses immediately queued during recv
        self.flush_outbound()?;
        Ok(processed)
    }

    fn flush_outbound(&mut self) -> DdsResult<()> {
        for dw in self.writers.values_mut() {
            for (loc, msg) in dw.outbound_queue.drain(..) {
                let bytes = msg.encode(true)?;
                self.transport.send_to(loc, &bytes)?;
            }
        }
        for dr in self.readers.values_mut() {
            for (loc, msg) in dr.outbound_queue.drain(..) {
                let bytes = msg.encode(true)?;
                self.transport.send_to(loc, &bytes)?;
            }
        }
        Ok(())
    }

    fn parse_inline_qos_meta(d: &DataSubmessage) -> (InstanceHandle, u8) {
        let mut key = InstanceHandle::NIL;
        let mut status_info = 0u8;
        if let Some(ref pl) = d.inline_qos {
            if let Some(kh) = pl.find(pid::KEY_HASH)
                && kh.len() >= 16
            {
                let mut kb = [0u8; 16];
                kb.copy_from_slice(&kh[..16]);
                key = InstanceHandle(kb);
            }
            if let Some(si) = pl.find(pid::STATUS_INFO)
                && si.len() >= 4
            {
                status_info = si[3];
            }
        }
        (key, status_info)
    }

    fn handle_incoming_data(
        &mut self,
        src_prefix: GuidPrefix,
        d: &DataSubmessage,
        source_ts: Time,
        now: Time,
    ) -> DdsResult<()> {
        let w_guid = Guid::new(src_prefix, d.writer_id);
        let (key, status_info) = Self::parse_inline_qos_meta(d);
        let mut pending_events = Vec::new();
        for dr in self.readers.values_mut() {
            if d.reader_id != EntityId::UNKNOWN && d.reader_id != dr.guid.entity_id {
                continue;
            }
            let Some(&(strength, _)) = dr.matched_writers.get(&w_guid) else {
                continue;
            };
            if dr.qos.reliability.kind == ReliabilityKind::Reliable {
                let ready = dr.stateful.on_data(src_prefix, d);
                for (sn, payload) in ready {
                    if !payload.is_empty() || d.data_flag || d.key_flag {
                        let (stored, _) = dr.cache.insert_sample_checked(
                            key, payload, source_ts, now, w_guid, strength, sn,
                        )?;
                        if stored {
                            pending_events.push(ListenerEvent::DataAvailable {
                                reader_guid: dr.guid,
                            });
                        }
                    }
                    if (status_info & 0x01) != 0 {
                        let _ = dr.cache.dispose_instance(key, w_guid, source_ts)?;
                    }
                    if (status_info & 0x02) != 0 {
                        dr.cache.unregister_writer(key, w_guid, source_ts)?;
                    }
                }
            } else if let Some(payload) = dr.stateless.accept_data(d) {
                if !payload.is_empty() || d.data_flag || d.key_flag {
                    let (stored, _) = dr.cache.insert_sample_checked(
                        key,
                        payload,
                        source_ts,
                        now,
                        w_guid,
                        strength,
                        d.writer_sn,
                    )?;
                    if stored {
                        pending_events.push(ListenerEvent::DataAvailable {
                            reader_guid: dr.guid,
                        });
                    }
                }
                if (status_info & 0x01) != 0 {
                    let _ = dr.cache.dispose_instance(key, w_guid, source_ts)?;
                }
                if (status_info & 0x02) != 0 {
                    dr.cache.unregister_writer(key, w_guid, source_ts)?;
                }
            }
        }
        for ev in pending_events {
            self.push_event(ev);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::{FieldMap, SqlValue};
    use crate::transport::FaultConfig;
    use dds_primitives::{HistoryQos, ReliabilityQos, SliceReader, SliceWriter};

    fn encode_square(color: &str, x: i32) -> Vec<u8> {
        let mut buf = [0u8; 64];
        let written = {
            let mut w = SliceWriter::new(&mut buf, true);
            w.write_str(color).unwrap();
            w.write_i32(x).unwrap();
            w.position()
        };
        buf[..written].to_vec()
    }

    fn decode_square(raw: &[u8]) -> DdsResult<((String, i32), FieldMap)> {
        let mut r = SliceReader::new(raw, true);
        let color = r.read_str()?.to_owned();
        let x = r.read_i32()?;
        let mut fm = FieldMap::new();
        fm.insert("color", SqlValue::Str(color.clone()));
        fm.insert("x", SqlValue::Int(i64::from(x)));
        Ok(((color, x), fm))
    }

    #[test]
    fn end_to_end_reliable_recovery_over_faulty_inprocess_bus() {
        let bus = InProcessBus::new();
        let dom = DomainId::new(0).unwrap();
        let mut p1 = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7410);
        let mut p2 = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7411);
        p1.add_spdp_peer(p2.transport.local_locator());

        let pub1 = Publisher {
            name: "Pub".into(),
            partitions: vec!["lab/*".into()],
        };
        let sub2 = Subscriber {
            name: "Sub".into(),
            partitions: vec!["lab/bot1".into()],
        };
        let topic = p1.create_topic("Square", "ShapeType").unwrap();

        let wqos = OfferedEndpointQos {
            reliability: ReliabilityQos::default_writer(),
            ..Default::default()
        };
        let mut rqos = RequestedEndpointQos::default();
        rqos.reliability.kind = ReliabilityKind::Reliable;
        rqos.history = HistoryQos {
            kind: dds_primitives::HistoryKind::KeepLast,
            depth: 10,
        };

        let w_eid = p1
            .create_datawriter(&pub1, topic.clone(), wqos, 0, 16)
            .unwrap();
        let _r_extra = p1
            .create_datareader(&Subscriber::default(), topic.clone(), rqos)
            .unwrap();
        let _w_extra = p2
            .create_datawriter(&Publisher::default(), topic.clone(), wqos, 0, 4)
            .unwrap();
        let r_eid = p2.create_datareader(&sub2, topic.clone(), rqos).unwrap();
        p1.discover_participant(&mut p2);
        // Repeat discovery to exercise idempotent matched_readers dedup branch
        p1.discover_participant(&mut p2);

        // Attach ContentFilteredTopic (x >= 20)
        p2.readers.get_mut(&r_eid).unwrap().content_filter = Some(
            ContentFilteredTopic::new("FilteredSquare", topic, "x >= %0", vec!["20".into()])
                .unwrap(),
        );

        // Drop every 2nd packet so sample #2 must be recovered via Heartbeat/AckNack
        bus.set_faults(FaultConfig {
            drop_every_n: 2,
            ..Default::default()
        });
        let now = Time::new(1, 0).unwrap();
        {
            let dw = p1.writers.get_mut(&w_eid).unwrap();
            dw.write(encode_square("RED", 10), now).unwrap(); // packet 1 ok
            dw.write(encode_square("BLUE", 25), now).unwrap(); // packet 2 DROPPED
            dw.write(encode_square("GREEN", 30), now).unwrap(); // packet 3 ok -> reader sees gap + Heartbeat
        }

        // Disable faults for AckNack/repair exchange and drive round-trips
        p1.drive(now).unwrap(); // sends packets 1,2(dropped),3
        bus.set_faults(FaultConfig::default());
        p2.drive(now).unwrap(); // receives 1 & 3, queues AckNack for 2
        p1.drive(now).unwrap(); // receives AckNack, sends repair Data(2)
        p2.drive(now).unwrap(); // delivers 2 and 3 in order!

        let dr = p2.readers.get_mut(&r_eid).unwrap();
        let raw_samples = dr.take_raw(10);
        assert_eq!(raw_samples.len(), 3);
        let filtered = dr.filter_samples(raw_samples, decode_square).unwrap();
        assert_eq!(filtered.len(), 2); // RED(10) filtered out by SQL expression!
        assert_eq!(filtered[0].data, ("BLUE".into(), 25));
        assert_eq!(filtered[1].data, ("GREEN".into(), 30));
    }

    #[test]
    fn best_effort_rxo_mismatch_and_waitset_conditions() {
        let bus = InProcessBus::new();
        let dom = DomainId::new(1).unwrap();
        let mut p1 = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7420);
        let mut p2 = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7421);
        let pub1 = Publisher::default();
        let sub2 = Subscriber::default();
        let topic = p1.create_topic("Ping", "PingType").unwrap();

        let mut wqos = OfferedEndpointQos::default();
        wqos.reliability.kind = ReliabilityKind::BestEffort;
        let w_eid = p1
            .create_datawriter(&pub1, topic.clone(), wqos, 0, 4)
            .unwrap();

        let mut rqos_rel = RequestedEndpointQos::default();
        rqos_rel.reliability.kind = ReliabilityKind::Reliable;
        let _r_bad = p2
            .create_datareader(&sub2, topic.clone(), rqos_rel)
            .unwrap();

        let rqos_be = RequestedEndpointQos::default();
        let r_ok = p2.create_datareader(&sub2, topic.clone(), rqos_be).unwrap();
        p1.discover_participant(&mut p2);

        assert!(
            p1.events
                .iter()
                .any(|e| matches!(e, ListenerEvent::OfferedIncompatibleQos { .. }))
        );
        assert!(
            p2.events
                .iter()
                .any(|e| matches!(e, ListenerEvent::RequestedIncompatibleQos { .. }))
        );

        let now = Time::new(5, 0).unwrap();
        p1.writers
            .get_mut(&w_eid)
            .unwrap()
            .write(vec![9, 9], now)
            .unwrap();
        p1.drive(now).unwrap();
        p2.drive(now).unwrap();

        let dr = p2.readers.get_mut(&r_ok).unwrap();
        let mut guard = GuardCondition::new(1);
        guard.set_trigger_value(true);
        let mut status = StatusCondition::new(2);
        status.status_changes = StatusKind::DATA_AVAILABLE;
        let read_cond = ReadCondition {
            id: 3,
            sample_mask: SampleStateMask::NOT_READ,
            view_mask: ViewStateMask::ANY,
            instance_mask: InstanceStateMask::ANY,
        };
        let query_cond = QueryCondition {
            read: ReadCondition {
                id: 4,
                sample_mask: SampleStateMask::ANY,
                view_mask: ViewStateMask::ANY,
                instance_mask: InstanceStateMask::ANY,
            },
            query: QueryExpression::parse("ORDER BY x").unwrap(),
            params: vec![],
        };
        let mut ws = WaitSet::new();
        ws.attach(WaitSetCondition::Guard(guard)).unwrap();
        assert_eq!(
            ws.attach(WaitSetCondition::Guard(GuardCondition::new(1))),
            Ok(())
        );
        assert_eq!(ws.condition_count(), 1);
        ws.attach(WaitSetCondition::Status(status)).unwrap();
        ws.attach(WaitSetCondition::Read(read_cond)).unwrap();
        ws.attach(WaitSetCondition::Query(query_cond)).unwrap();
        assert_eq!(ws.evaluate(Some(&dr.cache)), vec![1, 2, 3, 4]);
        assert!(ws.evaluate(None).iter().all(|id| *id == 1 || *id == 2));
        ws.detach(1).unwrap();
        assert_eq!(ws.detach(99), Err(ReturnCode::PreconditionNotMet));
        assert!(
            ListenerEvent::DataAvailable {
                reader_guid: dr.guid
            } != ListenerEvent::PublicationMatched {
                writer_guid: dr.guid,
                reader_guid: dr.guid
            }
        );
        assert_eq!(dr.read_raw(1).len(), 1);
        assert_eq!(dr.take_raw(1).len(), 1);
        assert_eq!(p1.create_topic("", "T"), Err(ReturnCode::BadParameter));
    }

    #[cfg(not(miri))]
    #[test]
    fn udp_participant_loopback_end_to_end() {
        let dom = DomainId::new(2).unwrap();
        let mut p1 =
            DomainParticipantFactory::create_udp_participant(dom, [127, 0, 0, 1], 0).unwrap();
        let mut p2 =
            DomainParticipantFactory::create_udp_participant(dom, [127, 0, 0, 1], 0).unwrap();
        let topic = p1.create_topic("UdpTopic", "Bytes").unwrap();
        let w = p1
            .create_datawriter(
                &Publisher::default(),
                topic.clone(),
                OfferedEndpointQos::default(),
                0,
                4,
            )
            .unwrap();
        let r = p2
            .create_datareader(
                &Subscriber::default(),
                topic,
                RequestedEndpointQos::default(),
            )
            .unwrap();
        p1.discover_participant(&mut p2);
        let now = Time::ZERO;
        p1.writers
            .get_mut(&w)
            .unwrap()
            .write(b"UDP_OK12".to_vec(), now)
            .unwrap();
        p1.drive(now).unwrap();
        p1.drive(now).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(p2.drive(now).unwrap() >= 1);
        assert_eq!(
            p2.readers.get_mut(&r).unwrap().take_raw(4)[0].payload,
            b"UDP_OK12"
        );
    }

    #[test]
    fn gap_delivery_corrupt_wire_and_unmatched_endpoints() {
        let bus = InProcessBus::new();
        let dom = DomainId::new(3).unwrap();
        let mut p1 = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7500);
        let mut p2 = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7501);
        let topic = p1.create_topic("GapTopic", "Square").unwrap();
        let wqos = OfferedEndpointQos::default();
        let mut rqos = RequestedEndpointQos::default();
        rqos.reliability.kind = ReliabilityKind::Reliable;
        rqos.history = HistoryQos {
            kind: dds_primitives::HistoryKind::KeepLast,
            depth: 8,
        };
        let w_eid = p1
            .create_datawriter(&Publisher::default(), topic.clone(), wqos, 0, 1)
            .unwrap();
        let r_eid = p2
            .create_datareader(&Subscriber::default(), topic.clone(), rqos)
            .unwrap();
        p1.discover_participant(&mut p2);

        let now = Time::new(2, 0).unwrap();
        assert_eq!(
            p1.writers
                .get_mut(&w_eid)
                .unwrap()
                .write(vec![1], Time::INVALID),
            Err(ReturnCode::BadParameter)
        );

        // Drop #1, send #2 so writer history (max=1) evicts #1 and emits Gap(1) upon AckNack
        bus.set_faults(FaultConfig {
            drop_every_n: 1,
            ..Default::default()
        });
        p1.writers
            .get_mut(&w_eid)
            .unwrap()
            .write(encode_square("GAP1", 1), now)
            .unwrap();
        p1.drive(now).unwrap();
        bus.set_faults(FaultConfig::default());
        p1.writers
            .get_mut(&w_eid)
            .unwrap()
            .write(encode_square("OK2", 2), now)
            .unwrap();
        p1.drive(now).unwrap();
        p2.drive(now).unwrap(); // buffers #2, sends AckNack(1)
        p1.drive(now).unwrap(); // emits Gap(1)
        p2.drive(now).unwrap(); // receives Gap(1) -> drains #2!

        let dr = p2.readers.get_mut(&r_eid).unwrap();
        let taken = dr.take_raw(10);
        assert_eq!(taken.len(), 1);
        let unfiltered = dr.filter_samples(taken, decode_square).unwrap();
        assert_eq!(unfiltered[0].data, ("OK2".into(), 2));

        // Corrupt packet & empty-locator discovery ignored safely
        p1.transport
            .send_to(p2.transport.local_locator(), b"BAD!")
            .unwrap();
        let pad_only = RtpsMessage {
            header: dds_primitives::RtpsHeader::new(p1.guid_prefix),
            submessages: vec![RtpsSubmessage::Pad(vec![0; 4])],
        }
        .encode(true)
        .unwrap();
        p1.transport
            .send_to(p2.transport.local_locator(), &pad_only)
            .unwrap();
        assert_eq!(p2.drive(now).unwrap(), 1);

        let mut no_loc = p1
            .writers
            .get(&w_eid)
            .unwrap()
            .discovery_data(p1.transport.local_locator());
        no_loc.unicast_locators.clear();
        p2.match_remote_endpoint(&no_loc);
        assert!(
            p2.handle_incoming_data(
                GuidPrefix([99u8; 12]),
                &DataSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: w_eid,
                    writer_sn: SequenceNumber::ONE,
                    inline_qos: None,
                    serialized_payload: vec![],
                    data_flag: false,
                    key_flag: false,
                },
                now,
                now,
            )
            .is_ok()
        );
        // Directed DataSubmessage targeting another reader_id is skipped cleanly
        assert!(
            p2.handle_incoming_data(
                p1.guid_prefix,
                &DataSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::PARTICIPANT,
                    writer_id: w_eid,
                    writer_sn: SequenceNumber::ONE,
                    inline_qos: None,
                    serialized_payload: vec![],
                    data_flag: false,
                    key_flag: false,
                },
                now,
                now,
            )
            .is_ok()
        );

        // Domain isolation, entity allocation cap, QueryCondition SQL eval, ORDER BY,
        // InfoSrc/InfoDst/InfoTs interpreter submessages, and inline QoS KEY_HASH/STATUS_INFO
        let dom_other = DomainId::new(9).unwrap();
        let mut p_other =
            DomainParticipantFactory::create_inprocess_participant(dom_other, &bus, 7599);
        p1.discover_participant(&mut p_other);
        assert!(
            !p1.discovered_participants
                .contains_key(&p_other.guid_prefix)
        );

        p1.next_entity_num = 0x0100_0000;
        assert_eq!(
            p1.create_datareader(&Subscriber::default(), topic.clone(), rqos),
            Err(ReturnCode::OutOfResources)
        );

        // Reliable write carries InfoTs(src_ts); test QueryCondition SQL evaluation & ORDER BY
        let src_ts = Time::new(10, 0).unwrap();
        let rx_ts = Time::new(20, 0).unwrap();
        let bus2 = InProcessBus::new();
        let mut qa = DomainParticipantFactory::create_inprocess_participant(dom, &bus2, 7610);
        let mut qb = DomainParticipantFactory::create_inprocess_participant(dom, &bus2, 7611);
        let qw = qa
            .create_datawriter(&Publisher::default(), topic.clone(), wqos, 0, 8)
            .unwrap();
        let mut qr_qos = RequestedEndpointQos::default();
        qr_qos.history.depth = 8;
        let qr = qb
            .create_datareader(&Subscriber::default(), topic, qr_qos)
            .unwrap();
        qa.discover_participant(&mut qb);
        qa.writers
            .get_mut(&qw)
            .unwrap()
            .write(encode_square("Z", 50), src_ts)
            .unwrap();
        qa.writers
            .get_mut(&qw)
            .unwrap()
            .write(encode_square("A", 10), src_ts)
            .unwrap();
        qa.drive(src_ts).unwrap();
        qb.drive(rx_ts).unwrap();

        let dr_q = qb.readers.get_mut(&qr).unwrap();
        let qc_match = QueryCondition {
            read: ReadCondition {
                id: 10,
                sample_mask: SampleStateMask::ANY,
                view_mask: ViewStateMask::ANY,
                instance_mask: InstanceStateMask::ANY,
            },
            query: QueryExpression::parse("x >= 20 ORDER BY x").unwrap(),
            params: vec![],
        };
        let qc_miss = QueryCondition {
            read: ReadCondition {
                id: 11,
                sample_mask: SampleStateMask::ANY,
                view_mask: ViewStateMask::ANY,
                instance_mask: InstanceStateMask::ANY,
            },
            query: QueryExpression::parse("x > 999").unwrap(),
            params: vec![],
        };
        let mut ws_q = WaitSet::new();
        ws_q.attach(WaitSetCondition::Query(qc_match)).unwrap();
        ws_q.attach(WaitSetCondition::Query(qc_miss)).unwrap();
        assert_eq!(
            ws_q.evaluate_with_decoder(Some(&dr_q.cache), |b| Ok(decode_square(b)?.1)),
            vec![10]
        );

        let ordered = dr_q
            .query_samples(
                10,
                &QueryExpression::parse("ORDER BY x").unwrap(),
                &[],
                decode_square,
            )
            .unwrap();
        assert_eq!(ordered[0].data.1, 10);
        assert_eq!(ordered[1].data.1, 50);

        // InfoDst targeting wrong participant ignores Data; inline QoS KEY_HASH + STATUS_INFO disposes/unregisters
        let wrong_dst = RtpsMessage {
            header: RtpsHeader::new(qa.guid_prefix),
            submessages: vec![
                RtpsSubmessage::InfoDst(crate::rtps::InfoDstSubmessage {
                    guid_prefix: GuidPrefix([0x55; 12]),
                }),
                RtpsSubmessage::Data(DataSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: qw,
                    writer_sn: SequenceNumber::from_i64(9),
                    inline_qos: None,
                    serialized_payload: encode_square("SKIP", 99),
                    data_flag: true,
                    key_flag: false,
                }),
            ],
        }
        .encode(true)
        .unwrap();
        qa.transport
            .send_to(qb.transport.local_locator(), &wrong_dst)
            .unwrap();
        qb.drive(rx_ts).unwrap();
        assert_eq!(qb.readers[&qr].cache.total_samples(), 2);

        let mut iqos = crate::rtps::ParameterList::new();
        let kh = InstanceHandle([0x44; 16]);
        iqos.push(pid::KEY_HASH, kh.0.to_vec()).unwrap();
        iqos.push(pid::STATUS_INFO, vec![0, 0, 0, 0x03]).unwrap();
        let life_msg = RtpsMessage {
            header: RtpsHeader::new(qa.guid_prefix),
            submessages: vec![
                RtpsSubmessage::InfoSrc(crate::rtps::InfoSrcSubmessage {
                    protocol_version: dds_primitives::ProtocolVersion::V2_5,
                    vendor_id: dds_primitives::VendorId::DDS_VERIFIED_RS,
                    guid_prefix: qa.guid_prefix,
                }),
                RtpsSubmessage::InfoTs(crate::rtps::InfoTsSubmessage {
                    timestamp: Some(src_ts),
                }),
                RtpsSubmessage::InfoReplyIp4(crate::rtps::InfoReplyIp4Submessage {
                    unicast_locator: qa.transport.local_locator(),
                    multicast_locator: None,
                }),
                RtpsSubmessage::Data(DataSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: qw,
                    writer_sn: SequenceNumber::from_i64(10),
                    inline_qos: Some(iqos),
                    serialized_payload: encode_square("BYE", 7),
                    data_flag: true,
                    key_flag: false,
                }),
            ],
        }
        .encode(true)
        .unwrap();
        qa.transport
            .send_to(qb.transport.local_locator(), &life_msg)
            .unwrap();
        qb.drive(rx_ts).unwrap();
        assert!(qb.readers[&qr].cache.instance_count() >= 2);

        // Adversarial coverage tests: QueryExpression filtering/tiebreak/valid_data=false,
        // BestEffort STATUS_INFO dispose+unregister, Gap in drive(), large MTU-chunked repairs, MAX_EVENTS/OUTBOUND caps
        assert!(qa.writers.get_mut(&qw).unwrap().qos.reliability.kind == ReliabilityKind::Reliable);
        let mut be_wqos = OfferedEndpointQos::default();
        be_wqos.reliability.kind = ReliabilityKind::BestEffort;
        let be_w = qa
            .create_datawriter(&Publisher::default(), topic_be(&qa), be_wqos, 0, 4)
            .unwrap();
        let be_r = qb
            .create_datareader(
                &Subscriber::default(),
                topic_be(&qa),
                RequestedEndpointQos::default(),
            )
            .unwrap();
        qa.discover_participant(&mut qb);
        let mut iqos_be = crate::rtps::ParameterList::new();
        iqos_be.push(pid::KEY_HASH, kh.0.to_vec()).unwrap();
        iqos_be.push(pid::STATUS_INFO, vec![0, 0, 0, 0x03]).unwrap();
        let be_msg = RtpsMessage {
            header: RtpsHeader::new(qa.guid_prefix),
            submessages: vec![RtpsSubmessage::Data(DataSubmessage {
                extra_flags: 0,
                reader_id: EntityId::UNKNOWN,
                writer_id: be_w,
                writer_sn: SequenceNumber::ONE,
                inline_qos: Some(iqos_be),
                serialized_payload: encode_square("BE", 1),
                data_flag: true,
                key_flag: false,
            })],
        }
        .encode(true)
        .unwrap();
        qa.transport
            .send_to(qb.transport.local_locator(), &be_msg)
            .unwrap();
        qb.drive(rx_ts).unwrap();
        assert!(qb.readers[&be_r].cache.total_samples() >= 1);

        // Dispose-only metadata sample (valid_data=false) + equal-x tiebreak in query_samples
        let _drained_qr = qb.readers.get_mut(&qr).unwrap().take_raw(20);
        assert_eq!(qb.readers[&qr].cache.total_samples(), 0);
        qa.writers
            .get_mut(&qw)
            .unwrap()
            .write(encode_square("T1", 30), src_ts)
            .unwrap();
        qa.writers
            .get_mut(&qw)
            .unwrap()
            .write(encode_square("T2", 30), src_ts)
            .unwrap();
        qa.writers
            .get_mut(&qw)
            .unwrap()
            .write(encode_square("SKIP", 5), src_ts)
            .unwrap();
        qa.drive(src_ts).unwrap();
        qb.drive(rx_ts).unwrap();
        let k_empty = InstanceHandle([0x77; 16]);
        let g_w = Guid::new(qa.guid_prefix, qw);
        qb.readers
            .get_mut(&qr)
            .unwrap()
            .cache
            .register_instance(k_empty, g_w, 0)
            .unwrap();
        qb.readers
            .get_mut(&qr)
            .unwrap()
            .cache
            .dispose_instance(k_empty, g_w, src_ts)
            .unwrap();
        let q_tie = qb
            .readers
            .get_mut(&qr)
            .unwrap()
            .query_samples(
                20,
                &QueryExpression::parse("x >= 20 ORDER BY x").unwrap(),
                &[],
                decode_square,
            )
            .unwrap();
        assert_eq!(
            q_tie.iter().map(|s| s.data.clone()).collect::<Vec<_>>(),
            vec![("T1".into(), 30), ("T2".into(), 30)]
        );

        // MTU-chunked repairs via direct AckNack requesting two 35KB samples (> 56KB MAX_REPAIR_BATCH_BYTES),
        // plus explicit Gap submessage in drive() unblocking out-of-order sample #4 on Reliable reader _mr
        let bus3 = InProcessBus::new();
        let mut ma = DomainParticipantFactory::create_inprocess_participant(dom, &bus3, 7710);
        let mut mb = DomainParticipantFactory::create_inprocess_participant(dom, &bus3, 7711);
        let mtopic = ma.create_topic("Big", "Bytes").unwrap();
        let mw = ma
            .create_datawriter(&Publisher::default(), mtopic.clone(), wqos, 0, 8)
            .unwrap();
        let mut mr_qos = RequestedEndpointQos::default();
        mr_qos.reliability.kind = ReliabilityKind::Reliable;
        mr_qos.history.depth = 8;
        let _mr = mb
            .create_datareader(&Subscriber::default(), mtopic, mr_qos)
            .unwrap();
        ma.discover_participant(&mut mb);
        ma.writers
            .get_mut(&mw)
            .unwrap()
            .write(vec![0xaa; 35_000], src_ts)
            .unwrap();
        ma.writers
            .get_mut(&mw)
            .unwrap()
            .write(vec![0xbb; 35_000], src_ts)
            .unwrap();
        ma.drive(src_ts).unwrap();
        let _ = mb.transport.recv();
        let _ = mb.transport.recv();
        let mut nack_big = dds_primitives::SequenceNumberSet::new(SequenceNumber::ONE);
        let _ = nack_big.insert(SequenceNumber::ONE);
        let _ = nack_big.insert(SequenceNumber::from_i64(2));
        let ack_wire = RtpsMessage {
            header: RtpsHeader::new(mb.guid_prefix),
            submessages: vec![RtpsSubmessage::AckNack(crate::rtps::AckNackSubmessage {
                final_flag: false,
                reader_id: _mr,
                writer_id: mw,
                reader_sn_state: nack_big,
                count: 1,
            })],
        }
        .encode(true)
        .unwrap();
        mb.transport
            .send_to(ma.transport.local_locator(), &ack_wire)
            .unwrap();
        ma.drive(src_ts).unwrap(); // splits into 2 datagrams cleanly
        mb.drive(rx_ts).unwrap();

        let mut gset_drive = dds_primitives::SequenceNumberSet::new(SequenceNumber::from_i64(3));
        let _ = gset_drive.insert(SequenceNumber::from_i64(3));
        let gap_drive_msg = RtpsMessage {
            header: RtpsHeader::new(ma.guid_prefix),
            submessages: vec![
                RtpsSubmessage::Data(DataSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: mw,
                    writer_sn: SequenceNumber::from_i64(4),
                    inline_qos: None,
                    serialized_payload: vec![0x44; 8],
                    data_flag: true,
                    key_flag: false,
                }),
                RtpsSubmessage::Gap(crate::rtps::GapSubmessage {
                    reader_id: EntityId::UNKNOWN,
                    writer_id: mw,
                    gap_start: SequenceNumber::from_i64(3),
                    gap_list: gset_drive,
                }),
            ],
        }
        .encode(true)
        .unwrap();
        ma.transport
            .send_to(mb.transport.local_locator(), &gap_drive_msg)
            .unwrap();
        mb.drive(rx_ts).unwrap();
        assert_eq!(mb.readers[&_mr].cache.total_samples(), 3);
        assert!(!mb.readers.get_mut(&_mr).unwrap().read_raw(1).is_empty());

        // InfoDst mismatch filtering + InfoSrc + InfoReplyIp4 header directives inside drive()
        let foreign_prefix = GuidPrefix([0x55; 12]);
        let info_msg = RtpsMessage {
            header: RtpsHeader::new(ma.guid_prefix),
            submessages: vec![
                RtpsSubmessage::InfoSrc(crate::rtps::InfoSrcSubmessage {
                    protocol_version: dds_primitives::ProtocolVersion::V2_5,
                    vendor_id: dds_primitives::VendorId::DDS_VERIFIED_RS,
                    guid_prefix: ma.guid_prefix,
                }),
                RtpsSubmessage::InfoReplyIp4(crate::rtps::InfoReplyIp4Submessage {
                    unicast_locator: ma.transport.local_locator(),
                    multicast_locator: None,
                }),
                RtpsSubmessage::InfoDst(crate::rtps::InfoDstSubmessage {
                    guid_prefix: foreign_prefix,
                }),
                RtpsSubmessage::Data(DataSubmessage {
                    extra_flags: 0,
                    reader_id: EntityId::UNKNOWN,
                    writer_id: mw,
                    writer_sn: SequenceNumber::from_i64(5),
                    inline_qos: None,
                    serialized_payload: vec![0x99; 4],
                    data_flag: true,
                    key_flag: false,
                }),
            ],
        }
        .encode(true)
        .unwrap();
        ma.transport
            .send_to(mb.transport.local_locator(), &info_msg)
            .unwrap();
        mb.drive(rx_ts).unwrap();
        assert_eq!(mb.readers[&_mr].cache.total_samples(), 3);

        // Queue overflow & event ring eviction
        for i in 0..(MAX_EVENTS + 5) {
            qb.push_event(ListenerEvent::DataAvailable {
                reader_guid: Guid::new(qb.guid_prefix, qr),
            });
            let _ = i;
        }
        assert_eq!(qb.events.len(), MAX_EVENTS);
        let dw_ref = qa.writers.get_mut(&qw).unwrap();
        while dw_ref.outbound_queue.len() < MAX_OUTBOUND_QUEUE {
            dw_ref.outbound_queue.push((
                qb.transport.local_locator(),
                RtpsMessage {
                    header: RtpsHeader::new(qa.guid_prefix),
                    submessages: vec![],
                },
            ));
        }
        assert_eq!(
            dw_ref.write(vec![1], src_ts),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            dw_ref.write(vec![1], Time::INVALID),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            qa.create_topic("", "X").err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            qa.create_topic("X", "").err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            DataWriter::new(
                Guid::UNKNOWN,
                topic_be(&qa),
                OfferedEndpointQos {
                    reliability: dds_primitives::ReliabilityQos {
                        kind: ReliabilityKind::Reliable,
                        max_blocking_time: dds_primitives::Duration {
                            sec: -1,
                            nanosec: 0
                        },
                    },
                    ..Default::default()
                },
                vec![],
                0,
                16,
            )
            .err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            DataReader::new(
                Guid::UNKNOWN,
                topic_be(&qb),
                RequestedEndpointQos {
                    deadline: dds_primitives::DeadlineQos {
                        period: dds_primitives::Duration {
                            sec: -1,
                            nanosec: 0
                        }
                    },
                    ..Default::default()
                },
                vec![],
            )
            .err(),
            Some(ReturnCode::BadParameter)
        );

        // Cover peek_next_raw, filter_samples mismatch skip, and query_samples ORDER BY + invalid_data skip
        let mut cft_dr = DataReader::new(
            Guid::UNKNOWN,
            topic_be(&qb),
            RequestedEndpointQos {
                history: dds_primitives::HistoryQos {
                    kind: dds_primitives::HistoryKind::KeepAll,
                    depth: 0,
                },
                ..Default::default()
            },
            vec![],
        )
        .unwrap();
        let cft = ContentFilteredTopic::new("F", topic_be(&qb), "v > 10", vec![]).unwrap();
        cft_dr.content_filter = Some(cft);
        assert!(cft_dr.peek_next_raw().is_none());
        let kh = InstanceHandle([0x41; 16]);
        let wg = Guid::new(qa.guid_prefix, EntityId([1, 2, 3, 2]));
        cft_dr
            .cache
            .insert_sample(
                kh,
                vec![20],
                src_ts,
                rx_ts,
                wg,
                0,
                SequenceNumber::from_i64(1),
            )
            .unwrap();
        cft_dr
            .cache
            .insert_sample(
                kh,
                vec![5],
                src_ts,
                rx_ts,
                wg,
                0,
                SequenceNumber::from_i64(2),
            )
            .unwrap();
        cft_dr.cache.dispose_instance(kh, wg, rx_ts).unwrap();
        assert!(cft_dr.peek_next_raw().is_some());
        let raw_samples = cft_dr.read_raw(8);
        let filtered = cft_dr
            .filter_samples(raw_samples, |b| {
                let mut m = crate::filter::FieldMap::new();
                let v = b.first().copied().unwrap_or(0) as i64;
                m.insert("v", crate::filter::SqlValue::Int(v));
                Ok((v, m))
            })
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].data, 20);
        let qe = QueryExpression::parse("v > 0 ORDER BY v").unwrap();
        let queried = cft_dr
            .query_samples(8, &qe, &[], |b| {
                let mut m = crate::filter::FieldMap::new();
                let v = b.first().copied().unwrap_or(0) as i64;
                m.insert("v", crate::filter::SqlValue::Int(v));
                Ok((v, m))
            })
            .unwrap();
        assert_eq!(queried.len(), 2);
        assert_eq!(queried[0].data, 5);
        assert_eq!(queried[1].data, 20);

        let qe_all = QueryExpression::parse("ORDER BY v").unwrap();
        let qc_all = QueryCondition {
            read: ReadCondition {
                id: 77,
                sample_mask: SampleStateMask::ANY,
                view_mask: ViewStateMask::ANY,
                instance_mask: InstanceStateMask::ANY,
            },
            query: qe_all,
            params: vec![],
        };
        let mut ws_eval = WaitSet::new();
        ws_eval.attach(WaitSetCondition::Query(qc_all)).unwrap();
        assert_eq!(ws_eval.evaluate(Some(&cft_dr.cache)), vec![77]);
        assert!(ws_eval.evaluate(None).is_empty());
        assert_eq!(
            DataReader::new(
                Guid::UNKNOWN,
                topic_be(&qb),
                RequestedEndpointQos {
                    time_based_filter: dds_primitives::TimeBasedFilterQos {
                        minimum_separation: dds_primitives::Duration::new(5, 0).unwrap(),
                    },
                    deadline: dds_primitives::DeadlineQos {
                        period: dds_primitives::Duration::new(1, 0).unwrap(),
                    },
                    ..Default::default()
                },
                vec![],
            )
            .err(),
            Some(ReturnCode::InconsistentPolicy)
        );

        // Cover RequestedIncompatibleQos, OfferedIncompatibleQos, cross-domain discover, empty locators, corrupt drive
        let mut p_iso = DomainParticipantFactory::create_inprocess_participant(
            DomainId::new(99).unwrap(),
            &bus,
            7999,
        );
        qa.discover_participant(&mut p_iso);
        let mut empty_ep = cft_dr.discovery_data(Locator::INVALID);
        empty_ep.unicast_locators.clear();
        qa.match_remote_endpoint(&empty_ep);
        let w_be = qa
            .create_datawriter(
                &Publisher::default(),
                topic_be(&qa),
                OfferedEndpointQos {
                    reliability: dds_primitives::ReliabilityQos::default_reader(),
                    ..Default::default()
                },
                0,
                8,
            )
            .unwrap();
        let mut r_rel_qos = RequestedEndpointQos::default();
        r_rel_qos.reliability.kind = ReliabilityKind::Reliable;
        let _r_rel = qb
            .create_datareader(&Subscriber::default(), topic_be(&qb), r_rel_qos)
            .unwrap();
        qa.events.clear();
        qb.events.clear();
        qa.discover_participant(&mut qb);
        assert!(qa.events.iter().any(|e| matches!(e, ListenerEvent::OfferedIncompatibleQos { writer_guid, .. } if *writer_guid == Guid::new(qa.guid_prefix, w_be))));
        assert!(
            qb.events
                .iter()
                .any(|e| matches!(e, ListenerEvent::RequestedIncompatibleQos { .. }))
        );
        let _ = qa
            .transport
            .send_to(qb.transport.local_locator(), &[0xff, 0x00]);
        assert!(qb.drive(rx_ts).is_ok());

        let qe_true = QueryExpression::parse("v > 0").unwrap();
        let mut ws_true = WaitSet::new();
        ws_true
            .attach(WaitSetCondition::Query(QueryCondition {
                read: ReadCondition {
                    id: 78,
                    sample_mask: SampleStateMask::ANY,
                    view_mask: ViewStateMask::ANY,
                    instance_mask: InstanceStateMask::ANY,
                },
                query: qe_true,
                params: vec![],
            }))
            .unwrap();
        assert!(ws_true.evaluate(Some(&cft_dr.cache)).is_empty());
        assert!(cft_dr.cache.has_matching_sample(
            SampleStateMask::ANY,
            ViewStateMask::ANY,
            InstanceStateMask::ANY,
        ));
        assert!(
            cft_dr
                .cache
                .peek_matching_samples(
                    SampleStateMask::NOT_READ,
                    ViewStateMask::NOT_NEW,
                    InstanceStateMask::ALIVE,
                )
                .is_empty()
        );
    }

    #[test]
    fn inline_qos_gap_and_chunked_repair_batches() {
        use crate::rtps::{GapSubmessage, HeartbeatSubmessage, ParameterList};
        use crate::transport::FaultConfig;
        use dds_primitives::SequenceNumberSet;

        let bus = InProcessBus::new();
        let dom = DomainId::new(17).unwrap();
        let mut wp = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7501);
        let mut rp = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7502);
        let t_rel = Topic {
            name: "GapAndInlineQos".into(),
            type_name: "OpaqueBytes".into(),
        };
        let mut wq = OfferedEndpointQos::default();
        wq.reliability.kind = ReliabilityKind::Reliable;
        let w_rel = wp
            .create_datawriter(&Publisher::default(), t_rel.clone(), wq, 0, 16)
            .unwrap();
        let mut rq_rel = RequestedEndpointQos::default();
        rq_rel.reliability.kind = ReliabilityKind::Reliable;
        rq_rel.history.depth = 8;
        let r_rel = rp
            .create_datareader(&Subscriber::default(), t_rel.clone(), rq_rel)
            .unwrap();
        let mut rq_be = RequestedEndpointQos::default();
        rq_be.reliability.kind = ReliabilityKind::BestEffort;
        let r_be = rp
            .create_datareader(&Subscriber::default(), t_rel, rq_be)
            .unwrap();
        wp.discover_participant(&mut rp);

        let r_loc = rp.transport.local_locator();
        let now = Time::new(42, 0).unwrap();
        assert_eq!(
            wp.writers
                .get_mut(&w_rel)
                .unwrap()
                .write(vec![], Time::INVALID),
            Err(ReturnCode::BadParameter)
        );

        // 1. Data with inline KEY_HASH + STATUS_INFO (0x03 = dispose + unregister)
        let mut pl = ParameterList::new();
        pl.push(pid::KEY_HASH, vec![0x55; 16]).unwrap();
        pl.push(pid::STATUS_INFO, vec![0, 0, 0, 0x03]).unwrap();
        let msg1 = RtpsMessage {
            header: RtpsHeader::new(wp.guid_prefix),
            submessages: vec![RtpsSubmessage::Data(DataSubmessage {
                extra_flags: 0,
                reader_id: EntityId::UNKNOWN,
                writer_id: w_rel,
                writer_sn: SequenceNumber::ONE,
                inline_qos: Some(pl),
                serialized_payload: vec![1, 2, 3, 4],
                data_flag: true,
                key_flag: false,
            })],
        };
        wp.transport
            .send_to(r_loc, &msg1.encode(true).unwrap())
            .unwrap();
        rp.drive(now).unwrap();
        assert_eq!(rp.readers.get_mut(&r_rel).unwrap().read_raw(8).len(), 1);
        assert_eq!(rp.readers.get_mut(&r_be).unwrap().read_raw(8).len(), 1);

        // 2. Buffer out-of-order SN=3, then emit GAP covering SN=2 -> drains SN=3 cleanly
        let msg3 = RtpsMessage {
            header: RtpsHeader::new(wp.guid_prefix),
            submessages: vec![RtpsSubmessage::Data(DataSubmessage {
                extra_flags: 0,
                reader_id: EntityId::UNKNOWN,
                writer_id: w_rel,
                writer_sn: SequenceNumber::from_i64(3),
                inline_qos: None,
                serialized_payload: vec![9, 9, 9, 9],
                data_flag: true,
                key_flag: false,
            })],
        };
        wp.transport
            .send_to(r_loc, &msg3.encode(true).unwrap())
            .unwrap();
        rp.drive(now).unwrap();

        let gap_msg = RtpsMessage {
            header: RtpsHeader::new(wp.guid_prefix),
            submessages: vec![RtpsSubmessage::Gap(GapSubmessage {
                reader_id: EntityId::UNKNOWN,
                writer_id: w_rel,
                gap_start: SequenceNumber::from_i64(2),
                gap_list: SequenceNumberSet::new(SequenceNumber::from_i64(3)),
            })],
        };
        wp.transport
            .send_to(r_loc, &gap_msg.encode(true).unwrap())
            .unwrap();
        rp.drive(now).unwrap();
        let taken = rp.readers.get_mut(&r_rel).unwrap().take_raw(8);
        assert!(taken.iter().any(|s| s.payload == vec![9, 9, 9, 9]));

        // 3. Chunked AckNack repair batches exceeding MAX_REPAIR_BATCH_BYTES (56_000)
        let t_big = Topic {
            name: "BigRepairs".into(),
            type_name: "OpaqueBytes".into(),
        };
        let w_big = wp
            .create_datawriter(&Publisher::default(), t_big.clone(), wq, 0, 8)
            .unwrap();
        let r_big = rp
            .create_datareader(&Subscriber::default(), t_big, rq_rel)
            .unwrap();
        wp.discover_participant(&mut rp);

        bus.set_faults(FaultConfig {
            partitioned: true,
            ..Default::default()
        });
        wp.writers
            .get_mut(&w_big)
            .unwrap()
            .write(vec![0xAA; 32_000], now)
            .unwrap();
        wp.writers
            .get_mut(&w_big)
            .unwrap()
            .write(vec![0xBB; 32_000], now)
            .unwrap();
        wp.drive(now).unwrap(); // dropped by partitioned bus
        bus.set_faults(FaultConfig::default());

        let hb = RtpsMessage {
            header: RtpsHeader::new(wp.guid_prefix),
            submessages: vec![RtpsSubmessage::Heartbeat(HeartbeatSubmessage {
                final_flag: false,
                liveliness_flag: false,
                reader_id: EntityId::UNKNOWN,
                writer_id: w_big,
                first_sn: SequenceNumber::ONE,
                last_sn: SequenceNumber::from_i64(2),
                count: 9,
            })],
        };
        wp.transport
            .send_to(r_loc, &hb.encode(true).unwrap())
            .unwrap();
        rp.drive(now).unwrap(); // queues & sends AckNack
        wp.drive(now).unwrap(); // queues & sends chunked repair batches (>56KB)
        rp.drive(now).unwrap(); // ingests repaired samples
        let repaired = rp.readers.get_mut(&r_big).unwrap().take_raw(8);
        assert_eq!(repaired.len(), 2);
        assert_eq!(repaired[0].payload.len(), 32_000);
        assert_eq!(repaired[1].payload.len(), 32_000);
    }

    fn topic_be(p: &DomainParticipant) -> Topic {
        p.create_topic("BeTopic", "ShapeType").unwrap()
    }
}
