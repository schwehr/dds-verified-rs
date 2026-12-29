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

//! Bounded DDS-RPC 1.0 `RpcRequester` and `RpcReplier` state machines over `dds-core`.

#![forbid(unsafe_code)]

use crate::types::{RemoteExceptionCode, ReplyHeader, RequestHeader, SampleIdentity};
use dds_core::{DomainParticipant, Publisher, Subscriber};
use dds_primitives::{
    DdsResult, Duration, EncapsulationKind, EntityId, Guid, HistoryKind, HistoryQos,
    OfferedEndpointQos, ReliabilityKind, ReliabilityQos, RequestedEndpointQos, ReturnCode,
    SliceReader, SliceWriter, Time,
};
use std::collections::BTreeMap;

/// Maximum simultaneous in-flight correlated requests held by an [`RpcRequester`].
pub const MAX_PENDING_REQUESTS: usize = 256;

/// Hard upper bound on serialized RPC request/reply body length (preventing OOM DoS).
pub const MAX_RPC_PAYLOAD_LEN: usize = 60_000;

fn is_valid_user_def_alpha_num(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b' ')
}

/// Request and Reply topic names derived per OMG DDS-RPC 1.0 §7.4.1 / §7.4.2.1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcTopics {
    pub request_topic: String,
    pub reply_topic: String,
}

impl RpcTopics {
    /// Synthesizes `<service>_Request` and `<service>_Reply` for Request/Reply style (§7.4.1).
    pub fn from_service_name(service: &str) -> DdsResult<Self> {
        if !is_valid_user_def_alpha_num(service) {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            request_topic: format!("{service}_Request"),
            reply_topic: format!("{service}_Reply"),
        })
    }

    /// Synthesizes `<iface>_<service>_Request` and `<iface>_<service>_Reply` per OMG §7.4.1.
    pub fn from_interface(
        qualified_interface: &str,
        service_name: Option<&str>,
    ) -> DdsResult<Self> {
        let svc = service_name.unwrap_or("Service");
        if !is_valid_user_def_alpha_num(qualified_interface) || !is_valid_user_def_alpha_num(svc) {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            request_topic: format!("{qualified_interface}_{svc}_Request"),
            reply_topic: format!("{qualified_interface}_{svc}_Reply"),
        })
    }

    pub fn new(
        request_topic: impl Into<String>,
        reply_topic: impl Into<String>,
    ) -> DdsResult<Self> {
        let request_topic = request_topic.into();
        let reply_topic = reply_topic.into();
        if request_topic.is_empty()
            || reply_topic.is_empty()
            || request_topic.contains('\0')
            || reply_topic.contains('\0')
        {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            request_topic,
            reply_topic,
        })
    }
}

/// Normative DDS-RPC 1.0 §7.10.2 default endpoint QoS (`RELIABLE`, `VOLATILE`, `KEEP_ALL`).
pub struct RpcQosDefaults;

impl RpcQosDefaults {
    #[must_use]
    pub fn writer_qos() -> OfferedEndpointQos {
        OfferedEndpointQos {
            reliability: ReliabilityQos::default_writer(),
            history: HistoryQos {
                kind: HistoryKind::KeepAll,
                depth: 0,
            },
            ..Default::default()
        }
    }

    #[must_use]
    pub fn reader_qos() -> RequestedEndpointQos {
        RequestedEndpointQos {
            reliability: ReliabilityQos {
                kind: ReliabilityKind::Reliable,
                max_blocking_time: Duration::from_millis(100).unwrap_or(Duration::ZERO),
            },
            history: HistoryQos {
                kind: HistoryKind::KeepAll,
                depth: 0,
            },
            ..Default::default()
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedReply {
    pub header: ReplyHeader,
    pub little_endian: bool,
    pub body: Vec<u8>,
}

/// DDS-RPC Request sender & reply correlator backed by bounded [`MAX_PENDING_REQUESTS`] state.
#[derive(Clone, Debug)]
pub struct RpcRequester {
    pub writer_eid: EntityId,
    pub reader_eid: EntityId,
    writer_guid: Guid,
    pending: BTreeMap<(Guid, i64), Time>,
}

impl RpcRequester {
    pub fn attach(
        participant: &mut DomainParticipant,
        pub_entity: &Publisher,
        sub_entity: &Subscriber,
        topics: &RpcTopics,
        request_type: &str,
        reply_type: &str,
    ) -> DdsResult<Self> {
        let req_topic = participant.create_topic(&topics.request_topic, request_type)?;
        let rep_topic = participant.create_topic(&topics.reply_topic, reply_type)?;
        let writer_eid = participant.create_datawriter(
            pub_entity,
            req_topic,
            RpcQosDefaults::writer_qos(),
            0,
            MAX_PENDING_REQUESTS,
        )?;
        let reader_eid =
            participant.create_datareader(sub_entity, rep_topic, RpcQosDefaults::reader_qos())?;
        Ok(Self {
            writer_eid,
            reader_eid,
            writer_guid: Guid::new(participant.guid_prefix, writer_eid),
            pending: BTreeMap::new(),
        })
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Encodes `[CDR Encapsulation | RequestHeader | body]` inside one unified CDR cursor
    /// preserving byte-4 encapsulation origin and matching `DataWriter`'s exact RTPS `writerSN`.
    pub fn send_request_with<F>(
        &mut self,
        participant: &mut DomainParticipant,
        instance_name: &str,
        max_body_bytes: usize,
        encode_body: F,
        now: Time,
    ) -> DdsResult<SampleIdentity>
    where
        F: FnOnce(&mut SliceWriter<'_>) -> DdsResult<()>,
    {
        if !now.is_valid() || max_body_bytes > MAX_RPC_PAYLOAD_LEN {
            return Err(ReturnCode::BadParameter);
        }
        if self.pending.len() >= MAX_PENDING_REQUESTS {
            return Err(ReturnCode::OutOfResources);
        }
        let dw = participant
            .writers
            .get_mut(&self.writer_eid)
            .ok_or(ReturnCode::BadParameter)?;
        let sn = dw.stateful.next_sn;
        let request_id = SampleIdentity {
            writer_guid: self.writer_guid,
            sequence_number: sn,
        };
        let hdr = RequestHeader {
            request_id,
            instance_name: instance_name.to_owned(),
        };
        let hdr_len = hdr.encoded_len()?;
        let cap = 4usize
            .checked_add(hdr_len)
            .and_then(|n| n.checked_add(max_body_bytes))
            .ok_or(ReturnCode::OutOfResources)?;
        let mut wire = vec![0u8; cap];
        let written = {
            let mut w = SliceWriter::new(&mut wire, true);
            w.write_encapsulation(EncapsulationKind::CdrLe)?;
            hdr.encode(&mut w)?;
            encode_body(&mut w)?;
            w.position()
        };
        wire.truncate(written);
        let sent_sn = dw.write(wire, now)?;
        self.pending
            .insert((self.writer_guid, sent_sn.to_i64()), now);
        Ok(SampleIdentity {
            writer_guid: self.writer_guid,
            sequence_number: sent_sn,
        })
    }

    pub fn send_request(
        &mut self,
        participant: &mut DomainParticipant,
        instance_name: &str,
        body: &[u8],
        now: Time,
    ) -> DdsResult<SampleIdentity> {
        if body.len() > MAX_RPC_PAYLOAD_LEN {
            return Err(ReturnCode::BadParameter);
        }
        self.send_request_with(
            participant,
            instance_name,
            body.len(),
            |w| w.write_bytes(body),
            now,
        )
    }

    /// Takes up to `max_replies`, validating RTPS CDR encapsulation and [`ReplyHeader`] per
    /// frame without letting a single corrupt sample abort remaining valid replies.
    pub fn poll_replies_with<T, F>(
        &mut self,
        participant: &mut DomainParticipant,
        max_replies: usize,
        mut decode_body: F,
    ) -> DdsResult<Vec<(ReplyHeader, Option<T>)>>
    where
        F: FnMut(&mut SliceReader<'_>) -> DdsResult<T>,
    {
        self.poll_replies_with_endian(participant, max_replies, |_le, r| decode_body(r))
    }

    fn poll_replies_with_endian<T, F>(
        &mut self,
        participant: &mut DomainParticipant,
        max_replies: usize,
        mut decode_body: F,
    ) -> DdsResult<Vec<(ReplyHeader, Option<T>)>>
    where
        F: FnMut(bool, &mut SliceReader<'_>) -> DdsResult<T>,
    {
        let dr = participant
            .readers
            .get_mut(&self.reader_eid)
            .ok_or(ReturnCode::BadParameter)?;
        let raw = dr.take_raw(max_replies);
        let mut out = Vec::with_capacity(raw.len());
        for sample in raw {
            if !sample.info.valid_data {
                continue;
            }
            let mut r = SliceReader::new(&sample.payload, true);
            let Ok(enc) = r.read_encapsulation() else {
                continue;
            };
            let Ok(hdr) = ReplyHeader::decode(&mut r) else {
                continue;
            };
            let key = (
                hdr.related_request_id.writer_guid,
                hdr.related_request_id.sequence_number.to_i64(),
            );
            if self.pending.remove(&key).is_some() {
                out.push((hdr, decode_body(enc.is_little_endian(), &mut r).ok()));
            }
        }
        Ok(out)
    }

    pub fn poll_replies(
        &mut self,
        participant: &mut DomainParticipant,
        max_replies: usize,
    ) -> DdsResult<Vec<DecodedReply>> {
        let items = self.poll_replies_with_endian(participant, max_replies, |le, r| {
            Ok((le, r.read_bytes(r.remaining())?.to_vec()))
        })?;
        Ok(items
            .into_iter()
            .map(|(header, opt)| {
                let (little_endian, body) = opt.unwrap_or((true, Vec::new()));
                DecodedReply {
                    header,
                    little_endian,
                    body,
                }
            })
            .collect())
    }

    /// Expires pending requests whose age `(now - sent_at)` reaches or exceeds `timeout`.
    pub fn expire_stale(&mut self, now: Time, timeout: Duration) -> DdsResult<usize> {
        if !now.is_valid() || !timeout.is_valid() {
            return Err(ReturnCode::BadParameter);
        }
        if timeout.is_infinite() {
            return Ok(0);
        }
        let Some(timeout_ns) = timeout.to_nanos() else {
            return Err(ReturnCode::BadParameter);
        };
        let now_ns = (now.sec as i128) * 1_000_000_000 + (now.nanosec as i128);
        let before = self.pending.len();
        self.pending.retain(|_, &mut sent| {
            let sent_ns = (sent.sec as i128) * 1_000_000_000 + (sent.nanosec as i128);
            now_ns.saturating_sub(sent_ns) < timeout_ns as i128
        });
        Ok(before - self.pending.len())
    }
}

/// DDS-RPC Server dispatcher reading encapsulated `RequestHeader + body` and emitting correlated `ReplyHeader + body`.
#[derive(Clone, Debug)]
pub struct RpcReplier {
    pub reader_eid: EntityId,
    pub writer_eid: EntityId,
}

impl RpcReplier {
    pub fn attach(
        participant: &mut DomainParticipant,
        pub_entity: &Publisher,
        sub_entity: &Subscriber,
        topics: &RpcTopics,
        request_type: &str,
        reply_type: &str,
    ) -> DdsResult<Self> {
        let req_topic = participant.create_topic(&topics.request_topic, request_type)?;
        let rep_topic = participant.create_topic(&topics.reply_topic, reply_type)?;
        let reader_eid =
            participant.create_datareader(sub_entity, req_topic, RpcQosDefaults::reader_qos())?;
        let writer_eid = participant.create_datawriter(
            pub_entity,
            rep_topic,
            RpcQosDefaults::writer_qos(),
            0,
            MAX_PENDING_REQUESTS,
        )?;
        Ok(Self {
            reader_eid,
            writer_eid,
        })
    }

    /// Reads encapsulated requests on one unified CDR cursor (honoring sender endianness &
    /// byte-4 alignment origin), skipping individual malformed frames without dropping batches.
    pub fn poll_and_dispatch_stream<F>(
        &mut self,
        participant: &mut DomainParticipant,
        max_requests: usize,
        max_reply_bytes: usize,
        now: Time,
        mut handler: F,
    ) -> DdsResult<usize>
    where
        F: FnMut(&RequestHeader, &mut SliceReader<'_>, &mut SliceWriter<'_>) -> RemoteExceptionCode,
    {
        if !now.is_valid() || max_reply_bytes > MAX_RPC_PAYLOAD_LEN {
            return Err(ReturnCode::BadParameter);
        }
        if !participant.writers.contains_key(&self.writer_eid) {
            return Err(ReturnCode::BadParameter);
        }
        let samples = {
            let dr = participant
                .readers
                .get_mut(&self.reader_eid)
                .ok_or(ReturnCode::BadParameter)?;
            dr.take_raw(max_requests)
        };
        let mut dispatched = 0usize;
        let reply_cap = 4usize
            .checked_add(ReplyHeader::WIRE_LEN)
            .and_then(|n| n.checked_add(max_reply_bytes))
            .ok_or(ReturnCode::OutOfResources)?;
        for sample in samples {
            if !sample.info.valid_data {
                continue;
            }
            let mut r = SliceReader::new(&sample.payload, true);
            let Ok(enc) = r.read_encapsulation() else {
                continue;
            };
            let Ok(req_hdr) = RequestHeader::decode(&mut r) else {
                continue;
            };

            let le = enc.is_little_endian();
            let enc_out = if le {
                EncapsulationKind::CdrLe
            } else {
                EncapsulationKind::CdrBe
            };
            let mut wire = vec![0u8; reply_cap];
            let written = {
                let mut w = SliceWriter::new(&mut wire, le);
                w.write_encapsulation(enc_out)?;
                ReplyHeader::default().encode(&mut w)?;
                let remote_ex = handler(&req_hdr, &mut r, &mut w);
                let end_pos = w.position();
                let mut hw = SliceWriter::new(&mut wire[4..4 + ReplyHeader::WIRE_LEN], le);
                ReplyHeader {
                    related_request_id: req_hdr.request_id,
                    remote_ex,
                }
                .encode(&mut hw)?;
                end_pos
            };
            wire.truncate(written);
            let dw = participant
                .writers
                .get_mut(&self.writer_eid)
                .ok_or(ReturnCode::BadParameter)?;
            let _ = dw.write(wire, now)?;
            dispatched += 1;
        }
        Ok(dispatched)
    }

    pub fn poll_and_dispatch<F>(
        &mut self,
        participant: &mut DomainParticipant,
        max_requests: usize,
        now: Time,
        mut handler: F,
    ) -> DdsResult<usize>
    where
        F: FnMut(&RequestHeader, &[u8]) -> (RemoteExceptionCode, Vec<u8>),
    {
        self.poll_and_dispatch_stream(
            participant,
            max_requests,
            MAX_RPC_PAYLOAD_LEN,
            now,
            |hdr, r, w| {
                let Ok(req_body) = r.read_bytes(r.remaining()) else {
                    return RemoteExceptionCode::InvalidArgument;
                };
                let (remote_ex, reply_body) = handler(hdr, req_body);
                if w.write_bytes(&reply_body).is_err() {
                    RemoteExceptionCode::OutOfResources
                } else {
                    remote_ex
                }
            },
        )
    }
}
