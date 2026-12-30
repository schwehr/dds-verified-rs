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

//! OMG DDS-Monitoring 1.0 Beta2 (`MonitoringAgent`, `MonitoringCollector`, `MonitoringAdminClient`).

#![forbid(unsafe_code)]

use crate::types::{
    DDS_MONITORING_ADMIN_REPLY_TOPIC, DDS_MONITORING_ADMIN_REQUEST_TOPIC,
    DDS_MONITORING_EVENT_TOPIC, DDS_MONITORING_LOGGING_TOPIC, Logging, LoggingEventInfo,
    LoggingFacilityLevel, LoggingLevel, LoggingMessage, LoggingVerbosityLevelSelector,
    MAX_LOG_MSG_LEN, MAX_LOG_STR_LEN, MonitoringCommandError, MonitoringTime, Resource,
    ResourceGuid,
};
use dds_core::{DomainParticipant, Publisher, Subscriber};
use dds_primitives::{
    DdsResult, EncapsulationKind, EntityId, ReturnCode, SliceReader, SliceWriter, Time,
    partition_matches,
};
use dds_rpc::{
    RemoteExceptionCode, RpcQosDefaults, RpcReplier, RpcRequester, RpcTopics, SampleIdentity,
    rpc_hash,
};
use std::collections::{BTreeMap, VecDeque};

pub const MAX_RESOURCES: usize = 256;
pub const MAX_LOG_ENTRIES: usize = 256;
pub const MAX_FACILITY_LEVEL_UPDATES: usize = 256;

/// OMG DDS-RPC 1.0 §7.5.1.1.2 MD5 `HASH("set_logging_verbosity")`.
pub const ADMIN_OP_SET_LOGGING_VERBOSITY: i32 = rpc_hash("set_logging_verbosity");
/// OMG DDS-RPC 1.0 §7.5.1.1.2 MD5 `HASH("request_resource_snapshot")`.
pub const ADMIN_OP_REQUEST_RESOURCE_SNAPSHOT: i32 = rpc_hash("request_resource_snapshot");
/// OMG DDS-RPC 1.0 §7.5.1.1.2 MD5 `HASH("monitoring::MonitoringCommandError")`.
pub const MONITORING_COMMAND_ERR_HASH: i32 = rpc_hash("monitoring::MonitoringCommandError");

fn write_cmd_error_reply(
    op: i32,
    code: i32,
    msg: &str,
    w: &mut SliceWriter<'_>,
) -> RemoteExceptionCode {
    let _ = w.write_i32(op);
    let _ = w.write_i32(MONITORING_COMMAND_ERR_HASH);
    let _ = MonitoringCommandError {
        ret_code: code,
        error_message: msg.to_owned(),
    }
    .encode(w);
    RemoteExceptionCode::InvalidArgument
}

/// Decoded `monitoring::Administration_Return` reply union.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdminReply {
    SetLoggingVerbosity(Result<(), MonitoringCommandError>),
    RequestResourceSnapshot(Result<(), MonitoringCommandError>),
    UnknownOp { op: i32, dummy: u8 },
}

/// Bounded per-participant monitoring agent publishing logs, resource events, and serving Administration RPCs.
#[derive(Clone, Debug)]
pub struct MonitoringAgent {
    pub root_guid: ResourceGuid,
    pub resources: BTreeMap<ResourceGuid, Resource>,
    pub facility_levels: BTreeMap<u8, LoggingLevel>,
    pub log_ring: VecDeque<LoggingMessage>,
    pub next_log_sn: BTreeMap<u8, u64>,
    pub event_epoch: u64,
    pub log_writer_eid: EntityId,
    pub event_writer_eid: EntityId,
    pub admin_replier: RpcReplier,
}

impl MonitoringAgent {
    pub fn attach(
        participant: &mut DomainParticipant,
        pub_entity: &Publisher,
        sub_entity: &Subscriber,
        root_guid: ResourceGuid,
    ) -> DdsResult<Self> {
        let log_topic =
            participant.create_topic(DDS_MONITORING_LOGGING_TOPIC, "monitoring::Logging")?;
        let log_writer_eid = participant.create_datawriter(
            pub_entity,
            log_topic,
            RpcQosDefaults::writer_qos(),
            0,
            MAX_LOG_ENTRIES,
        )?;
        let event_topic =
            participant.create_topic(DDS_MONITORING_EVENT_TOPIC, "monitoring::dds::Event")?;
        let event_writer_eid = participant.create_datawriter(
            pub_entity,
            event_topic,
            RpcQosDefaults::writer_qos(),
            0,
            MAX_RESOURCES,
        )?;
        let admin_topics = RpcTopics::new(
            DDS_MONITORING_ADMIN_REQUEST_TOPIC,
            DDS_MONITORING_ADMIN_REPLY_TOPIC,
        )?;
        let admin_replier = RpcReplier::attach(
            participant,
            pub_entity,
            sub_entity,
            &admin_topics,
            "monitoring::Administration_Request",
            "monitoring::Administration_Reply",
        )?;
        Ok(Self {
            root_guid,
            resources: BTreeMap::new(),
            facility_levels: BTreeMap::new(),
            log_ring: VecDeque::new(),
            next_log_sn: BTreeMap::new(),
            event_epoch: 1,
            log_writer_eid,
            event_writer_eid,
            admin_replier,
        })
    }

    pub fn register_resource(&mut self, resource: Resource) -> DdsResult<()> {
        resource.validate()?;
        if !self.resources.contains_key(&resource.guid) && self.resources.len() >= MAX_RESOURCES {
            return Err(ReturnCode::OutOfResources);
        }
        self.resources.insert(resource.guid, resource);
        Ok(())
    }

    pub fn unregister_resource(&mut self, guid: &ResourceGuid) -> bool {
        self.resources.remove(guid).is_some()
    }

    pub fn set_facility_level(&mut self, cfg: LoggingFacilityLevel) {
        self.facility_levels.insert(cfg.facility, cfg.verbosity);
    }

    #[must_use]
    pub fn facility_level(&self, facility: u8) -> LoggingLevel {
        self.facility_levels
            .get(&facility)
            .copied()
            .unwrap_or(LoggingLevel::Informational)
    }

    /// Emits and publishes a syslog-filtered [`Logging`] sample to `DDSMonitoringLoggingTopic`.
    /// Per `monitoring_logging.idl`, `sn` is tracked per facility and advances only on write success.
    pub fn emit_log(
        &mut self,
        participant: &mut DomainParticipant,
        facility: u8,
        severity: LoggingLevel,
        msgid: &str,
        message: &str,
        now: Time,
    ) -> DdsResult<bool> {
        let mtime = MonitoringTime::from_dds_time(now)?;
        if msgid.len() > MAX_LOG_STR_LEN
            || message.len() > MAX_LOG_MSG_LEN
            || msgid.contains('\0')
            || message.contains('\0')
        {
            return Err(ReturnCode::BadParameter);
        }
        if severity > self.facility_level(facility) {
            return Ok(false);
        }
        let sn = self.next_log_sn.get(&facility).copied().unwrap_or(1);
        let next_sn = sn.checked_add(1).ok_or(ReturnCode::OutOfResources)?;
        let msg = LoggingMessage {
            facility,
            severity,
            timestamp: mtime,
            hostname: None,
            hostip: None,
            appname: Some("dds-verified-rs".into()),
            procid: None,
            msgid: msgid.to_owned(),
            message: message.to_owned(),
            structured_data: Vec::new(),
            sn,
        };
        let env = Logging {
            info: LoggingEventInfo {
                root_resource_guid: self.root_guid,
                epoch: sn,
                is_snapshot: false,
            },
            update: Some(vec![msg.clone()]),
            snapshot: None,
        };
        let wire = env.encode_framed(true)?;
        let dw = participant
            .writers
            .get_mut(&self.log_writer_eid)
            .ok_or(ReturnCode::BadParameter)?;
        let _ = dw.write(wire, now)?;
        self.next_log_sn.insert(facility, next_sn);
        if self.log_ring.len() >= MAX_LOG_ENTRIES {
            let _ = self.log_ring.pop_front();
        }
        self.log_ring.push_back(msg);
        Ok(true)
    }

    fn publish_resource_snapshot(
        &mut self,
        participant: &mut DomainParticipant,
        selectors: &[String],
        now: Time,
    ) -> DdsResult<()> {
        let matched: Vec<&Resource> = self
            .resources
            .values()
            .filter(|res| {
                selectors.is_empty()
                    || selectors
                        .iter()
                        .any(|pat| partition_matches(pat, &res.immutable_state.name))
            })
            .collect();
        let mut cap = 40usize;
        for res in &matched {
            cap = cap
                .checked_add(res.encoded_len()?)
                .ok_or(ReturnCode::OutOfResources)?;
        }
        let mut wire = vec![0u8; cap];
        let written = {
            let mut w = SliceWriter::new(&mut wire, true);
            w.write_encapsulation(EncapsulationKind::CdrLe)?;
            w.write_bytes(&self.root_guid)?;
            w.write_u64(self.event_epoch)?;
            w.write_u32(matched.len() as u32)?;
            for res in matched {
                res.encode(&mut w)?;
            }
            w.position()
        };
        wire.truncate(written);
        let dw = participant
            .writers
            .get_mut(&self.event_writer_eid)
            .ok_or(ReturnCode::BadParameter)?;
        let _ = dw.write(wire, now)?;
        self.event_epoch = self.event_epoch.saturating_add(1);
        Ok(())
    }

    /// Serves incoming OMG `monitoring::Administration` RPCs atomically, writing valid
    /// `Administration_Return` unions on both success and exception paths.
    pub fn poll_admin_requests(
        &mut self,
        participant: &mut DomainParticipant,
        max_requests: usize,
        now: Time,
    ) -> DdsResult<usize> {
        if !now.is_valid()
            || !participant
                .writers
                .contains_key(&self.admin_replier.writer_eid)
        {
            return Err(ReturnCode::BadParameter);
        }
        let samples = {
            let dr = participant
                .readers
                .get_mut(&self.admin_replier.reader_eid)
                .ok_or(ReturnCode::BadParameter)?;
            dr.take_raw(max_requests)
        };
        let mut dispatched = 0usize;
        for sample in samples {
            if !sample.info.valid_data {
                continue;
            }
            let mut r = SliceReader::new(&sample.payload, true);
            let Ok(enc) = r.read_encapsulation() else {
                continue;
            };
            let Ok(req_hdr) = dds_rpc::RequestHeader::decode(&mut r) else {
                continue;
            };

            let le = enc.is_little_endian();
            let mut wire = vec![0u8; 4 + dds_rpc::ReplyHeader::WIRE_LEN + 512];
            let written = {
                let mut w = SliceWriter::new(&mut wire, le);
                w.write_encapsulation(if le {
                    EncapsulationKind::CdrLe
                } else {
                    EncapsulationKind::CdrBe
                })?;
                dds_rpc::ReplyHeader::default().encode(&mut w)?;
                let remote_ex = self.dispatch_admin_call(participant, now, &mut r, &mut w);
                let end_pos = w.position();
                let mut hw = SliceWriter::new(&mut wire[4..4 + dds_rpc::ReplyHeader::WIRE_LEN], le);
                dds_rpc::ReplyHeader {
                    related_request_id: req_hdr.request_id,
                    remote_ex,
                }
                .encode(&mut hw)?;
                end_pos
            };
            wire.truncate(written);
            let dw = participant
                .writers
                .get_mut(&self.admin_replier.writer_eid)
                .ok_or(ReturnCode::BadParameter)?;
            let _ = dw.write(wire, now)?;
            dispatched += 1;
        }
        Ok(dispatched)
    }

    fn dispatch_admin_call(
        &mut self,
        participant: &mut DomainParticipant,
        now: Time,
        r: &mut SliceReader<'_>,
        w: &mut SliceWriter<'_>,
    ) -> RemoteExceptionCode {
        let Ok(op) = r.read_i32() else {
            let _ = w.write_i32(0);
            let _ = w.write_u8(0);
            return RemoteExceptionCode::InvalidArgument;
        };
        if op == ADMIN_OP_SET_LOGGING_VERBOSITY {
            let Ok(sel_count) = r.read_u32() else {
                return write_cmd_error_reply(op, 2, "missing selector count", w);
            };
            if (sel_count as usize) > MAX_FACILITY_LEVEL_UPDATES {
                let _ = write_cmd_error_reply(op, 3, "too many selectors", w);
                return RemoteExceptionCode::OutOfResources;
            }
            let mut staged = Vec::new();
            for _ in 0..sel_count {
                let Ok(path) = r.read_str() else {
                    return write_cmd_error_reply(op, 2, "invalid path", w);
                };
                if path.len() > MAX_LOG_STR_LEN {
                    return write_cmd_error_reply(op, 2, "path too long", w);
                }
                let Ok(lvl_count) = r.read_u32() else {
                    return write_cmd_error_reply(op, 2, "missing level count", w);
                };
                if staged.len().saturating_add(lvl_count as usize) > MAX_FACILITY_LEVEL_UPDATES {
                    let _ = write_cmd_error_reply(op, 3, "too many facility updates", w);
                    return RemoteExceptionCode::OutOfResources;
                }
                for _ in 0..lvl_count {
                    // Normative `monitoring_logging.idl`: verbosity (i32) FIRST, facility (u8) SECOND
                    let Ok(sev_raw) = r.read_i32() else {
                        return write_cmd_error_reply(op, 2, "missing verbosity", w);
                    };
                    let Ok(lvl) = LoggingLevel::from_i32(sev_raw) else {
                        return write_cmd_error_reply(op, 2, "invalid verbosity", w);
                    };
                    let Ok(fac) = r.read_u8() else {
                        return write_cmd_error_reply(op, 2, "missing facility", w);
                    };
                    staged.push((fac, lvl));
                }
            }
            if dds_rpc::check_rtps_trailing_pad(r).is_err() {
                return write_cmd_error_reply(op, 2, "trailing call bytes", w);
            }
            for (fac, lvl) in staged {
                self.facility_levels.insert(fac, lvl);
            }
            let _ = w.write_i32(op);
            let _ = w.write_i32(RemoteExceptionCode::Ok.to_i32());
            let _ = w.write_u8(0);
            RemoteExceptionCode::Ok
        } else if op == ADMIN_OP_REQUEST_RESOURCE_SNAPSHOT {
            let Ok(sel_count) = r.read_u32() else {
                return write_cmd_error_reply(op, 2, "missing selector count", w);
            };
            if (sel_count as usize) > MAX_RESOURCES {
                let _ = write_cmd_error_reply(op, 3, "too many selectors", w);
                return RemoteExceptionCode::OutOfResources;
            }
            let mut selectors = Vec::with_capacity(sel_count as usize);
            for _ in 0..sel_count {
                let Ok(pat) = r.read_str() else {
                    return write_cmd_error_reply(op, 2, "invalid selector", w);
                };
                if pat.len() > MAX_LOG_STR_LEN {
                    return write_cmd_error_reply(op, 2, "selector too long", w);
                }
                selectors.push(pat.to_owned());
            }
            if dds_rpc::check_rtps_trailing_pad(r).is_err() {
                return write_cmd_error_reply(op, 2, "trailing call bytes", w);
            }
            if self
                .publish_resource_snapshot(participant, &selectors, now)
                .is_err()
            {
                let _ = write_cmd_error_reply(op, 3, "snapshot publish failed", w);
                return RemoteExceptionCode::OutOfResources;
            }
            let _ = w.write_i32(op);
            let _ = w.write_i32(RemoteExceptionCode::Ok.to_i32());
            let _ = w.write_u8(0);
            RemoteExceptionCode::Ok
        } else {
            let _ = w.write_i32(op);
            let _ = w.write_u8(0);
            RemoteExceptionCode::UnknownOperation
        }
    }
}

/// Subscriber receiving published [`Logging`] entries and [`Resource`] snapshots.
#[derive(Clone, Debug)]
pub struct MonitoringCollector {
    pub log_reader_eid: EntityId,
    pub event_reader_eid: EntityId,
}

impl MonitoringCollector {
    pub fn attach(participant: &mut DomainParticipant, sub_entity: &Subscriber) -> DdsResult<Self> {
        let log_topic =
            participant.create_topic(DDS_MONITORING_LOGGING_TOPIC, "monitoring::Logging")?;
        let log_reader_eid =
            participant.create_datareader(sub_entity, log_topic, RpcQosDefaults::reader_qos())?;
        let event_topic =
            participant.create_topic(DDS_MONITORING_EVENT_TOPIC, "monitoring::dds::Event")?;
        let event_reader_eid =
            participant.create_datareader(sub_entity, event_topic, RpcQosDefaults::reader_qos())?;
        Ok(Self {
            log_reader_eid,
            event_reader_eid,
        })
    }

    pub fn take_logs(
        &self,
        participant: &mut DomainParticipant,
        max_samples: usize,
    ) -> DdsResult<Vec<LoggingMessage>> {
        let dr = participant
            .readers
            .get_mut(&self.log_reader_eid)
            .ok_or(ReturnCode::BadParameter)?;
        let raw = dr.take_raw(max_samples);
        let mut out = Vec::with_capacity(raw.len());
        for s in raw {
            if !s.info.valid_data {
                continue;
            }
            let Ok(env) = Logging::decode_framed(&s.payload) else {
                continue;
            };
            if let Some(items) = env.update {
                out.extend(items);
            }
            if let Some(items) = env.snapshot {
                out.extend(items);
            }
        }
        Ok(out)
    }

    pub fn take_resource_snapshots(
        &self,
        participant: &mut DomainParticipant,
        max_samples: usize,
    ) -> DdsResult<Vec<Vec<Resource>>> {
        let dr = participant
            .readers
            .get_mut(&self.event_reader_eid)
            .ok_or(ReturnCode::BadParameter)?;
        let raw = dr.take_raw(max_samples);
        let mut out = Vec::with_capacity(raw.len());
        for s in raw {
            if !s.info.valid_data {
                continue;
            }
            let mut r = SliceReader::new(&s.payload, true);
            if r.read_encapsulation().is_err() {
                continue;
            }
            if r.read_array::<16>().is_err() || r.read_u64().is_err() {
                continue;
            }
            let Ok(count) = r.read_u32() else {
                continue;
            };
            let count = count as usize;
            if count > MAX_RESOURCES {
                continue;
            }
            let mut batch = Vec::with_capacity(count);
            let mut valid = true;
            for _ in 0..count {
                let Ok(res) = Resource::decode(&mut r) else {
                    valid = false;
                    break;
                };
                batch.push(res);
            }
            if valid && dds_rpc::check_rtps_trailing_pad(&mut r).is_ok() {
                out.push(batch);
            }
        }
        Ok(out)
    }
}

/// RPC client controlling remote [`MonitoringAgent`] verbosity and triggering resource snapshots.
#[derive(Clone, Debug)]
pub struct MonitoringAdminClient {
    pub requester: RpcRequester,
}

impl MonitoringAdminClient {
    pub fn attach(
        participant: &mut DomainParticipant,
        pub_entity: &Publisher,
        sub_entity: &Subscriber,
    ) -> DdsResult<Self> {
        let topics = RpcTopics::new(
            DDS_MONITORING_ADMIN_REQUEST_TOPIC,
            DDS_MONITORING_ADMIN_REPLY_TOPIC,
        )?;
        let requester = RpcRequester::attach(
            participant,
            pub_entity,
            sub_entity,
            &topics,
            "monitoring::Administration_Request",
            "monitoring::Administration_Reply",
        )?;
        Ok(Self { requester })
    }

    pub fn set_logging_verbosity(
        &mut self,
        participant: &mut DomainParticipant,
        selectors: &[LoggingVerbosityLevelSelector],
        now: Time,
    ) -> DdsResult<SampleIdentity> {
        let mut total_updates = 0usize;
        let mut cap = 40usize;
        for sel in selectors {
            if sel.application_path_selector.len() > MAX_LOG_STR_LEN
                || sel.application_path_selector.contains('\0')
            {
                return Err(ReturnCode::BadParameter);
            }
            total_updates = total_updates
                .checked_add(sel.logging_facility_level.len())
                .ok_or(ReturnCode::OutOfResources)?;
            if total_updates > MAX_FACILITY_LEVEL_UPDATES {
                return Err(ReturnCode::OutOfResources);
            }
            cap = cap
                .checked_add(12)
                .and_then(|n| n.checked_add(sel.application_path_selector.len()))
                .and_then(|n| n.checked_add(sel.logging_facility_level.len().checked_mul(8)?))
                .ok_or(ReturnCode::OutOfResources)?;
        }
        self.requester.send_request_with(
            participant,
            "monitoring/admin",
            cap,
            |w| {
                w.write_i32(ADMIN_OP_SET_LOGGING_VERBOSITY)?;
                w.write_u32(selectors.len() as u32)?;
                for sel in selectors {
                    w.write_str(&sel.application_path_selector)?;
                    w.write_u32(sel.logging_facility_level.len() as u32)?;
                    for l in &sel.logging_facility_level {
                        w.write_i32(l.verbosity.to_i32())?;
                        w.write_u8(l.facility)?;
                    }
                }
                Ok(())
            },
            now,
        )
    }

    pub fn request_resource_snapshot(
        &mut self,
        participant: &mut DomainParticipant,
        application_selectors: &[&str],
        now: Time,
    ) -> DdsResult<SampleIdentity> {
        if application_selectors.len() > MAX_RESOURCES {
            return Err(ReturnCode::OutOfResources);
        }
        let mut cap = 40usize;
        for pat in application_selectors {
            if pat.len() > MAX_LOG_STR_LEN || pat.contains('\0') {
                return Err(ReturnCode::BadParameter);
            }
            cap = cap
                .checked_add(8)
                .and_then(|n| n.checked_add(pat.len()))
                .ok_or(ReturnCode::OutOfResources)?;
        }
        self.requester.send_request_with(
            participant,
            "monitoring/admin",
            cap,
            |w| {
                w.write_i32(ADMIN_OP_REQUEST_RESOURCE_SNAPSHOT)?;
                w.write_u32(application_selectors.len() as u32)?;
                for pat in application_selectors {
                    w.write_str(pat)?;
                }
                Ok(())
            },
            now,
        )
    }

    pub fn poll_admin_replies(
        &mut self,
        participant: &mut DomainParticipant,
        max_replies: usize,
    ) -> DdsResult<Vec<(SampleIdentity, RemoteExceptionCode, Option<AdminReply>)>> {
        let items = self
            .requester
            .poll_replies_with(participant, max_replies, |r| {
                let op = r.read_i32()?;
                if op == ADMIN_OP_SET_LOGGING_VERBOSITY {
                    let disc = r.read_i32()?;
                    if disc == RemoteExceptionCode::Ok.to_i32() {
                        let _ = r.read_u8()?;
                        Ok(AdminReply::SetLoggingVerbosity(Ok(())))
                    } else {
                        Ok(AdminReply::SetLoggingVerbosity(Err(
                            MonitoringCommandError::decode(r)?,
                        )))
                    }
                } else if op == ADMIN_OP_REQUEST_RESOURCE_SNAPSHOT {
                    let disc = r.read_i32()?;
                    if disc == RemoteExceptionCode::Ok.to_i32() {
                        let _ = r.read_u8()?;
                        Ok(AdminReply::RequestResourceSnapshot(Ok(())))
                    } else {
                        Ok(AdminReply::RequestResourceSnapshot(Err(
                            MonitoringCommandError::decode(r)?,
                        )))
                    }
                } else {
                    Ok(AdminReply::UnknownOp {
                        op,
                        dummy: r.read_u8()?,
                    })
                }
            })?;
        Ok(items
            .into_iter()
            .map(|(h, r)| (h.related_request_id, h.remote_ex, r))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ResourceImmutableState, ResourceMutableState, SYSLOG_FACILITY_MIDDLEWARE};
    use dds_core::{DomainParticipantFactory, InProcessBus};
    use dds_primitives::DomainId;

    #[test]
    fn monitoring_agent_logging_and_admin_rpc_end_to_end() {
        assert_eq!(ADMIN_OP_SET_LOGGING_VERBOSITY, -894_395_091);
        assert_eq!(ADMIN_OP_REQUEST_RESOURCE_SNAPSHOT, -760_382_759);

        let bus = InProcessBus::new();
        let dom = DomainId::new(11).unwrap();
        let mut agent_dp = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7900);
        let mut obs_dp = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7901);
        let pub_a = Publisher::default();
        let sub_a = Subscriber::default();
        let pub_o = Publisher::default();
        let sub_o = Subscriber::default();

        let mut agent = MonitoringAgent::attach(&mut agent_dp, &pub_a, &sub_a, [0xaa; 16]).unwrap();
        let collector = MonitoringCollector::attach(&mut obs_dp, &sub_o).unwrap();
        let mut admin = MonitoringAdminClient::attach(&mut obs_dp, &pub_o, &sub_o).unwrap();
        agent_dp.discover_participant(&mut obs_dp);

        // Large valid Resource > 320 bytes (verifies exact encoded_len buffer sizing)
        let big_res = Resource {
            guid: [0x11; 16],
            mutable_state: ResourceMutableState {
                used_resources: vec![[0x22; 16]; 32],
                active_observable_element_ids: vec![1, 2, 3, 4],
            },
            immutable_state: ResourceImmutableState {
                class_id: 2,
                name: "DomainParticipantMain".into(),
                owner_resource: [0xaa; 16],
                user_guid: [0x22; 16],
            },
        };
        assert!(big_res.encoded_len().unwrap() > 500);
        agent.register_resource(big_res.clone()).unwrap();

        let t0 = Time::new(50, 0).unwrap();
        assert!(
            !agent
                .emit_log(
                    &mut agent_dp,
                    SYSLOG_FACILITY_MIDDLEWARE,
                    LoggingLevel::Debug,
                    "DBG1",
                    "suppressed",
                    t0,
                )
                .unwrap()
        );
        assert_eq!(
            agent.emit_log(
                &mut agent_dp,
                SYSLOG_FACILITY_MIDDLEWARE,
                LoggingLevel::Error,
                "bad\0id",
                "x",
                t0,
            ),
            Err(ReturnCode::BadParameter)
        );
        // Failed emit_log must NOT advance facility SN
        assert!(
            agent
                .emit_log(
                    &mut agent_dp,
                    SYSLOG_FACILITY_MIDDLEWARE,
                    LoggingLevel::Error,
                    "ERR1",
                    "disk nearly full",
                    t0,
                )
                .unwrap()
        );

        agent_dp.drive(t0).unwrap();
        obs_dp.drive(t0).unwrap();
        let logs = collector.take_logs(&mut obs_dp, 10).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].msgid, "ERR1");
        assert_eq!(logs[0].severity, LoggingLevel::Error);
        assert_eq!(logs[0].sn, 1);

        // Admin raises Debug verbosity + requests snapshot over DDS-RPC
        let req1 = admin
            .set_logging_verbosity(
                &mut obs_dp,
                &[LoggingVerbosityLevelSelector {
                    application_path_selector: "*".into(),
                    logging_facility_level: vec![LoggingFacilityLevel {
                        verbosity: LoggingLevel::Debug,
                        facility: SYSLOG_FACILITY_MIDDLEWARE,
                    }],
                }],
                t0,
            )
            .unwrap();
        let req2 = admin
            .request_resource_snapshot(&mut obs_dp, &["Domain*"], t0)
            .unwrap();
        obs_dp.drive(t0).unwrap();
        agent_dp.drive(t0).unwrap();
        assert_eq!(agent.poll_admin_requests(&mut agent_dp, 16, t0).unwrap(), 2);
        agent_dp.drive(t0).unwrap();
        obs_dp.drive(t0).unwrap();

        let replies = admin.poll_admin_replies(&mut obs_dp, 16).unwrap();
        assert_eq!(replies.len(), 2);
        assert_eq!(
            replies[0],
            (
                req1,
                RemoteExceptionCode::Ok,
                Some(AdminReply::SetLoggingVerbosity(Ok(())))
            )
        );
        assert_eq!(
            replies[1],
            (
                req2,
                RemoteExceptionCode::Ok,
                Some(AdminReply::RequestResourceSnapshot(Ok(())))
            )
        );
        let snaps = collector.take_resource_snapshots(&mut obs_dp, 10).unwrap();
        assert_eq!(snaps, vec![vec![big_res]]);

        // Facility 23 next SN == 2, while facility 1 starts independently at 1
        assert!(
            agent
                .emit_log(
                    &mut agent_dp,
                    SYSLOG_FACILITY_MIDDLEWARE,
                    LoggingLevel::Debug,
                    "DBG2",
                    "now enabled",
                    t0,
                )
                .unwrap()
        );
        assert!(
            agent
                .emit_log(
                    &mut agent_dp,
                    crate::types::SYSLOG_FACILITY_USER,
                    LoggingLevel::Notice,
                    "USR1",
                    "user msg",
                    t0,
                )
                .unwrap()
        );
        agent_dp.drive(t0).unwrap();
        obs_dp.drive(t0).unwrap();
        let logs2 = collector.take_logs(&mut obs_dp, 10).unwrap();
        assert_eq!(logs2.len(), 2);
        assert_eq!(logs2[0].sn, 2);
        assert_eq!(logs2[1].sn, 1);

        // Partial admin verbosity error must NOT mutate facility 5 state before entry 2 fails
        let mut partial_bad = Vec::new();
        partial_bad.extend_from_slice(&ADMIN_OP_SET_LOGGING_VERBOSITY.to_le_bytes());
        partial_bad.extend_from_slice(&1u32.to_le_bytes()); // 1 selector
        partial_bad.extend_from_slice(&2u32.to_le_bytes()); // "*" str
        partial_bad.extend_from_slice(b"*\0\0\0");
        partial_bad.extend_from_slice(&2u32.to_le_bytes()); // 2 entries
        partial_bad.extend_from_slice(&LoggingLevel::Emergency.to_i32().to_le_bytes());
        partial_bad.push(5u8);
        partial_bad.extend_from_slice(&[0u8; 3]); // align for next i32
        partial_bad.extend_from_slice(&99i32.to_le_bytes()); // invalid verbosity!
        partial_bad.push(6u8);
        let req_bad_atom = admin
            .requester
            .send_request_with(
                &mut obs_dp,
                "monitoring/admin",
                partial_bad.len() + 4,
                |w| {
                    w.align(4)?;
                    w.write_bytes(&partial_bad)
                },
                t0,
            )
            .unwrap();
        let req_unk = admin
            .requester
            .send_request_with(&mut obs_dp, "monitoring/admin", 8, |w| w.write_i32(999), t0)
            .unwrap();
        obs_dp.drive(t0).unwrap();
        agent_dp.drive(t0).unwrap();
        assert_eq!(agent.poll_admin_requests(&mut agent_dp, 16, t0).unwrap(), 2);
        agent_dp.drive(t0).unwrap();
        while obs_dp.drive(t0).unwrap() > 0 {}
        let err_reps = admin.poll_admin_replies(&mut obs_dp, 16).unwrap();
        assert_eq!(err_reps.len(), 2);
        assert_eq!(err_reps[0].0, req_bad_atom);
        assert_eq!(err_reps[0].1, RemoteExceptionCode::InvalidArgument);
        assert!(matches!(
            err_reps[0].2,
            Some(AdminReply::SetLoggingVerbosity(Err(_)))
        ));
        assert_eq!(agent.facility_level(5), LoggingLevel::Informational); // NOT mutated!
        assert_eq!(
            err_reps[1],
            (
                req_unk,
                RemoteExceptionCode::UnknownOperation,
                Some(AdminReply::UnknownOp { op: 999, dummy: 0 })
            )
        );

        // Bounds checks & collector poison-pill resilience
        assert_eq!(
            admin.set_logging_verbosity(
                &mut obs_dp,
                &[LoggingVerbosityLevelSelector {
                    application_path_selector: "*".into(),
                    logging_facility_level: vec![
                        LoggingFacilityLevel::default();
                        MAX_FACILITY_LEVEL_UPDATES + 1
                    ],
                }],
                t0,
            ),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            admin.request_resource_snapshot(&mut obs_dp, &["bad\0pat"], t0),
            Err(ReturnCode::BadParameter)
        );

        for i in 0..=MAX_LOG_ENTRIES {
            let _ = agent
                .emit_log(
                    &mut agent_dp,
                    SYSLOG_FACILITY_MIDDLEWARE,
                    LoggingLevel::Informational,
                    "LOOP",
                    &format!("m{i}"),
                    t0,
                )
                .unwrap();
        }
        assert_eq!(agent.log_ring.len(), MAX_LOG_ENTRIES);
        // Register full 256 resources + set_facility_level coverage + Big-Endian + bad admin payloads
        assert!(agent.unregister_resource(&[0x11; 16]));
        for i in 0..MAX_RESOURCES {
            let mut g = [0u8; 16];
            g[0..2].copy_from_slice(&(i as u16).to_le_bytes());
            agent
                .register_resource(Resource {
                    guid: g,
                    ..Default::default()
                })
                .unwrap();
        }
        assert_eq!(
            agent.register_resource(Resource {
                guid: [0xff; 16],
                ..Default::default()
            }),
            Err(ReturnCode::OutOfResources)
        );
        agent.set_facility_level(LoggingFacilityLevel {
            verbosity: LoggingLevel::Alert,
            facility: 9,
        });
        assert_eq!(agent.facility_level(9), LoggingLevel::Alert);

        // Table of malformed Administration RPC request bodies hitting all error guards
        let mut s_v_over_sel = ADMIN_OP_SET_LOGGING_VERBOSITY.to_le_bytes().to_vec();
        s_v_over_sel.extend_from_slice(&(MAX_FACILITY_LEVEL_UPDATES as u32 + 1).to_le_bytes());
        let mut s_v_no_path = ADMIN_OP_SET_LOGGING_VERBOSITY.to_le_bytes().to_vec();
        s_v_no_path.extend_from_slice(&1u32.to_le_bytes());
        let mut s_v_long_path = ADMIN_OP_SET_LOGGING_VERBOSITY.to_le_bytes().to_vec();
        s_v_long_path.extend_from_slice(&1u32.to_le_bytes());
        s_v_long_path.extend_from_slice(&(MAX_LOG_STR_LEN as u32 + 2).to_le_bytes());
        s_v_long_path.extend_from_slice(&vec![b'p'; MAX_LOG_STR_LEN + 1]);
        s_v_long_path.push(0);
        let mut s_v_no_lcnt = ADMIN_OP_SET_LOGGING_VERBOSITY.to_le_bytes().to_vec();
        s_v_no_lcnt.extend_from_slice(&1u32.to_le_bytes());
        s_v_no_lcnt.extend_from_slice(&2u32.to_le_bytes());
        s_v_no_lcnt.extend_from_slice(b"*\0\0\0");
        let mut s_v_over_lvl = s_v_no_lcnt.clone();
        s_v_over_lvl.extend_from_slice(&(MAX_FACILITY_LEVEL_UPDATES as u32 + 1).to_le_bytes());
        let mut s_v_no_sev = s_v_no_lcnt.clone();
        s_v_no_sev.extend_from_slice(&1u32.to_le_bytes());
        let mut s_v_no_fac = s_v_no_sev.clone();
        s_v_no_fac.extend_from_slice(&0i32.to_le_bytes());
        let mut s_v_trail = s_v_no_fac.clone();
        s_v_trail.push(1);
        s_v_trail.extend_from_slice(&[0u8; 8]);
        let mut r_s_over = ADMIN_OP_REQUEST_RESOURCE_SNAPSHOT.to_le_bytes().to_vec();
        r_s_over.extend_from_slice(&(MAX_RESOURCES as u32 + 1).to_le_bytes());
        let mut r_s_no_pat = ADMIN_OP_REQUEST_RESOURCE_SNAPSHOT.to_le_bytes().to_vec();
        r_s_no_pat.extend_from_slice(&1u32.to_le_bytes());
        let mut r_s_long_pat = r_s_no_pat.clone();
        r_s_long_pat.extend_from_slice(&(MAX_LOG_STR_LEN as u32 + 2).to_le_bytes());
        r_s_long_pat.extend_from_slice(&vec![b'q'; MAX_LOG_STR_LEN + 1]);
        r_s_long_pat.push(0);
        let mut r_s_trail = ADMIN_OP_REQUEST_RESOURCE_SNAPSHOT.to_le_bytes().to_vec();
        r_s_trail.extend_from_slice(&0u32.to_le_bytes());
        r_s_trail.extend_from_slice(&[1, 2, 3, 4]);

        let admin_bad_dp_bus = InProcessBus::new();
        let admin_bad_dom = DomainId::new(14).unwrap();
        let mut a2_dp = DomainParticipantFactory::create_inprocess_participant(
            admin_bad_dom,
            &admin_bad_dp_bus,
            7920,
        );
        let mut o2_dp = DomainParticipantFactory::create_inprocess_participant(
            admin_bad_dom,
            &admin_bad_dp_bus,
            7921,
        );
        let mut agent2 = MonitoringAgent::attach(&mut a2_dp, &pub_a, &sub_a, [0xbb; 16]).unwrap();
        let collector2 = MonitoringCollector::attach(&mut o2_dp, &sub_o).unwrap();
        let mut admin2 = MonitoringAdminClient::attach(&mut o2_dp, &pub_o, &sub_o).unwrap();
        a2_dp.discover_participant(&mut o2_dp);

        for bad_call in [
            vec![],
            ADMIN_OP_SET_LOGGING_VERBOSITY.to_le_bytes().to_vec(),
            s_v_over_sel,
            s_v_no_path,
            s_v_long_path,
            s_v_no_lcnt,
            s_v_over_lvl,
            s_v_no_sev,
            s_v_no_fac,
            s_v_trail,
            ADMIN_OP_REQUEST_RESOURCE_SNAPSHOT.to_le_bytes().to_vec(),
            r_s_over,
            r_s_no_pat,
            r_s_long_pat,
            r_s_trail,
        ] {
            let _ = admin2
                .requester
                .send_request_with(
                    &mut o2_dp,
                    "monitoring/admin",
                    bad_call.len() + 4,
                    |w| {
                        w.align(4)?;
                        w.write_bytes(&bad_call)
                    },
                    t0,
                )
                .unwrap();
        }
        while o2_dp.drive(t0).unwrap() > 0 {}
        while a2_dp.drive(t0).unwrap() > 0 {}
        assert_eq!(agent2.poll_admin_requests(&mut a2_dp, 32, t0).unwrap(), 15);
        while a2_dp.drive(t0).unwrap() > 0 {}
        while o2_dp.drive(t0).unwrap() > 0 {}
        let all_err = admin2.poll_admin_replies(&mut o2_dp, 32).unwrap();
        assert_eq!(all_err.len(), 15);

        assert_eq!(
            agent2.poll_admin_requests(&mut a2_dp, 1, Time::INVALID),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            admin2.set_logging_verbosity(
                &mut o2_dp,
                &[LoggingVerbosityLevelSelector {
                    application_path_selector: "bad\0path".into(),
                    logging_facility_level: vec![],
                }],
                t0,
            ),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            admin2.request_resource_snapshot(&mut o2_dp, &vec!["*"; MAX_RESOURCES + 1], t0),
            Err(ReturnCode::OutOfResources)
        );

        // Collector poison-pill resilience on take_logs (with snapshot + invalid) & take_resource_snapshots
        let kh = dds_primitives::InstanceHandle([0x99; 16]);
        let a2_log_guid = dds_primitives::Guid::new(a2_dp.guid_prefix, agent2.log_writer_eid);
        let col2_log_dr = o2_dp.readers.get_mut(&collector2.log_reader_eid).unwrap();
        col2_log_dr
            .cache
            .register_instance(kh, a2_log_guid, 0)
            .unwrap();
        col2_log_dr
            .cache
            .dispose_instance(kh, a2_log_guid, t0)
            .unwrap();
        let _ = col2_log_dr.cache.insert_sample(
            kh,
            vec![0xff, 0xff],
            t0,
            t0,
            a2_log_guid,
            0,
            dds_primitives::SequenceNumber::from_i64(800),
        );
        let ok_log = Logging {
            info: LoggingEventInfo::default(),
            update: Some(vec![LoggingMessage {
                msgid: "RECOVER".into(),
                ..Default::default()
            }]),
            snapshot: Some(vec![LoggingMessage {
                msgid: "SNAP".into(),
                ..Default::default()
            }]),
        }
        .encode_framed(true)
        .unwrap();
        let _ = col2_log_dr.cache.insert_sample(
            kh,
            ok_log,
            t0,
            t0,
            a2_log_guid,
            0,
            dds_primitives::SequenceNumber::from_i64(801),
        );
        let recovered = collector2.take_logs(&mut o2_dp, 10).unwrap();
        assert_eq!(recovered.len(), 2);

        let a2_ev_guid = dds_primitives::Guid::new(a2_dp.guid_prefix, agent2.event_writer_eid);
        let col2_ev_dr = o2_dp.readers.get_mut(&collector2.event_reader_eid).unwrap();
        col2_ev_dr
            .cache
            .register_instance(kh, a2_ev_guid, 0)
            .unwrap();
        col2_ev_dr
            .cache
            .dispose_instance(kh, a2_ev_guid, t0)
            .unwrap();
        let mut ev_over_cnt = vec![0u8; 40];
        ev_over_cnt[0..2].copy_from_slice(&EncapsulationKind::CdrLe.to_be_bytes());
        ev_over_cnt[32..36].copy_from_slice(&(MAX_RESOURCES as u32 + 1).to_le_bytes());
        let mut ev_bad_res = vec![0u8; 44];
        ev_bad_res[0..2].copy_from_slice(&EncapsulationKind::CdrLe.to_be_bytes());
        ev_bad_res[32..36].copy_from_slice(&1u32.to_le_bytes());
        for (idx, bad_ev) in [
            vec![0xff, 0xff],
            vec![0x00, 0x01, 0x00, 0x00],
            vec![
                0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
            ev_over_cnt,
            ev_bad_res,
        ]
        .into_iter()
        .enumerate()
        {
            let _ = col2_ev_dr.cache.insert_sample(
                kh,
                bad_ev,
                t0,
                t0,
                a2_ev_guid,
                0,
                dds_primitives::SequenceNumber::from_i64(900 + idx as i64),
            );
        }
        assert!(
            collector2
                .take_resource_snapshots(&mut o2_dp, 16)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            collector2.take_logs(&mut a2_dp, 4).err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            collector2.take_resource_snapshots(&mut a2_dp, 4).err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            agent2
                .emit_log(
                    &mut a2_dp,
                    SYSLOG_FACILITY_MIDDLEWARE,
                    LoggingLevel::Emergency,
                    &"x".repeat(MAX_LOG_STR_LEN + 1),
                    "msg",
                    t0,
                )
                .err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            agent2
                .emit_log(
                    &mut a2_dp,
                    SYSLOG_FACILITY_MIDDLEWARE,
                    LoggingLevel::Emergency,
                    "M\0D",
                    "msg",
                    t0,
                )
                .err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            agent2
                .emit_log(
                    &mut a2_dp,
                    SYSLOG_FACILITY_MIDDLEWARE,
                    LoggingLevel::Emergency,
                    "ID",
                    "bad\0msg",
                    t0,
                )
                .err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            agent2
                .emit_log(
                    &mut o2_dp,
                    SYSLOG_FACILITY_MIDDLEWARE,
                    LoggingLevel::Emergency,
                    "ID",
                    "okmsg",
                    t0,
                )
                .err(),
            Some(ReturnCode::BadParameter)
        );
        agent2
            .publish_resource_snapshot(&mut a2_dp, &[], t0)
            .unwrap();
        agent2
            .publish_resource_snapshot(&mut a2_dp, &["NO_MATCH*".into()], t0)
            .unwrap();
        assert_eq!(
            agent2.publish_resource_snapshot(&mut o2_dp, &[], t0).err(),
            Some(ReturnCode::BadParameter)
        );
        let mut empty_sub = Subscriber::default();
        empty_sub.partitions.push("x".into());
        assert!(MonitoringCollector::attach(&mut o2_dp, &empty_sub).is_ok());
        assert_eq!(
            agent2
                .poll_admin_requests(&mut a2_dp, 4, Time::INVALID)
                .err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            agent2.poll_admin_requests(&mut o2_dp, 4, t0).err(),
            Some(ReturnCode::BadParameter)
        );
        let a2_adm_dr = a2_dp
            .readers
            .get_mut(&agent2.admin_replier.reader_eid)
            .unwrap();
        a2_adm_dr
            .cache
            .register_instance(kh, a2_log_guid, 0)
            .unwrap();
        a2_adm_dr
            .cache
            .dispose_instance(kh, a2_log_guid, t0)
            .unwrap();
        let _ = a2_adm_dr.cache.insert_sample(
            kh,
            vec![0xff],
            t0,
            t0,
            a2_log_guid,
            0,
            dds_primitives::SequenceNumber::from_i64(950),
        );
        let _ = a2_adm_dr.cache.insert_sample(
            kh,
            vec![0x00, 0x01, 0x00, 0x00, 0x00],
            t0,
            t0,
            a2_log_guid,
            0,
            dds_primitives::SequenceNumber::from_i64(951),
        );
        assert_eq!(agent2.poll_admin_requests(&mut a2_dp, 8, t0).unwrap(), 0);
    }
}
