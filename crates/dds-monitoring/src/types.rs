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

//! Normative OMG DDS-Monitoring 1.0 Beta2 resource, logging, and command error types.

#![forbid(unsafe_code)]

use dds_primitives::{DdsResult, EncapsulationKind, ReturnCode, SliceReader, SliceWriter, Time};

pub const OBSERVABLE_ELEMENT_NAME_LENGTH_MAX: usize = 255;
pub const RESOURCE_NAME_LENGTH_MAX: usize = 255;
pub const RESOURCE_CLASSNAME_LENGTH_MAX: usize = 63;
pub const RESOURCE_NAMESPACE_LENGTH_MAX: usize = 63;
pub const MAX_MONITORING_SEQ: usize = 64;
pub const MAX_LOG_STR_LEN: usize = 256;
pub const MAX_LOG_MSG_LEN: usize = 4096;

pub const SYSLOG_FACILITY_USER: u8 = 1;
pub const SYSLOG_FACILITY_SECURITY_EVENT: u8 = 10;
pub const SYSLOG_FACILITY_SERVICE: u8 = 22;
pub const SYSLOG_FACILITY_MIDDLEWARE: u8 = 23;

pub const DDS_MONITORING_EVENT_TOPIC: &str = "DDSMonitoringEvent";
pub const DDS_MONITORING_LOGGING_TOPIC: &str = "DDSMonitoringLoggingTopic";
pub const DDS_MONITORING_ADMIN_REQUEST_TOPIC: &str = "DDSMonitoringAdministrationRequest";
pub const DDS_MONITORING_ADMIN_REPLY_TOPIC: &str = "DDSMonitoringAdministrationReply";

pub type ResourceGuid = [u8; 16];
pub type UserGuid = [u8; 16];

/// Normative `monitoring::Time_t` (`DDS15-13`, `SPEC-010`: `int64 sec`, `uint32 nanosec`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct MonitoringTime {
    pub sec: i64,
    pub nanosec: u32,
}

impl MonitoringTime {
    /// Fixed CDR byte length (`8 + 4 = 12`) assuming an 8-byte aligned cursor.
    pub const WIRE_LEN: usize = 12;

    pub const fn new(sec: i64, nanosec: u32) -> DdsResult<Self> {
        if nanosec >= 1_000_000_000 {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self { sec, nanosec })
    }

    pub const fn from_dds_time(t: Time) -> DdsResult<Self> {
        if !t.is_valid() {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            sec: t.sec as i64,
            nanosec: t.nanosec,
        })
    }

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        if self.nanosec >= 1_000_000_000 {
            return Err(ReturnCode::BadParameter);
        }
        w.write_i64(self.sec)?;
        w.write_u32(self.nanosec)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let sec = r.read_i64()?;
        let nanosec = r.read_u32()?;
        Self::new(sec, nanosec)
    }
}

/// Normative `monitoring::LoggingLevel` (`0..=7`, matching RFC 5424 syslog severities).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
#[repr(i32)]
pub enum LoggingLevel {
    Emergency = 0,
    Alert = 1,
    Critical = 2,
    Error = 3,
    Warning = 4,
    Notice = 5,
    #[default]
    Informational = 6,
    Debug = 7,
}

impl LoggingLevel {
    #[must_use]
    pub const fn to_i32(self) -> i32 {
        self as i32
    }

    pub const fn from_i32(raw: i32) -> DdsResult<Self> {
        match raw {
            0 => Ok(Self::Emergency),
            1 => Ok(Self::Alert),
            2 => Ok(Self::Critical),
            3 => Ok(Self::Error),
            4 => Ok(Self::Warning),
            5 => Ok(Self::Notice),
            6 => Ok(Self::Informational),
            7 => Ok(Self::Debug),
            _ => Err(ReturnCode::BadParameter),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EventInfo {
    pub root_resource_guid: ResourceGuid,
    pub epoch_resource: u64,
    pub epoch_observable_unit: u64,
    pub is_snapshot: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResourceMutableState {
    pub used_resources: Vec<ResourceGuid>,
    pub active_observable_element_ids: Vec<u32>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResourceImmutableState {
    pub class_id: u32,
    pub name: String,
    pub owner_resource: ResourceGuid,
    pub user_guid: UserGuid,
}

/// Compatibility alias preserving OMG IDL typo `monitoring::ResourceInmutableState` (`SPEC-001`).
pub type ResourceInmutableState = ResourceImmutableState;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Resource {
    pub guid: ResourceGuid,
    pub mutable_state: ResourceMutableState,
    pub immutable_state: ResourceImmutableState,
}

impl Resource {
    /// Maximum CDR payload size (plus up to 3 alignment bytes when nested sequentially) per `Resource`.
    pub const MAX_WIRE_LEN: usize = 16
        + 4
        + MAX_MONITORING_SEQ * 16
        + 4
        + MAX_MONITORING_SEQ * 4
        + 4
        + 4
        + RESOURCE_NAME_LENGTH_MAX
        + 1
        + 16
        + 16;

    pub fn validate(&self) -> DdsResult<()> {
        if self.immutable_state.name.len() > RESOURCE_NAME_LENGTH_MAX
            || self.immutable_state.name.contains('\0')
            || self.mutable_state.used_resources.len() > MAX_MONITORING_SEQ
            || self.mutable_state.active_observable_element_ids.len() > MAX_MONITORING_SEQ
        {
            return Err(ReturnCode::BadParameter);
        }
        Ok(())
    }

    /// Upper-bound CDR encoded byte length for `self` (including worst-case 3-byte alignment padding).
    pub fn encoded_len(&self) -> DdsResult<usize> {
        self.validate()?;
        let used = self
            .mutable_state
            .used_resources
            .len()
            .checked_mul(16)
            .ok_or(ReturnCode::OutOfResources)?;
        let obs = self
            .mutable_state
            .active_observable_element_ids
            .len()
            .checked_mul(4)
            .ok_or(ReturnCode::OutOfResources)?;
        32usize
            .checked_add(used)
            .and_then(|n| n.checked_add(obs))
            .and_then(|n| n.checked_add(self.immutable_state.name.len()))
            .and_then(|n| n.checked_add(36))
            .ok_or(ReturnCode::OutOfResources)
    }

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        self.validate()?;
        w.write_bytes(&self.guid)?;
        w.write_u32(self.mutable_state.used_resources.len() as u32)?;
        for g in &self.mutable_state.used_resources {
            w.write_bytes(g)?;
        }
        w.write_u32(self.mutable_state.active_observable_element_ids.len() as u32)?;
        for &id in &self.mutable_state.active_observable_element_ids {
            w.write_u32(id)?;
        }
        w.write_u32(self.immutable_state.class_id)?;
        w.write_str(&self.immutable_state.name)?;
        w.write_bytes(&self.immutable_state.owner_resource)?;
        w.write_bytes(&self.immutable_state.user_guid)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let guid = r.read_array::<16>()?;
        let used_len = r.read_u32()? as usize;
        if used_len > MAX_MONITORING_SEQ {
            return Err(ReturnCode::OutOfResources);
        }
        let mut used_resources = Vec::with_capacity(used_len);
        for _ in 0..used_len {
            used_resources.push(r.read_array::<16>()?);
        }
        let obs_len = r.read_u32()? as usize;
        if obs_len > MAX_MONITORING_SEQ {
            return Err(ReturnCode::OutOfResources);
        }
        let mut active_observable_element_ids = Vec::with_capacity(obs_len);
        for _ in 0..obs_len {
            active_observable_element_ids.push(r.read_u32()?);
        }
        let class_id = r.read_u32()?;
        let raw_name = r.read_str()?;
        if raw_name.len() > RESOURCE_NAME_LENGTH_MAX {
            return Err(ReturnCode::BadParameter);
        }
        let name = raw_name.to_owned();
        let owner_resource = r.read_array::<16>()?;
        let user_guid = r.read_array::<16>()?;
        Ok(Self {
            guid,
            mutable_state: ResourceMutableState {
                used_resources,
                active_observable_element_ids,
            },
            immutable_state: ResourceImmutableState {
                class_id,
                name,
                owner_resource,
                user_guid,
            },
        })
    }
}

/// Normative `monitoring::LoggingFacilityLevel` (`monitoring_logging.idl`: `verbosity` FIRST, `facility` SECOND).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct LoggingFacilityLevel {
    pub verbosity: LoggingLevel,
    pub facility: u8,
}

/// Normative `monitoring::LoggingVerbosityLevelSelector` (`monitoring_administration.idl`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LoggingVerbosityLevelSelector {
    pub application_path_selector: String,
    pub logging_facility_level: Vec<LoggingFacilityLevel>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NameValuePair {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StructuredDataEntry {
    pub entry_key: String,
    pub entry_value: Vec<NameValuePair>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LoggingMessage {
    pub facility: u8,
    pub severity: LoggingLevel,
    pub timestamp: MonitoringTime,
    pub hostname: Option<String>,
    pub hostip: Option<String>,
    pub appname: Option<String>,
    pub procid: Option<String>,
    pub msgid: String,
    pub message: String,
    pub structured_data: Vec<StructuredDataEntry>,
    pub sn: u64,
}

fn validate_bounded_str(s: &str, max_len: usize) -> DdsResult<()> {
    if s.len() > max_len || s.contains('\0') {
        return Err(ReturnCode::BadParameter);
    }
    Ok(())
}

fn write_opt_str(w: &mut SliceWriter<'_>, v: Option<&str>) -> DdsResult<()> {
    match v {
        Some(s) => {
            w.write_bool(true)?;
            w.write_str(s)
        }
        None => w.write_bool(false),
    }
}

fn read_opt_bounded_str(r: &mut SliceReader<'_>, max_len: usize) -> DdsResult<Option<String>> {
    if r.read_bool()? {
        let s = r.read_str()?;
        if s.len() > max_len {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Some(s.to_owned()))
    } else {
        Ok(None)
    }
}

fn read_bounded_str(r: &mut SliceReader<'_>, max_len: usize) -> DdsResult<String> {
    let s = r.read_str()?;
    if s.len() > max_len {
        return Err(ReturnCode::BadParameter);
    }
    Ok(s.to_owned())
}

impl LoggingMessage {
    pub fn validate(&self) -> DdsResult<()> {
        if self.timestamp.nanosec >= 1_000_000_000
            || self.structured_data.len() > MAX_MONITORING_SEQ
        {
            return Err(ReturnCode::BadParameter);
        }
        for opt in [&self.hostname, &self.hostip, &self.appname, &self.procid]
            .into_iter()
            .flatten()
        {
            validate_bounded_str(opt, MAX_LOG_STR_LEN)?;
        }
        validate_bounded_str(&self.msgid, MAX_LOG_STR_LEN)?;
        validate_bounded_str(&self.message, MAX_LOG_MSG_LEN)?;
        for sd in &self.structured_data {
            validate_bounded_str(&sd.entry_key, MAX_LOG_STR_LEN)?;
            if sd.entry_value.len() > MAX_MONITORING_SEQ {
                return Err(ReturnCode::BadParameter);
            }
            for kv in &sd.entry_value {
                validate_bounded_str(&kv.name, MAX_LOG_STR_LEN)?;
                validate_bounded_str(&kv.value, MAX_LOG_STR_LEN)?;
            }
        }
        Ok(())
    }

    pub fn encoded_len(&self) -> DdsResult<usize> {
        self.validate()?;
        let mut total = 96usize;
        for opt in [&self.hostname, &self.hostip, &self.appname, &self.procid]
            .into_iter()
            .flatten()
        {
            total = total
                .checked_add(8)
                .and_then(|n| n.checked_add(opt.len()))
                .ok_or(ReturnCode::OutOfResources)?;
        }
        total = total
            .checked_add(self.msgid.len())
            .and_then(|n| n.checked_add(self.message.len()))
            .and_then(|n| n.checked_add(16))
            .ok_or(ReturnCode::OutOfResources)?;
        for sd in &self.structured_data {
            total = total
                .checked_add(12)
                .and_then(|n| n.checked_add(sd.entry_key.len()))
                .ok_or(ReturnCode::OutOfResources)?;
            for kv in &sd.entry_value {
                total = total
                    .checked_add(16)
                    .and_then(|n| n.checked_add(kv.name.len()))
                    .and_then(|n| n.checked_add(kv.value.len()))
                    .ok_or(ReturnCode::OutOfResources)?;
            }
        }
        total.checked_add(16).ok_or(ReturnCode::OutOfResources)
    }

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        self.validate()?;
        w.write_u8(self.facility)?;
        w.write_i32(self.severity.to_i32())?;
        self.timestamp.encode(w)?;
        write_opt_str(w, self.hostname.as_deref())?;
        write_opt_str(w, self.hostip.as_deref())?;
        write_opt_str(w, self.appname.as_deref())?;
        write_opt_str(w, self.procid.as_deref())?;
        w.write_str(&self.msgid)?;
        w.write_str(&self.message)?;
        w.write_u32(self.structured_data.len() as u32)?;
        for sd in &self.structured_data {
            w.write_str(&sd.entry_key)?;
            w.write_u32(sd.entry_value.len() as u32)?;
            for kv in &sd.entry_value {
                w.write_str(&kv.name)?;
                w.write_str(&kv.value)?;
            }
        }
        w.write_u64(self.sn)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let facility = r.read_u8()?;
        let severity = LoggingLevel::from_i32(r.read_i32()?)?;
        let timestamp = MonitoringTime::decode(r)?;
        let hostname = read_opt_bounded_str(r, MAX_LOG_STR_LEN)?;
        let hostip = read_opt_bounded_str(r, MAX_LOG_STR_LEN)?;
        let appname = read_opt_bounded_str(r, MAX_LOG_STR_LEN)?;
        let procid = read_opt_bounded_str(r, MAX_LOG_STR_LEN)?;
        let msgid = read_bounded_str(r, MAX_LOG_STR_LEN)?;
        let message = read_bounded_str(r, MAX_LOG_MSG_LEN)?;
        let sd_len = r.read_u32()? as usize;
        if sd_len > MAX_MONITORING_SEQ {
            return Err(ReturnCode::OutOfResources);
        }
        let mut structured_data = Vec::with_capacity(sd_len);
        for _ in 0..sd_len {
            let entry_key = read_bounded_str(r, MAX_LOG_STR_LEN)?;
            let kv_len = r.read_u32()? as usize;
            if kv_len > MAX_MONITORING_SEQ {
                return Err(ReturnCode::OutOfResources);
            }
            let mut entry_value = Vec::with_capacity(kv_len);
            for _ in 0..kv_len {
                let name = read_bounded_str(r, MAX_LOG_STR_LEN)?;
                let value = read_bounded_str(r, MAX_LOG_STR_LEN)?;
                entry_value.push(NameValuePair { name, value });
            }
            structured_data.push(StructuredDataEntry {
                entry_key,
                entry_value,
            });
        }
        let sn = r.read_u64()?;
        Ok(Self {
            facility,
            severity,
            timestamp,
            hostname,
            hostip,
            appname,
            procid,
            msgid,
            message,
            structured_data,
            sn,
        })
    }
}

/// Normative `monitoring::LoggingEventInfo` (`monitoring_logging.idl` lines 74–78).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct LoggingEventInfo {
    pub root_resource_guid: ResourceGuid,
    pub epoch: u64,
    pub is_snapshot: bool,
}

impl LoggingEventInfo {
    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        w.write_bytes(&self.root_resource_guid)?;
        w.write_u64(self.epoch)?;
        w.write_bool(self.is_snapshot)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let root_resource_guid = r.read_array::<16>()?;
        let epoch = r.read_u64()?;
        let is_snapshot = r.read_bool()?;
        Ok(Self {
            root_resource_guid,
            epoch,
            is_snapshot,
        })
    }
}

/// Top-level `@topic("DDSMonitoringLoggingTopic") struct Logging` (`monitoring_logging.idl:84-90`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Logging {
    pub info: LoggingEventInfo,
    pub update: Option<Vec<LoggingMessage>>,
    pub snapshot: Option<Vec<LoggingMessage>>,
}

fn encode_log_opt_seq(w: &mut SliceWriter<'_>, seq: Option<&[LoggingMessage]>) -> DdsResult<()> {
    match seq {
        Some(items) => {
            if items.len() > MAX_MONITORING_SEQ {
                return Err(ReturnCode::BadParameter);
            }
            w.write_bool(true)?;
            w.write_u32(items.len() as u32)?;
            for m in items {
                m.encode(w)?;
            }
            Ok(())
        }
        None => w.write_bool(false),
    }
}

fn decode_log_opt_seq(r: &mut SliceReader<'_>) -> DdsResult<Option<Vec<LoggingMessage>>> {
    if !r.read_bool()? {
        return Ok(None);
    }
    let len = r.read_u32()? as usize;
    if len > MAX_MONITORING_SEQ {
        return Err(ReturnCode::OutOfResources);
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(LoggingMessage::decode(r)?);
    }
    Ok(Some(out))
}

impl Logging {
    pub fn encoded_len(&self) -> DdsResult<usize> {
        let mut cap = 48usize;
        for seq in [&self.update, &self.snapshot].into_iter().flatten() {
            if seq.len() > MAX_MONITORING_SEQ {
                return Err(ReturnCode::BadParameter);
            }
            cap = cap.checked_add(16).ok_or(ReturnCode::OutOfResources)?;
            for m in seq {
                cap = cap
                    .checked_add(m.encoded_len()?)
                    .ok_or(ReturnCode::OutOfResources)?;
            }
        }
        Ok(cap)
    }

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        self.info.encode(w)?;
        encode_log_opt_seq(w, self.update.as_deref())?;
        encode_log_opt_seq(w, self.snapshot.as_deref())
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let info = LoggingEventInfo::decode(r)?;
        let update = decode_log_opt_seq(r)?;
        let snapshot = decode_log_opt_seq(r)?;
        Ok(Self {
            info,
            update,
            snapshot,
        })
    }

    /// Encodes with 4-byte RTPS CDR encapsulation header (`CdrLe` or `CdrBe`).
    pub fn encode_framed(&self, le: bool) -> DdsResult<Vec<u8>> {
        let cap = self.encoded_len()?;
        let mut wire = vec![0u8; cap];
        let written = {
            let mut w = SliceWriter::new(&mut wire, le);
            w.write_encapsulation(if le {
                EncapsulationKind::CdrLe
            } else {
                EncapsulationKind::CdrBe
            })?;
            self.encode(&mut w)?;
            w.position()
        };
        wire.truncate(written);
        Ok(wire)
    }

    pub fn decode_framed(payload: &[u8]) -> DdsResult<Self> {
        let mut r = SliceReader::new(payload, true);
        let _ = r.read_encapsulation()?;
        let log = Self::decode(&mut r)?;
        dds_rpc::check_rtps_trailing_pad(&mut r)?;
        Ok(log)
    }
}

/// Normative `monitoring::MonitoringCommandError` (`monitoring_administration.idl:38-41`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MonitoringCommandError {
    pub ret_code: i32,
    pub error_message: String,
}

impl MonitoringCommandError {
    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        validate_bounded_str(&self.error_message, MAX_LOG_STR_LEN)?;
        w.write_i32(self.ret_code)?;
        w.write_str(&self.error_message)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let ret_code = r.read_i32()?;
        let error_message = read_bounded_str(r, MAX_LOG_STR_LEN)?;
        Ok(Self {
            ret_code,
            error_message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitoring_types_codecs_and_spec_aliases() {
        let mt = MonitoringTime::from_dds_time(Time::new(12, 345).unwrap()).unwrap();
        assert_eq!(mt.sec, 12);
        assert_eq!(
            MonitoringTime::from_dds_time(Time::INVALID),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            MonitoringTime::new(0, 1_000_000_000),
            Err(ReturnCode::BadParameter)
        );
        let mut tbuf = [0u8; MonitoringTime::WIRE_LEN];
        mt.encode(&mut SliceWriter::new(&mut tbuf, true)).unwrap();
        assert_eq!(
            MonitoringTime::decode(&mut SliceReader::new(&tbuf, true)).unwrap(),
            mt
        );
        let bad_t = MonitoringTime {
            sec: 0,
            nanosec: 1_500_000_000,
        };
        assert_eq!(
            bad_t.encode(&mut SliceWriter::new(&mut tbuf, true)),
            Err(ReturnCode::BadParameter)
        );

        for raw in 0..=7 {
            assert_eq!(LoggingLevel::from_i32(raw).unwrap().to_i32(), raw);
        }
        assert_eq!(LoggingLevel::from_i32(8), Err(ReturnCode::BadParameter));

        // SPEC-001 alias check & unaligned-name Resource without bogus padding before owner_resource
        let imm: ResourceInmutableState = ResourceImmutableState {
            class_id: 4,
            name: "ab".into(), // len+1 = 3 (not 4-aligned!)
            owner_resource: [1; 16],
            user_guid: [2; 16],
        };
        let res = Resource {
            guid: [3; 16],
            mutable_state: ResourceMutableState {
                used_resources: vec![[4; 16]],
                active_observable_element_ids: vec![7, 8],
            },
            immutable_state: imm,
        };
        for le in [true, false] {
            let mut rbuf = vec![0u8; res.encoded_len().unwrap()];
            let pos = {
                let mut w = SliceWriter::new(&mut rbuf, le);
                res.encode(&mut w).unwrap();
                w.position()
            };
            assert!(pos <= res.encoded_len().unwrap());
            let mut rr = SliceReader::new(&rbuf[..pos], le);
            assert_eq!(Resource::decode(&mut rr).unwrap(), res);
            assert_eq!(rr.remaining(), 0);
        }

        let bad_res = Resource {
            immutable_state: ResourceImmutableState {
                name: "x".repeat(RESOURCE_NAME_LENGTH_MAX + 1),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(bad_res.validate(), Err(ReturnCode::BadParameter));
        let bad_res_nul = Resource {
            immutable_state: ResourceImmutableState {
                name: "bad\0res".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(bad_res_nul.validate(), Err(ReturnCode::BadParameter));
        let over_used = Resource {
            mutable_state: ResourceMutableState {
                used_resources: vec![[0; 16]; MAX_MONITORING_SEQ + 1],
                active_observable_element_ids: vec![],
            },
            ..Default::default()
        };
        assert_eq!(over_used.validate(), Err(ReturnCode::BadParameter));
        let over_obs = Resource {
            mutable_state: ResourceMutableState {
                used_resources: vec![],
                active_observable_element_ids: vec![0; MAX_MONITORING_SEQ + 1],
            },
            ..Default::default()
        };
        assert_eq!(over_obs.validate(), Err(ReturnCode::BadParameter));

        let lm = LoggingMessage {
            facility: SYSLOG_FACILITY_SECURITY_EVENT,
            severity: LoggingLevel::Warning,
            timestamp: mt,
            hostname: Some("host-1".into()),
            hostip: None,
            appname: Some("node".into()),
            procid: Some("42".into()),
            msgid: "AUTH01".into(),
            message: "token verified".into(),
            structured_data: vec![StructuredDataEntry {
                entry_key: "meta".into(),
                entry_value: vec![NameValuePair {
                    name: "k".into(),
                    value: "v".into(),
                }],
            }],
            sn: 99,
        };
        let env = Logging {
            info: LoggingEventInfo {
                root_resource_guid: [7; 16],
                epoch: 55,
                is_snapshot: false,
            },
            update: Some(vec![lm.clone()]),
            snapshot: None,
        };
        for le in [true, false] {
            let wire = env.encode_framed(le).unwrap();
            assert_eq!(Logging::decode_framed(&wire).unwrap(), env);
        }
        assert_eq!(
            Logging::decode_framed(&[0xff, 0xff, 0, 0]),
            Err(ReturnCode::BadParameter)
        );
        // Oversized LoggingMessage strings & bool > 1 rejected
        let too_long_lm = LoggingMessage {
            msgid: "x".repeat(MAX_LOG_STR_LEN + 1),
            ..Default::default()
        };
        assert_eq!(too_long_lm.validate(), Err(ReturnCode::BadParameter));
        let bad_bool_opt = [
            0u8, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ];
        assert_eq!(
            LoggingMessage::decode(&mut SliceReader::new(&bad_bool_opt, true)),
            Err(ReturnCode::BadParameter)
        );

        let cmd_err = MonitoringCommandError {
            ret_code: 42,
            error_message: "bad selector".into(),
        };
        let mut ebuf = [0u8; 64];
        let elen = {
            let mut w = SliceWriter::new(&mut ebuf, true);
            cmd_err.encode(&mut w).unwrap();
            w.position()
        };
        assert_eq!(
            MonitoringCommandError::decode(&mut SliceReader::new(&ebuf[..elen], true)).unwrap(),
            cmd_err
        );

        // Over-limit Resource decode sequences
        let mut bad_used_res = vec![0u8; 20];
        bad_used_res[16..20].copy_from_slice(&(MAX_MONITORING_SEQ as u32 + 1).to_le_bytes());
        assert_eq!(
            Resource::decode(&mut SliceReader::new(&bad_used_res, true)),
            Err(ReturnCode::OutOfResources)
        );
        let mut bad_obs_res = vec![0u8; 24];
        bad_obs_res[20..24].copy_from_slice(&(MAX_MONITORING_SEQ as u32 + 1).to_le_bytes());
        assert_eq!(
            Resource::decode(&mut SliceReader::new(&bad_obs_res, true)),
            Err(ReturnCode::OutOfResources)
        );
        let mut bad_name_res = Vec::new();
        bad_name_res.extend_from_slice(&[0u8; 28]);
        bad_name_res.extend_from_slice(&((RESOURCE_NAME_LENGTH_MAX as u32) + 2).to_le_bytes());
        bad_name_res.extend_from_slice(&vec![b'a'; RESOURCE_NAME_LENGTH_MAX + 1]);
        bad_name_res.push(0);
        assert_eq!(
            Resource::decode(&mut SliceReader::new(&bad_name_res, true)),
            Err(ReturnCode::BadParameter)
        );

        let over_sd = Logging {
            info: LoggingEventInfo::default(),
            update: Some(vec![LoggingMessage::default(); MAX_MONITORING_SEQ + 1]),
            snapshot: Some(vec![LoggingMessage::default()]),
        };
        assert_eq!(over_sd.encode_framed(true), Err(ReturnCode::BadParameter));
        let ok_snap = Logging {
            info: LoggingEventInfo::default(),
            update: None,
            snapshot: Some(vec![lm.clone()]),
        };
        assert_eq!(
            Logging::decode_framed(&ok_snap.encode_framed(true).unwrap()).unwrap(),
            ok_snap
        );
        let over_kv_lm = LoggingMessage {
            structured_data: vec![StructuredDataEntry {
                entry_key: "k".into(),
                entry_value: vec![NameValuePair::default(); MAX_MONITORING_SEQ + 1],
            }],
            ..Default::default()
        };
        assert_eq!(over_kv_lm.validate(), Err(ReturnCode::BadParameter));
        assert_eq!(
            LoggingMessage {
                structured_data: vec![StructuredDataEntry::default(); MAX_MONITORING_SEQ + 1],
                ..Default::default()
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            LoggingMessage {
                hostname: Some("z".repeat(MAX_LOG_STR_LEN + 1)),
                ..Default::default()
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );
        // Oversized optional string in wire triggers MAX_LOG_STR_LEN error in decode
        let mut wire_opt_long = [0u8; 32];
        wire_opt_long[4..8].copy_from_slice(&6i32.to_le_bytes()); // Debug->Informational
        wire_opt_long[20] = 1; // hostname present = true
        let mut full_opt_long = wire_opt_long[..21].to_vec();
        full_opt_long.extend_from_slice(&[0u8; 3]); // align for write_str u32 len
        full_opt_long.extend_from_slice(&((MAX_LOG_STR_LEN as u32) + 2).to_le_bytes());
        full_opt_long.extend_from_slice(&vec![b'a'; MAX_LOG_STR_LEN + 1]);
        full_opt_long.push(0);
        assert_eq!(
            LoggingMessage::decode(&mut SliceReader::new(&full_opt_long, true)),
            Err(ReturnCode::BadParameter)
        );
        // DecodeLogging > MAX_MONITORING_SEQ sequences
        let mut bad_log_seq = Vec::new();
        bad_log_seq.extend_from_slice(&EncapsulationKind::CdrLe.to_be_bytes());
        bad_log_seq.extend_from_slice(&[0, 0]);
        LoggingEventInfo::default()
            .encode(&mut SliceWriter::new(&mut [0u8; 32], true))
            .unwrap();
        let mut ev_w = vec![0u8; 40];
        let ep = {
            let mut w = SliceWriter::new(&mut ev_w, true);
            w.write_encapsulation(EncapsulationKind::CdrLe).unwrap();
            LoggingEventInfo::default().encode(&mut w).unwrap();
            w.write_bool(true).unwrap();
            w.write_u32(MAX_MONITORING_SEQ as u32 + 1).unwrap();
            w.position()
        };
        assert_eq!(
            Logging::decode_framed(&ev_w[..ep]),
            Err(ReturnCode::OutOfResources)
        );
    }
}
