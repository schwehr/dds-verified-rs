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

//! OMG DDS-RPC 1.0 `robot.idl` (`RobotControl`) Basic mapping service and client.

#![forbid(unsafe_code)]

use crate::protocol::{RpcReplier, RpcRequester, RpcTopics};
use crate::types::{RemoteExceptionCode, RequestHeader, SampleIdentity, check_rtps_trailing_pad};
use dds_core::{DomainParticipant, Publisher, Subscriber};
use dds_primitives::{DdsResult, ReturnCode, SliceReader, SliceWriter, Time};

pub const ROBOT_CONTROL_COMMAND_HASH: i32 = 1;
pub const ROBOT_CONTROL_SET_SPEED_HASH: i32 = 2;
pub const ROBOT_CONTROL_GET_SPEED_HASH: i32 = 3;
pub const ROBOT_CONTROL_GET_STATUS_HASH: i32 = 4;
pub const TOO_FAST_EX_HASH: i32 = 0xAFED;

/// Defensive upper bound on `robot::Status.msg` UTF-8 byte length.
pub const MAX_STATUS_MSG_LEN: usize = 1024;

/// `robot::Command` enum (`robot.idl` line 6).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum Command {
    StartCommand = 0,
    StopCommand = 1,
}

impl Command {
    pub const fn from_i32(raw: i32) -> DdsResult<Self> {
        match raw {
            0 => Ok(Self::StartCommand),
            1 => Ok(Self::StopCommand),
            _ => Err(ReturnCode::BadParameter),
        }
    }
}

/// `robot::Status` struct (`robot.idl` lines 8–11).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Status {
    pub msg: String,
}

/// OMG DDS-RPC 1.0 `default:` branch exception value carrying an arbitrary exception hash.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct UnknownException {
    pub disc: i32,
    pub dummy: u8,
}

impl UnknownException {
    pub const fn new(disc: i32, dummy: u8) -> DdsResult<Self> {
        if disc == RemoteExceptionCode::Ok.to_i32() {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self { disc, dummy })
    }
}

/// Discriminated `RobotControl_Call` union (`robot.idl` lines 66–81).
#[derive(Clone, Debug, PartialEq)]
pub enum RobotCall {
    Command(Command),
    SetSpeed(f32),
    GetSpeed,
    GetStatus,
    Unknown(i32),
}

impl RobotCall {
    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        match *self {
            Self::Command(cmd) => {
                w.write_i32(ROBOT_CONTROL_COMMAND_HASH)?;
                w.write_i32(cmd as i32)
            }
            Self::SetSpeed(speed) => {
                if !speed.is_finite() {
                    return Err(ReturnCode::BadParameter);
                }
                w.write_i32(ROBOT_CONTROL_SET_SPEED_HASH)?;
                w.write_f32(speed)
            }
            Self::GetSpeed => {
                w.write_i32(ROBOT_CONTROL_GET_SPEED_HASH)?;
                w.write_u8(0)
            }
            Self::GetStatus => {
                w.write_i32(ROBOT_CONTROL_GET_STATUS_HASH)?;
                w.write_u8(0)
            }
            Self::Unknown(op) => {
                if matches!(
                    op,
                    ROBOT_CONTROL_COMMAND_HASH
                        | ROBOT_CONTROL_SET_SPEED_HASH
                        | ROBOT_CONTROL_GET_SPEED_HASH
                        | ROBOT_CONTROL_GET_STATUS_HASH
                ) {
                    return Err(ReturnCode::BadParameter);
                }
                w.write_i32(op)?;
                w.write_u8(0)
            }
        }
    }

    pub fn encode_to_vec(&self, le: bool) -> DdsResult<Vec<u8>> {
        let mut buf = [0u8; 16];
        let written = {
            let mut w = SliceWriter::new(&mut buf, le);
            self.encode(&mut w)?;
            w.position()
        };
        Ok(buf[..written].to_vec())
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let disc = r.read_i32()?;
        match disc {
            ROBOT_CONTROL_COMMAND_HASH => Ok(Self::Command(Command::from_i32(r.read_i32()?)?)),
            ROBOT_CONTROL_SET_SPEED_HASH => {
                let v = r.read_f32()?;
                if !v.is_finite() {
                    return Err(ReturnCode::BadParameter);
                }
                Ok(Self::SetSpeed(v))
            }
            ROBOT_CONTROL_GET_SPEED_HASH => {
                let _dummy = r.read_u8()?;
                Ok(Self::GetSpeed)
            }
            ROBOT_CONTROL_GET_STATUS_HASH => {
                let _dummy = r.read_u8()?;
                Ok(Self::GetStatus)
            }
            other => {
                let _dummy = r.read_u8()?;
                Ok(Self::Unknown(other))
            }
        }
    }
}

/// Result union for `RobotControl::setSpeed` (`OK` vs `TooFast` vs `default: UnknownException`).
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum RobotSetSpeedResult {
    Ok(f32),
    TooFast,
    UnknownException { disc: i32, dummy: u8 },
}

/// Discriminated `RobotControl_Return` union (`robot.idl` lines 163–180).
#[derive(Clone, Debug, PartialEq)]
pub enum RobotReturn {
    Command(Result<(), UnknownException>),
    SetSpeed(RobotSetSpeedResult),
    GetSpeed(Result<f32, UnknownException>),
    GetStatus(Result<Status, UnknownException>),
    UnknownOp { disc: i32, dummy: u8 },
}

fn decode_unknown_ex(disc: i32, r: &mut SliceReader<'_>) -> DdsResult<UnknownException> {
    UnknownException::new(disc, r.read_u8()?)
}

impl RobotReturn {
    pub const MAX_WIRE_LEN: usize = 12 + 4 + MAX_STATUS_MSG_LEN + 1;

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        match self {
            Self::Command(res) => {
                w.write_i32(ROBOT_CONTROL_COMMAND_HASH)?;
                match *res {
                    Ok(()) => {
                        w.write_i32(RemoteExceptionCode::Ok.to_i32())?;
                        w.write_u8(0)
                    }
                    Err(ex) => {
                        if ex.disc == RemoteExceptionCode::Ok.to_i32() {
                            return Err(ReturnCode::BadParameter);
                        }
                        w.write_i32(ex.disc)?;
                        w.write_u8(ex.dummy)
                    }
                }
            }
            Self::SetSpeed(res) => {
                w.write_i32(ROBOT_CONTROL_SET_SPEED_HASH)?;
                match *res {
                    RobotSetSpeedResult::Ok(v) => {
                        if !v.is_finite() {
                            return Err(ReturnCode::BadParameter);
                        }
                        w.write_i32(RemoteExceptionCode::Ok.to_i32())?;
                        w.write_f32(v)
                    }
                    RobotSetSpeedResult::TooFast => {
                        w.write_i32(TOO_FAST_EX_HASH)?;
                        w.write_u8(0)
                    }
                    RobotSetSpeedResult::UnknownException { disc, dummy } => {
                        if disc == RemoteExceptionCode::Ok.to_i32() || disc == TOO_FAST_EX_HASH {
                            return Err(ReturnCode::BadParameter);
                        }
                        w.write_i32(disc)?;
                        w.write_u8(dummy)
                    }
                }
            }
            Self::GetSpeed(res) => {
                w.write_i32(ROBOT_CONTROL_GET_SPEED_HASH)?;
                match *res {
                    Ok(v) => {
                        if !v.is_finite() {
                            return Err(ReturnCode::BadParameter);
                        }
                        w.write_i32(RemoteExceptionCode::Ok.to_i32())?;
                        w.write_f32(v)
                    }
                    Err(ex) => {
                        if ex.disc == RemoteExceptionCode::Ok.to_i32() {
                            return Err(ReturnCode::BadParameter);
                        }
                        w.write_i32(ex.disc)?;
                        w.write_u8(ex.dummy)
                    }
                }
            }
            Self::GetStatus(res) => {
                w.write_i32(ROBOT_CONTROL_GET_STATUS_HASH)?;
                match res {
                    Ok(st) => {
                        if st.msg.len() > MAX_STATUS_MSG_LEN {
                            return Err(ReturnCode::BadParameter);
                        }
                        w.write_i32(RemoteExceptionCode::Ok.to_i32())?;
                        w.write_str(&st.msg)
                    }
                    Err(ex) => {
                        if ex.disc == RemoteExceptionCode::Ok.to_i32() {
                            return Err(ReturnCode::BadParameter);
                        }
                        w.write_i32(ex.disc)?;
                        w.write_u8(ex.dummy)
                    }
                }
            }
            Self::UnknownOp { disc, dummy } => {
                if matches!(
                    *disc,
                    ROBOT_CONTROL_COMMAND_HASH
                        | ROBOT_CONTROL_SET_SPEED_HASH
                        | ROBOT_CONTROL_GET_SPEED_HASH
                        | ROBOT_CONTROL_GET_STATUS_HASH
                ) {
                    return Err(ReturnCode::BadParameter);
                }
                w.write_i32(*disc)?;
                w.write_u8(*dummy)
            }
        }
    }

    pub fn encode_to_vec(&self, le: bool) -> DdsResult<Vec<u8>> {
        let cap = match self {
            Self::GetStatus(Ok(st)) => {
                if st.msg.len() > MAX_STATUS_MSG_LEN {
                    return Err(ReturnCode::BadParameter);
                }
                16usize
                    .checked_add(st.msg.len())
                    .and_then(|n| n.checked_add(1))
                    .ok_or(ReturnCode::OutOfResources)?
            }
            _ => 16,
        };
        let mut buf = vec![0u8; cap];
        let written = {
            let mut w = SliceWriter::new(&mut buf, le);
            self.encode(&mut w)?;
            w.position()
        };
        buf.truncate(written);
        Ok(buf)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let op = r.read_i32()?;
        match op {
            ROBOT_CONTROL_COMMAND_HASH => {
                let disc = r.read_i32()?;
                if disc == RemoteExceptionCode::Ok.to_i32() {
                    let _ = r.read_u8()?;
                    Ok(Self::Command(Ok(())))
                } else {
                    Ok(Self::Command(Err(decode_unknown_ex(disc, r)?)))
                }
            }
            ROBOT_CONTROL_SET_SPEED_HASH => {
                let disc = r.read_i32()?;
                if disc == RemoteExceptionCode::Ok.to_i32() {
                    let v = r.read_f32()?;
                    if !v.is_finite() {
                        return Err(ReturnCode::BadParameter);
                    }
                    Ok(Self::SetSpeed(RobotSetSpeedResult::Ok(v)))
                } else if disc == TOO_FAST_EX_HASH {
                    let _ = r.read_u8()?;
                    Ok(Self::SetSpeed(RobotSetSpeedResult::TooFast))
                } else {
                    Ok(Self::SetSpeed(RobotSetSpeedResult::UnknownException {
                        disc,
                        dummy: r.read_u8()?,
                    }))
                }
            }
            ROBOT_CONTROL_GET_SPEED_HASH => {
                let disc = r.read_i32()?;
                if disc == RemoteExceptionCode::Ok.to_i32() {
                    let v = r.read_f32()?;
                    if !v.is_finite() {
                        return Err(ReturnCode::BadParameter);
                    }
                    Ok(Self::GetSpeed(Ok(v)))
                } else {
                    Ok(Self::GetSpeed(Err(decode_unknown_ex(disc, r)?)))
                }
            }
            ROBOT_CONTROL_GET_STATUS_HASH => {
                let disc = r.read_i32()?;
                if disc == RemoteExceptionCode::Ok.to_i32() {
                    let raw_msg = r.read_str()?;
                    if raw_msg.len() > MAX_STATUS_MSG_LEN {
                        return Err(ReturnCode::BadParameter);
                    }
                    Ok(Self::GetStatus(Ok(Status {
                        msg: raw_msg.to_owned(),
                    })))
                } else {
                    Ok(Self::GetStatus(Err(decode_unknown_ex(disc, r)?)))
                }
            }
            disc => Ok(Self::UnknownOp {
                disc,
                dummy: r.read_u8()?,
            }),
        }
    }
}

/// Stateful OMG `RobotControl` service implementation.
#[derive(Clone, Debug)]
pub struct RobotControlServer {
    pub max_speed: f32,
    pub current_speed: f32,
    pub last_command: Option<Command>,
}

impl RobotControlServer {
    /// Fallible constructor enforcing `max_speed.is_finite() && max_speed >= 0.0`.
    pub const fn try_new(max_speed: f32) -> DdsResult<Self> {
        if !max_speed.is_finite() || max_speed < 0.0 {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            max_speed,
            current_speed: 0.0,
            last_command: None,
        })
    }

    /// Fail-closed constructor (non-finite or negative bounds clamp safely to `0.0`).
    #[must_use]
    pub const fn new(max_speed: f32) -> Self {
        let safe_max = if max_speed.is_finite() && max_speed >= 0.0 {
            max_speed
        } else {
            0.0
        };
        Self {
            max_speed: safe_max,
            current_speed: 0.0,
            last_command: None,
        }
    }

    pub fn handle(&mut self, call: RobotCall) -> (RemoteExceptionCode, RobotReturn) {
        match call {
            RobotCall::Command(cmd) => {
                self.last_command = Some(cmd);
                if cmd == Command::StopCommand {
                    self.current_speed = 0.0;
                }
                (RemoteExceptionCode::Ok, RobotReturn::Command(Ok(())))
            }
            RobotCall::SetSpeed(s) => {
                if !s.is_finite() || s < 0.0 {
                    return (
                        RemoteExceptionCode::InvalidArgument,
                        RobotReturn::SetSpeed(RobotSetSpeedResult::UnknownException {
                            disc: RemoteExceptionCode::InvalidArgument.to_i32(),
                            dummy: 0,
                        }),
                    );
                }
                if !self.max_speed.is_finite() || self.max_speed < 0.0 || s > self.max_speed {
                    (
                        RemoteExceptionCode::Ok,
                        RobotReturn::SetSpeed(RobotSetSpeedResult::TooFast),
                    )
                } else {
                    let prev = self.current_speed;
                    self.current_speed = s;
                    (
                        RemoteExceptionCode::Ok,
                        RobotReturn::SetSpeed(RobotSetSpeedResult::Ok(prev)),
                    )
                }
            }
            RobotCall::GetSpeed => (
                RemoteExceptionCode::Ok,
                RobotReturn::GetSpeed(Ok(self.current_speed)),
            ),
            RobotCall::GetStatus => {
                let state = match self.last_command {
                    Some(Command::StartCommand) => "RUNNING",
                    Some(Command::StopCommand) => "STOPPED",
                    None => "IDLE",
                };
                (
                    RemoteExceptionCode::Ok,
                    RobotReturn::GetStatus(Ok(Status {
                        msg: format!("{state}:{}", self.current_speed),
                    })),
                )
            }
            RobotCall::Unknown(disc) => (
                RemoteExceptionCode::UnknownOperation,
                RobotReturn::UnknownOp { disc, dummy: 0 },
            ),
        }
    }

    pub fn dispatch_once(
        &mut self,
        replier: &mut RpcReplier,
        participant: &mut DomainParticipant,
        max_requests: usize,
        now: Time,
    ) -> DdsResult<usize> {
        replier.poll_and_dispatch_stream(
            participant,
            max_requests,
            RobotReturn::MAX_WIRE_LEN,
            now,
            |_hdr: &RequestHeader, r, w| {
                let Ok(call) = RobotCall::decode(r) else {
                    let _ = RobotReturn::UnknownOp { disc: 0, dummy: 0 }.encode(w);
                    return RemoteExceptionCode::InvalidArgument;
                };
                if check_rtps_trailing_pad(r).is_err() {
                    let _ = RobotReturn::UnknownOp { disc: 0, dummy: 0 }.encode(w);
                    return RemoteExceptionCode::InvalidArgument;
                }
                let (ex, ret) = self.handle(call);
                if ret.encode(w).is_err() {
                    RemoteExceptionCode::OutOfResources
                } else {
                    ex
                }
            },
        )
    }
}

/// Typed OMG `RobotControl` client wrapper around [`RpcRequester`].
#[derive(Clone, Debug)]
pub struct RobotControlClient {
    pub requester: RpcRequester,
}

impl RobotControlClient {
    #[must_use]
    pub fn default_topics() -> RpcTopics {
        RpcTopics {
            request_topic: "robot_RobotControl_Service_Request".into(),
            reply_topic: "robot_RobotControl_Service_Reply".into(),
        }
    }

    pub fn attach(
        participant: &mut DomainParticipant,
        pub_entity: &Publisher,
        sub_entity: &Subscriber,
    ) -> DdsResult<Self> {
        let topics = Self::default_topics();
        Self::attach_with_topics(participant, pub_entity, sub_entity, &topics)
    }

    pub fn attach_with_topics(
        participant: &mut DomainParticipant,
        pub_entity: &Publisher,
        sub_entity: &Subscriber,
        topics: &RpcTopics,
    ) -> DdsResult<Self> {
        let requester = RpcRequester::attach(
            participant,
            pub_entity,
            sub_entity,
            topics,
            "robot::RobotControl_Request",
            "robot::RobotControl_Reply",
        )?;
        Ok(Self { requester })
    }

    pub fn call(
        &mut self,
        participant: &mut DomainParticipant,
        instance_name: &str,
        op: &RobotCall,
        now: Time,
    ) -> DdsResult<SampleIdentity> {
        self.requester
            .send_request_with(participant, instance_name, 16, |w| op.encode(w), now)
    }

    pub fn poll_returns(
        &mut self,
        participant: &mut DomainParticipant,
        max_replies: usize,
    ) -> DdsResult<Vec<(SampleIdentity, RemoteExceptionCode, Option<RobotReturn>)>> {
        let replies = self
            .requester
            .poll_replies_with(participant, max_replies, |r| {
                let ret = RobotReturn::decode(r)?;
                check_rtps_trailing_pad(r)?;
                Ok(ret)
            })?;
        Ok(replies
            .into_iter()
            .map(|(hdr, ret)| (hdr.related_request_id, hdr.remote_ex, ret))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::MAX_PENDING_REQUESTS;
    use dds_core::{DomainParticipantFactory, InProcessBus};
    use dds_primitives::{DomainId, Duration, EncapsulationKind};

    #[test]
    fn robot_control_end_to_end_over_dds_and_timeout_expiry() {
        assert_eq!(
            RobotControlServer::try_new(f32::NAN).err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            RobotControlServer::try_new(-1.0).err(),
            Some(ReturnCode::BadParameter)
        );
        let mut zero_srv = RobotControlServer::try_new(0.0).unwrap();
        assert_eq!(
            zero_srv.handle(RobotCall::SetSpeed(0.0)),
            (
                RemoteExceptionCode::Ok,
                RobotReturn::SetSpeed(RobotSetSpeedResult::Ok(0.0))
            )
        );
        assert_eq!(
            zero_srv.handle(RobotCall::SetSpeed(0.1)),
            (
                RemoteExceptionCode::Ok,
                RobotReturn::SetSpeed(RobotSetSpeedResult::TooFast)
            )
        );
        assert!(RobotControlServer::try_new(10.0).is_ok());
        // Direct fail-closed safety check even if constructed via `new(NaN)` or mutated
        let mut nan_srv = RobotControlServer::new(f32::NAN);
        assert_eq!(
            nan_srv.handle(RobotCall::SetSpeed(0.5)),
            (
                RemoteExceptionCode::Ok,
                RobotReturn::SetSpeed(RobotSetSpeedResult::TooFast)
            )
        );
        nan_srv.max_speed = f32::NAN;
        assert_eq!(
            nan_srv.handle(RobotCall::SetSpeed(0.5)),
            (
                RemoteExceptionCode::Ok,
                RobotReturn::SetSpeed(RobotSetSpeedResult::TooFast)
            )
        );

        let bus = InProcessBus::new();
        let dom = DomainId::new(10).unwrap();
        let mut client_dp = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7800);
        let mut server_dp = DomainParticipantFactory::create_inprocess_participant(dom, &bus, 7801);
        let pub_c = Publisher::default();
        let sub_c = Subscriber::default();
        let pub_s = Publisher::default();
        let sub_s = Subscriber::default();

        let topics = RpcTopics::from_interface("robot_RobotControl", None).unwrap();
        assert_eq!(topics, RobotControlClient::default_topics());
        let mut client = RobotControlClient::attach(&mut client_dp, &pub_c, &sub_c).unwrap();
        let mut replier = RpcReplier::attach(
            &mut server_dp,
            &pub_s,
            &sub_s,
            &topics,
            "robot::RobotControl_Request",
            "robot::RobotControl_Reply",
        )
        .unwrap();
        client_dp.discover_participant(&mut server_dp);

        let t0 = Time::new(1, 0).unwrap();
        let mut srv = RobotControlServer::try_new(10.0).unwrap();

        let id1 = client
            .call(
                &mut client_dp,
                "arm0",
                &RobotCall::Command(Command::StartCommand),
                t0,
            )
            .unwrap();
        let id2 = client
            .call(&mut client_dp, "arm0", &RobotCall::SetSpeed(5.5), t0)
            .unwrap();
        let id3 = client
            .call(&mut client_dp, "arm0", &RobotCall::SetSpeed(99.0), t0)
            .unwrap();
        let id4 = client
            .call(&mut client_dp, "arm0", &RobotCall::GetSpeed, t0)
            .unwrap();
        let id5 = client
            .call(&mut client_dp, "arm0", &RobotCall::GetStatus, t0)
            .unwrap();
        let id6 = client
            .call(&mut client_dp, "arm0", &RobotCall::Unknown(999), t0)
            .unwrap();
        assert_eq!(client.requester.pending_count(), 6);

        client_dp.drive(t0).unwrap();
        server_dp.drive(t0).unwrap();
        assert_eq!(
            srv.dispatch_once(&mut replier, &mut server_dp, 16, t0)
                .unwrap(),
            6
        );
        server_dp.drive(t0).unwrap();
        client_dp.drive(t0).unwrap();

        let replies = client.poll_returns(&mut client_dp, 16).unwrap();
        assert_eq!(replies.len(), 6);
        assert_eq!(client.requester.pending_count(), 0);
        let mut dummy_wire = [0u8; 32];
        assert_eq!(
            RobotReturn::SetSpeed(RobotSetSpeedResult::UnknownException {
                disc: TOO_FAST_EX_HASH,
                dummy: 0
            })
            .encode(&mut SliceWriter::new(&mut dummy_wire, true)),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            replies[0],
            (
                id1,
                RemoteExceptionCode::Ok,
                Some(RobotReturn::Command(Ok(())))
            )
        );
        assert_eq!(
            replies[1],
            (
                id2,
                RemoteExceptionCode::Ok,
                Some(RobotReturn::SetSpeed(RobotSetSpeedResult::Ok(0.0)))
            )
        );
        assert_eq!(
            replies[2],
            (
                id3,
                RemoteExceptionCode::Ok,
                Some(RobotReturn::SetSpeed(RobotSetSpeedResult::TooFast))
            )
        );
        assert_eq!(
            replies[3],
            (
                id4,
                RemoteExceptionCode::Ok,
                Some(RobotReturn::GetSpeed(Ok(5.5)))
            )
        );
        assert_eq!(
            replies[4],
            (
                id5,
                RemoteExceptionCode::Ok,
                Some(RobotReturn::GetStatus(Ok(Status {
                    msg: "RUNNING:5.5".into()
                })))
            )
        );
        assert_eq!(
            replies[5],
            (
                id6,
                RemoteExceptionCode::UnknownOperation,
                Some(RobotReturn::UnknownOp {
                    disc: 999,
                    dummy: 0
                })
            )
        );

        // Big-endian CDR encapsulation wire compatibility & poison-pill resilience
        let mut be_req_buf = [0u8; 64];
        let be_sid = SampleIdentity {
            writer_guid: dds_primitives::Guid::new(
                client_dp.guid_prefix,
                client.requester.writer_eid,
            ),
            sequence_number: dds_primitives::SequenceNumber::from_i64(777),
        };
        let be_len = {
            let mut w = SliceWriter::new(&mut be_req_buf, false);
            w.write_encapsulation(EncapsulationKind::CdrBe).unwrap();
            RequestHeader {
                request_id: be_sid,
                instance_name: "be_arm".into(),
            }
            .encode(&mut w)
            .unwrap();
            RobotCall::GetSpeed.encode(&mut w).unwrap();
            w.position()
        };
        let srv_dr = server_dp.readers.get_mut(&replier.reader_eid).unwrap();
        let corrupt_kh = dds_primitives::InstanceHandle([0x12; 16]);
        let _ = srv_dr.cache.insert_sample(
            corrupt_kh,
            vec![0xff, 0xff],
            t0,
            t0,
            be_sid.writer_guid,
            0,
            dds_primitives::SequenceNumber::from_i64(776),
        );
        let _ = srv_dr.cache.insert_sample(
            corrupt_kh,
            be_req_buf[..be_len].to_vec(),
            t0,
            t0,
            be_sid.writer_guid,
            0,
            be_sid.sequence_number,
        );
        assert_eq!(
            srv.dispatch_once(&mut replier, &mut server_dp, 16, t0)
                .unwrap(),
            1
        );
        server_dp.drive(t0).unwrap();
        client_dp.drive(t0).unwrap();
        let cli_dr = client_dp
            .readers
            .get_mut(&client.requester.reader_eid)
            .unwrap();
        let rep_sample = cli_dr.take_raw(4);
        assert_eq!(rep_sample.len(), 1);
        let mut be_r = SliceReader::new(&rep_sample[0].payload, true);
        let enc_dec = be_r.read_encapsulation().unwrap();
        assert_eq!(enc_dec, EncapsulationKind::CdrBe);
        let rep_hdr = crate::types::ReplyHeader::decode(&mut be_r).unwrap();
        assert_eq!(rep_hdr.related_request_id, be_sid);
        assert_eq!(
            RobotReturn::decode(&mut be_r).unwrap(),
            RobotReturn::GetSpeed(Ok(5.5))
        );

        // Stop command resets speed to 0 and negative speed hits InvalidArgument
        let (_, r_stop) = srv.handle(RobotCall::Command(Command::StopCommand));
        assert_eq!(srv.current_speed, 0.0);
        assert_eq!(r_stop, RobotReturn::Command(Ok(())));
        let (ex_neg, r_neg) = srv.handle(RobotCall::SetSpeed(-1.0));
        assert_eq!(ex_neg, RemoteExceptionCode::InvalidArgument);
        assert_eq!(
            r_neg,
            RobotReturn::SetSpeed(RobotSetSpeedResult::UnknownException {
                disc: RemoteExceptionCode::InvalidArgument.to_i32(),
                dummy: 0
            })
        );

        // Pending timeout expiry & KeepAll capacity bounds (full 256 burst)
        let _ = client
            .call(&mut client_dp, "arm0", &RobotCall::GetSpeed, t0)
            .unwrap();
        assert_eq!(
            client
                .requester
                .expire_stale(t0, Duration::INFINITE)
                .unwrap(),
            0
        );
        assert_eq!(
            client
                .requester
                .expire_stale(Time::new(10, 0).unwrap(), Duration::new(5, 0).unwrap())
                .unwrap(),
            1
        );
        assert_eq!(client.requester.pending_count(), 0);
        assert!(
            client
                .requester
                .send_request(
                    &mut client_dp,
                    "arm0",
                    &vec![0u8; crate::protocol::MAX_RPC_PAYLOAD_LEN],
                    t0
                )
                .is_ok()
        );
        assert_eq!(
            client
                .requester
                .expire_stale(Time::new(10, 0).unwrap(), Duration::new(5, 0).unwrap())
                .unwrap(),
            1
        );
        for _ in 0..MAX_PENDING_REQUESTS {
            client
                .call(&mut client_dp, "arm0", &RobotCall::GetSpeed, t0)
                .unwrap();
        }
        assert_eq!(
            client.call(&mut client_dp, "arm0", &RobotCall::GetSpeed, t0),
            Err(ReturnCode::OutOfResources)
        );

        // All RobotReturn error arms + arbitrary custom exception hashes + non-finite float rejection
        let custom_ex = UnknownException::new(0x1234, 9).unwrap();
        assert_eq!(UnknownException::new(0, 0), Err(ReturnCode::BadParameter));
        for ret in [
            RobotReturn::Command(Ok(())),
            RobotReturn::Command(Err(custom_ex)),
            RobotReturn::SetSpeed(RobotSetSpeedResult::Ok(1.5)),
            RobotReturn::SetSpeed(RobotSetSpeedResult::TooFast),
            RobotReturn::SetSpeed(RobotSetSpeedResult::UnknownException {
                disc: 0x2222,
                dummy: 7,
            }),
            RobotReturn::GetSpeed(Ok(2.5)),
            RobotReturn::GetSpeed(Err(custom_ex)),
            RobotReturn::GetStatus(Ok(Status { msg: "OK".into() })),
            RobotReturn::GetStatus(Err(custom_ex)),
            RobotReturn::UnknownOp { disc: -7, dummy: 2 },
        ] {
            for le in [true, false] {
                let b = ret.encode_to_vec(le).unwrap();
                let mut rr = SliceReader::new(&b, le);
                assert_eq!(RobotReturn::decode(&mut rr).unwrap(), ret);
                assert_eq!(rr.remaining(), 0);
            }
        }
        assert_eq!(
            RobotCall::SetSpeed(f32::NAN).encode_to_vec(true),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            RobotCall::Unknown(ROBOT_CONTROL_COMMAND_HASH).encode_to_vec(true),
            Err(ReturnCode::BadParameter)
        );
        for bad_ret in [
            RobotReturn::Command(Err(UnknownException { disc: 0, dummy: 0 })),
            RobotReturn::SetSpeed(RobotSetSpeedResult::Ok(f32::INFINITY)),
            RobotReturn::SetSpeed(RobotSetSpeedResult::UnknownException { disc: 0, dummy: 0 }),
            RobotReturn::GetSpeed(Ok(f32::NEG_INFINITY)),
            RobotReturn::GetSpeed(Err(UnknownException { disc: 0, dummy: 0 })),
            RobotReturn::GetStatus(Ok(Status {
                msg: "a".repeat(MAX_STATUS_MSG_LEN + 1),
            })),
            RobotReturn::GetStatus(Err(UnknownException { disc: 0, dummy: 0 })),
            RobotReturn::UnknownOp {
                disc: ROBOT_CONTROL_COMMAND_HASH,
                dummy: 0,
            },
        ] {
            assert_eq!(bad_ret.encode_to_vec(true), Err(ReturnCode::BadParameter));
        }
        // Reject non-finite floats & oversized Status.msg on decode
        let mut bad_call_nan = ROBOT_CONTROL_SET_SPEED_HASH.to_le_bytes().to_vec();
        bad_call_nan.extend_from_slice(&f32::NAN.to_le_bytes());
        assert_eq!(
            RobotCall::decode(&mut SliceReader::new(&bad_call_nan, true)),
            Err(ReturnCode::BadParameter)
        );
        for op in [ROBOT_CONTROL_SET_SPEED_HASH, ROBOT_CONTROL_GET_SPEED_HASH] {
            let mut b = op.to_le_bytes().to_vec();
            b.extend_from_slice(&0i32.to_le_bytes());
            b.extend_from_slice(&f32::INFINITY.to_le_bytes());
            assert_eq!(
                RobotReturn::decode(&mut SliceReader::new(&b, true)),
                Err(ReturnCode::BadParameter)
            );
        }
        let mut long_status = ROBOT_CONTROL_GET_STATUS_HASH.to_le_bytes().to_vec();
        long_status.extend_from_slice(&0i32.to_le_bytes());
        long_status.extend_from_slice(&((MAX_STATUS_MSG_LEN as u32) + 2).to_le_bytes());
        long_status.extend_from_slice(&vec![b's'; MAX_STATUS_MSG_LEN + 1]);
        long_status.push(0);
        assert_eq!(
            RobotReturn::decode(&mut SliceReader::new(&long_status, true)),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            client.requester.send_request(
                &mut client_dp,
                "arm0",
                &vec![0u8; crate::MAX_RPC_PAYLOAD_LEN + 1],
                t0,
            ),
            Err(ReturnCode::BadParameter)
        );
        assert!(
            RobotControlClient::attach_with_topics(
                &mut client_dp,
                &pub_c,
                &sub_c,
                &RpcTopics::from_service_name("AltRobot").unwrap()
            )
            .is_ok()
        );
        assert_eq!(Command::from_i32(7), Err(ReturnCode::BadParameter));
        assert_eq!(
            RpcTopics::from_service_name(""),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            RpcTopics::from_service_name("Bad/Topic"),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            RpcTopics::from_interface("", None),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(RpcTopics::new("", "B"), Err(ReturnCode::BadParameter));
        assert_eq!(RpcTopics::new("A", ""), Err(ReturnCode::BadParameter));
        assert!(RpcTopics::from_service_name("MyService").is_ok());

        // Malformed request body & trailing bytes yield complete valid RobotControl_Reply union
        assert_eq!(
            client.call(&mut client_dp, "arm0", &RobotCall::GetSpeed, Time::INVALID),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            client.requester.expire_stale(Time::INVALID, Duration::ZERO),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            srv.dispatch_once(&mut replier, &mut server_dp, 1, Time::INVALID),
            Err(ReturnCode::BadParameter)
        );
        let bad_bus = InProcessBus::new();
        let bad_dom = DomainId::new(12).unwrap();
        let mut bad_c_dp =
            DomainParticipantFactory::create_inprocess_participant(bad_dom, &bad_bus, 7810);
        let mut bad_s_dp =
            DomainParticipantFactory::create_inprocess_participant(bad_dom, &bad_bus, 7811);
        let mut bad_cli = RobotControlClient::attach(&mut bad_c_dp, &pub_c, &sub_c).unwrap();
        let mut bad_replier = RpcReplier::attach(
            &mut bad_s_dp,
            &pub_s,
            &sub_s,
            &topics,
            "robot::RobotControl_Request",
            "robot::RobotControl_Reply",
        )
        .unwrap();
        bad_c_dp.discover_participant(&mut bad_s_dp);

        let bad1 = bad_cli
            .requester
            .send_request_with(
                &mut bad_c_dp,
                "arm0",
                8,
                |w| {
                    w.align(4)?;
                    w.write_bytes(&[0x01, 0x00, 0x00, 0x00])
                },
                t0,
            )
            .unwrap();
        let mut trailing_req = RobotCall::GetSpeed.encode_to_vec(true).unwrap();
        trailing_req.push(0x99);
        let bad2 = bad_cli
            .requester
            .send_request_with(
                &mut bad_c_dp,
                "arm0",
                16,
                |w| {
                    w.align(4)?;
                    w.write_bytes(&trailing_req)
                },
                t0,
            )
            .unwrap();
        let good3 = bad_cli
            .call(&mut bad_c_dp, "arm0", &RobotCall::GetSpeed, t0)
            .unwrap();
        bad_c_dp.drive(t0).unwrap();
        bad_s_dp.drive(t0).unwrap();
        assert_eq!(
            srv.dispatch_once(&mut bad_replier, &mut bad_s_dp, 16, t0)
                .unwrap(),
            3
        );
        bad_s_dp.drive(t0).unwrap();
        bad_c_dp.drive(t0).unwrap();
        let bad_reps = bad_cli.poll_returns(&mut bad_c_dp, 16).unwrap();
        assert_eq!(bad_reps.len(), 3);
        assert_eq!(
            bad_reps[0],
            (
                bad1,
                RemoteExceptionCode::InvalidArgument,
                Some(RobotReturn::UnknownOp { disc: 0, dummy: 0 })
            )
        );
        assert_eq!(
            bad_reps[1],
            (
                bad2,
                RemoteExceptionCode::InvalidArgument,
                Some(RobotReturn::UnknownOp { disc: 0, dummy: 0 })
            )
        );
        assert_eq!(
            bad_reps[2],
            (
                good3,
                RemoteExceptionCode::Ok,
                Some(RobotReturn::GetSpeed(Ok(0.0)))
            )
        );

        let mut srv2 = RobotControlServer::new(5.0);
        let (_, idle_st) = srv2.handle(RobotCall::GetStatus);
        assert_eq!(
            idle_st,
            RobotReturn::GetStatus(Ok(Status {
                msg: "IDLE:0".into()
            }))
        );
        let (_, _) = srv2.handle(RobotCall::Command(Command::StopCommand));
        let (_, stop_st) = srv2.handle(RobotCall::GetStatus);
        assert_eq!(
            stop_st,
            RobotReturn::GetStatus(Ok(Status {
                msg: "STOPPED:0".into()
            }))
        );
        let stop_wire = RobotCall::Command(Command::StopCommand)
            .encode_to_vec(true)
            .unwrap();
        assert_eq!(
            RobotCall::decode(&mut SliceReader::new(&stop_wire, true)).unwrap(),
            RobotCall::Command(Command::StopCommand)
        );
        assert_eq!(
            bad_cli.requester.expire_stale(
                t0,
                Duration {
                    sec: -1,
                    nanosec: 0
                }
            ),
            Err(ReturnCode::BadParameter)
        );
        // Valid-data=false lifecycle samples + poison-pill reply handling + poll_replies
        let cli_w_guid =
            dds_primitives::Guid::new(bad_c_dp.guid_prefix, bad_cli.requester.writer_eid);
        let srv_w_guid = dds_primitives::Guid::new(bad_s_dp.guid_prefix, bad_replier.writer_eid);
        let kh = dds_primitives::InstanceHandle([0x55; 16]);
        let srv_dr2 = bad_s_dp.readers.get_mut(&bad_replier.reader_eid).unwrap();
        srv_dr2.cache.register_instance(kh, cli_w_guid, 0).unwrap();
        srv_dr2.cache.dispose_instance(kh, cli_w_guid, t0).unwrap();
        assert_eq!(
            srv.dispatch_once(&mut bad_replier, &mut bad_s_dp, 16, t0)
                .unwrap(),
            0
        );
        let cli_dr2 = bad_c_dp
            .readers
            .get_mut(&bad_cli.requester.reader_eid)
            .unwrap();
        cli_dr2.cache.register_instance(kh, srv_w_guid, 0).unwrap();
        cli_dr2.cache.dispose_instance(kh, srv_w_guid, t0).unwrap();
        // Insert an uncorrupt pending request + corrupt reply body
        let p_id = bad_cli
            .call(&mut bad_c_dp, "arm0", &RobotCall::GetSpeed, t0)
            .unwrap();
        let cli_dr3 = bad_c_dp
            .readers
            .get_mut(&bad_cli.requester.reader_eid)
            .unwrap();
        let mut corrupt_rep = Vec::new();
        corrupt_rep.extend_from_slice(&EncapsulationKind::CdrLe.to_be_bytes());
        corrupt_rep.extend_from_slice(&[0, 0]);
        let mut rep_hdr_bytes = [0u8; crate::types::ReplyHeader::WIRE_LEN];
        crate::types::ReplyHeader {
            related_request_id: p_id,
            remote_ex: RemoteExceptionCode::Ok,
        }
        .encode(&mut SliceWriter::new(&mut rep_hdr_bytes, true))
        .unwrap();
        corrupt_rep.extend_from_slice(&rep_hdr_bytes);
        corrupt_rep.extend_from_slice(&[0xff]); // truncated body
        let _ = cli_dr3.cache.insert_sample(
            kh,
            corrupt_rep,
            t0,
            t0,
            srv_w_guid,
            0,
            dds_primitives::SequenceNumber::from_i64(900),
        );
        let res_poison = bad_cli.poll_returns(&mut bad_c_dp, 16).unwrap();
        assert_eq!(res_poison, vec![(p_id, RemoteExceptionCode::Ok, None)]);

        // Also cover poll_and_dispatch + poll_replies raw byte helper directly
        let echo_topics = RpcTopics::from_service_name("Echo").unwrap();
        let mut echo_req = RpcRequester::attach(
            &mut bad_c_dp,
            &pub_c,
            &sub_c,
            &echo_topics,
            "EchoReq",
            "EchoRep",
        )
        .unwrap();
        let mut echo_rep = RpcReplier::attach(
            &mut bad_s_dp,
            &pub_s,
            &sub_s,
            &echo_topics,
            "EchoReq",
            "EchoRep",
        )
        .unwrap();
        bad_c_dp.discover_participant(&mut bad_s_dp);
        let eid = echo_req
            .send_request(&mut bad_c_dp, "inst", b"hi", t0)
            .unwrap();
        bad_c_dp.drive(t0).unwrap();
        bad_s_dp.drive(t0).unwrap();
        assert_eq!(
            echo_rep
                .poll_and_dispatch(&mut bad_s_dp, 4, t0, |_hdr, body| (
                    RemoteExceptionCode::Ok,
                    body.to_vec()
                ))
                .unwrap(),
            1
        );
        bad_s_dp.drive(t0).unwrap();
        bad_c_dp.drive(t0).unwrap();
        let raw_reps = echo_req.poll_replies(&mut bad_c_dp, 4).unwrap();
        assert_eq!(raw_reps.len(), 1);
        assert_eq!(raw_reps[0].header.related_request_id, eid);
        assert!(raw_reps[0].little_endian);
        assert!(raw_reps[0].body.starts_with(b"hi"));
    }
}
