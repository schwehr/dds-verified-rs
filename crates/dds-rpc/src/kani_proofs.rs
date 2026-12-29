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

//! Bounded non-allocating AWS Kani formal proofs for `dds-rpc`.

use crate::robot::{Command, RobotCall, RobotControlServer, RobotReturn, RobotSetSpeedResult};
use crate::types::{RemoteExceptionCode, ReplyHeader, SampleIdentity};
use dds_primitives::{EntityId, Guid, GuidPrefix, SequenceNumber, SliceReader, SliceWriter};

#[kani::proof]
#[kani::unwind(17)]
fn kani_rpc_sample_identity_and_exception_bijection() {
    let prefix: [u8; 12] = kani::any();
    let key: [u8; 3] = kani::any();
    let kind: u8 = kani::any();
    let high: i32 = kani::any();
    let low: u32 = kani::any();
    let sid = SampleIdentity {
        writer_guid: Guid::new(GuidPrefix(prefix), EntityId::from_key_and_kind(key, kind)),
        sequence_number: SequenceNumber::new(high, low),
    };

    let raw_code: i32 = kani::any();
    let parsed = RemoteExceptionCode::from_i32(raw_code);
    assert_eq!(parsed.is_ok(), (0..=5).contains(&raw_code));
    if let Ok(ex) = parsed {
        assert_eq!(ex.to_i32(), raw_code);
        let rep = ReplyHeader {
            related_request_id: sid,
            remote_ex: ex,
        };
        let le = kani::any::<bool>();
        let mut buf = [0u8; ReplyHeader::WIRE_LEN];
        let mut w = SliceWriter::new(&mut buf, le);
        rep.encode(&mut w).unwrap();
        let mut r = SliceReader::new(&buf, le);
        assert_eq!(ReplyHeader::decode(&mut r).unwrap(), rep);
    }

    // Arbitrary raw ReplyHeader wire bytes must never panic and succeed iff 0..=5
    let raw_wire: [u8; ReplyHeader::WIRE_LEN] = kani::any();
    let le2 = kani::any::<bool>();
    let dec = ReplyHeader::decode(&mut SliceReader::new(&raw_wire, le2));
    if let Ok(h) = dec {
        assert!((0..=5).contains(&h.remote_ex.to_i32()));
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_robot_safety_limit_and_command_bijection() {
    let raw_cmd: i32 = kani::any();
    let cmd_res = Command::from_i32(raw_cmd);
    assert_eq!(cmd_res.is_ok(), raw_cmd == 0 || raw_cmd == 1);

    let max_speed: f32 = kani::any();
    let try_srv = RobotControlServer::try_new(max_speed);
    assert_eq!(try_srv.is_ok(), max_speed.is_finite() && max_speed >= 0.0);

    let mut srv = RobotControlServer::new(max_speed);
    assert!(srv.max_speed.is_finite() && srv.max_speed >= 0.0);
    let req_speed: f32 = kani::any();
    let (ex, ret) = srv.handle(RobotCall::SetSpeed(req_speed));
    if !req_speed.is_finite() || req_speed < 0.0 {
        assert_eq!(ex, RemoteExceptionCode::InvalidArgument);
    } else if req_speed > srv.max_speed {
        assert_eq!(ex, RemoteExceptionCode::Ok);
        assert_eq!(ret, RobotReturn::SetSpeed(RobotSetSpeedResult::TooFast));
    } else {
        assert_eq!(ex, RemoteExceptionCode::Ok);
        assert!(matches!(
            ret,
            RobotReturn::SetSpeed(RobotSetSpeedResult::Ok(_))
        ));
    }
}
