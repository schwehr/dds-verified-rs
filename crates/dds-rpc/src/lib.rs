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

//! Pure-Rust OMG DDS-RPC 1.0 (`formal/17-04-01`) Request/Reply wire types, bounded
//! `RpcRequester`/`RpcReplier` correlation over `dds-core`, and the `RobotControl` service mapping.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(any(test, kani)),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod protocol;
pub mod robot;
pub mod types;

#[cfg(kani)]
mod kani_proofs;

pub use protocol::{
    DecodedReply, MAX_PENDING_REQUESTS, MAX_RPC_PAYLOAD_LEN, RpcQosDefaults, RpcReplier,
    RpcRequester, RpcTopics,
};
pub use robot::{
    Command, MAX_STATUS_MSG_LEN, ROBOT_CONTROL_COMMAND_HASH, ROBOT_CONTROL_GET_SPEED_HASH,
    ROBOT_CONTROL_GET_STATUS_HASH, ROBOT_CONTROL_SET_SPEED_HASH, RobotCall, RobotControlClient,
    RobotControlServer, RobotReturn, RobotSetSpeedResult, Status, TOO_FAST_EX_HASH,
    UnknownException,
};
pub use types::{
    MAX_INSTANCE_NAME_LEN, RemoteExceptionCode, ReplyHeader, RequestHeader, SampleIdentity,
    check_rtps_trailing_pad, rpc_hash, rpc_hash_bytes,
};
