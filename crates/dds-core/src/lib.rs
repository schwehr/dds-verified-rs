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

//! Pure-Rust, zero-external-dependency, `#![forbid(unsafe_code)]` implementation of
//! OMG DDS 1.4 (`formal/15-04-10`) DCPS, DDSI-RTPS 2.5 (`formal/22-09-01`) wire &
//! stateful protocol, SPDP/SEDP discovery, deterministic & UDP transports, and
//! OMG DDS-TSN 1.0 (`formal/23-xx-xx`) runtime/XML scheduling.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(any(test, kani)),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod dcps;
pub mod discovery;
pub mod filter;
pub mod history;
pub mod rtps;
pub mod transport;
pub mod tsn_runtime;

#[cfg(kani)]
mod kani_proofs;

pub use dcps::{
    ContentFilteredTopic, DataReader, DataWriter, DomainParticipant, DomainParticipantFactory,
    GuardCondition, ListenerEvent, Publisher, QueryCondition, ReadCondition, Sample,
    StatusCondition, Subscriber, Topic, WaitSet, WaitSetCondition,
};
pub use discovery::{
    BuiltinEndpointSet, ParticipantLease, SedpDiscoveredEndpointData, SpdpDiscoveredParticipantData,
};
pub use filter::{FieldMap, FieldResolver, FilterExpression, QueryExpression, RelOp, SqlValue};
pub use history::{HistoryCache, HistoryConfig, HistorySample, SampleInfo};
pub use rtps::{
    AckNackSubmessage, DataSubmessage, GapSubmessage, HeartbeatSubmessage, InfoDstSubmessage,
    InfoReplyIp4Submessage, InfoSrcSubmessage, InfoTsSubmessage, Locator, ParameterList,
    ParameterValue, RtpsMessage, RtpsSubmessage, StatefulReader, StatefulWriter, StatelessReader,
    StatelessWriter,
};
pub use transport::{FaultConfig, InProcessBus, InProcessTransport, Transport, UdpTransport};
pub use tsn_runtime::{
    CreditBasedShaper, GateControlEntry, TimeAwareShaper, TsnDeploymentConfig, TsnDeploymentNode,
    TsnEndpointConfig, TsnEndpointKind, TsnXmlParser,
};
