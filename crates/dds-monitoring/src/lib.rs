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

//! Pure-Rust OMG DDS-Monitoring 1.0 Beta2 (`monitoring_{resource,statistics,logging,administration}.idl`)
//! registry, verified online statistics accumulators, syslog-level logger, and RPC administration agent.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(any(test, kani)),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod agent;
pub mod stats;
pub mod types;

#[cfg(kani)]
mod kani_proofs;

pub use agent::{
    ADMIN_OP_REQUEST_RESOURCE_SNAPSHOT, ADMIN_OP_SET_LOGGING_VERBOSITY, AdminReply,
    MAX_FACILITY_LEVEL_UPDATES, MAX_LOG_ENTRIES, MAX_RESOURCES, MONITORING_COMMAND_ERR_HASH,
    MonitoringAdminClient, MonitoringAgent, MonitoringCollector,
};
pub use stats::{
    FloatStat, FloatStatAccumulator, HostPlatformResources, HostPlatformUtilization, Int32Stat,
    Int32StatAccumulator, NetworkUtilization, PercentStat, PercentStatAccumulator,
    ProcessMemoryUtilization, ProcessPlatformUtilization, ReceiveStat, SendStat,
};
pub use types::{
    DDS_MONITORING_ADMIN_REPLY_TOPIC, DDS_MONITORING_ADMIN_REQUEST_TOPIC,
    DDS_MONITORING_EVENT_TOPIC, DDS_MONITORING_LOGGING_TOPIC, EventInfo, Logging, LoggingEventInfo,
    LoggingFacilityLevel, LoggingLevel, LoggingMessage, LoggingVerbosityLevelSelector,
    MAX_LOG_MSG_LEN, MAX_LOG_STR_LEN, MAX_MONITORING_SEQ, MonitoringCommandError, MonitoringTime,
    NameValuePair, OBSERVABLE_ELEMENT_NAME_LENGTH_MAX, RESOURCE_CLASSNAME_LENGTH_MAX,
    RESOURCE_NAME_LENGTH_MAX, RESOURCE_NAMESPACE_LENGTH_MAX, Resource, ResourceGuid,
    ResourceImmutableState, ResourceInmutableState, ResourceMutableState,
    SYSLOG_FACILITY_MIDDLEWARE, SYSLOG_FACILITY_SECURITY_EVENT, SYSLOG_FACILITY_SERVICE,
    SYSLOG_FACILITY_USER, StructuredDataEntry, UserGuid,
};
