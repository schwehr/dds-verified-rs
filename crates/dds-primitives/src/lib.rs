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

//! Pure-Rust `#![no_std]`, zero-`alloc`, `#![forbid(unsafe_code)]` primitives for
//! OMG DDS 1.4 (`formal/15-04-10`), DDSI-RTPS 2.5 (`formal/22-09-01`), and
//! DDS-TSN 1.0.

#![cfg_attr(not(any(test, kani)), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(any(test, kani)),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::std_instead_of_core,
        clippy::std_instead_of_alloc
    )
)]

#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
pub(crate) mod verus_std_specs;

pub mod cdr;
pub mod error;
pub mod guid;
pub mod qos;
pub mod rtps_wire;
pub mod seq_num;
pub mod status;
pub mod time;
pub mod tsn;

#[cfg(kani)]
mod kani_proofs;

pub use cdr::{EncapsulationKind, ParameterHeader, SliceReader, SliceWriter, align_up};
pub use error::{DdsResult, ReturnCode};
pub use guid::{DomainId, EntityId, Guid, GuidPrefix, InstanceHandle};
pub use qos::{
    DeadlineQos, DestinationOrderKind, DestinationOrderQos, DurabilityKind, DurabilityQos,
    DurabilityServiceQos, EntityFactoryQos, HistoryKind, HistoryQos, LatencyBudgetQos, LifespanQos,
    LivelinessKind, LivelinessQos, OfferedEndpointQos, OwnershipKind, OwnershipQos,
    OwnershipStrengthQos, PresentationAccessScope, PresentationQos, QosPolicyId,
    ReaderDataLifecycleQos, ReliabilityKind, ReliabilityQos, RequestedEndpointQos,
    ResourceLimitsQos, RxoResult, TimeBasedFilterQos, TransportPriorityQos, WriterDataLifecycleQos,
    check_rxo_compatibility, partition_matches, validate_reader_qos, validate_writer_qos,
};
pub use rtps_wire::{
    DEFAULT_D0, DEFAULT_D1, DEFAULT_D2, DEFAULT_D3, DEFAULT_DG, DEFAULT_PB, DEFAULT_PG,
    ProtocolVersion, RTPS_MAGIC, RtpsHeader, SubmessageHeader, SubmessageId, UdpPortConfig,
    VendorId,
};
pub use seq_num::{FragmentNumberSet, SequenceNumber, SequenceNumberSet};
pub use status::{
    InstanceStateMask, SampleRejectedStatusKind, SampleStateMask, StatusKind, StatusMask,
    ViewStateMask,
};
pub use time::{Duration, Time};
pub use tsn::{
    Dscp, EthernetVlanHeader, FrerRecoveryWindow, Ipv4Tuple, Ipv6Tuple, MacAddress,
    NetworkRequirements, TimeAware, TrafficSpecification, TransmissionSelectionAlgorithm,
    TsnStreamMapping, VlanTag,
};
