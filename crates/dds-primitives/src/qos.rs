// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! Normative OMG DDS 1.4 (`formal/15-04-10` §2.2.3) QoS policies, self-consistency checks,
//! Request-vs-Offered (RxO) compatibility matrix, and non-allocating POSIX partition matcher.

#![forbid(unsafe_code)]

use crate::error::{DdsResult, ReturnCode};
use crate::time::Duration;
use core::cmp::Ordering;
#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const LENGTH_UNLIMITED: i32 = -1;

/// Normative DDS 1.4 `QosPolicyId_t` (`dds_dcps.idl` lines 360–382).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(i32)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum QosPolicyId {
    Invalid = 0,
    UserData = 1,
    Durability = 2,
    Presentation = 3,
    Deadline = 4,
    LatencyBudget = 5,
    Ownership = 6,
    OwnershipStrength = 7,
    Liveliness = 8,
    TimeBasedFilter = 9,
    Partition = 10,
    Reliability = 11,
    DestinationOrder = 12,
    History = 13,
    ResourceLimits = 14,
    EntityFactory = 15,
    WriterDataLifecycle = 16,
    ReaderDataLifecycle = 17,
    TopicData = 18,
    GroupData = 19,
    TransportPriority = 20,
    Lifespan = 21,
    DurabilityService = 22,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[repr(u8)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum DurabilityKind {
    Volatile = 0,
    TransientLocal = 1,
    Transient = 2,
    Persistent = 3,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct DurabilityQos {
    pub kind: DurabilityKind,
}

impl Default for DurabilityQos {
    fn default() -> Self {
        Self {
            kind: DurabilityKind::Volatile,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[repr(u8)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum PresentationAccessScope {
    #[default]
    Instance = 0,
    Topic = 1,
    Group = 2,
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct PresentationQos {
    pub access_scope: PresentationAccessScope,
    pub coherent_access: bool,
    pub ordered_access: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct DeadlineQos {
    pub period: Duration,
}

impl Default for DeadlineQos {
    fn default() -> Self {
        Self {
            period: Duration::INFINITE,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct LatencyBudgetQos {
    pub duration: Duration,
}

impl Default for LatencyBudgetQos {
    fn default() -> Self {
        Self {
            duration: Duration::ZERO,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum OwnershipKind {
    Shared = 0,
    Exclusive = 1,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct OwnershipQos {
    pub kind: OwnershipKind,
}

impl Default for OwnershipQos {
    fn default() -> Self {
        Self {
            kind: OwnershipKind::Shared,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct OwnershipStrengthQos {
    pub value: i32,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[repr(u8)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum LivelinessKind {
    Automatic = 0,
    ManualByParticipant = 1,
    ManualByTopic = 2,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct LivelinessQos {
    pub kind: LivelinessKind,
    pub lease_duration: Duration,
}

impl Default for LivelinessQos {
    fn default() -> Self {
        Self {
            kind: LivelinessKind::Automatic,
            lease_duration: Duration::INFINITE,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct TimeBasedFilterQos {
    pub minimum_separation: Duration,
}

impl Default for TimeBasedFilterQos {
    fn default() -> Self {
        Self {
            minimum_separation: Duration::ZERO,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[repr(u8)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ReliabilityKind {
    BestEffort = 0,
    Reliable = 1,
}

/// Note: In DDS 1.4 IDL `BEST_EFFORT = 0, RELIABLE = 1`, whereas RTPS 2.5 wire `PID_RELIABILITY`
/// encodes `BEST_EFFORT = 1, RELIABLE = 2`. Use [`ReliabilityQos::default_writer`] for DataWriters
/// (`Reliable`) and [`ReliabilityQos::default_reader`] for DataReaders/Topics (`BestEffort`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ReliabilityQos {
    pub kind: ReliabilityKind,
    pub max_blocking_time: Duration,
}

impl ReliabilityQos {
    #[must_use]
    pub const fn default_writer() -> Self {
        Self {
            kind: ReliabilityKind::Reliable,
            max_blocking_time: Duration {
                sec: 0,
                nanosec: 100_000_000,
            },
        }
    }

    #[must_use]
    pub const fn default_reader() -> Self {
        Self {
            kind: ReliabilityKind::BestEffort,
            max_blocking_time: Duration {
                sec: 0,
                nanosec: 100_000_000,
            },
        }
    }
}

impl Default for ReliabilityQos {
    fn default() -> Self {
        Self::default_reader()
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[repr(u8)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum DestinationOrderKind {
    ByReceptionTimestamp = 0,
    BySourceTimestamp = 1,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct DestinationOrderQos {
    pub kind: DestinationOrderKind,
}

impl Default for DestinationOrderQos {
    fn default() -> Self {
        Self {
            kind: DestinationOrderKind::ByReceptionTimestamp,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum HistoryKind {
    KeepLast = 0,
    KeepAll = 1,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct HistoryQos {
    pub kind: HistoryKind,
    pub depth: i32,
}

impl Default for HistoryQos {
    fn default() -> Self {
        Self {
            kind: HistoryKind::KeepLast,
            depth: 1,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ResourceLimitsQos {
    pub max_samples: i32,
    pub max_instances: i32,
    pub max_samples_per_instance: i32,
}

impl Default for ResourceLimitsQos {
    fn default() -> Self {
        Self {
            max_samples: LENGTH_UNLIMITED,
            max_instances: LENGTH_UNLIMITED,
            max_samples_per_instance: LENGTH_UNLIMITED,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct EntityFactoryQos {
    pub autoenable_created_entities: bool,
}

impl Default for EntityFactoryQos {
    fn default() -> Self {
        Self {
            autoenable_created_entities: true,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct WriterDataLifecycleQos {
    pub autodispose_unregistered_instances: bool,
}

impl Default for WriterDataLifecycleQos {
    fn default() -> Self {
        Self {
            autodispose_unregistered_instances: true,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ReaderDataLifecycleQos {
    pub autopurge_nowriter_samples_delay: Duration,
    pub autopurge_disposed_samples_delay: Duration,
}

impl Default for ReaderDataLifecycleQos {
    fn default() -> Self {
        Self {
            autopurge_nowriter_samples_delay: Duration::INFINITE,
            autopurge_disposed_samples_delay: Duration::INFINITE,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct TransportPriorityQos {
    pub value: i32,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct LifespanQos {
    pub duration: Duration,
}

impl Default for LifespanQos {
    fn default() -> Self {
        Self {
            duration: Duration::INFINITE,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct DurabilityServiceQos {
    pub service_cleanup_delay: Duration,
    pub history_kind: HistoryKind,
    pub history_depth: i32,
    pub max_samples: i32,
    pub max_instances: i32,
    pub max_samples_per_instance: i32,
}

impl Default for DurabilityServiceQos {
    fn default() -> Self {
        Self {
            service_cleanup_delay: Duration::ZERO,
            history_kind: HistoryKind::KeepLast,
            history_depth: 1,
            max_samples: LENGTH_UNLIMITED,
            max_instances: LENGTH_UNLIMITED,
            max_samples_per_instance: LENGTH_UNLIMITED,
        }
    }
}

/// Core fixed-size offered DataWriter QoS subset used for RxO compatibility & validation.
/// Default matches OMG DDS 1.4 §2.2.3.12 (`ReliabilityKind::Reliable`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct OfferedEndpointQos {
    pub durability: DurabilityQos,
    pub presentation: PresentationQos,
    pub deadline: DeadlineQos,
    pub latency_budget: LatencyBudgetQos,
    pub ownership: OwnershipQos,
    pub ownership_strength: OwnershipStrengthQos,
    pub liveliness: LivelinessQos,
    pub reliability: ReliabilityQos,
    pub destination_order: DestinationOrderQos,
    pub history: HistoryQos,
    pub resource_limits: ResourceLimitsQos,
    pub lifespan: LifespanQos,
    pub transport_priority: TransportPriorityQos,
    pub durability_service: DurabilityServiceQos,
}

impl Default for OfferedEndpointQos {
    fn default() -> Self {
        Self {
            durability: DurabilityQos::default(),
            presentation: PresentationQos::default(),
            deadline: DeadlineQos::default(),
            latency_budget: LatencyBudgetQos::default(),
            ownership: OwnershipQos::default(),
            ownership_strength: OwnershipStrengthQos::default(),
            liveliness: LivelinessQos::default(),
            reliability: ReliabilityQos::default_writer(),
            destination_order: DestinationOrderQos::default(),
            history: HistoryQos::default(),
            resource_limits: ResourceLimitsQos::default(),
            lifespan: LifespanQos::default(),
            transport_priority: TransportPriorityQos::default(),
            durability_service: DurabilityServiceQos::default(),
        }
    }
}

/// Core fixed-size requested DataReader QoS subset used for RxO compatibility & validation.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct RequestedEndpointQos {
    pub durability: DurabilityQos,
    pub presentation: PresentationQos,
    pub deadline: DeadlineQos,
    pub latency_budget: LatencyBudgetQos,
    pub ownership: OwnershipQos,
    pub liveliness: LivelinessQos,
    pub time_based_filter: TimeBasedFilterQos,
    pub reliability: ReliabilityQos,
    pub destination_order: DestinationOrderQos,
    pub history: HistoryQos,
    pub resource_limits: ResourceLimitsQos,
}

/// Outcome of a DDS 1.4 §2.2.3 Request-vs-Offered (RxO) compatibility check.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct RxoResult {
    pub compatible: bool,
    pub incompatible_policy_mask: u32,
    pub first_incompatible: QosPolicyId,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
const fn validate_resource_and_history(
    history: HistoryQos,
    limits: ResourceLimitsQos,
) -> DdsResult<()> {
    if history.depth <= 0 && matches!(history.kind, HistoryKind::KeepLast) {
        return Err(ReturnCode::InconsistentPolicy);
    }
    if limits.max_samples != LENGTH_UNLIMITED && limits.max_samples <= 0 {
        return Err(ReturnCode::InconsistentPolicy);
    }
    if limits.max_instances != LENGTH_UNLIMITED && limits.max_instances <= 0 {
        return Err(ReturnCode::InconsistentPolicy);
    }
    if limits.max_samples_per_instance != LENGTH_UNLIMITED && limits.max_samples_per_instance <= 0 {
        return Err(ReturnCode::InconsistentPolicy);
    }
    if limits.max_samples != LENGTH_UNLIMITED
        && limits.max_samples_per_instance != LENGTH_UNLIMITED
        && limits.max_samples < limits.max_samples_per_instance
    {
        return Err(ReturnCode::InconsistentPolicy);
    }
    if matches!(history.kind, HistoryKind::KeepLast)
        && limits.max_samples_per_instance != LENGTH_UNLIMITED
        && history.depth > limits.max_samples_per_instance
    {
        return Err(ReturnCode::InconsistentPolicy);
    }
    if matches!(history.kind, HistoryKind::KeepLast)
        && limits.max_samples != LENGTH_UNLIMITED
        && history.depth > limits.max_samples
    {
        return Err(ReturnCode::InconsistentPolicy);
    }
    Ok(())
}

/// Validates self-consistency of offered writer QoS per DDS 1.4 §2.2.3.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const fn validate_writer_qos(qos: &OfferedEndpointQos) -> DdsResult<()> {
    if !qos.deadline.period.is_valid()
        || !qos.latency_budget.duration.is_valid()
        || !qos.liveliness.lease_duration.is_valid()
        || !qos.reliability.max_blocking_time.is_valid()
        || !qos.lifespan.duration.is_valid()
        || !qos.durability_service.service_cleanup_delay.is_valid()
    {
        return Err(ReturnCode::BadParameter);
    }
    if let Err(e) = validate_resource_and_history(qos.history, qos.resource_limits) {
        return Err(e);
    }
    let ds_hist = HistoryQos {
        kind: qos.durability_service.history_kind,
        depth: qos.durability_service.history_depth,
    };
    let ds_lim = ResourceLimitsQos {
        max_samples: qos.durability_service.max_samples,
        max_instances: qos.durability_service.max_instances,
        max_samples_per_instance: qos.durability_service.max_samples_per_instance,
    };
    validate_resource_and_history(ds_hist, ds_lim)
}

/// Validates self-consistency of requested reader QoS per DDS 1.4 §2.2.3
/// (notably `TIME_BASED_FILTER.minimum_separation <= DEADLINE.period`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const fn validate_reader_qos(qos: &RequestedEndpointQos) -> DdsResult<()> {
    if !qos.deadline.period.is_valid()
        || !qos.latency_budget.duration.is_valid()
        || !qos.liveliness.lease_duration.is_valid()
        || !qos.time_based_filter.minimum_separation.is_valid()
        || !qos.reliability.max_blocking_time.is_valid()
    {
        return Err(ReturnCode::BadParameter);
    }
    if matches!(
        qos.time_based_filter
            .minimum_separation
            .cmp_duration(qos.deadline.period),
        Ordering::Greater
    ) {
        return Err(ReturnCode::InconsistentPolicy);
    }
    validate_resource_and_history(qos.history, qos.resource_limits)
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn spec_durability_rank(k: DurabilityKind) -> int {
        match k {
            DurabilityKind::Volatile => 0int,
            DurabilityKind::TransientLocal => 1int,
            DurabilityKind::Transient => 2int,
            DurabilityKind::Persistent => 3int,
        }
    }

    pub open spec fn spec_pres_rank(k: PresentationAccessScope) -> int {
        match k {
            PresentationAccessScope::Instance => 0int,
            PresentationAccessScope::Topic => 1int,
            PresentationAccessScope::Group => 2int,
        }
    }

    pub open spec fn spec_live_rank(k: LivelinessKind) -> int {
        match k {
            LivelinessKind::Automatic => 0int,
            LivelinessKind::ManualByParticipant => 1int,
            LivelinessKind::ManualByTopic => 2int,
        }
    }

    pub open spec fn spec_rel_rank(k: ReliabilityKind) -> int {
        match k {
            ReliabilityKind::BestEffort => 0int,
            ReliabilityKind::Reliable => 1int,
        }
    }

    pub open spec fn spec_ord_rank(k: DestinationOrderKind) -> int {
        match k {
            DestinationOrderKind::ByReceptionTimestamp => 0int,
            DestinationOrderKind::BySourceTimestamp => 1int,
        }
    }

    pub open spec fn spec_dur_le(a: Duration, b: Duration) -> bool {
        if a.spec_is_infinite() {
            b.spec_is_infinite()
        } else if b.spec_is_infinite() {
            true
        } else {
            a.sec < b.sec || (a.sec == b.sec && a.nanosec <= b.nanosec)
        }
    }

    pub open spec fn spec_rxo_ok(o: OfferedEndpointQos, r: RequestedEndpointQos) -> bool {
        spec_durability_rank(o.durability.kind) >= spec_durability_rank(r.durability.kind)
            && spec_pres_rank(o.presentation.access_scope) >= spec_pres_rank(r.presentation.access_scope)
            && (!r.presentation.coherent_access || o.presentation.coherent_access)
            && (!r.presentation.ordered_access || o.presentation.ordered_access)
            && spec_dur_le(o.deadline.period, r.deadline.period)
            && spec_dur_le(o.latency_budget.duration, r.latency_budget.duration)
            && (o.ownership.kind == r.ownership.kind)
            && spec_live_rank(o.liveliness.kind) >= spec_live_rank(r.liveliness.kind)
            && spec_dur_le(o.liveliness.lease_duration, r.liveliness.lease_duration)
            && spec_rel_rank(o.reliability.kind) >= spec_rel_rank(r.reliability.kind)
            && spec_ord_rank(o.destination_order.kind) >= spec_ord_rank(r.destination_order.kind)
    }

    proof fn lemma_rxo_bit_mask(
        b2: bool, b3: bool, b4: bool, b5: bool, b6: bool, b8: bool, b11: bool, b12: bool, m: u32
    )
        requires
            m == ((if b2 { 1u32 << 2 } else { 0u32 })
                | (if b3 { 1u32 << 3 } else { 0u32 })
                | (if b4 { 1u32 << 4 } else { 0u32 })
                | (if b5 { 1u32 << 5 } else { 0u32 })
                | (if b6 { 1u32 << 6 } else { 0u32 })
                | (if b8 { 1u32 << 8 } else { 0u32 })
                | (if b11 { 1u32 << 11 } else { 0u32 })
                | (if b12 { 1u32 << 12 } else { 0u32 })),
        ensures
            (m == 0u32) <==> (!b2 && !b3 && !b4 && !b5 && !b6 && !b8 && !b11 && !b12),
            ((m & (1u32 << 2)) != 0u32) <==> b2,
            ((m & (1u32 << 3)) != 0u32) <==> b3,
            ((m & (1u32 << 4)) != 0u32) <==> b4,
            ((m & (1u32 << 5)) != 0u32) <==> b5,
            ((m & (1u32 << 6)) != 0u32) <==> b6,
            ((m & (1u32 << 8)) != 0u32) <==> b8,
            ((m & (1u32 << 11)) != 0u32) <==> b11,
            ((m & (1u32 << 12)) != 0u32) <==> b12,
    {
        assert((m == 0u32) <==> (!b2 && !b3 && !b4 && !b5 && !b6 && !b8 && !b11 && !b12)) by (bit_vector)
            requires m == ((if b2 { 1u32 << 2 } else { 0u32 }) | (if b3 { 1u32 << 3 } else { 0u32 })
                | (if b4 { 1u32 << 4 } else { 0u32 }) | (if b5 { 1u32 << 5 } else { 0u32 })
                | (if b6 { 1u32 << 6 } else { 0u32 }) | (if b8 { 1u32 << 8 } else { 0u32 })
                | (if b11 { 1u32 << 11 } else { 0u32 }) | (if b12 { 1u32 << 12 } else { 0u32 }));
        assert(((m & (1u32 << 2)) != 0u32) <==> b2) by (bit_vector)
            requires m == ((if b2 { 1u32 << 2 } else { 0u32 }) | (if b3 { 1u32 << 3 } else { 0u32 })
                | (if b4 { 1u32 << 4 } else { 0u32 }) | (if b5 { 1u32 << 5 } else { 0u32 })
                | (if b6 { 1u32 << 6 } else { 0u32 }) | (if b8 { 1u32 << 8 } else { 0u32 })
                | (if b11 { 1u32 << 11 } else { 0u32 }) | (if b12 { 1u32 << 12 } else { 0u32 }));
        assert(((m & (1u32 << 3)) != 0u32) <==> b3) by (bit_vector)
            requires m == ((if b2 { 1u32 << 2 } else { 0u32 }) | (if b3 { 1u32 << 3 } else { 0u32 })
                | (if b4 { 1u32 << 4 } else { 0u32 }) | (if b5 { 1u32 << 5 } else { 0u32 })
                | (if b6 { 1u32 << 6 } else { 0u32 }) | (if b8 { 1u32 << 8 } else { 0u32 })
                | (if b11 { 1u32 << 11 } else { 0u32 }) | (if b12 { 1u32 << 12 } else { 0u32 }));
        assert(((m & (1u32 << 4)) != 0u32) <==> b4) by (bit_vector)
            requires m == ((if b2 { 1u32 << 2 } else { 0u32 }) | (if b3 { 1u32 << 3 } else { 0u32 })
                | (if b4 { 1u32 << 4 } else { 0u32 }) | (if b5 { 1u32 << 5 } else { 0u32 })
                | (if b6 { 1u32 << 6 } else { 0u32 }) | (if b8 { 1u32 << 8 } else { 0u32 })
                | (if b11 { 1u32 << 11 } else { 0u32 }) | (if b12 { 1u32 << 12 } else { 0u32 }));
        assert(((m & (1u32 << 5)) != 0u32) <==> b5) by (bit_vector)
            requires m == ((if b2 { 1u32 << 2 } else { 0u32 }) | (if b3 { 1u32 << 3 } else { 0u32 })
                | (if b4 { 1u32 << 4 } else { 0u32 }) | (if b5 { 1u32 << 5 } else { 0u32 })
                | (if b6 { 1u32 << 6 } else { 0u32 }) | (if b8 { 1u32 << 8 } else { 0u32 })
                | (if b11 { 1u32 << 11 } else { 0u32 }) | (if b12 { 1u32 << 12 } else { 0u32 }));
        assert(((m & (1u32 << 6)) != 0u32) <==> b6) by (bit_vector)
            requires m == ((if b2 { 1u32 << 2 } else { 0u32 }) | (if b3 { 1u32 << 3 } else { 0u32 })
                | (if b4 { 1u32 << 4 } else { 0u32 }) | (if b5 { 1u32 << 5 } else { 0u32 })
                | (if b6 { 1u32 << 6 } else { 0u32 }) | (if b8 { 1u32 << 8 } else { 0u32 })
                | (if b11 { 1u32 << 11 } else { 0u32 }) | (if b12 { 1u32 << 12 } else { 0u32 }));
        assert(((m & (1u32 << 8)) != 0u32) <==> b8) by (bit_vector)
            requires m == ((if b2 { 1u32 << 2 } else { 0u32 }) | (if b3 { 1u32 << 3 } else { 0u32 })
                | (if b4 { 1u32 << 4 } else { 0u32 }) | (if b5 { 1u32 << 5 } else { 0u32 })
                | (if b6 { 1u32 << 6 } else { 0u32 }) | (if b8 { 1u32 << 8 } else { 0u32 })
                | (if b11 { 1u32 << 11 } else { 0u32 }) | (if b12 { 1u32 << 12 } else { 0u32 }));
        assert(((m & (1u32 << 11)) != 0u32) <==> b11) by (bit_vector)
            requires m == ((if b2 { 1u32 << 2 } else { 0u32 }) | (if b3 { 1u32 << 3 } else { 0u32 })
                | (if b4 { 1u32 << 4 } else { 0u32 }) | (if b5 { 1u32 << 5 } else { 0u32 })
                | (if b6 { 1u32 << 6 } else { 0u32 }) | (if b8 { 1u32 << 8 } else { 0u32 })
                | (if b11 { 1u32 << 11 } else { 0u32 }) | (if b12 { 1u32 << 12 } else { 0u32 }));
        assert(((m & (1u32 << 12)) != 0u32) <==> b12) by (bit_vector)
            requires m == ((if b2 { 1u32 << 2 } else { 0u32 }) | (if b3 { 1u32 << 3 } else { 0u32 })
                | (if b4 { 1u32 << 4 } else { 0u32 }) | (if b5 { 1u32 << 5 } else { 0u32 })
                | (if b6 { 1u32 << 6 } else { 0u32 }) | (if b8 { 1u32 << 8 } else { 0u32 })
                | (if b11 { 1u32 << 11 } else { 0u32 }) | (if b12 { 1u32 << 12 } else { 0u32 }));
    }
}

/// Checks full DDS 1.4 §2.2.3 Request-vs-Offered compatibility across all 8 RxO policies:
/// `DURABILITY`, `PRESENTATION`, `DEADLINE`, `LATENCY_BUDGET`, `OWNERSHIP`, `LIVELINESS`,
/// `RELIABILITY`, and `DESTINATION_ORDER`.
///
/// Precondition: callers should validate endpoints via [`validate_writer_qos`] and
/// [`validate_reader_qos`] prior to matching.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret.compatible <==> spec_rxo_ok(*offered, *requested),
        ret.compatible <==> (ret.incompatible_policy_mask == 0u32),
        ret.compatible <==> (ret.first_incompatible == QosPolicyId::Invalid),
        ((ret.incompatible_policy_mask & (1u32 << 2)) != 0u32)
            <==> (spec_durability_rank(offered.durability.kind) < spec_durability_rank(requested.durability.kind)),
        ((ret.incompatible_policy_mask & (1u32 << 6)) != 0u32)
            <==> (offered.ownership.kind != requested.ownership.kind),
        ((ret.incompatible_policy_mask & (1u32 << 11)) != 0u32)
            <==> (spec_rel_rank(offered.reliability.kind) < spec_rel_rank(requested.reliability.kind)),
        ((ret.incompatible_policy_mask & (1u32 << 12)) != 0u32)
            <==> (spec_ord_rank(offered.destination_order.kind) < spec_ord_rank(requested.destination_order.kind)),
))]
pub const fn check_rxo_compatibility(
    offered: &OfferedEndpointQos,
    requested: &RequestedEndpointQos,
) -> RxoResult {
    let b_dur = (offered.durability.kind as u8) < (requested.durability.kind as u8);
    let b_pres = !((offered.presentation.access_scope as u8)
        >= (requested.presentation.access_scope as u8)
        && (!requested.presentation.coherent_access || offered.presentation.coherent_access)
        && (!requested.presentation.ordered_access || offered.presentation.ordered_access));
    let b_dl = matches!(
        offered
            .deadline
            .period
            .cmp_duration(requested.deadline.period),
        Ordering::Greater
    );
    let b_lat = matches!(
        offered
            .latency_budget
            .duration
            .cmp_duration(requested.latency_budget.duration),
        Ordering::Greater
    );
    let b_own = (offered.ownership.kind as u8) != (requested.ownership.kind as u8);
    let b_liv = !((offered.liveliness.kind as u8) >= (requested.liveliness.kind as u8)
        && !matches!(
            offered
                .liveliness
                .lease_duration
                .cmp_duration(requested.liveliness.lease_duration),
            Ordering::Greater
        ));
    let b_rel = (offered.reliability.kind as u8) < (requested.reliability.kind as u8);
    let b_ord = (offered.destination_order.kind as u8) < (requested.destination_order.kind as u8);

    let mask: u32 = (if b_dur { 1u32 << 2 } else { 0 })
        | (if b_pres { 1u32 << 3 } else { 0 })
        | (if b_dl { 1u32 << 4 } else { 0 })
        | (if b_lat { 1u32 << 5 } else { 0 })
        | (if b_own { 1u32 << 6 } else { 0 })
        | (if b_liv { 1u32 << 8 } else { 0 })
        | (if b_rel { 1u32 << 11 } else { 0 })
        | (if b_ord { 1u32 << 12 } else { 0 });

    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_rxo_bit_mask(b_dur, b_pres, b_dl, b_lat, b_own, b_liv, b_rel, b_ord, mask);
    }

    let first = if b_dur {
        QosPolicyId::Durability
    } else if b_pres {
        QosPolicyId::Presentation
    } else if b_dl {
        QosPolicyId::Deadline
    } else if b_lat {
        QosPolicyId::LatencyBudget
    } else if b_own {
        QosPolicyId::Ownership
    } else if b_liv {
        QosPolicyId::Liveliness
    } else if b_rel {
        QosPolicyId::Reliability
    } else if b_ord {
        QosPolicyId::DestinationOrder
    } else {
        QosPolicyId::Invalid
    };

    RxoResult {
        compatible: mask == 0,
        incompatible_policy_mask: mask,
        first_incompatible: first,
    }
}

/// Decodes one UTF-8 scalar `char` (as `u32` codepoint) and its byte length (`1..=4`) at `bytes[idx..]`.
/// Returns `(0, 0)` on EOF or malformed UTF-8 (flat sentinel avoids `Option` branching in CBMC/Aeneas).
const fn utf8_char_at(bytes: &[u8], idx: usize) -> (u32, usize) {
    if idx >= bytes.len() {
        return (0, 0);
    }
    let b0 = bytes[idx];
    if b0 < 0x80 {
        return (b0 as u32, 1);
    }
    if idx + 1 >= bytes.len() {
        return (0, 0);
    }
    let b1 = bytes[idx + 1];
    if (b1 & 0xC0) != 0x80 {
        return (0, 0);
    }
    if matches!(b0, 0xC2..=0xDF) {
        let cp = (((b0 & 0x1F) as u32) << 6) | ((b1 & 0x3F) as u32);
        return (cp, 2);
    }
    if idx + 2 >= bytes.len() {
        return (0, 0);
    }
    let b2 = bytes[idx + 2];
    if (b2 & 0xC0) != 0x80 {
        return (0, 0);
    }
    if matches!(b0, 0xE0..=0xEF) {
        let cp = (((b0 & 0x0F) as u32) << 12) | (((b1 & 0x3F) as u32) << 6) | ((b2 & 0x3F) as u32);
        if cp >= 0x800 && !matches!(cp, 0xD800..=0xDFFF) {
            return (cp, 3);
        }
        return (0, 0);
    }
    if idx + 3 < bytes.len() && matches!(b0, 0xF0..=0xF4) && (bytes[idx + 3] & 0xC0) == 0x80 {
        let b3 = bytes[idx + 3];
        let cp = (((b0 & 0x07) as u32) << 18)
            | (((b1 & 0x3F) as u32) << 12)
            | (((b2 & 0x3F) as u32) << 6)
            | ((b3 & 0x3F) as u32);
        if matches!(cp, 0x10000..=0x10FFFF) {
            return (cp, 4);
        }
    }
    (0, 0)
}

/// Matches a POSIX `[...]` bracket expression starting just after `[` against codepoint `ch`.
/// Returns `(matched, next_pat_idx)` or `(false, 0)` if unclosed/invalid (`next_pat_idx == 0`).
const fn match_bracket_class(pat: &[u8], start: usize, ch: u32) -> (bool, usize) {
    let mut i = start;
    if i >= pat.len() {
        return (false, 0);
    }
    let negate = pat[i] == b'!' || pat[i] == b'^';
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    let mut next_idx: usize = 0;
    let mut invalid = false;
    while i < pat.len() && next_idx == 0 && !invalid {
        if pat[i] == b']' && !first {
            next_idx = i + 1;
        } else {
            first = false;
            let (lo, lo_len) = utf8_char_at(pat, i);
            if lo_len == 0 {
                invalid = true;
            } else {
                let after_lo = i + lo_len;
                if after_lo + 1 < pat.len() && pat[after_lo] == b'-' && pat[after_lo + 1] != b']' {
                    let (hi, hi_len) = utf8_char_at(pat, after_lo + 1);
                    if hi_len == 0 {
                        invalid = true;
                    } else {
                        if lo <= ch && ch <= hi {
                            matched = true;
                        }
                        i = after_lo + 1 + hi_len;
                    }
                } else {
                    if ch == lo {
                        matched = true;
                    }
                    i = after_lo;
                }
            }
        }
    }
    if next_idx == 0 {
        (false, 0)
    } else {
        (if negate { !matched } else { matched }, next_idx)
    }
}

/// Non-allocating, non-recursive UTF-8 POSIX `fnmatch` glob matcher supporting `*`, Unicode-char `?`,
/// and `[abc]` / `[a-z]` / `[!a-z]` bracket expressions (DDS 1.4 §2.2.3.13).
const fn glob_matches(pat: &[u8], text: &[u8]) -> bool {
    const NO_STAR: usize = usize::MAX;
    let mut pi: usize = 0;
    let mut ti: usize = 0;
    let mut star_pi: usize = NO_STAR;
    let mut star_ti: usize = 0;
    let mut failed = false;

    while ti < text.len() && !failed {
        let (tch, tlen) = utf8_char_at(text, ti);
        if tlen == 0 {
            failed = true;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = pi;
            star_ti = ti;
            pi += 1;
        } else if pi < pat.len() && pat[pi] == b'?' {
            pi += 1;
            ti += tlen;
        } else {
            let mut advanced = false;
            if pi < pat.len() && pat[pi] == b'[' {
                let (ok, next_pi) = match_bracket_class(pat, pi + 1, tch);
                if next_pi != 0 {
                    if ok {
                        pi = next_pi;
                        ti += tlen;
                        advanced = true;
                    }
                } else if tch == b'[' as u32 {
                    pi += 1;
                    ti += tlen;
                    advanced = true;
                }
            } else if pi < pat.len() {
                let (pch, plen) = utf8_char_at(pat, pi);
                if plen != 0 && pch == tch {
                    pi += plen;
                    ti += tlen;
                    advanced = true;
                }
            }
            if !advanced {
                if star_pi != NO_STAR {
                    let (_, st_len) = utf8_char_at(text, star_ti);
                    if st_len == 0 {
                        failed = true;
                    } else {
                        star_ti += st_len;
                        ti = star_ti;
                        pi = star_pi + 1;
                    }
                } else {
                    failed = true;
                }
            }
        }
    }
    if failed {
        return false;
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Evaluates whether two partition name patterns match per DDS 1.4 §2.2.3.13
/// (symmetric POSIX `fnmatch` matching; see `SPEC-007` in `BUGS.md`).
#[must_use]
pub fn partition_matches(offered_name: &str, requested_name: &str) -> bool {
    let a = offered_name.as_bytes();
    let b = requested_name.as_bytes();
    glob_matches(a, b) || glob_matches(b, a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_qos_valid_and_rxo_compatible() {
        let off = OfferedEndpointQos::default();
        assert_eq!(off.reliability.kind, ReliabilityKind::Reliable);
        let req = RequestedEndpointQos::default();
        assert_eq!(req.reliability.kind, ReliabilityKind::BestEffort);
        assert_eq!(validate_writer_qos(&off), Ok(()));
        assert_eq!(validate_reader_qos(&req), Ok(()));
        let rxo = check_rxo_compatibility(&off, &req);
        assert!(rxo.compatible);
        assert_eq!(rxo.incompatible_policy_mask, 0);
        assert_eq!(rxo.first_incompatible, QosPolicyId::Invalid);
    }

    #[test]
    fn validation_catches_inconsistent_policies() {
        let mut w = OfferedEndpointQos::default();
        w.deadline.period = Duration {
            sec: -5,
            nanosec: 0,
        };
        assert_eq!(validate_writer_qos(&w), Err(ReturnCode::BadParameter));

        let mut w2 = OfferedEndpointQos::default();
        w2.history.depth = 0;
        assert_eq!(
            validate_writer_qos(&w2),
            Err(ReturnCode::InconsistentPolicy)
        );

        let mut w3 = OfferedEndpointQos::default();
        w3.resource_limits.max_samples = 0;
        assert_eq!(
            validate_writer_qos(&w3),
            Err(ReturnCode::InconsistentPolicy)
        );

        let mut w4 = OfferedEndpointQos::default();
        w4.resource_limits.max_instances = 0;
        assert_eq!(
            validate_writer_qos(&w4),
            Err(ReturnCode::InconsistentPolicy)
        );

        let mut w5 = OfferedEndpointQos::default();
        w5.resource_limits.max_samples_per_instance = 0;
        assert_eq!(
            validate_writer_qos(&w5),
            Err(ReturnCode::InconsistentPolicy)
        );

        let mut w6 = OfferedEndpointQos::default();
        w6.resource_limits.max_samples = 4;
        w6.resource_limits.max_samples_per_instance = 8;
        assert_eq!(
            validate_writer_qos(&w6),
            Err(ReturnCode::InconsistentPolicy)
        );

        let mut w7 = OfferedEndpointQos::default();
        w7.history.depth = 10;
        w7.resource_limits.max_samples_per_instance = 5;
        assert_eq!(
            validate_writer_qos(&w7),
            Err(ReturnCode::InconsistentPolicy)
        );

        let mut w7b = OfferedEndpointQos::default();
        w7b.history.depth = 10;
        w7b.resource_limits.max_samples = 5;
        assert_eq!(
            validate_writer_qos(&w7b),
            Err(ReturnCode::InconsistentPolicy)
        );

        let mut w8 = OfferedEndpointQos::default();
        w8.durability_service.history_depth = 0;
        assert_eq!(
            validate_writer_qos(&w8),
            Err(ReturnCode::InconsistentPolicy)
        );

        let mut r = RequestedEndpointQos::default();
        r.time_based_filter.minimum_separation = Duration {
            sec: -1,
            nanosec: 0,
        };
        assert_eq!(validate_reader_qos(&r), Err(ReturnCode::BadParameter));

        let mut r2 = RequestedEndpointQos::default();
        r2.deadline.period = Duration::new(1, 0).unwrap();
        r2.time_based_filter.minimum_separation = Duration::new(2, 0).unwrap();
        assert_eq!(
            validate_reader_qos(&r2),
            Err(ReturnCode::InconsistentPolicy)
        );

        let _ = (
            EntityFactoryQos::default(),
            WriterDataLifecycleQos::default(),
            ReaderDataLifecycleQos::default(),
            TransportPriorityQos::default(),
            LifespanQos::default(),
            OwnershipStrengthQos::default(),
        );
    }

    #[test]
    fn rxo_detects_all_8_incompatible_policies() {
        let off = OfferedEndpointQos {
            durability: DurabilityQos {
                kind: DurabilityKind::Volatile,
            },
            presentation: PresentationQos {
                access_scope: PresentationAccessScope::Instance,
                coherent_access: false,
                ordered_access: false,
            },
            deadline: DeadlineQos {
                period: Duration::new(5, 0).unwrap(),
            },
            latency_budget: LatencyBudgetQos {
                duration: Duration::new(2, 0).unwrap(),
            },
            ownership: OwnershipQos {
                kind: OwnershipKind::Shared,
            },
            liveliness: LivelinessQos {
                kind: LivelinessKind::Automatic,
                lease_duration: Duration::new(10, 0).unwrap(),
            },
            reliability: ReliabilityQos {
                kind: ReliabilityKind::BestEffort,
                ..Default::default()
            },
            destination_order: DestinationOrderQos {
                kind: DestinationOrderKind::ByReceptionTimestamp,
            },
            ..Default::default()
        };
        let req = RequestedEndpointQos {
            durability: DurabilityQos {
                kind: DurabilityKind::TransientLocal,
            },
            presentation: PresentationQos {
                access_scope: PresentationAccessScope::Topic,
                coherent_access: true,
                ordered_access: true,
            },
            deadline: DeadlineQos {
                period: Duration::new(1, 0).unwrap(),
            },
            latency_budget: LatencyBudgetQos {
                duration: Duration::ZERO,
            },
            ownership: OwnershipQos {
                kind: OwnershipKind::Exclusive,
            },
            liveliness: LivelinessQos {
                kind: LivelinessKind::ManualByTopic,
                lease_duration: Duration::new(2, 0).unwrap(),
            },
            reliability: ReliabilityQos {
                kind: ReliabilityKind::Reliable,
                ..Default::default()
            },
            destination_order: DestinationOrderQos {
                kind: DestinationOrderKind::BySourceTimestamp,
            },
            ..Default::default()
        };

        let res = check_rxo_compatibility(&off, &req);
        assert!(!res.compatible);
        assert_eq!(res.first_incompatible, QosPolicyId::Durability);
        for id in [
            QosPolicyId::Durability,
            QosPolicyId::Presentation,
            QosPolicyId::Deadline,
            QosPolicyId::LatencyBudget,
            QosPolicyId::Ownership,
            QosPolicyId::Liveliness,
            QosPolicyId::Reliability,
            QosPolicyId::DestinationOrder,
        ] {
            assert_ne!(res.incompatible_policy_mask & (1u32 << (id as u32)), 0);
        }

        let mut r_pres = RequestedEndpointQos::default();
        r_pres.presentation.access_scope = PresentationAccessScope::Group;
        assert_eq!(
            check_rxo_compatibility(&off, &r_pres).first_incompatible,
            QosPolicyId::Presentation
        );
        let mut r_dl = RequestedEndpointQos::default();
        r_dl.deadline.period = Duration::new(1, 0).unwrap();
        assert_eq!(
            check_rxo_compatibility(&off, &r_dl).first_incompatible,
            QosPolicyId::Deadline
        );
        let mut r_lat = RequestedEndpointQos {
            latency_budget: LatencyBudgetQos {
                duration: Duration::ZERO,
            },
            ..Default::default()
        };
        assert_eq!(
            check_rxo_compatibility(&off, &r_lat).first_incompatible,
            QosPolicyId::LatencyBudget
        );
        let mut r_own = RequestedEndpointQos {
            latency_budget: off.latency_budget,
            ..Default::default()
        };
        r_own.ownership.kind = OwnershipKind::Exclusive;
        assert_eq!(
            check_rxo_compatibility(&off, &r_own).first_incompatible,
            QosPolicyId::Ownership
        );
        let mut o_excl = off;
        o_excl.ownership.kind = OwnershipKind::Exclusive;
        let r_shared = RequestedEndpointQos {
            latency_budget: off.latency_budget,
            ..Default::default()
        };
        let own_res = check_rxo_compatibility(&o_excl, &r_shared);
        assert!(!own_res.compatible);
        assert_eq!(own_res.first_incompatible, QosPolicyId::Ownership);
        assert_eq!(
            own_res.incompatible_policy_mask,
            1u32 << (QosPolicyId::Ownership as u32)
        );
        let mut r_liv = RequestedEndpointQos {
            latency_budget: off.latency_budget,
            ..Default::default()
        };
        r_liv.liveliness.kind = LivelinessKind::ManualByParticipant;
        assert_eq!(
            check_rxo_compatibility(&off, &r_liv).first_incompatible,
            QosPolicyId::Liveliness
        );
        let mut r_rel = RequestedEndpointQos {
            latency_budget: off.latency_budget,
            ..Default::default()
        };
        r_rel.reliability.kind = ReliabilityKind::Reliable;
        assert_eq!(
            check_rxo_compatibility(&off, &r_rel).first_incompatible,
            QosPolicyId::Reliability
        );
        let mut r_ord = RequestedEndpointQos {
            latency_budget: off.latency_budget,
            ..Default::default()
        };
        r_ord.destination_order.kind = DestinationOrderKind::BySourceTimestamp;
        assert_eq!(
            check_rxo_compatibility(&off, &r_ord).first_incompatible,
            QosPolicyId::DestinationOrder
        );
        r_lat.latency_budget.duration = Duration::new(2, 0).unwrap();
        assert!(check_rxo_compatibility(&off, &r_lat).compatible);
    }

    #[test]
    fn partition_wildcard_utf8_and_brackets() {
        assert!(partition_matches("sensors", "sensors"));
        assert!(partition_matches("sensors/*", "sensors/lidar"));
        assert!(partition_matches("sensors/lidar", "sensors/*"));
        assert!(partition_matches("a?c", "abc"));
        // Unicode char ? matches single codepoint (2-, 3-, and 4-byte UTF-8)
        assert!(partition_matches("?", "é"));
        assert!(partition_matches("?", "€"));
        assert!(partition_matches("?", "😀"));
        assert!(!partition_matches("??", "é"));
        assert!(partition_matches("€*", "€100"));
        assert!(partition_matches("😀", "😀"));
        // POSIX character classes
        assert!(partition_matches("node[0-9]", "node5"));
        assert!(!partition_matches("node[0-9]", "nodea"));
        assert!(partition_matches("node[!0-9]", "nodea"));
        assert!(partition_matches("x[abc]*", "xbzzz"));
        assert!(partition_matches("*[0-9]", "foo9"));
        assert!(!partition_matches("*[0-9]", "foox"));
        assert!(partition_matches("[", "["));
        assert!(!glob_matches(b"[\xff]", b"a"));
        assert!(!glob_matches(b"[a-\xff]", b"a"));
        assert!(!glob_matches(b"?", b"\xc3"));
        assert!(!glob_matches(b"?", b"\xc3\x28"));
        assert!(!glob_matches(b"?", b"\xe2\x82"));
        assert!(!glob_matches(b"?", b"\xe2\x82\x28"));
        assert!(!glob_matches(b"?", b"\xed\xa0\x80"));
        assert!(!glob_matches(b"?", b"\xf0\x9f\x98\x28"));
        assert!(!glob_matches(b"?", b"\xf4\x90\x80\x80"));
        assert_eq!(utf8_char_at(b"", 0), (0, 0));
        assert!(partition_matches("*", ""));
        assert!(partition_matches("a*b*c", "axxxbyyyc"));
        assert!(!partition_matches("a*c", "ab"));
        assert!(!partition_matches("sensors", "actuators"));
        assert!(!glob_matches(b"?", b"\xff"));
        assert!(!glob_matches(b"*a", b"\xff"));
    }
}
