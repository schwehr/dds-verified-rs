// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! Normative OMG DDS 1.4 status bitmasks (`dds_dcps.idl` lines 80–92) and sample state masks.

#![forbid(unsafe_code)]

#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

/// Bitmask of DDS communication statuses (`StatusKind` / `StatusMask` in `dds_dcps.idl`).
///
/// Note (`SPEC-003`): Normative `dds_dcps.idl` and `monitoring_dds_status.idl` both omit
/// bit positions `3` and `4`, jumping from `1 << 2` to `1 << 5`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(transparent)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct StatusMask(pub u32);

/// Individual normative `StatusKind` constants.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct StatusKind;

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl StatusKind {
    pub const INCONSISTENT_TOPIC: StatusMask = StatusMask(1 << 0);
    pub const OFFERED_DEADLINE_MISSED: StatusMask = StatusMask(1 << 1);
    pub const REQUESTED_DEADLINE_MISSED: StatusMask = StatusMask(1 << 2);
    pub const OFFERED_INCOMPATIBLE_QOS: StatusMask = StatusMask(1 << 5);
    pub const REQUESTED_INCOMPATIBLE_QOS: StatusMask = StatusMask(1 << 6);
    pub const SAMPLE_LOST: StatusMask = StatusMask(1 << 7);
    pub const SAMPLE_REJECTED: StatusMask = StatusMask(1 << 8);
    pub const DATA_ON_READERS: StatusMask = StatusMask(1 << 9);
    pub const DATA_AVAILABLE: StatusMask = StatusMask(1 << 10);
    pub const LIVELINESS_LOST: StatusMask = StatusMask(1 << 11);
    pub const LIVELINESS_CHANGED: StatusMask = StatusMask(1 << 12);
    pub const PUBLICATION_MATCHED: StatusMask = StatusMask(1 << 13);
    pub const SUBSCRIPTION_MATCHED: StatusMask = StatusMask(1 << 14);

    /// Union of all 13 normative `StatusKind` bits (`0x7fe7`).
    pub const ALL: StatusMask = StatusMask(
        (1 << 0)
            | (1 << 1)
            | (1 << 2)
            | (1 << 5)
            | (1 << 6)
            | (1 << 7)
            | (1 << 8)
            | (1 << 9)
            | (1 << 10)
            | (1 << 11)
            | (1 << 12)
            | (1 << 13)
            | (1 << 14),
    );
    pub const NONE: StatusMask = StatusMask(0);
}

#[cfg(verus_keep_ghost)]
verus! {
    proof fn lemma_mask_and_not(raw: u32)
        ensures ((raw & 0x7fe7u32) & !0x7fe7u32) == 0u32
    {
        assert(((raw & 0x7fe7u32) & !0x7fe7u32) == 0u32) by (bit_vector);
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl StatusMask {
    #[must_use]
    pub const fn from_raw(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret.0 == (self.0 | other.0)
    ))]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret.0 == (self.0 & other.0)
    ))]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret == ((self.0 & other.0) != 0u32)
    ))]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Masks out undefined bit positions (including omitted bits `3`, `4`, and `>= 15`).
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            ret.0 == (self.0 & 0x7fe7u32),
            (ret.0 & !0x7fe7u32) == 0u32,
    ))]
    pub const fn normalized(self) -> Self {
        let masked = self.0 & 0x7fe7u32;
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_mask_and_not(self.0);
        }
        Self(masked)
    }
}

/// Normative DDS 1.4 `SampleStateMask` (`READ_SAMPLE_STATE`, `NOT_READ_SAMPLE_STATE`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(transparent)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct SampleStateMask(pub u32);

impl SampleStateMask {
    pub const READ: Self = Self(1 << 0);
    pub const NOT_READ: Self = Self(1 << 1);
    pub const ANY: Self = Self((1 << 0) | (1 << 1));

    #[must_use]
    pub const fn matches(self, state: Self) -> bool {
        (self.0 & state.0) != 0
    }

    #[must_use]
    pub const fn normalized(self) -> Self {
        Self(self.0 & Self::ANY.0)
    }
}

/// Normative DDS 1.4 `ViewStateMask` (`NEW_VIEW_STATE`, `NOT_NEW_VIEW_STATE`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(transparent)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ViewStateMask(pub u32);

impl ViewStateMask {
    pub const NEW: Self = Self(1 << 0);
    pub const NOT_NEW: Self = Self(1 << 1);
    pub const ANY: Self = Self((1 << 0) | (1 << 1));

    #[must_use]
    pub const fn matches(self, state: Self) -> bool {
        (self.0 & state.0) != 0
    }

    #[must_use]
    pub const fn normalized(self) -> Self {
        Self(self.0 & Self::ANY.0)
    }
}

/// Normative DDS 1.4 `InstanceStateMask` (`ALIVE`, `NOT_ALIVE_DISPOSED`, `NOT_ALIVE_NO_WRITERS`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(transparent)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct InstanceStateMask(pub u32);

impl InstanceStateMask {
    pub const ALIVE: Self = Self(1 << 0);
    pub const NOT_ALIVE_DISPOSED: Self = Self(1 << 1);
    pub const NOT_ALIVE_NO_WRITERS: Self = Self(1 << 2);
    pub const NOT_ALIVE: Self = Self((1 << 1) | (1 << 2));
    pub const ANY: Self = Self((1 << 0) | (1 << 1) | (1 << 2));

    #[must_use]
    pub const fn matches(self, state: Self) -> bool {
        (self.0 & state.0) != 0
    }

    #[must_use]
    pub const fn normalized(self) -> Self {
        Self(self.0 & Self::ANY.0)
    }
}

/// Normative DDS 1.4 `SampleRejectedStatusKind`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u32)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum SampleRejectedStatusKind {
    NotRejected = 0,
    RejectedByInstancesLimit = 1,
    RejectedBySamplesLimit = 2,
    RejectedBySamplesPerInstanceLimit = 3,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_mask_normative_bits() {
        assert_eq!(StatusKind::ALL.raw(), 0x7fe7);
        assert!(!StatusKind::ALL.intersects(StatusMask(1 << 3)));
        assert!(!StatusKind::ALL.intersects(StatusMask(1 << 4)));
        let combined = StatusKind::DATA_AVAILABLE.union(StatusKind::LIVELINESS_CHANGED);
        assert!(combined.intersects(StatusKind::DATA_AVAILABLE));
        assert_eq!(
            combined.intersection(StatusKind::DATA_AVAILABLE),
            StatusKind::DATA_AVAILABLE
        );
        assert_eq!(
            StatusMask::from_raw(0xffff_ffff).normalized(),
            StatusKind::ALL
        );
        assert_eq!(StatusKind::NONE.raw(), 0);
    }

    #[test]
    fn sample_view_instance_masks() {
        assert!(SampleStateMask::ANY.matches(SampleStateMask::READ));
        assert!(SampleStateMask::ANY.matches(SampleStateMask::NOT_READ));
        assert!(!SampleStateMask::READ.matches(SampleStateMask::NOT_READ));
        assert_eq!(SampleStateMask(0xffff).normalized(), SampleStateMask::ANY);
        assert!(ViewStateMask::ANY.matches(ViewStateMask::NEW));
        assert!(!ViewStateMask::NEW.matches(ViewStateMask::NOT_NEW));
        assert_eq!(ViewStateMask(0xffff).normalized(), ViewStateMask::ANY);
        assert!(InstanceStateMask::NOT_ALIVE.matches(InstanceStateMask::NOT_ALIVE_DISPOSED));
        assert!(!InstanceStateMask::ALIVE.matches(InstanceStateMask::NOT_ALIVE_NO_WRITERS));
        assert_eq!(
            InstanceStateMask(0xffff).normalized(),
            InstanceStateMask::ANY
        );
        assert_eq!(SampleRejectedStatusKind::NotRejected as u32, 0);
    }
}
