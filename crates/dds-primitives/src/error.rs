// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! Normative OMG DDS 1.4 `ReturnCode_t` (`dds_dcps.idl` lines 59–71).

#![forbid(unsafe_code)]

#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

/// Convenience result alias returning [`ReturnCode`] on error.
pub type DdsResult<T> = Result<T, ReturnCode>;

/// Normative DDS 1.4 `ReturnCode_t` values (`dds_dcps.idl`).
#[must_use]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(i32)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ReturnCode {
    Ok = 0,
    Error = 1,
    Unsupported = 2,
    BadParameter = 3,
    PreconditionNotMet = 4,
    OutOfResources = 5,
    NotEnabled = 6,
    ImmutablePolicy = 7,
    InconsistentPolicy = 8,
    AlreadyDeleted = 9,
    Timeout = 10,
    NoData = 11,
    IllegalOperation = 12,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl ReturnCode {
        /// Ghost integer discriminant mapping for `ReturnCode`.
        pub open spec fn spec_code(self) -> i32 {
            match self {
                ReturnCode::Ok => 0i32,
                ReturnCode::Error => 1i32,
                ReturnCode::Unsupported => 2i32,
                ReturnCode::BadParameter => 3i32,
                ReturnCode::PreconditionNotMet => 4i32,
                ReturnCode::OutOfResources => 5i32,
                ReturnCode::NotEnabled => 6i32,
                ReturnCode::ImmutablePolicy => 7i32,
                ReturnCode::InconsistentPolicy => 8i32,
                ReturnCode::AlreadyDeleted => 9i32,
                ReturnCode::Timeout => 10i32,
                ReturnCode::NoData => 11i32,
                ReturnCode::IllegalOperation => 12i32,
            }
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl ReturnCode {
    /// Converts this return code to the normative `i32` ABI integer (`0..=12`).
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            ret == self.spec_code(),
            0i32 <= ret && ret <= 12i32,
            (ret == 0i32) <==> (self == ReturnCode::Ok),
    ))]
    pub const fn as_i32(self) -> i32 {
        match self {
            Self::Ok => 0,
            Self::Error => 1,
            Self::Unsupported => 2,
            Self::BadParameter => 3,
            Self::PreconditionNotMet => 4,
            Self::OutOfResources => 5,
            Self::NotEnabled => 6,
            Self::ImmutablePolicy => 7,
            Self::InconsistentPolicy => 8,
            Self::AlreadyDeleted => 9,
            Self::Timeout => 10,
            Self::NoData => 11,
            Self::IllegalOperation => 12,
        }
    }

    /// Converts an `i32` ABI integer back to [`ReturnCode`], returning `None` if out of `0..=12`.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Some(rc) => rc.spec_code() == code && 0i32 <= code && code <= 12i32,
                None => code < 0i32 || code > 12i32,
            },
    ))]
    pub const fn from_i32(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::Ok),
            1 => Some(Self::Error),
            2 => Some(Self::Unsupported),
            3 => Some(Self::BadParameter),
            4 => Some(Self::PreconditionNotMet),
            5 => Some(Self::OutOfResources),
            6 => Some(Self::NotEnabled),
            7 => Some(Self::ImmutablePolicy),
            8 => Some(Self::InconsistentPolicy),
            9 => Some(Self::AlreadyDeleted),
            10 => Some(Self::Timeout),
            11 => Some(Self::NoData),
            12 => Some(Self::IllegalOperation),
            _ => None,
        }
    }

    /// Human-readable canonical OMG identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "RETCODE_OK",
            Self::Error => "RETCODE_ERROR",
            Self::Unsupported => "RETCODE_UNSUPPORTED",
            Self::BadParameter => "RETCODE_BAD_PARAMETER",
            Self::PreconditionNotMet => "RETCODE_PRECONDITION_NOT_MET",
            Self::OutOfResources => "RETCODE_OUT_OF_RESOURCES",
            Self::NotEnabled => "RETCODE_NOT_ENABLED",
            Self::ImmutablePolicy => "RETCODE_IMMUTABLE_POLICY",
            Self::InconsistentPolicy => "RETCODE_INCONSISTENT_POLICY",
            Self::AlreadyDeleted => "RETCODE_ALREADY_DELETED",
            Self::Timeout => "RETCODE_TIMEOUT",
            Self::NoData => "RETCODE_NO_DATA",
            Self::IllegalOperation => "RETCODE_ILLEGAL_OPERATION",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_code_roundtrip_and_names() {
        for v in 0..=12 {
            let rc = ReturnCode::from_i32(v).expect("valid return code");
            assert_eq!(rc.as_i32(), v);
            assert!(rc.as_str().starts_with("RETCODE_"));
        }
        assert_eq!(ReturnCode::from_i32(-1), None);
        assert_eq!(ReturnCode::from_i32(13), None);
    }
}
