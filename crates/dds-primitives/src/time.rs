// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! Normative DDS 1.4 `Duration_t` and `Time_t` (`dds_dcps.idl` lines 31–53) plus
//! RTPS 2.5 `Time_t` (`seconds: i32, fraction: u32`) conversions.

#![forbid(unsafe_code)]

use crate::error::{DdsResult, ReturnCode};
use core::cmp::Ordering;
#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const NANOS_PER_SEC: u64 = 1_000_000_000;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DURATION_INFINITE_SEC: i32 = 0x7fff_ffff;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DURATION_INFINITE_NSEC: u32 = 0x7fff_ffff;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RTPS_DURATION_INFINITE_FRAC: u32 = 0xffff_ffff;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TIME_INVALID_SEC: i32 = -1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TIME_INVALID_NSEC: u32 = 0xffff_ffff;

/// Normative DDS 1.4 `Duration_t` (`sec: i32, nanosec: u32`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(C)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Duration {
    pub sec: i32,
    pub nanosec: u32,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl Duration {
        pub open spec fn spec_is_infinite(self) -> bool {
            self.sec == DURATION_INFINITE_SEC && self.nanosec == DURATION_INFINITE_NSEC
        }

        pub open spec fn spec_is_finite_valid(self) -> bool {
            self.sec >= 0i32 && self.nanosec < 1_000_000_000u32
        }

        pub open spec fn spec_is_valid(self) -> bool {
            self.spec_is_infinite() || self.spec_is_finite_valid()
        }

        pub open spec fn spec_nanos(self) -> int {
            (self.sec as int) * 1_000_000_000int + (self.nanosec as int)
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Duration {
    pub const ZERO: Self = Self { sec: 0, nanosec: 0 };
    pub const INFINITE: Self = Self {
        sec: DURATION_INFINITE_SEC,
        nanosec: DURATION_INFINITE_NSEC,
    };

    /// Constructs a normalized non-negative [`Duration`].
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(d) => d.spec_is_finite_valid()
                    && d.sec == sec && d.nanosec == nanosec
                    && sec >= 0i32 && nanosec < 1_000_000_000u32,
                Err(rc) => rc == ReturnCode::BadParameter
                    && (sec < 0i32 || nanosec >= 1_000_000_000u32),
            }
    ))]
    pub const fn new(sec: i32, nanosec: u32) -> DdsResult<Self> {
        if sec < 0 || nanosec >= 1_000_000_000 {
            Err(ReturnCode::BadParameter)
        } else {
            Ok(Self { sec, nanosec })
        }
    }

    /// Constructs a [`Duration`] from milliseconds.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(d) => d.spec_is_finite_valid()
                    && d.spec_nanos() == (ms as int) * 1_000_000int,
                Err(rc) => rc == ReturnCode::BadParameter
                    && (ms / 1_000u64) > (i32::MAX as u64),
            }
    ))]
    pub const fn from_millis(ms: u64) -> DdsResult<Self> {
        let secs = ms / 1_000;
        let rem_ms = ms % 1_000;
        if secs > i32::MAX as u64 {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            sec: secs as i32,
            nanosec: (rem_ms as u32) * 1_000_000,
        })
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret <==> self.spec_is_infinite()
    ))]
    pub const fn is_infinite(self) -> bool {
        self.sec == DURATION_INFINITE_SEC && self.nanosec == DURATION_INFINITE_NSEC
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret <==> self.spec_is_valid()
    ))]
    pub const fn is_valid(self) -> bool {
        self.is_infinite() || (self.sec >= 0 && self.nanosec < 1_000_000_000)
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret <==> (self.sec == 0i32 && self.nanosec == 0u32)
    ))]
    pub const fn is_zero(self) -> bool {
        self.sec == 0 && self.nanosec == 0
    }

    /// Converts a valid finite duration to `u64` nanoseconds (`None` if infinite or invalid).
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Some(ns) => self.spec_is_finite_valid() && ns as int == self.spec_nanos(),
                None => !self.spec_is_finite_valid(),
            }
    ))]
    pub const fn to_nanos(self) -> Option<u64> {
        if self.sec < 0 || self.nanosec >= 1_000_000_000 {
            None
        } else {
            Some((self.sec as u64) * NANOS_PER_SEC + (self.nanosec as u64))
        }
    }

    /// Total, overflow-safe addition validating both operands and saturating to [`Duration::INFINITE`].
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(d) => self.spec_is_valid() && other.spec_is_valid() && d.spec_is_valid()
                    && ((self.spec_is_infinite() || other.spec_is_infinite()) ==> d.spec_is_infinite())
                    && ((self.spec_is_finite_valid() && other.spec_is_finite_valid())
                        ==> (d.spec_is_finite_valid() && d.spec_nanos() == self.spec_nanos() + other.spec_nanos())),
                Err(rc) => (rc == ReturnCode::BadParameter && (!self.spec_is_valid() || !other.spec_is_valid()))
                    || (rc == ReturnCode::OutOfResources && self.spec_is_finite_valid() && other.spec_is_finite_valid()
                        && self.spec_nanos() + other.spec_nanos() > (i32::MAX as int) * 1_000_000_000int + 999_999_999int),
            }
    ))]
    pub const fn checked_add(self, other: Self) -> DdsResult<Self> {
        if !self.is_valid() || !other.is_valid() {
            return Err(ReturnCode::BadParameter);
        }
        if self.is_infinite() || other.is_infinite() {
            return Ok(Self::INFINITE);
        }
        let ns = (self.nanosec as u64) + (other.nanosec as u64);
        let carry = (ns / NANOS_PER_SEC) as i64;
        let rem_ns = (ns % NANOS_PER_SEC) as u32;
        let total_sec = (self.sec as i64) + (other.sec as i64) + carry;
        if total_sec > i32::MAX as i64 {
            Err(ReturnCode::OutOfResources)
        } else {
            Ok(Self {
                sec: total_sec as i32,
                nanosec: rem_ns,
            })
        }
    }

    /// Encodes as RTPS 2.5 wire `(seconds: i32, fraction: u32)` mapping `INFINITE` to `(0x7fffffff, 0xffffffff)`.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(pair) => self.spec_is_valid()
                    && (self.spec_is_infinite() <==> (pair.0 == DURATION_INFINITE_SEC && pair.1 == RTPS_DURATION_INFINITE_FRAC)),
                Err(rc) => rc == ReturnCode::BadParameter && !self.spec_is_valid(),
            }
    ))]
    pub const fn to_rtps_wire(self) -> DdsResult<(i32, u32)> {
        if !self.is_valid() {
            return Err(ReturnCode::BadParameter);
        }
        if self.is_infinite() {
            return Ok((DURATION_INFINITE_SEC, RTPS_DURATION_INFINITE_FRAC));
        }
        let num = (self.nanosec as u64) * 0x1_0000_0000u64 + (NANOS_PER_SEC / 2);
        let frac = (num / NANOS_PER_SEC) as u32;
        Ok((self.sec, frac))
    }

    /// Decodes RTPS 2.5 wire `(seconds, fraction)` into [`Duration`].
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(d) => d.spec_is_valid(),
                Err(rc) => rc == ReturnCode::BadParameter && sec < 0i32,
            }
    ))]
    pub const fn from_rtps_wire(sec: i32, fraction: u32) -> DdsResult<Self> {
        if sec < 0 {
            return Err(ReturnCode::BadParameter);
        }
        if sec == DURATION_INFINITE_SEC && fraction == RTPS_DURATION_INFINITE_FRAC {
            return Ok(Self::INFINITE);
        }
        let ns = ((fraction as u64) * NANOS_PER_SEC + 0x8000_0000u64) / 0x1_0000_0000u64;
        if ns >= NANOS_PER_SEC {
            if sec == i32::MAX {
                Ok(Self {
                    sec: i32::MAX,
                    nanosec: 999_999_999,
                })
            } else {
                Ok(Self {
                    sec: sec + 1,
                    nanosec: 0,
                })
            }
        } else {
            Ok(Self {
                sec,
                nanosec: ns as u32,
            })
        }
    }

    /// Lexicographic ordering treating `INFINITE` as strictly greater than every finite valid duration.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            (ret == Ordering::Greater) <==> (
                if self.spec_is_infinite() {
                    !other.spec_is_infinite()
                } else if other.spec_is_infinite() {
                    false
                } else {
                    self.sec > other.sec || (self.sec == other.sec && self.nanosec > other.nanosec)
                }
            )
    ))]
    pub const fn cmp_duration(self, other: Self) -> Ordering {
        if self.is_infinite() && other.is_infinite() {
            Ordering::Equal
        } else if self.is_infinite() {
            Ordering::Greater
        } else if other.is_infinite() || self.sec < other.sec {
            Ordering::Less
        } else if self.sec > other.sec {
            Ordering::Greater
        } else if self.nanosec < other.nanosec {
            Ordering::Less
        } else if self.nanosec > other.nanosec {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }
}

impl Ord for Duration {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_duration(*other)
    }
}

impl PartialOrd for Duration {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Normative DDS 1.4 `Time_t` (`sec: i32, nanosec: u32`) and RTPS 2.5 `Time_t` converter.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(C)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Time {
    pub sec: i32,
    pub nanosec: u32,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl Time {
        pub open spec fn spec_is_valid(self) -> bool {
            self.sec >= 0i32 && self.nanosec < 1_000_000_000u32
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Time {
    pub const ZERO: Self = Self { sec: 0, nanosec: 0 };
    pub const INVALID: Self = Self {
        sec: TIME_INVALID_SEC,
        nanosec: TIME_INVALID_NSEC,
    };

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(t) => t.spec_is_valid() && t.sec == sec && t.nanosec == nanosec,
                Err(rc) => rc == ReturnCode::BadParameter && (sec < 0i32 || nanosec >= 1_000_000_000u32),
            }
    ))]
    pub const fn new(sec: i32, nanosec: u32) -> DdsResult<Self> {
        if sec < 0 || nanosec >= 1_000_000_000 {
            Err(ReturnCode::BadParameter)
        } else {
            Ok(Self { sec, nanosec })
        }
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret <==> self.spec_is_valid()
    ))]
    pub const fn is_valid(self) -> bool {
        self.sec >= 0 && self.nanosec < 1_000_000_000
    }

    /// Converts valid [`Time`] nanoseconds `0..10^9` into RTPS 2.5 32-bit fractional seconds.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(frac) => self.spec_is_valid()
                    && (frac as int) == (((self.nanosec as int) * 0x1_0000_0000int + 500_000_000int) / 1_000_000_000int),
                Err(rc) => rc == ReturnCode::BadParameter && !self.spec_is_valid(),
            }
    ))]
    pub const fn to_rtps_fraction(self) -> DdsResult<u32> {
        if !self.is_valid() {
            return Err(ReturnCode::BadParameter);
        }
        let num = (self.nanosec as u64) * 0x1_0000_0000u64 + (NANOS_PER_SEC / 2);
        let frac = num / NANOS_PER_SEC;
        Ok(frac as u32)
    }

    /// Converts finite RTPS 2.5 `(seconds, fraction)` to [`Time`], rejecting `TIME_INVALID` and `TIME_INFINITE`.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(t) => t.spec_is_valid()
                    && !(sec == DURATION_INFINITE_SEC && fraction == RTPS_DURATION_INFINITE_FRAC),
                Err(rc) => rc == ReturnCode::BadParameter
                    && (sec < 0i32 || (sec == DURATION_INFINITE_SEC && fraction == RTPS_DURATION_INFINITE_FRAC)),
            }
    ))]
    pub const fn from_rtps(sec: i32, fraction: u32) -> DdsResult<Self> {
        if sec < 0 || (sec == DURATION_INFINITE_SEC && fraction == RTPS_DURATION_INFINITE_FRAC) {
            return Err(ReturnCode::BadParameter);
        }
        let ns = ((fraction as u64) * NANOS_PER_SEC + 0x8000_0000u64) / 0x1_0000_0000u64;
        if ns >= NANOS_PER_SEC {
            if sec == i32::MAX {
                Ok(Self {
                    sec: i32::MAX,
                    nanosec: 999_999_999,
                })
            } else {
                Ok(Self {
                    sec: sec + 1,
                    nanosec: 0,
                })
            }
        } else {
            Ok(Self {
                sec,
                nanosec: ns as u32,
            })
        }
    }

    #[must_use]
    pub const fn cmp_time(self, other: Self) -> Ordering {
        if self.sec < other.sec {
            Ordering::Less
        } else if self.sec > other.sec {
            Ordering::Greater
        } else if self.nanosec < other.nanosec {
            Ordering::Less
        } else if self.nanosec > other.nanosec {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }
}

impl Ord for Time {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_time(*other)
    }
}

impl PartialOrd for Time {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_validation_arithmetic_and_ordering() {
        assert!(Duration::ZERO.is_zero());
        assert!(Duration::ZERO.is_valid());
        assert!(Duration::INFINITE.is_infinite());
        assert!(Duration::INFINITE.is_valid());
        assert_eq!(Duration::INFINITE.to_nanos(), None);
        assert_eq!(Duration::new(-1, 0), Err(ReturnCode::BadParameter));
        assert_eq!(
            Duration::new(0, 1_000_000_000),
            Err(ReturnCode::BadParameter)
        );
        // Invalid negative/out-of-range durations must be rejected by checked_add
        let invalid_neg = Duration {
            sec: i32::MIN,
            nanosec: 0,
        };
        assert_eq!(
            invalid_neg.checked_add(invalid_neg),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            Duration::ZERO.checked_add(invalid_neg),
            Err(ReturnCode::BadParameter)
        );

        let d_max_ms = Duration::from_millis((i32::MAX as u64) * 1_000).unwrap();
        assert_eq!(
            d_max_ms,
            Duration {
                sec: i32::MAX,
                nanosec: 0
            }
        );
        assert_eq!(
            Duration::from_millis(((i32::MAX as u64) + 1) * 1_000),
            Err(ReturnCode::BadParameter)
        );
        let d1 = Duration::new(1, 600_000_000).unwrap();
        let d2 = Duration::from_millis(2500).unwrap();
        assert_eq!(
            d2,
            Duration {
                sec: 2,
                nanosec: 500_000_000
            }
        );
        assert_eq!(
            d1.checked_add(d2).unwrap(),
            Duration {
                sec: 4,
                nanosec: 100_000_000
            }
        );
        assert_eq!(
            d1.checked_add(Duration::INFINITE).unwrap(),
            Duration::INFINITE
        );
        assert_eq!(
            Duration::from_millis(u64::MAX),
            Err(ReturnCode::BadParameter)
        );
        let max_fin = Duration::new(i32::MAX, 999_999_999).unwrap();
        assert_eq!(
            max_fin.checked_add(Duration::new(1, 0).unwrap()),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(d1.to_nanos(), Some(1_600_000_000));
        assert!(Duration::ZERO < d1);
        assert!(d1 < d2);
        assert!(d2 < Duration::INFINITE);
        assert_eq!(Duration::INFINITE.cmp(&Duration::INFINITE), Ordering::Equal);
        assert!(Duration::INFINITE > d1);
        assert!(Duration { sec: 1, nanosec: 1 } < Duration { sec: 1, nanosec: 2 });
        assert!(Duration { sec: 1, nanosec: 2 } > Duration { sec: 1, nanosec: 1 });
        assert_eq!(d1.cmp(&d1), Ordering::Equal);

        // RTPS wire Duration round-trips including INFINITE and boundary rounding
        assert_eq!(invalid_neg.to_rtps_wire(), Err(ReturnCode::BadParameter));
        assert_eq!(
            Duration::INFINITE.to_rtps_wire().unwrap(),
            (DURATION_INFINITE_SEC, RTPS_DURATION_INFINITE_FRAC)
        );
        assert_eq!(
            Duration::from_rtps_wire(DURATION_INFINITE_SEC, RTPS_DURATION_INFINITE_FRAC).unwrap(),
            Duration::INFINITE
        );
        assert_eq!(
            Duration::from_rtps_wire(-1, 0),
            Err(ReturnCode::BadParameter)
        );
        let (ws, wf) = d2.to_rtps_wire().unwrap();
        assert_eq!(Duration::from_rtps_wire(ws, wf).unwrap(), d2);
        assert_eq!(
            Duration::from_rtps_wire(5, u32::MAX).unwrap(),
            Duration::new(6, 0).unwrap()
        );
        assert_eq!(
            Duration::from_rtps_wire(i32::MAX, u32::MAX - 1).unwrap(),
            Duration::new(i32::MAX, 999_999_999).unwrap()
        );
    }

    #[test]
    fn time_and_rtps_fraction() {
        assert!(!Time::INVALID.is_valid());
        assert!(Time::ZERO.is_valid());
        assert_eq!(Time::new(-1, 0), Err(ReturnCode::BadParameter));
        assert_eq!(Time::new(0, 1_000_000_000), Err(ReturnCode::BadParameter));
        assert_eq!(
            Time::INVALID.to_rtps_fraction(),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(Time::from_rtps(-1, 0), Err(ReturnCode::BadParameter));
        assert_eq!(
            Time::from_rtps(DURATION_INFINITE_SEC, RTPS_DURATION_INFINITE_FRAC),
            Err(ReturnCode::BadParameter)
        );

        let t = Time::new(10, 500_000_000).unwrap();
        let frac = t.to_rtps_fraction().unwrap();
        assert_eq!(frac, 0x8000_0000);
        let rt = Time::from_rtps(10, frac).unwrap();
        assert_eq!(rt, t);

        // Max fraction rounds up to next second cleanly without exceeding 999_999_999
        assert_eq!(
            Time::from_rtps(5, u32::MAX).unwrap(),
            Time { sec: 6, nanosec: 0 }
        );
        assert_eq!(
            Time::from_rtps(i32::MAX, u32::MAX - 1).unwrap(),
            Time {
                sec: i32::MAX,
                nanosec: 999_999_999
            }
        );
        let t_max_ns = Time::new(0, 999_999_999).unwrap();
        assert!(t_max_ns.to_rtps_fraction().unwrap() > 0);
        assert!(Time::ZERO < t);
        assert!(t > Time::ZERO);
        assert!(Time { sec: 1, nanosec: 1 } < Time { sec: 1, nanosec: 2 });
        assert!(Time { sec: 1, nanosec: 2 } > Time { sec: 1, nanosec: 1 });
        assert_eq!(t.cmp(&t), Ordering::Equal);
    }
}
