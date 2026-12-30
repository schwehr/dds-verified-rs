// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! Normative RTPS 2.5 `SequenceNumber_t` and `SequenceNumberSet` / `FragmentNumberSet` bitmaps
//! (`formal/22-09-01` §8.3.5.5, §9.4.2.6, §9.4.2.8).

#![forbid(unsafe_code)]

use crate::error::{DdsResult, ReturnCode};
use core::cmp::Ordering;
#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

/// Normative RTPS 2.5 `SequenceNumber_t { high: i32, low: u32 }` (`value = high * 2^32 + low`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(C)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct SequenceNumber {
    pub high: i32,
    pub low: u32,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl SequenceNumber {
        pub open spec fn spec_val(self) -> int {
            (self.high as int) * 0x1_0000_0000int + (self.low as int)
        }
    }

    proof fn lemma_i64_split(v: i64, high: i32, low: u32)
        requires
            high == (v >> 32) as i32,
            low == v as u32,
        ensures
            (high as int) * 0x1_0000_0000int + (low as int) == v as int,
    {
        assert((((v >> 32) as i32) as i64) * 0x1_0000_0000i64 + ((v as u32) as i64) == v) by (bit_vector);
    }

    proof fn lemma_shift_ge_2(shift_amt: u32)
        requires
            1u32 <= shift_amt && shift_amt <= 31u32,
        ensures
            (1u32 << shift_amt) >= 2u32,
    {
        assert((1u32 << shift_amt) >= 2u32) by (bit_vector)
            requires 1u32 <= shift_amt && shift_amt <= 31u32;
    }

    proof fn lemma_set_bit(word: u32, bit: u32)
        requires bit < 32u32,
        ensures ((word | (1u32 << bit)) & (1u32 << bit)) != 0u32,
    {
        assert(((word | (1u32 << bit)) & (1u32 << bit)) != 0u32) by (bit_vector)
            requires bit < 32u32;
    }

    proof fn lemma_clear_bit(word: u32, bit: u32)
        requires bit < 32u32,
        ensures ((word & !(1u32 << bit)) & (1u32 << bit)) == 0u32,
    {
        assert(((word & !(1u32 << bit)) & (1u32 << bit)) == 0u32) by (bit_vector)
            requires bit < 32u32;
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl SequenceNumber {
    pub const UNKNOWN: Self = Self { high: -1, low: 0 };
    pub const ZERO: Self = Self { high: 0, low: 0 };
    pub const ONE: Self = Self { high: 0, low: 1 };

    #[must_use]
    pub const fn new(high: i32, low: u32) -> Self {
        Self { high, low }
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret as int == self.spec_val()
    ))]
    pub const fn to_i64(self) -> i64 {
        (self.high as i64) * 0x1_0000_0000i64 + (self.low as i64)
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret.spec_val() == v as int
    ))]
    pub const fn from_i64(v: i64) -> Self {
        #[allow(clippy::cast_possible_truncation)]
        let high = {
            #[cfg(verus_keep_ghost)]
            let h = #[verifier::truncate]
            ((v >> 32) as i32);
            #[cfg(not(verus_keep_ghost))]
            let h = (v >> 32) as i32;
            h
        };
        #[allow(clippy::cast_possible_truncation)]
        let low = {
            #[cfg(verus_keep_ghost)]
            let l = #[verifier::truncate]
            (v as u32);
            #[cfg(not(verus_keep_ghost))]
            let l = v as u32;
            l
        };
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_i64_split(v, high, low);
        }
        Self { high, low }
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret <==> (self.high == -1i32 && self.low == 0u32)
    ))]
    pub const fn is_unknown(self) -> bool {
        self.high == -1 && self.low == 0
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret <==> self.spec_val() > 0int
    ))]
    pub const fn is_positive(self) -> bool {
        self.high > 0 || (self.high == 0 && self.low > 0)
    }

    /// Returns `self + 1`, failing with [`ReturnCode::OutOfResources`] on `i64::MAX`.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(n) => n.spec_val() == self.spec_val() + 1,
                Err(rc) => rc == ReturnCode::OutOfResources && self.spec_val() == i64::MAX as int,
            }
    ))]
    pub const fn checked_next(self) -> DdsResult<Self> {
        if self.high == i32::MAX && self.low == u32::MAX {
            Err(ReturnCode::OutOfResources)
        } else if self.low == u32::MAX {
            Ok(Self {
                high: self.high + 1,
                low: 0,
            })
        } else {
            Ok(Self {
                high: self.high,
                low: self.low + 1,
            })
        }
    }

    /// Adds a non-negative offset `delta` without overflow.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(n) => n.spec_val() == self.spec_val() + (delta as int),
                Err(rc) => rc == ReturnCode::OutOfResources
                    && self.spec_val() + (delta as int) > i64::MAX as int,
            }
    ))]
    pub const fn checked_add_u32(self, delta: u32) -> DdsResult<Self> {
        let cur = self.to_i64();
        match cur.checked_add(delta as i64) {
            Some(next) => Ok(Self::from_i64(next)),
            None => Err(ReturnCode::OutOfResources),
        }
    }

    #[must_use]
    pub const fn cmp_sn(self, other: Self) -> Ordering {
        if self.high < other.high {
            Ordering::Less
        } else if self.high > other.high {
            Ordering::Greater
        } else if self.low < other.low {
            Ordering::Less
        } else if self.low > other.low {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }
}

impl Ord for SequenceNumber {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_sn(*other)
    }
}

impl PartialOrd for SequenceNumber {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Normative RTPS 2.5 §9.4.2.6 `SequenceNumberSet` (up to 256 bits, MSB-first per 32-bit word).
///
/// Fields are encapsulated so `num_bits <= 256` is an unbreakable type invariant.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct SequenceNumberSet {
    base: SequenceNumber,
    num_bits: u32,
    bitmap: [u32; 8],
}

#[cfg(verus_keep_ghost)]
verus! {
    impl SequenceNumberSet {
        pub closed spec fn spec_valid(&self) -> bool {
            self.num_bits <= 256u32
        }

        pub closed spec fn spec_base(&self) -> SequenceNumber {
            self.base
        }

        pub closed spec fn spec_num_bits(&self) -> u32 {
            self.num_bits
        }

        pub open spec fn spec_bit_mask(bit_idx: u32) -> u32 {
            1u32 << (31u32 - (bit_idx % 32u32))
        }

        pub closed spec fn spec_has_offset(&self, offset: u32) -> bool {
            offset < self.num_bits
                && offset < 256u32
                && (self.bitmap[(offset / 32u32) as int] & Self::spec_bit_mask(offset)) != 0u32
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl SequenceNumberSet {
    /// Creates an empty `SequenceNumberSet` anchored at `base`.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            ret.spec_valid(),
            ret.spec_base() == base,
            ret.spec_num_bits() == 0u32,
    ))]
    pub const fn new(base: SequenceNumber) -> Self {
        Self {
            base,
            num_bits: 0,
            bitmap: [0u32; 8],
        }
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret == self.spec_base()
    ))]
    pub const fn base(&self) -> SequenceNumber {
        self.base
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret == self.spec_num_bits()
    ))]
    pub const fn num_bits(&self) -> u32 {
        self.num_bits
    }

    #[must_use]
    pub const fn bitmap(&self) -> &[u32; 8] {
        &self.bitmap
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_valid(),
        ensures ret@.len() <= 8usize,
    ))]
    pub fn words(&self) -> &[u32] {
        let n = self.num_words();
        &self.bitmap[..n]
    }

    /// Creates a validated RTPS 2.5 §9.4.2.6 `SequenceNumberSet` from wire parts
    /// (`base >= 1`, `num_bits <= 256`, `base + num_bits - 1 <= i64::MAX`, `words.len() == ceil(num_bits/32)`),
    /// clearing any trailing unused padding bits in the final word.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(s) => s.spec_valid()
                    && s.spec_base() == base
                    && s.spec_num_bits() == num_bits
                    && base.spec_val() > 0int
                    && num_bits <= 256u32
                    && words.len() as int == (num_bits as int + 31int) / 32int,
                Err(rc) => rc == ReturnCode::BadParameter,
            }
    ))]
    pub fn from_parts(base: SequenceNumber, num_bits: u32, words: &[u32]) -> DdsResult<Self> {
        if !base.is_positive() || num_bits > 256 {
            return Err(ReturnCode::BadParameter);
        }
        if num_bits > 0 && base.to_i64().checked_add((num_bits - 1) as i64).is_none() {
            return Err(ReturnCode::BadParameter);
        }
        let expected_words = num_bits.div_ceil(32) as usize;
        if words.len() != expected_words {
            return Err(ReturnCode::BadParameter);
        }
        let mut bitmap = [0u32; 8];
        let mut i: usize = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                i <= expected_words,
                expected_words <= 8,
                words.len() == expected_words,
            decreases expected_words - i
        ))]
        while i < expected_words {
            bitmap[i] = words[i];
            i += 1;
        }
        if num_bits > 0 {
            let rem = num_bits % 32;
            if rem != 0 {
                let last_idx = expected_words - 1;
                let shift_amt = 32 - rem;
                #[cfg(verus_keep_ghost)]
                proof! {
                    lemma_shift_ge_2(shift_amt);
                }
                let mask = !((1u32 << shift_amt) - 1);
                bitmap[last_idx] &= mask;
            }
        }
        Ok(Self {
            base,
            num_bits,
            bitmap,
        })
    }

    /// Number of 32-bit `bitmap` words serialized on the wire (`ceil(num_bits / 32)`).
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_valid(),
        ensures
            ret <= 8usize,
            ret as int == (self.spec_num_bits() as int + 31) / 32,
    ))]
    pub const fn num_words(&self) -> usize {
        let clamped = if self.num_bits > 256 {
            256
        } else {
            self.num_bits
        };
        clamped.div_ceil(32) as usize
    }

    /// Inserts `sn` into this set if `base <= sn < base + 256`, extending `num_bits` if needed.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_valid(),
        ensures
            final(self).spec_valid(),
            final(self).spec_base() == old(self).spec_base(),
            match ret {
                Ok(()) => {
                    let d = sn.spec_val() - old(self).spec_base().spec_val();
                    0 <= d && d < 256
                        && final(self).spec_has_offset(d as u32)
                        && (final(self).spec_num_bits() as int)
                            == (if d + 1int > (old(self).spec_num_bits() as int) {
                                d + 1int
                            } else {
                                old(self).spec_num_bits() as int
                            })
                }
                Err(rc) => rc == ReturnCode::BadParameter
                    && final(self).spec_num_bits() == old(self).spec_num_bits(),
            }
    ))]
    pub fn insert(&mut self, sn: SequenceNumber) -> DdsResult<()> {
        let delta = sn.to_i64().checked_sub(self.base.to_i64());
        let Some(d) = delta else {
            return Err(ReturnCode::BadParameter);
        };
        #[allow(clippy::manual_range_contains)]
        if d < 0 || d >= 256 {
            return Err(ReturnCode::BadParameter);
        }
        let idx = d as u32;
        let word = (idx / 32) as usize;
        let bit = 31u32 - (idx % 32);
        #[cfg(verus_keep_ghost)]
        let prev_w = self.bitmap[word];
        self.bitmap[word] |= 1u32 << bit;
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_set_bit(prev_w, bit);
        }
        if idx + 1 > self.num_bits {
            self.num_bits = idx + 1;
        }
        Ok(())
    }

    /// Returns `true` iff `sn` is present in this set (`base <= sn < base + num_bits` and bit = 1).
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_valid(),
        ensures
            ret <==> (sn.spec_val() >= self.spec_base().spec_val()
                && sn.spec_val() < self.spec_base().spec_val() + (self.spec_num_bits() as int)
                && self.spec_has_offset((sn.spec_val() - self.spec_base().spec_val()) as u32))
    ))]
    pub fn contains(&self, sn: SequenceNumber) -> bool {
        let Some(d) = sn.to_i64().checked_sub(self.base.to_i64()) else {
            return false;
        };
        if d < 0 || d >= self.num_bits as i64 || d >= 256 {
            return false;
        }
        let idx = d as u32;
        let word = (idx / 32) as usize;
        let bit = 31u32 - (idx % 32);
        (self.bitmap[word] & (1u32 << bit)) != 0
    }

    /// Clears `sn` if present, preserving `base` and `num_bits`.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).spec_valid(),
        ensures
            final(self).spec_valid(),
            final(self).spec_base() == old(self).spec_base(),
            final(self).spec_num_bits() == old(self).spec_num_bits(),
            (sn.spec_val() >= old(self).spec_base().spec_val()
                && sn.spec_val() < old(self).spec_base().spec_val() + (old(self).spec_num_bits() as int))
                ==> !final(self).spec_has_offset((sn.spec_val() - old(self).spec_base().spec_val()) as u32),
    ))]
    pub fn remove(&mut self, sn: SequenceNumber) {
        match sn.to_i64().checked_sub(self.base.to_i64()) {
            Some(d) if d >= 0 && d < self.num_bits as i64 && d < 256 => {
                let idx = d as u32;
                let word = (idx / 32) as usize;
                let bit = 31u32 - (idx % 32);
                #[cfg(verus_keep_ghost)]
                let prev_w = self.bitmap[word];
                self.bitmap[word] &= !(1u32 << bit);
                #[cfg(verus_keep_ghost)]
                proof! {
                    lemma_clear_bit(prev_w, bit);
                }
            }
            _ => {}
        }
    }
}

/// Normative RTPS 2.5 §9.4.2.8 `FragmentNumberSet` (`bitmapBase: u32 >= 1`, up to 256 bits).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct FragmentNumberSet {
    base: u32,
    num_bits: u32,
    bitmap: [u32; 8],
}

#[cfg(verus_keep_ghost)]
verus! {
    impl FragmentNumberSet {
        pub closed spec fn spec_valid(&self) -> bool {
            self.base >= 1u32 && self.num_bits <= 256u32
        }

        pub closed spec fn spec_base(&self) -> u32 {
            self.base
        }

        pub closed spec fn spec_num_bits(&self) -> u32 {
            self.num_bits
        }

        pub closed spec fn spec_has_offset(&self, offset: u32) -> bool {
            offset < self.num_bits
                && offset < 256u32
                && (self.bitmap[(offset / 32u32) as int] & SequenceNumberSet::spec_bit_mask(offset)) != 0u32
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl FragmentNumberSet {
    /// Creates an empty `FragmentNumberSet` anchored at `base >= 1`.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(f) => f.spec_valid() && f.spec_base() == base && f.spec_num_bits() == 0u32,
                Err(rc) => rc == ReturnCode::BadParameter && base == 0u32,
            }
    ))]
    pub const fn new(base: u32) -> DdsResult<Self> {
        if base == 0 {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            base,
            num_bits: 0,
            bitmap: [0u32; 8],
        })
    }

    #[must_use]
    pub const fn base(&self) -> u32 {
        self.base
    }

    #[must_use]
    pub const fn num_bits(&self) -> u32 {
        self.num_bits
    }

    #[must_use]
    pub const fn bitmap(&self) -> &[u32; 8] {
        &self.bitmap
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_valid(),
        ensures ret <= 8usize,
    ))]
    pub const fn num_words(&self) -> usize {
        let clamped = if self.num_bits > 256 {
            256
        } else {
            self.num_bits
        };
        clamped.div_ceil(32) as usize
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(f) => f.spec_valid() && f.spec_base() == base && f.spec_num_bits() == num_bits,
                Err(rc) => rc == ReturnCode::BadParameter,
            }
    ))]
    pub fn from_parts(base: u32, num_bits: u32, words: &[u32]) -> DdsResult<Self> {
        if base == 0 || num_bits > 256 {
            return Err(ReturnCode::BadParameter);
        }
        if num_bits > 0 && base.checked_add(num_bits - 1).is_none() {
            return Err(ReturnCode::BadParameter);
        }
        let expected_words = num_bits.div_ceil(32) as usize;
        if words.len() != expected_words {
            return Err(ReturnCode::BadParameter);
        }
        let mut bitmap = [0u32; 8];
        let mut i: usize = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                i <= expected_words,
                expected_words <= 8,
                words.len() == expected_words,
            decreases expected_words - i
        ))]
        while i < expected_words {
            bitmap[i] = words[i];
            i += 1;
        }
        if num_bits > 0 {
            let rem = num_bits % 32;
            if rem != 0 {
                let last_idx = expected_words - 1;
                let shift_amt = 32 - rem;
                #[cfg(verus_keep_ghost)]
                proof! {
                    lemma_shift_ge_2(shift_amt);
                }
                let mask = !((1u32 << shift_amt) - 1);
                bitmap[last_idx] &= mask;
            }
        }
        Ok(Self {
            base,
            num_bits,
            bitmap,
        })
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_valid(),
        ensures
            final(self).spec_valid(),
            final(self).spec_base() == old(self).spec_base(),
            match ret {
                Ok(()) => frag >= old(self).spec_base()
                    && (frag - old(self).spec_base()) < 256int
                    && final(self).spec_has_offset((frag - old(self).spec_base()) as u32),
                Err(rc) => rc == ReturnCode::BadParameter
                    && final(self).spec_num_bits() == old(self).spec_num_bits(),
            }
    ))]
    pub fn insert(&mut self, frag: u32) -> DdsResult<()> {
        if frag < self.base {
            return Err(ReturnCode::BadParameter);
        }
        let idx = frag - self.base;
        if idx >= 256 {
            return Err(ReturnCode::BadParameter);
        }
        let word = (idx / 32) as usize;
        let bit = 31u32 - (idx % 32);
        #[cfg(verus_keep_ghost)]
        let prev_w = self.bitmap[word];
        self.bitmap[word] |= 1u32 << bit;
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_set_bit(prev_w, bit);
        }
        if idx + 1 > self.num_bits {
            self.num_bits = idx + 1;
        }
        Ok(())
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_valid(),
        ensures
            ret <==> (frag >= self.spec_base()
                && (frag - self.spec_base()) < self.spec_num_bits()
                && self.spec_has_offset((frag - self.spec_base()) as u32))
    ))]
    pub fn contains(&self, frag: u32) -> bool {
        if frag < self.base {
            return false;
        }
        let idx = frag - self.base;
        if idx >= self.num_bits || idx >= 256 {
            return false;
        }
        let word = (idx / 32) as usize;
        let bit = 31u32 - (idx % 32);
        (self.bitmap[word] & (1u32 << bit)) != 0
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).spec_valid(),
        ensures
            final(self).spec_valid(),
            final(self).spec_base() == old(self).spec_base(),
            final(self).spec_num_bits() == old(self).spec_num_bits(),
    ))]
    pub fn remove(&mut self, frag: u32) {
        if frag >= self.base {
            let idx = frag - self.base;
            if idx < self.num_bits && idx < 256 {
                let word = (idx / 32) as usize;
                let bit = 31u32 - (idx % 32);
                self.bitmap[word] &= !(1u32 << bit);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seq_num_ordering_and_next() {
        assert!(SequenceNumber::UNKNOWN.is_unknown());
        assert!(!SequenceNumber::ZERO.is_unknown());
        assert!(!SequenceNumber::ZERO.is_positive());
        assert!(SequenceNumber::ONE.is_positive());
        let wrap = SequenceNumber::new(0, u32::MAX);
        assert_eq!(wrap.checked_next().unwrap(), SequenceNumber::new(1, 0));
        assert_eq!(
            SequenceNumber::ONE.checked_next().unwrap(),
            SequenceNumber::new(0, 2)
        );
        let max = SequenceNumber::new(i32::MAX, u32::MAX);
        assert_eq!(max.checked_next(), Err(ReturnCode::OutOfResources));
        assert_eq!(max.checked_add_u32(1), Err(ReturnCode::OutOfResources));
        assert_eq!(
            SequenceNumber::ONE.checked_add_u32(9).unwrap(),
            SequenceNumber::new(0, 10)
        );
        assert!(SequenceNumber::UNKNOWN < SequenceNumber::ZERO);
        assert!(SequenceNumber::ONE > SequenceNumber::ZERO);
        assert!(SequenceNumber::new(1, 0) > SequenceNumber::new(0, 0));
        assert!(SequenceNumber::new(0, 1) < SequenceNumber::new(0, 2));
        assert!(SequenceNumber::new(0, 2) > SequenceNumber::new(0, 1));
        assert_eq!(
            SequenceNumber::ONE.cmp(&SequenceNumber::ONE),
            Ordering::Equal
        );
    }

    #[test]
    fn seq_num_set_msb_bitmap() {
        let mut s = SequenceNumberSet::new(SequenceNumber::new(0, 10));
        assert_eq!(s.base(), SequenceNumber::new(0, 10));
        assert_eq!(s.num_words(), 0);
        s.insert(SequenceNumber::new(0, 10)).unwrap();
        s.insert(SequenceNumber::new(0, 42)).unwrap();
        s.insert(SequenceNumber::new(0, 11)).unwrap();
        assert_eq!(s.num_bits(), 33);
        assert_eq!(s.num_words(), 2);
        assert_eq!(s.words().len(), 2);
        assert_eq!(s.bitmap()[0], 0xc000_0000);
        assert_eq!(s.bitmap()[1], 0x8000_0000);
        assert!(s.contains(SequenceNumber::new(0, 10)));
        assert!(s.contains(SequenceNumber::new(0, 42)));
        assert!(!s.contains(SequenceNumber::new(0, 12)));
        assert!(!s.contains(SequenceNumber::new(0, 9)));
        assert!(!s.contains(SequenceNumber::new(i32::MIN, 0)));
        s.remove(SequenceNumber::new(0, 11));
        s.remove(SequenceNumber::new(i32::MIN, 0));
        s.remove(SequenceNumber::new(0, 1000));
        assert!(!s.contains(SequenceNumber::new(0, 11)));
        assert_eq!(
            s.insert(SequenceNumber::new(0, 9)),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            s.insert(SequenceNumber::new(0, 266)),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            s.insert(SequenceNumber::new(i32::MAX, 0)),
            Err(ReturnCode::BadParameter)
        );
        let mut s_min = SequenceNumberSet::new(SequenceNumber::new(i32::MIN, 0));
        assert_eq!(
            s_min.insert(SequenceNumber::new(i32::MAX, 0)),
            Err(ReturnCode::BadParameter)
        );

        let parsed =
            SequenceNumberSet::from_parts(SequenceNumber::new(0, 10), 2, &[0xffff_ffff]).unwrap();
        assert_eq!(parsed.bitmap()[0], 0xc000_0000);
        assert_eq!(
            SequenceNumberSet::from_parts(SequenceNumber::ZERO, 1, &[0x8000_0000]),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            SequenceNumberSet::from_parts(
                SequenceNumber::new(i32::MAX, u32::MAX),
                2,
                &[0xc000_0000]
            ),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            SequenceNumberSet::from_parts(SequenceNumber::ONE, 257, &[]),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            SequenceNumberSet::from_parts(SequenceNumber::ONE, 33, &[0]),
            Err(ReturnCode::BadParameter)
        );
        let exact32 = SequenceNumberSet::from_parts(SequenceNumber::ONE, 32, &[1]).unwrap();
        assert!(exact32.contains(SequenceNumber::new(0, 32)));
        let exact256 =
            SequenceNumberSet::from_parts(SequenceNumber::ONE, 256, &[0, 0, 0, 0, 0, 0, 0, 1])
                .unwrap();
        assert_eq!(exact256.num_bits(), 256);
        assert!(exact256.contains(SequenceNumber::new(0, 256)));
        let empty = SequenceNumberSet::from_parts(SequenceNumber::ONE, 0, &[]).unwrap();
        assert_eq!(empty.num_words(), 0);
    }

    #[test]
    fn frag_num_set() {
        assert_eq!(FragmentNumberSet::new(0), Err(ReturnCode::BadParameter));
        let mut f = FragmentNumberSet::new(1).unwrap();
        assert_eq!(f.base(), 1);
        f.insert(34).unwrap();
        f.insert(1).unwrap();
        assert_eq!(f.num_bits(), 34);
        assert_eq!(f.num_words(), 2);
        assert_eq!(f.bitmap()[0], 0x8000_0000);
        assert!(f.contains(1));
        assert!(f.contains(34));
        assert!(!f.contains(0));
        assert!(!f.contains(2));
        assert!(!f.contains(300));
        f.remove(1);
        f.remove(0);
        f.remove(999);
        assert!(!f.contains(1));
        assert_eq!(f.insert(0), Err(ReturnCode::BadParameter));
        assert_eq!(f.insert(257), Err(ReturnCode::BadParameter));

        let fp = FragmentNumberSet::from_parts(1, 2, &[0xffff_ffff]).unwrap();
        assert_eq!(fp.bitmap()[0], 0xc000_0000);
        assert_eq!(
            FragmentNumberSet::from_parts(0, 1, &[0x8000_0000]),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            FragmentNumberSet::from_parts(u32::MAX, 2, &[0xc000_0000]),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            FragmentNumberSet::from_parts(1, 33, &[0]),
            Err(ReturnCode::BadParameter)
        );
        let fp_empty = FragmentNumberSet::from_parts(1, 0, &[]).unwrap();
        assert_eq!(fp_empty.num_words(), 0);
    }
}
