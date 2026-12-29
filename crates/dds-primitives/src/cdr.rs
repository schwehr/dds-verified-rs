// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-slice, zero-allocation CDR1 / PL_CDR cursor encoder and decoder.
//!
//! Designed without higher-order `FnOnce` closures (`ByteSink` lesson from `lerc-spork`)
//! so Verus, Kani, and Charon/Aeneas can verify every read/write, atomic rollback,
//! alignment, and zero-interior-NUL invariant.

#![forbid(unsafe_code)]

use crate::error::{DdsResult, ReturnCode};
#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

/// CDR encapsulation scheme identifiers (`RTPS 2.5` §10.2.2).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u16)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum EncapsulationKind {
    CdrBe = 0x0000,
    CdrLe = 0x0001,
    PlCdrBe = 0x0002,
    PlCdrLe = 0x0003,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl EncapsulationKind {
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; 2]) -> Option<Self> {
        let code = u16::from_be_bytes(bytes);
        match code {
            0x0000 => Some(Self::CdrBe),
            0x0001 => Some(Self::CdrLe),
            0x0002 => Some(Self::PlCdrBe),
            0x0003 => Some(Self::PlCdrLe),
            _ => None,
        }
    }

    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 2] {
        (self as u16).to_be_bytes()
    }

    #[must_use]
    pub const fn is_little_endian(self) -> bool {
        matches!(self, Self::CdrLe | Self::PlCdrLe)
    }

    #[must_use]
    pub const fn is_parameter_list(self) -> bool {
        matches!(self, Self::PlCdrBe | Self::PlCdrLe)
    }
}

/// Returns `offset` rounded up to a CDR alignment `align` (`1 | 2 | 4 | 8`),
/// returning [`ReturnCode::BadParameter`] for invalid alignments or
/// [`ReturnCode::OutOfResources`] on `usize` overflow.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        match ret {
            Ok(aligned) => (align == 1usize || align == 2usize || align == 4usize || align == 8usize)
                && aligned >= offset
                && (aligned as int) % (align as int) == 0int
                && aligned < offset + align,
            Err(rc) => (rc == ReturnCode::BadParameter
                    && !(align == 1usize || align == 2usize || align == 4usize || align == 8usize))
                || (rc == ReturnCode::OutOfResources
                    && (align == 1usize || align == 2usize || align == 4usize || align == 8usize)
                    && (offset as int) + ((align as int) - ((offset as int) % (align as int))) > usize::MAX as int),
        }
))]
pub const fn align_up(offset: usize, align: usize) -> DdsResult<usize> {
    if !(align == 1 || align == 2 || align == 4 || align == 8) {
        return Err(ReturnCode::BadParameter);
    }
    if align == 1 {
        return Ok(offset);
    }
    let rem = offset % align;
    if rem == 0 {
        Ok(offset)
    } else {
        let add = align - rem;
        match offset.checked_add(add) {
            Some(v) => Ok(v),
            None => Err(ReturnCode::OutOfResources),
        }
    }
}

/// Parameter List (`PL_CDR`) 4-byte header: `parameterId: u16, length: u16`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ParameterHeader {
    pub pid: u16,
    pub length: u16,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl ParameterHeader {
    pub const PID_PAD: u16 = 0x0000;
    pub const PID_SENTINEL: u16 = 0x0001;
}

/// Non-allocating CDR1 writer over an explicit caller-owned `&mut [u8]`.
#[derive(Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    origin: usize,
    little_endian: bool,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl<'a> SliceWriter<'a> {
        pub closed spec fn spec_inv(&self) -> bool {
            self.origin <= self.pos && self.pos <= self.buf.len()
        }

        pub closed spec fn spec_pos(&self) -> usize {
            self.pos
        }

        pub closed spec fn spec_origin(&self) -> usize {
            self.origin
        }

        pub closed spec fn spec_cap(&self) -> usize {
            self.buf.len()
        }

        pub closed spec fn spec_buf(&self) -> Seq<u8> {
            self.buf@
        }

        pub closed spec fn spec_le(&self) -> bool {
            self.little_endian
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<'a> SliceWriter<'a> {
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            ret.spec_inv(),
            ret.spec_pos() == 0usize,
            ret.spec_origin() == 0usize,
            ret.spec_cap() == old(buf)@.len(),
            ret.spec_le() == little_endian,
    ))]
    pub fn new(buf: &'a mut [u8], little_endian: bool) -> Self {
        Self {
            buf,
            pos: 0,
            origin: 0,
            little_endian,
        }
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_inv(),
        ensures
            ret == self.spec_pos(),
            self.spec_origin() <= ret,
            ret <= self.spec_cap(),
    ))]
    pub const fn position(&self) -> usize {
        self.pos
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_inv(),
        ensures ret == self.spec_cap() - self.spec_pos(),
    ))]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[must_use]
    pub const fn is_little_endian(&self) -> bool {
        self.little_endian
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_pos() == old(self).spec_pos(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_le() == little_endian,
    ))]
    pub fn set_endian(&mut self, little_endian: bool) {
        self.little_endian = little_endian;
    }

    /// Resets alignment origin to the current position (e.g., right after 4-byte encapsulation header).
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_pos() == old(self).spec_pos(),
            final(self).spec_origin() == final(self).spec_pos(),
            final(self).spec_buf() == old(self).spec_buf(),
            final(self).spec_le() == old(self).spec_le(),
    ))]
    pub fn reset_origin(&mut self) {
        self.origin = self.pos;
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_inv(),
        ensures ret@ == self.spec_buf().subrange(0, self.spec_pos() as int),
    ))]
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    /// Zero-pads from `pos` until `(pos - origin) % align == 0`.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_cap() == old(self).spec_cap(),
            final(self).spec_le() == old(self).spec_le(),
            match ret {
                Ok(()) => (align == 1usize || align == 2usize || align == 4usize || align == 8usize)
                    && final(self).spec_pos() >= old(self).spec_pos()
                    && final(self).spec_pos() < old(self).spec_pos() + align
                    && (final(self).spec_pos() - final(self).spec_origin()) % (align as int) == 0int
                    && final(self).spec_buf().subrange(0, old(self).spec_pos() as int)
                        == old(self).spec_buf().subrange(0, old(self).spec_pos() as int),
                Err(rc) => (rc == ReturnCode::BadParameter || rc == ReturnCode::OutOfResources)
                    && final(self).spec_pos() == old(self).spec_pos()
                    && final(self).spec_buf() == old(self).spec_buf(),
            }
    ))]
    pub fn align(&mut self, align: usize) -> DdsResult<()> {
        if !(align == 1 || align == 2 || align == 4 || align == 8) {
            return Err(ReturnCode::BadParameter);
        }
        let rel = self.pos - self.origin;
        let aligned_rel = align_up(rel, align)?;
        let pad = aligned_rel - rel;
        if pad > self.buf.len() - self.pos {
            return Err(ReturnCode::OutOfResources);
        }
        let mut i: usize = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.spec_inv(),
                self.spec_pos() == old(self).spec_pos(),
                self.spec_origin() == old(self).spec_origin(),
                self.spec_cap() == old(self).spec_cap(),
                self.spec_le() == old(self).spec_le(),
                i <= pad,
                pad <= self.buf.len() - self.pos,
                self.buf@.subrange(0, self.pos as int)
                    == old(self).buf@.subrange(0, old(self).pos as int),
            decreases pad - i
        ))]
        while i < pad {
            self.buf[self.pos + i] = 0;
            i += 1;
        }
        self.pos += pad;
        Ok(())
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_cap() == old(self).spec_cap(),
            final(self).spec_le() == old(self).spec_le(),
            match ret {
                Ok(()) => final(self).spec_pos() == old(self).spec_pos() + data.len()
                    && final(self).spec_buf().subrange(0, old(self).spec_pos() as int)
                        == old(self).spec_buf().subrange(0, old(self).spec_pos() as int)
                    && final(self).spec_buf().subrange(
                        old(self).spec_pos() as int,
                        final(self).spec_pos() as int
                    ) == data@,
                Err(rc) => rc == ReturnCode::OutOfResources
                    && final(self).spec_pos() == old(self).spec_pos()
                    && final(self).spec_buf() == old(self).spec_buf(),
            }
    ))]
    pub fn write_bytes(&mut self, data: &[u8]) -> DdsResult<()> {
        if data.len() > self.buf.len() - self.pos {
            return Err(ReturnCode::OutOfResources);
        }
        let mut i: usize = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.spec_inv(),
                self.spec_pos() == old(self).spec_pos(),
                self.spec_origin() == old(self).spec_origin(),
                self.spec_cap() == old(self).spec_cap(),
                self.spec_le() == old(self).spec_le(),
                i <= data.len(),
                data.len() <= self.buf.len() - self.pos,
                self.buf@.subrange(0, self.pos as int)
                    == old(self).buf@.subrange(0, old(self).pos as int),
                forall|k: int| 0 <= k < i as int ==> self.buf@[self.pos as int + k] == data@[k],
            decreases data.len() - i
        ))]
        while i < data.len() {
            self.buf[self.pos + i] = data[i];
            i += 1;
        }
        self.pos += data.len();
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(self.buf@.subrange(old(self).pos as int, self.pos as int) =~= data@);
        }
        Ok(())
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_cap() == old(self).spec_cap(),
            match ret {
                Ok(()) => final(self).spec_pos() == old(self).spec_pos() + 1usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn write_u8(&mut self, v: u8) -> DdsResult<()> {
        self.write_bytes(&[v])
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            match ret {
                Ok(()) => final(self).spec_pos() == old(self).spec_pos() + 1usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn write_bool(&mut self, v: bool) -> DdsResult<()> {
        self.write_u8(u8::from(v))
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            match ret {
                Ok(()) => final(self).spec_pos() >= old(self).spec_pos() + 2usize
                    && (final(self).spec_pos() - final(self).spec_origin()) % 2int == 0int,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn write_u16(&mut self, v: u16) -> DdsResult<()> {
        let saved = self.pos;
        if let Err(e) = self.align(2) {
            self.pos = saved;
            return Err(e);
        }
        let b = if self.little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        if let Err(e) = self.write_bytes(&b) {
            self.pos = saved;
            return Err(e);
        }
        Ok(())
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            match ret {
                Ok(()) => final(self).spec_pos() >= old(self).spec_pos() + 2usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn write_i16(&mut self, v: i16) -> DdsResult<()> {
        self.write_u16(v as u16)
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_cap() == old(self).spec_cap(),
            match ret {
                Ok(()) => final(self).spec_pos() >= old(self).spec_pos() + 4usize
                    && (final(self).spec_pos() - final(self).spec_origin()) % 4int == 0int,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn write_u32(&mut self, v: u32) -> DdsResult<()> {
        let saved = self.pos;
        if let Err(e) = self.align(4) {
            self.pos = saved;
            return Err(e);
        }
        let b = if self.little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        if let Err(e) = self.write_bytes(&b) {
            self.pos = saved;
            return Err(e);
        }
        Ok(())
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            match ret {
                Ok(()) => final(self).spec_pos() >= old(self).spec_pos() + 4usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn write_i32(&mut self, v: i32) -> DdsResult<()> {
        self.write_u32(v as u32)
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            match ret {
                Ok(()) => final(self).spec_pos() >= old(self).spec_pos() + 8usize
                    && (final(self).spec_pos() - final(self).spec_origin()) % 8int == 0int,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn write_u64(&mut self, v: u64) -> DdsResult<()> {
        let saved = self.pos;
        if let Err(e) = self.align(8) {
            self.pos = saved;
            return Err(e);
        }
        let b = if self.little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        if let Err(e) = self.write_bytes(&b) {
            self.pos = saved;
            return Err(e);
        }
        Ok(())
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            match ret {
                Ok(()) => final(self).spec_pos() >= old(self).spec_pos() + 8usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn write_i64(&mut self, v: i64) -> DdsResult<()> {
        self.write_u64(v as u64)
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures final(self).spec_inv(),
    ))]
    pub fn write_f32(&mut self, v: f32) -> DdsResult<()> {
        self.write_u32(v.to_bits())
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures final(self).spec_inv(),
    ))]
    pub fn write_f64(&mut self, v: f64) -> DdsResult<()> {
        self.write_u64(v.to_bits())
    }

    /// Writes a 4-byte encapsulation header (`kind` + 2 zero option bytes) and resets alignment origin.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            match ret {
                Ok(()) => final(self).spec_pos() == old(self).spec_pos() + 4usize
                    && final(self).spec_origin() == final(self).spec_pos(),
                Err(_) => final(self).spec_pos() == old(self).spec_pos()
                    && final(self).spec_origin() == old(self).spec_origin(),
            }
    ))]
    pub fn write_encapsulation(&mut self, kind: EncapsulationKind) -> DdsResult<()> {
        let be = kind.to_be_bytes();
        self.write_bytes(&[be[0], be[1], 0, 0])?;
        self.little_endian = kind.is_little_endian();
        self.reset_origin();
        Ok(())
    }

    /// Writes CDR string (`u32 len_including_nul` + UTF-8 bytes without interior NULs + `0x00`),
    /// rolling back `pos` atomically on any error.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_cap() == old(self).spec_cap(),
            match ret {
                Ok(()) => final(self).spec_pos() >= old(self).spec_pos() + 5usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn write_str(&mut self, s: &str) -> DdsResult<()> {
        let bytes = s.as_bytes();
        let mut i: usize = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.spec_inv(),
                self.spec_pos() == old(self).spec_pos(),
                self.spec_origin() == old(self).spec_origin(),
                self.spec_cap() == old(self).spec_cap(),
                i <= bytes.len(),
            decreases bytes.len() - i
        ))]
        while i < bytes.len() {
            if bytes[i] == 0 {
                return Err(ReturnCode::BadParameter);
            }
            i += 1;
        }
        let len_with_nul = bytes
            .len()
            .checked_add(1)
            .ok_or(ReturnCode::OutOfResources)?;
        let len_u32 = u32::try_from(len_with_nul).map_err(|_e| ReturnCode::OutOfResources)?;
        let saved = self.pos;
        if let Err(e) = self.write_u32(len_u32) {
            self.pos = saved;
            return Err(e);
        }
        if let Err(e) = self.write_bytes(bytes) {
            self.pos = saved;
            return Err(e);
        }
        if let Err(e) = self.write_u8(0) {
            self.pos = saved;
            return Err(e);
        }
        Ok(())
    }

    /// Writes a `PL_CDR` parameter header (`pid: u16, length: u16`) atomically.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            match ret {
                Ok(()) => final(self).spec_pos() >= old(self).spec_pos() + 4usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn write_param_header(&mut self, pid: u16, length: u16) -> DdsResult<()> {
        let saved = self.pos;
        if self.align(4).is_err() || self.write_u16(pid).is_err() || self.write_u16(length).is_err()
        {
            self.pos = saved;
            return Err(ReturnCode::OutOfResources);
        }
        Ok(())
    }

    /// Writes `PID_SENTINEL` (`0x0001`, length `0`) terminating a `PL_CDR` parameter list.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures final(self).spec_inv(),
    ))]
    pub fn write_param_sentinel(&mut self) -> DdsResult<()> {
        self.write_param_header(ParameterHeader::PID_SENTINEL, 0)
    }
}

/// Non-allocating CDR1 reader over an immutable `&[u8]`.
#[derive(Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct SliceReader<'a> {
    buf: &'a [u8],
    pos: usize,
    origin: usize,
    little_endian: bool,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl<'a> SliceReader<'a> {
        pub closed spec fn spec_inv(&self) -> bool {
            self.origin <= self.pos && self.pos <= self.buf.len()
        }

        pub closed spec fn spec_pos(&self) -> usize {
            self.pos
        }

        pub closed spec fn spec_origin(&self) -> usize {
            self.origin
        }

        pub closed spec fn spec_len(&self) -> usize {
            self.buf.len()
        }

        pub closed spec fn spec_le(&self) -> bool {
            self.little_endian
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<'a> SliceReader<'a> {
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            ret.spec_inv(),
            ret.spec_pos() == 0usize,
            ret.spec_origin() == 0usize,
            ret.spec_len() == buf@.len(),
            ret.spec_le() == little_endian,
    ))]
    pub const fn new(buf: &'a [u8], little_endian: bool) -> Self {
        Self {
            buf,
            pos: 0,
            origin: 0,
            little_endian,
        }
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_inv(),
        ensures
            ret == self.spec_pos(),
            self.spec_origin() <= ret,
            ret <= self.spec_len(),
    ))]
    pub const fn position(&self) -> usize {
        self.pos
    }

    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_inv(),
        ensures ret == self.spec_len() - self.spec_pos(),
    ))]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[must_use]
    pub const fn is_little_endian(&self) -> bool {
        self.little_endian
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_pos() == old(self).spec_pos(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_le() == little_endian,
    ))]
    pub fn set_endian(&mut self, little_endian: bool) {
        self.little_endian = little_endian;
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_pos() == old(self).spec_pos(),
            final(self).spec_origin() == final(self).spec_pos(),
            final(self).spec_len() == old(self).spec_len(),
    ))]
    pub fn reset_origin(&mut self) {
        self.origin = self.pos;
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            (old(self).spec_origin() <= saved_pos && saved_pos <= old(self).spec_pos())
                ==> final(self).spec_pos() == saved_pos,
    ))]
    pub fn rewind(&mut self, saved_pos: usize) {
        if saved_pos >= self.origin && saved_pos <= self.pos {
            self.pos = saved_pos;
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            match ret {
                Ok(()) => (align == 1usize || align == 2usize || align == 4usize || align == 8usize)
                    && final(self).spec_pos() >= old(self).spec_pos()
                    && final(self).spec_pos() < old(self).spec_pos() + align
                    && (final(self).spec_pos() - final(self).spec_origin()) % (align as int) == 0int,
                Err(rc) => rc == ReturnCode::BadParameter
                    && final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn align(&mut self, align: usize) -> DdsResult<()> {
        if !(align == 1 || align == 2 || align == 4 || align == 8) {
            return Err(ReturnCode::BadParameter);
        }
        let rel = self.pos - self.origin;
        let rem = rel % align;
        let pad = if rem == 0 { 0 } else { align - rem };
        if pad > self.buf.len() - self.pos {
            return Err(ReturnCode::BadParameter);
        }
        self.pos += pad;
        Ok(())
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            match ret {
                Ok(s) => s@.len() == len && final(self).spec_pos() == old(self).spec_pos() + len,
                Err(rc) => rc == ReturnCode::BadParameter && final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_bytes(&mut self, len: usize) -> DdsResult<&'a [u8]> {
        if len > self.buf.len() - self.pos {
            return Err(ReturnCode::BadParameter);
        }
        let start = self.pos;
        let end = start + len;
        self.pos = end;
        Ok(&self.buf[start..end])
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            match ret {
                Ok(_) => final(self).spec_pos() == old(self).spec_pos() + N,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_array<const N: usize>(&mut self) -> DdsResult<[u8; N]> {
        let slice = self.read_bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            match ret {
                Ok(_) => final(self).spec_pos() == old(self).spec_pos() + 1usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_u8(&mut self) -> DdsResult<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            match ret {
                Ok(_) => final(self).spec_pos() == old(self).spec_pos() + 1usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_bool(&mut self) -> DdsResult<bool> {
        let saved = self.pos;
        let b = self.read_u8()?;
        match b {
            0 => Ok(false),
            1 => Ok(true),
            _ => {
                self.pos = saved;
                Err(ReturnCode::BadParameter)
            }
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            match ret {
                Ok(_) => final(self).spec_pos() >= old(self).spec_pos() + 2usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_u16(&mut self) -> DdsResult<u16> {
        let saved = self.pos;
        if let Err(e) = self.align(2) {
            self.pos = saved;
            return Err(e);
        }
        let Ok(b) = self.read_array::<2>() else {
            self.pos = saved;
            return Err(ReturnCode::BadParameter);
        };
        Ok(if self.little_endian {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            match ret {
                Ok(_) => final(self).spec_pos() >= old(self).spec_pos() + 2usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_i16(&mut self) -> DdsResult<i16> {
        Ok(self.read_u16()? as i16)
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            match ret {
                Ok(_) => final(self).spec_pos() >= old(self).spec_pos() + 4usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_u32(&mut self) -> DdsResult<u32> {
        let saved = self.pos;
        if let Err(e) = self.align(4) {
            self.pos = saved;
            return Err(e);
        }
        let Ok(b) = self.read_array::<4>() else {
            self.pos = saved;
            return Err(ReturnCode::BadParameter);
        };
        Ok(if self.little_endian {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            match ret {
                Ok(_) => final(self).spec_pos() >= old(self).spec_pos() + 4usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_i32(&mut self) -> DdsResult<i32> {
        Ok(self.read_u32()? as i32)
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            final(self).spec_origin() == old(self).spec_origin(),
            final(self).spec_len() == old(self).spec_len(),
            match ret {
                Ok(_) => final(self).spec_pos() >= old(self).spec_pos() + 8usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_u64(&mut self) -> DdsResult<u64> {
        let saved = self.pos;
        if let Err(e) = self.align(8) {
            self.pos = saved;
            return Err(e);
        }
        let Ok(b) = self.read_array::<8>() else {
            self.pos = saved;
            return Err(ReturnCode::BadParameter);
        };
        Ok(if self.little_endian {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            match ret {
                Ok(_) => final(self).spec_pos() >= old(self).spec_pos() + 8usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_i64(&mut self) -> DdsResult<i64> {
        Ok(self.read_u64()? as i64)
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures final(self).spec_inv(),
    ))]
    pub fn read_f32(&mut self) -> DdsResult<f32> {
        Ok(f32::from_bits(self.read_u32()?))
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures final(self).spec_inv(),
    ))]
    pub fn read_f64(&mut self) -> DdsResult<f64> {
        Ok(f64::from_bits(self.read_u64()?))
    }

    /// Reads 4-byte encapsulation header, updates endianness, and resets alignment origin.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            match ret {
                Ok(_) => final(self).spec_pos() == old(self).spec_pos() + 4usize
                    && final(self).spec_origin() == final(self).spec_pos(),
                Err(_) => final(self).spec_pos() == old(self).spec_pos()
                    && final(self).spec_origin() == old(self).spec_origin(),
            }
    ))]
    pub fn read_encapsulation(&mut self) -> DdsResult<EncapsulationKind> {
        let saved = self.pos;
        let hdr = self.read_array::<4>()?;
        let Some(kind) = EncapsulationKind::from_be_bytes([hdr[0], hdr[1]]) else {
            self.pos = saved;
            return Err(ReturnCode::BadParameter);
        };
        self.little_endian = kind.is_little_endian();
        self.reset_origin();
        Ok(kind)
    }

    /// Reads CDR UTF-8 string (`u32 len` including trailing NUL, rejecting interior NULs).
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            match ret {
                Ok(_) => final(self).spec_pos() >= old(self).spec_pos() + 5usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_str(&mut self) -> DdsResult<&'a str> {
        let saved = self.pos;
        let len = self.read_u32()? as usize;
        if len == 0 {
            self.pos = saved;
            return Err(ReturnCode::BadParameter);
        }
        let Ok(raw) = self.read_bytes(len) else {
            self.pos = saved;
            return Err(ReturnCode::BadParameter);
        };
        if raw[len - 1] != 0 {
            self.pos = saved;
            return Err(ReturnCode::BadParameter);
        }
        let mut i: usize = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.spec_inv(),
                self.spec_origin() == old(self).spec_origin(),
                self.spec_len() == old(self).spec_len(),
                self.spec_pos() >= old(self).spec_pos() + 5usize,
                saved == old(self).spec_pos(),
                self.spec_origin() <= saved && saved <= self.spec_pos(),
                len >= 1usize,
                i <= len - 1,
                len - 1 <= raw.len(),
            decreases (len - 1) - i
        ))]
        while i < len - 1 {
            if raw[i] == 0 {
                self.rewind(saved);
                return Err(ReturnCode::BadParameter);
            }
            i += 1;
        }
        match core::str::from_utf8(&raw[..len - 1]) {
            Ok(s) => Ok(s),
            Err(_) => {
                self.rewind(saved);
                Err(ReturnCode::BadParameter)
            }
        }
    }

    /// Reads the next `PL_CDR` parameter header (`pid`, `length`) atomically.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_inv(),
        ensures
            final(self).spec_inv(),
            match ret {
                Ok(_) => final(self).spec_pos() >= old(self).spec_pos() + 4usize,
                Err(_) => final(self).spec_pos() == old(self).spec_pos(),
            }
    ))]
    pub fn read_param_header(&mut self) -> DdsResult<ParameterHeader> {
        let saved = self.pos;
        if self.align(4).is_err() {
            self.pos = saved;
            return Err(ReturnCode::BadParameter);
        }
        let Ok(pid) = self.read_u16() else {
            self.pos = saved;
            return Err(ReturnCode::BadParameter);
        };
        let Ok(length) = self.read_u16() else {
            self.pos = saved;
            return Err(ReturnCode::BadParameter);
        };
        Ok(ParameterHeader { pid, length })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encapsulation_and_align() {
        for (kind, le, pl) in [
            (EncapsulationKind::CdrBe, false, false),
            (EncapsulationKind::CdrLe, true, false),
            (EncapsulationKind::PlCdrBe, false, true),
            (EncapsulationKind::PlCdrLe, true, true),
        ] {
            assert_eq!(
                EncapsulationKind::from_be_bytes(kind.to_be_bytes()),
                Some(kind)
            );
            assert_eq!(kind.is_little_endian(), le);
            assert_eq!(kind.is_parameter_list(), pl);
        }
        assert_eq!(EncapsulationKind::from_be_bytes([0x00, 0x99]), None);
        assert_eq!(align_up(0, 1).unwrap(), 0);
        assert_eq!(align_up(5, 4).unwrap(), 8);
        assert_eq!(align_up(8, 8).unwrap(), 8);
        assert_eq!(align_up(0, 0), Err(ReturnCode::BadParameter));
        assert_eq!(align_up(5, 3), Err(ReturnCode::BadParameter));
        assert_eq!(align_up(usize::MAX, 8), Err(ReturnCode::OutOfResources));
    }

    #[test]
    fn writer_and_reader_roundtrip_both_endians() {
        for kind in [EncapsulationKind::CdrLe, EncapsulationKind::CdrBe] {
            let mut buf = [0u8; 256];
            let mut w = SliceWriter::new(&mut buf, true);
            assert_eq!(w.remaining(), 256);
            w.write_encapsulation(kind).unwrap();
            assert_eq!(w.is_little_endian(), kind.is_little_endian());
            w.write_bool(true).unwrap();
            w.write_bool(false).unwrap();
            w.write_u16(0x1234).unwrap();
            w.write_i16(-1234).unwrap();
            w.write_u32(0xdead_beef).unwrap();
            w.write_i32(-42).unwrap();
            w.write_u8(7).unwrap();
            w.write_u64(0x0102_0304_0506_0708).unwrap();
            w.write_i64(-999_999_999_999).unwrap();
            w.write_f32(3.25).unwrap();
            w.write_f64(-6.5).unwrap();
            w.write_str("dds-verified").unwrap();
            w.write_param_header(0x0005, 4).unwrap();
            w.write_u32(99).unwrap();
            w.write_param_sentinel().unwrap();
            w.set_endian(!kind.is_little_endian());
            w.set_endian(kind.is_little_endian());
            let used = w.position();
            assert_eq!(w.written().len(), used);

            let mut r = SliceReader::new(&buf[..used], false);
            assert_eq!(r.read_encapsulation().unwrap(), kind);
            assert_eq!(r.is_little_endian(), kind.is_little_endian());
            assert!(r.read_bool().unwrap());
            assert!(!r.read_bool().unwrap());
            assert_eq!(r.read_u16().unwrap(), 0x1234);
            assert_eq!(r.read_i16().unwrap(), -1234);
            assert_eq!(r.read_u32().unwrap(), 0xdead_beef);
            assert_eq!(r.read_i32().unwrap(), -42);
            assert_eq!(r.read_u8().unwrap(), 7);
            assert_eq!(r.read_u64().unwrap(), 0x0102_0304_0506_0708);
            assert_eq!(r.read_i64().unwrap(), -999_999_999_999);
            assert_eq!(r.read_f32().unwrap(), 3.25);
            assert_eq!(r.read_f64().unwrap(), -6.5);
            assert_eq!(r.read_str().unwrap(), "dds-verified");
            let ph = r.read_param_header().unwrap();
            assert_eq!(
                ph,
                ParameterHeader {
                    pid: 0x0005,
                    length: 4
                }
            );
            assert_eq!(r.read_u32().unwrap(), 99);
            let sent = r.read_param_header().unwrap();
            assert_eq!(sent.pid, ParameterHeader::PID_SENTINEL);
            assert_eq!(r.remaining(), 0);
            assert_eq!(r.position(), used);
            r.set_endian(true);
        }
    }

    #[test]
    fn writer_reader_error_paths_and_atomicity() {
        let mut small = [0u8; 6];
        let mut w = SliceWriter::new(&mut small, true);
        w.write_u8(1).unwrap();
        assert_eq!(w.align(0), Err(ReturnCode::BadParameter));
        assert_eq!(w.align(3), Err(ReturnCode::BadParameter));
        assert_eq!(w.position(), 1);
        assert_eq!(w.align(8), Err(ReturnCode::OutOfResources));
        assert_eq!(w.position(), 1);
        // Atomically rolls back position when write_str overflows after writing length
        assert_eq!(w.write_str("hello"), Err(ReturnCode::OutOfResources));
        assert_eq!(w.position(), 1);
        assert_eq!(w.write_str("a\0b"), Err(ReturnCode::BadParameter));
        assert_eq!(w.position(), 1);
        assert_eq!(w.write_param_header(1, 2), Err(ReturnCode::OutOfResources));
        assert_eq!(w.position(), 1);
        assert_eq!(w.write_u16(1), Ok(()));
        assert_eq!(w.write_u32(1), Err(ReturnCode::OutOfResources));
        assert_eq!(w.position(), 4);
        assert_eq!(w.write_u16(2), Ok(()));
        assert_eq!(w.write_u16(3), Err(ReturnCode::OutOfResources));
        assert_eq!(w.write_u64(1), Err(ReturnCode::OutOfResources));
        assert_eq!(w.position(), 6);

        // SliceWriter str nul-byte overflow
        let mut s5 = [0u8; 5];
        let mut w5 = SliceWriter::new(&mut s5, true);
        assert_eq!(w5.write_str("a"), Err(ReturnCode::OutOfResources));
        assert_eq!(w5.position(), 0);
        let mut s4 = [0u8; 4];
        let mut w4 = SliceWriter::new(&mut s4, true);
        assert_eq!(w4.write_str(""), Err(ReturnCode::OutOfResources));
        assert_eq!(w4.position(), 0);

        let mut r = SliceReader::new(&[0x00, 0x99, 0x00, 0x00], true);
        assert_eq!(r.read_encapsulation(), Err(ReturnCode::BadParameter));
        assert_eq!(r.position(), 0);

        let mut r2 = SliceReader::new(&[2], true);
        assert_eq!(r2.read_bool(), Err(ReturnCode::BadParameter));
        assert_eq!(r2.position(), 0);
        assert_eq!(r2.align(0), Err(ReturnCode::BadParameter));
        assert_eq!(r2.read_u16(), Err(ReturnCode::BadParameter));
        assert_eq!(r2.read_u32(), Err(ReturnCode::BadParameter));
        assert_eq!(r2.read_u64(), Err(ReturnCode::BadParameter));
        assert_eq!(r2.read_param_header(), Err(ReturnCode::BadParameter));
        assert_eq!(r2.position(), 0);

        let mut r3 = SliceReader::new(&[1], true);
        r3.read_u8().unwrap();
        assert_eq!(r3.align(4), Err(ReturnCode::BadParameter));
        assert_eq!(r3.read_u16(), Err(ReturnCode::BadParameter));
        assert_eq!(r3.read_u32(), Err(ReturnCode::BadParameter));
        assert_eq!(r3.read_u64(), Err(ReturnCode::BadParameter));
        assert_eq!(r3.read_param_header(), Err(ReturnCode::BadParameter));
        assert_eq!(r3.position(), 1);

        // Corrupt strings: len == 0, truncated, missing NUL, interior NUL, invalid UTF-8
        let mut r_zero = SliceReader::new(&[0, 0, 0, 0], true);
        assert_eq!(r_zero.read_str(), Err(ReturnCode::BadParameter));
        assert_eq!(r_zero.position(), 0);
        let mut r_trunc = SliceReader::new(&[5, 0, 0, 0, b'a'], true);
        assert_eq!(r_trunc.read_str(), Err(ReturnCode::BadParameter));
        assert_eq!(r_trunc.position(), 0);
        let mut r_nonul = SliceReader::new(&[2, 0, 0, 0, b'a', b'b'], true);
        assert_eq!(r_nonul.read_str(), Err(ReturnCode::BadParameter));
        assert_eq!(r_nonul.position(), 0);
        let mut r_intnul = SliceReader::new(&[4, 0, 0, 0, b'a', 0, b'b', 0], true);
        assert_eq!(r_intnul.read_str(), Err(ReturnCode::BadParameter));
        assert_eq!(r_intnul.position(), 0);
        let mut r_utf8 = SliceReader::new(&[2, 0, 0, 0, 0xff, 0], true);
        assert_eq!(r_utf8.read_str(), Err(ReturnCode::BadParameter));
        assert_eq!(r_utf8.position(), 0);

        // Partial param header rollback
        let mut r_ph = SliceReader::new(&[1, 0], true);
        assert_eq!(r_ph.read_param_header(), Err(ReturnCode::BadParameter));
        assert_eq!(r_ph.position(), 0);
        let mut r_ph2 = SliceReader::new(&[], true);
        assert_eq!(r_ph2.read_param_header(), Err(ReturnCode::BadParameter));
    }
}
