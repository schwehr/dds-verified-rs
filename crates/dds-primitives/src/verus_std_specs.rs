// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! Isolated `core` standard-library specifications missing from `vstd` (`dds-primitives`).
//! Zero `admit()` or `assume()` statements exist anywhere in the workspace.

#![forbid(unsafe_code)]

use vstd::float::FloatBitsProperties;
use vstd::prelude::*;

verus! {

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExUtf8Error(core::str::Utf8Error);

pub assume_specification[ u32::div_ceil ](x: u32, y: u32) -> (r: u32)
    requires
        y != 0,
    ensures
        r as int == (x as int) / (y as int) + (if (x as int) % (y as int) > 0 { 1int } else { 0int }),
;

pub assume_specification[ u16::to_le_bytes ](x: u16) -> (r: [u8; 2])
    ensures
        r@ == vstd::bytes::spec_u16_to_le_bytes(x),
;

pub assume_specification[ u16::to_be_bytes ](x: u16) -> (r: [u8; 2])
;

pub assume_specification[ u16::from_be_bytes ](bytes: [u8; 2]) -> (r: u16)
;

pub assume_specification[ u32::to_le_bytes ](x: u32) -> (r: [u8; 4])
    ensures
        r@ == vstd::bytes::spec_u32_to_le_bytes(x),
;

pub assume_specification[ u32::to_be_bytes ](x: u32) -> (r: [u8; 4])
;

pub assume_specification[ u32::from_be_bytes ](bytes: [u8; 4]) -> (r: u32)
;

pub assume_specification[ u64::to_le_bytes ](x: u64) -> (r: [u8; 8])
    ensures
        r@ == vstd::bytes::spec_u64_to_le_bytes(x),
;

pub assume_specification[ u64::to_be_bytes ](x: u64) -> (r: [u8; 8])
;

pub assume_specification[ u64::from_be_bytes ](bytes: [u8; 8]) -> (r: u64)
;

pub assume_specification[ f32::to_bits ](x: f32) -> (r: u32)
    ensures
        r == x.to_bits_spec(),
;

pub assume_specification[ f64::to_bits ](x: f64) -> (r: u64)
    ensures
        r == x.to_bits_spec(),
;

pub assume_specification[ f32::from_bits ](bits: u32) -> (r: f32)
    ensures
        r.to_bits_spec() == bits,
;

pub assume_specification[ f64::from_bits ](bits: u64) -> (r: f64)
    ensures
        r.to_bits_spec() == bits,
;

pub assume_specification[ core::str::from_utf8 ](v: &[u8]) -> (r: Result<&str, core::str::Utf8Error>)
;

pub assume_specification[ i16::unsigned_abs ](x: i16) -> (r: u16)
    ensures
        x >= 0 ==> r as int == x as int,
        x < 0 ==> r as int == -(x as int),
;

} // verus!
