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

//! Safe `#![forbid(unsafe_code)]` generational handle tables, `MaybeUninit` output copies,
//! and length-framed payload extraction helpers.

#![forbid(unsafe_code)]

use core::mem::MaybeUninit;
use dds_core::{DomainParticipant, InProcessBus};
use dds_monitoring::Int32StatAccumulator;
use dds_primitives::{DdsResult, ReturnCode};
use dds_rpc::RobotControlServer;
use std::sync::{Mutex, OnceLock};

/// Maximum concurrent handles per resource type inside an FFI handle table.
pub const MAX_HANDLES: usize = 4096;

/// Hard upper bound on byte slices copied across the C17 FFI boundary.
pub const MAX_FFI_PAYLOAD_LEN: usize = 65_536;

/// Reserved null handle sentinel (never returned by [`HandleTable::insert`]).
pub const DDS_HANDLE_NULL: u64 = 0;

#[derive(Debug)]
struct Slot<T> {
    gen_id: u32,
    value: Option<T>,
}

/// Generation-checked opaque `u64` handle table (`(gen_id << 32) | slot_idx`),
/// immune to use-after-free, double-free, null handles, and generation wrap ABA.
#[derive(Debug)]
pub struct HandleTable<T> {
    slots: Vec<Slot<T>>,
    free_list: Vec<u32>,
}

impl<T> Default for HandleTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HandleTable<T> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_list: Vec::new(),
        }
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.value.is_some()).count()
    }

    pub fn insert(&mut self, val: T) -> DdsResult<u64> {
        if let Some(idx) = self.free_list.pop() {
            let slot = &mut self.slots[idx as usize];
            slot.value = Some(val);
            let h = ((slot.gen_id as u64) << 32) | (idx as u64);
            return Ok(h);
        }
        if self.slots.len() >= MAX_HANDLES {
            return Err(ReturnCode::OutOfResources);
        }
        let idx = self.slots.len() as u32;
        let gen_id = 1u32;
        self.slots.push(Slot {
            gen_id,
            value: Some(val),
        });
        Ok(((gen_id as u64) << 32) | (idx as u64))
    }

    fn decode_idx(&self, handle: u64) -> DdsResult<usize> {
        if handle == DDS_HANDLE_NULL {
            return Err(ReturnCode::BadParameter);
        }
        let idx = (handle & 0xffff_ffff) as usize;
        let gen_id = (handle >> 32) as u32;
        if gen_id == 0 || idx >= self.slots.len() {
            return Err(ReturnCode::BadParameter);
        }
        let slot = &self.slots[idx];
        if slot.gen_id != gen_id || slot.value.is_none() {
            return Err(ReturnCode::BadParameter);
        }
        Ok(idx)
    }

    pub fn get(&self, handle: u64) -> DdsResult<&T> {
        let idx = self.decode_idx(handle)?;
        self.slots[idx]
            .value
            .as_ref()
            .ok_or(ReturnCode::BadParameter)
    }

    pub fn get_mut(&mut self, handle: u64) -> DdsResult<&mut T> {
        let idx = self.decode_idx(handle)?;
        self.slots[idx]
            .value
            .as_mut()
            .ok_or(ReturnCode::BadParameter)
    }

    /// Resolves two distinct mutable entries cleanly without aliasing UB.
    pub fn get_two_mut(&mut self, h1: u64, h2: u64) -> DdsResult<(&mut T, &mut T)> {
        if h1 == h2 {
            return Err(ReturnCode::BadParameter);
        }
        let i1 = self.decode_idx(h1)?;
        let i2 = self.decode_idx(h2)?;
        let (a, b) = if i1 < i2 {
            let (left, right) = self.slots.split_at_mut(i2);
            (&mut left[i1].value, &mut right[0].value)
        } else {
            let (left, right) = self.slots.split_at_mut(i1);
            (&mut right[0].value, &mut left[i2].value)
        };
        Ok((
            a.as_mut().ok_or(ReturnCode::BadParameter)?,
            b.as_mut().ok_or(ReturnCode::BadParameter)?,
        ))
    }

    pub fn remove(&mut self, handle: u64) -> DdsResult<T> {
        let idx = self.decode_idx(handle)?;
        let slot = &mut self.slots[idx];
        let val = slot.value.take().ok_or(ReturnCode::BadParameter)?;
        if let Some(next_gen) = slot.gen_id.checked_add(1) {
            slot.gen_id = next_gen;
            self.free_list.push(idx as u32);
        }
        Ok(val)
    }

    #[cfg(any(test, kani))]
    pub fn set_slot_gen_for_test(&mut self, handle: u64, new_gen: u32) -> DdsResult<u64> {
        let idx = self.decode_idx(handle)?;
        self.slots[idx].gen_id = new_gen;
        Ok(((new_gen as u64) << 32) | (idx as u64))
    }
}

pub static BUSES: OnceLock<Mutex<HandleTable<InProcessBus>>> = OnceLock::new();
pub static PARTICIPANTS: OnceLock<Mutex<HandleTable<DomainParticipant>>> = OnceLock::new();
pub static ROBOT_SERVERS: OnceLock<Mutex<HandleTable<RobotControlServer>>> = OnceLock::new();
pub static STAT_I32S: OnceLock<Mutex<HandleTable<Int32StatAccumulator>>> = OnceLock::new();

pub fn with_table<T, R>(
    cell: &OnceLock<Mutex<HandleTable<T>>>,
    f: impl FnOnce(&mut HandleTable<T>) -> DdsResult<R>,
) -> DdsResult<R> {
    let mtx = cell.get_or_init(|| Mutex::new(HandleTable::new()));
    let mut guard = mtx.lock().map_err(|_| ReturnCode::Error)?;
    f(&mut guard)
}

/// Writes `src` into potentially-uninitialized C output memory (`out_len = src.len()`).
pub fn copy_bounded_bytes(
    src: &[u8],
    dst: &mut [MaybeUninit<u8>],
    out_len: &mut usize,
) -> DdsResult<()> {
    *out_len = src.len();
    if src.len() > dst.len() {
        return Err(ReturnCode::OutOfResources);
    }
    for (d, &b) in dst[..src.len()].iter_mut().zip(src.iter()) {
        d.write(b);
    }
    Ok(())
}

/// Writes `text` + trailing NUL into potentially-uninitialized C char buffer
/// (`out_len = text.len()`, excluding NUL).
pub fn copy_c_str_bytes(
    text: &[u8],
    dst: &mut [MaybeUninit<u8>],
    out_len: &mut usize,
) -> DdsResult<()> {
    *out_len = text.len();
    let needed = text
        .len()
        .checked_add(1)
        .ok_or(ReturnCode::OutOfResources)?;
    if needed > dst.len() {
        return Err(ReturnCode::OutOfResources);
    }
    for (d, &b) in dst[..text.len()].iter_mut().zip(text.iter()) {
        d.write(b);
    }
    dst[text.len()].write(0);
    Ok(())
}

/// Decodes `[u32_le len | payload | 0..=3 zero RTPS pad bytes]`, rejecting truncated frames
/// and any non-zero or excess trailing bytes.
pub fn extract_ffi_payload(raw: &[u8]) -> DdsResult<&[u8]> {
    if raw.len() < 4 {
        return Err(ReturnCode::BadParameter);
    }
    let decl_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if decl_len > MAX_FFI_PAYLOAD_LEN {
        return Err(ReturnCode::BadParameter);
    }
    let end = 4usize
        .checked_add(decl_len)
        .ok_or(ReturnCode::BadParameter)?;
    if end > raw.len() {
        return Err(ReturnCode::BadParameter);
    }
    let pad = raw.len() - end;
    if pad > 0 && (pad > 3 || !raw.len().is_multiple_of(4) || !raw[end..].iter().all(|&b| b == 0)) {
        return Err(ReturnCode::BadParameter);
    }
    Ok(&raw[4..end])
}
