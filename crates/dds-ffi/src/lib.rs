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

//! C17 `extern "C"` ABI for `dds-verified-rs`, isolating all `unsafe` strictly to
//! validated pointer / `MaybeUninit` conversions and wrapping non-Kani entrypoints with `catch_unwind`.

#![cfg_attr(
    not(any(test, kani)),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod handles;

#[cfg(kani)]
mod ffi_kani;

use core::ffi::c_char;
use core::mem::MaybeUninit;
use dds_core::{
    DomainParticipantFactory, FieldMap, FilterExpression, InProcessBus, Publisher, SqlValue,
    Subscriber, TsnEndpointKind, TsnXmlParser,
};
use dds_monitoring::Int32StatAccumulator;
use dds_primitives::{
    DdsResult, DomainId, Duration, EntityId, HistoryKind, HistoryQos, OfferedEndpointQos,
    ReliabilityKind, ReliabilityQos, RequestedEndpointQos, ReturnCode, Time,
};
use dds_rpc::{RobotCall, RobotControlServer, RobotReturn, RobotSetSpeedResult};
use handles::{
    BUSES, MAX_FFI_PAYLOAD_LEN, PARTICIPANTS, ROBOT_SERVERS, STAT_I32S, copy_bounded_bytes,
    copy_c_str_bytes, extract_ffi_payload, with_table,
};

const VERSION_BYTES: &[u8] = b"dds-verified-rs 0.1.0";
const MAX_C_NAME_LEN: usize = 256;
const MAX_C_EXPR_LEN: usize = 16_384;

#[inline]
fn ffi_guard(f: impl FnOnce() -> DdsResult<()>) -> i32 {
    #[cfg(not(kani))]
    {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
            Ok(Ok(())) => ReturnCode::Ok as i32,
            Ok(Err(e)) => e as i32,
            Err(_) => ReturnCode::Error as i32,
        }
    }
    #[cfg(kani)]
    {
        match f() {
            Ok(()) => ReturnCode::Ok as i32,
            Err(e) => e as i32,
        }
    }
}

#[inline]
fn check_req_out<T>(ptr: *mut T) -> DdsResult<()> {
    if ptr.is_null() || !ptr.is_aligned() {
        return Err(ReturnCode::BadParameter);
    }
    Ok(())
}

#[inline]
fn check_opt_out<T>(ptr: *mut T) -> DdsResult<()> {
    if !ptr.is_null() && !ptr.is_aligned() {
        return Err(ReturnCode::BadParameter);
    }
    Ok(())
}

/// # Safety
/// Caller MUST pass either `NULL` or a pointer to a valid, immutable NUL-terminated byte
/// string for the entire lifetime `'a` whose readable allocation spans at least through the
/// first `0x00` byte or `max_len.min(MAX_C_EXPR_LEN) + 1` bytes, whichever comes first.
pub(crate) unsafe fn read_c_bytes<'a>(ptr: *const c_char, max_len: usize) -> DdsResult<&'a [u8]> {
    if ptr.is_null() {
        return Err(ReturnCode::BadParameter);
    }
    let limit = max_len.min(MAX_C_EXPR_LEN);
    for i in 0..=limit {
        // SAFETY: Caller guarantees valid readable storage through the NUL terminator within `limit`.
        if unsafe { ptr.add(i).read() } == 0 {
            // SAFETY: Bytes `0..i` precede the NUL terminator in the same valid allocation.
            return Ok(unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), i) });
        }
    }
    Err(ReturnCode::BadParameter)
}

/// # Safety
/// Caller MUST pass either `NULL` or a valid, immutable NUL-terminated UTF-8 string whose
/// readable allocation extends at least through the first `0x00` byte or
/// `max_len.min(MAX_C_EXPR_LEN) + 1` bytes, whichever comes first.
pub(crate) unsafe fn read_c_str(ptr: *const c_char, max_len: usize) -> DdsResult<String> {
    // SAFETY: Caller upholds NUL-terminated valid C-string preconditions.
    let slice = unsafe { read_c_bytes(ptr, max_len)? };
    let s = core::str::from_utf8(slice).map_err(|_| ReturnCode::BadParameter)?;
    Ok(s.to_owned())
}

/// # Safety
/// `ptr` must be readable for `len` initialized bytes (NULL permitted only when `len == 0`).
pub(crate) unsafe fn read_byte_slice<'a>(ptr: *const u8, len: usize) -> DdsResult<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() || len > MAX_FFI_PAYLOAD_LEN || len > isize::MAX as usize {
        return Err(ReturnCode::BadParameter);
    }
    // SAFETY: Caller guarantees `ptr` points to `len <= isize::MAX` readable bytes.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// # Safety
/// `ptr` must point to `cap` writable (possibly uninitialized) bytes (`NULL` allowed iff `cap == 0`).
/// Capacities above [`MAX_FFI_PAYLOAD_LEN`] are clamped after verifying `cap <= isize::MAX`.
pub(crate) unsafe fn out_byte_slice<'a>(
    ptr: *mut u8,
    cap: usize,
) -> DdsResult<&'a mut [MaybeUninit<u8>]> {
    if cap == 0 {
        return Ok(&mut []);
    }
    if ptr.is_null() || cap > isize::MAX as usize {
        return Err(ReturnCode::BadParameter);
    }
    let bounded_cap = cap.min(MAX_FFI_PAYLOAD_LEN);
    // SAFETY: Caller guarantees unaliased writable buffer; `MaybeUninit<u8>` requires no init invariant.
    Ok(unsafe { std::slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), bounded_cap) })
}

/// # Safety
/// `ptr` must be non-null and naturally aligned for `T`.
pub(crate) unsafe fn write_out<T: Copy>(ptr: *mut T, val: T) -> DdsResult<()> {
    check_req_out(ptr)?;
    // SAFETY: Checked non-null and aligned above.
    unsafe {
        ptr.write(val);
    }
    Ok(())
}

/// # Safety
/// `buf` must be writable for `buf_len` bytes (if `buf_len > 0`) and `out_len` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_version_string(
    buf: *mut c_char,
    buf_len: usize,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(|| {
        check_req_out(out_len)?;
        // SAFETY: Validated inside `out_byte_slice` as `MaybeUninit<u8>`.
        let dst = unsafe { out_byte_slice(buf.cast::<u8>(), buf_len)? };
        let mut written_len = 0usize;
        let res = copy_c_str_bytes(VERSION_BYTES, dst, &mut written_len);
        // SAFETY: Validated above.
        unsafe { write_out(out_len, written_len)? };
        res
    })
}

/// # Safety
/// `out_handle` must point to a writable, aligned `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_bus_create(out_handle: *mut u64) -> i32 {
    ffi_guard(|| {
        check_req_out(out_handle)?;
        let h = with_table(&BUSES, |tbl| tbl.insert(InProcessBus::new()))?;
        // SAFETY: Validated above.
        unsafe { write_out(out_handle, h) }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dds_bus_destroy(bus_handle: u64) -> i32 {
    ffi_guard(|| {
        let removed = with_table(&BUSES, |tbl| tbl.remove(bus_handle))?;
        drop(removed);
        Ok(())
    })
}

/// # Safety
/// `out_handle` must point to a writable, aligned `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_participant_create_inprocess(
    domain_id: i32,
    bus_handle: u64,
    port_hint: u32,
    out_handle: *mut u64,
) -> i32 {
    ffi_guard(|| {
        check_req_out(out_handle)?;
        let dom = DomainId::new(domain_id)?;
        let bus = with_table(&BUSES, |tbl| Ok(tbl.get(bus_handle)?.clone()))?;
        let dp = DomainParticipantFactory::create_inprocess_participant(dom, &bus, port_hint);
        let h = with_table(&PARTICIPANTS, |tbl| tbl.insert(dp))?;
        // SAFETY: Validated above.
        unsafe { write_out(out_handle, h) }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dds_participant_destroy(participant_handle: u64) -> i32 {
    ffi_guard(|| {
        let removed = with_table(&PARTICIPANTS, |tbl| tbl.remove(participant_handle))?;
        drop(removed);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dds_participant_discover(p1_handle: u64, p2_handle: u64) -> i32 {
    ffi_guard(|| {
        with_table(&PARTICIPANTS, |tbl| {
            let (p1, p2) = tbl.get_two_mut(p1_handle, p2_handle)?;
            p1.discover_participant(p2);
            Ok(())
        })
    })
}

/// # Safety
/// `out_events` is optional (may be NULL; must be aligned if non-NULL).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_participant_drive(
    participant_handle: u64,
    sec: i32,
    nanosec: u32,
    out_events: *mut usize,
) -> i32 {
    ffi_guard(|| {
        check_opt_out(out_events)?;
        let now = Time::new(sec, nanosec)?;
        let ev = with_table(&PARTICIPANTS, |tbl| {
            tbl.get_mut(participant_handle)?.drive(now)
        })?;
        if !out_events.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_events, ev)? };
        }
        Ok(())
    })
}

/// # Safety
/// `topic_name` and `type_name` must be valid NUL-terminated UTF-8 strings (`<= DDS_MAX_NAME_LEN`),
/// and `out_eid` must be a valid writable `uint32_t *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_writer_create(
    participant_handle: u64,
    topic_name: *const c_char,
    type_name: *const c_char,
    reliable: u8,
    out_eid: *mut u32,
) -> i32 {
    ffi_guard(|| {
        check_req_out(out_eid)?;
        // SAFETY: Caller guarantees NUL-terminated C strings.
        let tname = unsafe { read_c_str(topic_name, MAX_C_NAME_LEN)? };
        // SAFETY: Caller guarantees NUL-terminated C strings.
        let ty = unsafe { read_c_str(type_name, MAX_C_NAME_LEN)? };
        let qos = OfferedEndpointQos {
            reliability: if reliable != 0 {
                ReliabilityQos::default_writer()
            } else {
                ReliabilityQos {
                    kind: ReliabilityKind::BestEffort,
                    max_blocking_time: Duration::ZERO,
                }
            },
            history: HistoryQos {
                kind: HistoryKind::KeepLast,
                depth: 64,
            },
            ..Default::default()
        };
        let eid = with_table(&PARTICIPANTS, |tbl| {
            let dp = tbl.get_mut(participant_handle)?;
            let topic = dp.create_topic(&tname, &ty)?;
            dp.create_datawriter(&Publisher::default(), topic, qos, 0, 64)
        })?;
        // SAFETY: Validated above.
        unsafe { write_out(out_eid, u32::from_be_bytes(eid.0)) }
    })
}

/// # Safety
/// `data` must cover `len` readable bytes (NULL allowed iff `len == 0`); `out_sn` may be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_writer_write(
    participant_handle: u64,
    writer_eid_u32: u32,
    data: *const u8,
    len: usize,
    sec: i32,
    nanosec: u32,
    out_sn: *mut i64,
) -> i32 {
    ffi_guard(|| {
        check_opt_out(out_sn)?;
        let now = Time::new(sec, nanosec)?;
        // SAFETY: Validated inside `read_byte_slice`.
        let raw = unsafe { read_byte_slice(data, len)? };
        let mut framed = Vec::with_capacity(4 + raw.len());
        framed.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        framed.extend_from_slice(raw);
        let eid = EntityId(writer_eid_u32.to_be_bytes());
        let sn = with_table(&PARTICIPANTS, |tbl| {
            let dp = tbl.get_mut(participant_handle)?;
            let dw = dp.writers.get_mut(&eid).ok_or(ReturnCode::BadParameter)?;
            dw.write(framed, now)
        })?;
        if !out_sn.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_sn, sn.to_i64())? };
        }
        Ok(())
    })
}

/// # Safety
/// `topic_name` and `type_name` must be valid NUL-terminated UTF-8 strings (`<= DDS_MAX_NAME_LEN`),
/// and `out_eid` must be a valid writable `uint32_t *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_reader_create(
    participant_handle: u64,
    topic_name: *const c_char,
    type_name: *const c_char,
    reliable: u8,
    out_eid: *mut u32,
) -> i32 {
    ffi_guard(|| {
        check_req_out(out_eid)?;
        // SAFETY: Caller guarantees NUL-terminated C strings.
        let tname = unsafe { read_c_str(topic_name, MAX_C_NAME_LEN)? };
        // SAFETY: Caller guarantees NUL-terminated C strings.
        let ty = unsafe { read_c_str(type_name, MAX_C_NAME_LEN)? };
        let qos = RequestedEndpointQos {
            reliability: if reliable != 0 {
                ReliabilityQos {
                    kind: ReliabilityKind::Reliable,
                    max_blocking_time: Duration::from_millis(100).unwrap_or(Duration::ZERO),
                }
            } else {
                ReliabilityQos::default_reader()
            },
            history: HistoryQos {
                kind: HistoryKind::KeepLast,
                depth: 64,
            },
            ..Default::default()
        };
        let eid = with_table(&PARTICIPANTS, |tbl| {
            let dp = tbl.get_mut(participant_handle)?;
            let topic = dp.create_topic(&tname, &ty)?;
            dp.create_datareader(&Subscriber::default(), topic, qos)
        })?;
        // SAFETY: Validated above.
        unsafe { write_out(out_eid, u32::from_be_bytes(eid.0)) }
    })
}

/// # Safety
/// `out_buf` must be writable for `buf_cap` bytes (if non-zero), `out_len` must be valid,
/// and optional `out_valid` must be aligned if non-NULL.
///
/// Non-destructive when `buf_cap` is smaller than the next queued sample: reports required byte
/// count in `*out_len` and returns `DDS_RETCODE_OUT_OF_RESOURCES` without removing the sample.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_reader_take(
    participant_handle: u64,
    reader_eid_u32: u32,
    out_buf: *mut u8,
    buf_cap: usize,
    out_len: *mut usize,
    out_valid: *mut u8,
) -> i32 {
    ffi_guard(|| {
        check_req_out(out_len)?;
        check_opt_out(out_valid)?;
        // SAFETY: Validated as `MaybeUninit<u8>`.
        let dst = unsafe { out_byte_slice(out_buf, buf_cap)? };
        let eid = EntityId(reader_eid_u32.to_be_bytes());

        enum PeekDecision {
            Empty,
            TooSmall { needed: usize, valid: u8 },
            Ready,
            Corrupt,
        }

        let decision = with_table(&PARTICIPANTS, |tbl| {
            let dp = tbl.get_mut(participant_handle)?;
            let dr = dp.readers.get_mut(&eid).ok_or(ReturnCode::BadParameter)?;
            let Some(peeked) = dr.peek_next_raw() else {
                return Ok(PeekDecision::Empty);
            };
            let valid_u8 = u8::from(peeked.info.valid_data);
            let Ok(slice) = extract_ffi_payload(&peeked.payload) else {
                // Consume permanently corrupt head sample to prevent head-of-line deadlock
                let _ = dr.take_raw(1);
                return Ok(PeekDecision::Corrupt);
            };
            if slice.len() > dst.len() {
                return Ok(PeekDecision::TooSmall {
                    needed: slice.len(),
                    valid: valid_u8,
                });
            }
            Ok(PeekDecision::Ready)
        })?;

        match decision {
            PeekDecision::Empty => Err(ReturnCode::NoData),
            PeekDecision::Corrupt => {
                // SAFETY: Validated above.
                unsafe { write_out(out_len, 0)? };
                if !out_valid.is_null() {
                    // SAFETY: Validated above.
                    unsafe { write_out(out_valid, 0)? };
                }
                Err(ReturnCode::BadParameter)
            }
            PeekDecision::TooSmall { needed, valid } => {
                // SAFETY: Validated above.
                unsafe { write_out(out_len, needed)? };
                if !out_valid.is_null() {
                    // SAFETY: Validated above.
                    unsafe { write_out(out_valid, valid)? };
                }
                Err(ReturnCode::OutOfResources)
            }
            PeekDecision::Ready => {
                let sample = with_table(&PARTICIPANTS, |tbl| {
                    let dp = tbl.get_mut(participant_handle)?;
                    let dr = dp.readers.get_mut(&eid).ok_or(ReturnCode::BadParameter)?;
                    dr.take_raw(1).into_iter().next().ok_or(ReturnCode::NoData)
                })?;
                let slice = extract_ffi_payload(&sample.payload)?;
                let mut written_len = 0usize;
                let copy_res = copy_bounded_bytes(slice, dst, &mut written_len);
                // SAFETY: Validated above.
                unsafe { write_out(out_len, written_len)? };
                if !out_valid.is_null() {
                    // SAFETY: Validated above.
                    unsafe { write_out(out_valid, u8::from(sample.info.valid_data))? };
                }
                copy_res
            }
        }
    })
}

/// # Safety
/// `expr` and `field_name` must be valid NUL-terminated UTF-8 strings; `out_matched` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_sql_filter_eval(
    expr: *const c_char,
    field_name: *const c_char,
    field_i64: i64,
    out_matched: *mut u8,
) -> i32 {
    ffi_guard(|| {
        check_req_out(out_matched)?;
        // SAFETY: Caller guarantees NUL-terminated C strings.
        let e_str = unsafe { read_c_str(expr, MAX_C_EXPR_LEN)? };
        // SAFETY: Caller guarantees NUL-terminated C strings.
        let f_str = unsafe { read_c_str(field_name, MAX_C_NAME_LEN)? };
        let parsed = FilterExpression::parse(&e_str)?;
        let mut map = FieldMap::new();
        map.insert(f_str, SqlValue::Int(field_i64));
        let matched = parsed.eval(&map, &[])?;
        // SAFETY: Validated above.
        unsafe { write_out(out_matched, u8::from(matched)) }
    })
}

/// # Safety
/// `xml` must cover `xml_len` readable bytes (NULL allowed iff `xml_len == 0`); `out_*` optional.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_tsn_xml_validate(
    xml: *const u8,
    xml_len: usize,
    out_talkers: *mut usize,
    out_listeners: *mut usize,
) -> i32 {
    ffi_guard(|| {
        check_opt_out(out_talkers)?;
        check_opt_out(out_listeners)?;
        // SAFETY: Validated inside `read_byte_slice`.
        let raw = unsafe { read_byte_slice(xml, xml_len)? };
        let s = std::str::from_utf8(raw).map_err(|_| ReturnCode::BadParameter)?;
        let dep = TsnXmlParser::parse(s)?;
        let mut talkers = 0usize;
        let mut listeners = 0usize;
        for ep in &dep.endpoints {
            let _ = ep.validate_strict()?;
            match ep.kind {
                TsnEndpointKind::Talker => talkers += 1,
                TsnEndpointKind::Listener => listeners += 1,
            }
        }
        if !out_talkers.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_talkers, talkers)? };
        }
        if !out_listeners.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_listeners, listeners)? };
        }
        Ok(())
    })
}

/// # Safety
/// `out_handle` must point to a writable, aligned `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_robot_server_create(max_speed: f32, out_handle: *mut u64) -> i32 {
    ffi_guard(|| {
        check_req_out(out_handle)?;
        let srv = RobotControlServer::try_new(max_speed)?;
        let h = with_table(&ROBOT_SERVERS, |tbl| tbl.insert(srv))?;
        // SAFETY: Validated above.
        unsafe { write_out(out_handle, h) }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dds_robot_server_destroy(server_handle: u64) -> i32 {
    ffi_guard(|| {
        let _removed = with_table(&ROBOT_SERVERS, |tbl| tbl.remove(server_handle))?;
        Ok(())
    })
}

/// # Safety
/// Optional `out_*` pointers may be NULL; when non-NULL must be writable and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_robot_set_speed(
    server_handle: u64,
    speed: f32,
    out_prev_speed: *mut f32,
    out_remote_ex: *mut i32,
    out_too_fast: *mut u8,
) -> i32 {
    ffi_guard(|| {
        check_opt_out(out_prev_speed)?;
        check_opt_out(out_remote_ex)?;
        check_opt_out(out_too_fast)?;
        let (ex, ret) = with_table(&ROBOT_SERVERS, |tbl| {
            Ok(tbl
                .get_mut(server_handle)?
                .handle(RobotCall::SetSpeed(speed)))
        })?;
        let (prev_val, fast_u8) = match ret {
            RobotReturn::SetSpeed(RobotSetSpeedResult::Ok(prev)) => (prev, 0u8),
            RobotReturn::SetSpeed(RobotSetSpeedResult::TooFast) => (0.0f32, 1u8),
            _ => (0.0f32, 0u8),
        };
        if !out_remote_ex.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_remote_ex, ex.to_i32())? };
        }
        if !out_too_fast.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_too_fast, fast_u8)? };
        }
        if !out_prev_speed.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_prev_speed, prev_val)? };
        }
        Ok(())
    })
}

/// # Safety
/// `out_speed` must be non-null and aligned for `float`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_robot_get_speed(server_handle: u64, out_speed: *mut f32) -> i32 {
    ffi_guard(|| {
        check_req_out(out_speed)?;
        let speed = with_table(&ROBOT_SERVERS, |tbl| {
            Ok(tbl.get(server_handle)?.current_speed)
        })?;
        // SAFETY: Validated above.
        unsafe { write_out(out_speed, speed) }
    })
}

/// # Safety
/// `out_handle` must point to a writable, aligned `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_stat_i32_create(period_ms: u32, out_handle: *mut u64) -> i32 {
    ffi_guard(|| {
        check_req_out(out_handle)?;
        let h = with_table(&STAT_I32S, |tbl| {
            tbl.insert(Int32StatAccumulator::new(period_ms))
        })?;
        // SAFETY: Validated above.
        unsafe { write_out(out_handle, h) }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dds_stat_i32_destroy(stat_handle: u64) -> i32 {
    ffi_guard(|| {
        let _removed = with_table(&STAT_I32S, |tbl| tbl.remove(stat_handle))?;
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn dds_stat_i32_record(stat_handle: u64, value: i32) -> i32 {
    ffi_guard(|| {
        with_table(&STAT_I32S, |tbl| {
            tbl.get_mut(stat_handle)?.record(value);
            Ok(())
        })
    })
}

/// # Safety
/// Optional `out_*` pointers may be NULL; non-NULL pointers must be writable and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dds_stat_i32_snapshot(
    stat_handle: u64,
    out_count: *mut u32,
    out_mean: *mut i32,
    out_min: *mut i32,
    out_max: *mut i32,
) -> i32 {
    ffi_guard(|| {
        check_opt_out(out_count)?;
        check_opt_out(out_mean)?;
        check_opt_out(out_min)?;
        check_opt_out(out_max)?;
        let st = with_table(&STAT_I32S, |tbl| Ok(tbl.get(stat_handle)?.snapshot()))?;
        if !out_count.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_count, st.count)? };
        }
        if !out_mean.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_mean, st.mean)? };
        }
        if !out_min.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_min, st.min)? };
        }
        if !out_max.is_null() {
            // SAFETY: Validated above.
            unsafe { write_out(out_max, st.max)? };
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn ffi_handles_pubsub_filter_tsn_robot_stat_and_error_guards() {
        // Generational HandleTable ABA immunity + MAX_HANDLES limit + true u32::MAX retirement
        let mut tbl: handles::HandleTable<u32> = handles::HandleTable::new();
        assert_eq!(tbl.active_count(), 0);
        let h1 = tbl.insert(10).unwrap();
        assert_eq!(*tbl.get(h1).unwrap(), 10);
        assert_eq!(tbl.active_count(), 1);
        assert_eq!(tbl.remove(h1).unwrap(), 10);
        assert_eq!(tbl.get(h1).err(), Some(ReturnCode::BadParameter));
        assert_eq!(tbl.get(0).err(), Some(ReturnCode::BadParameter));
        assert_eq!(
            tbl.get((1u64 << 32) | 999).err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(tbl.get(1).err(), Some(ReturnCode::BadParameter));
        let h2 = tbl.insert(20).unwrap();
        assert_ne!(h1, h2);
        assert_eq!(tbl.get(h1).err(), Some(ReturnCode::BadParameter));
        assert_eq!(
            tbl.get_two_mut(h2, h2).err(),
            Some(ReturnCode::BadParameter)
        );
        let h3 = tbl.insert(30).unwrap();
        let (a, b) = tbl.get_two_mut(h3, h2).unwrap();
        *a += 1;
        *b += 2;
        assert_eq!(*tbl.get(h2).unwrap(), 22);
        assert_eq!(*tbl.get(h3).unwrap(), 31);

        // True u32::MAX generation retirement: slot permanently retired without wrap
        let mut max_tbl = handles::HandleTable::<u32>::new();
        let hx = max_tbl.insert(1).unwrap();
        let hx_max = max_tbl.set_slot_gen_for_test(hx, u32::MAX).unwrap();
        assert_eq!(max_tbl.remove(hx_max).unwrap(), 1);
        let hy = max_tbl.insert(2).unwrap();
        assert_ne!(hy & 0xffff_ffff, hx_max & 0xffff_ffff);

        // Short buffer + oversized buffer clamp + uninitialized C output buffer
        let mut ver_len = 0usize;
        let mut small = [MaybeUninit::<c_char>::uninit(); 4];
        unsafe {
            assert_eq!(
                dds_version_string(small.as_mut_ptr().cast(), small.len(), &mut ver_len),
                ReturnCode::OutOfResources as i32
            );
            assert_eq!(ver_len, VERSION_BYTES.len());
            assert_eq!(
                dds_version_string(core::ptr::null_mut(), 0, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            let mut vbuf = [MaybeUninit::<u8>::uninit(); 64];
            assert_eq!(
                dds_version_string(vbuf.as_mut_ptr().cast(), vbuf.len(), &mut ver_len),
                0
            );
            let mut big_vbuf =
                vec![MaybeUninit::<u8>::uninit(); super::handles::MAX_FFI_PAYLOAD_LEN];
            assert_eq!(
                dds_version_string(big_vbuf.as_mut_ptr().cast(), 200_000, &mut ver_len),
                0
            );
            let init_ver = std::slice::from_raw_parts(vbuf.as_ptr().cast::<u8>(), ver_len + 1);
            assert_eq!(&init_ver[..ver_len], VERSION_BYTES);
            assert_eq!(init_ver[ver_len], 0);
        }

        // End-to-end DDS pub/sub + NON-DESTRUCTIVE short buffer take_raw retry
        let mut bus = 0u64;
        let mut p1 = 0u64;
        let mut p2 = 0u64;
        let mut w_eid = 0u32;
        let mut r_eid = 0u32;
        let tname = CString::new("Sensor").unwrap();
        let ty = CString::new("Telemetry").unwrap();
        unsafe {
            assert_eq!(dds_bus_create(&mut bus), 0);
            assert_eq!(
                dds_bus_create(core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(dds_participant_create_inprocess(7, bus, 7400, &mut p1), 0);
            assert_eq!(dds_participant_create_inprocess(7, bus, 7401, &mut p2), 0);
            assert_eq!(
                dds_participant_create_inprocess(-1, bus, 7402, &mut p2),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(
                dds_participant_discover(p1, p1),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(dds_participant_discover(p1, p2), 0);
            assert_eq!(
                dds_writer_create(p1, tname.as_ptr(), ty.as_ptr(), 1, &mut w_eid),
                0
            );
            assert_eq!(
                dds_reader_create(p2, tname.as_ptr(), ty.as_ptr(), 1, &mut r_eid),
                0
            );
            assert_eq!(dds_participant_discover(p1, p2), 0);
            let mut sn = 0i64;
            let payload = b"hello-ffi";
            assert_eq!(
                dds_writer_write(p1, w_eid, payload.as_ptr(), payload.len(), 1, 0, &mut sn),
                0
            );
            assert_eq!(sn, 1);
            let mut ev = 0usize;
            assert_eq!(dds_participant_drive(p1, 1, 0, &mut ev), 0);
            assert_eq!(dds_participant_drive(p2, 1, 0, &mut ev), 0);

            // Two-call C sizing check: short buffer MUST NOT destroy sample!
            let mut tiny_out = [MaybeUninit::<u8>::uninit(); 4];
            let mut rlen = 0usize;
            let mut rvalid = 0u8;
            assert_eq!(
                dds_reader_take(
                    p2,
                    r_eid,
                    tiny_out.as_mut_ptr().cast(),
                    tiny_out.len(),
                    &mut rlen,
                    &mut rvalid
                ),
                ReturnCode::OutOfResources as i32
            );
            assert_eq!(rlen, payload.len());
            assert_eq!(rvalid, 1);

            let mut rbuf = [MaybeUninit::<u8>::uninit(); 64];
            assert_eq!(
                dds_reader_take(
                    p2,
                    r_eid,
                    rbuf.as_mut_ptr().cast(),
                    rbuf.len(),
                    &mut rlen,
                    &mut rvalid
                ),
                0
            );
            assert_eq!(rvalid, 1);
            assert_eq!(
                std::slice::from_raw_parts(rbuf.as_ptr().cast::<u8>(), rlen),
                payload
            );
            assert_eq!(
                dds_reader_take(
                    p2,
                    r_eid,
                    rbuf.as_mut_ptr().cast(),
                    rbuf.len(),
                    &mut rlen,
                    &mut rvalid
                ),
                ReturnCode::NoData as i32
            );

            // Best-effort endpoints + empty write + zero-length invalid pointer guard
            let mut w_be = 0u32;
            let mut r_be = 0u32;
            assert_eq!(
                dds_writer_create(p1, tname.as_ptr(), ty.as_ptr(), 0, &mut w_be),
                0
            );
            assert_eq!(
                dds_reader_create(p2, tname.as_ptr(), ty.as_ptr(), 0, &mut r_be),
                0
            );
            assert_eq!(
                dds_writer_write(p1, w_be, core::ptr::null(), 0, 1, 0, core::ptr::null_mut()),
                0
            );
            assert_eq!(
                dds_writer_write(p1, w_be, core::ptr::null(), 10, 1, 0, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(dds_participant_destroy(p1), 0);
            assert_eq!(dds_participant_destroy(p2), 0);
            assert_eq!(dds_participant_destroy(p1), ReturnCode::BadParameter as i32);
            assert_eq!(dds_bus_destroy(bus), 0);
        }

        // SQL Filter + TSN XML
        let expr = CString::new("temp > 10").unwrap();
        let fld = CString::new("temp").unwrap();
        let mut matched = 0u8;
        unsafe {
            assert_eq!(
                dds_sql_filter_eval(expr.as_ptr(), fld.as_ptr(), 42, &mut matched),
                0
            );
            assert_eq!(matched, 1);
            let bad_utf8 = b"\xff\x00";
            assert_eq!(
                dds_sql_filter_eval(bad_utf8.as_ptr().cast(), fld.as_ptr(), 1, &mut matched),
                ReturnCode::BadParameter as i32
            );
            let xml = br#"<dds><deployment_library name="D"><deployment name="X"><configuration><tsn><tsn_talker name="T1" stream_name="S1" datawriter_ref="App::DW1"><traffic_specification><periodicity><sec>0</sec><nanosec>1000000</nanosec></periodicity><samples_per_period>1</samples_per_period><max_bytes_per_sample>64</max_bytes_per_sample><time_aware><latest_transmit_offset>500000</latest_transmit_offset></time_aware></traffic_specification></tsn_talker><tsn_listener name="L1" stream_name="S1" datareader_ref="App::DR1"/></tsn></configuration></deployment></deployment_library></dds>"#;
            let mut nt = 0usize;
            let mut nl = 0usize;
            assert_eq!(
                dds_tsn_xml_validate(xml.as_ptr(), xml.len(), &mut nt, &mut nl),
                0
            );
            assert_eq!((nt, nl), (1, 1));
        }

        // Robot server + Stat accumulator via FFI
        let mut rs = 0u64;
        let mut st = 0u64;
        unsafe {
            assert_eq!(
                dds_robot_server_create(f32::NAN, &mut rs),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(dds_robot_server_create(10.0, &mut rs), 0);
            let mut prev = 0.0f32;
            let mut ex = 0i32;
            let mut too_fast = 0u8;
            assert_eq!(
                dds_robot_set_speed(rs, 6.0, &mut prev, &mut ex, &mut too_fast),
                0
            );
            assert_eq!(too_fast, 0);
            assert_eq!(prev, 0.0);
            prev = 999.0;
            assert_eq!(
                dds_robot_set_speed(rs, 99.0, &mut prev, &mut ex, &mut too_fast),
                0
            );
            assert_eq!(too_fast, 1);
            assert_eq!(prev, 0.0); // deterministically zeroed on TooFast
            assert_eq!(
                dds_robot_set_speed(rs, -1.0, &mut prev, &mut ex, &mut too_fast),
                0
            );
            assert_ne!(ex, 0);
            let mut cur = 0.0f32;
            assert_eq!(dds_robot_get_speed(rs, &mut cur), 0);
            assert_eq!(cur, 6.0);
            assert_eq!(dds_robot_server_destroy(rs), 0);

            assert_eq!(dds_stat_i32_create(100, &mut st), 0);
            assert_eq!(dds_stat_i32_record(st, 10), 0);
            assert_eq!(dds_stat_i32_record(st, 30), 0);
            let (mut cnt, mut mean, mut min, mut max) = (0u32, 0i32, 0i32, 0i32);
            assert_eq!(
                dds_stat_i32_snapshot(st, &mut cnt, &mut mean, &mut min, &mut max),
                0
            );
            assert_eq!((cnt, mean, min, max), (2, 20, 10, 30));
            assert_eq!(
                dds_stat_i32_snapshot(
                    st,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                0
            );
            assert_eq!(dds_stat_i32_destroy(st), 0);
        }

        // HandleTable capacity + alignment rejection + ffi_guard unwind + corrupt extract_ffi_payload paths
        let mut full_tbl: handles::HandleTable<u32> = handles::HandleTable::new();
        for i in 0..handles::MAX_HANDLES {
            full_tbl.insert(i as u32).unwrap();
        }
        assert_eq!(full_tbl.insert(999).err(), Some(ReturnCode::OutOfResources));

        let mut out_l = 0usize;
        let mut tiny = [MaybeUninit::<u8>::uninit(); 2];
        assert_eq!(
            copy_bounded_bytes(b"hello", &mut tiny, &mut out_l),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(out_l, 5);
        assert_eq!(
            ffi_guard(|| panic!("intentional ffi_guard test")),
            ReturnCode::Error as i32
        );
        assert_eq!(extract_ffi_payload(&[1, 2]), Err(ReturnCode::BadParameter));
        assert_eq!(
            extract_ffi_payload(&[0, 0, 0, 0, 0, 0, 1, 0]),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            extract_ffi_payload(&[1, 0, 0, 0, b'a', 0, 0, 0]).unwrap(),
            b"a"
        );
        assert_eq!(
            extract_ffi_payload(&(MAX_FFI_PAYLOAD_LEN as u32 + 1).to_le_bytes()),
            Err(ReturnCode::BadParameter)
        );

        unsafe {
            assert_eq!(
                read_c_str(core::ptr::null(), 16),
                Err(ReturnCode::BadParameter)
            );
            let nonul = [b'a'; 16];
            assert_eq!(
                read_c_str(nonul.as_ptr().cast(), 8),
                Err(ReturnCode::BadParameter)
            );
            let bad_utf8 = [0xffu8, 0];
            assert_eq!(
                read_c_str(bad_utf8.as_ptr().cast(), 8),
                Err(ReturnCode::BadParameter)
            );
            assert!(out_byte_slice(core::ptr::null_mut(), 0).is_ok());
            assert_eq!(
                out_byte_slice(core::ptr::null_mut(), 4).err(),
                Some(ReturnCode::BadParameter)
            );
            assert_eq!(
                write_out(core::ptr::null_mut::<u32>(), 1),
                Err(ReturnCode::BadParameter)
            );
            let misalign_buf = [0u8; 8];
            let misalign_u64 = misalign_buf.as_ptr().add(1).cast::<u64>().cast_mut();
            assert_eq!(check_req_out(misalign_u64), Err(ReturnCode::BadParameter));
            assert_eq!(check_opt_out(misalign_u64), Err(ReturnCode::BadParameter));
            assert_eq!(
                dds_participant_create_inprocess(0, 0, 7400, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(
                dds_writer_create(0, tname.as_ptr(), ty.as_ptr(), 1, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(
                dds_reader_create(0, tname.as_ptr(), ty.as_ptr(), 1, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(
                dds_reader_take(
                    0,
                    0,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(
                dds_robot_server_create(1.0, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(
                dds_robot_get_speed(0, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(
                dds_stat_i32_create(1, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );

            // Corrupt head sample consumed + next valid sample preserved
            let mut b = 0u64;
            let mut pa = 0u64;
            let mut pb = 0u64;
            let mut w = 0u32;
            let mut r = 0u32;
            assert_eq!(dds_bus_create(&mut b), 0);
            assert_eq!(dds_participant_create_inprocess(8, b, 7500, &mut pa), 0);
            assert_eq!(dds_participant_create_inprocess(8, b, 7501, &mut pb), 0);
            assert_eq!(
                dds_writer_create(pa, tname.as_ptr(), ty.as_ptr(), 1, &mut w),
                0
            );
            assert_eq!(
                dds_reader_create(pb, tname.as_ptr(), ty.as_ptr(), 1, &mut r),
                0
            );
            assert_eq!(dds_participant_discover(pa, pb), 0);
            assert_eq!(dds_participant_drive(pa, 1, 0, core::ptr::null_mut()), 0);
            let eid_r = EntityId(r.to_be_bytes());
            let w_guid = dds_primitives::Guid::new(
                dds_primitives::GuidPrefix([1; 12]),
                EntityId(w.to_be_bytes()),
            );
            let kh = dds_primitives::InstanceHandle([0x33; 16]);
            let t1 = Time::new(1, 0).unwrap();
            let _ = with_table(&PARTICIPANTS, |tbl| {
                let dp = tbl.get_mut(pb)?;
                let dr = dp.readers.get_mut(&eid_r).ok_or(ReturnCode::BadParameter)?;
                let _ = dr.cache.insert_sample(
                    kh,
                    vec![0xff, 0, 0, 0, 1],
                    t1,
                    t1,
                    w_guid,
                    0,
                    dds_primitives::SequenceNumber::from_i64(1),
                );
                let _ = dr.cache.insert_sample(
                    kh,
                    vec![2, 0, 0, 0, 7, 8, 0, 0],
                    t1,
                    t1,
                    w_guid,
                    0,
                    dds_primitives::SequenceNumber::from_i64(2),
                );
                Ok(())
            });
            let mut buf2 = [MaybeUninit::<u8>::uninit(); 16];
            let mut len2 = 0usize;
            assert_eq!(
                dds_reader_take(
                    pb,
                    r,
                    buf2.as_mut_ptr().cast(),
                    16,
                    &mut len2,
                    core::ptr::null_mut()
                ),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(
                dds_reader_take(
                    pb,
                    r,
                    buf2.as_mut_ptr().cast(),
                    16,
                    &mut len2,
                    core::ptr::null_mut()
                ),
                0
            );
            assert_eq!(
                std::slice::from_raw_parts(buf2.as_ptr().cast::<u8>(), len2),
                &[7, 8]
            );
            assert_eq!(dds_participant_destroy(pa), 0);
            assert_eq!(dds_participant_destroy(pb), 0);
            assert_eq!(dds_bus_destroy(b), 0);

            let xml2 = br#"<dds><deployment_library name="D"><deployment name="X"><configuration><tsn><tsn_listener name="L1" stream_name="S1" datareader_ref="App::DR1"/></tsn></configuration></deployment></deployment_library></dds>"#;
            assert_eq!(
                dds_tsn_xml_validate(
                    xml2.as_ptr(),
                    xml2.len(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                0
            );

            let mut rs2 = 0u64;
            assert_eq!(dds_robot_server_create(5.0, &mut rs2), 0);
            assert_eq!(
                dds_robot_set_speed(
                    rs2,
                    2.0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                0
            );
            assert_eq!(
                dds_robot_set_speed(
                    rs2,
                    99.0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                0
            );
            assert_eq!(
                dds_robot_set_speed(
                    rs2,
                    -1.0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                0
            );
            assert_eq!(dds_robot_server_destroy(rs2), 0);
        }
    }

    #[test]
    fn ffi_handles_table_limits_and_all_error_branches() {
        let mut tbl: super::handles::HandleTable<u32> = super::handles::HandleTable::default();
        assert_eq!(tbl.active_count(), 0);
        assert_eq!(tbl.get(1).err(), Some(ReturnCode::BadParameter));
        assert_eq!(tbl.get(u64::MAX).err(), Some(ReturnCode::BadParameter));
        for i in 0..super::handles::MAX_HANDLES {
            assert!(tbl.insert(i as u32).is_ok());
        }
        assert_eq!(tbl.get(1).err(), Some(ReturnCode::BadParameter)); // gen_id == 0 with valid idx < len
        assert_eq!(tbl.insert(0).err(), Some(ReturnCode::OutOfResources));

        assert_eq!(
            extract_ffi_payload(&[]).err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            extract_ffi_payload(&10u32.to_le_bytes()).err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            extract_ffi_payload(&[1, 0, 0, 0, b'x', 0]).err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            extract_ffi_payload(&[1, 0, 0, 0, b'x', 0, 0, 9]).err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            extract_ffi_payload(&[1, 0, 0, 0, b'x', 0, 9, 0]).err(),
            Some(ReturnCode::BadParameter)
        );
        assert_eq!(
            extract_ffi_payload(&[1, 0, 0, 0, b'x', 9, 0, 0]).err(),
            Some(ReturnCode::BadParameter)
        );
        let over_buf = vec![0x5Au8; super::handles::MAX_FFI_PAYLOAD_LEN + 1];
        unsafe {
            assert_eq!(
                read_byte_slice(over_buf.as_ptr(), super::handles::MAX_FFI_PAYLOAD_LEN)
                    .map(|s| s.len()),
                Ok(super::handles::MAX_FFI_PAYLOAD_LEN)
            );
            assert_eq!(
                read_byte_slice(over_buf.as_ptr(), super::handles::MAX_FFI_PAYLOAD_LEN + 1).err(),
                Some(ReturnCode::BadParameter)
            );
        }

        unsafe {
            assert_eq!(
                dds_version_string(core::ptr::null_mut(), 0, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            let mut out_len = 0usize;
            assert_eq!(
                dds_version_string(core::ptr::null_mut(), 0, &mut out_len),
                ReturnCode::OutOfResources as i32
            );
            assert_eq!(dds_bus_destroy(0), ReturnCode::BadParameter as i32);
            assert_eq!(
                dds_participant_discover(0, 0),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(
                dds_participant_drive(0, 0, 0, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(
                dds_participant_drive(0, 0, 1_000_000_000, core::ptr::null_mut()),
                ReturnCode::BadParameter as i32
            );
            let empty = b"\0";
            assert_eq!(
                dds_sql_filter_eval(
                    core::ptr::null(),
                    empty.as_ptr().cast(),
                    0,
                    core::ptr::null_mut()
                ),
                ReturnCode::BadParameter as i32
            );
            let bad_xml = b"<dds";
            assert_eq!(
                dds_tsn_xml_validate(
                    bad_xml.as_ptr(),
                    bad_xml.len(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(dds_robot_server_destroy(0), ReturnCode::BadParameter as i32);
            assert_eq!(
                dds_robot_set_speed(
                    0,
                    f32::NAN,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                ReturnCode::BadParameter as i32
            );
            assert_eq!(dds_stat_i32_destroy(0), ReturnCode::BadParameter as i32);
            assert_eq!(dds_stat_i32_record(0, 1), ReturnCode::BadParameter as i32);
            assert_eq!(
                dds_stat_i32_snapshot(
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                ReturnCode::BadParameter as i32
            );
        }
    }
}
