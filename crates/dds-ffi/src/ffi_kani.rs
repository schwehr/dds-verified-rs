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

//! Comprehensive bounded AWS Kani formal proofs for `dds-ffi` pointer, `MaybeUninit`,
//! C-string, handle-table ABA, and framing invariants.

use crate::handles::{
    HandleTable, MAX_FFI_PAYLOAD_LEN, copy_bounded_bytes, copy_c_str_bytes, extract_ffi_payload,
};
use crate::{
    MAX_C_EXPR_LEN, VERSION_BYTES, dds_version_string, out_byte_slice, read_byte_slice,
    read_c_bytes, write_out,
};
use core::ffi::c_char;
use core::mem::MaybeUninit;
use dds_primitives::ReturnCode;

#[kani::proof]
#[kani::unwind(6)]
fn kani_ffi_bounded_copy_and_null_guards() {
    let src_len: usize = kani::any();
    let dst_len: usize = kani::any();
    kani::assume(src_len <= 4 && dst_len <= 4);
    let src: [u8; 4] = kani::any();

    // Fresh uninitialized destination buffers verified separately for both helpers
    let mut dst1 = [MaybeUninit::<u8>::uninit(); 4];
    let mut out_len = 0usize;
    let res = copy_bounded_bytes(&src[..src_len], &mut dst1[..dst_len], &mut out_len);
    assert_eq!(out_len, src_len);
    assert_eq!(res.is_ok(), src_len <= dst_len);
    if res.is_ok() {
        for i in 0..src_len {
            // SAFETY: Bytes `0..src_len` were explicitly written on Ok return.
            assert_eq!(unsafe { dst1[i].assume_init() }, src[i]);
        }
    }

    let mut dst2 = [MaybeUninit::<u8>::uninit(); 4];
    let mut c_out_len = 0usize;
    let c_res = copy_c_str_bytes(&src[..src_len], &mut dst2[..dst_len], &mut c_out_len);
    assert_eq!(c_out_len, src_len);
    assert_eq!(c_res.is_ok(), src_len + 1 <= dst_len);
    if c_res.is_ok() {
        for i in 0..src_len {
            // SAFETY: Bytes `0..src_len` and `dst2[src_len]` NUL were written on Ok.
            assert_eq!(unsafe { dst2[i].assume_init() }, src[i]);
        }
        // SAFETY: `dst2[src_len]` was written as 0.
        assert_eq!(unsafe { dst2[src_len].assume_init() }, 0);
    }

    // Symbolic pointer guards (`read_byte_slice`, `out_byte_slice`, `write_out`)
    let len_arg: usize = kani::any();
    // SAFETY: Null & OOB length rejected before slice construction; valid `<= 4` matches backing buffers.
    unsafe {
        let r_null = read_byte_slice(core::ptr::null(), len_arg);
        assert_eq!(r_null.is_ok(), len_arg == 0);
        let o_null = out_byte_slice(core::ptr::null_mut(), len_arg);
        assert_eq!(o_null.is_ok(), len_arg == 0);

        if len_arg <= 4 {
            let r_valid = read_byte_slice(src.as_ptr(), len_arg).unwrap();
            assert_eq!(r_valid.len(), len_arg);
            let o_valid = out_byte_slice(dst1.as_mut_ptr().cast(), len_arg).unwrap();
            assert_eq!(o_valid.len(), len_arg);
        } else if len_arg > MAX_FFI_PAYLOAD_LEN {
            assert_eq!(
                read_byte_slice(src.as_ptr(), len_arg),
                Err(ReturnCode::BadParameter)
            );
        }
        if len_arg > isize::MAX as usize {
            assert_eq!(
                out_byte_slice(dst1.as_mut_ptr().cast(), len_arg).err(),
                Some(ReturnCode::BadParameter)
            );
        }

        let mut aligned_u64 = [0u64; 2];
        let p_ok = aligned_u64.as_mut_ptr();
        let p_misalign = p_ok.cast::<u8>().add(1).cast::<u64>();
        assert_eq!(
            write_out(core::ptr::null_mut::<u64>(), 7),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(write_out(p_misalign, 7), Err(ReturnCode::BadParameter));
        assert!(write_out(p_ok, 99).is_ok());
        assert_eq!(*p_ok, 99);
    }
}

#[kani::proof]
#[kani::unwind(24)]
fn kani_ffi_c_str_and_version_string_safe() {
    let raw_c: [u8; 4] = kani::any();
    let mut nul_at = None;
    for i in 0..4 {
        if raw_c[i] == 0 {
            nul_at = Some(i);
            break;
        }
    }
    // SAFETY: `raw_c` has 4 readable bytes (`max_len = 3` scans indices `0..=3`).
    let res = unsafe { read_c_bytes(raw_c.as_ptr().cast::<c_char>(), 3) };
    if let Some(pos) = nul_at {
        let slice = res.unwrap();
        assert_eq!(slice.len(), pos);
        for j in 0..pos {
            assert_eq!(slice[j], raw_c[j]);
        }
    } else {
        assert_eq!(res, Err(ReturnCode::BadParameter));
    }
    // `max_len == 0` accepts only immediate NUL; `max_len > MAX_C_EXPR_LEN` clamps cleanly.
    // SAFETY: `raw_c` is 4 readable bytes (`max_len = 0` scans index `0..=0`).
    let zero_res = unsafe { read_c_bytes(raw_c.as_ptr().cast::<c_char>(), 0) };
    assert_eq!(zero_res.is_ok(), raw_c[0] == 0);
    if nul_at.is_some() {
        // SAFETY: `nul_at.is_some()` ensures `read_c_bytes` stops before exceeding 4 bytes even when `usize::MAX` clamps to `MAX_C_EXPR_LEN`.
        let clamped_res = unsafe { read_c_bytes(raw_c.as_ptr().cast::<c_char>(), usize::MAX) };
        assert_eq!(clamped_res.unwrap().len(), nul_at.unwrap());
    }
    // Null rejected safely
    // SAFETY: Null rejected before dereference.
    assert_eq!(
        unsafe { read_c_bytes(core::ptr::null(), 3) },
        Err(ReturnCode::BadParameter)
    );
    let _ = MAX_C_EXPR_LEN;

    // `dds_version_string` across arbitrary `buf_len <= 24` plus null/misaligned out_len guards
    let mut vbuf = [MaybeUninit::<c_char>::uninit(); 24];
    // SAFETY: NULL `out_len` is rejected before writing `vbuf`.
    assert_eq!(
        unsafe { dds_version_string(vbuf.as_mut_ptr().cast(), 24, core::ptr::null_mut()) },
        ReturnCode::BadParameter as i32
    );
    let buf_len: usize = kani::any();
    kani::assume(buf_len <= 24);
    let mut out_len = 0usize;
    // SAFETY: `vbuf` covers `buf_len <= 24` writable bytes; `out_len` is valid.
    let rc = unsafe { dds_version_string(vbuf.as_mut_ptr().cast(), buf_len, &mut out_len) };
    assert_eq!(out_len, VERSION_BYTES.len());
    if buf_len > VERSION_BYTES.len() {
        assert_eq!(rc, 0);
        for k in 0..VERSION_BYTES.len() {
            // SAFETY: Bytes `0..=VERSION_BYTES.len()` were initialized on `Ok`.
            assert_eq!(unsafe { vbuf[k].assume_init() } as u8, VERSION_BYTES[k]);
        }
        // SAFETY: `vbuf[out_len]` was written as NUL.
        assert_eq!(unsafe { vbuf[VERSION_BYTES.len()].assume_init() }, 0);
    } else {
        assert_eq!(rc, ReturnCode::OutOfResources as i32);
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_ffi_handle_bitpack_bijection() {
    let gen_id: u32 = kani::any();
    let idx: u32 = kani::any();
    kani::assume(gen_id != 0 && idx < 4096);
    let handle = ((gen_id as u64) << 32) | (idx as u64);
    assert_ne!(handle, 0);
    assert_eq!((handle >> 32) as u32, gen_id);
    assert_eq!((handle & 0xffff_ffff) as u32, idx);

    let mut tbl: HandleTable<u32> = HandleTable::new();
    let v1: u32 = kani::any();
    let v2: u32 = kani::any();
    let h1 = tbl.insert(v1).unwrap();
    let h2 = tbl.insert(v2).unwrap();
    assert!(tbl.get_two_mut(h1, h1).is_err());
    let (a, b) = tbl.get_two_mut(h1, h2).unwrap();
    assert_eq!(*a, v1);
    assert_eq!(*b, v2);
    let (b2, a2) = tbl.get_two_mut(h2, h1).unwrap();
    assert_eq!(*b2, v2);
    assert_eq!(*a2, v1);

    // Double free & forged handle rejection across get, get_mut, and remove
    assert_eq!(tbl.remove(h1).unwrap(), v1);
    assert!(tbl.remove(h1).is_err());
    let forged: u64 = kani::any();
    if forged != h2 {
        assert!(tbl.get(forged).is_err());
        assert!(tbl.get_mut(forged).is_err());
        assert!(tbl.remove(forged).is_err());
    }

    // Reusing freed slot increments generation cleanly; u32::MAX retires slot
    let h3 = tbl.insert(v1).unwrap();
    assert_ne!(h3, h1);
    let h_max = tbl.set_slot_gen_for_test(h3, u32::MAX).unwrap();
    assert_eq!(tbl.remove(h_max).unwrap(), v1);
    let h4 = tbl.insert(v2).unwrap();
    assert_ne!(h4 & 0xffff_ffff, h_max & 0xffff_ffff);
}

#[kani::proof]
#[kani::unwind(16)]
fn kani_ffi_payload_framing_roundtrip() {
    let total: usize = kani::any();
    kani::assume(total <= 15);
    let wire: [u8; 15] = kani::any();
    let res = extract_ffi_payload(&wire[..total]);
    if total < 4 {
        assert_eq!(res, Err(ReturnCode::BadParameter));
    } else {
        let decl_len = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
        let end = 4usize.checked_add(decl_len);
        let expect_ok = decl_len <= MAX_FFI_PAYLOAD_LEN
            && matches!(end, Some(e) if e <= total && {
                let pad = total - e;
                pad == 0 || (pad <= 3 && total.is_multiple_of(4) && {
                    let mut z = true;
                    let mut k = e;
                    while k < total {
                        if wire[k] != 0 { z = false; }
                        k += 1;
                    }
                    z
                })
            });
        assert_eq!(res.is_ok(), expect_ok);
        if let Ok(out) = res {
            assert_eq!(out.len(), decl_len);
            for i in 0..decl_len {
                assert_eq!(out[i], wire[4 + i]);
            }
        }
    }
}
