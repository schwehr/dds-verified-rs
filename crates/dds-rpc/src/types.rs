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

//! OMG DDS-RPC 1.0 (`rpc_types.idl`) core wire types, MD5 `HASH`, and CDR codecs.

#![forbid(unsafe_code)]

use dds_primitives::{DdsResult, Guid, ReturnCode, SequenceNumber, SliceReader, SliceWriter};

/// Normative `typedef string<255> InstanceName` bound in `rpc_types.idl`.
pub const MAX_INSTANCE_NAME_LEN: usize = 255;

#[rustfmt::skip]
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

#[rustfmt::skip]
const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const fn md5_block(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut m = [0u32; 16];
    let mut idx = 0;
    while idx < 16 {
        let base = idx * 4;
        m[idx] = u32::from_le_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
        idx += 1;
    }

    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
    let mut i = 0;
    while i < 64 {
        let (f, g) = if i < 16 {
            ((b & c) | (!b & d), i)
        } else if i < 32 {
            ((d & b) | (!d & c), (5 * i + 1) % 16)
        } else if i < 48 {
            (b ^ c ^ d, (3 * i + 5) % 16)
        } else {
            (c ^ (b | !d), (7 * i) % 16)
        };
        let temp = d;
        d = c;
        c = b;
        b = b.wrapping_add(
            a.wrapping_add(f)
                .wrapping_add(MD5_K[i])
                .wrapping_add(m[g])
                .rotate_left(MD5_S[i]),
        );
        a = temp;
        i += 1;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

/// Computes the normative OMG DDS-RPC 1.0 §7.5.1.1.2 MD5 `HASH(arg)` over raw bytes:
/// first 4 bytes of `MD5(bytes)` interpreted as a little-endian signed 32-bit integer.
#[must_use]
pub const fn rpc_hash_bytes(bytes: &[u8]) -> i32 {
    let mut state: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut offset = 0usize;
    while offset + 64 <= bytes.len() {
        let mut block = [0u8; 64];
        let mut k = 0;
        while k < 64 {
            block[k] = bytes[offset + k];
            k += 1;
        }
        md5_block(&mut state, &block);
        offset += 64;
    }

    let rem = bytes.len() - offset;
    let mut tail = [0u8; 128];
    let mut k = 0;
    while k < rem {
        tail[k] = bytes[offset + k];
        k += 1;
    }
    tail[rem] = 0x80;
    let total_blocks = if rem + 1 + 8 <= 64 { 1 } else { 2 };
    let bit_len = (bytes.len() as u64).wrapping_mul(8).to_le_bytes();
    let len_pos = total_blocks * 64 - 8;
    let mut j = 0;
    while j < 8 {
        tail[len_pos + j] = bit_len[j];
        j += 1;
    }

    let mut b0 = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        b0[i] = tail[i];
        i += 1;
    }
    md5_block(&mut state, &b0);

    if total_blocks == 2 {
        let mut b1 = [0u8; 64];
        let mut i2 = 0;
        while i2 < 64 {
            b1[i2] = tail[64 + i2];
            i2 += 1;
        }
        md5_block(&mut state, &b1);
    }

    state[0] as i32
}

/// Computes OMG DDS-RPC 1.0 §7.5.1.1.2 `HASH(name)` for an operation or qualified exception name.
#[must_use]
pub const fn rpc_hash(name: &str) -> i32 {
    rpc_hash_bytes(name.as_bytes())
}

/// Normative OMG `dds::SampleIdentity` (`writer_guid` + `sequence_number`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct SampleIdentity {
    pub writer_guid: Guid,
    pub sequence_number: SequenceNumber,
}

impl SampleIdentity {
    /// Fixed CDR byte length (`16 + 4 + 4 = 24`) assuming the cursor is 4-byte aligned.
    pub const WIRE_LEN: usize = 24;

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        w.write_bytes(&self.writer_guid.to_bytes())?;
        w.write_i32(self.sequence_number.high)?;
        w.write_u32(self.sequence_number.low)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let g = Guid::from_bytes(r.read_array::<16>()?);
        let high = r.read_i32()?;
        let low = r.read_u32()?;
        Ok(Self {
            writer_guid: g,
            sequence_number: SequenceNumber::new(high, low),
        })
    }
}

/// Normative OMG `dds::rpc::RemoteExceptionCode_t` (`rpc_types.idl` lines 38–46).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum RemoteExceptionCode {
    #[default]
    Ok = 0,
    Unsupported = 1,
    InvalidArgument = 2,
    OutOfResources = 3,
    UnknownOperation = 4,
    UnknownException = 5,
}

impl RemoteExceptionCode {
    #[must_use]
    pub const fn to_i32(self) -> i32 {
        self as i32
    }

    pub const fn from_i32(raw: i32) -> DdsResult<Self> {
        match raw {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Unsupported),
            2 => Ok(Self::InvalidArgument),
            3 => Ok(Self::OutOfResources),
            4 => Ok(Self::UnknownOperation),
            5 => Ok(Self::UnknownException),
            _ => Err(ReturnCode::BadParameter),
        }
    }
}

/// Normative OMG `dds::rpc::RequestHeader` (`requestId` + bounded `instanceName`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestHeader {
    pub request_id: SampleIdentity,
    pub instance_name: String,
}

impl RequestHeader {
    pub fn validate(&self) -> DdsResult<()> {
        if self.instance_name.len() > MAX_INSTANCE_NAME_LEN || self.instance_name.contains('\0') {
            return Err(ReturnCode::BadParameter);
        }
        Ok(())
    }

    /// Exact CDR byte length of `RequestHeader` assuming a 4-byte aligned start cursor
    /// (excluding encapsulation and omitting trailing struct padding per OMG CDR).
    pub fn encoded_len(&self) -> DdsResult<usize> {
        self.validate()?;
        SampleIdentity::WIRE_LEN
            .checked_add(4)
            .and_then(|n| n.checked_add(self.instance_name.len()))
            .and_then(|n| n.checked_add(1))
            .ok_or(ReturnCode::OutOfResources)
    }

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        self.validate()?;
        self.request_id.encode(w)?;
        w.write_str(&self.instance_name)
    }

    pub fn encode_to_vec(&self, le: bool) -> DdsResult<Vec<u8>> {
        let cap = self.encoded_len()?;
        let mut buf = vec![0u8; cap];
        let written = {
            let mut w = SliceWriter::new(&mut buf, le);
            self.encode(&mut w)?;
            w.position()
        };
        buf.truncate(written);
        Ok(buf)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let request_id = SampleIdentity::decode(r)?;
        let raw_name = r.read_str()?;
        if raw_name.len() > MAX_INSTANCE_NAME_LEN {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            request_id,
            instance_name: raw_name.to_owned(),
        })
    }
}

/// Normative OMG `dds::rpc::ReplyHeader` (`relatedRequestId` + `remoteEx`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ReplyHeader {
    pub related_request_id: SampleIdentity,
    pub remote_ex: RemoteExceptionCode,
}

impl ReplyHeader {
    /// Fixed CDR byte length (`24 + 4 = 28`) assuming a 4-byte aligned cursor.
    pub const WIRE_LEN: usize = 28;

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        self.related_request_id.encode(w)?;
        w.write_i32(self.remote_ex.to_i32())
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let related_request_id = SampleIdentity::decode(r)?;
        let remote_ex = RemoteExceptionCode::from_i32(r.read_i32()?)?;
        Ok(Self {
            related_request_id,
            remote_ex,
        })
    }
}

/// Validates that any unconsumed tail bytes in an RTPS `DATA` submessage are strictly
/// the `0..=3` zero alignment pad bytes up to the next 4-byte CDR boundary (`RTPS 2.5` §9.4.5.3).
pub fn check_rtps_trailing_pad(r: &mut SliceReader<'_>) -> DdsResult<()> {
    let rem = r.remaining();
    if rem == 0 {
        return Ok(());
    }
    if rem > 3 || !(r.position() + rem).is_multiple_of(4) {
        return Err(ReturnCode::BadParameter);
    }
    let tail = r.read_bytes(rem)?;
    if tail.iter().all(|&b| b == 0) {
        Ok(())
    } else {
        Err(ReturnCode::BadParameter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dds_primitives::{EntityId, GuidPrefix};

    #[test]
    fn sample_identity_headers_and_rpc_hash() {
        // RFC 1321 + OMG DDS-RPC 1.0 §7.5.1.1.2 MD5 HASH vectors
        assert_eq!(rpc_hash(""), -645_128_748);
        assert_eq!(rpc_hash("abc"), -1_739_587_184);
        assert_eq!(rpc_hash("command"), -22_164_451);
        assert_eq!(rpc_hash("setSpeed"), 1_289_593_851);
        assert_eq!(rpc_hash("robot::TooFast"), 1_771_042_172);
        // 2-block MD5 tail (>= 56 bytes) AND multi-block main loop (>= 64 bytes)
        let long_name = "a".repeat(60);
        let h_long = rpc_hash(&long_name);
        assert_ne!(h_long, 0);
        assert_ne!(rpc_hash(&"b".repeat(130)), 0);

        let sid = SampleIdentity {
            writer_guid: Guid::new(GuidPrefix([9; 12]), EntityId::PARTICIPANT),
            sequence_number: SequenceNumber::from_i64(42),
        };
        let req = RequestHeader {
            request_id: sid,
            instance_name: "robot_1".into(),
        };
        for le in [true, false] {
            let bytes = req.encode_to_vec(le).unwrap();
            assert_eq!(bytes.len(), req.encoded_len().unwrap());
            let mut r = SliceReader::new(&bytes, le);
            let dec = RequestHeader::decode(&mut r).unwrap();
            assert_eq!(dec, req);
            assert_eq!(r.remaining(), 0);

            let rep = ReplyHeader {
                related_request_id: sid,
                remote_ex: RemoteExceptionCode::UnknownOperation,
            };
            let mut rbuf = [0u8; ReplyHeader::WIRE_LEN];
            let mut w = SliceWriter::new(&mut rbuf, le);
            rep.encode(&mut w).unwrap();
            let mut rr = SliceReader::new(&rbuf, le);
            assert_eq!(ReplyHeader::decode(&mut rr).unwrap(), rep);
        }

        for code in 0..=5 {
            let ex = RemoteExceptionCode::from_i32(code).unwrap();
            assert_eq!(ex.to_i32(), code);
        }
        assert_eq!(
            RemoteExceptionCode::from_i32(99),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            RequestHeader {
                request_id: sid,
                instance_name: "a".repeat(MAX_INSTANCE_NAME_LEN + 1),
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            RequestHeader {
                request_id: sid,
                instance_name: "bad\0name".into(),
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );

        let mut oversize = Vec::new();
        oversize.extend_from_slice(&[0u8; 24]);
        oversize.extend_from_slice(&((MAX_INSTANCE_NAME_LEN as u32) + 2).to_le_bytes());
        oversize.extend_from_slice(&vec![b'x'; MAX_INSTANCE_NAME_LEN + 1]);
        oversize.push(0);
        assert_eq!(
            RequestHeader::decode(&mut SliceReader::new(&oversize, true)),
            Err(ReturnCode::BadParameter)
        );

        // RTPS trailing pad validation: 0..=3 zero bytes ending at 4-byte boundary accepted
        let mut pad_ok = SliceReader::new(&[1u8, 0, 0, 0], true);
        let _ = pad_ok.read_u8().unwrap();
        assert!(check_rtps_trailing_pad(&mut pad_ok).is_ok());

        let mut pad_empty = SliceReader::new(&[1u8, 2, 3, 4], true);
        let _ = pad_empty.read_u32().unwrap();
        assert!(check_rtps_trailing_pad(&mut pad_empty).is_ok());

        let mut pad_nonzero = SliceReader::new(&[1u8, 0, 1, 0], true);
        let _ = pad_nonzero.read_u8().unwrap();
        assert_eq!(
            check_rtps_trailing_pad(&mut pad_nonzero),
            Err(ReturnCode::BadParameter)
        );

        let mut pad_too_long = SliceReader::new(&[0u8; 4], true);
        assert_eq!(
            check_rtps_trailing_pad(&mut pad_too_long),
            Err(ReturnCode::BadParameter)
        );

        let mut pad_unaligned = SliceReader::new(&[1u8, 0], true);
        let _ = pad_unaligned.read_u8().unwrap();
        assert_eq!(
            check_rtps_trailing_pad(&mut pad_unaligned),
            Err(ReturnCode::BadParameter)
        );
    }
}
