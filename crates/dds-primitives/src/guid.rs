// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

//! Normative RTPS 2.5 `GuidPrefix_t`, `EntityId_t` (Table 9.1 & 9.2), `GUID_t`, and `DomainId_t`.

#![forbid(unsafe_code)]

use crate::error::{DdsResult, ReturnCode};
#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

/// DDS Domain identifier (`DomainId_t`). Standard domains are non-negative `i32`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct DomainId(pub i32);

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl DomainId {
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(d) => d.0 == id && id >= 0i32,
                Err(rc) => rc == ReturnCode::BadParameter && id < 0i32,
            }
    ))]
    pub const fn new(id: i32) -> DdsResult<Self> {
        if id < 0 {
            Err(ReturnCode::BadParameter)
        } else {
            Ok(Self(id))
        }
    }

    #[must_use]
    pub const fn value(self) -> i32 {
        self.0
    }
}

/// RTPS 2.5 `GuidPrefix_t` (`octet[12]`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct GuidPrefix(pub [u8; 12]);

impl GuidPrefix {
    pub const UNKNOWN: Self = Self([0u8; 12]);
}

/// RTPS 2.5 `EntityId_t` (`entityKey: [u8; 3], entityKind: u8`), wire order `[k0, k1, k2, kind]`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct EntityId(pub [u8; 4]);

impl EntityId {
    // EntityKind octets per RTPS 2.5 Table 9.1
    pub const KIND_USER_UNKNOWN: u8 = 0x00;
    pub const KIND_USER_WRITER_WITH_KEY: u8 = 0x02;
    pub const KIND_USER_WRITER_NO_KEY: u8 = 0x03;
    pub const KIND_USER_READER_NO_KEY: u8 = 0x04;
    pub const KIND_USER_READER_WITH_KEY: u8 = 0x07;
    pub const KIND_USER_WRITER_GROUP: u8 = 0x08;
    pub const KIND_USER_READER_GROUP: u8 = 0x09;

    pub const KIND_BUILTIN_UNKNOWN: u8 = 0xc0;
    pub const KIND_BUILTIN_PARTICIPANT: u8 = 0xc1;
    pub const KIND_BUILTIN_WRITER_WITH_KEY: u8 = 0xc2;
    pub const KIND_BUILTIN_WRITER_NO_KEY: u8 = 0xc3;
    pub const KIND_BUILTIN_READER_NO_KEY: u8 = 0xc4;
    pub const KIND_BUILTIN_READER_WITH_KEY: u8 = 0xc7;
    pub const KIND_BUILTIN_WRITER_GROUP: u8 = 0xc8;
    pub const KIND_BUILTIN_READER_GROUP: u8 = 0xc9;

    // Predefined EntityIds per RTPS 2.5 Table 9.2
    pub const UNKNOWN: Self = Self([0x00, 0x00, 0x00, 0x00]);
    pub const PARTICIPANT: Self = Self([0x00, 0x00, 0x01, 0xc1]);
    pub const SEDP_BUILTIN_TOPICS_ANNOUNCER: Self = Self([0x00, 0x00, 0x02, 0xc2]);
    pub const SEDP_BUILTIN_TOPICS_DETECTOR: Self = Self([0x00, 0x00, 0x02, 0xc7]);
    pub const SEDP_BUILTIN_PUBLICATIONS_ANNOUNCER: Self = Self([0x00, 0x00, 0x03, 0xc2]);
    pub const SEDP_BUILTIN_PUBLICATIONS_DETECTOR: Self = Self([0x00, 0x00, 0x03, 0xc7]);
    pub const SEDP_BUILTIN_SUBSCRIPTIONS_ANNOUNCER: Self = Self([0x00, 0x00, 0x04, 0xc2]);
    pub const SEDP_BUILTIN_SUBSCRIPTIONS_DETECTOR: Self = Self([0x00, 0x00, 0x04, 0xc7]);
    pub const SPDP_BUILTIN_PARTICIPANT_ANNOUNCER: Self = Self([0x00, 0x01, 0x00, 0xc2]);
    pub const SPDP_BUILTIN_PARTICIPANT_DETECTOR: Self = Self([0x00, 0x01, 0x00, 0xc7]);
    pub const P2P_BUILTIN_PARTICIPANT_MESSAGE_WRITER: Self = Self([0x00, 0x02, 0x00, 0xc2]);
    pub const P2P_BUILTIN_PARTICIPANT_MESSAGE_READER: Self = Self([0x00, 0x02, 0x00, 0xc7]);

    #[must_use]
    pub const fn from_key_and_kind(key: [u8; 3], kind: u8) -> Self {
        Self([key[0], key[1], key[2], kind])
    }

    #[must_use]
    pub const fn entity_kind(self) -> u8 {
        self.0[3]
    }

    #[must_use]
    pub const fn is_builtin(self) -> bool {
        (self.0[3] & 0xc0) == 0xc0
    }

    #[must_use]
    pub const fn is_writer(self) -> bool {
        let ns = self.0[3] & 0xc0;
        let low = self.0[3] & 0x3f;
        ns != 0x80 && (low == 0x02 || low == 0x03)
    }

    #[must_use]
    pub const fn is_reader(self) -> bool {
        let ns = self.0[3] & 0xc0;
        let low = self.0[3] & 0x3f;
        ns != 0x80 && (low == 0x04 || low == 0x07)
    }
}

/// Globally unique RTPS identifier (`GuidPrefix_t` + `EntityId_t`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(C)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Guid {
    pub prefix: GuidPrefix,
    pub entity_id: EntityId,
}

impl Guid {
    pub const UNKNOWN: Self = Self {
        prefix: GuidPrefix::UNKNOWN,
        entity_id: EntityId::UNKNOWN,
    };

    #[must_use]
    pub const fn new(prefix: GuidPrefix, entity_id: EntityId) -> Self {
        Self { prefix, entity_id }
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self {
            prefix: GuidPrefix([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                bytes[8], bytes[9], bytes[10], bytes[11],
            ]),
            entity_id: EntityId([bytes[12], bytes[13], bytes[14], bytes[15]]),
        }
    }

    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        let p = self.prefix.0;
        let e = self.entity_id.0;
        [
            p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11], e[0], e[1],
            e[2], e[3],
        ]
    }
}

/// DDS 1.4 `InstanceHandle_t` / RTPS 16-octet key hash.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct InstanceHandle(pub [u8; 16]);

impl InstanceHandle {
    pub const NIL: Self = Self([0u8; 16]);

    #[must_use]
    pub const fn is_nil(self) -> bool {
        let mut i = 0;
        while i < 16 {
            if self.0[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    #[must_use]
    pub const fn from_guid(guid: Guid) -> Self {
        Self(guid.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_and_guid_basics() {
        assert_eq!(DomainId::new(-1), Err(ReturnCode::BadParameter));
        assert_eq!(DomainId::new(7).unwrap().value(), 7);
        assert!(EntityId::SPDP_BUILTIN_PARTICIPANT_ANNOUNCER.is_builtin());
        assert!(EntityId::SPDP_BUILTIN_PARTICIPANT_ANNOUNCER.is_writer());
        assert!(!EntityId::SPDP_BUILTIN_PARTICIPANT_ANNOUNCER.is_reader());
        assert!(EntityId::SPDP_BUILTIN_PARTICIPANT_DETECTOR.is_reader());
        assert_eq!(EntityId::PARTICIPANT.entity_kind(), 0xc1);

        let e = EntityId::from_key_and_kind([1, 2, 3], EntityId::KIND_USER_WRITER_NO_KEY);
        assert!(!e.is_builtin());
        assert!(e.is_writer());
        assert!(!EntityId::from_key_and_kind([1, 2, 3], 0x82).is_writer());
        assert!(!EntityId::from_key_and_kind([1, 2, 3], 0x87).is_reader());

        let g = Guid::new(GuidPrefix([9u8; 12]), e);
        assert_eq!(Guid::from_bytes(g.to_bytes()), g);
        assert_eq!(Guid::UNKNOWN, Guid::from_bytes([0u8; 16]));
        assert!(InstanceHandle::NIL.is_nil());
        assert!(!InstanceHandle::from_guid(g).is_nil());
    }
}
