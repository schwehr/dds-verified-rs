# Copyright 2026 Kurt Schwehr & Contributors
# SPDX-License-Identifier: Apache-2.0
"""Python 3 ctypes binding to libdds_ffi.so (dds-verified-rs)."""

from __future__ import annotations

import atexit
import ctypes
from dataclasses import dataclass
import os
from pathlib import Path
from typing import Optional

DDS_RETCODE_OK = 0
DDS_RETCODE_BAD_PARAMETER = 3
DDS_RETCODE_OUT_OF_RESOURCES = 5
DDS_RETCODE_NO_DATA = 11
DDS_MAX_FFI_PAYLOAD_LEN = 65_536

_SHUTTING_DOWN = False


def _on_shutdown() -> None:
    global _SHUTTING_DOWN
    _SHUTTING_DOWN = True


atexit.register(_on_shutdown)


class DdsError(RuntimeError):
    """Error raised when the dds-verified-rs C17 ABI returns a non-zero code."""

    def __init__(self, code: int, context: str) -> None:
        super().__init__(f"{context} (rc={code})")
        self.code = code


def _default_lib_path() -> str:
    env = os.environ.get("DDS_VERIFIED_LIB")
    if env:
        return env
    repo_root = Path(__file__).resolve().parents[2]
    for candidate in (
        repo_root / "target" / "release" / "libdds_ffi.so",
        repo_root / "target" / "debug" / "libdds_ffi.so",
    ):
        if candidate.exists():
            return str(candidate)
    return "libdds_ffi.so"


def _load_lib() -> ctypes.CDLL:
    lib = ctypes.CDLL(_default_lib_path())
    c_u8_p = ctypes.POINTER(ctypes.c_uint8)
    c_u64_p = ctypes.POINTER(ctypes.c_uint64)
    c_u32_p = ctypes.POINTER(ctypes.c_uint32)
    c_i32_p = ctypes.POINTER(ctypes.c_int32)
    c_i64_p = ctypes.POINTER(ctypes.c_int64)
    c_sz_p = ctypes.POINTER(ctypes.c_size_t)
    c_f32_p = ctypes.POINTER(ctypes.c_float)

    sigs = {
        "dds_version_string": ([ctypes.c_char_p, ctypes.c_size_t, c_sz_p], ctypes.c_int32),
        "dds_bus_create": ([c_u64_p], ctypes.c_int32),
        "dds_bus_destroy": ([ctypes.c_uint64], ctypes.c_int32),
        "dds_participant_create_inprocess": (
            [ctypes.c_int32, ctypes.c_uint64, ctypes.c_uint32, c_u64_p],
            ctypes.c_int32,
        ),
        "dds_participant_destroy": ([ctypes.c_uint64], ctypes.c_int32),
        "dds_participant_discover": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_int32),
        "dds_participant_drive": (
            [ctypes.c_uint64, ctypes.c_int32, ctypes.c_uint32, c_sz_p],
            ctypes.c_int32,
        ),
        "dds_writer_create": (
            [ctypes.c_uint64, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint8, c_u32_p],
            ctypes.c_int32,
        ),
        "dds_writer_write": (
            [
                ctypes.c_uint64,
                ctypes.c_uint32,
                c_u8_p,
                ctypes.c_size_t,
                ctypes.c_int32,
                ctypes.c_uint32,
                c_i64_p,
            ],
            ctypes.c_int32,
        ),
        "dds_reader_create": (
            [ctypes.c_uint64, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint8, c_u32_p],
            ctypes.c_int32,
        ),
        "dds_reader_take": (
            [ctypes.c_uint64, ctypes.c_uint32, c_u8_p, ctypes.c_size_t, c_sz_p, c_u8_p],
            ctypes.c_int32,
        ),
        "dds_sql_filter_eval": (
            [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int64, c_u8_p],
            ctypes.c_int32,
        ),
        "dds_tsn_xml_validate": (
            [c_u8_p, ctypes.c_size_t, c_sz_p, c_sz_p],
            ctypes.c_int32,
        ),
        "dds_robot_server_create": ([ctypes.c_float, c_u64_p], ctypes.c_int32),
        "dds_robot_server_destroy": ([ctypes.c_uint64], ctypes.c_int32),
        "dds_robot_set_speed": (
            [ctypes.c_uint64, ctypes.c_float, c_f32_p, c_i32_p, c_u8_p],
            ctypes.c_int32,
        ),
        "dds_robot_get_speed": ([ctypes.c_uint64, c_f32_p], ctypes.c_int32),
        "dds_stat_i32_create": ([ctypes.c_uint32, c_u64_p], ctypes.c_int32),
        "dds_stat_i32_destroy": ([ctypes.c_uint64], ctypes.c_int32),
        "dds_stat_i32_record": ([ctypes.c_uint64, ctypes.c_int32], ctypes.c_int32),
        "dds_stat_i32_snapshot": (
            [ctypes.c_uint64, c_u32_p, c_i32_p, c_i32_p, c_i32_p],
            ctypes.c_int32,
        ),
    }
    for name, (argtypes, restype) in sigs.items():
        fn = getattr(lib, name)
        fn.argtypes = argtypes
        fn.restype = restype
    return lib


_LIB = _load_lib()


def _check(rc: int, ctx: str) -> None:
    if rc != DDS_RETCODE_OK:
        raise DdsError(rc, ctx)


def _c_str_bytes(s: str, ctx: str) -> bytes:
    if not isinstance(s, str) or "\x00" in s:
        raise DdsError(DDS_RETCODE_BAD_PARAMETER, f"{ctx}: embedded NUL or non-str")
    return s.encode("utf-8")


def _check_range(val: int, lo: int, hi: int, ctx: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < lo or val > hi:
        raise DdsError(DDS_RETCODE_BAD_PARAMETER, f"{ctx}: integer out of range")
    return val


def _check_i32(v: int, ctx: str) -> int:
    return _check_range(v, -(1 << 31), (1 << 31) - 1, ctx)


def _check_u32(v: int, ctx: str) -> int:
    return _check_range(v, 0, (1 << 32) - 1, ctx)


def _check_i64(v: int, ctx: str) -> int:
    return _check_range(v, -(1 << 63), (1 << 63) - 1, ctx)


def version_string() -> str:
    buf = ctypes.create_string_buffer(64)
    out_len = ctypes.c_size_t(0)
    rc = _LIB.dds_version_string(buf, len(buf), ctypes.byref(out_len))
    if rc == DDS_RETCODE_OUT_OF_RESOURCES:
        buf = ctypes.create_string_buffer(out_len.value + 1)
        rc = _LIB.dds_version_string(buf, len(buf), ctypes.byref(out_len))
    _check(rc, "dds_version_string")
    return buf.raw[: out_len.value].decode("utf-8")


def sql_filter_eval(expr: str, field_name: str, value: int) -> bool:
    matched = ctypes.c_uint8(0)
    _check(
        _LIB.dds_sql_filter_eval(
            _c_str_bytes(expr, "expr"),
            _c_str_bytes(field_name, "field_name"),
            _check_i64(value, "value"),
            ctypes.byref(matched),
        ),
        "dds_sql_filter_eval",
    )
    return matched.value != 0


def tsn_xml_validate(xml: str | bytes) -> tuple[int, int]:
    raw = xml.encode("utf-8") if isinstance(xml, str) else xml
    arr = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw) if raw else None
    talkers = ctypes.c_size_t(0)
    listeners = ctypes.c_size_t(0)
    _check(
        _LIB.dds_tsn_xml_validate(
            arr,
            len(raw),
            ctypes.byref(talkers),
            ctypes.byref(listeners),
        ),
        "dds_tsn_xml_validate",
    )
    return int(talkers.value), int(listeners.value)


class _OwnedHandle:
    _destroy_fn = None
    _handle: int = 0

    def __init__(self, handle: int) -> None:
        self._handle = handle

    @property
    def handle(self) -> int:
        if self._handle == 0:
            raise DdsError(DDS_RETCODE_BAD_PARAMETER, "closed handle")
        return self._handle

    def close(self) -> None:
        if self._handle != 0 and self._destroy_fn is not None and not _SHUTTING_DOWN:
            h, self._handle = self._handle, 0
            rc = int(self._destroy_fn(h))
            _check(rc, "destroy")

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def __del__(self) -> None:
        if getattr(self, "_handle", 0) != 0 and not _SHUTTING_DOWN:
            try:
                self.close()
            except DdsError:
                pass


class Bus(_OwnedHandle):
    _destroy_fn = staticmethod(_LIB.dds_bus_destroy)

    def __init__(self) -> None:
        h = ctypes.c_uint64(0)
        _check(_LIB.dds_bus_create(ctypes.byref(h)), "dds_bus_create")
        super().__init__(int(h.value))


@dataclass(frozen=True)
class Sample:
    data: bytes
    valid: bool


class Participant(_OwnedHandle):
    _destroy_fn = staticmethod(_LIB.dds_participant_destroy)

    def __init__(self, domain_id: int, bus: Bus, port_hint: int) -> None:
        h = ctypes.c_uint64(0)
        _check(
            _LIB.dds_participant_create_inprocess(
                _check_i32(domain_id, "domain_id"),
                bus.handle,
                _check_u32(port_hint, "port_hint"),
                ctypes.byref(h),
            ),
            "dds_participant_create_inprocess",
        )
        super().__init__(int(h.value))

    def discover(self, remote: Participant) -> None:
        _check(
            _LIB.dds_participant_discover(self.handle, remote.handle),
            "dds_participant_discover",
        )

    def drive(self, sec: int = 0, nanosec: int = 0) -> int:
        ev = ctypes.c_size_t(0)
        _check(
            _LIB.dds_participant_drive(
                self.handle,
                _check_i32(sec, "sec"),
                _check_u32(nanosec, "nanosec"),
                ctypes.byref(ev),
            ),
            "dds_participant_drive",
        )
        return int(ev.value)

    def create_writer(self, topic: str, type_name: str, reliable: bool = True) -> int:
        eid = ctypes.c_uint32(0)
        _check(
            _LIB.dds_writer_create(
                self.handle,
                _c_str_bytes(topic, "topic"),
                _c_str_bytes(type_name, "type_name"),
                1 if reliable else 0,
                ctypes.byref(eid),
            ),
            "dds_writer_create",
        )
        return int(eid.value)

    def create_reader(self, topic: str, type_name: str, reliable: bool = True) -> int:
        eid = ctypes.c_uint32(0)
        _check(
            _LIB.dds_reader_create(
                self.handle,
                _c_str_bytes(topic, "topic"),
                _c_str_bytes(type_name, "type_name"),
                1 if reliable else 0,
                ctypes.byref(eid),
            ),
            "dds_reader_create",
        )
        return int(eid.value)

    def write(self, writer_eid: int, payload: bytes, sec: int = 0, nanosec: int = 0) -> int:
        sn = ctypes.c_int64(0)
        arr = (ctypes.c_uint8 * len(payload)).from_buffer_copy(payload) if payload else None
        _check(
            _LIB.dds_writer_write(
                self.handle,
                _check_u32(writer_eid, "writer_eid"),
                arr,
                len(payload),
                _check_i32(sec, "sec"),
                _check_u32(nanosec, "nanosec"),
                ctypes.byref(sn),
            ),
            "dds_writer_write",
        )
        return int(sn.value)

    def take(self, reader_eid: int) -> Optional[Sample]:
        buf = (ctypes.c_uint8 * DDS_MAX_FFI_PAYLOAD_LEN)()
        out_len = ctypes.c_size_t(0)
        out_valid = ctypes.c_uint8(0)
        rc = _LIB.dds_reader_take(
            self.handle,
            _check_u32(reader_eid, "reader_eid"),
            buf,
            len(buf),
            ctypes.byref(out_len),
            ctypes.byref(out_valid),
        )
        if rc == DDS_RETCODE_NO_DATA:
            return None
        _check(rc, "dds_reader_take")
        return Sample(data=bytes(buf[: out_len.value]), valid=(out_valid.value != 0))


@dataclass(frozen=True)
class SetSpeedReply:
    previous_speed: float
    remote_ex: int
    too_fast: bool


class RobotServer(_OwnedHandle):
    _destroy_fn = staticmethod(_LIB.dds_robot_server_destroy)

    def __init__(self, max_speed: float) -> None:
        h = ctypes.c_uint64(0)
        _check(_LIB.dds_robot_server_create(max_speed, ctypes.byref(h)), "dds_robot_server_create")
        super().__init__(int(h.value))

    def set_speed(self, speed: float) -> SetSpeedReply:
        prev = ctypes.c_float(0.0)
        ex = ctypes.c_int32(0)
        fast = ctypes.c_uint8(0)
        _check(
            _LIB.dds_robot_set_speed(
                self.handle, speed, ctypes.byref(prev), ctypes.byref(ex), ctypes.byref(fast)
            ),
            "dds_robot_set_speed",
        )
        return SetSpeedReply(float(prev.value), int(ex.value), fast.value != 0)

    def current_speed(self) -> float:
        cur = ctypes.c_float(0.0)
        _check(_LIB.dds_robot_get_speed(self.handle, ctypes.byref(cur)), "dds_robot_get_speed")
        return float(cur.value)


@dataclass(frozen=True)
class StatSnapshot:
    count: int
    mean: int
    min: int
    max: int


class Int32Stat(_OwnedHandle):
    _destroy_fn = staticmethod(_LIB.dds_stat_i32_destroy)

    def __init__(self, period_ms: int) -> None:
        h = ctypes.c_uint64(0)
        _check(
            _LIB.dds_stat_i32_create(_check_u32(period_ms, "period_ms"), ctypes.byref(h)),
            "dds_stat_i32_create",
        )
        super().__init__(int(h.value))

    def record(self, value: int) -> None:
        _check(_LIB.dds_stat_i32_record(self.handle, _check_i32(value, "value")), "dds_stat_i32_record")

    def snapshot(self) -> StatSnapshot:
        cnt = ctypes.c_uint32(0)
        mean = ctypes.c_int32(0)
        mn = ctypes.c_int32(0)
        mx = ctypes.c_int32(0)
        _check(
            _LIB.dds_stat_i32_snapshot(
                self.handle,
                ctypes.byref(cnt),
                ctypes.byref(mean),
                ctypes.byref(mn),
                ctypes.byref(mx),
            ),
            "dds_stat_i32_snapshot",
        )
        return StatSnapshot(int(cnt.value), int(mean.value), int(mn.value), int(mx.value))
