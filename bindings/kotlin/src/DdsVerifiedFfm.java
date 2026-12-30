// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

package io.ddsverified;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Java 25+ Foreign Function &amp; Memory (FFM) bridge to {@code libdds_ffi.so}.
 * Used directly on OpenJDK 25+ and wrapped idiomatically by {@code DdsVerified.kt}.
 */
public final class DdsVerifiedFfm {
    public static final int DDS_RETCODE_OK = 0;
    public static final int DDS_RETCODE_BAD_PARAMETER = 3;
    public static final int DDS_RETCODE_OUT_OF_RESOURCES = 5;
    public static final int DDS_RETCODE_NO_DATA = 11;
    public static final int DDS_MAX_FFI_PAYLOAD_LEN = 65_536;

    private static final Linker LINKER = Linker.nativeLinker();
    private static final ValueLayout SIZE_T = (ValueLayout) LINKER.canonicalLayouts().get("size_t");
    private static final boolean SIZE_T_IS_32 = (SIZE_T.byteSize() == 4);
    private static final SymbolLookup LOOKUP = loadLookup();

    @SuppressWarnings("restricted")
    private static SymbolLookup loadLookup() {
        String envPath = System.getProperty("dds.verified.lib");
        if (envPath == null || envPath.isEmpty()) {
            envPath = System.getenv("DDS_VERIFIED_LIB");
        }
        if (envPath != null && !envPath.isEmpty()) {
            return SymbolLookup.libraryLookup(Path.of(envPath), Arena.global());
        }
        String mapped = System.mapLibraryName("dds_ffi");
        Path rel = Path.of("target/release").resolve(mapped).toAbsolutePath();
        if (Files.exists(rel)) {
            return SymbolLookup.libraryLookup(rel, Arena.global());
        }
        return SymbolLookup.libraryLookup(mapped, Arena.global());
    }

    @SuppressWarnings("restricted")
    private static MethodHandle downcall(String name, FunctionDescriptor fd) {
        MemorySegment sym = LOOKUP.find(name)
            .orElseThrow(() -> new UnsatisfiedLinkError("Missing FFI symbol: " + name));
        return LINKER.downcallHandle(sym, fd);
    }

    private static final MethodHandle MH_VERSION = downcall("dds_version_string",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, SIZE_T, ValueLayout.ADDRESS));
    private static final MethodHandle MH_BUS_CREATE = downcall("dds_bus_create",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
    private static final MethodHandle MH_BUS_DESTROY = downcall("dds_bus_destroy",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
    private static final MethodHandle MH_PART_CREATE = downcall("dds_participant_create_inprocess",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
    private static final MethodHandle MH_PART_DESTROY = downcall("dds_participant_destroy",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
    private static final MethodHandle MH_PART_DISCOVER = downcall("dds_participant_discover",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
    private static final MethodHandle MH_PART_DRIVE = downcall("dds_participant_drive",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
    private static final MethodHandle MH_WRITER_CREATE = downcall("dds_writer_create",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_BYTE, ValueLayout.ADDRESS));
    private static final MethodHandle MH_READER_CREATE = downcall("dds_reader_create",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_BYTE, ValueLayout.ADDRESS));
    private static final MethodHandle MH_WRITER_WRITE = downcall("dds_writer_write",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, SIZE_T, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
    private static final MethodHandle MH_READER_TAKE = downcall("dds_reader_take",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, SIZE_T, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
    private static final MethodHandle MH_SQL_EVAL = downcall("dds_sql_filter_eval",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
    private static final MethodHandle MH_TSN_VALIDATE = downcall("dds_tsn_xml_validate",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, SIZE_T, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
    private static final MethodHandle MH_ROBOT_CREATE = downcall("dds_robot_server_create",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_FLOAT, ValueLayout.ADDRESS));
    private static final MethodHandle MH_ROBOT_DESTROY = downcall("dds_robot_server_destroy",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
    private static final MethodHandle MH_ROBOT_SET_SPEED = downcall("dds_robot_set_speed",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_FLOAT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
    private static final MethodHandle MH_ROBOT_GET_SPEED = downcall("dds_robot_get_speed",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
    private static final MethodHandle MH_STAT_CREATE = downcall("dds_stat_i32_create",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
    private static final MethodHandle MH_STAT_DESTROY = downcall("dds_stat_i32_destroy",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
    private static final MethodHandle MH_STAT_RECORD = downcall("dds_stat_i32_record",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
    private static final MethodHandle MH_STAT_SNAPSHOT = downcall("dds_stat_i32_snapshot",
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    private DdsVerifiedFfm() {}

    public static final class DdsException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        public final int code;
        public DdsException(int code, String ctx) {
            super(ctx + " (rc=" + code + ")");
            this.code = code;
        }
    }

    private static void check(int rc, String ctx) {
        if (rc != DDS_RETCODE_OK) {
            throw new DdsException(rc, ctx);
        }
    }

    private static void checkNoNul(String s, String name) {
        if (s == null || s.indexOf('\0') >= 0) {
            throw new DdsException(DDS_RETCODE_BAD_PARAMETER, name + " is null or contains NUL");
        }
    }

    private static long readSizeT(MemorySegment seg) {
        return SIZE_T_IS_32
            ? Integer.toUnsignedLong(seg.get(ValueLayout.JAVA_INT, 0))
            : seg.get(ValueLayout.JAVA_LONG, 0);
    }

    private static MemorySegment toRawBytes(Arena arena, byte[] raw) {
        return raw.length == 0 ? MemorySegment.NULL : arena.allocateFrom(ValueLayout.JAVA_BYTE, raw);
    }

    public static String versionString() {
        try (Arena arena = Arena.ofConfined()) {
            long cap = 64L;
            MemorySegment buf = arena.allocate(cap);
            MemorySegment outLen = arena.allocate(SIZE_T);
            int rc = SIZE_T_IS_32
                ? (int) MH_VERSION.invokeExact(buf, (int) cap, outLen)
                : (int) MH_VERSION.invokeExact(buf, cap, outLen);
            long len = readSizeT(outLen);
            if (rc == DDS_RETCODE_OUT_OF_RESOURCES) {
                int exact = Math.toIntExact(Math.addExact(len, 1L));
                buf = arena.allocate(exact);
                rc = SIZE_T_IS_32
                    ? (int) MH_VERSION.invokeExact(buf, exact, outLen)
                    : (int) MH_VERSION.invokeExact(buf, (long) exact, outLen);
                len = readSizeT(outLen);
            }
            check(rc, "dds_version_string");
            return new String(buf.asSlice(0, len).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
        } catch (DdsException e) {
            throw e;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    public static boolean sqlFilterEval(String expr, String fieldName, long value) {
        checkNoNul(expr, "expr");
        checkNoNul(fieldName, "fieldName");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment e = arena.allocateFrom(expr);
            MemorySegment f = arena.allocateFrom(fieldName);
            MemorySegment out = arena.allocate(ValueLayout.JAVA_BYTE);
            check((int) MH_SQL_EVAL.invokeExact(e, f, value, out), "dds_sql_filter_eval");
            return out.get(ValueLayout.JAVA_BYTE, 0) != 0;
        } catch (DdsException e) {
            throw e;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    public record TsnSummary(long talkers, long listeners) {}

    public static TsnSummary tsnXmlValidate(String xml) {
        if (xml == null) {
            throw new DdsException(DDS_RETCODE_BAD_PARAMETER, "xml is null");
        }
        try (Arena arena = Arena.ofConfined()) {
            byte[] raw = xml.getBytes(StandardCharsets.UTF_8);
            MemorySegment seg = toRawBytes(arena, raw);
            MemorySegment talkers = arena.allocate(SIZE_T);
            MemorySegment listeners = arena.allocate(SIZE_T);
            int rc = SIZE_T_IS_32
                ? (int) MH_TSN_VALIDATE.invokeExact(seg, raw.length, talkers, listeners)
                : (int) MH_TSN_VALIDATE.invokeExact(seg, (long) raw.length, talkers, listeners);
            check(rc, "dds_tsn_xml_validate");
            return new TsnSummary(readSizeT(talkers), readSizeT(listeners));
        } catch (DdsException e) {
            throw e;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    public static final class Bus implements AutoCloseable {
        private long handle;
        public Bus() {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                check((int) MH_BUS_CREATE.invokeExact(out), "dds_bus_create");
                this.handle = out.get(ValueLayout.JAVA_LONG, 0);
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public long rawHandle() {
            if (handle == 0L) throw new DdsException(DDS_RETCODE_BAD_PARAMETER, "Bus handle closed");
            return handle;
        }
        @Override
        public void close() {
            if (handle != 0L) {
                long h = handle;
                handle = 0L;
                try {
                    int unused = (int) MH_BUS_DESTROY.invokeExact(h);
                } catch (Throwable t) {
                    throw new RuntimeException(t);
                }
            }
        }
    }

    public record TakeSample(byte[] data, boolean valid) {}

    public static final class Participant implements AutoCloseable {
        private long handle;
        public Participant(int domainId, Bus bus, int portHint) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                check((int) MH_PART_CREATE.invokeExact(domainId, bus.rawHandle(), portHint, out), "dds_participant_create_inprocess");
                this.handle = out.get(ValueLayout.JAVA_LONG, 0);
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public long rawHandle() {
            if (handle == 0L) throw new DdsException(DDS_RETCODE_BAD_PARAMETER, "Participant handle closed");
            return handle;
        }
        public void discover(Participant remote) {
            try {
                check((int) MH_PART_DISCOVER.invokeExact(rawHandle(), remote.rawHandle()), "dds_participant_discover");
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public long drive(int sec, int nanosec) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment out = arena.allocate(SIZE_T);
                check((int) MH_PART_DRIVE.invokeExact(rawHandle(), sec, nanosec, out), "dds_participant_drive");
                return readSizeT(out);
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public int createWriter(String topic, String typeName, boolean reliable) {
            checkNoNul(topic, "topic");
            checkNoNul(typeName, "typeName");
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment t = arena.allocateFrom(topic);
                MemorySegment ty = arena.allocateFrom(typeName);
                MemorySegment out = arena.allocate(ValueLayout.JAVA_INT);
                byte rel = (byte) (reliable ? 1 : 0);
                check((int) MH_WRITER_CREATE.invokeExact(rawHandle(), t, ty, rel, out), "dds_writer_create");
                return out.get(ValueLayout.JAVA_INT, 0);
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public int createReader(String topic, String typeName, boolean reliable) {
            checkNoNul(topic, "topic");
            checkNoNul(typeName, "typeName");
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment t = arena.allocateFrom(topic);
                MemorySegment ty = arena.allocateFrom(typeName);
                MemorySegment out = arena.allocate(ValueLayout.JAVA_INT);
                byte rel = (byte) (reliable ? 1 : 0);
                check((int) MH_READER_CREATE.invokeExact(rawHandle(), t, ty, rel, out), "dds_reader_create");
                return out.get(ValueLayout.JAVA_INT, 0);
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public long write(int writerEid, byte[] payload, int sec, int nanosec) {
            if (payload == null) {
                throw new DdsException(DDS_RETCODE_BAD_PARAMETER, "payload is null");
            }
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment seg = toRawBytes(arena, payload);
                MemorySegment outSn = arena.allocate(ValueLayout.JAVA_LONG);
                int rc = SIZE_T_IS_32
                    ? (int) MH_WRITER_WRITE.invokeExact(rawHandle(), writerEid, seg, payload.length, sec, nanosec, outSn)
                    : (int) MH_WRITER_WRITE.invokeExact(rawHandle(), writerEid, seg, (long) payload.length, sec, nanosec, outSn);
                check(rc, "dds_writer_write");
                return outSn.get(ValueLayout.JAVA_LONG, 0);
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public TakeSample take(int readerEid) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment buf = arena.allocate(DDS_MAX_FFI_PAYLOAD_LEN);
                MemorySegment outLen = arena.allocate(SIZE_T);
                MemorySegment outValid = arena.allocate(ValueLayout.JAVA_BYTE);
                int rc = SIZE_T_IS_32
                    ? (int) MH_READER_TAKE.invokeExact(rawHandle(), readerEid, buf, DDS_MAX_FFI_PAYLOAD_LEN, outLen, outValid)
                    : (int) MH_READER_TAKE.invokeExact(rawHandle(), readerEid, buf, (long) DDS_MAX_FFI_PAYLOAD_LEN, outLen, outValid);
                if (rc == DDS_RETCODE_NO_DATA) {
                    return null;
                }
                check(rc, "dds_reader_take");
                long len = readSizeT(outLen);
                byte[] data = buf.asSlice(0, len).toArray(ValueLayout.JAVA_BYTE);
                return new TakeSample(data, outValid.get(ValueLayout.JAVA_BYTE, 0) != 0);
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        @Override
        public void close() {
            if (handle != 0L) {
                long h = handle;
                handle = 0L;
                try {
                    int unused = (int) MH_PART_DESTROY.invokeExact(h);
                } catch (Throwable t) {
                    throw new RuntimeException(t);
                }
            }
        }
    }

    public record SetSpeedReply(float previousSpeed, int remoteEx, boolean tooFast) {}

    public static final class RobotServer implements AutoCloseable {
        private long handle;
        public RobotServer(float maxSpeed) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                check((int) MH_ROBOT_CREATE.invokeExact(maxSpeed, out), "dds_robot_server_create");
                this.handle = out.get(ValueLayout.JAVA_LONG, 0);
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public SetSpeedReply setSpeed(float speed) {
            if (handle == 0L) throw new DdsException(DDS_RETCODE_BAD_PARAMETER, "RobotServer handle closed");
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment prev = arena.allocate(ValueLayout.JAVA_FLOAT);
                MemorySegment ex = arena.allocate(ValueLayout.JAVA_INT);
                MemorySegment fast = arena.allocate(ValueLayout.JAVA_BYTE);
                check((int) MH_ROBOT_SET_SPEED.invokeExact(handle, speed, prev, ex, fast), "dds_robot_set_speed");
                return new SetSpeedReply(
                    prev.get(ValueLayout.JAVA_FLOAT, 0),
                    ex.get(ValueLayout.JAVA_INT, 0),
                    fast.get(ValueLayout.JAVA_BYTE, 0) != 0
                );
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public float currentSpeed() {
            if (handle == 0L) throw new DdsException(DDS_RETCODE_BAD_PARAMETER, "RobotServer handle closed");
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_FLOAT);
                check((int) MH_ROBOT_GET_SPEED.invokeExact(handle, out), "dds_robot_get_speed");
                return out.get(ValueLayout.JAVA_FLOAT, 0);
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        @Override
        public void close() {
            if (handle != 0L) {
                long h = handle;
                handle = 0L;
                try {
                    int unused = (int) MH_ROBOT_DESTROY.invokeExact(h);
                } catch (Throwable t) {
                    throw new RuntimeException(t);
                }
            }
        }
    }

    public record StatSnapshot(long count, int mean, int min, int max) {}

    public static final class Int32Stat implements AutoCloseable {
        private long handle;
        public Int32Stat(int periodMs) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
                check((int) MH_STAT_CREATE.invokeExact(periodMs, out), "dds_stat_i32_create");
                this.handle = out.get(ValueLayout.JAVA_LONG, 0);
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public void record(int value) {
            if (handle == 0L) throw new DdsException(DDS_RETCODE_BAD_PARAMETER, "Int32Stat handle closed");
            try {
                check((int) MH_STAT_RECORD.invokeExact(handle, value), "dds_stat_i32_record");
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        public StatSnapshot snapshot() {
            if (handle == 0L) throw new DdsException(DDS_RETCODE_BAD_PARAMETER, "Int32Stat handle closed");
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment c = arena.allocate(ValueLayout.JAVA_INT);
                MemorySegment m = arena.allocate(ValueLayout.JAVA_INT);
                MemorySegment mn = arena.allocate(ValueLayout.JAVA_INT);
                MemorySegment mx = arena.allocate(ValueLayout.JAVA_INT);
                check((int) MH_STAT_SNAPSHOT.invokeExact(handle, c, m, mn, mx), "dds_stat_i32_snapshot");
                return new StatSnapshot(
                    Integer.toUnsignedLong(c.get(ValueLayout.JAVA_INT, 0)),
                    m.get(ValueLayout.JAVA_INT, 0),
                    mn.get(ValueLayout.JAVA_INT, 0),
                    mx.get(ValueLayout.JAVA_INT, 0)
                );
            } catch (DdsException e) {
                throw e;
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }
        @Override
        public void close() {
            if (handle != 0L) {
                long h = handle;
                handle = 0L;
                try {
                    int unused = (int) MH_STAT_DESTROY.invokeExact(h);
                } catch (Throwable t) {
                    throw new RuntimeException(t);
                }
            }
        }
    }
}
