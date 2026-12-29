// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

package io.ddsverified

import java.io.Closeable

typealias DdsException = DdsVerifiedFfm.DdsException
typealias TakeSample = DdsVerifiedFfm.TakeSample
typealias SetSpeedReply = DdsVerifiedFfm.SetSpeedReply
typealias StatSnapshot = DdsVerifiedFfm.StatSnapshot
typealias TsnSummary = DdsVerifiedFfm.TsnSummary

/**
 * Idiomatic Kotlin JVM wrapper delegating to the Java 25+ Foreign Function &amp; Memory
 * bridge ([DdsVerifiedFfm]) backed by {@code libdds_ffi.so}.
 */
object DdsVerified {
    const val RETCODE_OK: Int = DdsVerifiedFfm.DDS_RETCODE_OK
    const val RETCODE_BAD_PARAMETER: Int = DdsVerifiedFfm.DDS_RETCODE_BAD_PARAMETER
    const val RETCODE_OUT_OF_RESOURCES: Int = DdsVerifiedFfm.DDS_RETCODE_OUT_OF_RESOURCES
    const val RETCODE_NO_DATA: Int = DdsVerifiedFfm.DDS_RETCODE_NO_DATA

    fun versionString(): String = DdsVerifiedFfm.versionString()
    fun sqlFilterEval(expr: String, fieldName: String, value: Long): Boolean =
        DdsVerifiedFfm.sqlFilterEval(expr, fieldName, value)
    fun tsnXmlValidate(xml: String): TsnSummary =
        DdsVerifiedFfm.tsnXmlValidate(xml)
}

class Bus : Closeable {
    internal val inner = DdsVerifiedFfm.Bus()
    override fun close() = inner.close()
}

class Participant(domainId: Int, bus: Bus, portHint: Int) : Closeable {
    private val inner = DdsVerifiedFfm.Participant(domainId, bus.inner, portHint)
    fun discover(remote: Participant) = inner.discover(remote.inner)
    fun drive(sec: Int = 0, nanosec: Int = 0): Long = inner.drive(sec, nanosec)
    fun createWriter(topic: String, typeName: String, reliable: Boolean = true): Int =
        inner.createWriter(topic, typeName, reliable)
    fun createReader(topic: String, typeName: String, reliable: Boolean = true): Int =
        inner.createReader(topic, typeName, reliable)
    fun write(writerEid: Int, payload: ByteArray, sec: Int = 0, nanosec: Int = 0): Long =
        inner.write(writerEid, payload, sec, nanosec)
    fun take(readerEid: Int): TakeSample? = inner.take(readerEid)
    override fun close() = inner.close()
}

class RobotServer(maxSpeed: Float) : Closeable {
    private val inner = DdsVerifiedFfm.RobotServer(maxSpeed)
    fun setSpeed(speed: Float): SetSpeedReply = inner.setSpeed(speed)
    fun currentSpeed(): Float = inner.currentSpeed()
    override fun close() = inner.close()
}

class Int32Stat(periodMs: Int) : Closeable {
    private val inner = DdsVerifiedFfm.Int32Stat(periodMs)
    fun record(value: Int) = inner.record(value)
    fun snapshot(): StatSnapshot = inner.snapshot()
    override fun close() = inner.close()
}
