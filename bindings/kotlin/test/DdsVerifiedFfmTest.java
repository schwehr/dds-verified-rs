// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

package io.ddsverified;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class DdsVerifiedFfmTest {
    private static final String TSN_XML =
        "<dds><deployment_library name=\"D\"><deployment name=\"X\"><configuration><tsn>"
        + "<tsn_talker name=\"T1\" stream_name=\"S1\" datawriter_ref=\"App::DW1\">"
        + "<traffic_specification><periodicity><sec>0</sec><nanosec>1000000</nanosec></periodicity>"
        + "<samples_per_period>1</samples_per_period><max_bytes_per_sample>64</max_bytes_per_sample>"
        + "<time_aware><latest_transmit_offset>500000</latest_transmit_offset></time_aware>"
        + "</traffic_specification></tsn_talker>"
        + "<tsn_listener name=\"L1\" stream_name=\"S1\" datareader_ref=\"App::DR1\"/>"
        + "</tsn></configuration></deployment></deployment_library></dds>";

    private static void checkCond(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) {
        checkCond(DdsVerifiedFfm.versionString().startsWith("dds-verified-rs"), "versionString");

        try (DdsVerifiedFfm.Bus bus = new DdsVerifiedFfm.Bus();
             DdsVerifiedFfm.Participant p1 = new DdsVerifiedFfm.Participant(6, bus, 7400);
             DdsVerifiedFfm.Participant p2 = new DdsVerifiedFfm.Participant(6, bus, 7401)) {
            int w = p1.createWriter("JvmTopic", "JvmType", true);
            int r = p2.createReader("JvmTopic", "JvmType", true);
            p1.discover(p2);
            byte[] payload = "hello-java-ffm".getBytes(StandardCharsets.UTF_8);
            checkCond(p1.write(w, payload, 1, 0) == 1L, "write sn");
            p1.drive(1, 0);
            p2.drive(1, 0);
            DdsVerifiedFfm.TakeSample rec = p2.take(r);
            checkCond(rec != null && rec.valid() && Arrays.equals(rec.data(), payload), "take roundtrip");
            checkCond(p2.take(r) == null, "take empty");

            boolean caughtNul = false;
            try {
                p1.createWriter("Bad\0Topic", "JvmType", true);
            } catch (DdsVerifiedFfm.DdsException ex) {
                caughtNul = (ex.code == DdsVerifiedFfm.DDS_RETCODE_BAD_PARAMETER);
            }
            checkCond(caughtNul, "interior NUL rejected");
        }

        checkCond(DdsVerifiedFfm.sqlFilterEval("temp > 10 AND temp < 50", "temp", 25L), "sql true");
        checkCond(!DdsVerifiedFfm.sqlFilterEval("temp > 10", "temp", 2L), "sql false");
        DdsVerifiedFfm.TsnSummary tsn = DdsVerifiedFfm.tsnXmlValidate(TSN_XML);
        checkCond(tsn.talkers() == 1 && tsn.listeners() == 1, "tsn counts");

        boolean caughtNan = false;
        try {
            new DdsVerifiedFfm.RobotServer(Float.NaN).close();
        } catch (DdsVerifiedFfm.DdsException ex) {
            caughtNan = (ex.code == DdsVerifiedFfm.DDS_RETCODE_BAD_PARAMETER);
        }
        checkCond(caughtNan, "robot NaN rejected");

        try (DdsVerifiedFfm.RobotServer srv = new DdsVerifiedFfm.RobotServer(10.0f)) {
            var rep1 = srv.setSpeed(5.0f);
            checkCond(!rep1.tooFast() && rep1.remoteEx() == 0, "setSpeed ok");
            checkCond(srv.currentSpeed() == 5.0f, "currentSpeed");
            var rep2 = srv.setSpeed(99.0f);
            checkCond(rep2.tooFast(), "setSpeed TooFast");
            checkCond(srv.currentSpeed() == 5.0f, "currentSpeed unchanged");
        }

        try (DdsVerifiedFfm.Int32Stat stat = new DdsVerifiedFfm.Int32Stat(250)) {
            stat.record(10);
            stat.record(30);
            var snap = stat.snapshot();
            checkCond(snap.count() == 2 && snap.mean() == 20 && snap.min() == 10 && snap.max() == 30, "stat snapshot");
        }

        System.out.println("DdsVerifiedFfmTest PASSED");
    }
}
