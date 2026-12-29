# Copyright 2026 Kurt Schwehr & Contributors
# SPDX-License-Identifier: Apache-2.0

import math
import pytest

from dds_verified import (
    Bus,
    DDS_RETCODE_BAD_PARAMETER,
    DdsError,
    Int32Stat,
    Participant,
    RobotServer,
    sql_filter_eval,
    tsn_xml_validate,
    version_string,
)

TSN_XML = (
    '<dds><deployment_library name="D"><deployment name="X"><configuration><tsn>'
    '<tsn_talker name="T1" stream_name="S1" datawriter_ref="App::DW1">'
    '<traffic_specification><periodicity><sec>0</sec><nanosec>1000000</nanosec></periodicity>'
    '<samples_per_period>1</samples_per_period><max_bytes_per_sample>64</max_bytes_per_sample>'
    '<time_aware><latest_transmit_offset>500000</latest_transmit_offset></time_aware>'
    '</traffic_specification></tsn_talker>'
    '<tsn_listener name="L1" stream_name="S1" datareader_ref="App::DR1"/>'
    '</tsn></configuration></deployment></deployment_library></dds>'
)


def test_python_binding_end_to_end() -> None:
    assert version_string().startswith("dds-verified-rs")

    with Bus() as bus, Participant(5, bus, 7400) as p1, Participant(5, bus, 7401) as p2:
        w = p1.create_writer("PyTopic", "PyType", reliable=True)
        r = p2.create_reader("PyTopic", "PyType", reliable=True)
        p1.discover(p2)
        assert p1.write(w, b"hello-py", 1, 0) == 1
        p1.drive(1, 0)
        p2.drive(1, 0)
        samp = p2.take(r)
        assert samp is not None and samp.valid is True and samp.data == b"hello-py"
        assert p2.take(r) is None

        # Empty payload & integer wrap/NUL rejection
        assert p1.write(w, b"", 2, 0) == 2
        p1.drive(2, 0)
        p2.drive(2, 0)
        empty_samp = p2.take(r)
        assert empty_samp is not None and empty_samp.valid and empty_samp.data == b""

        with pytest.raises(DdsError):
            Participant(1 << 32, bus, 7402)
        with pytest.raises(DdsError):
            p1.create_writer("Bad\x00Name", "T")

    assert sql_filter_eval("temp > 10 AND temp < 50", "temp", 25) is True
    assert sql_filter_eval("temp > 10", "temp", 2) is False
    with pytest.raises(DdsError):
        sql_filter_eval("temp > 10\x00x", "temp", 25)
    assert tsn_xml_validate(TSN_XML) == (1, 1)

    with pytest.raises(DdsError) as exc:
        RobotServer(math.nan)
    assert exc.value.code == DDS_RETCODE_BAD_PARAMETER

    with RobotServer(10.0) as srv:
        rep = srv.set_speed(4.0)
        assert not rep.too_fast
        assert srv.current_speed() == pytest.approx(4.0)
        fast = srv.set_speed(99.0)
        assert fast.too_fast is True and fast.previous_speed == 0.0

    with Int32Stat(100) as st:
        st.record(10)
        st.record(30)
        snap = st.snapshot()
        assert (snap.count, snap.mean, snap.min, snap.max) == (2, 20, 10, 30)
        with pytest.raises(DdsError):
            st.record(True)

    b = Bus()
    b.close()
    with pytest.raises(DdsError):
        _ = b.handle
