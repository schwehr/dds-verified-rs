// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

#include "dds_verified.hpp"

#include <cassert>
#include <cmath>
#include <cstdint>
#include <limits>
#include <vector>

int main() {
    assert(dds::version_string().rfind("dds-verified-rs", 0) == 0);

    dds::Bus bus;
    dds::Participant p1(9, bus, 7400);
    dds::Participant p2(9, bus, 7401);
    const uint32_t w = p1.create_writer("Temp", "dds::Temp", true);
    const uint32_t r = p2.create_reader("Temp", "dds::Temp", true);
    p1.discover(p2);

    const std::string msg = "hello-cpp20";
    std::vector<uint8_t> bytes(msg.begin(), msg.end());
    assert(p1.write(w, bytes, 1, 0) == 1);
    (void)p1.drive(1, 0);
    (void)p2.drive(1, 0);

    const auto rec = p2.take(r);
    assert(rec.has_value());
    assert(rec->valid);
    assert(rec->data == bytes);
    assert(!p2.take(r).has_value());

    // Empty payload preserves zero length cleanly
    std::vector<uint8_t> empty;
    assert(p1.write(w, empty, 2, 0) == 2);
    (void)p1.drive(2, 0);
    (void)p2.drive(2, 0);
    const auto rec_empty = p2.take(r);
    assert(rec_empty.has_value() && rec_empty->valid && rec_empty->data.empty());

    assert(dds::sql_filter_eval("temp > 10 AND temp <= 50", "temp", 25));
    assert(!dds::sql_filter_eval("temp > 10", "temp", 5));

    // Reject embedded NUL strings
    bool threw_nul = false;
    try {
        (void)dds::sql_filter_eval(std::string_view("a\0b", 3), "temp", 1);
    } catch (const dds::DdsError& e) {
        threw_nul = (e.code() == DDS_RETCODE_BAD_PARAMETER);
    }
    assert(threw_nul);

    constexpr const char* kXml =
        R"(<dds><deployment_library name="D"><deployment name="X"><configuration><tsn><tsn_talker name="T1" stream_name="S1" datawriter_ref="App::DW1"><traffic_specification><periodicity><sec>0</sec><nanosec>1000000</nanosec></periodicity><samples_per_period>1</samples_per_period><max_bytes_per_sample>64</max_bytes_per_sample><time_aware><latest_transmit_offset>500000</latest_transmit_offset></time_aware></traffic_specification></tsn_talker><tsn_listener name="L1" stream_name="S1" datareader_ref="App::DR1"/></tsn></configuration></deployment></deployment_library></dds>)";
    const auto tsn = dds::tsn_xml_validate(kXml);
    assert(tsn.talkers == 1 && tsn.listeners == 1);

    dds::RobotServer srv(12.5f);
    const auto ok_rep = srv.set_speed(7.5f);
    assert(!ok_rep.too_fast && ok_rep.remote_ex == 0 && ok_rep.previous_speed == 0.0f);
    assert(srv.current_speed() == 7.5f);
    const auto fast_rep = srv.set_speed(99.0f);
    assert(fast_rep.too_fast && fast_rep.previous_speed == 0.0f);

    bool threw_nan = false;
    try {
        dds::RobotServer bad(std::numeric_limits<float>::quiet_NaN());
    } catch (const dds::DdsError& e) {
        threw_nan = (e.code() == DDS_RETCODE_BAD_PARAMETER);
    }
    assert(threw_nan);

    dds::Int32Stat stat(500);
    stat.record(10);
    stat.record(30);
    const auto snap = stat.snapshot();
    assert(snap.count == 2 && snap.mean == 20 && snap.min == 10 && snap.max == 30);

    dds::Bus moved_bus = std::move(bus);
    assert(bus.raw_handle() == DDS_HANDLE_NULL);
    assert(moved_bus.raw_handle() != DDS_HANDLE_NULL);
    return 0;
}
