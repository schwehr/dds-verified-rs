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

#pragma once

#include "dds_verified.h"

#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dds {

class DdsError : public std::runtime_error {
public:
    explicit DdsError(int32_t code, std::string_view context)
        : std::runtime_error(std::string(context) + " (rc=" + std::to_string(code) + ")"),
          code_(code) {}

    [[nodiscard]] int32_t code() const noexcept { return code_; }

private:
    int32_t code_;
};

inline void check_rc(int32_t rc, std::string_view context) {
    if (rc != DDS_RETCODE_OK) {
        throw DdsError(rc, context);
    }
}

[[nodiscard]] inline std::string to_c_str_checked(std::string_view sv) {
    if (sv.find('\0') != std::string_view::npos) {
        throw DdsError(DDS_RETCODE_BAD_PARAMETER, "embedded NUL byte in string argument");
    }
    return std::string(sv);
}

[[nodiscard]] inline std::string version_string() {
    std::string out(64, '\0');
    size_t out_len = 0;
    int32_t rc = dds_version_string(out.data(), out.size(), &out_len);
    if (rc == DDS_RETCODE_OUT_OF_RESOURCES && out_len > 0) {
        if (out_len >= out.max_size()) {
            throw DdsError(DDS_RETCODE_OUT_OF_RESOURCES, "dds_version_string overflow");
        }
        out.assign(out_len + 1, '\0');
        rc = dds_version_string(out.data(), out.size(), &out_len);
    }
    check_rc(rc, "dds_version_string");
    out.resize(out_len);
    return out;
}

[[nodiscard]] inline bool sql_filter_eval(
    std::string_view expr, std::string_view field_name, int64_t value) {
    const std::string expr_z = to_c_str_checked(expr);
    const std::string field_z = to_c_str_checked(field_name);
    uint8_t matched = 0;
    check_rc(
        dds_sql_filter_eval(expr_z.c_str(), field_z.c_str(), value, &matched),
        "dds_sql_filter_eval");
    return matched != 0;
}

struct TsnSummary {
    size_t talkers = 0;
    size_t listeners = 0;
};

[[nodiscard]] inline TsnSummary tsn_xml_validate(std::string_view xml) {
    TsnSummary summary{};
    const uint8_t* ptr = xml.empty() ? nullptr : reinterpret_cast<const uint8_t*>(xml.data());
    check_rc(
        dds_tsn_xml_validate(ptr, xml.size(), &summary.talkers, &summary.listeners),
        "dds_tsn_xml_validate");
    return summary;
}

class Bus {
public:
    Bus() { check_rc(dds_bus_create(&handle_), "dds_bus_create"); }
    ~Bus() { close(); }

    Bus(const Bus&) = delete;
    Bus& operator=(const Bus&) = delete;

    Bus(Bus&& other) noexcept : handle_(std::exchange(other.handle_, DDS_HANDLE_NULL)) {}
    Bus& operator=(Bus&& other) noexcept {
        if (this != &other) {
            close();
            handle_ = std::exchange(other.handle_, DDS_HANDLE_NULL);
        }
        return *this;
    }

    void close() noexcept {
        if (handle_ != DDS_HANDLE_NULL) {
            (void)dds_bus_destroy(handle_);
            handle_ = DDS_HANDLE_NULL;
        }
    }

    [[nodiscard]] uint64_t raw_handle() const noexcept { return handle_; }

private:
    uint64_t handle_{DDS_HANDLE_NULL};
};

struct TakeResult {
    std::vector<uint8_t> data;
    bool valid = false;
};

class Participant {
public:
    Participant(int32_t domain_id, const Bus& bus, uint32_t port_hint) {
        check_rc(
            dds_participant_create_inprocess(domain_id, bus.raw_handle(), port_hint, &handle_),
            "dds_participant_create_inprocess");
    }
    ~Participant() { close(); }

    Participant(const Participant&) = delete;
    Participant& operator=(const Participant&) = delete;

    Participant(Participant&& other) noexcept
        : handle_(std::exchange(other.handle_, DDS_HANDLE_NULL)) {}
    Participant& operator=(Participant&& other) noexcept {
        if (this != &other) {
            close();
            handle_ = std::exchange(other.handle_, DDS_HANDLE_NULL);
        }
        return *this;
    }

    void close() noexcept {
        if (handle_ != DDS_HANDLE_NULL) {
            (void)dds_participant_destroy(handle_);
            handle_ = DDS_HANDLE_NULL;
        }
    }

    void discover(Participant& remote) {
        check_rc(dds_participant_discover(handle_, remote.handle_), "dds_participant_discover");
    }

    size_t drive(int32_t sec = 0, uint32_t nanosec = 0) {
        size_t events = 0;
        check_rc(dds_participant_drive(handle_, sec, nanosec, &events), "dds_participant_drive");
        return events;
    }

    [[nodiscard]] uint32_t create_writer(
        std::string_view topic, std::string_view type_name, bool reliable = true) {
        const std::string topic_z = to_c_str_checked(topic);
        const std::string type_z = to_c_str_checked(type_name);
        uint32_t eid = 0;
        check_rc(
            dds_writer_create(
                handle_, topic_z.c_str(), type_z.c_str(), static_cast<uint8_t>(reliable ? 1 : 0),
                &eid),
            "dds_writer_create");
        return eid;
    }

    [[nodiscard]] uint32_t create_reader(
        std::string_view topic, std::string_view type_name, bool reliable = true) {
        const std::string topic_z = to_c_str_checked(topic);
        const std::string type_z = to_c_str_checked(type_name);
        uint32_t eid = 0;
        check_rc(
            dds_reader_create(
                handle_, topic_z.c_str(), type_z.c_str(), static_cast<uint8_t>(reliable ? 1 : 0),
                &eid),
            "dds_reader_create");
        return eid;
    }

    int64_t write(
        uint32_t writer_eid, std::span<const uint8_t> payload, int32_t sec = 0, uint32_t nanosec = 0) {
        int64_t sn = 0;
        const uint8_t* ptr = payload.empty() ? nullptr : payload.data();
        check_rc(
            dds_writer_write(handle_, writer_eid, ptr, payload.size(), sec, nanosec, &sn),
            "dds_writer_write");
        return sn;
    }

    [[nodiscard]] std::optional<TakeResult> take(uint32_t reader_eid) {
        std::vector<uint8_t> buf(DDS_MAX_FFI_PAYLOAD_LEN);
        size_t len = 0;
        uint8_t valid = 0;
        const int32_t rc =
            dds_reader_take(handle_, reader_eid, buf.data(), buf.size(), &len, &valid);
        if (rc == DDS_RETCODE_NO_DATA) {
            return std::nullopt;
        }
        check_rc(rc, "dds_reader_take");
        buf.resize(len);
        return TakeResult{std::move(buf), valid != 0};
    }

    [[nodiscard]] uint64_t raw_handle() const noexcept { return handle_; }

private:
    uint64_t handle_{DDS_HANDLE_NULL};
};

struct SetSpeedReply {
    float previous_speed = 0.0f;
    int32_t remote_ex = 0;
    bool too_fast = false;
};

class RobotServer {
public:
    explicit RobotServer(float max_speed) {
        check_rc(dds_robot_server_create(max_speed, &handle_), "dds_robot_server_create");
    }
    ~RobotServer() { close(); }

    RobotServer(const RobotServer&) = delete;
    RobotServer& operator=(const RobotServer&) = delete;

    RobotServer(RobotServer&& other) noexcept
        : handle_(std::exchange(other.handle_, DDS_HANDLE_NULL)) {}
    RobotServer& operator=(RobotServer&& other) noexcept {
        if (this != &other) {
            close();
            handle_ = std::exchange(other.handle_, DDS_HANDLE_NULL);
        }
        return *this;
    }

    void close() noexcept {
        if (handle_ != DDS_HANDLE_NULL) {
            (void)dds_robot_server_destroy(handle_);
            handle_ = DDS_HANDLE_NULL;
        }
    }

    SetSpeedReply set_speed(float speed) {
        SetSpeedReply rep{};
        uint8_t too_fast_u8 = 0;
        check_rc(
            dds_robot_set_speed(handle_, speed, &rep.previous_speed, &rep.remote_ex, &too_fast_u8),
            "dds_robot_set_speed");
        rep.too_fast = (too_fast_u8 != 0);
        return rep;
    }

    [[nodiscard]] float current_speed() const {
        float speed = 0.0f;
        check_rc(dds_robot_get_speed(handle_, &speed), "dds_robot_get_speed");
        return speed;
    }

private:
    uint64_t handle_{DDS_HANDLE_NULL};
};

struct StatSnapshot {
    uint32_t count = 0;
    int32_t mean = 0;
    int32_t min = 0;
    int32_t max = 0;
};

class Int32Stat {
public:
    explicit Int32Stat(uint32_t period_ms) {
        check_rc(dds_stat_i32_create(period_ms, &handle_), "dds_stat_i32_create");
    }
    ~Int32Stat() { close(); }

    Int32Stat(const Int32Stat&) = delete;
    Int32Stat& operator=(const Int32Stat&) = delete;

    Int32Stat(Int32Stat&& other) noexcept
        : handle_(std::exchange(other.handle_, DDS_HANDLE_NULL)) {}
    Int32Stat& operator=(Int32Stat&& other) noexcept {
        if (this != &other) {
            close();
            handle_ = std::exchange(other.handle_, DDS_HANDLE_NULL);
        }
        return *this;
    }

    void close() noexcept {
        if (handle_ != DDS_HANDLE_NULL) {
            (void)dds_stat_i32_destroy(handle_);
            handle_ = DDS_HANDLE_NULL;
        }
    }

    void record(int32_t value) {
        check_rc(dds_stat_i32_record(handle_, value), "dds_stat_i32_record");
    }

    [[nodiscard]] StatSnapshot snapshot() const {
        StatSnapshot s{};
        check_rc(
            dds_stat_i32_snapshot(handle_, &s.count, &s.mean, &s.min, &s.max),
            "dds_stat_i32_snapshot");
        return s;
    }

private:
    uint64_t handle_{DDS_HANDLE_NULL};
};

} // namespace dds
