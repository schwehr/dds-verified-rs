/* Copyright 2026 Kurt Schwehr & Contributors
 * SPDX-License-Identifier: Apache-2.0 */

#ifndef DDS_VERIFIED_H
#define DDS_VERIFIED_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DDS_HANDLE_NULL UINT64_C(0)
#define DDS_MAX_NAME_LEN 256u
#define DDS_MAX_EXPR_LEN 16384u
#define DDS_MAX_FFI_PAYLOAD_LEN 65536u

typedef enum dds_retcode_t {
    DDS_RETCODE_OK = 0,
    DDS_RETCODE_ERROR = 1,
    DDS_RETCODE_UNSUPPORTED = 2,
    DDS_RETCODE_BAD_PARAMETER = 3,
    DDS_RETCODE_PRECONDITION_NOT_MET = 4,
    DDS_RETCODE_OUT_OF_RESOURCES = 5,
    DDS_RETCODE_NOT_ENABLED = 6,
    DDS_RETCODE_IMMUTABLE_POLICY = 7,
    DDS_RETCODE_INCONSISTENT_POLICY = 8,
    DDS_RETCODE_ALREADY_DELETED = 9,
    DDS_RETCODE_TIMEOUT = 10,
    DDS_RETCODE_NO_DATA = 11,
    DDS_RETCODE_ILLEGAL_OPERATION = 12
} dds_retcode_t;

typedef enum dds_remote_exception_t {
    DDS_REMOTE_EX_OK = 0,
    DDS_REMOTE_EX_UNSUPPORTED = 1,
    DDS_REMOTE_EX_INVALID_ARGUMENT = 2,
    DDS_REMOTE_EX_OUT_OF_RESOURCES = 3,
    DDS_REMOTE_EX_UNKNOWN_OPERATION = 4,
    DDS_REMOTE_EX_UNKNOWN_EXCEPTION = 5
} dds_remote_exception_t;

/* Note on pointers & buffers across the C17 ABI:
 * - Required `out_*` pointers must be non-null and naturally aligned; optional pointers noted as
 *   "(optional, may be NULL)" must be naturally aligned when non-NULL.
 * - Input and output buffers must NOT overlap (C17 `restrict` semantics).
 * - `data`/`xml`/`buf` may be NULL iff the corresponding length/capacity argument is 0.
 * - `const char *` strings MUST be NUL-terminated UTF-8 within DDS_MAX_NAME_LEN (or
 *   DDS_MAX_EXPR_LEN for SQL filter expressions).
 * - Boolean values use `uint8_t` (`0` = false, non-zero/`1` = true) to avoid `_Bool` ABI UB. */

/* Writes NUL-terminated library version into `buf` (`buf_len >= *out_len + 1`).
 * `*out_len` receives byte length excluding NUL even when returning DDS_RETCODE_OUT_OF_RESOURCES. */
int32_t dds_version_string(char *buf, size_t buf_len, size_t *out_len);

int32_t dds_bus_create(uint64_t *out_handle);
int32_t dds_bus_destroy(uint64_t bus_handle);

int32_t dds_participant_create_inprocess(
    int32_t domain_id,
    uint64_t bus_handle,
    uint32_t port_hint,
    uint64_t *out_handle);
int32_t dds_participant_destroy(uint64_t participant_handle);
int32_t dds_participant_discover(uint64_t p1_handle, uint64_t p2_handle);
/* `out_events` is optional (may be NULL). */
int32_t dds_participant_drive(
    uint64_t participant_handle,
    int32_t sec,
    uint32_t nanosec,
    size_t *out_events);

/* `reliable`: 0 = BestEffort, non-zero = Reliable. */
int32_t dds_writer_create(
    uint64_t participant_handle,
    const char *topic_name,
    const char *type_name,
    uint8_t reliable,
    uint32_t *out_eid);
/* `out_sn` is optional (may be NULL). `len` must be <= DDS_MAX_FFI_PAYLOAD_LEN. */
int32_t dds_writer_write(
    uint64_t participant_handle,
    uint32_t writer_eid_u32,
    const uint8_t *data,
    size_t len,
    int32_t sec,
    uint32_t nanosec,
    int64_t *out_sn);

/* `reliable`: 0 = BestEffort, non-zero = Reliable. */
int32_t dds_reader_create(
    uint64_t participant_handle,
    const char *topic_name,
    const char *type_name,
    uint8_t reliable,
    uint32_t *out_eid);
/* Non-destructive on short buffer: if next sample length > `buf_cap`, sets `*out_len` (and
 * optional `*out_valid` as 0|1) and returns DDS_RETCODE_OUT_OF_RESOURCES without consuming the
 * sample. Returns DDS_RETCODE_NO_DATA when no samples are queued. */
int32_t dds_reader_take(
    uint64_t participant_handle,
    uint32_t reader_eid_u32,
    uint8_t *out_buf,
    size_t buf_cap,
    size_t *out_len,
    uint8_t *out_valid);

/* Writes 0 or 1 into `*out_matched`. */
int32_t dds_sql_filter_eval(
    const char *expr,
    const char *field_name,
    int64_t field_i64,
    uint8_t *out_matched);

/* `out_talkers` and `out_listeners` are optional (may be NULL). */
int32_t dds_tsn_xml_validate(
    const uint8_t *xml,
    size_t xml_len,
    size_t *out_talkers,
    size_t *out_listeners);

int32_t dds_robot_server_create(float max_speed, uint64_t *out_handle);
int32_t dds_robot_server_destroy(uint64_t server_handle);
/* Optional output pointers (may be NULL). On `TooFast` or remote exception, `*out_prev_speed`
 * is deterministically zeroed (`0.0f`) when non-NULL; `*out_too_fast` is set to 0 or 1. */
int32_t dds_robot_set_speed(
    uint64_t server_handle,
    float speed,
    float *out_prev_speed,
    int32_t *out_remote_ex,
    uint8_t *out_too_fast);
int32_t dds_robot_get_speed(uint64_t server_handle, float *out_speed);

int32_t dds_stat_i32_create(uint32_t period_ms, uint64_t *out_handle);
int32_t dds_stat_i32_destroy(uint64_t stat_handle);
int32_t dds_stat_i32_record(uint64_t stat_handle, int32_t value);
/* All four `out_*` pointers are optional (may be NULL). */
int32_t dds_stat_i32_snapshot(
    uint64_t stat_handle,
    uint32_t *out_count,
    int32_t *out_mean,
    int32_t *out_min,
    int32_t *out_max);

#ifdef __cplusplus
}
#endif

#endif /* DDS_VERIFIED_H */
