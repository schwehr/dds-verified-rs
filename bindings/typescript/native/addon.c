/* Copyright 2026 Kurt Schwehr & Contributors
 * SPDX-License-Identifier: Apache-2.0 */

#define NAPI_VERSION 8
#include <float.h>
#include <limits.h>
#include <math.h>
#include <node_api.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dds_verified.h"

#define JS_MAX_SAFE_U64 UINT64_C(9007199254740991)
#define JS_MAX_SAFE_F64 9007199254740991.0

#define NAPI_CALL(env, call)                                                    \
    do {                                                                        \
        napi_status status = (call);                                            \
        if (status != napi_ok) {                                                \
            bool pending = false;                                               \
            if (napi_is_exception_pending((env), &pending) == napi_ok &&        \
                !pending) {                                                     \
                napi_throw_error((env), "DDS_NAPI_ERR", #call " failed");       \
            }                                                                   \
            return NULL;                                                        \
        }                                                                       \
    } while (0)

static napi_value throw_rc(napi_env env, int32_t rc, const char *ctx) {
    char code_buf[32];
    snprintf(code_buf, sizeof(code_buf), "DDS_RC_%d", rc);
    napi_throw_error(env, code_buf, ctx);
    return NULL;
}

static bool get_u64_handle(napi_env env, napi_value val, uint64_t *out) {
    napi_valuetype ty = napi_undefined;
    if (napi_typeof(env, val, &ty) != napi_ok || ty != napi_bigint) {
        napi_throw_type_error(env, "DDS_BAD_HANDLE", "Expected BigInt u64 handle");
        return false;
    }
    bool lossless = false;
    if (napi_get_value_bigint_uint64(env, val, out, &lossless) != napi_ok || !lossless) {
        napi_throw_type_error(env, "DDS_BAD_HANDLE", "Expected lossless BigInt u64 handle");
        return false;
    }
    return true;
}

static bool get_strict_bool(napi_env env, napi_value val, bool *out) {
    napi_valuetype ty = napi_undefined;
    if (napi_typeof(env, val, &ty) != napi_ok || ty != napi_boolean) {
        napi_throw_type_error(env, "DDS_BAD_BOOL", "Expected boolean");
        return false;
    }
    if (napi_get_value_bool(env, val, out) != napi_ok) {
        napi_throw_type_error(env, "DDS_BAD_BOOL", "Failed to read boolean");
        return false;
    }
    return true;
}

static bool get_strict_i32(napi_env env, napi_value val, int32_t *out) {
    napi_valuetype ty = napi_undefined;
    if (napi_typeof(env, val, &ty) != napi_ok || ty != napi_number) {
        napi_throw_type_error(env, "DDS_BAD_INT", "Expected finite 32-bit signed integer");
        return false;
    }
    double d = 0.0;
    if (napi_get_value_double(env, val, &d) != napi_ok || !isfinite(d) ||
        trunc(d) != d || d < -2147483648.0 || d > 2147483647.0) {
        napi_throw_range_error(env, "DDS_BAD_INT", "Integer out of int32 range");
        return false;
    }
    *out = (int32_t)d;
    return true;
}

static bool get_strict_u32(napi_env env, napi_value val, uint32_t *out) {
    napi_valuetype ty = napi_undefined;
    if (napi_typeof(env, val, &ty) != napi_ok || ty != napi_number) {
        napi_throw_type_error(env, "DDS_BAD_INT", "Expected finite 32-bit unsigned integer");
        return false;
    }
    double d = 0.0;
    if (napi_get_value_double(env, val, &d) != napi_ok || !isfinite(d) ||
        trunc(d) != d || d < 0.0 || d > 4294967295.0) {
        napi_throw_range_error(env, "DDS_BAD_INT", "Integer out of uint32 range");
        return false;
    }
    *out = (uint32_t)d;
    return true;
}

static bool get_strict_i64(napi_env env, napi_value val, int64_t *out) {
    napi_valuetype ty = napi_undefined;
    if (napi_typeof(env, val, &ty) != napi_ok) {
        napi_throw_type_error(env, "DDS_BAD_INT", "Expected BigInt or safe integer");
        return false;
    }
    if (ty == napi_bigint) {
        bool lossless = false;
        if (napi_get_value_bigint_int64(env, val, out, &lossless) != napi_ok || !lossless) {
            napi_throw_range_error(env, "DDS_BAD_INT", "BigInt out of int64 range");
            return false;
        }
        return true;
    }
    if (ty == napi_number) {
        double d = 0.0;
        if (napi_get_value_double(env, val, &d) != napi_ok || !isfinite(d) ||
            trunc(d) != d || fabs(d) > JS_MAX_SAFE_F64) {
            napi_throw_range_error(env, "DDS_BAD_INT", "Number must be a safe integer for int64");
            return false;
        }
        *out = (int64_t)d;
        return true;
    }
    napi_throw_type_error(env, "DDS_BAD_INT", "Expected BigInt or safe integer");
    return false;
}

static bool get_strict_f32(napi_env env, napi_value val, float *out) {
    napi_valuetype ty = napi_undefined;
    if (napi_typeof(env, val, &ty) != napi_ok || ty != napi_number) {
        napi_throw_type_error(env, "DDS_BAD_FLOAT", "Expected number for f32");
        return false;
    }
    double d = 0.0;
    if (napi_get_value_double(env, val, &d) != napi_ok) {
        napi_throw_type_error(env, "DDS_BAD_FLOAT", "Failed to read number");
        return false;
    }
    /* NaN and Inf propagate into Rust so C ABI rejects non-finite inputs cleanly. */
    *out = (float)d;
    return true;
}

static bool get_utf8_alloc(napi_env env, napi_value val, char **out_buf, size_t *out_len) {
    napi_valuetype ty = napi_undefined;
    if (napi_typeof(env, val, &ty) != napi_ok || ty != napi_string) {
        napi_throw_type_error(env, "DDS_BAD_STR", "Expected UTF-8 string");
        return false;
    }
    size_t len = 0;
    if (napi_get_value_string_utf8(env, val, NULL, 0, &len) != napi_ok) {
        napi_throw_type_error(env, "DDS_BAD_STR", "Expected UTF-8 string");
        return false;
    }
    if (len == SIZE_MAX) {
        napi_throw_range_error(env, "DDS_BAD_STR", "String too large");
        return false;
    }
    char *buf = (char *)malloc(len + 1);
    if (!buf) {
        napi_throw_error(env, "DDS_OOM", "Out of memory");
        return false;
    }
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, val, buf, len + 1, &copied) != napi_ok ||
        copied != len || memchr(buf, '\0', copied) != NULL) {
        free(buf);
        napi_throw_type_error(env, "DDS_BAD_STR", "Invalid UTF-8 string or interior NUL");
        return false;
    }
    *out_buf = buf;
    if (out_len) {
        *out_len = copied;
    }
    return true;
}

static napi_value fn_version_string(napi_env env, napi_callback_info info) {
    (void)info;
    char stack_buf[64];
    size_t len = 0;
    int32_t rc = dds_version_string(stack_buf, sizeof(stack_buf), &len);
    if (rc == DDS_RETCODE_OK) {
        napi_value out = NULL;
        NAPI_CALL(env, napi_create_string_utf8(env, stack_buf, len, &out));
        return out;
    }
    if (rc == DDS_RETCODE_OUT_OF_RESOURCES && len < SIZE_MAX) {
        char *heap_buf = (char *)malloc(len + 1);
        if (!heap_buf) {
            napi_throw_error(env, "DDS_OOM", "Out of memory");
            return NULL;
        }
        size_t len2 = 0;
        rc = dds_version_string(heap_buf, len + 1, &len2);
        if (rc != DDS_RETCODE_OK) {
            free(heap_buf);
            return throw_rc(env, rc, "dds_version_string");
        }
        napi_value out = NULL;
        napi_status st = napi_create_string_utf8(env, heap_buf, len2, &out);
        free(heap_buf);
        if (st != napi_ok) {
            napi_throw_error(env, "DDS_NAPI_ERR", "napi_create_string_utf8 failed");
            return NULL;
        }
        return out;
    }
    return throw_rc(env, rc, "dds_version_string");
}

static napi_value fn_bus_create(napi_env env, napi_callback_info info) {
    (void)info;
    uint64_t h = 0;
    int32_t rc = dds_bus_create(&h);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_bus_create");
    }
    napi_value out = NULL;
    NAPI_CALL(env, napi_create_bigint_uint64(env, h, &out));
    return out;
}

static napi_value fn_bus_destroy(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 1) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected bus handle");
        return NULL;
    }
    uint64_t h = 0;
    if (!get_u64_handle(env, args[0], &h)) {
        return NULL;
    }
    int32_t rc = dds_bus_destroy(h);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_bus_destroy");
    }
    napi_value undef = NULL;
    NAPI_CALL(env, napi_get_undefined(env, &undef));
    return undef;
}

static napi_value fn_participant_create(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value args[3];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 3) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected (domainId, busHandle, portHint)");
        return NULL;
    }
    int32_t domain_id = 0;
    uint64_t bus_h = 0;
    uint32_t port = 0;
    if (!get_strict_i32(env, args[0], &domain_id) ||
        !get_u64_handle(env, args[1], &bus_h) ||
        !get_strict_u32(env, args[2], &port)) {
        return NULL;
    }
    uint64_t h = 0;
    int32_t rc = dds_participant_create_inprocess(domain_id, bus_h, port, &h);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_participant_create_inprocess");
    }
    napi_value out = NULL;
    NAPI_CALL(env, napi_create_bigint_uint64(env, h, &out));
    return out;
}

static napi_value fn_participant_destroy(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 1) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected participant handle");
        return NULL;
    }
    uint64_t h = 0;
    if (!get_u64_handle(env, args[0], &h)) {
        return NULL;
    }
    int32_t rc = dds_participant_destroy(h);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_participant_destroy");
    }
    napi_value undef = NULL;
    NAPI_CALL(env, napi_get_undefined(env, &undef));
    return undef;
}

static napi_value fn_participant_discover(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 2) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected (p1, p2)");
        return NULL;
    }
    uint64_t p1 = 0, p2 = 0;
    if (!get_u64_handle(env, args[0], &p1) || !get_u64_handle(env, args[1], &p2)) {
        return NULL;
    }
    int32_t rc = dds_participant_discover(p1, p2);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_participant_discover");
    }
    napi_value undef = NULL;
    NAPI_CALL(env, napi_get_undefined(env, &undef));
    return undef;
}

static napi_value fn_participant_drive(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value args[3];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 3) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected (handle, sec, nanosec)");
        return NULL;
    }
    uint64_t h = 0;
    int32_t sec = 0;
    uint32_t ns = 0;
    if (!get_u64_handle(env, args[0], &h) ||
        !get_strict_i32(env, args[1], &sec) ||
        !get_strict_u32(env, args[2], &ns)) {
        return NULL;
    }
    size_t events = 0;
    int32_t rc = dds_participant_drive(h, sec, ns, &events);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_participant_drive");
    }
    if ((uint64_t)events > JS_MAX_SAFE_U64) {
        napi_throw_range_error(env, "DDS_RANGE", "Event count exceeds JS safe integer");
        return NULL;
    }
    napi_value out = NULL;
    NAPI_CALL(env, napi_create_double(env, (double)events, &out));
    return out;
}

static napi_value fn_endpoint_create(napi_env env, napi_callback_info info, bool is_writer) {
    size_t argc = 4;
    napi_value args[4];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 4) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected (handle, topic, typeName, reliable)");
        return NULL;
    }
    uint64_t h = 0;
    if (!get_u64_handle(env, args[0], &h)) {
        return NULL;
    }
    char *topic = NULL;
    char *type_name = NULL;
    if (!get_utf8_alloc(env, args[1], &topic, NULL)) {
        return NULL;
    }
    if (!get_utf8_alloc(env, args[2], &type_name, NULL)) {
        free(topic);
        return NULL;
    }
    bool reliable = false;
    if (!get_strict_bool(env, args[3], &reliable)) {
        free(topic);
        free(type_name);
        return NULL;
    }
    uint32_t eid = 0;
    uint8_t rel_u8 = reliable ? 1u : 0u;
    int32_t rc = is_writer
        ? dds_writer_create(h, topic, type_name, rel_u8, &eid)
        : dds_reader_create(h, topic, type_name, rel_u8, &eid);
    free(topic);
    free(type_name);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, is_writer ? "dds_writer_create" : "dds_reader_create");
    }
    napi_value out = NULL;
    NAPI_CALL(env, napi_create_uint32(env, eid, &out));
    return out;
}

static napi_value fn_writer_create(napi_env env, napi_callback_info info) {
    return fn_endpoint_create(env, info, true);
}

static napi_value fn_reader_create(napi_env env, napi_callback_info info) {
    return fn_endpoint_create(env, info, false);
}

static napi_value fn_writer_write(napi_env env, napi_callback_info info) {
    size_t argc = 5;
    napi_value args[5];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 5) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected (handle, eid, buffer, sec, nanosec)");
        return NULL;
    }
    uint64_t h = 0;
    uint32_t eid = 0;
    int32_t sec = 0;
    uint32_t ns = 0;
    if (!get_u64_handle(env, args[0], &h) ||
        !get_strict_u32(env, args[1], &eid) ||
        !get_strict_i32(env, args[3], &sec) ||
        !get_strict_u32(env, args[4], &ns)) {
        return NULL;
    }
    bool is_buf = false;
    NAPI_CALL(env, napi_is_buffer(env, args[2], &is_buf));
    if (!is_buf) {
        napi_throw_type_error(env, "DDS_BAD_BUF", "Expected Buffer payload");
        return NULL;
    }
    void *data = NULL;
    size_t len = 0;
    NAPI_CALL(env, napi_get_buffer_info(env, args[2], &data, &len));
    int64_t sn = 0;
    int32_t rc = dds_writer_write(
        h, eid, len == 0 ? NULL : (const uint8_t *)data, len, sec, ns, &sn);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_writer_write");
    }
    napi_value out = NULL;
    NAPI_CALL(env, napi_create_bigint_int64(env, sn, &out));
    return out;
}

static napi_value fn_reader_take(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 2) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected (handle, readerEid)");
        return NULL;
    }
    uint64_t h = 0;
    uint32_t eid = 0;
    if (!get_u64_handle(env, args[0], &h) || !get_strict_u32(env, args[1], &eid)) {
        return NULL;
    }
    uint8_t *buf = (uint8_t *)malloc(DDS_MAX_FFI_PAYLOAD_LEN);
    if (!buf) {
        napi_throw_error(env, "DDS_OOM", "Out of memory");
        return NULL;
    }
    size_t out_len = 0;
    uint8_t valid = 0;
    int32_t rc = dds_reader_take(h, eid, buf, DDS_MAX_FFI_PAYLOAD_LEN, &out_len, &valid);
    if (rc == DDS_RETCODE_NO_DATA) {
        free(buf);
        napi_value null_v = NULL;
        NAPI_CALL(env, napi_get_null(env, &null_v));
        return null_v;
    }
    if (rc != DDS_RETCODE_OK) {
        free(buf);
        return throw_rc(env, rc, "dds_reader_take");
    }
    napi_value out_buf = NULL;
    void *copy_dst = NULL;
    napi_status st = napi_create_buffer_copy(env, out_len, buf, &copy_dst, &out_buf);
    free(buf);
    if (st != napi_ok) {
        napi_throw_error(env, "DDS_NAPI_ERR", "napi_create_buffer_copy failed");
        return NULL;
    }
    napi_value obj = NULL, valid_v = NULL;
    NAPI_CALL(env, napi_create_object(env, &obj));
    NAPI_CALL(env, napi_get_boolean(env, valid != 0, &valid_v));
    NAPI_CALL(env, napi_set_named_property(env, obj, "data", out_buf));
    NAPI_CALL(env, napi_set_named_property(env, obj, "valid", valid_v));
    return obj;
}

static napi_value fn_sql_filter_eval(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value args[3];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 3) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected (expr, fieldName, value)");
        return NULL;
    }
    char *expr = NULL;
    char *field = NULL;
    if (!get_utf8_alloc(env, args[0], &expr, NULL)) {
        return NULL;
    }
    if (!get_utf8_alloc(env, args[1], &field, NULL)) {
        free(expr);
        return NULL;
    }
    int64_t val = 0;
    if (!get_strict_i64(env, args[2], &val)) {
        free(expr);
        free(field);
        return NULL;
    }
    uint8_t matched = 0;
    int32_t rc = dds_sql_filter_eval(expr, field, val, &matched);
    free(expr);
    free(field);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_sql_filter_eval");
    }
    napi_value out = NULL;
    NAPI_CALL(env, napi_get_boolean(env, matched != 0, &out));
    return out;
}

static napi_value fn_tsn_xml_validate(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 1) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected xml string");
        return NULL;
    }
    char *xml = NULL;
    size_t xml_len = 0;
    if (!get_utf8_alloc(env, args[0], &xml, &xml_len)) {
        return NULL;
    }
    size_t talkers = 0, listeners = 0;
    int32_t rc = dds_tsn_xml_validate(
        xml_len == 0 ? NULL : (const uint8_t *)xml, xml_len, &talkers, &listeners);
    free(xml);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_tsn_xml_validate");
    }
    if ((uint64_t)talkers > JS_MAX_SAFE_U64 || (uint64_t)listeners > JS_MAX_SAFE_U64) {
        napi_throw_range_error(env, "DDS_RANGE", "TSN count exceeds JS safe integer");
        return NULL;
    }
    napi_value obj = NULL, t_val = NULL, l_val = NULL;
    NAPI_CALL(env, napi_create_object(env, &obj));
    NAPI_CALL(env, napi_create_double(env, (double)talkers, &t_val));
    NAPI_CALL(env, napi_create_double(env, (double)listeners, &l_val));
    NAPI_CALL(env, napi_set_named_property(env, obj, "talkers", t_val));
    NAPI_CALL(env, napi_set_named_property(env, obj, "listeners", l_val));
    return obj;
}

static napi_value fn_robot_server_create(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 1) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected maxSpeed");
        return NULL;
    }
    float max_speed = 0.0f;
    if (!get_strict_f32(env, args[0], &max_speed)) {
        return NULL;
    }
    uint64_t h = 0;
    int32_t rc = dds_robot_server_create(max_speed, &h);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_robot_server_create");
    }
    napi_value out = NULL;
    NAPI_CALL(env, napi_create_bigint_uint64(env, h, &out));
    return out;
}

static napi_value fn_robot_server_destroy(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 1) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected robot handle");
        return NULL;
    }
    uint64_t h = 0;
    if (!get_u64_handle(env, args[0], &h)) {
        return NULL;
    }
    int32_t rc = dds_robot_server_destroy(h);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_robot_server_destroy");
    }
    napi_value undef = NULL;
    NAPI_CALL(env, napi_get_undefined(env, &undef));
    return undef;
}

static napi_value fn_robot_set_speed(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 2) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected (handle, speed)");
        return NULL;
    }
    uint64_t h = 0;
    float speed = 0.0f;
    if (!get_u64_handle(env, args[0], &h) || !get_strict_f32(env, args[1], &speed)) {
        return NULL;
    }
    float prev = 0.0f;
    int32_t ex = 0;
    uint8_t too_fast = 0;
    int32_t rc = dds_robot_set_speed(h, speed, &prev, &ex, &too_fast);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_robot_set_speed");
    }
    napi_value obj = NULL, pv = NULL, ev = NULL, fv = NULL;
    NAPI_CALL(env, napi_create_object(env, &obj));
    NAPI_CALL(env, napi_create_double(env, prev, &pv));
    NAPI_CALL(env, napi_create_int32(env, ex, &ev));
    NAPI_CALL(env, napi_get_boolean(env, too_fast != 0, &fv));
    NAPI_CALL(env, napi_set_named_property(env, obj, "previousSpeed", pv));
    NAPI_CALL(env, napi_set_named_property(env, obj, "remoteEx", ev));
    NAPI_CALL(env, napi_set_named_property(env, obj, "tooFast", fv));
    return obj;
}

static napi_value fn_robot_get_speed(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 1) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected robot handle");
        return NULL;
    }
    uint64_t h = 0;
    if (!get_u64_handle(env, args[0], &h)) {
        return NULL;
    }
    float speed = 0.0f;
    int32_t rc = dds_robot_get_speed(h, &speed);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_robot_get_speed");
    }
    napi_value out = NULL;
    NAPI_CALL(env, napi_create_double(env, speed, &out));
    return out;
}

static napi_value fn_stat_create(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 1) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected periodMs");
        return NULL;
    }
    uint32_t period = 0;
    if (!get_strict_u32(env, args[0], &period)) {
        return NULL;
    }
    uint64_t h = 0;
    int32_t rc = dds_stat_i32_create(period, &h);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_stat_i32_create");
    }
    napi_value out = NULL;
    NAPI_CALL(env, napi_create_bigint_uint64(env, h, &out));
    return out;
}

static napi_value fn_stat_destroy(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 1) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected stat handle");
        return NULL;
    }
    uint64_t h = 0;
    if (!get_u64_handle(env, args[0], &h)) {
        return NULL;
    }
    int32_t rc = dds_stat_i32_destroy(h);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_stat_i32_destroy");
    }
    napi_value undef = NULL;
    NAPI_CALL(env, napi_get_undefined(env, &undef));
    return undef;
}

static napi_value fn_stat_record(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 2) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected (handle, value)");
        return NULL;
    }
    uint64_t h = 0;
    int32_t val = 0;
    if (!get_u64_handle(env, args[0], &h) || !get_strict_i32(env, args[1], &val)) {
        return NULL;
    }
    int32_t rc = dds_stat_i32_record(h, val);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_stat_i32_record");
    }
    napi_value undef = NULL;
    NAPI_CALL(env, napi_get_undefined(env, &undef));
    return undef;
}

static napi_value fn_stat_snapshot(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, NULL, NULL));
    if (argc < 1) {
        napi_throw_type_error(env, "DDS_ARGC", "Expected stat handle");
        return NULL;
    }
    uint64_t h = 0;
    if (!get_u64_handle(env, args[0], &h)) {
        return NULL;
    }
    uint32_t count = 0;
    int32_t mean = 0, min = 0, max = 0;
    int32_t rc = dds_stat_i32_snapshot(h, &count, &mean, &min, &max);
    if (rc != DDS_RETCODE_OK) {
        return throw_rc(env, rc, "dds_stat_i32_snapshot");
    }
    napi_value obj = NULL, cv = NULL, mv = NULL, mnv = NULL, mxv = NULL;
    NAPI_CALL(env, napi_create_object(env, &obj));
    NAPI_CALL(env, napi_create_uint32(env, count, &cv));
    NAPI_CALL(env, napi_create_int32(env, mean, &mv));
    NAPI_CALL(env, napi_create_int32(env, min, &mnv));
    NAPI_CALL(env, napi_create_int32(env, max, &mxv));
    NAPI_CALL(env, napi_set_named_property(env, obj, "count", cv));
    NAPI_CALL(env, napi_set_named_property(env, obj, "mean", mv));
    NAPI_CALL(env, napi_set_named_property(env, obj, "min", mnv));
    NAPI_CALL(env, napi_set_named_property(env, obj, "max", mxv));
    return obj;
}

static napi_value init_module(napi_env env, napi_value exports) {
    napi_property_descriptor descs[] = {
        {"versionString", 0, fn_version_string, 0, 0, 0, napi_default, 0},
        {"busCreate", 0, fn_bus_create, 0, 0, 0, napi_default, 0},
        {"busDestroy", 0, fn_bus_destroy, 0, 0, 0, napi_default, 0},
        {"participantCreate", 0, fn_participant_create, 0, 0, 0, napi_default, 0},
        {"participantDestroy", 0, fn_participant_destroy, 0, 0, 0, napi_default, 0},
        {"participantDiscover", 0, fn_participant_discover, 0, 0, 0, napi_default, 0},
        {"participantDrive", 0, fn_participant_drive, 0, 0, 0, napi_default, 0},
        {"writerCreate", 0, fn_writer_create, 0, 0, 0, napi_default, 0},
        {"readerCreate", 0, fn_reader_create, 0, 0, 0, napi_default, 0},
        {"writerWrite", 0, fn_writer_write, 0, 0, 0, napi_default, 0},
        {"readerTake", 0, fn_reader_take, 0, 0, 0, napi_default, 0},
        {"sqlFilterEval", 0, fn_sql_filter_eval, 0, 0, 0, napi_default, 0},
        {"tsnXmlValidate", 0, fn_tsn_xml_validate, 0, 0, 0, napi_default, 0},
        {"robotServerCreate", 0, fn_robot_server_create, 0, 0, 0, napi_default, 0},
        {"robotServerDestroy", 0, fn_robot_server_destroy, 0, 0, 0, napi_default, 0},
        {"robotSetSpeed", 0, fn_robot_set_speed, 0, 0, 0, napi_default, 0},
        {"robotGetSpeed", 0, fn_robot_get_speed, 0, 0, 0, napi_default, 0},
        {"statCreate", 0, fn_stat_create, 0, 0, 0, napi_default, 0},
        {"statDestroy", 0, fn_stat_destroy, 0, 0, 0, napi_default, 0},
        {"statRecord", 0, fn_stat_record, 0, 0, 0, napi_default, 0},
        {"statSnapshot", 0, fn_stat_snapshot, 0, 0, 0, napi_default, 0},
    };
    NAPI_CALL(env, napi_define_properties(env, exports, sizeof(descs) / sizeof(descs[0]), descs));
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init_module)
