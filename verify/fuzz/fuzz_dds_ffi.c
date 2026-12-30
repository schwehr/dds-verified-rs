/* Copyright 2026 Kurt Schwehr & Contributors
 * SPDX-License-Identifier: Apache-2.0 */

#include <assert.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dds_verified.h"

static void copy_c_slice(const uint8_t *src, size_t len, char *dst, size_t dst_cap) {
    if (dst_cap == 0) {
        return;
    }
    size_t n = len < (dst_cap - 1) ? len : (dst_cap - 1);
    if (n > 0) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

/* Panics converted by ffi_guard yield DDS_RETCODE_ERROR (1); fail loudly if ever observed. */
static void assert_no_panic_rc(int32_t rc) {
    if (rc == DDS_RETCODE_ERROR) {
        abort();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 3) {
        return 0;
    }
    uint8_t mode = (uint8_t)(data[0] % 5u);
    uint8_t hint = data[1];
    const uint8_t *payload = data + 2;
    size_t plen = size - 2;

    switch (mode) {
    case 0: {
        char expr[256];
        char field[64];
        size_t expr_len = plen > 1 ? ((size_t)hint % plen) : 0u;
        if (expr_len == 0 && plen > 1) {
            expr_len = plen / 2u;
        }
        copy_c_slice(payload, expr_len, expr, sizeof(expr));
        copy_c_slice(payload + expr_len, plen - expr_len, field, sizeof(field));
        int64_t val = 0;
        if (plen >= 8) {
            memcpy(&val, payload + plen - 8, 8);
        }
        uint8_t matched = 0;
        int32_t rc = dds_sql_filter_eval(expr, field, val, &matched);
        assert_no_panic_rc(rc);
        if (rc == DDS_RETCODE_OK) {
            assert(matched == 0u || matched == 1u);
        }
        break;
    }
    case 1: {
        size_t talkers = 0;
        size_t listeners = 0;
        int32_t rc = dds_tsn_xml_validate(payload, plen, &talkers, &listeners);
        assert_no_panic_rc(rc);
        /* Also probe explicit NULL empty slice cleanly. */
        int32_t rc_empty = dds_tsn_xml_validate(NULL, 0, &talkers, &listeners);
        assert_no_panic_rc(rc_empty);
        break;
    }
    case 2: {
        uint64_t bus = DDS_HANDLE_NULL;
        uint64_t p1 = DDS_HANDLE_NULL;
        uint64_t p2 = DDS_HANDLE_NULL;
        int32_t rc_bus = dds_bus_create(&bus);
        assert_no_panic_rc(rc_bus);
        if (rc_bus != DDS_RETCODE_OK) {
            break;
        }
        int32_t domain = (int32_t)(hint & 0x0fu);
        uint8_t reliable = (hint & 0x10u) ? 1u : 0u;
        int32_t rc_p1 = dds_participant_create_inprocess(domain, bus, 7400u, &p1);
        int32_t rc_p2 = dds_participant_create_inprocess(domain, bus, 7401u, &p2);
        assert_no_panic_rc(rc_p1);
        assert_no_panic_rc(rc_p2);
        if (rc_p1 == DDS_RETCODE_OK && rc_p2 == DDS_RETCODE_OK) {
            uint32_t w = 0, r = 0;
            int32_t rc_w = dds_writer_create(p1, "FuzzTopic", "FuzzType", reliable, &w);
            int32_t rc_r = dds_reader_create(p2, "FuzzTopic", "FuzzType", reliable, &r);
            assert_no_panic_rc(rc_w);
            assert_no_panic_rc(rc_r);
            if (rc_w == DDS_RETCODE_OK && rc_r == DDS_RETCODE_OK) {
                int32_t rc_d = dds_participant_discover(p1, p2);
                assert_no_panic_rc(rc_d);
                if (rc_d == DDS_RETCODE_OK) {
                    /* Probe oversize rejection before valid write when hint sets bit 7. */
                    if (hint & 0x80u) {
                        int64_t bad_sn = 0;
                        int32_t rc_big = dds_writer_write(
                            p1, w, payload, (size_t)DDS_MAX_FFI_PAYLOAD_LEN + 1u, 1, 0, &bad_sn);
                        assert_no_panic_rc(rc_big);
                        assert(rc_big == DDS_RETCODE_BAD_PARAMETER);
                    }
                    int64_t sn = 0;
                    size_t send_len = plen > DDS_MAX_FFI_PAYLOAD_LEN ? DDS_MAX_FFI_PAYLOAD_LEN : plen;
                    int32_t rc_wr = dds_writer_write(p1, w, payload, send_len, 1, 0, &sn);
                    assert_no_panic_rc(rc_wr);
                    if (rc_wr == DDS_RETCODE_OK) {
                        assert(sn >= 1);
                        size_t ev = 0;
                        assert_no_panic_rc(dds_participant_drive(p1, 1, 0, &ev));
                        assert_no_panic_rc(dds_participant_drive(p2, 1, 0, &ev));
                        uint8_t small[8];
                        size_t out_len = 0;
                        uint8_t valid = 0;
                        int32_t rc_tk = dds_reader_take(p2, r, small, sizeof(small), &out_len, &valid);
                        assert_no_panic_rc(rc_tk);
                        if (rc_tk == DDS_RETCODE_OUT_OF_RESOURCES &&
                            out_len <= DDS_MAX_FFI_PAYLOAD_LEN) {
                            uint8_t *big = (uint8_t *)malloc(out_len == 0 ? 1 : out_len);
                            if (big) {
                                int32_t rc_retry =
                                    dds_reader_take(p2, r, big, out_len, &out_len, &valid);
                                assert_no_panic_rc(rc_retry);
                                assert(rc_retry == DDS_RETCODE_OK);
                                assert(out_len == send_len);
                                assert(valid == 1u);
                                if (send_len > 0) {
                                    assert(memcmp(big, payload, send_len) == 0);
                                }
                                free(big);
                            }
                        } else if (rc_tk == DDS_RETCODE_OK) {
                            assert(out_len == send_len);
                            assert(valid == 1u);
                            if (send_len > 0) {
                                assert(memcmp(small, payload, send_len) == 0);
                            }
                        }
                    }
                }
            }
        }
        if (p1 != DDS_HANDLE_NULL) {
            assert_no_panic_rc(dds_participant_destroy(p1));
        }
        if (p2 != DDS_HANDLE_NULL) {
            assert_no_panic_rc(dds_participant_destroy(p2));
        }
        assert_no_panic_rc(dds_bus_destroy(bus));
        break;
    }
    case 3: {
        float max_s = 10.0f;
        float req_s = 5.0f;
        if (plen >= 4) {
            memcpy(&max_s, payload, 4);
        }
        if (plen >= 8) {
            memcpy(&req_s, payload + 4, 4);
        }
        uint64_t srv = DDS_HANDLE_NULL;
        int32_t rc_c = dds_robot_server_create(max_s, &srv);
        assert_no_panic_rc(rc_c);
        if (rc_c == DDS_RETCODE_OK) {
            float prev = 0.0f, cur = 0.0f;
            int32_t ex = 0;
            uint8_t too_fast = 0;
            int32_t rc_s = dds_robot_set_speed(srv, req_s, &prev, &ex, &too_fast);
            int32_t rc_g = dds_robot_get_speed(srv, &cur);
            assert_no_panic_rc(rc_s);
            assert_no_panic_rc(rc_g);
            if (rc_g == DDS_RETCODE_OK) {
                assert(isfinite(cur) && cur >= 0.0f && cur <= max_s);
            }
            assert_no_panic_rc(dds_robot_server_destroy(srv));
        }
        break;
    }
    default: {
        char vbuf[64];
        size_t vcap = hint % sizeof(vbuf);
        size_t vlen = 0;
        int32_t rc_v = dds_version_string(vcap == 0 ? NULL : vbuf, vcap, &vlen);
        assert_no_panic_rc(rc_v);

        uint32_t period = (uint32_t)hint * 10u;
        uint64_t st = DDS_HANDLE_NULL;
        int32_t rc_sc = dds_stat_i32_create(period, &st);
        assert_no_panic_rc(rc_sc);
        if (rc_sc == DDS_RETCODE_OK) {
            for (size_t i = 0; i + 4 <= plen && i < 128; i += 4) {
                int32_t sample = 0;
                memcpy(&sample, payload + i, 4);
                assert_no_panic_rc(dds_stat_i32_record(st, sample));
            }
            uint32_t count = 0;
            int32_t mean = 0, min_v = 0, max_v = 0;
            int32_t rc_sn = dds_stat_i32_snapshot(st, &count, &mean, &min_v, &max_v);
            assert_no_panic_rc(rc_sn);
            if (rc_sn == DDS_RETCODE_OK && count > 0) {
                assert(min_v <= mean && mean <= max_v);
            }
            assert_no_panic_rc(dds_stat_i32_destroy(st));
        }
        break;
    }
    }
    return 0;
}
