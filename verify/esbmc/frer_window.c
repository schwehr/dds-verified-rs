#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

// Faithful C model of IEEE 802.1CB §7.4.3.4.3 FRER Vector Recovery (BUG-001 + BUG-004 fixes)
typedef struct {
    uint16_t recov_seq;
    uint64_t history;
    uint8_t history_len;
    bool init;
    uint64_t passed;
    uint64_t duplicates;
    uint64_t rogue;
} FrerWin;

static bool frer_accept(FrerWin *w, uint16_t seq) {
    if (!w->init) {
        w->init = true;
        w->recov_seq = seq;
        w->history = 1ULL;
        w->passed++;
        return true;
    }
    uint16_t diff_u16 = (uint16_t)(seq - w->recov_seq);
    int16_t delta = (diff_u16 <= 32767u) ? (int16_t)diff_u16 : (int16_t)((int32_t)diff_u16 - 65536);
    if (delta > 0) {
        uint32_t shift = (uint32_t)(uint16_t)delta;
        if (shift >= (uint32_t)w->history_len) {
            w->rogue++;
            return false;
        }
        uint64_t nh = (w->history << shift) | 1ULL;
        if (w->history_len < 64u) {
            nh &= (1ULL << w->history_len) - 1ULL;
        }
        w->history = nh;
        w->recov_seq = seq;
        w->passed++;
        return true;
    } else {
        uint32_t back = (delta == INT16_MIN) ? 32768u : (uint32_t)(-delta);
        if (back >= (uint32_t)w->history_len) {
            w->rogue++;
            return false;
        }
        uint64_t mask = 1ULL << back;
        if ((w->history & mask) != 0ULL) {
            w->duplicates++;
            return false;
        }
        w->history |= mask;
        w->passed++;
        return true;
    }
}

int main(void) {
    uint8_t hlen = __VERIFIER_nondet_uchar();
    __ESBMC_assume(hlen >= 2u && hlen <= 64u);
    FrerWin w = { 0u, 0ULL, hlen, false, 0ULL, 0ULL, 0ULL };
    uint16_t s1 = __VERIFIER_nondet_ushort();
    uint16_t s2 = __VERIFIER_nondet_ushort();
    assert(frer_accept(&w, s1));
    assert(!frer_accept(&w, s1));
    assert(!frer_accept(&w, (uint16_t)(s1 + 32768u)));
    assert(w.recov_seq == s1);
    if (hlen < 64u) {
        assert(!frer_accept(&w, (uint16_t)(s1 + hlen)));
        assert(w.recov_seq == s1);
    }
    bool r2 = frer_accept(&w, s2);
    assert(w.passed >= 1ULL);
    (void)r2;
    return 0;
}
