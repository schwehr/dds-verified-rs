#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

// Faithful C model of RTPS 2.5 §9.4.2.6 SequenceNumberSet (256-bit MSB-first bitmap)
typedef struct {
    int64_t base;
    uint32_t num_bits;
    uint32_t bitmap[8];
} SeqNumSet;

static bool sns_insert(SeqNumSet *s, int64_t sn) {
    if (sn < s->base) return false;
    int64_t d = sn - s->base;
    if (d < 0 || d >= 256) return false;
    uint32_t idx = (uint32_t)d;
    uint32_t word = idx / 32u;
    uint32_t bit = 31u - (idx % 32u);
    s->bitmap[word] |= (1u << bit);
    if (idx + 1u > s->num_bits) s->num_bits = idx + 1u;
    return true;
}

static bool sns_contains(const SeqNumSet *s, int64_t sn) {
    if (sn < s->base) return false;
    int64_t d = sn - s->base;
    if (d < 0 || d >= (int64_t)s->num_bits || d >= 256) return false;
    uint32_t idx = (uint32_t)d;
    uint32_t word = idx / 32u;
    uint32_t bit = 31u - (idx % 32u);
    return (s->bitmap[word] & (1u << bit)) != 0u;
}

int main(void) {
    int64_t base = __VERIFIER_nondet_longlong();
    __ESBMC_assume(base >= 0 && base <= 1000000000LL);
    SeqNumSet s = { base, 0u, {0u} };

    uint16_t off1 = __VERIFIER_nondet_ushort();
    uint16_t off2 = __VERIFIER_nondet_ushort();
    int64_t sn1 = base + (int64_t)off1;
    int64_t sn2 = base + (int64_t)off2;

    bool ok1 = sns_insert(&s, sn1);
    if (off1 < 256u) {
        assert(ok1);
        assert(sns_contains(&s, sn1));
        assert(s.num_bits <= 256u);
        assert(((s.num_bits + 31u) / 32u) <= 8u);
        if (off2 < 256u && off2 != off1) {
            assert(!sns_contains(&s, sn2));
        }
    } else {
        assert(!ok1);
    }
    return 0;
}
