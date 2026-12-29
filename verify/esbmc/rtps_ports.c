#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

// Faithful C model of RTPS 2.5 §9.6.2 UDP port-numbering calculators (all 4 endpoints)
static bool rtps_port(
    uint16_t pb, uint16_t dg, uint16_t pg, uint16_t d_off,
    int32_t domain_id, uint16_t participant_id, uint16_t *out_port
) {
    if (domain_id < 0) return false;
    uint64_t sum = (uint64_t)pb
        + (uint64_t)dg * (uint64_t)(uint32_t)domain_id
        + (uint64_t)d_off
        + (uint64_t)pg * (uint64_t)participant_id;
    if (sum > 65535ULL) return false;
    *out_port = (uint16_t)sum;
    return true;
}

int main(void) {
    int32_t dom = __VERIFIER_nondet_int();
    uint16_t part = __VERIFIER_nondet_ushort();
    uint16_t pm_disc = 0, pu_disc = 0, pm_user = 0, pu_user = 0;

    if (rtps_port(7400u, 250u, 0u, 0u, dom, 0u, &pm_disc)) {
        assert(dom >= 0 && dom <= 232);
        assert(pm_disc >= 7400u);
    }
    if (rtps_port(7400u, 250u, 2u, 10u, dom, part, &pu_disc)) {
        assert(dom >= 0 && pu_disc >= 7410u);
    }
    if (rtps_port(7400u, 250u, 0u, 1u, dom, 0u, &pm_user)) {
        assert(dom >= 0 && pm_user >= 7401u);
    }
    if (rtps_port(7400u, 250u, 2u, 11u, dom, part, &pu_user)) {
        assert(dom >= 0 && pu_user >= 7411u);
    }
    return 0;
}
