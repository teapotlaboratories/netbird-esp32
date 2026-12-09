// Peer table slots: see nbl_slots.h.
#include "nbl_slots.h"

static int tier(const nbl_slot_t *s)
{
    if (!s->used) {
        return 0;
    }
    if (s->up || s->keep) {
        return -1;
    }
    if (s->idle) {
        return 1;
    }
    return s->heard ? 3 : 2;
}

int nbl_slot_pick(const nbl_slot_t *s, int n)
{
    int best = -1, bt = 0;
    for (int i = 0; i < n; i++) {
        int t = tier(&s[i]);
        if (t < 0) {
            continue;
        }
        if (t == 0) {
            return i;
        }
        if (best < 0 || t < bt || (t == bt && s[i].active_ms < s[best].active_ms)) {
            best = i;
            bt = t;
        }
    }
    return best;
}

void nbl_slot_order(const uint8_t *prio, int n, int *out)
{
    int o = 0;
    for (int p = 0; p < NBL_SLOT_PRIOS; p++) {
        for (int i = 0; i < n; i++) {
            if (prio[i] == p || (p == NBL_SLOT_PRIOS - 1 && prio[i] >= NBL_SLOT_PRIOS)) {
                out[o++] = i;
            }
        }
    }
}
