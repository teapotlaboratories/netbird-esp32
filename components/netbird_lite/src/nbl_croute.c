// SPDX-License-Identifier: Apache-2.0
// Routes served by other peers: validity and the choice of routing peer (see nbl_croute.h).
#include "nbl_croute.h"

#include <string.h>

#define MAX_SEL 32 /* groups handled per call; cap is clamped to this */

/* Network-order mask and address bytes, independent of the host's byte order. */
static uint32_t mask_of(uint8_t prefix)
{
    uint8_t m[4];
    for (unsigned i = 0; i < 4; i++) {
        unsigned bits = prefix > 8 * i ? prefix - 8 * i : 0;
        m[i] = bits >= 8 ? 0xff : (uint8_t)(0xff00u >> bits);
    }
    uint32_t r;
    memcpy(&r, m, 4);
    return r;
}

nbl_cr_check_t nbl_cr_check(uint32_t net, uint8_t prefix, uint32_t own_net, uint32_t own_mask)
{
    if (prefix == 0) {
        return NBL_CR_EXIT;
    }
    if (prefix < NBL_CR_MIN_PREFIX || prefix > 32) {
        return NBL_CR_TOO_WIDE;
    }
    uint8_t b[4];
    memcpy(b, &net, 4);
    if (b[0] == 127 || b[0] == 0 || (b[0] == 169 && b[1] == 254) || b[0] >= 224) {
        return NBL_CR_SPECIAL; /* loopback, "this network", link-local, multicast, 240/4 */
    }
    if (own_mask) {
        /* overlap: either network contains the other (the shorter mask decides) */
        uint32_t m = mask_of(prefix) & own_mask;
        if ((net & m) == (own_net & m)) {
            return NBL_CR_OVERLAY;
        }
    }
    return NBL_CR_OK;
}

uint32_t nbl_cr_hash_add(uint32_t x, const void *p, size_t len)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < len; i++) {
        x ^= b[i];
        x *= 16777619u;
    }
    return x;
}

uint32_t nbl_cr_hash(const char *s, size_t len)
{
    return nbl_cr_hash_add(NBL_CR_HASH_INIT, s, len);
}

/* <0: a is better than b, 0: equal, >0: worse. Ordering of the official client's tierCompare
 * without the latency step. */
static int tier(const nbl_cr_route_t *a, const nbl_cr_route_t *b, const nbl_cr_peer_t *peers)
{
    const nbl_cr_peer_t *pa = &peers[a->peer], *pb = &peers[b->peer];
    if (pa->up != pb->up) {
        return pa->up ? -1 : 1;
    }
    if (a->metric != b->metric) {
        return a->metric < b->metric ? -1 : 1;
    }
    if (pa->direct != pb->direct) {
        return pa->direct ? -1 : 1;
    }
    return 0;
}

static bool same_group(const nbl_cr_route_t *r, uint32_t group, uint32_t net, uint8_t prefix)
{
    return r->group == group && r->net == net && r->prefix == prefix;
}

int nbl_cr_select(const nbl_cr_route_t *routes, int n, const nbl_cr_peer_t *peers, int n_peers,
                  nbl_cr_sel_t *sel, int n_sel, int cap, int64_t now_ms)
{
    nbl_cr_sel_t out[MAX_SEL];
    int n_out = 0;
    if (cap > MAX_SEL) {
        cap = MAX_SEL;
    }
    for (int i = 0; i < n && n_out < cap; i++) {
        const nbl_cr_route_t *first = &routes[i];
        bool seen = false; /* the group was handled at an earlier route */
        for (int j = 0; j < i && !seen; j++) {
            seen = same_group(&routes[j], first->group, first->net, first->prefix);
        }
        if (seen) {
            continue;
        }
        /* the best candidate, and the current one if it is still a candidate */
        const nbl_cr_sel_t *prev = NULL;
        for (int k = 0; k < n_sel; k++) {
            if (sel[k].group == first->group && sel[k].net == first->net && sel[k].prefix == first->prefix) {
                prev = &sel[k];
                break;
            }
        }
        const nbl_cr_route_t *best = NULL, *cur = NULL;
        for (int j = i; j < n; j++) {
            const nbl_cr_route_t *r = &routes[j];
            if (!same_group(r, first->group, first->net, first->prefix) || r->peer < 0 || r->peer >= n_peers) {
                continue;
            }
            if (prev && r->peer == prev->peer && (!cur || r->metric < cur->metric)) {
                cur = r;
            }
            if (!best || tier(r, best, peers) < 0) {
                best = r;
            }
        }
        if (!best) {
            continue; /* no routing peer of this group is known */
        }
        const nbl_cr_route_t *pick = best;
        int pend = -1;
        int64_t pend_since = 0;
        if (cur && tier(best, cur, peers) >= 0) {
            pick = cur; /* a tie keeps the current peer */
        } else if (cur) {
            const nbl_cr_peer_t *pb = &peers[best->peer], *pc = &peers[cur->peer];
            bool only_direct = pb->up == pc->up && best->metric == cur->metric;
            if (only_direct) {
                if (prev->pend_peer == best->peer && now_ms - prev->pend_since >= NBL_CR_DIRECT_DELAY_MS) {
                    pick = best;
                } else {
                    pick = cur;
                    pend = best->peer;
                    pend_since = prev->pend_peer == best->peer ? prev->pend_since : now_ms;
                }
            }
        }
        out[n_out++] = (nbl_cr_sel_t){
            .net = first->net,
            .prefix = first->prefix,
            .group = first->group,
            .peer = pick->peer,
            .metric = pick->metric,
            .pend_peer = pend,
            .pend_since = pend_since,
        };
    }
    memcpy(sel, out, (size_t)n_out * sizeof(*sel));
    return n_out;
}

int nbl_cr_lookup(const nbl_cr_sel_t *sel, int n, uint32_t ip)
{
    int best = -1;
    for (int i = 0; i < n; i++) {
        if ((ip & mask_of(sel[i].prefix)) == sel[i].net && (best < 0 || sel[i].prefix > sel[best].prefix)) {
            best = i;
        }
    }
    return best;
}
