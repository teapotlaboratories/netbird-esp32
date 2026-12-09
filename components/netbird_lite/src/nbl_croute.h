// SPDX-License-Identifier: Apache-2.0
// Routes served by other peers (client side): which networks the device sends through which
// routing peer. Pure C, unit-tested on the host (tests/host/test_rules.c).
//
// Routes with the same network ID and network form a group (high availability: one route per
// routing peer). For each group one peer is chosen, in the official client's order
// (client/internal/routemanager/client/client.go): a connected peer before one that is not,
// then the lower metric, then a direct path before the relay. A tie keeps the current peer. A
// peer that is better only because it is direct takes over after NBL_CR_DIRECT_DELAY_MS.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NBL_CR_DIRECT_DELAY_MS 30000 /* NB_HA_RELAYED_SWITCH_DELAY of the official client */
#define NBL_CR_MIN_PREFIX 8          /* /7 and shorter are refused, as vars.MinRangeBits does */

typedef struct {
    uint32_t net;    /* network byte order, host bits cleared */
    uint8_t prefix;  /* 8..32 */
    uint32_t group;  /* hash of the network ID; routes of one group also share net/prefix */
    int64_t metric;  /* lower wins */
    int peer;        /* index into the caller's peer table, -1 = peer unknown (not in the map) */
} nbl_cr_route_t;

typedef struct {
    bool up;     /* WireGuard session established */
    bool direct; /* on a direct path (not the relay) */
} nbl_cr_peer_t;

/* One chosen route per group; kept by the caller between calls of nbl_cr_select(). */
typedef struct {
    uint32_t net;
    uint8_t prefix;
    uint32_t group;
    int peer;            /* chosen peer */
    int64_t metric;
    int pend_peer;       /* a peer that is better only by being direct, -1 = none */
    int64_t pend_since;  /* when pend_peer became better */
} nbl_cr_sel_t;

/** Why a route network is not used, or NBL_CR_OK. own_net/own_mask: the overlay network. */
typedef enum {
    NBL_CR_OK = 0,
    NBL_CR_EXIT,     /* 0.0.0.0/0: exit node, not used */
    NBL_CR_TOO_WIDE, /* /1 .. /7 */
    NBL_CR_SPECIAL,  /* loopback, link-local, multicast or reserved (240/4) */
    NBL_CR_OVERLAY,  /* overlaps the NetBird network */
} nbl_cr_check_t;
nbl_cr_check_t nbl_cr_check(uint32_t net, uint8_t prefix, uint32_t own_net, uint32_t own_mask);

/** FNV-1a over a string of len bytes: the group of a network ID. nbl_cr_hash_add() continues a
 *  hash over more bytes (start with NBL_CR_HASH_INIT). */
#define NBL_CR_HASH_INIT 2166136261u
uint32_t nbl_cr_hash_add(uint32_t x, const void *p, size_t len);
uint32_t nbl_cr_hash(const char *s, size_t len);

/** Chooses one peer per group. routes[n]: the usable routes; peers: indexed by route.peer.
 *  sel: the previous choice (n_sel entries) on entry, the new one on return (at most cap
 *  entries, in the order of the groups' first routes). Groups without a known peer are left out.
 *  Returns the number of entries in sel. now_ms: a monotonic clock. */
int nbl_cr_select(const nbl_cr_route_t *routes, int n, const nbl_cr_peer_t *peers, int n_peers,
                  nbl_cr_sel_t *sel, int n_sel, int cap, int64_t now_ms);

/** Index of the entry of sel[n] with the longest prefix containing ip (network order), or -1. */
int nbl_cr_lookup(const nbl_cr_sel_t *sel, int n, uint32_t ip);

#ifdef __cplusplus
}
#endif
