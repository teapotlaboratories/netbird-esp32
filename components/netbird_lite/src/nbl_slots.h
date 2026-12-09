// Peer table slots when the network map has more peers than CONFIG_NBL_MAX_PEERS: which waiting
// peers get a free slot first, and which peer gives up its slot to a waiting one that asks for a
// connection. Platform-independent (host tests).
#pragma once

#include <stdbool.h>
#include <stdint.h>

/* One entry of the peer table, as far as the choice of a slot to free goes */
typedef struct {
    bool used;
    bool up;           /* WireGuard session established: never freed */
    bool keep;         /* routing peer of a route, or swapped in a moment ago: never freed */
    bool idle;         /* lazy connection without a session (GO_IDLE or never woken) */
    bool heard;        /* the peer has offered or answered since it got the slot */
    int64_t active_ms; /* last data, offer or answer (any monotonic clock; smaller = older) */
} nbl_slot_t;

/* Waiting peers in the order they get free slots */
enum {
    NBL_SLOT_PRIO_ROUTING = 0, /* routing peer of a route this device uses */
    NBL_SLOT_PRIO_PERMANENT,   /* not lazy: connects right away */
    NBL_SLOT_PRIO_LAZY,
    NBL_SLOT_PRIOS
};

/** Slot for a peer that asks for a connection: a free one, else the least useful entry that may
 *  be freed (idle lazy peers first, then peers that never answered, then peers without a
 *  session), the longest inactive within each group. -1: every entry is up or kept. */
int nbl_slot_pick(const nbl_slot_t *s, int n);

/** Indices 0..n-1 ordered by prio[i] (NBL_SLOT_PRIO_*, lower first), the given order kept within
 *  one priority. out holds n entries. */
void nbl_slot_order(const uint8_t *prio, int n, int *out);
