// SPDX-License-Identifier: Apache-2.0
// Minimal ICE agent (RFC 8445) for direct WireGuard paths to NetBird peers, compatible with the
// pion/ice agent of the official client. One agent per peer; candidates are IPv4 UDP only; the
// local side offers its host and server-reflexive candidates on the shared WireGuard port.
//
// Pure logic without I/O or locking: every function runs in one context (the lwIP thread on the
// device, see nbl_wg.c), time comes in as now_ms, packets leave through the send callback.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nbl_stun.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NBL_ICE_MAX_CANDS 8

typedef struct {
    /* send a UDP datagram from the shared port (ip network order, port host order) */
    void (*send)(void *ctx, uint32_t ip, uint16_t port, const uint8_t *buf, size_t len);
    /* switch WireGuard slot to a direct endpoint, or back to the relay when ip == 0 */
    void (*path)(void *ctx, int slot, uint32_t ip, uint16_t port);
    void (*rand)(void *ctx, void *buf, size_t len);
    void *ctx;
} nbl_ice_io_t;

/* Allocates the agent table for peer indexes 0..max-1. */
int nbl_ice_init(int max, const nbl_ice_io_t *io);
void nbl_ice_deinit(void);

/* Starts or updates the agent of peer idx with both sides' credentials. A change of either
 * side's ufrag restarts the checks (a new remote session); the same credentials keep the state.
 * controlling: we nominate (NetBird: our public key sorts above the peer's). */
int nbl_ice_start(int idx, int slot, bool controlling, const char *lufrag, const char *lpwd, const char *rufrag,
                  const char *rpwd, int64_t now_ms);
/* Adds a remote candidate (ignored if the agent is not started or the table is full). */
void nbl_ice_add_cand(int idx, const nbl_cand_t *c, int64_t now_ms);
/* Stops the agent; a direct path falls back to the relay. */
void nbl_ice_stop(int idx);
/* The WireGuard slot of peer idx changed (peer re-added): keeps the agent, drops the direct path. */
void nbl_ice_set_slot(int idx, int slot);

/* Incoming STUN message on the shared port. */
void nbl_ice_input(const uint8_t *buf, size_t len, uint32_t ip, uint16_t port, int64_t now_ms);
/* Any other packet (WireGuard) from ip:port: keeps a direct path alive. */
void nbl_ice_seen(uint32_t ip, uint16_t port, int64_t now_ms);
/* Timers: checks, nomination, keepalives, liveness. Call every 50..200 ms. */
void nbl_ice_tick(int64_t now_ms);

typedef struct {
    bool started;
    bool direct;      /* WireGuard uses the direct path */
    uint32_t ip;      /* direct endpoint */
    uint16_t port;
    uint8_t type;     /* nbl_cand_type_t of the remote candidate */
    bool failed;      /* a direct path was lost, or every check failed: the caller may restart */
    uint32_t rtt_ms;  /* last check round trip on the direct path */
    int n_cands;
    /* IDs of our candidates in this session, for the "cid" extension of the candidates we send */
    char cid_host[NBL_CAND_ID_MAX + 1], cid_srflx[NBL_CAND_ID_MAX + 1];
} nbl_ice_state_t;
void nbl_ice_get(int idx, nbl_ice_state_t *st);

/* Server-reflexive discovery: a plain Binding request to a STUN server, retransmitted. */
void nbl_ice_stun_query(uint32_t ip, uint16_t port, int64_t now_ms);
/* Our address as the STUN server saw it; false if unknown. age_ms: time since the answer. */
bool nbl_ice_srflx(uint32_t *ip, uint16_t *port, int64_t now_ms, int64_t *age_ms);

/* Timing (ms) */
#define NBL_ICE_CHECK_MS 200     /* pace of connectivity checks per candidate */
#define NBL_ICE_CHECK_TRIES 25   /* then the candidate fails (5 s) */
#define NBL_ICE_NOMINATE_WAIT 300 /* after the first success, for better pairs to answer */
#define NBL_ICE_KEEPALIVE_MS 4000 /* like NetBird's pion setting */
#define NBL_ICE_DEAD_MS 15000    /* no packet on the direct path: back to the relay */

#ifdef __cplusplus
}
#endif
