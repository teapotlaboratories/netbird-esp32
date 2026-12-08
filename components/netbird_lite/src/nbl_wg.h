// SPDX-License-Identifier: Apache-2.0
// WireGuard as an lwIP network interface (wireguard-lwip), using the NetBird relay instead of UDP
// as transport.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Called from lwIP context with the peer tag (table index + 1) whenever WireGuard sends a packet.
 *  Must not block. */
typedef int (*nbl_wg_tx_fn)(int tag, const uint8_t *pkt, size_t len);

esp_err_t nbl_wg_init(const uint8_t priv[32], nbl_wg_tx_fn tx);
/** ip4 in network byte order, prefix 1..32, mtu 576..1420. May be called again when the address
 *  changes. ESP_OK only once the interface is fully configured (added, up, link up, address, MTU);
 *  otherwise nothing routes through it yet and the caller should retry. */
esp_err_t nbl_wg_set_ip(uint32_t ip4, uint8_t prefix, int mtu);
/** Returns the WireGuard slot or -1. tag = table index + 1 of the peer (1..65535). A key that is
 *  still registered is replaced (new session), so remove + add with a new address also works if
 *  the removal failed. */
int nbl_wg_add_peer(const char *pub_b64, uint32_t allowed_ip4, uint8_t prefix, int tag);
/** ESP_OK = the slot is free now. */
esp_err_t nbl_wg_remove_peer(int slot);
/** Starts handshakes with the peer. ESP_OK = requested; otherwise retry later. */
esp_err_t nbl_wg_connect(int slot);
bool nbl_wg_peer_up(int slot);
/** true once after a packet for this slot's peer was dropped for lack of a session (the flag is
 *  cleared by the call). Lets the caller reconnect a peer that went idle. Thread-safe. */
bool nbl_wg_take_wanted(int slot);
/** Thread-safe and non-blocking: copies the packet and queues it for the TCP/IP thread. Packets
 *  longer than MTU + 48 bytes, or beyond 16 KB queued, are dropped and counted as rx_bad. */
void nbl_wg_rx(int tag, const uint8_t *pkt, size_t len);

/* ---- Direct connections (CONFIG_NBL_DIRECT): ICE agents in the TCP/IP thread ---- */
#include "nbl_ice.h"

/* true if the shared UDP port is open (after nbl_wg_set_ip) */
bool nbl_wg_direct_enabled(void);
int nbl_wg_ice_start(int idx, int slot, bool controlling, const char *lufrag, const char *lpwd, const char *rufrag,
                     const char *rpwd);
void nbl_wg_ice_cand(int idx, const nbl_cand_t *c);
void nbl_wg_ice_stop(int idx);
void nbl_wg_ice_set_slot(int idx, int slot);
void nbl_wg_ice_get(int idx, nbl_ice_state_t *st);
void nbl_wg_stun_query(uint32_t ip, uint16_t port);
bool nbl_wg_srflx(uint32_t *ip, uint16_t *port, int64_t *age_ms);
/* address of the uplink interface and the shared port (our host candidate) */
bool nbl_wg_local_addr(uint32_t *ip, uint16_t *port);

#include "nbl_acl.h"

/** Replaces the rule set atomically (the rules are copied). Replies to connections opened by this
 *  device always pass; n == 0 -> nothing else passes. On error the previous rules stay in force
 *  and the caller should retry. */
esp_err_t nbl_acl_set(const nbl_acl_rule_t *rules, size_t n);
/** Turns filtering on or off (off = allow everything addressed to us or to a routed network).
 *  Thread-safe. */
void nbl_acl_enforce(bool on);

/** Routing peer: the networks forwarded for other peers and the rules for that traffic (both
 *  copied, replaced atomically). masquerade turns NAPT on for traffic arriving through the tunnel,
 *  so that it leaves with the device's own address. nn == 0 turns forwarding off. Needs lwIP
 *  forwarding (CONFIG_LWIP_IP_FORWARD) and, for masquerade, CONFIG_LWIP_IPV4_NAPT; without them
 *  only nn == 0 is accepted. Call after nbl_wg_set_ip(). On error the previous state stays. */
esp_err_t nbl_route_set(const nbl_acl_net_t *nets, size_t nn, const nbl_acl_rule_t *rules, size_t n,
                        bool masquerade);

typedef struct {
    uint32_t acl_drop, acl_pass; /* inbound packets dropped/passed by the firewall */
    uint32_t fwd_pass;           /* of acl_pass: packets for a routed network (routing peer) */
    uint32_t rx_bad;             /* relay packets dropped before WireGuard (size, queue, memory) */
} nbl_wg_stats_t;
/** Thread-safe. */
void nbl_wg_stats(nbl_wg_stats_t *s);

#ifdef __cplusplus
}
#endif
