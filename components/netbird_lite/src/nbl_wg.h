// SPDX-License-Identifier: Apache-2.0
// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
// WireGuard as an lwIP network interface (wireguard-lwip), using the NetBird relay instead of UDP
// as transport.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "nbl_meta.h"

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
/** Milliseconds since the last data packet (keepalives too) from the peer, or -1 without a session
 *  or before the first one. A session alone stays valid for minutes after the peer went away, and
 *  an idle peer may send nothing: WireGuard skips its own keepalive while ours arrive. */
int32_t nbl_wg_peer_quiet_ms(int slot);
/** Lazy connections: milliseconds since the last data packet from the slot's peer (keepalives and
 *  replies to nbl_wg_probe() not counted), or since the slot was added or marked active. */
int32_t nbl_wg_peer_inactive_ms(int slot);
/** Counts as activity now (the connection was just woken). */
void nbl_wg_peer_mark_active(int slot);
/** Sends an ICMP echo through the tunnel to the peer's overlay address: its WireGuard answers within
 *  10 s (passive keepalive) even if its firewall drops the echo. Without a session it is dropped and
 *  flags the slot as wanted (nbl_wg_take_wanted()). Thread-safe, does not block. */
void nbl_wg_probe(int slot);
/** true once after a packet for this slot's peer was dropped for lack of a session (the flag is
 *  cleared by the call). Lets the caller reconnect a peer that went idle. Thread-safe. */
bool nbl_wg_take_wanted(int slot);
/** A NetBird address this device sent to while no WireGuard peer had it (a peer of the network
 *  map that waits for a table slot), and clears it; 0 = none since the last call. */
uint32_t nbl_wg_take_missed(void);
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
/** Domain routes served (CONFIG_NBL_ROUTING): the addresses ip[0..n) of a DNS answer join the
 *  address sets sets[0..ns), so traffic to them may be forwarded. Blocks until done. */
esp_err_t nbl_wg_fwd_add(const uint32_t *sets, int ns, const uint32_t *ip, int n);
/** The DNS forwarder's UDP port on our address, open to every peer (0: closed). */
esp_err_t nbl_wg_fwd_port(uint16_t port);
/** Addresses in the address sets. */
int nbl_wg_fwd_count(void);
esp_err_t nbl_route_set(const nbl_acl_net_t *nets, size_t nn, const nbl_acl_rule_t *rules, size_t n,
                        bool masquerade);

/* ---- Routes served by other peers (CONFIG_NBL_CLIENT_ROUTES) ---- */
typedef struct {
    uint32_t net, mask; /* network byte order, host bits cleared, mask != 0 */
    int slot;           /* WireGuard slot of the chosen routing peer */
} nbl_wg_croute_t;
/** Replaces the networks sent through routing peers (copied; at most
 *  CONFIG_NBL_MAX_CLIENT_ROUTES). Traffic from the device itself to these networks goes into the
 *  tunnel, to that peer; replies from them are accepted from that peer only. n == 0 turns this
 *  off. Without CONFIG_NBL_CLIENT_ROUTES only n == 0 is accepted. */
esp_err_t nbl_wg_set_croutes(const nbl_wg_croute_t *r, size_t n);

/* Domain routes (CONFIG_NBL_DOMAIN_ROUTES): each route (group) has one routing peer at a time; the
 * addresses its domains resolved to are sent through that peer, like a /32 network route. */
#define NBL_WG_DGROUPS 8
typedef struct {
    uint32_t group; /* nbl_nm_droute_t.group */
    int slot;       /* WireGuard slot of its routing peer */
} nbl_wg_dgroup_t;
/** Replaces the domain routes and their routing peers; addresses of routes no longer listed are
 *  dropped. */
esp_err_t nbl_wg_set_dgroups(const nbl_wg_dgroup_t *g, size_t n);
/** Adds the addresses ip[0..n) of a DNS answer for the name with hash name, routed by group.
 *  Without keep the name's earlier addresses that are not in the answer are dropped. When the
 *  table is full the least recently resolved address makes room. false if the group has no
 *  routing peer (nothing added). Thread-safe; blocks until the lwIP thread has added them. */
bool nbl_wg_droute_add(uint32_t group, uint32_t name, const uint32_t *ip, int n, bool keep);
/** The overlay address of the group's routing peer, where its DNS forwarder listens. */
bool nbl_wg_droute_peer(uint32_t group, uint32_t *peer_ip);
/** Addresses in the table. */
int nbl_wg_droute_count(void);
/** lwIP name of the uplink interface ("st1") for SO_BINDTODEVICE, so that connections to the
 *  servers never follow these routes. false without CONFIG_NBL_CLIENT_ROUTES or an uplink. */
bool nbl_wg_uplink_name(char *out, size_t cap);

/** IPv4 addresses of the network interfaces with a MAC address (not the WireGuard one), sorted.
 *  Blocks until the TCP/IP thread has run it. */
void nbl_wg_netif_addrs(nbl_meta_addrs_t *out);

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
