// SPDX-License-Identifier: Apache-2.0
// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
// Inbound firewall: rule matching, tracking of connections opened by the device, a fragment
// verdict cache and the filter for packets forwarded by a routing peer. No dependencies, so it can be unit-tested on the host. Not thread-safe: the
// caller serialises all calls on one nbl_acl_state_t (netbird-lite: the lwIP TCP/IP thread).
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#endif
#ifndef CONFIG_NBL_CT_ENTRIES
#define CONFIG_NBL_CT_ENTRIES 16 /* host builds, or CONFIG_NBL_ACL_ENFORCE disabled */
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define NBL_ACL_ACCEPT 0
#define NBL_ACL_DROP 1

typedef struct {
    uint32_t src;   /* IPv4, network byte order; mask 0 = any source */
    uint32_t mask;
    uint32_t dst;   /* IPv4 destination, network byte order; dmask 0 = any destination. Only
                       route rules (forwarded traffic) set it. */
    uint32_t dmask;
    uint8_t proto;  /* 0 = any, otherwise IP protocol number (6 TCP, 17 UDP, 1 ICMP) */
    uint16_t p0;    /* destination port range p0..p1, 0/0 = any (TCP/UDP only) */
    uint16_t p1;
    uint8_t action; /* NBL_ACL_ACCEPT (0, the zero-initialised default) or NBL_ACL_DROP;
                       any other value counts as DROP */
    uint32_t dset;  /* route rules only: 0, or the destination must be in this address set
                       (a domain route: the addresses its DNS forwarder resolved) */
} nbl_acl_rule_t;

/** true = the packet may pass: no DROP rule matches and at least one ACCEPT rule matches.
 *  rules == NULL or n == 0 -> nothing passes. A rule with an address set (dset) never matches
 *  here: see nbl_acl_check_ex(). */
bool nbl_acl_match(const nbl_acl_rule_t *rules, size_t n, uint32_t src, uint32_t dst, uint8_t proto,
                   bool has_port, uint16_t dport);

/** A network this device routes for other peers (routing peer / exit node). */
typedef struct {
    uint32_t net;  /* network byte order, host bits zero */
    uint32_t mask; /* 0 = every address (exit node) */
    uint32_t dset; /* not 0: a domain route, the addresses of this set instead of net/mask */
} nbl_acl_net_t;

/** An address in an address set (domain routes of a routing peer). */
typedef struct {
    uint32_t ip;  /* network byte order */
    uint32_t set;
} nbl_acl_dip_t;

/** What nbl_acl_check_ex() lets in. */
typedef struct {
    const nbl_acl_rule_t *rules;       /* rules for packets to our own address */
    size_t n;
    const nbl_acl_rule_t *route_rules; /* rules for forwarded packets (dst/dmask set) */
    size_t rn;
    const nbl_acl_net_t *nets;         /* networks we route; nn == 0: nothing is forwarded */
    size_t nn;
    const nbl_acl_dip_t *dips;         /* the address sets of domain routes */
    size_t dn;
    uint16_t open_udp;                 /* not 0: UDP to this port of our address always passes
                                          (the DNS forwarder of domain routes) */
} nbl_acl_policy_t;

/** Packet bytes read by nbl_acl_track()/nbl_acl_check(): IPv4 header with options plus a
 *  minimal TCP header. Pass min(packet length, NBL_ACL_HDR_MAX) bytes. */
#define NBL_ACL_HDR_MAX (60 + 20)

#define NBL_ACL_FRAG_ENTRIES 8

typedef struct {
    uint32_t ip;    /* remote address, network byte order */
    uint32_t seen;  /* last packet in either direction (seconds) */
    uint16_t rport; /* remote port; ICMP: echo identifier */
    uint16_t lport; /* local port; ICMP: echo identifier */
    uint8_t proto;  /* 0 = free entry */
    uint8_t flags;  /* TCP: FIN/RST seen */
} nbl_ct_entry_t;

typedef struct {
    uint32_t src;
    uint32_t since; /* when the first fragment passed (seconds); not refreshed */
    uint16_t id;    /* IPv4 identification */
    uint8_t proto;
    uint8_t used;
} nbl_frag_entry_t;

typedef struct {
    uint32_t local_ip; /* our NetBird address, network byte order; 0 = nothing passes */
    uint32_t local_mask; /* netmask of the NetBird network: never forwarded into. Set by the
                            caller after nbl_acl_init(); 0 = unknown */
    nbl_ct_entry_t ct[CONFIG_NBL_CT_ENTRIES];
    nbl_frag_entry_t frag[NBL_ACL_FRAG_ENTRIES];
} nbl_acl_state_t;

/** Forgets all tracked connections and fragments and sets our address. */
void nbl_acl_init(nbl_acl_state_t *st, uint32_t local_ip);

/** Outbound IPv4 packet (pkt: its first len bytes, see NBL_ACL_HDR_MAX). TCP/UDP from our
 *  address and ICMP echo requests are tracked so that their replies pass nbl_acl_check(); the
 *  least recently used entry is replaced when the table is full. now: monotonic clock in
 *  seconds. Idle timeouts: TCP 2 h (10 s after RST or FIN in both directions), UDP 120 s,
 *  ICMP 30 s. */
void nbl_acl_track(nbl_acl_state_t *st, const uint8_t *pkt, size_t len, uint32_t now);

/** Inbound IPv4 packet: true = pass. In this order: the destination must be our address, a
 *  reply to a tracked connection passes, then any matching DROP rule drops and any matching
 *  ACCEPT rule passes, everything else is dropped. A trailing fragment passes only within 30 s
 *  of a passed first fragment of the same datagram (source, identification, protocol). */
bool nbl_acl_check(nbl_acl_state_t *st, const nbl_acl_rule_t *rules, size_t n,
                   const uint8_t *pkt, size_t len, uint32_t now);

/** Like nbl_acl_check(), and also decides on packets the device would forward (routing peer).
 *  A packet for another address passes only if all of these hold: the destination is a unicast
 *  address outside the NetBird network (local_mask), it lies in one of pol->nets, no matching
 *  route DROP rule and a matching route ACCEPT rule (source, destination, protocol, port).
 *  Connection tracking applies to our own address only. */
bool nbl_acl_check_ex(nbl_acl_state_t *st, const nbl_acl_policy_t *pol, const uint8_t *pkt,
                      size_t len, uint32_t now);

/** Destination test of nbl_acl_check_ex() alone, for when filtering is turned off: true if dst is
 *  our address, or a destination nbl_acl_check_ex() may forward to. */
bool nbl_acl_dst_ok(const nbl_acl_state_t *st, const nbl_acl_policy_t *pol, uint32_t dst);

#ifdef __cplusplus
}
#endif
