// SPDX-License-Identifier: Apache-2.0
// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
// Decoding of a decrypted management SyncResponse into what netbird-lite uses: signal and relay
// configuration, our address, the remote peers, the inbound firewall rules and, for a routing
// peer, the IPv4 routes it serves and their firewall rules. Pure C on top of
// nanopb, so it is unit-tested and fuzzed on the host (tests/host/test_rules.c, fuzz_wire.c).
//
// DNS: the A records of DNSConfig.CustomZones (the peer zone and zones created in the dashboard)
// are packed into a caller-supplied buffer for nbl_dns.h; nameserver groups with IPv4 UDP servers
// are kept in ns[].
//
// Robustness: every string, byte string and repeated field the server controls is read through a
// callback. A value that is longer than expected only affects its own entry and never makes nanopb
// reject the whole network map.
//
// Firewall rules fail closed: a rule that cannot be converted exactly (unknown protocol, port or
// source that does not parse or is out of range) is skipped and never widened to "any". Skipping
// an ACCEPT rule only removes access. A DROP rule cannot be skipped that way, so if one is
// unreadable or does not fit, no ACCEPT rule is kept at all (nothing passes inbound).
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nbl_acl.h"
#include "nbl_dns.h"
#include "pb_decode.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Bounded string for a nanopb FT_CALLBACK string field (pb_callback_t.arg). */
typedef struct {
    char *buf;
    size_t cap;
    bool seen; /* the field was present */
    bool bad;  /* longer than cap - 1 characters or containing a NUL: buf is "" */
} nbl_pb_str_t;

/** nanopb decode callback for nbl_pb_str_t: copies a string that fits, skips any other. Fails
 *  only on a broken stream, never because of the content. */
bool nbl_pb_decode_str(pb_istream_t *s, const pb_field_t *f, void **arg);

#define NBL_NM_URI_CAP 128           /* signal URI, including the NUL */
#define NBL_NM_RELAY_URL_CAP 160     /* relay URL, as nbl_relay stores it */
#define NBL_NM_RELAY_LIST 4          /* rels:// URLs kept as home relay candidates */
#define NBL_NM_TOKEN_PAYLOAD_CAP 32  /* relay token payload (a Unix timestamp) */
#define NBL_NM_TOKEN_SIG_CAP 96      /* relay token signature (base64 HMAC-SHA256: 44) */
#define NBL_NM_KEY_CAP 45            /* base64 WireGuard key (44) */
#define NBL_NM_ADDR_CAP 20           /* "a.b.c.d/nn" */
#define NBL_NM_MAX_SOURCES 4         /* IPv4 source prefixes per firewall rule (the server sends 1) */
#define NBL_NM_MAX_ROUTES 8          /* IPv4 routes served by this device */
#define NBL_NM_MAX_CROUTES 16        /* routes of other peers kept (one per routing peer and network) */
#define NBL_NM_MAX_DROUTES 8         /* domain routes of other peers kept */
#define NBL_NM_MAX_SDROUTES 4        /* domain routes served by this device */
#define NBL_NM_DROUTE_DOMAINS 8      /* domains per domain route */
#define NBL_NM_DROUTE_POOL 768       /* bytes for the domains of all domain routes */
#define NBL_NM_DNS_ZONES 4           /* zones whose domain is kept as a search domain */
#define NBL_NM_DNS_NAME_CAP NBL_DNS_NAME_CAP

typedef struct {
    uint32_t net;    /* network byte order, host bits cleared */
    uint8_t prefix;  /* 0 = default route (exit node) */
    bool masquerade; /* NAT the forwarded traffic to the device's own address */
} nbl_nm_route_t;

typedef struct {
    char key[NBL_NM_KEY_CAP];
    uint32_t ip4; /* overlay address (network byte order): the first IPv4 /32 in allowedIps */
    uint8_t lazy_state; /* RemotePeerConfig.lazyState: 0 the account's setting, 1 lazy, 2 never */
    bool lazy_ok;       /* its version supports lazy connections (0.45.0 or newer) */
} nbl_nm_peer_t;

/* A route served by another peer, IPv4 network routes only (not checked further here: see
 * nbl_cr_check()). */
typedef struct {
    uint32_t net;    /* network byte order, host bits cleared */
    uint8_t prefix;
    uint32_t group;  /* nbl_cr_hash() of the NetID */
    int64_t metric;
    char peer[NBL_NM_KEY_CAP]; /* the routing peer's key */
} nbl_nm_croute_t;

/* A domain route served by another peer: its domains are NUL-terminated names in the map's
 * droute_pool, lower case, without a final dot; "*.example.com" stands for the subdomains. */
typedef struct {
    uint16_t off;    /* first domain in droute_pool */
    uint8_t n_dom;
    bool keep;       /* keepRoute: addresses stay when the domain no longer resolves to them */
    bool masquerade; /* served routes: NAT the forwarded traffic */
    uint32_t group;  /* other peers' routes: nbl_cr_hash() of the NetID and the domains, as the
                        official client groups them. Served routes: the address set of the
                        domains (nbl_nm_dom_set()), which their route firewall rules name */
    int64_t metric;
    char peer[NBL_NM_KEY_CAP];
} nbl_nm_droute_t;

typedef struct {
    /* Set by the caller, kept by nbl_netmap_decode(): */
    nbl_nm_peer_t *peers;   /* room for max_peers entries */
    int max_peers;
    nbl_acl_rule_t *rules;  /* room for max_rules entries */
    int max_rules;
    nbl_acl_rule_t *route_rules; /* room for max_route_rules entries; NULL: route rules ignored */
    int max_route_rules;
    const char *own_key;    /* our public key (base64): skipped in the peer list. May be NULL. */
    uint8_t *dns;           /* room for dns_cap bytes of records (nbl_dns.h format); NULL: no DNS */
    size_t dns_cap;

    /* Results. NetbirdConfig: */
    bool has_signal;        /* signal_uri is set */
    char signal_uri[NBL_NM_URI_CAP];
    int32_t signal_protocol; /* HostConfig.Protocol: 0 UDP (unset), 1 TCP, 2 HTTP, 3 HTTPS, 4 DTLS */
    bool has_relay;         /* relay_url and the token are set */
    char relay_url[NBL_NM_RELAY_URL_CAP]; /* the first rels:// URL, otherwise the first URL */
    char relay_payload[NBL_NM_TOKEN_PAYLOAD_CAP];
    char relay_sig[NBL_NM_TOKEN_SIG_CAP];
    char relay_list[NBL_NM_RELAY_LIST][NBL_NM_RELAY_URL_CAP]; /* the rels:// URLs, in order */
    int n_relay_list;
    int relay_urls;         /* relay URLs in the message */
    int relay_urls_too_long;
    bool config_too_long;   /* the signal URI or a relay token part did not fit and was ignored */
    bool has_config;        /* a NetbirdConfig was present (STUN servers below are its whole list) */
    char stun_uri[NBL_NM_URI_CAP]; /* first UDP "stun:" URI, "" if none */
    bool has_session;       /* sessionExpiresAt present (v0.85.0): the SSO login's deadline */
    int64_t session_s;      /* its seconds (0 with session_ns 0: no deadline) */
    int32_t session_ns;

    /* NetworkMap: */
    bool has_map;
    uint64_t serial;
    bool has_peer_config;
    char address[NBL_NM_ADDR_CAP]; /* "" if absent or too long */
    int32_t mtu;
    int n_peers;            /* entries in peers[] */
    int peers_total;        /* remote peers in the map, without our own key */
    int peers_unusable;     /* of those: unreadable, or without a 44-character key or IPv4 /32 */
    int n_rules;            /* entries in rules[] */
    int fw_total;           /* firewall rules in the map */
    int fw_skipped;         /* not applicable: outbound, or IPv6 sources only */
    int fw_malformed;       /* could not be converted exactly: skipped */
    int fw_truncated;       /* entries that did not fit into rules[] */
    bool deny_lost;         /* a DROP rule was unreadable or did not fit: n_rules is 0 */

    /* Routes this device serves (Route.Peer == own_key), IPv4 only: */
    nbl_nm_route_t routes[NBL_NM_MAX_ROUTES];
    int n_routes;           /* entries in routes[] */
    int routes_total;       /* routes in the map, also those served by other peers */
    int routes_mine;        /* of those, served by this device */
    int routes_unsupported; /* of routes_mine: IPv6 or unparsable: not served */
    int routes_truncated;   /* of routes_mine: over NBL_NM_MAX_ROUTES or NBL_NM_MAX_SDROUTES */
    /* Domain routes this device serves (DNS forwarder; domains in droute_pool): */
    nbl_nm_droute_t sdroutes[NBL_NM_MAX_SDROUTES];
    int n_sdroutes;
    /* Routes served by other peers (routes_total - routes_mine), IPv4 network routes: */
    nbl_nm_croute_t croutes[NBL_NM_MAX_CROUTES];
    int n_croutes;
    int croutes_unsupported; /* IPv6 or unparsable: not used */
    int croutes_truncated;   /* over NBL_NM_MAX_CROUTES: not used */
    /* Domain routes served by other peers: */
    nbl_nm_droute_t droutes[NBL_NM_MAX_DROUTES];
    int n_droutes;
    int droutes_truncated;   /* over NBL_NM_MAX_DROUTES or the pool, or a domain dropped: not used */
    char droute_pool[NBL_NM_DROUTE_POOL];
    size_t droute_pool_len;
    bool droute_via_peer;    /* PeerConfig.RoutingPeerDnsResolutionEnabled */
    bool lazy_enabled;       /* PeerConfig.LazyConnectionEnabled: the account's lazy setting */
    /* Route firewall rules (forwarded traffic), with the same fail-closed rules as above: */
    int n_route_rules;      /* entries in route_rules[] */
    int rfw_total;
    int rfw_skipped;        /* not applicable: IPv6 destination or sources only, a domain rule
                               without domains */
    int rfw_malformed;
    int rfw_truncated;
    bool route_deny_lost;   /* a route DROP rule was unreadable or did not fit: n_route_rules is 0 */

    /* DNSConfig: */
    bool has_dns;           /* the map carried a DNSConfig */
    bool dns_enabled;       /* ServiceEnable: DNS is managed for this peer (otherwise no records) */
    uint16_t dns_fwd_port;  /* routing peers' DNS forwarder (domain routes): ForwarderPort, or 5353 */
    char dns_search[NBL_NM_DNS_ZONES][NBL_NM_DNS_NAME_CAP]; /* domains of zones with search on */
    int n_dns_search;
    int dns_zones;          /* zones in the map */
    size_t dns_len;         /* bytes used in dns[] */
    int dns_records;        /* A records in dns[] */
    int dns_other;          /* records of other types (AAAA, CNAME): skipped */
    int dns_bad;            /* unreadable name or address: skipped */
    int dns_truncated;      /* A records that did not fit into dns[] */
    nbl_dns_ns_t ns[NBL_DNS_NS_GROUPS]; /* nameserver groups with at least one usable server */
    int n_ns;
    int ns_total;           /* groups in the map */
    int ns_unusable;        /* no IPv4 UDP server, or neither primary nor domains */
    int ns_truncated;       /* groups, servers or domains over the NBL_DNS_NS_* limits */

    const char *error;      /* nanopb error message if nbl_netmap_decode() failed */
} nbl_netmap_t;

/** Decodes a SyncResponse. Set peers/max_peers, rules/max_rules and own_key first; all other
 *  fields are reset. Returns 0, or -1 if the message is not valid protobuf (then nothing of it
 *  may be used). */
/** The address set of a domain route: the same for any order of the same normalised domains
 *  (accumulate nbl_nm_dom_set_add() from 0 over the domains, then nbl_nm_dom_set_end()). */
uint32_t nbl_nm_dom_set_add(uint32_t acc, const char *domain, size_t len);
uint32_t nbl_nm_dom_set_end(uint32_t acc);

/** Whether a peer of this NetBird version takes part in lazy connections, as the official
 *  client's lazyconn.IsSupported(): 0.45.0 or newer, or a development build. */
bool nbl_nm_lazy_supported(const char *version);

int nbl_netmap_decode(const uint8_t *buf, size_t len, nbl_netmap_t *nm);

/** Strict IPv4 parser for "a.b.c.d" and "a.b.c.d/n": decimal octets 0..255 without leading
 *  zeros, n = 0..32, nothing else. *ip in network byte order; *prefix = -1 without "/n". */
bool nbl_nm_parse_ip4(const char *s, uint32_t *ip, int *prefix);

/** Netmask for a prefix length of 0..32, network byte order. */
uint32_t nbl_nm_mask4(unsigned prefix);

#ifdef __cplusplus
}
#endif
