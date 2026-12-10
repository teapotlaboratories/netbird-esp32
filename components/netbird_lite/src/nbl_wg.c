// SPDX-License-Identifier: Apache-2.0
// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
#include "nbl_wg.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "lwip/inet_chksum.h"
#include "lwip/ip.h"
#include "lwip/prot/icmp.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcpip.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#if defined(IP_NAPT) && IP_NAPT
#include "lwip/lwip_napt.h"
#endif
#include "nbl_acl.h"
#include "nbl_crypto.h"
#include "nbl_ice.h"
#include "sdkconfig.h"
#include "wireguard-platform.h"
#include "wireguard.h"
#include "wireguardif.h"

static const char *TAG = "nbl_wg";

#if defined(CONFIG_NBL_DIRECT) && CONFIG_NBL_DIRECT
#define DIRECT 1
#define WG_PORT CONFIG_NBL_WG_PORT
#else
#define DIRECT 0
#define WG_PORT 0
#endif
#define ICE_TICK_MS 50
#if defined(CONFIG_NBL_CLIENT_ROUTES) && CONFIG_NBL_CLIENT_ROUTES
#define CROUTES CONFIG_NBL_MAX_CLIENT_ROUTES
#else
#define CROUTES 0
#endif
#if CROUTES && defined(CONFIG_NBL_DOMAIN_ROUTES) && CONFIG_NBL_DOMAIN_ROUTES
#define DROUTE_IPS CONFIG_NBL_MAX_DOMAIN_ROUTE_IPS
#else
#define DROUTE_IPS 0
#endif

void wireguardif_network_rx(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port);

/* ---------------- Platform hooks required by wireguard-lwip ---------------- */

uint32_t wireguard_sys_now(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

void wireguard_random_bytes(void *bytes, size_t size)
{
    esp_fill_random(bytes, size);
}

void wireguard_tai64n_now(uint8_t *out)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    uint64_t sec = 0x400000000000000aULL + (uint64_t)tv.tv_sec;
    uint32_t nsec = (uint32_t)tv.tv_usec * 1000;
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)(sec >> (56 - 8 * i));
    }
    for (int i = 0; i < 4; i++) {
        out[8 + i] = (uint8_t)(nsec >> (24 - 8 * i));
    }
}

bool wireguard_is_under_load(void)
{
    return false;
}

/* ---------------- State ---------------- */

/* A WireGuard data message carries at most MTU bytes of padded plaintext plus 32 bytes of header
 * and tag; 16 bytes margin for peers that pad beyond the MTU. */
#define RX_OVERHEAD (32 + 16)
/* Relay packets waiting for the TCP/IP thread, in bytes: a peer sending junk at full speed must
 * not be able to exhaust the heap. */
#define RX_QUEUE_MAX (16 * 1024)

static struct netif s_netif;
static struct wireguardif_init_data s_init;
static char s_priv_b64[NBL_KEY_B64 + 1];
static nbl_wg_tx_fn s_tx;
static bool s_netif_ready;
static netif_output_fn s_wg_output; /* wireguardif_output(), wrapped by wg_output() */

/* Firewall state and rules: only used in lwIP context (TCP/IP thread or core lock), no locks */
static nbl_acl_state_t s_acl;
static nbl_acl_rule_t *s_rules;
static size_t s_nrules;
static nbl_acl_rule_t *s_route_rules; /* routing peer: rules and networks for forwarded packets */
static size_t s_nroute_rules;
static nbl_acl_net_t *s_nets;
static size_t s_nnets;
#if defined(CONFIG_NBL_ROUTING) && CONFIG_NBL_ROUTING
#define FWD_IPS CONFIG_NBL_MAX_FWD_DOMAIN_IPS
/* Domain routes served: the addresses our DNS forwarder handed out, per address set; the least
 * recently resolved one makes room when the table is full. */
static nbl_acl_dip_t s_dips[FWD_IPS];
static uint32_t s_dips_seen[FWD_IPS];
static size_t s_ndips;
#endif
static uint16_t s_open_udp; /* the DNS forwarder's port, open to every peer */
static bool s_napt;

/* Shared with other tasks */
static atomic_bool s_enforce = true;
static _Atomic uint32_t s_acl_drop, s_acl_pass, s_fwd_pass, s_rx_bad;
static _Atomic uint32_t s_rx_max; /* longest accepted relay packet; 0 = no interface yet */
/* Allowed IP of each WireGuard slot (lwIP context only) and the slots whose output was dropped
 * without a session (read by the control task): wireguard-lwip keeps its lookup private. */
static uint32_t s_slot_ip[WIREGUARD_MAX_PEERS], s_slot_mask[WIREGUARD_MAX_PEERS];
static _Atomic uint32_t s_wanted[(WIREGUARD_MAX_PEERS + 31) / 32];
/* Output to a NetBird address without a WireGuard peer (a peer waiting for a table slot), for
 * the control task; 0 = none */
static _Atomic uint32_t s_missed;
/* Lazy connections: when a data packet last arrived from each slot, in now_s() seconds (milliseconds
 * wrapped after 49.7 days, and a long-idle peer looked recently active) */
static volatile uint32_t s_last_data[WIREGUARD_MAX_PEERS];
_Static_assert(WIREGUARD_MAX_PEERS < 255, "wireguard-lwip numbers its peers with u8_t, 0xff = none");

static void wanted_set(int slot, bool on)
{
    uint32_t bit = 1u << (slot % 32);
    if (on) {
        atomic_fetch_or(&s_wanted[slot / 32], bit);
    } else {
        atomic_fetch_and(&s_wanted[slot / 32], ~bit);
    }
}
static atomic_size_t s_rx_queued; /* bytes queued for the TCP/IP thread */

static void count(_Atomic uint32_t *c)
{
    atomic_fetch_add_explicit(c, 1, memory_order_relaxed);
}

static uint32_t now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

static struct udp_pcb *s_pcb; /* shared port: direct WireGuard and ICE (lwIP context) */

/* ---------------- Routes served by other peers (lwIP context) ---------------- */

#if CROUTES
static nbl_wg_croute_t s_cr[CROUTES]; /* networks sent through a routing peer */
static size_t s_ncr;
#endif
#if DROUTE_IPS
/* Domain routes: the addresses their domains resolved to, each sent through the routing peer of
 * its route (group); the least recently resolved one makes room when the table is full. */
typedef struct {
    uint32_t ip;    /* network order */
    uint32_t group;
    uint32_t name;  /* hash of the name that resolved to it (keepRoute off: replaced per name) */
    uint32_t seen;  /* wireguard_sys_now() of the last answer with it */
} dr_ip_t;
static dr_ip_t s_dr[DROUTE_IPS];
static size_t s_ndr;
static nbl_wg_dgroup_t s_drg[NBL_WG_DGROUPS];
static size_t s_ndrg;

static int drg_slot(uint32_t group)
{
    for (size_t i = 0; i < s_ndrg; i++) {
        if (s_drg[i].group == group) {
            return s_drg[i].slot;
        }
    }
    return -1;
}
#endif
#if DROUTE_IPS
#define DROUTE_COUNT() s_ndr
#else
#define DROUTE_COUNT() 0
#endif
static bool s_bypass; /* set while this file sends on the uplink: routes are not followed */

/* WireGuard slot of the routing peer for dest (network order), or -1: a domain route's address
 * (a /32), otherwise the routed network with the longest prefix containing dest. */
static int cr_slot(uint32_t dest)
{
#if DROUTE_IPS
    for (size_t i = 0; i < s_ndr; i++) {
        if (s_dr[i].ip == dest) {
            int slot = drg_slot(s_dr[i].group);
            if (slot >= 0) {
                return slot;
            }
        }
    }
#endif
    int best = -1;
#if CROUTES
    for (size_t i = 0; i < s_ncr; i++) {
        if ((dest & s_cr[i].mask) == s_cr[i].net &&
            (best < 0 || ntohl(s_cr[i].mask) > ntohl(s_cr[best].mask))) {
            best = (int)i;
        }
    }
    return best < 0 ? -1 : s_cr[best].slot;
#else
    (void)dest;
    return best;
#endif
}

struct wireguard_peer *nbl_wg_route_peer(struct wireguard_device *device, const ip4_addr_t *dest)
{
    int slot = cr_slot(ip4_addr_get_u32(dest));
#if CROUTES
    if (slot >= 0) {
        return peer_lookup_by_peer_index(device, (u8_t)slot);
    }
#endif
    (void)device;
    (void)slot;
    return NULL;
}

/* A decrypted data packet from a peer (lwIP context): the activity of lazy connections, as the
 * official client counts it (data received, keepalives not). The replies to our own routing peer
 * probe do not count, or a probed peer would never go idle. */
void nbl_wg_rx_data(struct wireguard_device *device, struct wireguard_peer *peer, struct pbuf *p)
{
    int slot = wireguard_peer_index(device, peer);
    if (slot < 0 || slot >= WIREGUARD_MAX_PEERS) {
        return;
    }
    uint8_t h[24];
    if (pbuf_copy_partial(p, h, sizeof(h), 0) == sizeof(h) && (h[0] >> 4) == 4 && h[9] == IP_PROTO_ICMP) {
        size_t ihl = (size_t)(h[0] & 0x0f) * 4;
        uint8_t icmp[6];
        if (pbuf_copy_partial(p, icmp, sizeof(icmp), (u16_t)ihl) == sizeof(icmp) && icmp[0] == ICMP_ER &&
            icmp[4] == 0x4e && icmp[5] == 0x42) {
            return;
        }
    }
    s_last_data[slot] = now_s();
}

int32_t nbl_wg_peer_inactive_ms(int slot)
{
    if (slot < 0 || slot >= WIREGUARD_MAX_PEERS) {
        return -1;
    }
    uint32_t d = now_s() - s_last_data[slot];
    return d > INT32_MAX / 1000 ? INT32_MAX : (int32_t)(d * 1000);
}

void nbl_wg_peer_mark_active(int slot)
{
    if (slot >= 0 && slot < WIREGUARD_MAX_PEERS) {
        s_last_data[slot] = now_s();
    }
}

bool nbl_wg_route_src_ok(struct wireguard_device *device, struct wireguard_peer *peer, const ip4_addr_t *src)
{
#if CROUTES
    /* the source must lie in a network routed through this very peer (cryptokey routing) */
    uint32_t a = ip4_addr_get_u32(src);
    int slot = wireguard_peer_index(device, peer);
    for (size_t i = 0; i < s_ncr; i++) {
        if (s_cr[i].slot == slot && (a & s_cr[i].mask) == s_cr[i].net) {
            return true;
        }
    }
#if DROUTE_IPS
    for (size_t i = 0; i < s_ndr; i++) {
        if (s_dr[i].ip == a && drg_slot(s_dr[i].group) == slot) {
            return true;
        }
    }
#endif
#endif
    (void)device;
    (void)peer;
    (void)src;
    return false;
}

#if CROUTES
/* ESP-IDF's IPv4 route hook (lwip_default_hooks.c) is not weak: the component links with
 * --wrap=ip4_route_src_hook. lwIP asks it before everything else, so a directly connected
 * network (the LAN) is checked here: it wins over a route, as in ip4_route(). Traffic is sent into
 * the tunnel only if it would leave with the overlay address: sockets bound to the uplink
 * address, packets forwarded for others (their own source) and this file's uplink sends
 * (s_bypass) take the normal path. */
static bool cr_connected(const ip4_addr_t *dest)
{
    struct netif *n;
    NETIF_FOREACH(n) {
        if (n == &s_netif || !netif_is_up(n) || !netif_is_link_up(n) ||
            ip4_addr_isany_val(*netif_ip4_addr(n))) {
            continue;
        }
        if (ip4_addr_net_eq(dest, netif_ip4_addr(n), netif_ip4_netmask(n)) ||
            (!(n->flags & NETIF_FLAG_BROADCAST) && ip4_addr_eq(dest, netif_ip4_gw(n)))) {
            return true;
        }
    }
    return false;
}

struct netif *__real_ip4_route_src_hook(const ip4_addr_t *src, const ip4_addr_t *dest);
struct netif *__wrap_ip4_route_src_hook(const ip4_addr_t *src, const ip4_addr_t *dest)
{
    if (!s_bypass && (s_ncr || DROUTE_COUNT()) && s_netif_ready && dest && netif_is_up(&s_netif) &&
        (!src || ip4_addr_isany(src) || ip4_addr_eq(src, netif_ip4_addr(&s_netif))) &&
        cr_slot(ip4_addr_get_u32(dest)) >= 0 && !cr_connected(dest)) {
        return &s_netif;
    }
    return __real_ip4_route_src_hook(src, dest);
}
#endif

struct cr_arg {
    const nbl_wg_croute_t *r;
    size_t n;
};

static void cr_set_cb(void *a)
{
#if CROUTES
    struct cr_arg *x = a;
    memcpy(s_cr, x->r, x->n * sizeof(*s_cr));
    s_ncr = x->n;
#else
    (void)a;
#endif
}

esp_err_t nbl_wg_set_croutes(const nbl_wg_croute_t *r, size_t n)
{
    if (n > (size_t)CROUTES) {
        return n ? ESP_ERR_NOT_SUPPORTED : ESP_OK;
    }
    for (size_t i = 0; i < n; i++) {
        if (r[i].slot < 0 || r[i].slot >= WIREGUARD_MAX_PEERS || (r[i].net & ~r[i].mask) || !r[i].mask) {
            return ESP_ERR_INVALID_ARG;
        }
    }
    struct cr_arg a = {r, n};
    return tcpip_callback_wait(cr_set_cb, &a) == ERR_OK ? ESP_OK : ESP_ERR_NO_MEM;
}

/* ---------------- Domain routes (addresses from DNS answers) ---------------- */

struct dg_arg {
    const nbl_wg_dgroup_t *g;
    size_t n;
};

static void dg_set_cb(void *a)
{
#if DROUTE_IPS
    struct dg_arg *x = a;
    memcpy(s_drg, x->g, x->n * sizeof(*s_drg));
    s_ndrg = x->n;
    size_t k = 0; /* addresses of routes that are gone are dropped */
    for (size_t i = 0; i < s_ndr; i++) {
        bool keep = false;
        for (size_t j = 0; j < s_ndrg && !keep; j++) {
            keep = s_drg[j].group == s_dr[i].group;
        }
        if (keep) {
            s_dr[k++] = s_dr[i];
        }
    }
    s_ndr = k;
#else
    (void)a;
#endif
}

esp_err_t nbl_wg_set_dgroups(const nbl_wg_dgroup_t *g, size_t n)
{
    if (n > NBL_WG_DGROUPS) {
        return ESP_ERR_INVALID_SIZE;
    }
    struct dg_arg a = {g, n};
    return tcpip_callback_wait(dg_set_cb, &a) == ERR_OK ? ESP_OK : ESP_ERR_NO_MEM;
}

struct dr_add_arg {
    uint32_t group, name;
    const uint32_t *ip;
    int n;
    bool keep;
    bool ok;
};

static void dr_add_cb(void *a)
{
#if DROUTE_IPS
    struct dr_add_arg *x = a;
    x->ok = drg_slot(x->group) >= 0;
    if (!x->ok) {
        return; /* the route is gone, or has no routing peer: nothing to send it to */
    }
    uint32_t now = wireguard_sys_now();
    size_t k = 0;
    for (size_t i = 0; i < s_ndr; i++) {
        bool in = false;
        for (int j = 0; j < x->n && !in; j++) {
            in = s_dr[i].ip == x->ip[j];
        }
        /* without keepRoute the name's addresses are those of its last answer */
        if (x->keep || in || s_dr[i].group != x->group || s_dr[i].name != x->name) {
            s_dr[k++] = s_dr[i];
        }
    }
    s_ndr = k;
    for (int j = 0; j < x->n; j++) {
        dr_ip_t *e = NULL;
        for (size_t i = 0; i < s_ndr && !e; i++) {
            if (s_dr[i].ip == x->ip[j] && s_dr[i].group == x->group) {
                e = &s_dr[i];
            }
        }
        if (!e && s_ndr < DROUTE_IPS) {
            e = &s_dr[s_ndr++];
        }
        if (!e) { /* full: the least recently resolved address makes room */
            e = &s_dr[0];
            for (size_t i = 1; i < s_ndr; i++) {
                if ((int32_t)(s_dr[i].seen - e->seen) < 0) {
                    e = &s_dr[i];
                }
            }
        }
        *e = (dr_ip_t){x->ip[j], x->group, x->name, now};
    }
#else
    (void)a;
#endif
}

bool nbl_wg_droute_add(uint32_t group, uint32_t name, const uint32_t *ip, int n, bool keep)
{
    struct dr_add_arg a = {group, name, ip, n, keep, false};
    return n >= 0 && tcpip_callback_wait(dr_add_cb, &a) == ERR_OK && a.ok;
}

struct dr_peer_arg {
    uint32_t group;
    uint32_t ip;
};

static void dr_peer_cb(void *a)
{
#if DROUTE_IPS
    struct dr_peer_arg *x = a;
    int slot = drg_slot(x->group);
    x->ip = slot >= 0 && s_slot_mask[slot] == 0xffffffffu ? s_slot_ip[slot] : 0;
#else
    (void)a;
#endif
}

bool nbl_wg_droute_peer(uint32_t group, uint32_t *peer_ip)
{
    struct dr_peer_arg a = {group, 0};
    if (tcpip_callback_wait(dr_peer_cb, &a) != ERR_OK || !a.ip) {
        return false;
    }
    *peer_ip = a.ip;
    return true;
}

int nbl_wg_droute_count(void)
{
    return (int)DROUTE_COUNT();
}

struct up_arg {
    char *out;
    size_t cap;
    bool ok;
};

static void uplink_cb(void *a)
{
    struct up_arg *x = a;
    struct netif *n = netif_default;
    x->ok = n && n != &s_netif && netif_is_up(n) &&
            snprintf(x->out, x->cap, "%c%c%u", n->name[0], n->name[1], (unsigned)n->num) < (int)x->cap;
}

/* Like the official client: interfaces that are up and have a MAC address (so not the WireGuard
 * netif or loopback), IPv4 only. */
static void addrs_cb(void *a)
{
    nbl_meta_addrs_t *l = a;
    struct netif *n;
    NETIF_FOREACH(n)
    {
        if (n == &s_netif || !netif_is_up(n) || n->hwaddr_len != 6) {
            continue;
        }
        int plen = nbl_meta_prefix_len(ip4_addr_get_u32(netif_ip4_netmask(n)));
        nbl_meta_addrs_add(l, ip4_addr_get_u32(netif_ip4_addr(n)), plen, n->hwaddr);
    }
}

void nbl_wg_netif_addrs(nbl_meta_addrs_t *out)
{
    memset(out, 0, sizeof(*out));
    if (tcpip_callback_wait(addrs_cb, out) != ERR_OK) {
        out->n = 0;
    }
}

bool nbl_wg_uplink_name(char *out, size_t cap)
{
    if (!CROUTES || !out || cap < 4) {
        return false;
    }
    struct up_arg a = {out, cap, false};
    return tcpip_callback_wait(uplink_cb, &a) == ERR_OK && a.ok;
}

/* UDP from the shared port always leaves through the uplink, also to addresses inside a network
 * routed through a peer: WireGuard and STUN must never be sent into the tunnel. */
static err_t uplink_sendto(struct pbuf *p, const ip_addr_t *to, u16_t port)
{
    s_bypass = true;
    err_t e = udp_sendto(s_pcb, p, to, port);
    s_bypass = false;
    return e;
}

static bool is_relay_ep(const ip_addr_t *ip)
{
    return ip4_addr_get_u32(ip_2_ip4(ip)) == PP_HTONL(0x7f000001u);
}

err_t nbl_wg_transport_send(const ip_addr_t *ip, u16_t tag, struct pbuf *q)
{
    if (!is_relay_ep(ip)) { /* direct path */
        return s_pcb ? uplink_sendto(q, ip, tag) : ERR_RTE;
    }
    if (!s_tx || tag == 0) {
        return ERR_RTE;
    }
    size_t len = q->tot_len;
    uint8_t *buf = malloc(len);
    if (!buf) {
        return ERR_MEM;
    }
    pbuf_copy_partial(q, buf, len, 0);
    int rc = s_tx(tag, buf, len);
    free(buf);
    return rc == 0 ? ERR_OK : ERR_IF;
}

/* Calls into the TCP/IP thread use tcpip_callback_wait(): it blocks until the function has run,
 * like lwIP's own netconn API, so the argument may live on the caller's stack. It only fails
 * (function not run) when no semaphore can be allocated. */

/* ---------------- Firewall (lwIP context) ---------------- */

/* netif->input: every decrypted packet passes the inbound filter before ip_input() */
static err_t wg_input(struct pbuf *p, struct netif *n)
{
    uint8_t h[NBL_ACL_HDR_MAX];
    u16_t len = pbuf_copy_partial(p, h, sizeof(h), 0);
    nbl_acl_policy_t pol = {s_rules, s_nrules, s_route_rules, s_nroute_rules, s_nets, s_nnets,
#ifdef FWD_IPS
                            s_dips, s_ndips,
#else
                            NULL, 0,
#endif
                            s_open_udp};
    bool pass;
    if (atomic_load_explicit(&s_enforce, memory_order_relaxed)) {
        pass = nbl_acl_check_ex(&s_acl, &pol, h, len, now_s());
    } else {
        /* without filtering still never forward beyond the routed networks: with lwIP forwarding
         * enabled that would make the device an open router for every peer */
        uint32_t dst;
        pass = len >= 20 && (memcpy(&dst, h + 16, 4), nbl_acl_dst_ok(&s_acl, &pol, dst));
    }
    if (!pass) {
        count(&s_acl_drop);
        pbuf_free(p);
        return ERR_OK;
    }
    count(&s_acl_pass);
    if (len >= 20 && memcmp(h + 16, &s_acl.local_ip, 4) != 0) {
        count(&s_fwd_pass);
    }
    return ip_input(p, n);
}

/* netif->output: records connections opened by this device so that their replies pass wg_input() */
static err_t wg_output(struct netif *n, struct pbuf *p, const ip4_addr_t *ipaddr)
{
    uint8_t h[NBL_ACL_HDR_MAX];
    u16_t len = pbuf_copy_partial(p, h, sizeof(h), 0);
    nbl_acl_track(&s_acl, h, len, now_s());
    err_t err = s_wg_output(n, p, ipaddr);
    if (err == ERR_CONN) { /* no session with that peer: tell the control task */
        uint32_t a = ip4_addr_get_u32(ipaddr);
        int slot = -1;
        for (int i = 0; i < WIREGUARD_MAX_PEERS; i++) {
            if (s_slot_mask[i] && (a & s_slot_mask[i]) == s_slot_ip[i]) {
                slot = i;
                break;
            }
        }
#if CROUTES
        if (slot < 0) {
            slot = cr_slot(a); /* a network or domain routed through that peer */
        }
#endif
        if (slot >= 0) {
            wanted_set(slot, true);
        }
    } else if (err == ERR_RTE && ip4_addr_netcmp(ipaddr, netif_ip4_addr(n), netif_ip4_netmask(n))) {
        atomic_store(&s_missed, ip4_addr_get_u32(ipaddr)); /* no peer: maybe one without a slot */
    }
    return err;
}

struct acl_set_arg {
    nbl_acl_rule_t *rules;
    size_t n;
};

static void acl_set_cb(void *a)
{
    struct acl_set_arg *x = a;
    free(s_rules);
    s_rules = x->rules;
    s_nrules = x->n;
}

esp_err_t nbl_acl_set(const nbl_acl_rule_t *rules, size_t n)
{
    struct acl_set_arg a = {NULL, n};
    if (n) {
        a.rules = malloc(n * sizeof(*rules));
        if (!a.rules) {
            ESP_LOGE(TAG, "ACL: out of memory, keeping the previous rules");
            return ESP_ERR_NO_MEM;
        }
        memcpy(a.rules, rules, n * sizeof(*rules));
    }
    if (tcpip_callback_wait(acl_set_cb, &a) != ERR_OK) {
        free(a.rules);
        ESP_LOGE(TAG, "ACL: update failed, keeping the previous rules");
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

void nbl_acl_enforce(bool on)
{
    atomic_store(&s_enforce, on);
}

struct route_set_arg {
    nbl_acl_net_t *nets;
    size_t nn;
    nbl_acl_rule_t *rules;
    size_t n;
    bool masquerade;
    esp_err_t rc;
};

static void route_set_cb(void *a)
{
    struct route_set_arg *x = a;
    bool napt = x->masquerade && x->nn;
    if (napt != s_napt) {
#if defined(IP_NAPT) && IP_NAPT
        /* NAPT applies to packets that arrive on this netif and leave through another one */
        if (!s_netif_ready || !ip_napt_enable_netif(&s_netif, napt)) {
            x->rc = ESP_ERR_INVALID_STATE;
            return;
        }
        s_napt = napt;
#else
        x->rc = ESP_ERR_NOT_SUPPORTED;
        return;
#endif
    }
    /* swap: the caller frees the previous arrays */
    nbl_acl_net_t *on = s_nets;
    nbl_acl_rule_t *orl = s_route_rules;
    s_nets = x->nets;
    s_nnets = x->nn;
    s_route_rules = x->rules;
    s_nroute_rules = x->n;
    x->nets = on;
    x->rules = orl;
    x->rc = ESP_OK;
#ifdef FWD_IPS
    size_t k = 0; /* addresses of domain routes no longer served are dropped */
    for (size_t i = 0; i < s_ndips; i++) {
        bool keep = false;
        for (size_t j = 0; j < s_nnets && !keep; j++) {
            keep = s_nets[j].dset == s_dips[i].set;
        }
        if (keep) {
            s_dips_seen[k] = s_dips_seen[i];
            s_dips[k++] = s_dips[i];
        }
    }
    s_ndips = k;
#endif
}

struct fwd_add_arg {
    const uint32_t *sets;
    int ns;
    const uint32_t *ip;
    int n;
};

static void fwd_add_cb(void *a)
{
#ifdef FWD_IPS
    struct fwd_add_arg *x = a;
    uint32_t now = wireguard_sys_now();
    for (int s = 0; s < x->ns; s++) {
        for (int j = 0; j < x->n; j++) {
            size_t e = s_ndips;
            for (size_t i = 0; i < s_ndips && e == s_ndips; i++) {
                if (s_dips[i].ip == x->ip[j] && s_dips[i].set == x->sets[s]) {
                    e = i;
                }
            }
            if (e == s_ndips && s_ndips == FWD_IPS) { /* full: the oldest makes room */
                e = 0;
                for (size_t i = 1; i < s_ndips; i++) {
                    if ((int32_t)(s_dips_seen[i] - s_dips_seen[e]) < 0) {
                        e = i;
                    }
                }
            } else if (e == s_ndips) {
                s_ndips++;
            }
            s_dips[e] = (nbl_acl_dip_t){x->ip[j], x->sets[s]};
            s_dips_seen[e] = now;
        }
    }
#else
    (void)a;
#endif
}

esp_err_t nbl_wg_fwd_add(const uint32_t *sets, int ns, const uint32_t *ip, int n)
{
    struct fwd_add_arg a = {sets, ns, ip, n};
    return tcpip_callback_wait(fwd_add_cb, &a) == ERR_OK ? ESP_OK : ESP_ERR_NO_MEM;
}

static void open_udp_cb(void *a)
{
    s_open_udp = (uint16_t)(uintptr_t)a;
}

esp_err_t nbl_wg_fwd_port(uint16_t port)
{
    return tcpip_callback_wait(open_udp_cb, (void *)(uintptr_t)port) == ERR_OK ? ESP_OK : ESP_ERR_NO_MEM;
}

int nbl_wg_fwd_count(void)
{
#ifdef FWD_IPS
    return (int)s_ndips;
#else
    return 0;
#endif
}

esp_err_t nbl_route_set(const nbl_acl_net_t *nets, size_t nn, const nbl_acl_rule_t *rules, size_t n,
                        bool masquerade)
{
#if !IP_FORWARD
    if (nn) {
        return ESP_ERR_NOT_SUPPORTED;
    }
#endif
    struct route_set_arg a = {NULL, nn, NULL, n, masquerade, ESP_ERR_NO_MEM};
    if ((nn && !(a.nets = malloc(nn * sizeof(*nets)))) || (n && !(a.rules = malloc(n * sizeof(*rules))))) {
        free(a.nets);
        return ESP_ERR_NO_MEM;
    }
    if (nn) {
        memcpy(a.nets, nets, nn * sizeof(*nets));
    }
    if (n) {
        memcpy(a.rules, rules, n * sizeof(*rules));
    }
    if (tcpip_callback_wait(route_set_cb, &a) != ERR_OK) {
        a.rc = ESP_ERR_NO_MEM;
    }
    /* on success these are the previous arrays, otherwise the unused copies */
    free(a.nets);
    free(a.rules);
    return a.rc;
}

/* ---------------- Netif / Peers ---------------- */

/* ---------------- Direct path: shared UDP port and ICE (lwIP context) ---------------- */

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static void ice_send(void *ctx, uint32_t ip, uint16_t port, const uint8_t *buf, size_t len)
{
    (void)ctx;
    if (!s_pcb) {
        return;
    }
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)len, PBUF_RAM);
    if (!p) {
        return;
    }
    memcpy(p->payload, buf, len);
    ip_addr_t to;
    ip_addr_set_ip4_u32_val(to, ip);
    uplink_sendto(p, &to, port);
    pbuf_free(p);
}

static void ice_path(void *ctx, int slot, uint32_t ip, uint16_t port)
{
    (void)ctx;
    if (!s_netif_ready || slot < 0 || slot >= WIREGUARD_MAX_PEERS) {
        return;
    }
    ip_addr_t to;
    if (ip) {
        ip_addr_set_ip4_u32_val(to, ip);
        wireguardif_set_current_endpoint(&s_netif, (u8_t)slot, &to, port);
    } else {
        /* back to the configured endpoint: the relay (127.0.0.1:<tag>) */
        struct wireguard_device *dev = s_netif.state;
        struct wireguard_peer *wp = peer_lookup_by_peer_index(dev, (u8_t)slot);
        if (wp) {
            wireguardif_set_current_endpoint(&s_netif, (u8_t)slot, &wp->connect_ip, wp->connect_port);
        }
    }
}

static void ice_rand(void *ctx, void *buf, size_t len)
{
    (void)ctx;
    esp_fill_random(buf, len);
}

static void udp_rx(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port)
{
    (void)arg;
    if (!IP_IS_V4(addr) || is_relay_ep(addr)) { /* 127.0.0.1 is the relay's marker, never a peer */
        pbuf_free(p);
        return;
    }
    uint32_t ip = ip4_addr_get_u32(ip_2_ip4(addr));
    uint8_t head[4];
    u16_t hl = pbuf_copy_partial(p, head, sizeof(head), 0);
    if (hl == 4 && (head[0] & 0xC0) == 0 && head[0] != 0 && head[0] <= 4 && !head[1] && !head[2] && !head[3]) {
        /* WireGuard message type 1..4 */
        if (p->next) { /* wireguardif_network_rx() reads only the first pbuf */
            struct pbuf *c = pbuf_clone(PBUF_RAW, PBUF_RAM, p);
            pbuf_free(p);
            if (!c) {
                return;
            }
            p = c;
        }
        nbl_ice_seen(ip, port, now_ms());
        wireguardif_network_rx(s_netif.state, pcb, p, addr, port); /* frees p */
        return;
    }
    uint8_t buf[NBL_STUN_MAX];
    if (p->tot_len <= sizeof(buf)) {
        u16_t n = pbuf_copy_partial(p, buf, p->tot_len, 0);
        if (nbl_stun_is(buf, n)) {
            nbl_ice_input(buf, n, ip, port, now_ms());
        }
    }
    pbuf_free(p);
}

static void ice_tmr(void *arg)
{
    (void)arg;
    nbl_ice_tick(now_ms());
    sys_timeout(ICE_TICK_MS, ice_tmr, NULL);
}

static void direct_init(void)
{
    if (!DIRECT || s_pcb) {
        return;
    }
    nbl_ice_io_t io = {ice_send, ice_path, ice_rand, NULL};
    if (nbl_ice_init(CONFIG_NBL_MAX_PEERS, &io) != 0) {
        ESP_LOGE(TAG, "No memory for the ICE agents, direct connections off");
        return;
    }
    struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_V4);
    if (!pcb || udp_bind(pcb, IP4_ADDR_ANY, WG_PORT) != ERR_OK) {
        ESP_LOGE(TAG, "UDP port %d unavailable, direct connections off", WG_PORT);
        if (pcb) {
            udp_remove(pcb);
        }
        nbl_ice_deinit();
        return;
    }
    udp_recv(pcb, udp_rx, NULL);
    s_pcb = pcb;
    sys_timeout(ICE_TICK_MS, ice_tmr, NULL);
    ESP_LOGI(TAG, "Direct connections on UDP port %d", WG_PORT);
}

struct ip_arg {
    uint32_t ip;
    uint8_t prefix;
    int mtu;
    esp_err_t rc;
};

static void ip_cb(void *a)
{
    struct ip_arg *x = a;
    ip4_addr_t ip, mask;
    ip4_addr_set_u32(&ip, x->ip);
    ip4_addr_set_u32(&mask, htonl(0xffffffffu << (32 - x->prefix)));
    /* NOTE: once lwIP fires an address-change callback (netif_set_addr/ipaddr/netmask), ESP-IDF
     * casts netif->state to esp_netif_t, which crashes for netifs not created by esp_netif. So add
     * the netif without an address and write the fields directly (no callback; routing only reads
     * these fields). */
    if (!s_netif_ready) {
        if (!netif_add_noaddr(&s_netif, &s_init, wireguardif_init, wg_input)) {
            x->rc = ESP_FAIL;
            return;
        }
        s_wg_output = s_netif.output;
        s_netif.output = wg_output;
        s_netif_ready = true;
        direct_init();
    }
    if (x->ip != s_acl.local_ip) {
        nbl_acl_init(&s_acl, x->ip); /* tracked connections belong to the old address */
    }
    s_acl.local_mask = ip4_addr_get_u32(&mask);
    ip_addr_copy_from_ip4(s_netif.ip_addr, ip);
    ip_addr_copy_from_ip4(s_netif.netmask, mask);
    s_netif.mtu = (u16_t)x->mtu;
    netif_set_up(&s_netif);
    /* The link stays up while the interface exists, with or without a WireGuard session: lwIP
     * routes around netifs without link, so traffic for NetBird addresses would leave unencrypted
     * through the default route. Without a session wireguardif_output() drops the packet (the
     * vendored wireguardif_tmr() no longer takes the link down). */
    netif_set_link_up(&s_netif);
    x->rc = ESP_OK;
}

esp_err_t nbl_wg_init(const uint8_t priv[32], nbl_wg_tx_fn tx)
{
    if (nbl_b64_enc(priv, 32, s_priv_b64, sizeof(s_priv_b64)) < 0) {
        return ESP_FAIL;
    }
    s_tx = tx;
    s_init.private_key = s_priv_b64;
    s_init.listen_port = 0; /* no UDP socket: the relay is the transport */
    s_init.bind_netif = NULL;
    return ESP_OK;
}

esp_err_t nbl_wg_set_ip(uint32_t ip4, uint8_t prefix, int mtu)
{
    /* prefix 0 would route all traffic into the tunnel */
    if (!ip4 || prefix < 1 || prefix > 32 || mtu < 576 || mtu > WIREGUARDIF_MTU) {
        return ESP_ERR_INVALID_ARG;
    }
    struct ip_arg a = {ip4, prefix, mtu, ESP_ERR_NO_MEM};
    if (tcpip_callback_wait(ip_cb, &a) != ERR_OK || a.rc != ESP_OK) {
        ESP_LOGE(TAG, "Configuring the WireGuard interface failed");
        return a.rc;
    }
    atomic_store(&s_rx_max, (uint32_t)mtu + RX_OVERHEAD);
    return ESP_OK;
}

struct peer_arg {
    const char *pub;
    uint32_t ip;
    uint8_t prefix;
    int tag;
    int slot;
};

static void add_peer_cb(void *a)
{
    struct peer_arg *x = a;
    x->slot = -1;
    if (!s_netif_ready) {
        return;
    }
    /* wireguardif_add_peer() returns the slot of an already registered key unchanged, with its old
     * allowed IP. Remove such a leftover (e.g. after a failed nbl_wg_remove_peer()) so that the
     * new settings apply. wireguardif_remove_peer() zeroes the whole peer, so the add below then
     * starts from a clean slot: remove + add with a changed address works. */
    struct wireguard_device *dev = s_netif.state;
    uint8_t key[WIREGUARD_PUBLIC_KEY_LEN];
    size_t kl = sizeof(key);
    if (wireguard_base64_decode(x->pub, key, &kl) && kl == sizeof(key)) {
        struct wireguard_peer *old = peer_lookup_by_pubkey(dev, key);
        if (old) {
            wireguardif_remove_peer(&s_netif, wireguard_peer_index(dev, old));
        }
    }
    struct wireguardif_peer p;
    wireguardif_peer_init(&p);
    p.public_key = x->pub;
    ip4_addr_set_u32(ip_2_ip4(&p.allowed_ip), x->ip);
    IP_SET_TYPE_VAL(p.allowed_ip, IPADDR_TYPE_V4);
    uint32_t m = x->prefix ? htonl(0xffffffffu << (32 - x->prefix)) : 0;
    ip4_addr_set_u32(ip_2_ip4(&p.allowed_mask), m);
    IP_SET_TYPE_VAL(p.allowed_mask, IPADDR_TYPE_V4);
    IP4_ADDR(ip_2_ip4(&p.endpoint_ip), 127, 0, 0, 1);
    IP_SET_TYPE_VAL(p.endpoint_ip, IPADDR_TYPE_V4);
    p.endport_port = (u16_t)x->tag;
    p.keep_alive = 25;
    u8_t idx;
    if (wireguardif_add_peer(&s_netif, &p, &idx) == ERR_OK && idx != WIREGUARDIF_INVALID_INDEX) {
        x->slot = idx;
        if (idx < WIREGUARD_MAX_PEERS) {
            s_slot_mask[idx] = m ? m : 0xffffffffu; /* a 0/0 peer is not used here */
            s_slot_ip[idx] = x->ip & s_slot_mask[idx];
            wanted_set(idx, false);
            s_last_data[idx] = now_s(); /* a new peer counts as active from now */
        }
    }
}

int nbl_wg_add_peer(const char *pub_b64, uint32_t ip4, uint8_t prefix, int tag)
{
    if (!pub_b64 || prefix > 32 || tag < 1 || tag > 0xffff) {
        return -1;
    }
    struct peer_arg a = {pub_b64, ip4, prefix, tag, -1};
    if (tcpip_callback_wait(add_peer_cb, &a) != ERR_OK) {
        return -1;
    }
    return a.slot;
}

struct slot_arg {
    int slot;
    err_t err;
};

static void rm_peer_cb(void *a)
{
    struct slot_arg *x = a;
    x->err = s_netif_ready ? wireguardif_remove_peer(&s_netif, (u8_t)x->slot) : ERR_IF;
    if (x->err == ERR_OK) {
        s_slot_mask[x->slot] = s_slot_ip[x->slot] = 0;
        wanted_set(x->slot, false);
    }
}

static void connect_cb(void *a)
{
    struct slot_arg *x = a;
    x->err = s_netif_ready ? wireguardif_connect(&s_netif, (u8_t)x->slot) : ERR_IF;
}

/* Up: the current keypair can still send, i.e. a handshake within REJECT_AFTER_TIME (180 s). A
 * live session renews it before that (our keepalive every 25 s, rekey after 120 s). Not
 * wireguardif_peer_is_up(): it also counts the previous keypair, which stays until the peer's
 * reset after 540 s, so a peer that went away counted as connected for 9 minutes. The official
 * client gives up after 3.5 minutes without a handshake (wg_watcher.go). */
static void up_cb(void *a)
{
    struct slot_arg *x = a;
    struct wireguard_peer *p = s_netif_ready ? peer_lookup_by_peer_index(s_netif.state, (u8_t)x->slot) : NULL;
    if (!s_netif_ready) {
        x->err = ERR_IF;
    } else if (!p || !p->valid) {
        x->err = ERR_ARG;
    } else {
        x->err = p->curr_keypair.valid && !wireguard_expired(p->curr_keypair.keypair_millis, REJECT_AFTER_TIME)
                     ? ERR_OK
                     : ERR_CONN;
    }
}

/* Runs fn for a WireGuard slot in the TCP/IP thread. ESP_OK if wireguardif returned ERR_OK. */
static esp_err_t slot_call(void (*fn)(void *), int slot)
{
    if (slot < 0 || slot >= WIREGUARD_MAX_PEERS) {
        return ESP_ERR_INVALID_ARG;
    }
    struct slot_arg a = {slot, ERR_ARG};
    if (tcpip_callback_wait(fn, &a) != ERR_OK) {
        return ESP_ERR_NO_MEM;
    }
    return a.err == ERR_OK ? ESP_OK : ESP_FAIL;
}

esp_err_t nbl_wg_remove_peer(int slot)
{
    return slot_call(rm_peer_cb, slot);
}

esp_err_t nbl_wg_connect(int slot)
{
    return slot_call(connect_cb, slot);
}

bool nbl_wg_peer_up(int slot)
{
    return slot_call(up_cb, slot) == ESP_OK;
}

struct quiet_arg {
    int slot;
    int32_t ms;
};

static void quiet_cb(void *a)
{
    struct quiet_arg *x = a;
    struct wireguard_peer *p = s_netif_ready ? peer_lookup_by_peer_index(s_netif.state, (u8_t)x->slot) : NULL;
    if (p && p->valid && (p->curr_keypair.valid || p->prev_keypair.valid) && p->last_rx) {
        uint32_t d = wireguard_sys_now() - p->last_rx;
        x->ms = d > INT32_MAX ? INT32_MAX : (int32_t)d;
    }
}

int32_t nbl_wg_peer_quiet_ms(int slot)
{
    if (slot < 0 || slot >= WIREGUARD_MAX_PEERS) {
        return -1;
    }
    struct quiet_arg a = {slot, -1};
    return tcpip_callback_wait(quiet_cb, &a) == ERR_OK ? a.ms : -1;
}

/* An ICMP echo from the overlay address to the peer's overlay address. Whatever the peer's
 * firewall does with it, its WireGuard answers a data packet with a keepalive within 10 s
 * (passive keepalive), so a live peer is heard from even if it sends no keepalives of its own. */
static void probe_cb(void *a)
{
    static uint16_t seq;
    int slot = (int)(intptr_t)a;
    if (!s_netif_ready || !netif_is_up(&s_netif) || !s_slot_mask[slot]) {
        return;
    }
    struct pbuf *p = pbuf_alloc(PBUF_IP, sizeof(struct icmp_echo_hdr) + 8, PBUF_RAM);
    if (!p) {
        return;
    }
    struct icmp_echo_hdr *e = p->payload;
    memset(e, 0, p->len);
    ICMPH_TYPE_SET(e, ICMP_ECHO);
    e->id = lwip_htons(0x4e42);
    e->seqno = lwip_htons(++seq);
    e->chksum = inet_chksum(e, p->len);
    ip4_addr_t src = *netif_ip4_addr(&s_netif), dst;
    ip4_addr_set_u32(&dst, s_slot_ip[slot]);
    ip4_output_if(p, &src, &dst, 64, 0, IP_PROTO_ICMP, &s_netif);
    pbuf_free(p);
}

void nbl_wg_probe(int slot)
{
    if (slot >= 0 && slot < WIREGUARD_MAX_PEERS) {
        tcpip_try_callback(probe_cb, (void *)(intptr_t)slot);
    }
}

bool nbl_wg_take_wanted(int slot)
{
    if (slot < 0 || slot >= WIREGUARD_MAX_PEERS) {
        return false;
    }
    uint32_t bit = 1u << (slot % 32);
    return (atomic_fetch_and(&s_wanted[slot / 32], ~bit) & bit) != 0;
}

uint32_t nbl_wg_take_missed(void)
{
    return atomic_exchange(&s_missed, 0);
}

/* ---------------- Relay RX hand-over ---------------- */

struct rx_msg {
    int tag;
    size_t len;
    uint8_t data[];
};

static void rx_cb(void *a)
{
    struct rx_msg *m = a;
    if (s_netif_ready && s_netif.state) {
        struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)m->len, PBUF_RAM);
        if (p) {
            memcpy(p->payload, m->data, m->len);
            ip_addr_t from;
            IP_ADDR4(&from, 127, 0, 0, 1);
            wireguardif_network_rx(s_netif.state, NULL, p, &from, (u16_t)m->tag);
        } else {
            count(&s_rx_bad);
        }
    }
    atomic_fetch_sub(&s_rx_queued, sizeof(*m) + m->len);
    free(m);
}

void nbl_wg_rx(int tag, const uint8_t *pkt, size_t len)
{
    /* size check before malloc; len <= MTU + RX_OVERHEAD also keeps the u16_t pbuf size exact */
    if (len == 0 || len > atomic_load(&s_rx_max)) {
        count(&s_rx_bad);
        return;
    }
    size_t sz = sizeof(struct rx_msg) + len;
    struct rx_msg *m = NULL;
    if (atomic_fetch_add(&s_rx_queued, sz) + sz <= RX_QUEUE_MAX && (m = malloc(sz)) != NULL) {
        m->tag = tag;
        m->len = len;
        memcpy(m->data, pkt, len);
        /* never block the relay task: like a NIC, drop when the TCP/IP thread falls behind */
        if (tcpip_try_callback(rx_cb, m) == ERR_OK) {
            return;
        }
        free(m);
    }
    atomic_fetch_sub(&s_rx_queued, sz);
    count(&s_rx_bad);
}

void nbl_wg_stats(nbl_wg_stats_t *s)
{
    s->acl_drop = atomic_load(&s_acl_drop);
    s->acl_pass = atomic_load(&s_acl_pass);
    s->fwd_pass = atomic_load(&s_fwd_pass);
    s->rx_bad = atomic_load(&s_rx_bad);
}

/* ---------------- ICE API (any task) ---------------- */

struct ice_arg {
    int op;
    int idx, slot;
    bool controlling;
    const char *lu, *lp, *ru, *rp;
    nbl_cand_t cand;
    nbl_ice_state_t st;
    uint32_t ip;
    uint16_t port;
    int64_t age;
    int rc;
};

static uint32_t local_ip(void)
{
    /* the address of the uplink: the default netif, never the WireGuard interface */
    struct netif *n = netif_default;
    if (n && n != &s_netif && netif_is_up(n) && netif_is_link_up(n)) {
        return ip4_addr_get_u32(netif_ip4_addr(n));
    }
    NETIF_FOREACH(n)
    {
        if (n != &s_netif && netif_is_up(n) && netif_is_link_up(n) && !ip4_addr_isany_val(*netif_ip4_addr(n)) &&
            !ip4_addr_isloopback(netif_ip4_addr(n))) {
            return ip4_addr_get_u32(netif_ip4_addr(n));
        }
    }
    return 0;
}

static void ice_cb(void *v)
{
    struct ice_arg *a = v;
    int64_t now = now_ms();
    a->rc = -1;
    if (!s_pcb) {
        return;
    }
    switch (a->op) {
    case 0:
        a->rc = nbl_ice_start(a->idx, a->slot, a->controlling, a->lu, a->lp, a->ru, a->rp, now);
        break;
    case 1:
        nbl_ice_add_cand(a->idx, &a->cand, now);
        a->rc = 0;
        break;
    case 2:
        nbl_ice_stop(a->idx);
        a->rc = 0;
        break;
    case 3:
        nbl_ice_set_slot(a->idx, a->slot);
        a->rc = 0;
        break;
    case 4:
        nbl_ice_get(a->idx, &a->st);
        a->rc = 0;
        break;
    case 5:
        nbl_ice_stun_query(a->ip, a->port, now);
        a->rc = 0;
        break;
    case 6:
        a->rc = nbl_ice_srflx(&a->ip, &a->port, now, &a->age) ? 0 : -1;
        break;
    case 7:
        a->ip = local_ip();
        a->port = WG_PORT;
        a->rc = a->ip ? 0 : -1;
        break;
    default:
        break;
    }
}

static int ice_call(struct ice_arg *a)
{
    if (!DIRECT || tcpip_callback_wait(ice_cb, a) != ERR_OK) {
        return -1;
    }
    return a->rc;
}

bool nbl_wg_direct_enabled(void)
{
    return DIRECT && s_pcb != NULL; /* set once in the TCP/IP thread, never cleared */
}

int nbl_wg_ice_start(int idx, int slot, bool controlling, const char *lufrag, const char *lpwd, const char *rufrag,
                     const char *rpwd)
{
    struct ice_arg a = {.op = 0, .idx = idx, .slot = slot, .controlling = controlling,
                        .lu = lufrag, .lp = lpwd, .ru = rufrag, .rp = rpwd};
    return ice_call(&a);
}

void nbl_wg_ice_cand(int idx, const nbl_cand_t *c)
{
    struct ice_arg a = {.op = 1, .idx = idx, .cand = *c};
    ice_call(&a);
}

void nbl_wg_ice_stop(int idx)
{
    struct ice_arg a = {.op = 2, .idx = idx};
    ice_call(&a);
}

void nbl_wg_ice_set_slot(int idx, int slot)
{
    struct ice_arg a = {.op = 3, .idx = idx, .slot = slot};
    ice_call(&a);
}

void nbl_wg_ice_get(int idx, nbl_ice_state_t *st)
{
    struct ice_arg a = {.op = 4, .idx = idx};
    if (ice_call(&a) == 0) {
        *st = a.st;
    } else {
        memset(st, 0, sizeof(*st));
    }
}

void nbl_wg_stun_query(uint32_t ip, uint16_t port)
{
    struct ice_arg a = {.op = 5, .ip = ip, .port = port};
    ice_call(&a);
}

bool nbl_wg_srflx(uint32_t *ip, uint16_t *port, int64_t *age_ms)
{
    struct ice_arg a = {.op = 6};
    if (ice_call(&a) != 0) {
        return false;
    }
    *ip = a.ip;
    *port = a.port;
    *age_ms = a.age;
    return true;
}

bool nbl_wg_local_addr(uint32_t *ip, uint16_t *port)
{
    struct ice_arg a = {.op = 7};
    if (ice_call(&a) != 0) {
        return false;
    }
    *ip = a.ip;
    *port = a.port;
    return true;
}
