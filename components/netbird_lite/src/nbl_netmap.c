// SPDX-License-Identifier: Apache-2.0
// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
#include "nbl_netmap.h"

#include <string.h>

#include "nbl_croute.h"
#include "nbl_mgmt.pb.h"
#include "pb_decode.h"

/* ============================== Strict parsers ============================== */

/* Decimal number of at most max_digits digits, no sign, no leading zero, value <= max. */
static bool parse_dec(const char **s, unsigned max_digits, uint32_t max, uint32_t *out)
{
    const char *p = *s;
    uint32_t v = 0;
    unsigned n = 0;
    while (*p >= '0' && *p <= '9') {
        if (++n > max_digits || (n == 2 && v == 0)) {
            return false;
        }
        v = v * 10 + (uint32_t)(*p++ - '0');
    }
    if (n == 0 || v > max) {
        return false;
    }
    *s = p;
    *out = v;
    return true;
}

bool nbl_nm_parse_ip4(const char *s, uint32_t *ip, int *prefix)
{
    uint8_t b[4];
    uint32_t v;
    for (int i = 0; i < 4; i++) {
        if (i > 0 && *s++ != '.') {
            return false;
        }
        if (!parse_dec(&s, 3, 255, &v)) {
            return false;
        }
        b[i] = (uint8_t)v;
    }
    int pfx = -1;
    if (*s == '/') {
        s++;
        if (!parse_dec(&s, 2, 32, &v)) {
            return false;
        }
        pfx = (int)v;
    }
    if (*s) {
        return false;
    }
    memcpy(ip, b, 4);
    *prefix = pfx;
    return true;
}

uint32_t nbl_nm_mask4(unsigned prefix)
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

/* ============================== nanopb callbacks ============================== */

bool nbl_pb_decode_str(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    nbl_pb_str_t *a = *arg;
    size_t n = s->bytes_left;
    a->seen = true;
    a->buf[0] = 0;
    if (n >= a->cap) {
        a->bad = true;
        return pb_read(s, NULL, n);
    }
    if (!pb_read(s, (pb_byte_t *)a->buf, n)) {
        return false;
    }
    a->buf[n] = 0;
    a->bad = strlen(a->buf) != n;
    if (a->bad) {
        a->buf[0] = 0;
    }
    return true;
}

/* RelayConfig.urls: relay_url is the first rels:// URL (the only scheme nbl_relay implements),
 * otherwise the first URL; relay_list holds the rels:// URLs, the candidates for the home relay. */
static bool cb_relay_url(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    nbl_netmap_t *nm = *arg;
    char url[NBL_NM_RELAY_URL_CAP];
    nbl_pb_str_t a = {url, sizeof(url), false, false};
    void *pa = &a;
    if (!nbl_pb_decode_str(s, f, &pa)) {
        return false;
    }
    nm->relay_urls++;
    if (a.bad) {
        nm->relay_urls_too_long++;
        return true;
    }
    bool tls = !strncmp(url, "rels://", 7);
    if (tls && nm->n_relay_list < NBL_NM_RELAY_LIST) {
        memcpy(nm->relay_list[nm->n_relay_list++], url, sizeof(url));
    }
    if (!nm->relay_url[0] || (tls && strncmp(nm->relay_url, "rels://", 7) != 0)) {
        memcpy(nm->relay_url, url, sizeof(url));
    }
    return true;
}

/* NetbirdConfig.stuns: keep the first plain STUN server over UDP ("stun:host:port"); TURN and
 * STUN over TLS are not used */
static bool cb_stun(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    nbl_netmap_t *nm = *arg;
    char uri[NBL_NM_URI_CAP];
    nbl_pb_str_t a = {uri, sizeof(uri), false, false};
    uri[0] = 0;
    management_HostConfig h = management_HostConfig_init_zero;
    h.uri.funcs.decode = nbl_pb_decode_str;
    h.uri.arg = &a;
    if (!pb_decode(s, management_HostConfig_fields, &h)) {
        return pb_read(s, NULL, s->bytes_left); /* an unreadable entry costs only itself */
    }
    if (!a.bad && !nm->stun_uri[0] && h.protocol == 0 && !strncmp(uri, "stun:", 5)) {
        memcpy(nm->stun_uri, uri, sizeof(uri));
    }
    return true;
}

typedef struct {
    char key[NBL_NM_KEY_CAP];
    nbl_pb_str_t key_arg;
    uint32_t ip4;
    bool have_ip;
    char version[40];
    nbl_pb_str_t version_arg;
} peer_ctx_t;

bool nbl_nm_lazy_supported(const char *v)
{
    if (!strncmp(v, "development", 11) || !strncmp(v, "ci-", 3) || !strncmp(v, "dev-", 4)) {
        return true;
    }
    if (!strchr(v, '.')) {
        return false; /* commit hashes */
    }
    if (*v == 'v' || *v == 'a') {
        v++;
    }
    /* up to the first '-' (pre-release); '+' starts build metadata */
    unsigned part[3] = {0, 0, 0};
    int n = 0;
    while (n < 3) {
        if (*v < '0' || *v > '9') {
            return false;
        }
        unsigned x = 0;
        while (*v >= '0' && *v <= '9') {
            x = x * 10 + (unsigned)(*v++ - '0');
            if (x > 100000) {
                return false;
            }
        }
        part[n++] = x;
        if (*v != '.') {
            break;
        }
        v++;
    }
    if (*v && *v != '-' && *v != '+') {
        return false;
    }
    return part[0] > 0 || part[1] >= 45;
}

/* RemotePeerConfig.allowedIps: the peer's own address is the first IPv4 /32 (the server lists it
 * first, IPv6 follows); everything else is skipped. */
static bool cb_allowed_ip(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    peer_ctx_t *pc = *arg;
    char buf[48];
    nbl_pb_str_t a = {buf, sizeof(buf), false, false};
    void *pa = &a;
    if (!nbl_pb_decode_str(s, f, &pa)) {
        return false;
    }
    uint32_t ip;
    int pfx;
    if (!pc->have_ip && !a.bad && nbl_nm_parse_ip4(buf, &ip, &pfx) && pfx == 32) {
        pc->ip4 = ip;
        pc->have_ip = true;
    }
    return true;
}

/* Skips the rest of a list entry that failed to decode, so that the list can continue. */
static bool skip_rest(pb_istream_t *s)
{
    return pb_read(s, NULL, s->bytes_left);
}

static bool cb_remote_peer(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    nbl_netmap_t *nm = *arg;
    peer_ctx_t pc;
    memset(&pc, 0, sizeof(pc));
    pc.key_arg = (nbl_pb_str_t){pc.key, sizeof(pc.key), false, false};
    management_RemotePeerConfig rp = management_RemotePeerConfig_init_zero;
    rp.wgPubKey.funcs.decode = nbl_pb_decode_str;
    rp.wgPubKey.arg = &pc.key_arg;
    rp.allowedIps.funcs.decode = cb_allowed_ip;
    rp.allowedIps.arg = &pc;
    pc.version_arg = (nbl_pb_str_t){pc.version, sizeof(pc.version), false, false};
    rp.agentVersion.funcs.decode = nbl_pb_decode_str;
    rp.agentVersion.arg = &pc.version_arg;
    if (!pb_decode(s, management_RemotePeerConfig_fields, &rp)) {
        nm->peers_total++;
        nm->peers_unusable++;
        return skip_rest(s);
    }
    if (nm->own_key && !strcmp(pc.key, nm->own_key)) {
        return true; /* ourselves */
    }
    nm->peers_total++;
    if (strlen(pc.key) != NBL_NM_KEY_CAP - 1 || !pc.have_ip) {
        nm->peers_unusable++;
        return true;
    }
    for (int i = 0; i < nm->n_peers; i++) {
        if (!strcmp(nm->peers[i].key, pc.key)) {
            return true; /* listed twice */
        }
    }
    if (nm->n_peers < nm->max_peers) {
        nbl_nm_peer_t *p = &nm->peers[nm->n_peers++];
        memcpy(p->key, pc.key, sizeof(p->key));
        p->ip4 = pc.ip4;
        p->lazy_state = rp.lazyState >= 0 && rp.lazyState <= 2 ? (uint8_t)rp.lazyState : 0;
        p->lazy_ok = !pc.version_arg.bad && nbl_nm_lazy_supported(pc.version);
    }
    return true;
}

typedef struct {
    char peer_ip[48];
    nbl_pb_str_t peer_ip_arg;
    char port[8];
    nbl_pb_str_t port_arg;
    uint8_t src[NBL_NM_MAX_SOURCES][5]; /* IPv4 address + prefix length */
    int n_src;                           /* IPv4 entries in src */
    int n_src_all;                       /* all sourcePrefixes entries */
    bool src_bad;                        /* invalid entry, or more IPv4 entries than fit */
} rule_ctx_t;

/* FirewallRule.sourcePrefixes: [IPv4 (4) | IPv6 (16)][prefix length] (shared/netiputil). */
static bool cb_src_prefix(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    rule_ctx_t *rc = *arg;
    size_t n = s->bytes_left;
    uint8_t b[17];
    rc->n_src_all++;
    if (n != 5 && n != 17) {
        rc->src_bad = true;
        return pb_read(s, NULL, n);
    }
    if (!pb_read(s, b, n)) {
        return false;
    }
    if (n == 17) {
        static const uint8_t v4mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (memcmp(b, v4mapped, 12) != 0) {
            if (b[16] > 128) {
                rc->src_bad = true;
            }
            return true; /* IPv6: never matches an IPv4 packet */
        }
        memmove(b, b + 12, 5); /* IPv4-mapped: as upstream DecodePrefix, an IPv4 prefix */
    }
    if (b[4] > 32 || rc->n_src == NBL_NM_MAX_SOURCES) {
        rc->src_bad = true;
        return true;
    }
    memcpy(rc->src[rc->n_src++], b, 5);
    return true;
}

/* ============================== Rule conversion ============================== */

/* Where converted rules go: the inbound rule table or the route rule table. */
typedef struct {
    nbl_acl_rule_t *a;
    int max;
    int *n;
    int *truncated;
    int *malformed;
    bool *deny_lost;
} rule_out_t;

static rule_out_t out_inbound(nbl_netmap_t *nm)
{
    return (rule_out_t){nm->rules, nm->max_rules, &nm->n_rules, &nm->fw_truncated, &nm->fw_malformed,
                        &nm->deny_lost};
}

static rule_out_t out_route(nbl_netmap_t *nm)
{
    return (rule_out_t){nm->route_rules, nm->max_route_rules, &nm->n_route_rules, &nm->rfw_truncated,
                        &nm->rfw_malformed, &nm->route_deny_lost};
}

static void add_rule(const rule_out_t *o, const nbl_acl_rule_t *r)
{
    if (*o->n < o->max) {
        o->a[(*o->n)++] = *r;
        return;
    }
    (*o->truncated)++;
    if (r->action == NBL_ACL_DROP) {
        /* a deny must not get lost to truncation: it takes the place of an ACCEPT entry */
        for (int i = *o->n - 1; i >= 0; i--) {
            if (o->a[i].action != NBL_ACL_DROP) {
                o->a[i] = *r;
                return;
            }
        }
        *o->deny_lost = true;
    }
}

static void reject_rule(const rule_out_t *o, bool drop)
{
    (*o->malformed)++;
    if (drop) {
        *o->deny_lost = true;
    }
}

/* Port selection as the official client reads it (client/internal/acl/manager.go): PortInfo
 * unless it is empty (no selection, port 0 or the range 0-0, which the server sends for "all
 * ports"), then the legacy Port string ("" = any port). The server sends ranges to peers that
 * report a NetBird version >= 0.48.0 (see NBL_VERSION). */
static bool rule_ports(bool has_pi, const management_PortInfo *pi, const nbl_pb_str_t *port_arg,
                       uint16_t *p0, uint16_t *p1)
{
    if (has_pi) {
        if (pi->which_portSelection == management_PortInfo_port_tag && pi->portSelection.port != 0) {
            if (pi->portSelection.port > 65535) {
                return false;
            }
            *p0 = *p1 = (uint16_t)pi->portSelection.port;
            return true;
        }
        if (pi->which_portSelection == management_PortInfo_range_tag) {
            uint32_t a = pi->portSelection.range.start, b = pi->portSelection.range.end;
            if (a != 0 || b != 0) {
                if (a == 0 || a > b || b > 65535) {
                    return false;
                }
                *p0 = (uint16_t)a;
                *p1 = (uint16_t)b;
                return true;
            }
        }
    }
    if (!port_arg || !port_arg->buf[0]) {
        *p0 = *p1 = 0;
        return !port_arg || !port_arg->bad;
    }
    const char *p = port_arg->buf;
    uint32_t v;
    if (!parse_dec(&p, 5, 65535, &v) || *p || v == 0) {
        return false;
    }
    *p0 = *p1 = (uint16_t)v;
    return true;
}

/* Action and protocol, shared by both rule kinds. false: the rule was rejected (counted). */
static bool rule_action(const rule_out_t *o, management_RuleAction a, bool *drop)
{
    switch (a) {
    case management_RuleAction_RA_ACCEPT: *drop = false; return true;
    case management_RuleAction_RA_DROP: *drop = true; return true;
    default: reject_rule(o, true); return false; /* unknown action: may have been a deny */
    }
}

static bool rule_proto(const rule_out_t *o, management_RuleProtocol rp, uint32_t custom, bool drop,
                       uint8_t *proto)
{
    switch (rp) {
    case management_RuleProtocol_RP_ALL: *proto = 0; return true;
    case management_RuleProtocol_RP_TCP: *proto = 6; return true;
    case management_RuleProtocol_RP_UDP: *proto = 17; return true;
    case management_RuleProtocol_RP_ICMP: *proto = 1; return true;
    case management_RuleProtocol_RP_CUSTOM:
        if (custom < 1 || custom > 255) {
            break; /* 0 would mean "any protocol" */
        }
        *proto = (uint8_t)custom;
        return true;
    default: break;
    }
    reject_rule(o, drop);
    return false;
}

static void convert_rule(nbl_netmap_t *nm, const management_FirewallRule *fr, const rule_ctx_t *rc)
{
    rule_out_t out = out_inbound(nm);
    const rule_out_t *o = &out;
    bool drop;
    if (!rule_action(o, fr->Action, &drop)) {
        return;
    }
    /* Only inbound rules are enforced. Replies to connections the device opened pass the
     * connection tracking of nbl_acl, so outbound rules are not needed. */
    if (fr->Direction == management_RuleDirection_RD_OUT) {
        nm->fw_skipped++;
        return;
    }
    if (fr->Direction != management_RuleDirection_RD_IN) {
        reject_rule(o, drop);
        return;
    }
    uint8_t proto;
    if (!rule_proto(o, fr->Protocol, fr->customProtocol, drop, &proto)) {
        return;
    }
    nbl_acl_rule_t r = {0};
    r.proto = proto;
    r.action = drop ? NBL_ACL_DROP : NBL_ACL_ACCEPT;
    if (!rule_ports(fr->has_PortInfo, &fr->PortInfo, &rc->port_arg, &r.p0, &r.p1) ||
        ((r.p0 || r.p1) && proto != 0 && proto != 6 && proto != 17)) {
        reject_rule(o, drop); /* unparsable, or ports for a protocol without ports */
        return;
    }
    if (rc->n_src_all > 0) { /* sourcePrefixes supersede PeerIP */
        if (rc->src_bad) {
            reject_rule(o, drop);
            return;
        }
        if (rc->n_src == 0) {
            nm->fw_skipped++; /* IPv6 sources only */
            return;
        }
        for (int i = 0; i < rc->n_src; i++) {
            memcpy(&r.src, rc->src[i], 4);
            r.mask = nbl_nm_mask4(rc->src[i][4]);
            add_rule(o, &r);
        }
        return;
    }
    if (rc->peer_ip_arg.bad) {
        reject_rule(o, drop);
        return;
    }
    if (strchr(rc->peer_ip, ':')) {
        nm->fw_skipped++; /* IPv6 source */
        return;
    }
    uint32_t ip;
    int pfx;
    if (!nbl_nm_parse_ip4(rc->peer_ip, &ip, &pfx)) {
        reject_rule(o, drop); /* also an empty PeerIP: no source is not "any source" */
        return;
    }
    if (pfx < 0) {
        pfx = ip == 0 ? 0 : 32; /* a bare address; 0.0.0.0 stands for every peer */
    }
    r.src = ip;
    r.mask = nbl_nm_mask4((unsigned)pfx);
    add_rule(o, &r);
}

static bool cb_fw_rule(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    nbl_netmap_t *nm = *arg;
    rule_ctx_t rc;
    memset(&rc, 0, sizeof(rc));
    rc.peer_ip_arg = (nbl_pb_str_t){rc.peer_ip, sizeof(rc.peer_ip), false, false};
    rc.port_arg = (nbl_pb_str_t){rc.port, sizeof(rc.port), false, false};
    management_FirewallRule fr = management_FirewallRule_init_zero;
    fr.PeerIP.funcs.decode = nbl_pb_decode_str;
    fr.PeerIP.arg = &rc.peer_ip_arg;
    fr.Port.funcs.decode = nbl_pb_decode_str;
    fr.Port.arg = &rc.port_arg;
    fr.sourcePrefixes.funcs.decode = cb_src_prefix;
    fr.sourcePrefixes.arg = &rc;
    nm->fw_total++;
    if (!pb_decode(s, management_FirewallRule_fields, &fr)) {
        rule_out_t o = out_inbound(nm);
        reject_rule(&o, true); /* unreadable: it may have been a deny */
        return skip_rest(s);
    }
    convert_rule(nm, &fr, &rc);
    return true;
}

/* ============================== Routes (routing peer) ============================== */

#define NBL_NET_TYPE_IPV4 1   /* route.NetworkType: 1 IPv4, 2 IPv6, 3 domain */
#define NBL_NET_TYPE_DOMAIN 3

uint32_t nbl_nm_dom_set_add(uint32_t acc, const char *domain, size_t len)
{
    uint32_t h = nbl_cr_hash_add(NBL_CR_HASH_INIT, domain, len);
    h ^= h >> 15;
    h *= 0x2c1b3c6dU;
    h ^= h >> 12;
    return acc + h; /* a sum: the order of the domains does not matter */
}

uint32_t nbl_nm_dom_set_end(uint32_t acc)
{
    return acc ? acc : 1; /* 0 means "no set" */
}

/* A domain of a route or route rule: "*." kept in front of the normalised rest. Returns its
 * length in out, or -1. */
static int norm_route_domain(const char *in, char *out, size_t cap)
{
    bool wild = in[0] == '*' && in[1] == '.';
    size_t off = wild ? 2 : 0;
    if (cap <= off) {
        return -1;
    }
    int l = nbl_dns_norm(in + off, strlen(in + off), out + off, cap - off, NULL);
    if (l < 0) {
        return -1;
    }
    if (wild) {
        memcpy(out, "*.", 2);
    }
    return l + (int)off;
}

typedef struct {
    char network[48];
    nbl_pb_str_t network_arg;
    char peer[NBL_NM_KEY_CAP];
    nbl_pb_str_t peer_arg;
    uint32_t netid; /* nbl_cr_hash() of NetID, whatever its length */
    nbl_netmap_t *nm;
    size_t dom_end;  /* the domains so far are written to nm->droute_pool[droute_pool_len..dom_end) */
    int n_dom;
    bool dom_bad;    /* a domain was unreadable, or more than fit */
} route_ctx_t;

/* Route.Domains: normalised ("*." kept in front of a normalised domain), written behind the used
 * part of the pool; add_droute() keeps them by moving droute_pool_len. */
static bool cb_route_domain(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    route_ctx_t *rc = *arg;
    char buf[NBL_DNS_NAME_CAP + 2];
    nbl_pb_str_t a = {buf, sizeof(buf), false, false};
    void *pa = &a;
    if (!nbl_pb_decode_str(s, f, &pa)) {
        return false;
    }
    char norm[NBL_DNS_NAME_CAP + 2];
    int l = a.bad ? -1 : norm_route_domain(buf, norm, sizeof(norm));
    char *pool = rc->nm->droute_pool;
    if (l < 0 || rc->n_dom == NBL_NM_DROUTE_DOMAINS || rc->dom_end + (size_t)l + 1 > sizeof(rc->nm->droute_pool)) {
        rc->dom_bad = true;
        return true;
    }
    memcpy(pool + rc->dom_end, norm, (size_t)l + 1);
    rc->dom_end += (size_t)l + 1;
    rc->n_dom++;
    return true;
}

/* Route.NetID: only its hash is kept (it groups the routes of one network) */
static bool cb_route_netid(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    route_ctx_t *rc = *arg;
    uint32_t x = NBL_CR_HASH_INIT;
    uint8_t buf[32];
    while (s->bytes_left) {
        size_t k = s->bytes_left < sizeof(buf) ? s->bytes_left : sizeof(buf);
        if (!pb_read(s, buf, k)) {
            return false;
        }
        x = nbl_cr_hash_add(x, buf, k);
    }
    rc->netid = x;
    return true;
}

/* A domain route of another peer (client side) */
static void add_droute(nbl_netmap_t *nm, const route_ctx_t *rc, const management_Route *r)
{
    if (rc->peer_arg.bad || strlen(rc->peer) != NBL_NM_KEY_CAP - 1 || (!rc->n_dom && !rc->dom_bad)) {
        nm->croutes_unsupported++;
        return;
    }
    if (rc->dom_bad || nm->n_droutes == NBL_NM_MAX_DROUTES) {
        nm->droutes_truncated++; /* a route with only some of its domains is not used */
        return;
    }
    nbl_nm_droute_t *d = &nm->droutes[nm->n_droutes++];
    d->off = (uint16_t)nm->droute_pool_len;
    d->n_dom = (uint8_t)rc->n_dom;
    d->keep = r->keepRoute;
    d->metric = r->Metric;
    memcpy(d->peer, rc->peer, sizeof(d->peer));
    uint32_t g = nbl_cr_hash_add(rc->netid, "|", 1); /* NetID|domains, as route.NetString() */
    const char *p = nm->droute_pool + nm->droute_pool_len;
    for (int i = 0; i < rc->n_dom; i++) {
        size_t l = strlen(p);
        g = nbl_cr_hash_add(nbl_cr_hash_add(g, p, l), ",", 1);
        p += l + 1;
    }
    d->group = g;
    nm->droute_pool_len = rc->dom_end;
}

/* A domain route this device serves: its DNS forwarder answers for the domains */
static void add_sdroute(nbl_netmap_t *nm, const route_ctx_t *rc, const management_Route *r)
{
    if (!rc->n_dom && !rc->dom_bad) {
        nm->routes_unsupported++;
        return;
    }
    uint32_t set = 0;
    const char *p = nm->droute_pool + nm->droute_pool_len;
    for (int i = 0; i < rc->n_dom; i++, p += strlen(p) + 1) {
        set = nbl_nm_dom_set_add(set, p, strlen(p));
    }
    set = nbl_nm_dom_set_end(set);
    for (int i = 0; !rc->dom_bad && i < nm->n_sdroutes; i++) {
        if (nm->sdroutes[i].group == set) {
            nm->sdroutes[i].masquerade |= r->Masquerade; /* the same domains in two routes */
            return;
        }
    }
    if (rc->dom_bad || nm->n_sdroutes == NBL_NM_MAX_SDROUTES) {
        nm->routes_truncated++; /* a route with only some of its domains is not served */
        return;
    }
    nm->sdroutes[nm->n_sdroutes++] = (nbl_nm_droute_t){.off = (uint16_t)nm->droute_pool_len,
                                                       .n_dom = (uint8_t)rc->n_dom,
                                                       .masquerade = r->Masquerade,
                                                       .group = set};
    nm->droute_pool_len = rc->dom_end;
}

/* A route of another peer (client side) */
static void add_croute(nbl_netmap_t *nm, const route_ctx_t *rc, const management_Route *r)
{
    uint32_t ip;
    int pfx;
    if (r->NetworkType != NBL_NET_TYPE_IPV4 || rc->network_arg.bad || rc->peer_arg.bad ||
        strlen(rc->peer) != NBL_NM_KEY_CAP - 1 || !nbl_nm_parse_ip4(rc->network, &ip, &pfx) || pfx < 0) {
        nm->croutes_unsupported++;
        return;
    }
    if (nm->n_croutes == NBL_NM_MAX_CROUTES) {
        nm->croutes_truncated++;
        return;
    }
    nbl_nm_croute_t *c = &nm->croutes[nm->n_croutes++];
    c->net = ip & nbl_nm_mask4((unsigned)pfx);
    c->prefix = (uint8_t)pfx;
    c->group = rc->netid;
    c->metric = r->Metric;
    memcpy(c->peer, rc->peer, sizeof(c->peer));
}

static bool cb_route(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    nbl_netmap_t *nm = *arg;
    route_ctx_t rc;
    memset(&rc, 0, sizeof(rc));
    rc.network_arg = (nbl_pb_str_t){rc.network, sizeof(rc.network), false, false};
    rc.peer_arg = (nbl_pb_str_t){rc.peer, sizeof(rc.peer), false, false};
    management_Route r = management_Route_init_zero;
    r.Network.funcs.decode = nbl_pb_decode_str;
    r.Network.arg = &rc.network_arg;
    r.Peer.funcs.decode = nbl_pb_decode_str;
    r.Peer.arg = &rc.peer_arg;
    rc.netid = NBL_CR_HASH_INIT; /* no NetID */
    r.NetID.funcs.decode = cb_route_netid;
    r.NetID.arg = &rc;
    rc.nm = nm;
    rc.dom_end = nm->droute_pool_len;
    r.Domains.funcs.decode = cb_route_domain;
    r.Domains.arg = &rc;
    nm->routes_total++;
    if (!pb_decode(s, management_Route_fields, &r)) {
        nm->croutes_unsupported++; /* unreadable: whoever serves it, it is not used */
        return skip_rest(s);
    }
    if (!nm->own_key || rc.peer_arg.bad || strcmp(rc.peer, nm->own_key) != 0) {
        if (r.NetworkType == NBL_NET_TYPE_DOMAIN || rc.n_dom || rc.dom_bad) {
            add_droute(nm, &rc, &r);
        } else {
            add_croute(nm, &rc, &r); /* served by another peer */
        }
        return true;
    }
    nm->routes_mine++;
    if (r.NetworkType == NBL_NET_TYPE_DOMAIN || rc.n_dom || rc.dom_bad) {
        add_sdroute(nm, &rc, &r);
        return true;
    }
    uint32_t ip;
    int pfx;
    if (r.NetworkType != NBL_NET_TYPE_IPV4 || rc.network_arg.bad ||
        !nbl_nm_parse_ip4(rc.network, &ip, &pfx) || pfx < 0) {
        nm->routes_unsupported++;
        return true;
    }
    ip &= nbl_nm_mask4((unsigned)pfx);
    for (int i = 0; i < nm->n_routes; i++) {
        if (nm->routes[i].net == ip && nm->routes[i].prefix == pfx) {
            nm->routes[i].masquerade |= r.Masquerade; /* the same network in two routes */
            return true;
        }
    }
    if (nm->n_routes == NBL_NM_MAX_ROUTES) {
        nm->routes_truncated++;
        return true;
    }
    nm->routes[nm->n_routes++] = (nbl_nm_route_t){.net = ip, .prefix = (uint8_t)pfx, .masquerade = r.Masquerade};
    return true;
}

typedef struct {
    char dest[48];
    nbl_pb_str_t dest_arg;
    uint32_t src[NBL_NM_MAX_SOURCES];
    uint8_t src_pfx[NBL_NM_MAX_SOURCES];
    int n_src;     /* IPv4 entries */
    int n_src_all; /* all sourceRanges entries */
    bool src_bad;  /* invalid entry, or more IPv4 entries than fit */
    uint32_t dset; /* domains: nbl_nm_dom_set_add() so far */
    int n_dom;
    bool dom_bad;
} rrule_ctx_t;

/* RouteFirewallRule.domains: only the address set they name is kept */
static bool cb_rrule_domain(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    rrule_ctx_t *rc = *arg;
    char buf[NBL_DNS_NAME_CAP + 2], norm[NBL_DNS_NAME_CAP + 2];
    nbl_pb_str_t a = {buf, sizeof(buf), false, false};
    void *pa = &a;
    if (!nbl_pb_decode_str(s, f, &pa)) {
        return false;
    }
    int l = a.bad ? -1 : norm_route_domain(buf, norm, sizeof(norm));
    if (l < 0) {
        rc->dom_bad = true;
        return true;
    }
    rc->dset = nbl_nm_dom_set_add(rc->dset, norm, (size_t)l);
    rc->n_dom++;
    return true;
}

/* RouteFirewallRule.sourceRanges: "a.b.c.d/n" (also "0.0.0.0/0"); IPv6 ranges are skipped. */
static bool cb_route_src(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    rrule_ctx_t *rc = *arg;
    char buf[48];
    nbl_pb_str_t a = {buf, sizeof(buf), false, false};
    void *pa = &a;
    if (!nbl_pb_decode_str(s, f, &pa)) {
        return false;
    }
    rc->n_src_all++;
    if (!a.bad && strchr(buf, ':')) {
        return true; /* IPv6: never matches an IPv4 packet */
    }
    uint32_t ip;
    int pfx;
    if (a.bad || !nbl_nm_parse_ip4(buf, &ip, &pfx) || rc->n_src == NBL_NM_MAX_SOURCES) {
        rc->src_bad = true;
        return true;
    }
    if (pfx < 0) {
        pfx = 32;
    }
    rc->src[rc->n_src] = ip;
    rc->src_pfx[rc->n_src++] = (uint8_t)pfx;
    return true;
}

static void convert_route_rule(nbl_netmap_t *nm, const management_RouteFirewallRule *fr, const rrule_ctx_t *rc)
{
    rule_out_t out = out_route(nm);
    const rule_out_t *o = &out;
    bool drop;
    if (!rule_action(o, fr->action, &drop)) {
        return;
    }
    if (fr->isDynamic && (rc->dom_bad || !rc->n_dom)) {
        if (rc->dom_bad) {
            reject_rule(o, drop);
        } else {
            nm->rfw_skipped++; /* no domains (routing peers do not resolve them): not served */
        }
        return;
    }
    uint8_t proto;
    if (!rule_proto(o, fr->protocol, fr->customProtocol, drop, &proto)) {
        return;
    }
    nbl_acl_rule_t r = {0};
    r.proto = proto;
    r.action = drop ? NBL_ACL_DROP : NBL_ACL_ACCEPT;
    if (!rule_ports(fr->has_portInfo, &fr->portInfo, NULL, &r.p0, &r.p1) ||
        ((r.p0 || r.p1) && proto != 0 && proto != 6 && proto != 17)) {
        reject_rule(o, drop);
        return;
    }
    if (fr->isDynamic) {
        r.dset = nbl_nm_dom_set_end(rc->dset); /* the addresses the forwarder resolved */
    } else {
        if (rc->dest_arg.bad) {
            reject_rule(o, drop);
            return;
        }
        if (strchr(rc->dest, ':')) {
            nm->rfw_skipped++; /* IPv6 destination */
            return;
        }
        uint32_t dip;
        int dpfx;
        if (!nbl_nm_parse_ip4(rc->dest, &dip, &dpfx) || dpfx < 0) {
            reject_rule(o, drop); /* also an empty destination: none is not "any" */
            return;
        }
        r.dmask = nbl_nm_mask4((unsigned)dpfx);
        r.dst = dip & r.dmask;
    }
    if (rc->src_bad || rc->n_src_all == 0) {
        reject_rule(o, drop); /* no source is not "any source" */
        return;
    }
    if (rc->n_src == 0) {
        nm->rfw_skipped++; /* IPv6 sources only */
        return;
    }
    for (int i = 0; i < rc->n_src; i++) {
        r.mask = nbl_nm_mask4(rc->src_pfx[i]);
        r.src = rc->src[i] & r.mask;
        add_rule(o, &r);
    }
}

static bool cb_route_rule(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    nbl_netmap_t *nm = *arg;
    rrule_ctx_t rc;
    memset(&rc, 0, sizeof(rc));
    rc.dest_arg = (nbl_pb_str_t){rc.dest, sizeof(rc.dest), false, false};
    management_RouteFirewallRule fr = management_RouteFirewallRule_init_zero;
    fr.sourceRanges.funcs.decode = cb_route_src;
    fr.sourceRanges.arg = &rc;
    fr.destination.funcs.decode = nbl_pb_decode_str;
    fr.destination.arg = &rc.dest_arg;
    fr.domains.funcs.decode = cb_rrule_domain;
    fr.domains.arg = &rc;
    nm->rfw_total++;
    if (!pb_decode(s, management_RouteFirewallRule_fields, &fr)) {
        rule_out_t o = out_route(nm);
        reject_rule(&o, true);
        return skip_rest(s);
    }
    convert_route_rule(nm, &fr, &rc);
    return true;
}

/* ============================== SyncResponse ============================== */

/* ---------------- DNS ---------------- */

typedef struct {
    nbl_netmap_t *nm;
    bool skip; /* records of this zone are not kept (DNS disabled, no buffer) */
} zone_ctx_t;

/* SimpleRecord: A records with an IPv4 address go into nm->dns (nbl_dns.h format). */
static bool cb_dns_record(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    zone_ctx_t *zc = *arg;
    nbl_netmap_t *nm = zc->nm;
    char name[NBL_NM_DNS_NAME_CAP + 1], cls[8], rdata[24], norm[NBL_NM_DNS_NAME_CAP];
    nbl_pb_str_t name_arg = {name, sizeof(name), false, false};
    nbl_pb_str_t cls_arg = {cls, sizeof(cls), false, false};
    nbl_pb_str_t rdata_arg = {rdata, sizeof(rdata), false, false};
    name[0] = cls[0] = rdata[0] = 0;
    management_SimpleRecord r = management_SimpleRecord_init_zero;
    r.Name.funcs.decode = nbl_pb_decode_str;
    r.Name.arg = &name_arg;
    r.Class.funcs.decode = nbl_pb_decode_str;
    r.Class.arg = &cls_arg;
    r.RData.funcs.decode = nbl_pb_decode_str;
    r.RData.arg = &rdata_arg;
    if (!pb_decode(s, management_SimpleRecord_fields, &r)) {
        nm->dns_bad++;
        return skip_rest(s);
    }
    if (zc->skip) {
        return true;
    }
    if (r.Type != 1 || (cls[0] && strcmp(cls, "IN") != 0)) {
        nm->dns_other++; /* AAAA (28), CNAME (5), ...: not used */
        return true;
    }
    uint32_t ip;
    int pfx;
    int nl = name_arg.bad ? -1 : nbl_dns_norm(name, strlen(name), norm, sizeof(norm), NULL);
    if (nl < 0 || rdata_arg.bad || !nbl_nm_parse_ip4(rdata, &ip, &pfx) || pfx != -1) {
        nm->dns_bad++;
        return true;
    }
    size_t need = 4 + (size_t)nl + 1;
    if (nm->dns_len + need > nm->dns_cap) {
        nm->dns_truncated++;
        return true;
    }
    memcpy(nm->dns + nm->dns_len, &ip, 4);
    memcpy(nm->dns + nm->dns_len + 4, norm, (size_t)nl + 1);
    nm->dns_len += need;
    nm->dns_records++;
    return true;
}

static bool cb_dns_zone(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    nbl_netmap_t *nm = *arg;
    char domain[NBL_NM_DNS_NAME_CAP + 1];
    nbl_pb_str_t domain_arg = {domain, sizeof(domain), false, false};
    domain[0] = 0;
    zone_ctx_t zc = {nm, !nm->dns};
    size_t start = nm->dns_len;
    int start_n = nm->dns_records;
    management_CustomZone z = management_CustomZone_init_zero;
    z.Domain.funcs.decode = nbl_pb_decode_str;
    z.Domain.arg = &domain_arg;
    z.Records.funcs.decode = cb_dns_record;
    z.Records.arg = &zc;
    nm->dns_zones++;
    if (!pb_decode(s, management_CustomZone_fields, &z)) {
        nm->dns_len = start; /* drop the records of a broken zone */
        nm->dns_records = start_n;
        nm->dns_bad++;
        return skip_rest(s);
    }
    char norm[NBL_NM_DNS_NAME_CAP];
    if (!z.SearchDomainDisabled && !domain_arg.bad && nm->n_dns_search < NBL_NM_DNS_ZONES &&
        nbl_dns_norm(domain, strlen(domain), norm, sizeof(norm), NULL) > 0) {
        memcpy(nm->dns_search[nm->n_dns_search++], norm, sizeof(norm));
    }
    return true;
}

typedef struct {
    nbl_netmap_t *nm;
    nbl_dns_ns_t g;
    bool bad;
} ns_ctx_t;

/* NameServer: IPv4 over UDP (NSType 1) only, as the official client's upstream resolver. */
static bool cb_ns_server(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    ns_ctx_t *c = *arg;
    char ip[48];
    nbl_pb_str_t ip_arg = {ip, sizeof(ip), false, false};
    ip[0] = 0;
    management_NameServer n = management_NameServer_init_zero;
    n.IP.funcs.decode = nbl_pb_decode_str;
    n.IP.arg = &ip_arg;
    if (!pb_decode(s, management_NameServer_fields, &n)) {
        return skip_rest(s);
    }
    uint32_t a;
    int pfx;
    if (ip_arg.bad || !nbl_nm_parse_ip4(ip, &a, &pfx) || pfx != -1 || (n.NSType != 1 && n.NSType != 0) ||
        n.Port < 0 || n.Port > 65535 || a == 0) {
        return true; /* IPv6, TCP/TLS or malformed: not usable here */
    }
    if (c->g.n_ip == NBL_DNS_NS_SERVERS) {
        c->nm->ns_truncated++;
        return true;
    }
    c->g.ip[c->g.n_ip] = a;
    c->g.port[c->g.n_ip++] = n.Port ? (uint16_t)n.Port : 53;
    return true;
}

static bool cb_ns_domain(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    ns_ctx_t *c = *arg;
    char d[NBL_DNS_NAME_CAP + 1], norm[NBL_DNS_NAME_CAP];
    nbl_pb_str_t a = {d, sizeof(d), false, false};
    void *ap = &a;
    if (!nbl_pb_decode_str(s, f, &ap)) {
        return false;
    }
    if (a.bad || nbl_dns_norm(d, strlen(d), norm, sizeof(norm), NULL) < 0) {
        c->bad = true; /* the official client rejects the whole DNS update for an empty domain */
        return true;
    }
    if (c->g.n_domain == NBL_DNS_NS_DOMAINS) {
        c->nm->ns_truncated++;
        return true;
    }
    memcpy(c->g.domain[c->g.n_domain++], norm, sizeof(norm));
    return true;
}

static bool cb_ns_group(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    nbl_netmap_t *nm = *arg;
    ns_ctx_t c;
    memset(&c, 0, sizeof(c));
    c.nm = nm;
    management_NameServerGroup g = management_NameServerGroup_init_zero;
    g.NameServers.funcs.decode = cb_ns_server;
    g.NameServers.arg = &c;
    g.Domains.funcs.decode = cb_ns_domain;
    g.Domains.arg = &c;
    nm->ns_total++;
    if (!pb_decode(s, management_NameServerGroup_fields, &g)) {
        nm->ns_unusable++;
        return skip_rest(s);
    }
    c.g.primary = g.Primary;
    c.g.search = g.SearchDomainsEnabled;
    if (c.bad || !c.g.n_ip || (!c.g.primary && !c.g.n_domain)) {
        nm->ns_unusable++;
        return true;
    }
    if (nm->n_ns == NBL_DNS_NS_GROUPS) {
        nm->ns_truncated++;
        return true;
    }
    nm->ns[nm->n_ns++] = c.g;
    return true;
}

int nbl_netmap_decode(const uint8_t *buf, size_t len, nbl_netmap_t *nm)
{
    nbl_nm_peer_t *peers = nm->peers;
    int max_peers = peers ? nm->max_peers : 0;
    nbl_acl_rule_t *rules = nm->rules;
    int max_rules = rules ? nm->max_rules : 0;
    nbl_acl_rule_t *route_rules = nm->route_rules;
    int max_route_rules = route_rules ? nm->max_route_rules : 0;
    const char *own_key = nm->own_key;
    uint8_t *dns = nm->dns;
    size_t dns_cap = dns ? nm->dns_cap : 0;
    memset(nm, 0, sizeof(*nm));
    nm->dns = dns;
    nm->dns_cap = dns_cap;
    nm->peers = peers;
    nm->max_peers = max_peers;
    nm->rules = rules;
    nm->max_rules = max_rules;
    nm->route_rules = route_rules;
    nm->max_route_rules = max_route_rules;
    nm->own_key = own_key;

    nbl_pb_str_t uri = {nm->signal_uri, sizeof(nm->signal_uri), false, false};
    nbl_pb_str_t payload = {nm->relay_payload, sizeof(nm->relay_payload), false, false};
    nbl_pb_str_t sig = {nm->relay_sig, sizeof(nm->relay_sig), false, false};
    nbl_pb_str_t addr = {nm->address, sizeof(nm->address), false, false};
    management_SyncResponse r = management_SyncResponse_init_zero;
    r.netbirdConfig.signal.uri.funcs.decode = nbl_pb_decode_str;
    r.netbirdConfig.signal.uri.arg = &uri;
    r.netbirdConfig.stuns.funcs.decode = cb_stun;
    r.netbirdConfig.stuns.arg = nm;
    r.netbirdConfig.relay.urls.funcs.decode = cb_relay_url;
    r.netbirdConfig.relay.urls.arg = nm;
    r.netbirdConfig.relay.tokenPayload.funcs.decode = nbl_pb_decode_str;
    r.netbirdConfig.relay.tokenPayload.arg = &payload;
    r.netbirdConfig.relay.tokenSignature.funcs.decode = nbl_pb_decode_str;
    r.netbirdConfig.relay.tokenSignature.arg = &sig;
    r.NetworkMap.peerConfig.address.funcs.decode = nbl_pb_decode_str;
    r.NetworkMap.peerConfig.address.arg = &addr;
    r.NetworkMap.remotePeers.funcs.decode = cb_remote_peer;
    r.NetworkMap.remotePeers.arg = nm;
    r.NetworkMap.FirewallRules.funcs.decode = cb_fw_rule;
    r.NetworkMap.FirewallRules.arg = nm;
    r.NetworkMap.Routes.funcs.decode = cb_route;
    r.NetworkMap.Routes.arg = nm;
    r.NetworkMap.routesFirewallRules.funcs.decode = cb_route_rule;
    r.NetworkMap.routesFirewallRules.arg = nm;
    r.NetworkMap.DNSConfig.CustomZones.funcs.decode = cb_dns_zone;
    r.NetworkMap.DNSConfig.CustomZones.arg = nm;
    r.NetworkMap.DNSConfig.NameServerGroups.funcs.decode = cb_ns_group;
    r.NetworkMap.DNSConfig.NameServerGroups.arg = nm;

    pb_istream_t is = pb_istream_from_buffer(buf, len);
    if (!pb_decode(&is, management_SyncResponse_fields, &r)) {
        nm->error = PB_GET_ERROR(&is);
        return -1;
    }
    if (r.has_netbirdConfig) {
        const management_NetbirdConfig *nc = &r.netbirdConfig;
        nm->has_config = true;
        if (nc->has_signal && uri.seen) {
            nm->config_too_long |= uri.bad;
            nm->has_signal = nm->signal_uri[0] != 0;
            nm->signal_protocol = nc->signal.protocol;
        }
        if (nc->has_relay) {
            nm->config_too_long |= payload.bad || sig.bad;
            nm->has_relay = nm->relay_url[0] && nm->relay_sig[0] && !payload.bad && !sig.bad;
        }
    }
    nm->has_session = r.has_sessionExpiresAt;
    nm->session_s = r.sessionExpiresAt.seconds;
    nm->session_ns = r.sessionExpiresAt.nanos;
    if (r.has_NetworkMap) {
        nm->has_map = true;
        nm->serial = r.NetworkMap.Serial;
        nm->has_peer_config = r.NetworkMap.has_peerConfig;
        nm->mtu = r.NetworkMap.peerConfig.mtu;
        nm->has_dns = r.NetworkMap.has_DNSConfig;
        nm->dns_enabled = nm->has_dns && r.NetworkMap.DNSConfig.ServiceEnable;
        int64_t fp = r.NetworkMap.DNSConfig.ForwarderPort;
        nm->dns_fwd_port = fp > 0 && fp < 65536 ? (uint16_t)fp : 5353;
        nm->droute_via_peer = r.NetworkMap.peerConfig.RoutingPeerDnsResolutionEnabled;
        nm->lazy_enabled = r.NetworkMap.peerConfig.LazyConnectionEnabled;
    }
    if (!nm->dns_enabled) {
        /* DNS management disabled for this peer: the official client then serves no names */
        nm->dns_len = 0;
        nm->dns_records = 0;
        nm->n_dns_search = 0;
        nm->n_ns = 0;
    }
    if (nm->deny_lost) {
        nm->n_rules = 0;
    }
    if (nm->route_deny_lost) {
        nm->n_route_rules = 0;
    }
    return 0;
}
