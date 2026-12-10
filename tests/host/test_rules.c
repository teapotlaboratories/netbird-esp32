// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
// Host unit tests for nbl_netmap.c: firewall rule conversion (fail closed, DROP rules, truncation)
// and the robustness of the SyncResponse decoder (routing peers, many relays, IPv6 prefixes, long
// values). The messages are built with the nbl_wire.h writer and decoded through the real nanopb
// code. Plain C11, no ESP-IDF needed.
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nbl_acl.h"
#include "nbl_croute.h"
#include "nbl_netmap.h"
#include "nbl_wire.h"

static int fails, checks;
#define CHECK(cond) do { checks++; if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

/* ---------------- protobuf writer ---------------- */

typedef struct {
    uint8_t b[16384];
    size_t n;
} buf_t;

static void w_bytes(buf_t *o, int field, const void *d, size_t l)
{
    o->n = nbl_put_bytes(o->b, o->n, field, d, l);
}

static void w_str(buf_t *o, int field, const char *s)
{
    w_bytes(o, field, s, strlen(s));
}

static void w_int(buf_t *o, int field, uint64_t v)
{
    o->n = nbl_put_int(o->b, o->n, field, v);
}

static void w_msg(buf_t *o, int field, const buf_t *m)
{
    w_bytes(o, field, m->b, m->n);
}

static const char *KEY_A = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
static const char *KEY_B = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";
static const char *KEY_C = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=";
static const char *KEY_OWN = "OwnOwnOwnOwnOwnOwnOwnOwnOwnOwnOwnOwnOwnOwnA=";

/* FirewallRule (management.proto): PeerIP=1 Direction=2 Action=3 Protocol=4 Port=5 PortInfo=6
 * (port=1 | range=2 {start=1 end=2}) customProtocol=8 sourcePrefixes=9 */
enum { ALL = 1, TCP = 2, UDP = 3, ICMP = 4, CUSTOM = 5 };
enum { IN = 0, OUT = 1 };
enum { ACCEPT = 0, DROP = 1 };

typedef struct {
    const char *peer_ip; /* NULL = absent */
    int dir, action, proto;
    const char *port;    /* NULL = absent */
    int pi;              /* 0 none, 1 port, 2 range, 3 empty PortInfo */
    uint32_t pi_a, pi_b;
    uint32_t custom;
    const uint8_t *src[6];
    size_t src_len[6];
} fw_t;

static void w_rule(buf_t *map, const fw_t *r)
{
    buf_t m = {.n = 0};
    if (r->peer_ip) {
        w_str(&m, 1, r->peer_ip);
    }
    if (r->dir) {
        w_int(&m, 2, (uint64_t)r->dir);
    }
    if (r->action) {
        w_int(&m, 3, (uint64_t)r->action);
    }
    if (r->proto) {
        w_int(&m, 4, (uint64_t)r->proto);
    }
    if (r->port) {
        w_str(&m, 5, r->port);
    }
    if (r->pi) {
        buf_t pi = {.n = 0};
        if (r->pi == 1) {
            w_int(&pi, 1, r->pi_a);
        } else if (r->pi == 2) {
            buf_t rg = {.n = 0};
            if (r->pi_a) {
                w_int(&rg, 1, r->pi_a);
            }
            if (r->pi_b) {
                w_int(&rg, 2, r->pi_b);
            }
            w_msg(&pi, 2, &rg);
        }
        w_msg(&m, 6, &pi);
    }
    if (r->custom) {
        w_int(&m, 8, r->custom);
    }
    for (int i = 0; i < 6 && r->src[i]; i++) {
        w_bytes(&m, 9, r->src[i], r->src_len[i]);
    }
    w_msg(map, 8, &m);
}

/* RemotePeerConfig: wgPubKey=1 allowedIps=2 (repeated) fqdn=4 agentVersion=5 */
static void w_peer(buf_t *map, const char *key, const char *const *ips)
{
    buf_t m = {.n = 0};
    if (key) {
        w_str(&m, 1, key);
    }
    for (int i = 0; ips && ips[i]; i++) {
        w_str(&m, 2, ips[i]);
    }
    w_str(&m, 4, "a-rather-long-fully-qualified-name.of-a-routing-peer.netbird.cloud");
    w_str(&m, 5, "0.80.0");
    w_msg(map, 3, &m);
}

/* SyncResponse: netbirdConfig=1, NetworkMap=5 {Serial=1 peerConfig=2 {address=1 mtu=7}
 * remotePeers=3 FirewallRules=8} */
static void w_sync(buf_t *out, const buf_t *map)
{
    out->n = 0;
    w_msg(out, 5, map);
}

static void w_map_head(buf_t *map, uint64_t serial, const char *address)
{
    map->n = 0;
    w_int(map, 1, serial);
    buf_t pc = {.n = 0};
    w_str(&pc, 1, address);
    w_int(&pc, 7, 1280);
    w_msg(map, 2, &pc);
}

/* ---------------- decoder harness ---------------- */

static nbl_nm_peer_t g_peers[4];
static nbl_acl_rule_t g_rules[8];
static nbl_acl_rule_t g_rrules[6];
static nbl_netmap_t g_nm;

static int decode(const buf_t *msg, int max_rules)
{
    /* NBL_SEED_DIR=dir: also write every message as a seed for fuzz_wire */
    static int seeds;
    const char *dir = getenv("NBL_SEED_DIR");
    if (dir) {
        char path[512];
        snprintf(path, sizeof(path), "%s/sync_%03d", dir, seeds++);
        FILE *f = fopen(path, "wb");
        if (f) {
            fwrite(msg->b, 1, msg->n, f);
            fclose(f);
        }
    }
    uint8_t *dns = g_nm.dns; /* set by test_dns() before decode() */
    size_t dns_cap = g_nm.dns_cap;
    memset(&g_nm, 0, sizeof(g_nm));
    g_nm.dns = dns;
    g_nm.dns_cap = dns_cap;
    memset(g_rules, 0xee, sizeof(g_rules));
    memset(g_rrules, 0xee, sizeof(g_rrules));
    g_nm.peers = g_peers;
    g_nm.max_peers = 4;
    g_nm.rules = g_rules;
    g_nm.max_rules = max_rules;
    g_nm.route_rules = g_rrules;
    g_nm.max_route_rules = 6;
    g_nm.own_key = KEY_OWN;
    return nbl_netmap_decode(msg->b, msg->n, &g_nm);
}

/* Decodes a map with just this rule. Returns the number of ACL entries. */
static int one_rule(const fw_t *r)
{
    static buf_t map, msg;
    w_map_head(&map, 1, "100.64.0.1/16");
    w_rule(&map, r);
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0);
    CHECK(g_nm.fw_total == 1);
    return g_nm.n_rules;
}

static uint32_t ip(const char *s)
{
    struct in_addr a;
    inet_pton(AF_INET, s, &a);
    return a.s_addr;
}

static bool rule_is(int i, const char *src, unsigned pfx, uint8_t proto, uint16_t p0, uint16_t p1, uint8_t action)
{
    const nbl_acl_rule_t *r = &g_rules[i];
    uint32_t mask = pfx ? htonl(0xffffffffu << (32 - pfx)) : 0;
    return r->src == ip(src) && r->mask == mask && r->proto == proto && r->p0 == p0 && r->p1 == p1 && r->action == action;
}

/* ---------------- tests ---------------- */

static void test_parsers(void)
{
    uint32_t a;
    int pfx;
    CHECK(nbl_nm_parse_ip4("100.64.0.5", &a, &pfx) && a == ip("100.64.0.5") && pfx == -1);
    CHECK(nbl_nm_parse_ip4("0.0.0.0/0", &a, &pfx) && a == 0 && pfx == 0);
    CHECK(nbl_nm_parse_ip4("255.255.255.255/32", &a, &pfx) && a == 0xffffffffu && pfx == 32);
    CHECK(nbl_nm_parse_ip4("10.0.0.0/8", &a, &pfx) && pfx == 8);
    const char *bad[] = {"", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "1.2.3.04", "1.2.3.4/", "1.2.3.4/33",
                         "1.2.3.4/08", "1.2.3.4/-1", " 1.2.3.4", "1.2.3.4 ", "1..3.4", "+1.2.3.4", "1.2.3.4/32x",
                         "0x1.2.3.4", "1.2.3.4/1/2", "fd00::1", "1.2.3.4\n", "1000.2.3.4", "1.2.3.4/100"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(!nbl_nm_parse_ip4(bad[i], &a, &pfx));
    }
    for (unsigned p = 0; p <= 32; p++) {
        CHECK(nbl_nm_mask4(p) == (p ? htonl(0xffffffffu << (32 - p)) : 0));
    }
}

static void test_rule_basic(void)
{
    /* TCP 80 from one peer */
    CHECK(one_rule(&(fw_t){.peer_ip = "100.64.0.5", .proto = TCP, .port = "80"}) == 1);
    CHECK(rule_is(0, "100.64.0.5", 32, 6, 80, 80, NBL_ACL_ACCEPT));
    /* DROP is converted with its action */
    CHECK(one_rule(&(fw_t){.peer_ip = "100.64.0.5", .action = DROP, .proto = UDP, .port = "53"}) == 1);
    CHECK(rule_is(0, "100.64.0.5", 32, 17, 53, 53, NBL_ACL_DROP) && !g_nm.deny_lost);
    /* outbound rules are not needed (connection tracking): skipped */
    CHECK(one_rule(&(fw_t){.peer_ip = "100.64.0.5", .dir = OUT, .proto = ALL}) == 0);
    CHECK(g_nm.fw_skipped == 1 && g_nm.fw_malformed == 0);
    CHECK(one_rule(&(fw_t){.peer_ip = "100.64.0.5", .dir = OUT, .action = DROP, .proto = ALL}) == 0 && !g_nm.deny_lost);
    /* 0.0.0.0 = every peer; CIDR sources */
    CHECK(one_rule(&(fw_t){.peer_ip = "0.0.0.0", .proto = ICMP}) == 1 && rule_is(0, "0.0.0.0", 0, 1, 0, 0, 0));
    CHECK(one_rule(&(fw_t){.peer_ip = "10.1.0.0/16", .proto = ALL}) == 1 && rule_is(0, "10.1.0.0", 16, 0, 0, 0, 0));
    CHECK(one_rule(&(fw_t){.peer_ip = "10.1.2.3/0", .proto = ALL}) == 1 && g_rules[0].mask == 0);
    /* IPv6 sources never match an IPv4 packet: not applicable, also for DROP */
    CHECK(one_rule(&(fw_t){.peer_ip = "fd00::5", .proto = ALL}) == 0 && g_nm.fw_skipped == 1);
    CHECK(one_rule(&(fw_t){.peer_ip = "::", .action = DROP, .proto = ALL}) == 0 && !g_nm.deny_lost);
    /* custom protocol (GRE) */
    CHECK(one_rule(&(fw_t){.peer_ip = "100.64.0.5", .proto = CUSTOM, .custom = 47}) == 1);
    CHECK(rule_is(0, "100.64.0.5", 32, 47, 0, 0, 0));
    /* ALL with a port: only TCP/UDP packets to that port match */
    CHECK(one_rule(&(fw_t){.peer_ip = "100.64.0.5", .proto = ALL, .port = "22"}) == 1);
    CHECK(rule_is(0, "100.64.0.5", 32, 0, 22, 22, 0));
}

static void test_rule_ports(void)
{
    const char *src = "100.64.0.9";
    /* PortInfo.port, PortInfo.range */
    CHECK(one_rule(&(fw_t){.peer_ip = src, .proto = TCP, .pi = 1, .pi_a = 443}) == 1 && rule_is(0, src, 32, 6, 443, 443, 0));
    CHECK(one_rule(&(fw_t){.peer_ip = src, .proto = UDP, .pi = 2, .pi_a = 1000, .pi_b = 2000}) == 1);
    CHECK(rule_is(0, src, 32, 17, 1000, 2000, 0));
    CHECK(one_rule(&(fw_t){.peer_ip = src, .proto = TCP, .pi = 2, .pi_a = 1, .pi_b = 65535}) == 1);
    CHECK(rule_is(0, src, 32, 6, 1, 65535, 0));
    /* range 0-0 is what the server sends for "all ports" */
    CHECK(one_rule(&(fw_t){.peer_ip = src, .proto = TCP, .pi = 2}) == 1 && rule_is(0, src, 32, 6, 0, 0, 0));
    /* empty PortInfo (port 0, no selection) falls back to the Port string */
    CHECK(one_rule(&(fw_t){.peer_ip = src, .proto = TCP, .pi = 1, .pi_a = 0, .port = "8080"}) == 1);
    CHECK(rule_is(0, src, 32, 6, 8080, 8080, 0));
    CHECK(one_rule(&(fw_t){.peer_ip = src, .proto = TCP, .pi = 3, .port = "25"}) == 1 && rule_is(0, src, 32, 6, 25, 25, 0));
    /* PortInfo wins over the Port string */
    CHECK(one_rule(&(fw_t){.peer_ip = src, .proto = TCP, .pi = 1, .pi_a = 22, .port = "80"}) == 1);
    CHECK(rule_is(0, src, 32, 6, 22, 22, 0));
    /* fail closed: malformed or out-of-range ports skip the rule, never "any port" */
    const fw_t bad[] = {
        {.peer_ip = src, .proto = TCP, .pi = 1, .pi_a = 65536},
        {.peer_ip = src, .proto = TCP, .pi = 1, .pi_a = 0xffffffffu},
        {.peer_ip = src, .proto = TCP, .pi = 2, .pi_a = 2000, .pi_b = 1000},
        {.peer_ip = src, .proto = TCP, .pi = 2, .pi_a = 0, .pi_b = 100},
        {.peer_ip = src, .proto = TCP, .pi = 2, .pi_a = 100, .pi_b = 0},
        {.peer_ip = src, .proto = TCP, .pi = 2, .pi_a = 1, .pi_b = 70000},
        {.peer_ip = src, .proto = TCP, .port = "0"},
        {.peer_ip = src, .proto = TCP, .port = "65536"},
        {.peer_ip = src, .proto = TCP, .port = "80a"},
        {.peer_ip = src, .proto = TCP, .port = "+80"},
        {.peer_ip = src, .proto = TCP, .port = "-1"},
        {.peer_ip = src, .proto = TCP, .port = " 80"},
        {.peer_ip = src, .proto = TCP, .port = "080"},
        {.peer_ip = src, .proto = TCP, .port = "8000-8100"},
        {.peer_ip = src, .proto = TCP, .port = "123456789012345678901234567890"},
        {.peer_ip = src, .proto = ICMP, .port = "80"},             /* ports for a protocol without ports */
        {.peer_ip = src, .proto = CUSTOM, .custom = 47, .pi = 1, .pi_a = 80},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(one_rule(&bad[i]) == 0);
        CHECK(g_nm.fw_malformed == 1 && !g_nm.deny_lost);
    }
}

static void test_rule_malformed(void)
{
    /* sources, protocols, directions and actions that do not parse: skipped, never "any" */
    const fw_t bad[] = {
        {.peer_ip = "", .proto = ALL},
        {.proto = ALL},                                         /* no source at all */
        {.peer_ip = "100.64.0.256", .proto = ALL},
        {.peer_ip = "100.64.0.5/33", .proto = ALL},
        {.peer_ip = "100.64.0.5/", .proto = ALL},
        {.peer_ip = "any", .proto = ALL},
        {.peer_ip = "100.64.0.5", .proto = 0},                  /* UNKNOWN */
        {.peer_ip = "100.64.0.5", .proto = 6},                  /* NETBIRD_SSH or newer: unknown */
        {.peer_ip = "100.64.0.5", .proto = CUSTOM},             /* customProtocol 0 would be "any" */
        {.peer_ip = "100.64.0.5", .proto = CUSTOM, .custom = 256},
        {.peer_ip = "100.64.0.5", .dir = 2, .proto = ALL},
        {.peer_ip = "1.2.3.4.example.com.and.something.much.longer.than.48.characters", .proto = ALL},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(one_rule(&bad[i]) == 0);
        CHECK(g_nm.fw_malformed == 1 && !g_nm.deny_lost);
    }
    /* an action we do not know may have been a deny */
    CHECK(one_rule(&(fw_t){.peer_ip = "100.64.0.5", .action = 2, .proto = ALL}) == 0 && g_nm.deny_lost);
    /* a malformed DROP rule: no ACCEPT rule may stay */
    static buf_t map, msg;
    w_map_head(&map, 1, "100.64.0.1/16");
    w_rule(&map, &(fw_t){.peer_ip = "100.64.0.5", .proto = TCP, .port = "80"});
    w_rule(&map, &(fw_t){.peer_ip = "100.64.0.6", .action = DROP, .proto = TCP, .port = "99999"});
    w_rule(&map, &(fw_t){.peer_ip = "100.64.0.7", .proto = ALL});
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && g_nm.fw_total == 3 && g_nm.deny_lost && g_nm.n_rules == 0);
    /* an unreadable rule entry (wrong wire type for Direction): treated like a malformed DROP;
     * peers and the rest of the map still decode */
    w_map_head(&map, 1, "100.64.0.1/16");
    w_peer(&map, KEY_A, (const char *const[]){"100.64.0.2/32", NULL});
    w_rule(&map, &(fw_t){.peer_ip = "100.64.0.5", .proto = ALL});
    const uint8_t broken[] = {0x12, 0x01, 'x'}; /* field 2 (enum) as a string */
    w_bytes(&map, 8, broken, sizeof(broken));
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && g_nm.fw_total == 2 && g_nm.fw_malformed == 1 && g_nm.deny_lost);
    CHECK(g_nm.n_rules == 0 && g_nm.n_peers == 1);
}

static void test_rule_prefixes(void)
{
    static const uint8_t net8[5] = {10, 0, 0, 0, 8}, host[5] = {100, 64, 0, 7, 32}, any4[5] = {0, 0, 0, 0, 0};
    static const uint8_t bad_pfx[5] = {10, 0, 0, 0, 33}, six[6] = {1, 2, 3, 4, 32, 0};
    static const uint8_t v6[17] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 128};
    static const uint8_t v6bad[17] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 129};
    static const uint8_t mapped[17] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 0, 24};
    /* sourcePrefixes supersede PeerIP */
    CHECK(one_rule(&(fw_t){.peer_ip = "100.64.0.5", .proto = TCP, .port = "80", .src = {net8}, .src_len = {5}}) == 1);
    CHECK(rule_is(0, "10.0.0.0", 8, 6, 80, 80, 0));
    CHECK(one_rule(&(fw_t){.proto = ALL, .src = {any4}, .src_len = {5}}) == 1 && g_rules[0].mask == 0);
    /* several sources: one entry each; IPv6 entries are not applicable */
    CHECK(one_rule(&(fw_t){.proto = ALL, .action = DROP, .src = {host, v6, net8}, .src_len = {5, 17, 5}}) == 2);
    CHECK(rule_is(0, "100.64.0.7", 32, 0, 0, 0, NBL_ACL_DROP) && rule_is(1, "10.0.0.0", 8, 0, 0, 0, NBL_ACL_DROP));
    CHECK(one_rule(&(fw_t){.proto = ALL, .action = DROP, .src = {v6}, .src_len = {17}}) == 0);
    CHECK(g_nm.fw_skipped == 1 && !g_nm.deny_lost);
    /* IPv4-mapped IPv6 is an IPv4 prefix (upstream DecodePrefix) */
    CHECK(one_rule(&(fw_t){.proto = ALL, .src = {mapped}, .src_len = {17}}) == 1);
    CHECK(rule_is(0, "192.168.1.0", 24, 0, 0, 0, 0));
    /* invalid entries: the whole rule is skipped */
    const fw_t bad[] = {
        {.proto = ALL, .src = {bad_pfx}, .src_len = {5}},
        {.proto = ALL, .src = {six}, .src_len = {6}},
        {.proto = ALL, .src = {host, six}, .src_len = {5, 4}},
        {.proto = ALL, .src = {v6bad}, .src_len = {17}},
        {.proto = ALL, .src = {host, host, host, host, host}, .src_len = {5, 5, 5, 5, 5}}, /* more than fit */
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(one_rule(&bad[i]) == 0 && g_nm.fw_malformed == 1);
    }
}

static void test_rule_truncation(void)
{
    static buf_t map, msg;
    char ipbuf[6][32];
    /* 6 ACCEPT rules, room for 4: truncated, the rest stays */
    w_map_head(&map, 1, "100.64.0.1/16");
    for (int i = 0; i < 6; i++) {
        snprintf(ipbuf[i], sizeof(ipbuf[i]), "100.64.1.%d", i + 1);
        w_rule(&map, &(fw_t){.peer_ip = ipbuf[i], .proto = ALL});
    }
    w_sync(&msg, &map);
    CHECK(decode(&msg, 4) == 0 && g_nm.n_rules == 4 && g_nm.fw_truncated == 2 && !g_nm.deny_lost);
    /* 4 ACCEPT then 2 DROP rules: the denies replace accepts */
    w_map_head(&map, 1, "100.64.0.1/16");
    for (int i = 0; i < 4; i++) {
        w_rule(&map, &(fw_t){.peer_ip = ipbuf[i], .proto = ALL});
    }
    w_rule(&map, &(fw_t){.peer_ip = "100.64.2.1", .action = DROP, .proto = ALL});
    w_rule(&map, &(fw_t){.peer_ip = "100.64.2.2", .action = DROP, .proto = ALL});
    w_sync(&msg, &map);
    CHECK(decode(&msg, 4) == 0 && g_nm.n_rules == 4 && g_nm.fw_truncated == 2 && !g_nm.deny_lost);
    int drops = 0;
    for (int i = 0; i < g_nm.n_rules; i++) {
        drops += g_rules[i].action == NBL_ACL_DROP;
    }
    CHECK(drops == 2);
    CHECK(!nbl_acl_match(g_rules, (size_t)g_nm.n_rules, ip("100.64.2.1"), 0, 6, true, 80));
    CHECK(nbl_acl_match(g_rules, (size_t)g_nm.n_rules, ip("100.64.1.1"), 0, 6, true, 80));
    /* more DROP rules than fit: fail closed, nothing passes */
    w_map_head(&map, 1, "100.64.0.1/16");
    w_rule(&map, &(fw_t){.peer_ip = "0.0.0.0", .proto = ALL});
    for (int i = 0; i < 5; i++) {
        w_rule(&map, &(fw_t){.peer_ip = ipbuf[i], .action = DROP, .proto = ALL});
    }
    w_sync(&msg, &map);
    CHECK(decode(&msg, 4) == 0 && g_nm.deny_lost && g_nm.n_rules == 0);
}

static void test_peers(void)
{
    static buf_t map, msg;
    w_map_head(&map, 7, "100.64.0.1/16");
    /* a routing peer: own /32 first, then IPv6 and routed networks (also a routed host route) */
    w_peer(&map, KEY_A, (const char *const[]){"100.64.0.2/32", "fd00:1234::2/128", "192.168.10.0/24", "10.0.0.0/8",
                                              "172.16.0.0/12", "192.168.10.7/32", NULL});
    /* IPv6 first, an over-long entry, then the IPv4 /32 */
    char longip[300];
    memset(longip, '1', sizeof(longip) - 1);
    longip[sizeof(longip) - 1] = 0;
    w_peer(&map, KEY_B, (const char *const[]){"fd00:1234::3/128", longip, "100.64.0.3/32", NULL});
    /* only routed networks: no overlay address */
    w_peer(&map, KEY_C, (const char *const[]){"192.168.20.0/24", NULL});
    /* ourselves, a duplicate, broken keys */
    w_peer(&map, KEY_OWN, (const char *const[]){"100.64.0.1/32", NULL});
    w_peer(&map, KEY_A, (const char *const[]){"100.64.0.2/32", NULL});
    w_peer(&map, "short", (const char *const[]){"100.64.0.4/32", NULL});
    w_peer(&map, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", (const char *const[]){"100.64.0.5/32", NULL});
    w_peer(&map, NULL, (const char *const[]){"100.64.0.6/32", NULL});
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && g_nm.has_map && g_nm.serial == 7);
    CHECK(g_nm.n_peers == 2);
    CHECK(!strcmp(g_peers[0].key, KEY_A) && g_peers[0].ip4 == ip("100.64.0.2"));
    CHECK(!strcmp(g_peers[1].key, KEY_B) && g_peers[1].ip4 == ip("100.64.0.3"));
    CHECK(g_nm.peers_total == 7 && g_nm.peers_unusable == 4); /* C, "short", the long key, no key */
    CHECK(g_nm.has_peer_config && !strcmp(g_nm.address, "100.64.0.1/16") && g_nm.mtu == 1280);

    /* more peers than fit */
    w_map_head(&map, 8, "100.64.0.1/16");
    char key[45], ipb[32];
    for (int i = 0; i < 6; i++) {
        memset(key, 'a' + i, 43);
        key[43] = '=';
        key[44] = 0;
        snprintf(ipb, sizeof(ipb), "100.64.3.%d/32", i + 1);
        w_peer(&map, key, (const char *const[]){ipb, NULL});
    }
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && g_nm.n_peers == 4 && g_nm.peers_total == 6 && g_nm.peers_unusable == 0);
}

static void test_config(void)
{
    static buf_t map, msg, nc, sig, relay;
    char longv[400];
    memset(longv, 'x', sizeof(longv) - 1);
    longv[sizeof(longv) - 1] = 0;
    /* NetbirdConfig: stuns=1 {uri=1 protocol=2}, signal=3 {uri=1 protocol=2}, relay=4 {urls=1
     * tokenPayload=2 tokenSignature=3}, flow=5 (unknown) */
    static buf_t st1, st2;
    nc.n = sig.n = relay.n = st1.n = st2.n = 0;
    w_str(&nc, 1, longv); /* not a HostConfig: skipped without losing the message */
    w_str(&st1, 1, "turns:turn.example.com:443"); /* TURN: not used */
    w_msg(&nc, 1, &st1);
    w_str(&st2, 1, "stun:stun.example.com:3478");
    w_msg(&nc, 1, &st2);
    w_str(&sig, 1, "https://signal.example.com:443");
    w_int(&sig, 2, 3);
    w_msg(&nc, 3, &sig);
    w_str(&relay, 1, "rel://relay-plain.example.com:80");
    w_str(&relay, 1, longv);
    w_str(&relay, 1, "rels://relay-1.example.com:443");
    w_str(&relay, 1, "rels://relay-2.example.com:443");
    w_str(&relay, 2, "1760000000");
    w_str(&relay, 3, "c2lnbmF0dXJlLXNpZ25hdHVyZS1zaWduYXR1cmUtc2lnbg==");
    w_msg(&nc, 4, &relay);
    w_str(&nc, 5, longv);
    msg.n = 0;
    w_msg(&msg, 1, &nc);
    /* deprecated top-level fields of older servers are skipped */
    w_str(&msg, 2, longv);
    w_bytes(&msg, 3, longv, 300);
    w_map_head(&map, 9, "100.64.0.1/16");
    w_peer(&map, KEY_A, (const char *const[]){"100.64.0.2/32", NULL});
    w_rule(&map, &(fw_t){.peer_ip = "100.64.0.2", .proto = TCP, .port = "22"});
    w_msg(&msg, 5, &map);
    CHECK(decode(&msg, 8) == 0);
    CHECK(g_nm.has_signal && !strcmp(g_nm.signal_uri, "https://signal.example.com:443") && g_nm.signal_protocol == 3);
    CHECK(g_nm.has_relay && !strcmp(g_nm.relay_url, "rels://relay-1.example.com:443"));
    CHECK(g_nm.relay_urls == 4 && g_nm.relay_urls_too_long == 1);
    CHECK(g_nm.n_relay_list == 2 && !strcmp(g_nm.relay_list[0], "rels://relay-1.example.com:443") &&
          !strcmp(g_nm.relay_list[1], "rels://relay-2.example.com:443"));
    CHECK(!strcmp(g_nm.relay_payload, "1760000000") && g_nm.relay_sig[0] && !g_nm.config_too_long);
    CHECK(g_nm.has_map && g_nm.n_peers == 1 && g_nm.n_rules == 1);
    CHECK(g_nm.has_config && !strcmp(g_nm.stun_uri, "stun:stun.example.com:3478"));

    /* over-long signal URI, token and address: ignored, the network map is still usable */
    nc.n = sig.n = relay.n = 0;
    w_str(&sig, 1, longv);
    w_msg(&nc, 3, &sig);
    w_str(&relay, 1, "rels://relay.example.com:443");
    w_str(&relay, 2, longv);
    w_str(&relay, 3, "sig");
    w_msg(&nc, 4, &relay);
    msg.n = 0;
    w_msg(&msg, 1, &nc);
    map.n = 0;
    w_int(&map, 1, 10);
    buf_t pc = {.n = 0};
    w_str(&pc, 1, longv);
    w_msg(&map, 2, &pc);
    w_peer(&map, KEY_A, (const char *const[]){"100.64.0.2/32", NULL});
    w_rule(&map, &(fw_t){.peer_ip = "100.64.0.2", .proto = TCP, .port = "22"});
    w_msg(&msg, 5, &map);
    CHECK(decode(&msg, 8) == 0);
    CHECK(!g_nm.has_signal && !g_nm.has_relay && g_nm.config_too_long);
    CHECK(g_nm.has_peer_config && g_nm.address[0] == 0);
    CHECK(g_nm.n_peers == 1 && g_nm.n_rules == 1 && g_nm.serial == 10);

    /* only a relay URL without rels://: kept (nbl_relay reports it) */
    nc.n = relay.n = 0;
    w_str(&relay, 1, "rel://plain.example.com:80");
    w_str(&relay, 3, "sig");
    w_msg(&nc, 4, &relay);
    msg.n = 0;
    w_msg(&msg, 1, &nc);
    CHECK(decode(&msg, 8) == 0 && g_nm.has_relay && !strcmp(g_nm.relay_url, "rel://plain.example.com:80"));
    CHECK(!g_nm.has_map);

    /* not protobuf at all */
    const uint8_t junk[] = {0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f, 1, 2};
    memcpy(msg.b, junk, sizeof(junk));
    msg.n = sizeof(junk);
    CHECK(decode(&msg, 8) == -1 && g_nm.error != NULL);
    /* the caller's tables survive a reset */
    CHECK(g_nm.peers == g_peers && g_nm.rules == g_rules && g_nm.max_rules == 8);
}

/* Route: Network=2 NetworkType=3 Peer=4 Masquerade=6 (ID=1, NetID=7 and Metric=5 are skipped) */
static void w_route(buf_t *map, const char *network, int type, const char *peer, bool masq)
{
    buf_t m = {.n = 0};
    w_str(&m, 1, "route-id-that-is-skipped");
    if (network) {
        w_str(&m, 2, network);
    }
    if (type) {
        w_int(&m, 3, (uint64_t)type);
    }
    if (peer) {
        w_str(&m, 4, peer);
    }
    w_int(&m, 5, 9999);
    if (masq) {
        w_int(&m, 6, 1);
    }
    w_str(&m, 7, "net-id");
    w_msg(map, 5, &m);
}

/* RouteFirewallRule: sourceRanges=1 action=2 destination=3 protocol=4 portInfo=5 isDynamic=6
 * domains=7 customProtocol=8 PolicyID=9 RouteID=10 */
typedef struct {
    const char *src[6];
    int action;
    const char *dest;
    int proto;
    int pi; /* 0 none, 1 port, 2 range */
    uint32_t pi_a, pi_b;
    bool dynamic;
    uint32_t custom;
} rfw_t;

static void w_rrule(buf_t *map, const rfw_t *r)
{
    buf_t m = {.n = 0};
    for (int i = 0; i < 6 && r->src[i]; i++) {
        w_str(&m, 1, r->src[i]);
    }
    if (r->action) {
        w_int(&m, 2, (uint64_t)r->action);
    }
    if (r->dest) {
        w_str(&m, 3, r->dest);
    }
    if (r->proto) {
        w_int(&m, 4, (uint64_t)r->proto);
    }
    if (r->pi) {
        buf_t pi = {.n = 0};
        if (r->pi == 1) {
            w_int(&pi, 1, r->pi_a);
        } else {
            buf_t rg = {.n = 0};
            w_int(&rg, 1, r->pi_a);
            w_int(&rg, 2, r->pi_b);
            w_msg(&pi, 2, &rg);
        }
        w_msg(&m, 5, &pi);
    }
    if (r->dynamic) {
        w_int(&m, 6, 1);
        w_str(&m, 7, "example.com");
    }
    if (r->custom) {
        w_int(&m, 8, r->custom);
    }
    w_str(&m, 9, "policy-id");
    w_str(&m, 10, "route-id");
    w_msg(map, 10, &m);
}

static bool rrule_is(int i, const char *src, unsigned spfx, const char *dst, unsigned dpfx, uint8_t proto,
                     uint16_t p0, uint16_t p1, uint8_t action)
{
    const nbl_acl_rule_t *r = &g_rrules[i];
    uint32_t sm = spfx ? htonl(0xffffffffu << (32 - spfx)) : 0, dm = dpfx ? htonl(0xffffffffu << (32 - dpfx)) : 0;
    return r->src == ip(src) && r->mask == sm && r->dst == ip(dst) && r->dmask == dm && r->proto == proto &&
           r->p0 == p0 && r->p1 == p1 && r->action == action;
}

static void test_routes(void)
{
    static buf_t map, msg;
    w_map_head(&map, 3, "100.64.0.1/16");
    w_route(&map, "0.0.0.0/0", 1, KEY_OWN, true);            /* exit node */
    w_route(&map, "192.168.1.77/24", 1, KEY_OWN, false);     /* host bits are cleared */
    w_route(&map, "192.168.1.0/24", 1, KEY_OWN, true);       /* same network again: masquerade merges */
    w_route(&map, "10.0.0.0/8", 1, KEY_A, true);             /* another peer's route: ignored */
    w_route(&map, "fd00::/64", 2, KEY_OWN, true);            /* IPv6: unsupported */
    w_route(&map, "invalid/Prefix", 3, KEY_OWN, true);       /* domain route: unsupported */
    w_route(&map, "172.16.0.0", 1, KEY_OWN, true);           /* no prefix length: unsupported */
    w_route(&map, "172.16.0.0/12", 1, NULL, true);           /* no peer */
    /* default permit of a route without access control groups */
    w_rrule(&map, &(rfw_t){.src = {"0.0.0.0/0"}, .dest = "0.0.0.0/0", .proto = ALL});
    w_rrule(&map, &(rfw_t){.src = {"::/0"}, .dest = "::/0", .proto = ALL});         /* IPv6: skipped */
    /* a policy: two peers to the LAN on tcp/80 and udp 5000-5010 */
    w_rrule(&map, &(rfw_t){.src = {"100.64.0.2/32", "fd00::2/128", "100.64.0.3/32"}, .dest = "192.168.1.0/24",
                           .proto = TCP, .pi = 1, .pi_a = 80});
    w_rrule(&map, &(rfw_t){.src = {"100.64.0.2/32"}, .dest = "192.168.1.0/24", .proto = UDP, .pi = 2,
                           .pi_a = 5000, .pi_b = 5010});
    w_rrule(&map, &(rfw_t){.src = {"0.0.0.0/0"}, .dest = "0.0.0.0/0", .proto = ALL, .dynamic = true}); /* domains */
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0);
    CHECK(g_nm.routes_total == 8 && g_nm.routes_mine == 6 && g_nm.routes_unsupported == 3);
    CHECK(g_nm.n_routes == 2 && g_nm.routes_truncated == 0);
    /* the other peer's route is kept for the client side; the one without a peer is not usable */
    CHECK(g_nm.n_croutes == 1 && g_nm.croutes_unsupported == 1 && g_nm.croutes_truncated == 0);
    CHECK(g_nm.croutes[0].net == ip("10.0.0.0") && g_nm.croutes[0].prefix == 8 && g_nm.croutes[0].metric == 9999);
    CHECK(!strcmp(g_nm.croutes[0].peer, KEY_A) && g_nm.croutes[0].group == nbl_cr_hash("net-id", 6));
    CHECK(g_nm.routes[0].net == 0 && g_nm.routes[0].prefix == 0 && g_nm.routes[0].masquerade);
    CHECK(g_nm.routes[1].net == ip("192.168.1.0") && g_nm.routes[1].prefix == 24 && g_nm.routes[1].masquerade);
    CHECK(g_nm.rfw_total == 5 && g_nm.rfw_skipped == 1 && g_nm.rfw_malformed == 0 && !g_nm.route_deny_lost);
    CHECK(g_nm.n_route_rules == 5);
    /* the domain rule: any destination of the set of its domains (example.com) */
    CHECK(g_nm.route_rules[4].dmask == 0 && g_nm.route_rules[4].mask == 0 &&
          g_nm.route_rules[4].dset == nbl_nm_dom_set_end(nbl_nm_dom_set_add(0, "example.com", 11)));
    CHECK(g_nm.n_sdroutes == 0);
    CHECK(rrule_is(0, "0.0.0.0", 0, "0.0.0.0", 0, 0, 0, 0, NBL_ACL_ACCEPT));
    CHECK(rrule_is(1, "100.64.0.2", 32, "192.168.1.0", 24, 6, 80, 80, NBL_ACL_ACCEPT));
    CHECK(rrule_is(2, "100.64.0.3", 32, "192.168.1.0", 24, 6, 80, 80, NBL_ACL_ACCEPT));
    CHECK(rrule_is(3, "100.64.0.2", 32, "192.168.1.0", 24, 17, 5000, 5010, NBL_ACL_ACCEPT));
    /* routes do not disturb the inbound rules */
    CHECK(g_nm.n_rules == 0 && g_nm.fw_total == 0);

    /* malformed route rules are skipped, an unreadable DROP disables forwarding */
    w_map_head(&map, 4, "100.64.0.1/16");
    w_route(&map, "192.168.1.0/24", 1, KEY_OWN, false);
    w_rrule(&map, &(rfw_t){.src = {"0.0.0.0/0"}, .dest = "192.168.1.0/24", .proto = ALL});
    w_rrule(&map, &(rfw_t){.dest = "192.168.1.0/24", .proto = ALL});                  /* no source */
    w_rrule(&map, &(rfw_t){.src = {"0.0.0.0/0"}, .proto = ALL});                     /* no destination */
    w_rrule(&map, &(rfw_t){.src = {"0.0.0.0/0"}, .dest = "192.168.1.0", .proto = ALL}); /* no prefix */
    w_rrule(&map, &(rfw_t){.src = {"300.0.0.0/8"}, .dest = "192.168.1.0/24", .proto = ALL});
    w_rrule(&map, &(rfw_t){.src = {"0.0.0.0/0"}, .dest = "192.168.1.0/24", .proto = ICMP, .pi = 1, .pi_a = 80});
    w_rrule(&map, &(rfw_t){.src = {"0.0.0.0/0"}, .dest = "192.168.1.0/24", .proto = CUSTOM}); /* protocol 0 */
    w_rrule(&map, &(rfw_t){.src = {"0.0.0.0/0"}, .dest = "192.168.1.0/24", .proto = 9});
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && g_nm.n_routes == 1);
    CHECK(g_nm.rfw_total == 8 && g_nm.rfw_malformed == 7 && g_nm.n_route_rules == 1 && !g_nm.route_deny_lost);
    w_rrule(&map, &(rfw_t){.src = {"100.64.0.9/32"}, .action = DROP, .dest = "192.168.1.0", .proto = ALL});
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && g_nm.route_deny_lost && g_nm.n_route_rules == 0);

    /* more routes and route rules than fit; a DROP takes the place of an ACCEPT */
    w_map_head(&map, 5, "100.64.0.1/16");
    char net[32];
    for (int i = 0; i < NBL_NM_MAX_ROUTES + 2; i++) {
        snprintf(net, sizeof(net), "10.%d.0.0/16", i);
        w_route(&map, net, 1, KEY_OWN, false);
    }
    for (int i = 0; i < 7; i++) {
        w_rrule(&map, &(rfw_t){.src = {"100.64.0.2/32"}, .dest = "10.0.0.0/8", .proto = TCP, .pi = 1,
                               .pi_a = (uint32_t)(1000 + i)});
    }
    w_rrule(&map, &(rfw_t){.src = {"100.64.0.3/32"}, .action = DROP, .dest = "10.0.0.0/8", .proto = ALL});
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0);
    CHECK(g_nm.n_routes == NBL_NM_MAX_ROUTES && g_nm.routes_truncated == 2);
    CHECK(g_nm.n_route_rules == 6 && g_nm.rfw_truncated == 2 && !g_nm.route_deny_lost);
    CHECK(rrule_is(5, "100.64.0.3", 32, "10.0.0.0", 8, 0, 0, 0, NBL_ACL_DROP));

    /* without a route rule table (routing disabled) route rules are dropped, routes still decoded */
    w_map_head(&map, 6, "100.64.0.1/16");
    w_route(&map, "0.0.0.0/0", 1, KEY_OWN, true);
    w_rrule(&map, &(rfw_t){.src = {"0.0.0.0/0"}, .dest = "0.0.0.0/0", .proto = ALL});
    w_sync(&msg, &map);
    memset(&g_nm, 0, sizeof(g_nm));
    g_nm.own_key = KEY_OWN;
    CHECK(nbl_netmap_decode(msg.b, msg.n, &g_nm) == 0);
    CHECK(g_nm.routes_mine == 1 && g_nm.n_routes == 1 && g_nm.n_route_rules == 0 && g_nm.rfw_truncated == 1);
}

/* Route of another peer with a chosen metric and network ID (NULL: none) */
static void w_croute(buf_t *map, const char *network, int type, const char *peer, int64_t metric, const char *netid)
{
    buf_t m = {.n = 0};
    w_str(&m, 2, network);
    w_int(&m, 3, (uint64_t)type);
    w_str(&m, 4, peer);
    if (metric) {
        w_int(&m, 5, (uint64_t)metric);
    }
    if (netid) {
        w_str(&m, 7, netid);
    }
    w_msg(map, 5, &m);
}

/* Domain route of another peer: NetworkType 3, the placeholder network, domains */
static void w_droute(buf_t *map, const char *const *dom, int n, const char *peer, int64_t metric, const char *netid,
                     bool keep)
{
    buf_t m = {.n = 0};
    w_str(&m, 2, "192.0.2.0/32");
    w_int(&m, 3, 3);
    w_str(&m, 4, peer);
    if (metric) {
        w_int(&m, 5, (uint64_t)metric);
    }
    if (netid) {
        w_str(&m, 7, netid);
    }
    for (int i = 0; i < n; i++) {
        w_str(&m, 8, dom[i]);
    }
    if (keep) {
        w_int(&m, 9, 1);
    }
    w_msg(map, 5, &m);
}

/* Domain routes this device serves (DNS forwarder) and their route firewall rules */
static void w_rrule_dom(buf_t *map, const char *const *dom, int n, const char *src)
{
    buf_t m = {.n = 0};
    w_str(&m, 1, src);
    w_str(&m, 3, "0.0.0.0/0");
    w_int(&m, 4, 1); /* ALL */
    w_int(&m, 6, 1);
    for (int i = 0; i < n; i++) {
        w_str(&m, 7, dom[i]);
    }
    w_msg(map, 10, &m);
}

static void test_sdroutes(void)
{
    static buf_t map, msg;
    const char *a[] = {"*.Example.com", "api.example.org."};
    const char *a_rev[] = {"API.example.org", "*.example.com"};
    const char *b[] = {"other.net"};
    const char *c[] = {"c.net"}, *d[] = {"d.net"}, *e[] = {"e.net"}, *f[] = {"f.net"};
    const char *bad[] = {"not a name"};
    w_map_head(&map, 7, "100.64.0.1/16");
    w_droute(&map, a, 2, KEY_OWN, 0, "web", false);
    w_droute(&map, a_rev, 2, KEY_OWN, 0, "web2", false); /* the same domains: one route */
    w_droute(&map, b, 1, KEY_OWN, 0, "other", false);
    w_droute(&map, bad, 1, KEY_OWN, 0, "bad", false);   /* a bad domain: not served */
    w_droute(&map, c, 1, KEY_OWN, 0, "c", false);
    w_droute(&map, d, 1, KEY_OWN, 0, "d", false);
    w_droute(&map, e, 1, KEY_OWN, 0, "e", false);       /* the fifth: over the limit */
    w_rrule_dom(&map, a_rev, 2, "100.64.0.2/32");
    w_rrule_dom(&map, b, 1, "0.0.0.0/0");
    w_rrule_dom(&map, bad, 1, "0.0.0.0/0");             /* malformed: dropped (and an ACCEPT) */
    w_rrule_dom(&map, f, 0, "0.0.0.0/0");               /* no domains: not applicable */
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0);
    CHECK(g_nm.routes_mine == 7 && g_nm.n_sdroutes == 4 && g_nm.routes_truncated == 2 && g_nm.n_droutes == 0);
    uint32_t sa = nbl_nm_dom_set_end(nbl_nm_dom_set_add(nbl_nm_dom_set_add(0, "*.example.com", 13), "api.example.org", 15));
    uint32_t sb = nbl_nm_dom_set_end(nbl_nm_dom_set_add(0, "other.net", 9));
    CHECK(sa != sb && sa != 0 && g_nm.sdroutes[0].group == sa && g_nm.sdroutes[1].group == sb);
    CHECK(!strcmp(g_nm.droute_pool + g_nm.sdroutes[0].off, "*.example.com") && g_nm.sdroutes[0].n_dom == 2);
    CHECK(!strcmp(g_nm.droute_pool + g_nm.sdroutes[3].off, "d.net"));
    CHECK(g_nm.rfw_total == 4 && g_nm.rfw_skipped == 1 && g_nm.rfw_malformed == 1 && g_nm.n_route_rules == 2);
    CHECK(g_nm.route_rules[0].dset == sa && g_nm.route_rules[0].src == ip("100.64.0.2") &&
          g_nm.route_rules[0].mask == 0xffffffffu && g_nm.route_rules[0].dmask == 0);
    CHECK(g_nm.route_rules[1].dset == sb && g_nm.route_rules[1].mask == 0);
    /* the set does not depend on the order of the domains, and never is 0 */
    CHECK(nbl_nm_dom_set_end(0) != 0);
}

/* The forwarder's DNS messages */
static void test_fwd_dns(void)
{
    uint8_t q[300], r[512];
    char name[NBL_DNS_NAME_CAP];
    uint16_t qt;
    size_t qe;
    int ql = nbl_dns_query(q, sizeof(q), 0x1234, "Api.Example.COM");
    CHECK(ql > 0 && nbl_dns_parse_query(q, (size_t)ql, name, sizeof(name), &qt, &qe) == 0);
    CHECK(!strcmp(name, "api.example.com") && qt == 1 && qe == (size_t)ql);
    /* trailing EDNS record: ignored */
    uint8_t qx[320];
    memcpy(qx, q, (size_t)ql);
    const uint8_t opt[] = {0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0};
    memcpy(qx + ql, opt, sizeof(opt));
    qx[11] = 1;
    CHECK(nbl_dns_parse_query(qx, (size_t)ql + sizeof(opt), name, sizeof(name), &qt, &qe) == 0 && qe == (size_t)ql);
    /* responses, other opcodes, two questions, truncated, compressed name, class CH: not queries */
    uint8_t t[320];
    memcpy(t, q, (size_t)ql);
    t[2] |= 0x80;
    CHECK(nbl_dns_parse_query(t, (size_t)ql, name, sizeof(name), &qt, &qe) < 0);
    memcpy(t, q, (size_t)ql);
    t[2] |= 0x28;
    CHECK(nbl_dns_parse_query(t, (size_t)ql, name, sizeof(name), &qt, &qe) < 0);
    memcpy(t, q, (size_t)ql);
    t[5] = 2;
    CHECK(nbl_dns_parse_query(t, (size_t)ql, name, sizeof(name), &qt, &qe) < 0);
    for (int k = 0; k < ql; k++) {
        CHECK(nbl_dns_parse_query(q, (size_t)k, name, sizeof(name), &qt, &qe) < 0);
    }
    memcpy(t, q, (size_t)ql);
    t[12] = 0xc0;
    CHECK(nbl_dns_parse_query(t, (size_t)ql, name, sizeof(name), &qt, &qe) < 0);
    memcpy(t, q, (size_t)ql);
    t[ql - 1] = 3;
    CHECK(nbl_dns_parse_query(t, (size_t)ql, name, sizeof(name), &qt, &qe) < 0);
    CHECK(nbl_dns_parse_query(q, (size_t)ql, name, 8, &qt, &qe) < 0); /* name does not fit */
    /* the reply: our own answer parser reads it back */
    uint32_t ips[3] = {ip("203.0.113.1"), ip("203.0.113.2"), ip("203.0.113.3")}, got[4];
    int n = 0;
    CHECK(nbl_dns_parse_query(q, (size_t)ql, name, sizeof(name), &qt, &qe) == 0);
    int rl = nbl_dns_reply(r, sizeof(r), q, qe, 0, ips, 3, 60);
    CHECK(rl == ql + 3 * 16);
    CHECK(nbl_dns_answer_all(r, (size_t)rl, q, (size_t)ql, got, 4, &n) == NBL_DNS_ANS_A && n == 3 && got[2] == ips[2]);
    CHECK(r[0] == 0x12 && r[1] == 0x34 && (r[2] & 0x80) && (r[2] & 1) && (r[3] & 0x0f) == 0 && r[7] == 3);
    CHECK(r[ql + 6] == 0 && r[ql + 9] == 60);
    rl = nbl_dns_reply(r, sizeof(r), q, qe, 5, NULL, 0, 60);
    CHECK(rl == ql && (r[3] & 0x0f) == 5 && r[7] == 0);
    CHECK(nbl_dns_answer_all(r, (size_t)rl, q, (size_t)ql, got, 4, &n) == NBL_DNS_ANS_FAIL);
    rl = nbl_dns_reply(r, sizeof(r), q, qe, 0, NULL, 0, 60);
    CHECK(nbl_dns_answer_all(r, (size_t)rl, q, (size_t)ql, got, 4, &n) == NBL_DNS_ANS_NONE);
    CHECK(nbl_dns_reply(r, (size_t)ql + 31, q, qe, 0, ips, 2, 60) < 0); /* does not fit */
    CHECK(nbl_dns_reply(r, (size_t)ql + 32, q, qe, 0, ips, 2, 60) == ql + 32);
    /* matching on the routing peer: "*.x" covers x too */
    CHECK(nbl_dns_fwd_match("*.example.com", "example.com") >= 0);
    CHECK(nbl_dns_fwd_match("*.example.com", "a.b.example.com") >= 0);
    CHECK(nbl_dns_fwd_match("*.example.com", "badexample.com") < 0);
    CHECK(nbl_dns_fwd_match("api.example.com", "api.example.com") >= 0);
    CHECK(nbl_dns_fwd_match("api.example.com", "x.api.example.com") < 0);
    CHECK(nbl_dns_fwd_match("*.", "a") < 0);
}

/* Lazy connections: the account setting, the per-peer state and the peer's version */
static void w_peer_lazy(buf_t *map, const char *key, const char *ip, const char *version, int state)
{
    buf_t m = {.n = 0};
    w_str(&m, 1, key);
    w_str(&m, 2, ip);
    if (version) {
        w_str(&m, 5, version);
    }
    if (state) {
        w_int(&m, 6, (uint64_t)state);
    }
    w_msg(map, 3, &m);
}

static void test_lazy(void)
{
    CHECK(nbl_nm_lazy_supported("0.45.0") && nbl_nm_lazy_supported("0.85.0"));
    CHECK(nbl_nm_lazy_supported("v0.45.1") && nbl_nm_lazy_supported("1.0.0") && nbl_nm_lazy_supported("0.45"));
    CHECK(nbl_nm_lazy_supported("0.85.0+netbird-lite.0.3.0") && nbl_nm_lazy_supported("0.60.0-rc1"));
    CHECK(nbl_nm_lazy_supported("development") && nbl_nm_lazy_supported("dev-abc") && nbl_nm_lazy_supported("ci-1"));
    CHECK(!nbl_nm_lazy_supported("0.44.9") && !nbl_nm_lazy_supported("0.9.0") && !nbl_nm_lazy_supported(""));
    CHECK(!nbl_nm_lazy_supported("a6c5960") && !nbl_nm_lazy_supported("x.y") && !nbl_nm_lazy_supported("0.45.0x"));
    CHECK(!nbl_nm_lazy_supported("0.") && !nbl_nm_lazy_supported(".45") && !nbl_nm_lazy_supported("0.99999999999.0"));

    static buf_t map, msg;
    map.n = 0;
    w_int(&map, 1, 9);
    buf_t pc = {.n = 0};
    w_str(&pc, 1, "100.64.0.1/16");
    w_int(&pc, 6, 1); /* LazyConnectionEnabled */
    w_msg(&map, 2, &pc);
    w_peer_lazy(&map, KEY_A, "100.64.0.2/32", "0.85.0", 0);
    w_peer_lazy(&map, KEY_B, "100.64.0.3/32", "0.40.0", 1);
    w_peer_lazy(&map, KEY_C, "100.64.0.4/32", NULL, 2);
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0);
    CHECK(g_nm.lazy_enabled && g_nm.n_peers == 3);
    CHECK(g_nm.peers[0].lazy_ok && g_nm.peers[0].lazy_state == 0);
    CHECK(!g_nm.peers[1].lazy_ok && g_nm.peers[1].lazy_state == 1);
    CHECK(!g_nm.peers[2].lazy_ok && g_nm.peers[2].lazy_state == 2);
    w_map_head(&map, 10, "100.64.0.1/16");
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && !g_nm.lazy_enabled);
}

/* SyncResponse.sessionExpiresAt (7): absent, explicit zero, a deadline with nanos, a negative
 * value (two's complement varint) */
static void test_session(void)
{
    static buf_t map, msg;
    w_map_head(&map, 1, "100.64.0.1/16");
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && !g_nm.has_session);
    buf_t ts = {.n = 0};
    w_sync(&msg, &map);
    w_msg(&msg, 7, &ts); /* empty Timestamp: seconds = nanos = 0 */
    CHECK(decode(&msg, 8) == 0 && g_nm.has_session && g_nm.session_s == 0 && g_nm.session_ns == 0);
    w_int(&ts, 1, 1800000000);
    w_int(&ts, 2, 500000000);
    w_sync(&msg, &map);
    w_msg(&msg, 7, &ts);
    CHECK(decode(&msg, 8) == 0 && g_nm.has_session && g_nm.session_s == 1800000000 &&
          g_nm.session_ns == 500000000 && g_nm.has_map);
    ts.n = 0;
    w_int(&ts, 1, (uint64_t)(int64_t)-5);
    msg.n = 0;
    w_msg(&msg, 7, &ts); /* no network map at all */
    CHECK(decode(&msg, 8) == 0 && g_nm.has_session && g_nm.session_s == -5 && !g_nm.has_map);
}

static void test_droutes(void)
{
    static buf_t map, msg;
    const char *d1[] = {"*.Example.COM.", "api.example.org"};
    const char *d2[] = {"bad domain"};
    const char *many[NBL_NM_DROUTE_DOMAINS + 1];
    for (int i = 0; i <= NBL_NM_DROUTE_DOMAINS; i++) {
        many[i] = "x.example";
    }
    w_map_head(&map, 7, "100.64.0.1/16");
    w_droute(&map, d1, 2, KEY_A, 100, "web", true);
    w_droute(&map, d1, 2, KEY_B, 50, "web", false);   /* second routing peer: same group */
    w_droute(&map, d1, 1, KEY_A, 0, "web", false);    /* other domains: other group */
    w_droute(&map, d2, 1, KEY_A, 0, "bad", false);    /* not a domain name: not used */
    w_droute(&map, many, NBL_NM_DROUTE_DOMAINS + 1, KEY_A, 0, "many", false); /* too many domains */
    w_droute(&map, d1, 0, KEY_A, 0, "none", false);   /* no domain at all */
    w_droute(&map, d1, 2, KEY_OWN, 0, "mine", false); /* served by this device: not a client route */
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0);
    CHECK(g_nm.n_droutes == 3 && g_nm.droutes_truncated == 2 && g_nm.croutes_unsupported == 1);
    CHECK(g_nm.routes_mine == 1 && g_nm.routes_unsupported == 0 && g_nm.n_croutes == 0);
    /* the own one is served: the forwarder answers for its domains */
    CHECK(g_nm.n_sdroutes == 1 && g_nm.sdroutes[0].n_dom == 2 && g_nm.n_routes == 0);
    const nbl_nm_droute_t *r0 = &g_nm.droutes[0], *r1 = &g_nm.droutes[1], *r2 = &g_nm.droutes[2];
    CHECK(r0->n_dom == 2 && !strcmp(g_nm.droute_pool + r0->off, "*.example.com"));
    CHECK(!strcmp(g_nm.droute_pool + r0->off + strlen("*.example.com") + 1, "api.example.org"));
    CHECK(r0->keep && !r1->keep && r0->metric == 100 && r1->metric == 50 && !strcmp(r1->peer, KEY_B));
    CHECK(r0->group == r1->group && r0->group != r2->group && r2->n_dom == 1);
    CHECK(g_nm.dns_fwd_port == 5353 && !g_nm.droute_via_peer); /* nothing sent: the defaults */
    /* the forwarder port and the account setting */
    w_map_head(&map, 8, "100.64.0.1/16");
    buf_t pc = {.n = 0}, dc = {.n = 0};
    w_str(&pc, 1, "100.64.0.1/16");
    w_int(&pc, 5, 1);
    w_int(&dc, 1, 1);
    w_int(&dc, 4, 22054);
    map.n = 0;
    w_int(&map, 1, 8);
    w_msg(&map, 2, &pc);
    w_msg(&map, 6, &dc);
    w_droute(&map, d1, 1, KEY_A, 0, "web", false);
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && g_nm.dns_fwd_port == 22054 && g_nm.droute_via_peer && g_nm.n_droutes == 1);
    /* a full pool */
    char longd[120];
    memset(longd, 'a', 60);
    strcpy(longd + 60, ".example");
    const char *big[NBL_NM_DROUTE_DOMAINS];
    for (int i = 0; i < NBL_NM_DROUTE_DOMAINS; i++) {
        big[i] = longd;
    }
    w_map_head(&map, 9, "100.64.0.1/16");
    for (int i = 0; i < NBL_NM_MAX_DROUTES; i++) {
        w_droute(&map, big, 2, KEY_A, 0, "big", false);
    }
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && g_nm.droute_pool_len <= sizeof(g_nm.droute_pool));
    CHECK(g_nm.n_droutes + g_nm.droutes_truncated == NBL_NM_MAX_DROUTES && g_nm.droutes_truncated > 0);
    for (int i = 0; i < g_nm.n_droutes; i++) {
        CHECK(!strcmp(g_nm.droute_pool + g_nm.droutes[i].off, longd));
    }

    /* matching names (normalised) against route domains */
    CHECK(nbl_dns_droute_match("*.example.com", "www.example.com") >= 0);
    CHECK(nbl_dns_droute_match("*.example.com", "a.b.example.com") >= 0);
    CHECK(nbl_dns_droute_match("*.example.com", "example.com") < 0);      /* not the apex */
    CHECK(nbl_dns_droute_match("*.example.com", "badexample.com") < 0);
    CHECK(nbl_dns_droute_match("*.example.com", "xexample.com") < 0);
    CHECK(nbl_dns_droute_match("example.com", "example.com") >= 0);
    CHECK(nbl_dns_droute_match("example.com", "www.example.com") < 0);    /* exact only */
    CHECK(nbl_dns_droute_match("example.com", "example.co") < 0);
    CHECK(nbl_dns_droute_match("www.example.com", "www.example.com") >
          nbl_dns_droute_match("*.example.com", "www.example.com"));      /* exact beats a wildcard */
    CHECK(nbl_dns_droute_match("*.a.example.com", "x.a.example.com") >
          nbl_dns_droute_match("*.example.com", "x.a.example.com"));      /* longer wildcard wins */
    CHECK(nbl_dns_droute_match("*.", "x") < 0 && nbl_dns_droute_match("*.", ".") < 0);
}

static void test_croutes(void)
{
    static buf_t map, msg;
    /* decoding */
    w_map_head(&map, 7, "100.64.0.1/16");
    w_croute(&map, "10.1.2.3/24", 1, KEY_A, 100, "lan");      /* host bits cleared */
    w_croute(&map, "10.1.2.0/24", 1, KEY_B, 50, "lan");       /* second routing peer, same network */
    w_croute(&map, "fd00::/64", 2, KEY_A, 0, "v6");           /* IPv6 */
    w_croute(&map, "example.com", 3, KEY_A, 0, "dom");        /* domain route */
    w_croute(&map, "10.9.0.0/16", 1, "short-key", 0, "x");    /* not a key */
    w_croute(&map, "10.8.0.0/16", 1, KEY_A, 0, NULL);         /* no network ID */
    w_route(&map, "192.168.5.0/24", 1, KEY_OWN, false);       /* served by this device */
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0);
    CHECK(g_nm.routes_total == 7 && g_nm.routes_mine == 1 && g_nm.n_routes == 1);
    CHECK(g_nm.n_croutes == 3 && g_nm.croutes_unsupported == 3);
    CHECK(g_nm.croutes[0].net == ip("10.1.2.0") && g_nm.croutes[0].prefix == 24 && g_nm.croutes[0].metric == 100);
    CHECK(g_nm.croutes[0].group == g_nm.croutes[1].group && g_nm.croutes[0].group == nbl_cr_hash("lan", 3));
    CHECK(!strcmp(g_nm.croutes[1].peer, KEY_B) && g_nm.croutes[1].metric == 50);
    CHECK(g_nm.croutes[2].group == NBL_CR_HASH_INIT && g_nm.croutes[2].metric == 0);
    /* more than fit */
    w_map_head(&map, 8, "100.64.0.1/16");
    char net[32];
    for (int i = 0; i < NBL_NM_MAX_CROUTES + 3; i++) {
        snprintf(net, sizeof(net), "10.%d.0.0/16", i);
        w_croute(&map, net, 1, KEY_A, 0, "n");
    }
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && g_nm.n_croutes == NBL_NM_MAX_CROUTES && g_nm.croutes_truncated == 3);

    /* which networks may be used */
    uint32_t on = ip("100.64.0.0"), om = ip("255.255.0.0");
    CHECK(nbl_cr_check(ip("10.0.0.0"), 8, on, om) == NBL_CR_OK);
    CHECK(nbl_cr_check(ip("192.168.7.0"), 24, on, om) == NBL_CR_OK);
    CHECK(nbl_cr_check(ip("192.168.7.7"), 32, on, om) == NBL_CR_OK);
    CHECK(nbl_cr_check(0, 0, on, om) == NBL_CR_EXIT);
    CHECK(nbl_cr_check(ip("0.0.0.0"), 1, on, om) == NBL_CR_TOO_WIDE);
    CHECK(nbl_cr_check(ip("8.0.0.0"), 7, on, om) == NBL_CR_TOO_WIDE);
    CHECK(nbl_cr_check(ip("127.0.0.0"), 8, on, om) == NBL_CR_SPECIAL);
    CHECK(nbl_cr_check(ip("169.254.0.0"), 16, on, om) == NBL_CR_SPECIAL);
    CHECK(nbl_cr_check(ip("224.0.0.0"), 8, on, om) == NBL_CR_SPECIAL);
    CHECK(nbl_cr_check(ip("240.0.0.0"), 8, on, om) == NBL_CR_SPECIAL);
    CHECK(nbl_cr_check(ip("100.64.3.0"), 24, on, om) == NBL_CR_OVERLAY);  /* inside the overlay */
    CHECK(nbl_cr_check(ip("100.0.0.0"), 8, on, om) == NBL_CR_OVERLAY);    /* contains it */
    CHECK(nbl_cr_check(ip("100.65.0.0"), 16, on, om) == NBL_CR_OK);       /* next to it */
    CHECK(nbl_cr_check(ip("100.64.0.0"), 8, 0, 0) == NBL_CR_OK);          /* no overlay yet */

    /* choosing the routing peer: A metric 100, B metric 50 for one network; C for another */
    uint32_t g = nbl_cr_hash("lan", 3), g2 = nbl_cr_hash("other", 5);
    nbl_cr_route_t r[] = {
        {ip("10.1.2.0"), 24, g, 100, 0},
        {ip("10.1.2.0"), 24, g, 50, 1},
        {ip("10.7.0.0"), 16, g2, 0, 2},
        {ip("10.8.0.0"), 16, g2, 0, -1}, /* peer not in the map */
    };
    nbl_cr_peer_t p[3] = {{false, false}, {false, false}, {false, false}};
    nbl_cr_sel_t sel[4];
    int n = nbl_cr_select(r, 4, p, 3, sel, 0, 4, 0);
    CHECK(n == 2 && sel[0].peer == 1 && sel[0].metric == 50 && sel[1].peer == 2 && sel[1].net == ip("10.7.0.0"));
    /* a connected peer beats a lower metric, at once */
    p[0].up = true;
    n = nbl_cr_select(r, 4, p, 3, sel, n, 4, 1000);
    CHECK(n == 2 && sel[0].peer == 0);
    /* both connected: the lower metric wins, at once */
    p[1].up = true;
    n = nbl_cr_select(r, 4, p, 3, sel, n, 4, 2000);
    CHECK(n == 2 && sel[0].peer == 1);
    /* equal metric: a direct peer takes over only after the delay; a tie keeps the current one */
    r[0].metric = 50;
    n = nbl_cr_select(r, 4, p, 3, sel, n, 4, 3000);
    CHECK(sel[0].peer == 1 && sel[0].pend_peer == -1);
    p[0].direct = true;
    n = nbl_cr_select(r, 4, p, 3, sel, n, 4, 4000);
    CHECK(sel[0].peer == 1 && sel[0].pend_peer == 0 && sel[0].pend_since == 4000);
    n = nbl_cr_select(r, 4, p, 3, sel, n, 4, 4000 + NBL_CR_DIRECT_DELAY_MS - 1);
    CHECK(sel[0].peer == 1 && sel[0].pend_peer == 0 && sel[0].pend_since == 4000);
    n = nbl_cr_select(r, 4, p, 3, sel, n, 4, 4000 + NBL_CR_DIRECT_DELAY_MS);
    CHECK(sel[0].peer == 0 && sel[0].pend_peer == -1);
    /* the pending switch is cancelled when the advantage goes away */
    p[1].direct = true;
    p[0].direct = false;
    n = nbl_cr_select(r, 4, p, 3, sel, n, 4, 50000);
    CHECK(sel[0].peer == 0 && sel[0].pend_peer == 1);
    p[1].direct = false;
    n = nbl_cr_select(r, 4, p, 3, sel, n, 4, 50000 + NBL_CR_DIRECT_DELAY_MS);
    CHECK(sel[0].peer == 0 && sel[0].pend_peer == -1);
    /* the chosen peer disappears from the routes: another one is chosen */
    r[0].peer = -1;
    n = nbl_cr_select(r, 4, p, 3, sel, n, 4, 90000);
    CHECK(n == 2 && sel[0].peer == 1);
    /* cap */
    n = nbl_cr_select(r, 4, p, 3, sel, n, 1, 90000);
    CHECK(n == 1 && sel[0].net == ip("10.1.2.0"));

    /* lookup: the longest prefix */
    nbl_cr_sel_t s2[3] = {
        {.net = ip("10.0.0.0"), .prefix = 8, .peer = 0},
        {.net = ip("10.1.0.0"), .prefix = 16, .peer = 1},
        {.net = ip("10.1.2.3"), .prefix = 32, .peer = 2},
    };
    CHECK(nbl_cr_lookup(s2, 3, ip("10.1.2.3")) == 2);
    CHECK(nbl_cr_lookup(s2, 3, ip("10.1.9.9")) == 1);
    CHECK(nbl_cr_lookup(s2, 3, ip("10.200.0.1")) == 0);
    CHECK(nbl_cr_lookup(s2, 3, ip("11.0.0.1")) == -1);
    CHECK(nbl_cr_lookup(s2, 0, ip("10.0.0.1")) == -1);
}

/* DNSConfig (field 6): ServiceEnable=1 CustomZones=3 {Domain=1 Records=2 {Name=1 Type=2 Class=3
 * TTL=4 RData=5} SearchDomainDisabled=3 NonAuthoritative=4} */
static void w_record(buf_t *zone, const char *name, int type, const char *cls, const char *rdata)
{
    buf_t r = {.n = 0};
    w_str(&r, 1, name);
    w_int(&r, 2, (uint64_t)type);
    if (cls) {
        w_str(&r, 3, cls);
    }
    w_int(&r, 4, 300);
    w_str(&r, 5, rdata);
    w_msg(zone, 2, &r);
}

static bool dns_is(const char *name, const char *want)
{
    uint32_t got = 0;
    bool f = nbl_dns_find(g_nm.dns, g_nm.dns_len, g_nm.dns_search, g_nm.n_dns_search, name, &got);
    return want ? f && got == ip(want) : !f;
}

static void test_dns(void)
{
    static buf_t map, msg, dnsc, zone;
    static uint8_t dnsbuf[160];
    w_map_head(&map, 7, "100.64.0.1/16");
    dnsc.n = 0;
    w_int(&dnsc, 1, 1);
    /* the peer zone */
    zone.n = 0;
    w_str(&zone, 1, "NetBird.Selfhosted.");
    w_record(&zone, "cinnabar.netbird.selfhosted.", 1, "IN", "100.64.0.2");
    w_record(&zone, "Halite.netbird.selfhosted.", 1, "IN", "100.64.0.3");
    w_record(&zone, "v6.netbird.selfhosted.", 28, "IN", "fd00::1");         /* AAAA: skipped */
    w_record(&zone, "bad.netbird.selfhosted.", 1, "IN", "100.64.0.300");    /* bad address */
    w_record(&zone, "bad two.netbird.selfhosted.", 1, "IN", "100.64.0.4");  /* bad name */
    w_record(&zone, "net.netbird.selfhosted.", 1, "IN", "100.64.0.0/16");   /* not an address */
    w_record(&zone, "noclass.netbird.selfhosted.", 1, NULL, "100.64.0.5");
    w_msg(&dnsc, 3, &zone);
    /* a dashboard zone without search domain, and a CNAME */
    zone.n = 0;
    w_str(&zone, 1, "lab.example.");
    w_record(&zone, "printer.lab.example.", 1, "IN", "192.168.1.9");
    w_record(&zone, "www.lab.example.", 5, "IN", "printer.lab.example.");
    w_int(&zone, 3, 1);
    w_int(&zone, 4, 1);
    w_msg(&dnsc, 3, &zone);
    w_msg(&map, 6, &dnsc);
    w_sync(&msg, &map);
    g_nm.dns = dnsbuf;
    g_nm.dns_cap = sizeof(dnsbuf);
    CHECK(decode(&msg, 8) == 0);
    CHECK(g_nm.has_dns && g_nm.dns_enabled && g_nm.dns_zones == 2);
    CHECK(g_nm.dns_records == 4 && g_nm.dns_other == 2 && g_nm.dns_bad == 3 && g_nm.dns_truncated == 0);
    CHECK(g_nm.n_dns_search == 1 && !strcmp(g_nm.dns_search[0], "netbird.selfhosted"));
    CHECK(dns_is("cinnabar", "100.64.0.2"));
    CHECK(dns_is("CINNABAR.netbird.selfhosted", "100.64.0.2"));
    CHECK(dns_is("cinnabar.netbird.selfhosted.", "100.64.0.2"));
    CHECK(dns_is("halite", "100.64.0.3"));
    CHECK(dns_is("noclass", "100.64.0.5"));
    CHECK(dns_is("printer.lab.example", "192.168.1.9"));
    CHECK(dns_is("printer", NULL));        /* search domain disabled for lab.example */
    CHECK(dns_is("cinnabar.", NULL));      /* a final dot: no search */
    CHECK(dns_is("cinnabar.other", NULL));
    CHECK(dns_is("v6", NULL) && dns_is("bad", NULL) && dns_is("", NULL) && dns_is(".", NULL));
    CHECK(dns_is("cinnabar..netbird.selfhosted", NULL) && dns_is("a b", NULL));
    CHECK(dns_is("100.64.0.2", NULL) && dns_is("tunnel.example.com", NULL));

    /* a table that is too small keeps the records that fit */
    g_nm.dns = dnsbuf;
    g_nm.dns_cap = 40;
    CHECK(decode(&msg, 8) == 0 && g_nm.dns_records == 1 && g_nm.dns_truncated == 3 && g_nm.dns_len <= 40);
    CHECK(dns_is("cinnabar", "100.64.0.2") && dns_is("halite", NULL));

    /* DNS management disabled for this peer (ServiceEnable false): no names */
    w_map_head(&map, 8, "100.64.0.1/16");
    buf_t d2 = {.n = 0};
    w_msg(&d2, 3, &zone);
    w_msg(&map, 6, &d2);
    w_sync(&msg, &map);
    g_nm.dns = dnsbuf;
    g_nm.dns_cap = sizeof(dnsbuf);
    CHECK(decode(&msg, 8) == 0 && g_nm.has_dns && !g_nm.dns_enabled && g_nm.dns_records == 0 && g_nm.dns_len == 0);

    /* no buffer: zones are counted, no records kept */
    w_map_head(&map, 9, "100.64.0.1/16");
    w_msg(&map, 6, &dnsc);
    w_sync(&msg, &map);
    g_nm.dns = NULL;
    CHECK(decode(&msg, 8) == 0 && g_nm.dns_enabled && g_nm.dns_zones == 2 && g_nm.dns_records == 0);
}

/* NameServerGroup: NameServers=1 {IP=1 NSType=2 Port=3} Primary=2 Domains=3 SearchDomainsEnabled=4 */
static void w_ns(buf_t *g, const char *ip, int type, int port)
{
    buf_t n = {.n = 0};
    w_str(&n, 1, ip);
    w_int(&n, 2, (uint64_t)type);
    w_int(&n, 3, (uint64_t)port);
    w_msg(g, 1, &n);
}

static void test_dns_ns(void)
{
    static buf_t map, msg, dnsc, g;
    w_map_head(&map, 10, "100.64.0.1/16");
    dnsc.n = 0;
    w_int(&dnsc, 1, 1);
    g.n = 0; /* primary: two servers, one IPv6 */
    w_ns(&g, "1.1.1.1", 1, 53);
    w_ns(&g, "2606:4700::1111", 1, 53);
    w_ns(&g, "8.8.8.8", 1, 0);
    w_int(&g, 2, 1);
    w_msg(&dnsc, 2, &g);
    g.n = 0; /* match domains, search on */
    w_ns(&g, "100.64.0.9", 1, 5353);
    w_str(&g, 3, "Corp.Example.");
    w_str(&g, 3, "lab.corp.example");
    w_int(&g, 4, 1);
    w_msg(&dnsc, 2, &g);
    g.n = 0; /* the longer domain of another group wins */
    w_ns(&g, "100.64.0.10", 1, 53);
    w_str(&g, 3, "dev.lab.corp.example");
    w_msg(&dnsc, 2, &g);
    g.n = 0; /* unusable: TCP only */
    w_ns(&g, "9.9.9.9", 2, 53);
    w_str(&g, 3, "tcp.example");
    w_msg(&dnsc, 2, &g);
    g.n = 0; /* unusable: neither primary nor domains */
    w_ns(&g, "9.9.9.9", 1, 53);
    w_msg(&dnsc, 2, &g);
    g.n = 0; /* unusable: an empty domain */
    w_ns(&g, "9.9.9.9", 1, 53);
    w_str(&g, 3, "");
    w_msg(&dnsc, 2, &g);
    w_msg(&map, 6, &dnsc);
    w_sync(&msg, &map);
    g_nm.dns = NULL;
    CHECK(decode(&msg, 8) == 0);
    CHECK(g_nm.ns_total == 6 && g_nm.n_ns == 3 && g_nm.ns_unusable == 3 && g_nm.ns_truncated == 0);
    CHECK(g_nm.ns[0].primary && g_nm.ns[0].n_ip == 2 && g_nm.ns[0].ip[1] == ip("8.8.8.8") && g_nm.ns[0].port[1] == 53);
    CHECK(!g_nm.ns[1].primary && g_nm.ns[1].search && g_nm.ns[1].port[0] == 5353 && g_nm.ns[1].n_domain == 2);
    CHECK(!strcmp(g_nm.ns[1].domain[0], "corp.example"));
    CHECK(nbl_dns_ns_pick(g_nm.ns, g_nm.n_ns, "corp.example", false) == 1);
    CHECK(nbl_dns_ns_pick(g_nm.ns, g_nm.n_ns, "a.b.corp.example", false) == 1);
    CHECK(nbl_dns_ns_pick(g_nm.ns, g_nm.n_ns, "x.lab.corp.example", false) == 1);
    CHECK(nbl_dns_ns_pick(g_nm.ns, g_nm.n_ns, "x.dev.lab.corp.example", false) == 2);
    CHECK(nbl_dns_ns_pick(g_nm.ns, g_nm.n_ns, "notcorp.example", false) == -1);
    CHECK(nbl_dns_ns_pick(g_nm.ns, g_nm.n_ns, "example.com", false) == -1);
    CHECK(nbl_dns_ns_pick(g_nm.ns, g_nm.n_ns, "example.com", true) == 0);

    /* DNS management disabled: no groups either */
    w_map_head(&map, 11, "100.64.0.1/16");
    buf_t d2 = {.n = 0};
    w_msg(&d2, 2, &g);
    w_msg(&map, 6, &d2);
    w_sync(&msg, &map);
    CHECK(decode(&msg, 8) == 0 && g_nm.n_ns == 0);

    /* queries and answers */
    uint8_t q[160], a[600];
    int ql = nbl_dns_query(q, sizeof(q), 0xbeef, "Www.corp.example");
    CHECK(ql == 12 + 18 + 4 && q[0] == 0xbe && q[1] == 0xef && q[2] == 1 && q[5] == 1 && q[12] == 3 && q[16] == 4);
    CHECK(nbl_dns_query(q, sizeof(q), 1, "a..b") < 0 && nbl_dns_query(q, 20, 1, "corp.example") < 0);
    ql = nbl_dns_query(q, sizeof(q), 0xbeef, "www.corp.example");
    /* response: header, question (other case), CNAME (compressed), A */
    size_t n = 0;
    memcpy(a, q, (size_t)ql);
    a[2] = 0x81;
    a[3] = 0x80;
    a[7] = 2;
    a[13] = 'W';
    n = (size_t)ql;
    const uint8_t cname[] = {0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, 'h', 0xc0, 16};
    memcpy(a + n, cname, sizeof(cname));
    n += sizeof(cname);
    const uint8_t arec[] = {0xc0, 28, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 1, 2, 3};
    memcpy(a + n, arec, sizeof(arec));
    n += sizeof(arec);
    uint32_t got = 0;
    CHECK(nbl_dns_answer(a, n, q, (size_t)ql, &got) == NBL_DNS_ANS_A && got == ip("10.1.2.3"));
    for (size_t cut = 0; cut < n; cut++) {
        CHECK(nbl_dns_answer(a, cut, q, (size_t)ql, &got) != NBL_DNS_ANS_A); /* truncated: never an address */
    }
    a[1] ^= 1; /* other ID */
    CHECK(nbl_dns_answer(a, n, q, (size_t)ql, &got) == NBL_DNS_ANS_FAIL);
    a[1] ^= 1;
    a[14] = 'x'; /* other question */
    CHECK(nbl_dns_answer(a, n, q, (size_t)ql, &got) == NBL_DNS_ANS_FAIL);
    a[14] = 'w';
    a[3] = 0x83; /* NXDOMAIN */
    CHECK(nbl_dns_answer(a, n, q, (size_t)ql, &got) == NBL_DNS_ANS_NONE);
    a[3] = 0x82; /* SERVFAIL */
    CHECK(nbl_dns_answer(a, n, q, (size_t)ql, &got) == NBL_DNS_ANS_FAIL);
    a[3] = 0x80;
    a[7] = 1; /* only the CNAME: no address */
    CHECK(nbl_dns_answer(a, n, q, (size_t)ql, &got) == NBL_DNS_ANS_NONE);
    a[7] = 2;
    a[2] = 0x83; /* truncated (TC) */
    CHECK(nbl_dns_answer(a, n, q, (size_t)ql, &got) == NBL_DNS_ANS_FAIL);
    a[2] = 0x01; /* a query, not a response */
    CHECK(nbl_dns_answer(a, n, q, (size_t)ql, &got) == NBL_DNS_ANS_FAIL);
    a[2] = 0x81;
    a[ql] = 0x80; /* a reserved label type */
    CHECK(nbl_dns_answer(a, n, q, (size_t)ql, &got) == NBL_DNS_ANS_FAIL);
    a[ql] = 0xc0;

    /* all addresses: CNAME, A, the same A again, another A */
    const uint8_t arec2[] = {0xc0, 28, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 1, 2, 4};
    memcpy(a + n, arec, sizeof(arec));
    n += sizeof(arec);
    memcpy(a + n, arec2, sizeof(arec2));
    n += sizeof(arec2);
    a[7] = 4;
    uint32_t all[4];
    int na = -1;
    CHECK(nbl_dns_answer_all(a, n, q, (size_t)ql, all, 4, &na) == NBL_DNS_ANS_A && na == 2);
    CHECK(all[0] == ip("10.1.2.3") && all[1] == ip("10.1.2.4"));
    CHECK(nbl_dns_answer_all(a, n, q, (size_t)ql, all, 1, &na) == NBL_DNS_ANS_A && na == 1); /* cap */
    for (size_t cut = 0; cut < n; cut++) {
        nbl_dns_ans_t r = nbl_dns_answer_all(a, cut, q, (size_t)ql, all, 4, &na);
        CHECK(r != NBL_DNS_ANS_A || (na >= 1 && na <= 2 && all[0] == ip("10.1.2.3")));
    }
    a[3] = 0x83;
    CHECK(nbl_dns_answer_all(a, n, q, (size_t)ql, all, 4, &na) == NBL_DNS_ANS_NONE && na == 0);
}

int main(void)
{
    test_parsers();
    test_rule_basic();
    test_rule_ports();
    test_rule_malformed();
    test_rule_prefixes();
    test_rule_truncation();
    test_peers();
    test_config();
    test_routes();
    test_croutes();
    test_droutes();
    test_lazy();
    test_session();
    test_sdroutes();
    test_fwd_dns();
    test_dns();
    test_dns_ns();
    printf("test_rules: %d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
