// SPDX-License-Identifier: Apache-2.0
// NetBird names on the device: the table of the last network map, nbl_dns_lookup() and the lwIP
// resolve hook, which makes getaddrinfo() (and everything built on it) find NetBird names, ask the
// dashboard's nameserver groups (CONFIG_NBL_DNS_NAMESERVERS) for their domains, and ask the
// routing peer of a domain route (CONFIG_NBL_DOMAIN_ROUTES) for its domains.
#include "sdkconfig.h"

#if CONFIG_NBL_DNS
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/api.h"
#include "lwip/ip_addr.h"
#include "lwip/sockets.h"
#include "nbl_croute.h"
#include "nbl_dns.h"
#include "nbl_dns_esp.h"
#include "nbl_events.h"
#include "nbl_wg.h"
#include "netbird_lite.h"

static const char *TAG = "nbl_dns";

#if CONFIG_NBL_DNS_NAMESERVERS
#define USE_NS 1
#else
#define USE_NS 0
#endif
#if CONFIG_NBL_DNS_PRIMARY
#define USE_PRIMARY 1
#else
#define USE_PRIMARY 0
#endif
#if defined(CONFIG_NBL_DOMAIN_ROUTES) && CONFIG_NBL_DOMAIN_ROUTES
#define USE_DR 1
#define DR_MAX_IPS 16 /* addresses taken from one answer */
#else
#define USE_DR 0
#endif
#define SERVER_NAMES 8

typedef struct {
    int n_ns;
    nbl_dns_ns_t ns[NBL_DNS_NS_GROUPS];
    int n_search;
    char search[NBL_NM_DNS_ZONES][NBL_DNS_NAME_CAP];
#if USE_DR
    bool dr_on;      /* domain routes are resolved by their routing peers (account setting) */
    uint16_t dr_port;
    int n_dr;
    nbl_nm_droute_t dr[NBL_NM_MAX_DROUTES];
    char dr_pool[NBL_NM_DROUTE_POOL];
#endif
    size_t len;
    uint8_t rec[];
} table_t;

static SemaphoreHandle_t s_mu;
static table_t *s_tab;
/* NetBird's own servers: never sent to a domain route's routing peer (the official client
 * resolves them first, from its management cache), so a route cannot cut the device off. */
static char s_servers[SERVER_NAMES][NBL_DNS_NAME_CAP];
static int s_n_servers;

void nbl_dns_init(void)
{
    if (!s_mu) {
        s_mu = xSemaphoreCreateMutex();
    }
#if !(CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_CUSTOM || CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_DEFAULT)
    ESP_LOGI(TAG, "NetBird names via nbl_dns_lookup() only: for getaddrinfo() set "
                  "CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_CUSTOM");
#endif
}

static bool same(const table_t *a, const table_t *b)
{
    return a && b && a->len == b->len && a->n_search == b->n_search && !memcmp(a->rec, b->rec, a->len) &&
           !memcmp(a->search, b->search, sizeof(a->search)) && a->n_ns == b->n_ns &&
           !memcmp(a->ns, b->ns, sizeof(a->ns))
#if USE_DR
           && a->dr_on == b->dr_on && a->dr_port == b->dr_port && a->n_dr == b->n_dr &&
           !memcmp(a->dr, b->dr, sizeof(a->dr)) && !memcmp(a->dr_pool, b->dr_pool, sizeof(a->dr_pool))
#endif
        ;
}

void nbl_dns_set_servers(const char *const *names, int n)
{
    if (!s_mu) {
        return;
    }
    xSemaphoreTake(s_mu, portMAX_DELAY);
    s_n_servers = 0;
    for (int i = 0; i < n && s_n_servers < SERVER_NAMES; i++) {
        if (names[i] && nbl_dns_norm(names[i], strlen(names[i]), s_servers[s_n_servers], NBL_DNS_NAME_CAP, NULL) > 0) {
            s_n_servers++;
        }
    }
    xSemaphoreGive(s_mu);
}

void nbl_dns_publish(const nbl_netmap_t *nm)
{
    if (!s_mu) {
        return;
    }
    table_t *t = calloc(1, sizeof(*t) + nm->dns_len);
    if (!t) {
        ESP_LOGW(TAG, "Out of memory for %u bytes of DNS records: previous names kept", (unsigned)nm->dns_len);
        return;
    }
    t->n_ns = nm->n_ns;
    memcpy(t->ns, nm->ns, sizeof(t->ns));
    t->n_search = nm->n_dns_search;
    memcpy(t->search, nm->dns_search, sizeof(t->search));
    t->len = nm->dns_len;
    memcpy(t->rec, nm->dns, nm->dns_len);
#if USE_DR
    t->dr_on = nm->droute_via_peer;
    t->dr_port = nm->dns_fwd_port;
    t->n_dr = nm->n_droutes;
    memcpy(t->dr, nm->droutes, sizeof(t->dr));
    memcpy(t->dr_pool, nm->droute_pool, nm->droute_pool_len);
#endif
    xSemaphoreTake(s_mu, portMAX_DELAY);
    table_t *old = s_tab;
    bool changed = !same(old, t);
    s_tab = t;
    xSemaphoreGive(s_mu);
    free(old);
    if (!changed) {
        return;
    }
    if (!nm->dns_enabled) {
        ESP_LOGI(TAG, "DNS %s for this peer: no NetBird names", nm->has_dns ? "management disabled" : "not configured");
        return;
    }
    ESP_LOGI(TAG, "%d NetBird name(s) from %d zone(s), search domain %s%s", nm->dns_records, nm->dns_zones,
             t->n_search ? t->search[0] : "none", t->n_search > 1 ? " and more" : "");
    if (nm->dns_truncated) {
        ESP_LOGW(TAG, "%d name(s) did not fit into CONFIG_NBL_DNS_TABLE_SIZE (%d bytes): not resolved",
                 nm->dns_truncated, CONFIG_NBL_DNS_TABLE_SIZE);
    }
    for (int i = 0; i < t->n_ns; i++) {
        const nbl_dns_ns_t *g = &t->ns[i];
        char ip[16];
        struct in_addr a0 = {.s_addr = g->ip[0]};
        inet_ntoa_r(a0, ip, sizeof(ip));
        bool used = USE_NS && (g->n_domain || USE_PRIMARY);
        ESP_LOGI(TAG, "Nameservers %s:%u%s for %s%s%s%s", ip, g->port[0], g->n_ip > 1 ? " and more" : "",
                 g->n_domain ? g->domain[0] : "", g->n_domain > 1 ? " and more" : "",
                 g->primary ? (g->n_domain ? ", primary" : "all names (primary)") : "", used ? "" : ": not used");
    }
    if (nm->ns_unusable || nm->ns_truncated) {
        ESP_LOGI(TAG, "Nameserver groups: %d without an IPv4 UDP server or domain, %d entries over the limits",
                 nm->ns_unusable, nm->ns_truncated);
    }
    if (nm->dns_other || nm->dns_bad) {
        ESP_LOGI(TAG, "Skipped: %d record(s) other than A, %d unreadable", nm->dns_other, nm->dns_bad);
    }
}

esp_err_t nbl_dns_lookup(const char *name, uint32_t *ip4)
{
    if (!name || !ip4) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_mu) {
        return ESP_ERR_NOT_FOUND;
    }
    bool found = false;
    xSemaphoreTake(s_mu, portMAX_DELAY);
    if (s_tab) {
        found = nbl_dns_find(s_tab->rec, s_tab->len, s_tab->search, s_tab->n_search, name, ip4);
    }
    xSemaphoreGive(s_mu);
    return found ? ESP_OK : ESP_ERR_NOT_FOUND;
}

#if CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_CUSTOM || CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_DEFAULT
#if CONFIG_NBL_DNS_NAMESERVERS || USE_DR
typedef struct {
    uint8_t q[NBL_DNS_NAME_CAP + 18];
    uint8_t a[512];
} io_t;

/* Asks one server for the A records of name: the query is sent again every resend_us until
 * timeout_us. Up to cap addresses into out[], *n of them. */
static nbl_dns_ans_t ask(io_t *w, uint32_t ip, uint16_t port, const char *name, int64_t timeout_us,
                         int64_t resend_us, uint32_t *out, int cap, int *n, bool *replied)
{
    *n = 0;
    if (replied) {
        *replied = false;
    }
    int ql = nbl_dns_query(w->q, sizeof(w->q), (uint16_t)esp_random(), name);
    int s = ql < 0 ? -1 : socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) {
        return NBL_DNS_ANS_FAIL;
    }
    nbl_dns_ans_t r = NBL_DNS_ANS_FAIL;
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = ip};
    struct timeval tv = {.tv_sec = 0, .tv_usec = 250 * 1000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int64_t now = esp_timer_get_time(), end = now + timeout_us, next = now;
    while (r == NBL_DNS_ANS_FAIL && (now = esp_timer_get_time()) < end) {
        if (now >= next) {
            next = now + resend_us;
            if (sendto(s, w->q, (size_t)ql, 0, (struct sockaddr *)&to, sizeof(to)) != ql) {
                continue; /* no route or buffer yet: the next round tries again */
            }
        }
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        int k = recvfrom(s, w->a, sizeof(w->a), 0, (struct sockaddr *)&from, &fl);
        if (k > 0 && from.sin_addr.s_addr == ip && from.sin_port == to.sin_port) {
            if (replied) {
                *replied = true; /* reachable, whatever it says (SERVFAIL, truncated) */
            }
            r = nbl_dns_answer_all(w->a, (size_t)k, w->q, (size_t)ql, out, cap, n); /* others: keep waiting */
        }
    }
    close(s);
    return r;
}
#endif

#if CONFIG_NBL_DNS_NAMESERVERS
#define NS_TIMEOUT_US (2 * 1000 * 1000) /* per server */
#define NS_CANDIDATES 4                 /* names x groups tried for one lookup */

typedef struct {
    uint32_t ip[NBL_DNS_NS_SERVERS];
    uint16_t port[NBL_DNS_NS_SERVERS];
    int n_ip;
    bool match;                      /* a match-domain group: its NXDOMAIN is the answer */
    char name[NBL_DNS_NAME_CAP];
} cand_t;

typedef struct {
    io_t io;
    cand_t c[NS_CANDIDATES];
    int n;
} work_t;

static void add_cand(work_t *w, const table_t *t, int g, const char *name, bool match)
{
    if (g < 0 || w->n == NS_CANDIDATES) {
        return;
    }
    cand_t *c = &w->c[w->n++];
    memcpy(c->ip, t->ns[g].ip, sizeof(c->ip));
    memcpy(c->port, t->ns[g].port, sizeof(c->port));
    c->n_ip = t->ns[g].n_ip;
    c->match = match;
    strlcpy(c->name, name, sizeof(c->name));
}

/* Which groups to ask, decided under the mutex: the network I/O runs without it. */
static void plan(work_t *w, const char *name)
{
    char q[NBL_DNS_NAME_CAP], full[NBL_DNS_NAME_CAP];
    bool fqdn;
    int ql = nbl_dns_norm(name, strlen(name), q, sizeof(q), &fqdn);
    if (ql < 0 || !s_mu) {
        return;
    }
    xSemaphoreTake(s_mu, portMAX_DELAY);
    const table_t *t = s_tab;
    if (t && t->n_ns) {
        int g = nbl_dns_ns_pick(t->ns, t->n_ns, q, false);
        if (g < 0 && !fqdn && !strchr(q, '.')) {
            /* a single label: the domains of groups with SearchDomainsEnabled are search domains */
            for (int i = 0; i < t->n_ns; i++) {
                for (int d = 0; t->ns[i].search && d < t->ns[i].n_domain; d++) {
                    size_t dl = strlen(t->ns[i].domain[d]);
                    if ((size_t)ql + 1 + dl < sizeof(full)) {
                        memcpy(full, q, (size_t)ql);
                        full[ql] = '.';
                        memcpy(full + ql + 1, t->ns[i].domain[d], dl + 1);
                        add_cand(w, t, i, full, false);
                    }
                }
            }
        }
        if (g >= 0) {
            add_cand(w, t, g, q, true);
        } else if (USE_PRIMARY) {
            add_cand(w, t, nbl_dns_ns_pick(t->ns, t->n_ns, q, true), q, false);
        }
    }
    xSemaphoreGive(s_mu);
}

/* Nameserver group health, as the official client reports it: an event when none of a group's
 * servers answers, and one when it answers again. Keyed by the group's first server, so it
 * survives a new network map with the same group. */
#define NS_HEALTH 8
#define NS_DOWN_US (30LL * 1000000) /* failing this long (and twice) before it is reported */
static struct {
    uint32_t key;     /* hash of the group's servers, 0 = free */
    bool down;
    uint8_t fails;
    int64_t fail_since;
    uint32_t used;    /* for replacing the least recently used entry */
} s_health[NS_HEALTH];
static uint32_t s_health_clock;
static portMUX_TYPE s_health_lock = portMUX_INITIALIZER_UNLOCKED;

/* Nameserver group health, as the official client reports it: an event when none of the group's
 * servers replied to queries for NS_DOWN_US (one lost datagram is no outage), and one when a
 * server replies again. Keyed by all of the group's servers, so it survives a new map. */
static void ns_health(const cand_t *c, bool answered)
{
    if (!c->n_ip) {
        return;
    }
    uint32_t key = 2166136261u;
    for (int k = 0; k < c->n_ip; k++) {
        key = (key ^ c->ip[k]) * 16777619u;
        key = (key ^ c->port[k]) * 16777619u;
    }
    key |= 1; /* never 0 */
    int64_t now = esp_timer_get_time();
    bool changed = false;
    taskENTER_CRITICAL(&s_health_lock);
    int e = -1, victim = 0;
    for (int i = 0; i < NS_HEALTH && e < 0; i++) {
        if (s_health[i].key == key) {
            e = i;
        } else if (s_health[i].used < s_health[victim].used) {
            victim = i;
        }
    }
    if (e < 0 && !answered) {
        e = victim;
        s_health[e] = (__typeof__(s_health[0])){.key = key};
    }
    if (e >= 0) {
        s_health[e].used = ++s_health_clock;
        if (answered) {
            changed = s_health[e].down;
            s_health[e].down = false;
            s_health[e].fails = 0;
            s_health[e].fail_since = 0;
        } else if (!s_health[e].down) {
            if (!s_health[e].fails++) {
                s_health[e].fail_since = now;
            }
            if (s_health[e].fails >= 2 && now - s_health[e].fail_since >= NS_DOWN_US) {
                s_health[e].down = changed = true;
            }
        }
    }
    taskEXIT_CRITICAL(&s_health_lock);
    if (!changed) {
        return;
    }
    char ups[96];
    size_t o = 0;
    ups[0] = 0;
    for (int k = 0; k < c->n_ip && o + 24 < sizeof(ups); k++) {
        const uint8_t *b = (const uint8_t *)&c->ip[k];
        o += (size_t)snprintf(ups + o, sizeof(ups) - o, "%s%u.%u.%u.%u:%u", k ? "," : "", b[0], b[1], b[2], b[3],
                              c->port[k]);
    }
    if (answered) {
        ESP_LOGI(TAG, "Nameservers %s answer again", ups);
        nbl_event_post(NBL_EVT_DNS_RECOVERED, "DNS servers are reachable again.", "upstreams=%s", ups);
    } else {
        ESP_LOGW(TAG, "Nameservers %s do not answer", ups);
        nbl_event_post(NBL_EVT_DNS_UNREACHABLE,
                       "Unable to reach one or more DNS servers. This might affect your ability to connect to "
                       "some services.",
                       "upstreams=%s", ups);
    }
}

/* NBL_DNS_ANS_A: *ip found. NBL_DNS_ANS_NONE: a match-domain group says the name does not exist.
 * NBL_DNS_ANS_FAIL: no group for the name, or none answered: the normal DNS decides. */
static nbl_dns_ans_t ns_resolve(const char *name, uint32_t *ip)
{
    work_t *w = calloc(1, sizeof(*w));
    if (!w) {
        return NBL_DNS_ANS_FAIL;
    }
    plan(w, name);
    nbl_dns_ans_t res = NBL_DNS_ANS_FAIL;
    for (int i = 0; i < w->n && res == NBL_DNS_ANS_FAIL; i++) {
        const cand_t *c = &w->c[i];
        bool answered = false;
        for (int k = 0; k < c->n_ip; k++) {
            int n;
            bool replied;
            nbl_dns_ans_t r =
                ask(&w->io, c->ip[k], c->port[k], c->name, NS_TIMEOUT_US, NS_TIMEOUT_US, ip, 1, &n, &replied);
            answered |= replied;
            if (r == NBL_DNS_ANS_NONE && c->match) {
                res = r; /* final for a match domain; for a search domain or the primary group: next */
            } else if (r == NBL_DNS_ANS_A) {
                res = r;
            }
            if (r != NBL_DNS_ANS_FAIL) {
                break; /* the server answered: no other server of the group is asked */
            }
        }
        ns_health(c, answered);
    }
    free(w);
    return res;
}
#endif

#if USE_DR
#define DR_TIMEOUT_US (8 * 1000 * 1000) /* as the official client's DNS route handler */
#define DR_RESEND_US (2 * 1000 * 1000)

/* A domain route for name: asks its routing peer's DNS forwarder (through the tunnel) and sends
 * the addresses of the answer through that peer. 0: no domain route for the name; 1: *ip;
 * -1: the name does not resolve or the routing peer did not answer (no other server is asked,
 * as on the official client). */
static int dr_resolve(const char *name, uint32_t *ip)
{
    char q[NBL_DNS_NAME_CAP];
    int ql = nbl_dns_norm(name, strlen(name), q, sizeof(q), NULL);
    if (ql < 0 || !s_mu) {
        return 0;
    }
    int best = -1;
    uint32_t group = 0;
    bool keep = false;
    uint16_t port = 0;
    xSemaphoreTake(s_mu, portMAX_DELAY);
    const table_t *t = s_tab;
    bool server = false;
    for (int i = 0; i < s_n_servers && !server; i++) {
        server = !strcmp(s_servers[i], q);
    }
    for (int i = 0; t && t->dr_on && !server && i < t->n_dr; i++) {
        const char *d = t->dr_pool + t->dr[i].off;
        for (int k = 0; k < t->dr[i].n_dom; k++, d += strlen(d) + 1) {
            int sc = nbl_dns_droute_match(d, q);
            if (sc > best) {
                best = sc;
                group = t->dr[i].group;
                keep = t->dr[i].keep;
                port = t->dr_port;
            }
        }
    }
    xSemaphoreGive(s_mu);
    if (best < 0) {
        return 0;
    }
    uint32_t peer;
    if (!nbl_wg_droute_peer(group, &peer)) {
        ESP_LOGW(TAG, "%s: domain route without a routing peer", q);
        return -1;
    }
    io_t *w = calloc(1, sizeof(*w));
    uint32_t ips[DR_MAX_IPS];
    int n = 0;
    nbl_dns_ans_t r = w ? ask(w, peer, port, q, DR_TIMEOUT_US, DR_RESEND_US, ips, DR_MAX_IPS, &n, NULL) : NBL_DNS_ANS_FAIL;
    free(w);
    if (r != NBL_DNS_ANS_A) {
        ESP_LOGW(TAG, "%s: %s from the routing peer's DNS forwarder", q,
                 r == NBL_DNS_ANS_NONE ? "no address" : "no answer");
        return -1;
    }
    if (!nbl_wg_droute_add(group, nbl_cr_hash(q, (size_t)ql), ips, n, keep)) {
        ESP_LOGW(TAG, "%s: the domain route is gone", q);
    }
    ESP_LOGD(TAG, "%s: %d address(es) via the domain route", q, n);
    *ip = ips[0];
    return 1;
}
#endif

/* Called by netconn_gethostbyname() (getaddrinfo, gethostbyname) in the caller's task: domain
 * routes, NetBird names, then the nameserver group for the name's domain (the official client's
 * order). Names without an answer from them go on to the normal DNS servers, so the management
 * and relay servers stay reachable. */
int lwip_hook_netconn_external_resolve(const char *name, ip_addr_t *addr, u8_t addrtype, err_t *err)
{
    uint32_t ip;
    if (addrtype == NETCONN_DNS_IPV6) {
        return 0;
    }
#if USE_DR
    int d = dr_resolve(name, &ip);
    if (d < 0) {
        *err = ERR_VAL;
        return 1;
    }
    if (d == 0 && nbl_dns_lookup(name, &ip) != ESP_OK) {
#else
    if (nbl_dns_lookup(name, &ip) != ESP_OK) {
#endif
#if CONFIG_NBL_DNS_NAMESERVERS
        nbl_dns_ans_t r = ns_resolve(name, &ip);
        if (r == NBL_DNS_ANS_NONE) {
            *err = ERR_VAL; /* the group's server says it does not exist, as the official client */
            return 1;
        }
        if (r != NBL_DNS_ANS_A) {
            return 0;
        }
#else
        return 0;
#endif
    }
    ip_addr_set_ip4_u32_val(*addr, ip);
    *err = ERR_OK;
    return 1;
}
#endif

void nbl_dns_each_name(void (*cb)(const char *name, void *arg), void *arg)
{
    if (!s_mu) {
        return;
    }
    xSemaphoreTake(s_mu, portMAX_DELAY);
    const table_t *t = s_tab;
    if (t) {
        for (size_t i = 0; i + 5 <= t->len;) { /* records: 4 address bytes, the name, NUL */
            const char *n = (const char *)t->rec + i + 4;
            size_t nl = strnlen(n, t->len - i - 4);
            if (i + 4 + nl >= t->len) {
                break;
            }
            cb(n, arg);
            i += 4 + nl + 1;
        }
        for (int z = 0; z < t->n_search; z++) {
            cb(t->search[z], arg);
        }
        for (int g = 0; g < t->n_ns; g++) {
            for (int d = 0; d < t->ns[g].n_domain; d++) {
                cb(t->ns[g].domain[d], arg);
            }
        }
    }
    xSemaphoreGive(s_mu);
}

#else /* !CONFIG_NBL_DNS */
#include "netbird_lite.h"

esp_err_t nbl_dns_lookup(const char *name, uint32_t *ip4)
{
    (void)name;
    (void)ip4;
    return ESP_ERR_NOT_SUPPORTED;
}
#endif
