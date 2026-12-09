// SPDX-License-Identifier: Apache-2.0
// NetBird names on the device: the table of the last network map, nbl_dns_lookup() and the lwIP
// resolve hook, which makes getaddrinfo() (and everything built on it) find NetBird names and ask
// the dashboard's nameserver groups (CONFIG_NBL_DNS_NAMESERVERS) for their domains.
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
#include "nbl_dns.h"
#include "nbl_dns_esp.h"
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

typedef struct {
    int n_ns;
    nbl_dns_ns_t ns[NBL_DNS_NS_GROUPS];
    int n_search;
    char search[NBL_NM_DNS_ZONES][NBL_DNS_NAME_CAP];
    size_t len;
    uint8_t rec[];
} table_t;

static SemaphoreHandle_t s_mu;
static table_t *s_tab;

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
           !memcmp(a->ns, b->ns, sizeof(a->ns));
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
    uint8_t q[NBL_DNS_NAME_CAP + 18];
    uint8_t a[512];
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

static nbl_dns_ans_t ask(work_t *w, uint32_t ip, uint16_t port, const char *name, uint32_t *out)
{
    int ql = nbl_dns_query(w->q, sizeof(w->q), (uint16_t)esp_random(), name);
    int s = ql < 0 ? -1 : socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) {
        return NBL_DNS_ANS_FAIL;
    }
    nbl_dns_ans_t r = NBL_DNS_ANS_FAIL;
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = ip};
    struct timeval tv = {.tv_sec = 0, .tv_usec = 250 * 1000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int64_t end = esp_timer_get_time() + NS_TIMEOUT_US;
    if (sendto(s, w->q, (size_t)ql, 0, (struct sockaddr *)&to, sizeof(to)) == ql) {
        while (r == NBL_DNS_ANS_FAIL && esp_timer_get_time() < end) {
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            int n = recvfrom(s, w->a, sizeof(w->a), 0, (struct sockaddr *)&from, &fl);
            if (n > 0 && from.sin_addr.s_addr == ip && from.sin_port == to.sin_port) {
                r = nbl_dns_answer(w->a, (size_t)n, w->q, (size_t)ql, out); /* others: keep waiting */
            }
        }
    }
    close(s);
    return r;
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
        for (int k = 0; k < c->n_ip; k++) {
            nbl_dns_ans_t r = ask(w, c->ip[k], c->port[k], c->name, ip);
            if (r == NBL_DNS_ANS_NONE && c->match) {
                res = r; /* final for a match domain; for a search domain or the primary group: next */
            } else if (r == NBL_DNS_ANS_A) {
                res = r;
            }
            if (r != NBL_DNS_ANS_FAIL) {
                break; /* the server answered: no other server of the group is asked */
            }
        }
    }
    free(w);
    return res;
}
#endif

/* Called by netconn_gethostbyname() (getaddrinfo, gethostbyname) in the caller's task: NetBird
 * names, then the nameserver group for the name's domain. Names without an answer from them go on
 * to the normal DNS servers, so the management and relay servers stay reachable. */
int lwip_hook_netconn_external_resolve(const char *name, ip_addr_t *addr, u8_t addrtype, err_t *err)
{
    uint32_t ip;
    if (addrtype == NETCONN_DNS_IPV6) {
        return 0;
    }
    if (nbl_dns_lookup(name, &ip) != ESP_OK) {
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

#else /* !CONFIG_NBL_DNS */
#include "netbird_lite.h"

esp_err_t nbl_dns_lookup(const char *name, uint32_t *ip4)
{
    (void)name;
    (void)ip4;
    return ESP_ERR_NOT_SUPPORTED;
}
#endif
