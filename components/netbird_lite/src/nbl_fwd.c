// SPDX-License-Identifier: Apache-2.0
// DNS forwarder of a routing peer that serves domain routes, as the official client's
// (client/internal/dnsfwd): it listens on the NetBird address, answers queries for the routes'
// domains with the A records the device's own DNS servers give, and adds these addresses to the
// routes' address sets, so traffic from other peers to them is forwarded. Other names: REFUSED.
#include "sdkconfig.h"

#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/dns.h"
#include "lwip/sockets.h"
#include "nbl_dns.h"
#include "nbl_fwd.h"
#include "nbl_wg.h"

#if CONFIG_NBL_ROUTING
static const char *TAG = "nbl_fwd";

#define FWD_STACK 4096
#define FWD_TTL 60                        /* as the official forwarder */
#define FWD_MAX_IPS 16                    /* addresses in one answer */
#define UP_TIMEOUT_US (2 * 1000 * 1000)   /* per upstream server */
#define UP_RESEND_US (1000 * 1000)

typedef struct {
    uint32_t ip;   /* where to listen; 0 = not listening */
    uint16_t port;
    int n;
    nbl_nm_droute_t r[NBL_NM_MAX_SDROUTES];
    char pool[NBL_NM_DROUTE_POOL];
} cfg_t;

static SemaphoreHandle_t s_mu;
static cfg_t s_cfg;
static uint32_t s_gen; /* changes with s_cfg */
static TaskHandle_t s_task;
static int s_answered, s_refused;

/* Task-only buffers */
static cfg_t s_cur;
static uint8_t s_in[512], s_out[512], s_uq[NBL_DNS_NAME_CAP + 18], s_ua[512];

/* The sets of the served routes whose domains match name; 0 if none */
static int match_sets(const cfg_t *c, const char *name, uint32_t *sets)
{
    int n = 0;
    for (int i = 0; i < c->n; i++) {
        const char *p = c->pool + c->r[i].off;
        bool hit = false;
        for (int d = 0; d < c->r[i].n_dom && !hit; d++, p += strlen(p) + 1) {
            hit = nbl_dns_fwd_match(p, name) >= 0;
        }
        if (hit) {
            sets[n++] = c->r[i].group;
        }
    }
    return n;
}

/* The A records of name from the device's DNS servers; *nx: the name does not exist */
static nbl_dns_ans_t upstream(const char *name, uint32_t *ip, int cap, int *n, bool *nx)
{
    *n = 0;
    *nx = false;
    int ql = nbl_dns_query(s_uq, sizeof(s_uq), (uint16_t)esp_random(), name);
    if (ql < 0) {
        return NBL_DNS_ANS_FAIL;
    }
    nbl_dns_ans_t r = NBL_DNS_ANS_FAIL;
    for (u8_t i = 0; i < DNS_MAX_SERVERS && r == NBL_DNS_ANS_FAIL; i++) {
        const ip_addr_t *srv = dns_getserver(i);
        if (!srv || !IP_IS_V4(srv) || ip_addr_isany(srv)) {
            continue;
        }
        int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s < 0) {
            return NBL_DNS_ANS_FAIL;
        }
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(53),
                                 .sin_addr.s_addr = ip_2_ip4(srv)->addr};
        struct timeval tv = {.tv_sec = 0, .tv_usec = 250 * 1000};
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        int64_t now = esp_timer_get_time(), end = now + UP_TIMEOUT_US, next = now;
        while (r == NBL_DNS_ANS_FAIL && (now = esp_timer_get_time()) < end) {
            if (now >= next) {
                next = now + UP_RESEND_US;
                sendto(s, s_uq, (size_t)ql, 0, (struct sockaddr *)&to, sizeof(to));
            }
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            int k = recvfrom(s, s_ua, sizeof(s_ua), 0, (struct sockaddr *)&from, &fl);
            if (k > 0 && from.sin_addr.s_addr == to.sin_addr.s_addr && from.sin_port == to.sin_port) {
                r = nbl_dns_answer_all(s_ua, (size_t)k, s_uq, (size_t)ql, ip, cap, n);
                *nx = r == NBL_DNS_ANS_NONE && (s_ua[3] & 0x0f) == 3;
            }
        }
        close(s);
    }
    return r;
}

static void handle(int s, int len, const struct sockaddr_in *from)
{
    char name[NBL_DNS_NAME_CAP];
    uint16_t qtype;
    size_t qend;
    if (nbl_dns_parse_query(s_in, (size_t)len, name, sizeof(name), &qtype, &qend) < 0) {
        return; /* not a query: no answer */
    }
    uint32_t sets[NBL_NM_MAX_SDROUTES], ip[FWD_MAX_IPS];
    int ns = match_sets(&s_cur, name, sets), n = 0;
    unsigned rcode = 5; /* REFUSED */
    if (ns) {
        rcode = 0;
        if (qtype == 1) { /* A; other types: no records (IPv6 is not forwarded) */
            bool nx;
            nbl_dns_ans_t a = upstream(name, ip, FWD_MAX_IPS, &n, &nx);
            if (a == NBL_DNS_ANS_FAIL) {
                rcode = 2; /* SERVFAIL */
                n = 0;
            } else if (a == NBL_DNS_ANS_A) {
                /* before the answer goes out, so the first packet to these addresses passes */
                if (nbl_wg_fwd_add(sets, ns, ip, n) != ESP_OK) {
                    rcode = 2;
                    n = 0;
                }
            } else {
                n = 0;
                rcode = nx ? 3 : 0; /* NXDOMAIN, or the name has no A record */
            }
        }
        s_answered++;
        ESP_LOGD(TAG, "%s: %d address(es), rcode %u", name, n, rcode);
    } else {
        s_refused++;
    }
    int ol = nbl_dns_reply(s_out, sizeof(s_out), s_in, qend, rcode, ip, n, FWD_TTL);
    if (ol > 0) {
        sendto(s, s_out, (size_t)ol, 0, (const struct sockaddr *)from, sizeof(*from));
    }
}

static void fwd_task(void *arg)
{
    (void)arg;
    int s = -1;
    uint32_t gen = 0;
    for (;;) {
        xSemaphoreTake(s_mu, portMAX_DELAY);
        bool changed = gen != s_gen;
        if (changed) {
            gen = s_gen;
            uint32_t oip = s_cur.ip;
            uint16_t oport = s_cur.port;
            s_cur = s_cfg;
            changed = s_cur.ip != oip || s_cur.port != oport || s < 0;
        }
        xSemaphoreGive(s_mu);
        if (changed && s >= 0) {
            close(s);
            s = -1;
        }
        if (s < 0 && s_cur.ip && s_cur.n) {
            s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(s_cur.port),
                                    .sin_addr.s_addr = s_cur.ip};
            if (s >= 0 && bind(s, (struct sockaddr *)&a, sizeof(a)) == 0) {
                struct timeval tv = {.tv_sec = 1, .tv_usec = 0};
                setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                const uint8_t *b = (const uint8_t *)&s_cur.ip;
                ESP_LOGI(TAG, "DNS forwarder for %d domain route(s) on %u.%u.%u.%u:%u", s_cur.n, b[0], b[1], b[2],
                         b[3], s_cur.port);
            } else {
                ESP_LOGW(TAG, "DNS forwarder: cannot listen on port %u", s_cur.port);
                if (s >= 0) {
                    close(s);
                    s = -1;
                }
            }
        }
        if (s < 0 || !s_cur.ip || !s_cur.n) {
            if (s >= 0) {
                close(s);
                s = -1;
                ESP_LOGI(TAG, "DNS forwarder stopped");
            }
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(5000));
            continue;
        }
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        int k = recvfrom(s, s_in, sizeof(s_in), 0, (struct sockaddr *)&from, &fl);
        if (k > 0) {
            handle(s, k, &from);
        }
    }
}

esp_err_t nbl_fwd_publish(const nbl_netmap_t *nm, uint32_t local_ip)
{
    if (!s_mu && !(s_mu = xSemaphoreCreateMutex())) {
        return ESP_ERR_NO_MEM;
    }
    int n = local_ip ? nm->n_sdroutes : 0;
    uint16_t port = n ? nm->dns_fwd_port : 0;
    xSemaphoreTake(s_mu, portMAX_DELAY);
    bool same = s_cfg.ip == (n ? local_ip : 0) && s_cfg.port == port && s_cfg.n == n &&
                !memcmp(s_cfg.r, nm->sdroutes, (size_t)n * sizeof(nm->sdroutes[0])) &&
                !memcmp(s_cfg.pool, nm->droute_pool, sizeof(s_cfg.pool));
    if (!same) {
        s_cfg.ip = n ? local_ip : 0;
        s_cfg.port = port;
        s_cfg.n = n;
        memcpy(s_cfg.r, nm->sdroutes, (size_t)n * sizeof(nm->sdroutes[0]));
        memcpy(s_cfg.pool, nm->droute_pool, sizeof(s_cfg.pool));
        s_gen++;
    }
    xSemaphoreGive(s_mu);
    esp_err_t rc = nbl_wg_fwd_port(port);
    if (rc != ESP_OK) {
        return rc;
    }
    if (n && !s_task && xTaskCreate(fwd_task, "nbl_fwd", FWD_STACK, NULL, 4, &s_task) != pdPASS) {
        s_task = NULL;
        return ESP_ERR_NO_MEM;
    }
    if (!same && s_task) {
        xTaskNotifyGive(s_task);
    }
    return ESP_OK;
}

void nbl_fwd_counts(int *answered, int *refused)
{
    *answered = s_answered;
    *refused = s_refused;
}
#else
esp_err_t nbl_fwd_publish(const nbl_netmap_t *nm, uint32_t local_ip)
{
    (void)nm;
    (void)local_ip;
    return ESP_OK;
}

void nbl_fwd_counts(int *answered, int *refused)
{
    *answered = *refused = 0;
}
#endif
