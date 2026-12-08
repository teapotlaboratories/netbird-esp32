// SPDX-License-Identifier: Apache-2.0
// NetBird names on the device: the table of the last network map, nbl_dns_lookup() and the lwIP
// resolve hook, which makes getaddrinfo() (and everything built on it) find NetBird names.
#include "sdkconfig.h"

#if CONFIG_NBL_DNS
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/api.h"
#include "lwip/ip_addr.h"
#include "nbl_dns.h"
#include "nbl_dns_esp.h"
#include "netbird_lite.h"

static const char *TAG = "nbl_dns";

typedef struct {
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
           !memcmp(a->search, b->search, sizeof(a->search));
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
/* Called by netconn_gethostbyname() (getaddrinfo, gethostbyname) in the caller's task. Only names
 * found are answered; everything else goes on to the normal DNS servers, so a NetBird zone can
 * never make the management or relay servers unreachable. */
int lwip_hook_netconn_external_resolve(const char *name, ip_addr_t *addr, u8_t addrtype, err_t *err)
{
    uint32_t ip;
    if (addrtype == NETCONN_DNS_IPV6 || nbl_dns_lookup(name, &ip) != ESP_OK) {
        return 0;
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
