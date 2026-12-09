// SSO login with the device authorization grant: the HTTPS requests to the identity provider.
#include "nbl_sso_esp.h"

#include <net/if.h>
#include <stdio.h>
#include <string.h>

#include "esp_crt_bundle.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "netbird_lite.h"
#include "nbl_wg.h"

static const char *TAG = "nbl_sso";

#define IO_TIMEOUT_MS 10000
#define TOTAL_TIMEOUT_US (20 * 1000000LL)

int nbl_sso_post(const char *url, const char *form, char *resp, size_t cap, char **body, size_t *blen)
{
    char host[96], path[160];
    int port;
    if (nbl_sso_url(url, host, sizeof(host), &port, path, sizeof(path)) < 0) {
        ESP_LOGE(TAG, "Unusable identity provider URL %.80s", url);
        return -1;
    }
    esp_tls_cfg_t cfg = {.crt_bundle_attach = esp_crt_bundle_attach, .timeout_ms = IO_TIMEOUT_MS};
    struct ifreq ifr = {0};
    if (nbl_wg_uplink_name(ifr.ifr_name, sizeof(ifr.ifr_name))) {
        cfg.if_name = &ifr; /* never through a route of another peer */
    }
    esp_tls_t *tls = esp_tls_init();
    int status = -1;
    if (!tls || esp_tls_conn_new_sync(host, strlen(host), port, &cfg, tls) != 1) {
        ESP_LOGW(TAG, "TLS connection to %s:%d failed", host, port);
        goto out;
    }
    size_t fl = strlen(form);
    int hl = snprintf(resp, cap,
                      "POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: netbird-lite/" NETBIRD_LITE_VERSION
                      "\r\nAccept: application/json\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                      "Content-Length: %u\r\nConnection: close\r\n\r\n",
                      path, host, (unsigned)fl);
    if (hl < 0 || (size_t)hl >= cap) {
        goto out;
    }
    const char *parts[2] = {resp, form};
    size_t lens[2] = {(size_t)hl, fl};
    for (int i = 0; i < 2; i++) {
        for (size_t off = 0; off < lens[i];) {
            int w = esp_tls_conn_write(tls, parts[i] + off, lens[i] - off);
            if (w == ESP_TLS_ERR_SSL_WANT_READ || w == ESP_TLS_ERR_SSL_WANT_WRITE) {
                continue;
            }
            if (w <= 0) {
                ESP_LOGW(TAG, "Request to %s failed", host);
                goto out;
            }
            off += (size_t)w;
        }
    }
    size_t n = 0;
    int64_t end = esp_timer_get_time() + TOTAL_TIMEOUT_US;
    while (n + 1 < cap && esp_timer_get_time() < end) {
        int r = esp_tls_conn_read(tls, resp + n, cap - 1 - n);
        if (r == ESP_TLS_ERR_SSL_WANT_READ || r == ESP_TLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        if (r <= 0) {
            break; /* closed (Connection: close) or failed: the parser decides */
        }
        n += (size_t)r;
    }
    resp[n] = 0;
    status = nbl_http_response(resp, n, body, blen);
    if (status < 0) {
        ESP_LOGW(TAG, "No complete answer from %s (%u bytes)", host, (unsigned)n);
    } else {
        (*body)[*blen] = 0;
    }
out:
    if (tls) {
        esp_tls_conn_destroy(tls);
    }
    return status;
}
