// HTTPS requests to the identity provider (SSO) and to the upload service (debug bundles).
#include "nbl_https_esp.h"

#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_crt_bundle.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "netbird_lite.h"
#include "nbl_sso.h"
#include "nbl_wg.h"

static const char *TAG = "nbl_https";

#define IO_TIMEOUT_MS 10000
#define TOTAL_TIMEOUT_US (30 * 1000000LL)

static int tls_write_all(esp_tls_t *tls, const char *p, size_t n)
{
    int64_t end = esp_timer_get_time() + TOTAL_TIMEOUT_US;
    for (size_t off = 0; off < n;) {
        int w = esp_tls_conn_write(tls, p + off, n - off);
        if (w == ESP_TLS_ERR_SSL_WANT_READ || w == ESP_TLS_ERR_SSL_WANT_WRITE) {
            if (esp_timer_get_time() > end) {
                return -1;
            }
            continue;
        }
        if (w <= 0) {
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

int nbl_https(const char *method, const char *url, const char *hdrs, const char *ctype, const void *body,
              size_t blen, char *resp, size_t cap, char **rbody, size_t *rblen)
{
    char host[96];
    int port;
    size_t pcap = strlen(url) + 2;
    char *path = malloc(pcap);
    char *head = NULL;
    esp_tls_t *tls = NULL;
    int status = -1;
    bool clean = true; /* the URL goes into the request line: no header injection */
    for (const char *c = url; *c && clean; c++) {
        clean = (unsigned char)*c > 0x20 && *c != 0x7f;
    }
    if (!path || !clean || nbl_sso_url(url, host, sizeof(host), &port, path, pcap) < 0) {
        ESP_LOGE(TAG, "Unusable URL (https only) %.40s", url);
        goto out;
    }
    size_t hcap = pcap + strlen(host) + (hdrs ? strlen(hdrs) : 0) + (ctype ? strlen(ctype) : 0) + 200;
    head = malloc(hcap);
    if (!head) {
        goto out;
    }
    char hostport[sizeof(host) + 8]; /* the port too unless 443: presigned S3 URLs sign it */
    snprintf(hostport, sizeof(hostport), port == 443 ? "%s" : "%s:%d", host, port);
    int hl = snprintf(head, hcap, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: netbird-lite/" NETBIRD_LITE_VERSION
                      "\r\n%sConnection: close\r\n",
                      method, path, hostport, hdrs ? hdrs : "");
    if (body && hl > 0 && (size_t)hl < hcap) {
        hl += snprintf(head + hl, hcap - (size_t)hl, "Content-Type: %s\r\nContent-Length: %u\r\n",
                       ctype ? ctype : "application/octet-stream", (unsigned)blen);
    }
    if (hl > 0 && (size_t)hl < hcap) {
        hl += snprintf(head + hl, hcap - (size_t)hl, "\r\n");
    }
    if (hl < 0 || (size_t)hl >= hcap) {
        goto out;
    }
    esp_tls_cfg_t cfg = {.crt_bundle_attach = esp_crt_bundle_attach, .timeout_ms = IO_TIMEOUT_MS};
    struct ifreq ifr = {0};
    if (nbl_wg_uplink_name(ifr.ifr_name, sizeof(ifr.ifr_name))) {
        cfg.if_name = &ifr;
    }
    tls = esp_tls_init();
    if (!tls || esp_tls_conn_new_sync(host, strlen(host), port, &cfg, tls) != 1) {
        ESP_LOGW(TAG, "TLS connection to %s:%d failed", host, port);
        goto out;
    }
    if (tls_write_all(tls, head, (size_t)hl) < 0 || (body && tls_write_all(tls, body, blen) < 0)) {
        ESP_LOGW(TAG, "Request to %s failed", host);
        goto out;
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
        if (nbl_http_complete(resp, n)) {
            break; /* also when the server keeps the connection open after all */
        }
    }
    resp[n] = 0;
    /* a full buffer and no end in sight: cut off, even if it parses (no Content-Length) */
    bool cut = n + 1 >= cap && !nbl_http_complete(resp, n);
    status = cut ? -1 : nbl_http_response(resp, n, rbody, rblen);
    if (status < 0 && n + 1 >= cap && n >= 12 && !memcmp(resp, "HTTP/1.", 7) && resp[8] == ' ') {
        /* an answer longer than resp (an error page): its status still says what happened */
        int code = 0;
        for (int i = 9; i < 12 && resp[i] >= '0' && resp[i] <= '9'; i++) {
            code = code * 10 + (resp[i] - '0');
        }
        if (code >= 300 && code <= 599) {
            status = code;
            *rbody = resp + n;
            *rblen = 0;
        } else if (code >= 200 && code <= 299) {
            ESP_LOGW(TAG, "Answer from %s larger than %u bytes", host, (unsigned)cap - 1);
            status = NBL_HTTPS_TOO_BIG;
            goto out;
        }
    }
    if (status < 0) {
        ESP_LOGW(TAG, "No complete answer from %s (%u bytes)", host, (unsigned)n);
    } else {
        (*rbody)[*rblen] = 0;
    }
out:
    if (tls) {
        esp_tls_conn_destroy(tls);
    }
    free(head);
    free(path);
    return status;
}
