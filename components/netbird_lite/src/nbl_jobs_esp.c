// Remote jobs: the log kept for debug bundles and the upload of a bundle. See nbl_jobs_esp.h.
#include "nbl_jobs_esp.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/sha256.h"
#include "nbl_bundle.h"
#include "nbl_https_esp.h"
#include "nbl_sso.h"

static const char *TAG = "nbl_jobs";

/* ------------------------------ log capture ------------------------------ */

static vprintf_like_t s_prev;
static SemaphoreHandle_t s_log_mu;
static nbl_ring_t s_ring;
static char s_line[256]; /* formatting buffer, under s_log_mu */

static int log_vprintf(const char *fmt, va_list ap)
{
    va_list cp;
    va_copy(cp, ap);
    int r = s_prev ? s_prev(fmt, ap) : vprintf(fmt, ap);
    /* never wait in someone else's log call: a line logged while the bundle is copied is lost */
    if (!xPortInIsrContext() && xSemaphoreTake(s_log_mu, 0) == pdTRUE) {
        int n = vsnprintf(s_line, sizeof(s_line), fmt, cp);
        if (n > 0) {
            size_t l = (size_t)n < sizeof(s_line) ? (size_t)n : sizeof(s_line) - 1;
            if ((size_t)n >= sizeof(s_line)) {
                s_line[l - 1] = '\n'; /* cut: still a line of its own */
            }
            nbl_ring_put(&s_ring, s_line, l);
        }
        xSemaphoreGive(s_log_mu);
    }
    va_end(cp);
    return r;
}

void nbl_logcap_start(size_t bytes)
{
    if (s_log_mu) {
        return;
    }
    char *buf = heap_caps_malloc_prefer(bytes, 2, MALLOC_CAP_SPIRAM, MALLOC_CAP_8BIT);
    s_log_mu = xSemaphoreCreateMutex();
    if (!buf || !s_log_mu) {
        ESP_LOGW(TAG, "No memory for the log of debug bundles (%u bytes)", (unsigned)bytes);
        free(buf);
        return;
    }
    nbl_ring_init(&s_ring, buf, bytes);
    s_prev = esp_log_set_vprintf(log_vprintf);
}

size_t nbl_logcap_size(void)
{
    return s_ring.cap + 1;
}

size_t nbl_logcap_copy(char *out, size_t cap)
{
    if (!s_log_mu || xSemaphoreTake(s_log_mu, pdMS_TO_TICKS(500)) != pdTRUE) {
        if (cap) {
            out[0] = 0;
        }
        return 0;
    }
    size_t n = nbl_ring_copy(&s_ring, out, cap);
    xSemaphoreGive(s_log_mu);
    return n;
}

/* ------------------------------ upload ------------------------------ */

#define RESP_CAP 4096
#define URL_CAP 1536

typedef struct {
    char *svc_url; /* with ?id=... */
    uint8_t *data;
    size_t len;
} upload_job_t;

static volatile bool s_up_busy, s_up_done;
static nbl_upload_res_t s_up_res;

static void up_fail(const char *fmt, int v)
{
    s_up_res.ok = false;
    snprintf(s_up_res.reason, sizeof(s_up_res.reason), fmt, v);
}

static void upload_task(void *arg)
{
    upload_job_t *j = arg;
    char *resp = malloc(RESP_CAP), *put_url = malloc(URL_CAP);
    char *body;
    size_t bl;
    memset(&s_up_res, 0, sizeof(s_up_res));
    if (!resp || !put_url) {
        up_fail("out of memory%.0d", 0);
        goto out;
    }
    int hs = nbl_https("GET", j->svc_url, "x-nb-client: netbird\r\n", NULL, NULL, 0, resp, RESP_CAP, &body, &bl);
    if (hs != 200) {
        up_fail("get upload URL: status %d", hs);
        goto out;
    }
    if (nbl_json_str(body, bl, "URL", put_url, URL_CAP) < 0 ||
        nbl_json_str(body, bl, "Key", s_up_res.key, sizeof(s_up_res.key)) < 0 || !s_up_res.key[0]) {
        up_fail("unusable answer from the upload service%.0d", 0);
        goto out;
    }
    if (strncmp(put_url, "https://", 8) != 0) {
        up_fail("upload URL from service must use https%.0d", 0);
        goto out;
    }
    hs = nbl_https("PUT", put_url, NULL, "application/octet-stream", j->data, j->len, resp, RESP_CAP, &body, &bl);
    if (hs != 200) {
        up_fail("upload status %d", hs);
        goto out;
    }
    s_up_res.ok = true;
    ESP_LOGI(TAG, "Debug bundle uploaded (%u bytes)", (unsigned)j->len);
out:
    if (!s_up_res.ok) {
        s_up_res.key[0] = 0;
        ESP_LOGW(TAG, "Debug bundle upload failed: %s", s_up_res.reason);
    }
    free(resp);
    free(put_url);
    free(j->data);
    free(j->svc_url);
    free(j);
    s_up_done = true;
    vTaskDelete(NULL);
}

int nbl_upload_start(const char *svc_url, const char *mgmt_url, uint8_t *data, size_t len)
{
    if (s_up_busy) {
        free(data);
        return -1;
    }
    uint8_t h[32];
    char hex[65];
    mbedtls_sha256((const unsigned char *)mgmt_url, strlen(mgmt_url), h, 0);
    for (int i = 0; i < 32; i++) {
        snprintf(hex + 2 * i, 3, "%02x", h[i]);
    }
    upload_job_t *j = calloc(1, sizeof(*j));
    size_t ul = strlen(svc_url) + 80;
    char *u = malloc(ul);
    if (!j || !u) {
        free(j);
        free(u);
        free(data);
        return -1;
    }
    snprintf(u, ul, "%s%cid=%s", svc_url, strchr(svc_url, '?') ? '&' : '?', hex);
    j->svc_url = u;
    j->data = data;
    j->len = len;
    s_up_done = false;
    s_up_busy = true;
    /* TLS needs internal RAM for its buffers; the stack holds the handshake */
    if (xTaskCreate(upload_task, "nbl_upload", 10240, j, 4, NULL) != pdPASS) {
        s_up_busy = false;
        free(u);
        free(j);
        free(data);
        return -1;
    }
    return 0;
}

bool nbl_upload_poll(nbl_upload_res_t *res)
{
    if (!s_up_busy || !s_up_done) {
        return false;
    }
    *res = s_up_res;
    s_up_busy = false;
    return true;
}
