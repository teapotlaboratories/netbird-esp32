// Updates from an Eclipse hawkBit server (CONFIG_NBL_HAWKBIT), DDI API v1. A timer starts a short-
// lived task for each poll: it reads the controller base resource, reports the device attributes,
// confirms a cancel, and installs an assigned firmware through nbl_ota (same project, signed
// images, trial and rollback). The action id and the version installed are kept in NVS across the
// restart: once the new image is confirmed the next poll reports success, after a rollback the
// older image reports failure.
#include "sdkconfig.h"

#include "netbird_lite.h"

#if CONFIG_NBL_HAWKBIT

#include <stdatomic.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/sha256.h"
#include "nbl_crypto.h"
#include "nbl_hawkbit.h"
#include "nbl_hawkbit_esp.h"
#include "nbl_ota.h"
#include "nvs.h"

static const char *TAG = "nbl_hawkbit";

#define FIRST_POLL_US (30LL * 1000000) /* after start: the network is usually up by then */
#define RESP_CAP 4096                  /* a deployment with one module is about 1 KB */
#define DL_BUF 2048
#define TASK_STACK 8192                /* esp_http_client with TLS */
#define TRIES 3                        /* downloads that fail on the way before the action fails */
#define NVS_TOKEN "hb_token"
#define NVS_ACT "hb_act"               /* "<action id>|<version installed>" across the restart */

static esp_timer_handle_t s_timer;
static atomic_bool s_running;
static char s_id[40], s_base[NBL_HB_HREF], s_nbl_version[48];
static bool s_attrs_sent; /* poll task only */
static int s_tries;       /* poll task only: failed downloads of s_try_action */
static char s_try_action[24];
static portMUX_TYPE s_mu = portMUX_INITIALIZER_UNLOCKED;
static char s_last[96], s_action[24];

static void set_last(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void set_last(const char *fmt, ...)
{
    char b[sizeof(s_last)];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    taskENTER_CRITICAL(&s_mu);
    memcpy(s_last, b, sizeof(s_last));
    taskEXIT_CRITICAL(&s_mu);
}

static void set_action(const char *id)
{
    taskENTER_CRITICAL(&s_mu);
    strlcpy(s_action, id, sizeof(s_action));
    taskEXIT_CRITICAL(&s_mu);
}

/* ---- NVS ---- */

static bool nvs_str(const char *key, char *out, size_t cap)
{
    out[0] = 0;
    nvs_handle_t n;
    if (nvs_open(NBL_NVS_NS, NVS_READONLY, &n) != ESP_OK) {
        return false;
    }
    size_t l = cap;
    bool ok = nvs_get_str(n, key, out, &l) == ESP_OK;
    nvs_close(n);
    if (!ok) {
        out[0] = 0;
    }
    return ok && out[0];
}

static esp_err_t nvs_put(const char *key, const char *v)
{
    nvs_handle_t n;
    esp_err_t e = nvs_open(NBL_NVS_NS, NVS_READWRITE, &n);
    if (e != ESP_OK) {
        return e;
    }
    e = v && v[0] ? nvs_set_str(n, key, v) : nvs_erase_key(n, key);
    if (e == ESP_ERR_NVS_NOT_FOUND) {
        e = ESP_OK;
    }
    if (e == ESP_OK) {
        e = nvs_commit(n);
    }
    nvs_close(n);
    return e;
}

static bool load_token(char *out, size_t cap)
{
    if (nvs_str(NVS_TOKEN, out, cap)) {
        return true;
    }
    if (CONFIG_NBL_HAWKBIT_TOKEN[0]) { /* the first start with an initial token: keep it */
        strlcpy(out, CONFIG_NBL_HAWKBIT_TOKEN, cap);
        if (nvs_put(NVS_TOKEN, out) != ESP_OK) {
            ESP_LOGW(TAG, "Cannot store the target token in NVS");
        }
        return true;
    }
    return false;
}

/* ---- HTTP ---- */

static esp_http_client_handle_t client(const char *url, esp_http_client_method_t m, const char *token)
{
    esp_http_client_config_t c = {
        .url = url,
        .method = m,
        .timeout_ms = 20000,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .buffer_size = 1536,
        .buffer_size_tx = 1024,
    };
    esp_http_client_handle_t h = esp_http_client_init(&c);
    if (h) {
        char auth[96];
        snprintf(auth, sizeof(auth), "TargetToken %s", token);
        esp_http_client_set_header(h, "Authorization", auth);
        esp_http_client_set_header(h, "Accept", "application/hal+json, application/json");
    }
    return h;
}

/* A request with an optional JSON body; the answer's body into out (NUL-terminated). Returns the
 * HTTP status, or -1 (no connection, answer larger than cap). */
static int request(const char *url, esp_http_client_method_t m, const char *token, const char *body, char *out,
                   size_t cap, size_t *outlen)
{
    esp_http_client_handle_t h = client(url, m, token);
    if (!h) {
        return -1;
    }
    int len = body ? (int)strlen(body) : 0;
    if (body) {
        esp_http_client_set_header(h, "Content-Type", "application/json");
    }
    int status = -1;
    size_t got = 0;
    if (esp_http_client_open(h, len) == ESP_OK && (!len || esp_http_client_write(h, body, len) == len) &&
        esp_http_client_fetch_headers(h) >= 0) {
        status = esp_http_client_get_status_code(h);
        int n;
        while (out && got + 1 < cap && (n = esp_http_client_read(h, out + got, (int)(cap - 1 - got))) > 0) {
            got += (size_t)n;
        }
        if (out && got + 1 >= cap) {
            char x;
            if (esp_http_client_read(h, &x, 1) > 0) {
                status = -1; /* larger than we take */
            }
        }
    }
    if (out) {
        out[got < cap ? got : cap - 1] = 0;
    }
    if (outlen) {
        *outlen = got;
    }
    esp_http_client_close(h);
    esp_http_client_cleanup(h);
    return status;
}

/* The href of a deploymentBase or cancelAction resource, without its query, + "/feedback". */
static void feedback_url(const char *href, char *out, size_t cap)
{
    size_t l = strcspn(href, "?");
    snprintf(out, cap, "%.*s/feedback", (int)l, href);
}

static void feedback(const char *href, const char *token, const char *execution, const char *finished,
                     const char *detail)
{
    char url[NBL_HB_HREF + 16], body[320];
    feedback_url(href, url, sizeof(url));
    if (nbl_hb_feedback(body, sizeof(body), execution, finished, detail) < 0) {
        nbl_hb_feedback(body, sizeof(body), execution, finished, NULL);
    }
    int st = request(url, HTTP_METHOD_POST, token, body, NULL, 0, NULL);
    ESP_LOGI(TAG, "Feedback %s/%s%s%s: HTTP %d", execution, finished, detail ? ": " : "", detail ? detail : "", st);
}

static void send_attributes(const char *token)
{
    nbl_status_t st;
    nbl_get_status(&st);
    nbl_ota_status_t os;
    nbl_ota_get_status(&os);
    const esp_app_desc_t *d = esp_app_get_description();
    const char *kv[] = {
        "version", d->version,           "project", d->project_name, "slot",      os.slot,
        "idf",     d->idf_ver,           "chip",    CONFIG_IDF_TARGET, "netbird", s_nbl_version,
        "netbird_ip", st.ip,
    };
    char body[512], url[sizeof(s_base) + 16];
    if (nbl_hb_attributes(body, sizeof(body), kv, sizeof(kv) / sizeof(kv[0]) / 2) < 0) {
        return;
    }
    snprintf(url, sizeof(url), "%s/configData", s_base);
    int code = request(url, HTTP_METHOD_PUT, token, body, NULL, 0, NULL);
    s_attrs_sent = code >= 200 && code < 300;
    if (!s_attrs_sent) {
        ESP_LOGW(TAG, "Attributes not accepted: HTTP %d", code);
    }
}

/* ---- download and install ---- */

typedef enum { DL_OK, DL_SAME, DL_RETRY, DL_FAIL } dl_t;

/* Streams the artifact into the free OTA slot and checks its size and SHA-256 before the image is
 * selected. DL_RETRY: the transfer broke off (try again later); DL_FAIL: the image is refused. */
static dl_t install(const nbl_hb_deploy_t *dp, const char *token, char *ver, size_t vcap, char *why_out, size_t wcap)
{
    const char *why = NULL;
    dl_t r = DL_RETRY;
    uint8_t *buf = malloc(DL_BUF);
    esp_http_client_handle_t h = client(dp->url, HTTP_METHOD_GET, token);
    nbl_ota_t *o = NULL;
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    if (!buf || !h) {
        why = "out of memory";
        goto out;
    }
    if (esp_http_client_open(h, 0) != ESP_OK) {
        why = "cannot connect to the download URL";
        goto out;
    }
    int64_t cl = esp_http_client_fetch_headers(h);
    int status = esp_http_client_get_status_code(h);
    if (status != 200) {
        snprintf(why_out, wcap, "download: HTTP %d", status);
        r = status == 404 || status == 401 || status == 403 ? DL_FAIL : DL_RETRY;
        goto out_set;
    }
    if (cl > 0 && cl != dp->size) {
        why = "the download's length is not the artifact's size";
        r = DL_FAIL;
        goto out;
    }
    if (!(o = nbl_ota_begin_src((size_t)dp->size, "hawkbit", &why))) {
        r = DL_FAIL;
        goto out;
    }
    mbedtls_sha256_starts(&sha, 0);
    long total = 0;
    bool checked = false;
    for (;;) {
        int n = esp_http_client_read(h, (char *)buf, DL_BUF);
        if (n < 0) {
            why = "the download broke off";
            goto out;
        }
        if (n == 0) {
            if (esp_http_client_is_complete_data_received(h) || total >= dp->size) {
                break;
            }
            why = "the download broke off";
            goto out;
        }
        total += n;
        if (total > dp->size) {
            why = "the download is longer than the artifact";
            r = DL_FAIL;
            goto out;
        }
        mbedtls_sha256_update(&sha, buf, (size_t)n);
        if (nbl_ota_write(o, buf, (size_t)n, &why) != ESP_OK) {
            r = DL_FAIL;
            goto out;
        }
        if (!checked && nbl_ota_version(o)[0]) {
            checked = true;
            strlcpy(ver, nbl_ota_version(o), vcap);
            if (!strcmp(ver, esp_app_get_description()->version)) {
                nbl_ota_drop(o);
                o = NULL;
                r = DL_SAME;
                goto out;
            }
        }
    }
    if (total != dp->size) {
        why = "the download is shorter than the artifact";
        goto out;
    }
    uint8_t sum[32];
    mbedtls_sha256_finish(&sha, sum);
    if (memcmp(sum, dp->sha256, sizeof(sum)) != 0) {
        why = "SHA-256 mismatch";
        r = DL_FAIL;
        goto out;
    }
    strlcpy(ver, nbl_ota_version(o), vcap);
    esp_err_t e = nbl_ota_finish(o, &why); /* checks the image and its signature, frees o */
    o = NULL;
    r = e == ESP_OK ? DL_OK : DL_FAIL;
out:
    if (why) {
        strlcpy(why_out, why, wcap);
    }
out_set:
    if (o) {
        nbl_ota_abort(o, why_out[0] ? why_out : "aborted");
    }
    mbedtls_sha256_free(&sha);
    if (h) {
        esp_http_client_close(h);
        esp_http_client_cleanup(h);
    }
    free(buf);
    return r;
}

/* ---- one poll ---- */

static void handle_cancel(const char *href, const char *token, const char *pending_id, char *buf)
{
    size_t n;
    char stop[24];
    if (request(href, HTTP_METHOD_GET, token, NULL, buf, RESP_CAP, &n) != 200 || nbl_hb_parse_cancel(buf, n, stop, sizeof(stop)) != 0) {
        set_last("cannot read the cancel request");
        return;
    }
    if (pending_id[0] && !strcmp(stop, pending_id)) {
        /* already written and selected: the result is reported after the restart */
        feedback(href, token, "rejected", "none", "already installed; the result follows");
        set_last("cancel of %.24s refused: already installed", stop);
        return;
    }
    feedback(href, token, "closed", "success", "canceled before the download");
    set_last("update %.24s canceled", stop);
    set_action("");
}

/* Returns true when the device restarts into the new image. */
static bool handle_deploy(const char *href, const char *token, char *pending, char *buf)
{
    size_t n;
    const char *why = NULL;
    nbl_hb_deploy_t *d = calloc(1, sizeof(*d));
    if (!d) {
        return false;
    }
    char hid[24];
    nbl_hb_href_id(href, hid, sizeof(hid));
    int st = request(href, HTTP_METHOD_GET, token, NULL, buf, RESP_CAP, &n);
    if (st != 200) {
        set_last("cannot read deployment %.24s: HTTP %d", hid, st);
        goto out;
    }
    if (nbl_hb_parse_deploy(buf, n, d, &why) != 0) {
        set_last("deployment %.24s refused: %.60s", hid, why);
        feedback(href, token, "closed", "failure", why);
        goto out;
    }
    set_action(d->id);

    char *bar = strchr(pending, '|');
    if (bar) {
        *bar = 0;
        const char *expected = bar + 1;
        if (!strcmp(pending, d->id)) { /* installed before the restart: report the result */
            const char *running = esp_app_get_description()->version;
            nbl_ota_status_t os;
            nbl_ota_get_status(&os);
            char msg[96];
            switch (nbl_hb_outcome(expected, running, os.trial)) {
            case NBL_HB_WAIT:
                set_last("%.32s on trial", expected);
                goto out;
            case NBL_HB_SUCCESS:
                snprintf(msg, sizeof(msg), "running %.32s, confirmed", running);
                feedback(href, token, "closed", "success", msg);
                set_last("updated to %.32s", running);
                break;
            case NBL_HB_FAILURE:
                snprintf(msg, sizeof(msg), "rolled back: running %.32s, not %.32s", running, expected);
                feedback(href, token, "closed", "failure", msg);
                set_last("%.80s", msg);
                break;
            }
            nvs_put(NVS_ACT, NULL);
            set_action("");
            goto out;
        }
        nvs_put(NVS_ACT, NULL); /* an older action the server no longer offers */
    }

    if (d->download == NBL_HB_SKIP || d->update == NBL_HB_SKIP) {
        set_last("update %.24s waits: the server says skip", d->id);
        goto out;
    }
    if (d->window_closed) {
        set_last("update %.24s waits for its maintenance window", d->id);
        goto out;
    }
    if (strcmp(s_try_action, d->id) != 0) {
        strlcpy(s_try_action, d->id, sizeof(s_try_action));
        s_tries = 0;
    }
    char msg[160];
    snprintf(msg, sizeof(msg), "downloading %.96s (%ld bytes)", d->filename, d->size);
    feedback(href, token, "proceeding", "none", msg);
    set_last("update %.24s: downloading %.40s", d->id, d->filename);
    ESP_LOGI(TAG, "Update %s: %s, %ld bytes, from %s", d->id, d->filename, d->size, d->url);

    char ver[32] = "", err[96] = "";
    switch (install(d, token, ver, sizeof(ver), err, sizeof(err))) {
    case DL_OK: {
        char act[24 + 1 + 32];
        snprintf(act, sizeof(act), "%s|%s", d->id, ver);
        if (nvs_put(NVS_ACT, act) != ESP_OK) {
            ESP_LOGW(TAG, "Cannot store the action: its result will not be reported");
        }
        snprintf(msg, sizeof(msg), "installed %.32s, restarting", ver);
        feedback(href, token, "proceeding", "none", msg);
        set_last("%.90s", msg);
        free(d);
        return true;
    }
    case DL_SAME:
        snprintf(msg, sizeof(msg), "already running %.32s", ver);
        feedback(href, token, "closed", "success", msg);
        set_last("%.90s", msg);
        set_action("");
        break;
    case DL_RETRY:
        if (++s_tries < TRIES) {
            snprintf(msg, sizeof(msg), "%.80s (try %d of %d)", err, s_tries, TRIES);
            feedback(href, token, "proceeding", "none", msg);
            set_last("update %.24s: %.60s", d->id, msg);
            break;
        }
        __attribute__((fallthrough)); /* give up */
    case DL_FAIL:
        feedback(href, token, "closed", "failure", err);
        set_last("update %.24s failed: %.60s", d->id, err);
        set_action("");
        s_try_action[0] = 0;
        break;
    }
out:
    free(d);
    return false;
}

static void schedule(long s)
{
    int64_t us = (int64_t)s * 1000000;
    us += ((int64_t)(esp_random() % 2001) - 1000) * us / 10000; /* +-10 %: devices drift apart */
    esp_timer_stop(s_timer);
    esp_timer_start_once(s_timer, us);
}

static void poll_task(void *arg)
{
    (void)arg;
    long next = CONFIG_NBL_HAWKBIT_POLL_S;
    char token[80], pending[64];
    char *buf = malloc(RESP_CAP);
    nbl_hb_base_t *b = calloc(1, sizeof(*b));
    if (!buf || !b) {
        next = 60;
        goto out;
    }
    if (!load_token(token, sizeof(token))) {
        set_last("no target token (nbl_hawkbit_set_token)");
        next = 0; /* nbl_hawkbit_set_token() polls */
        goto out;
    }
    nbl_ota_status_t os;
    nbl_ota_get_status(&os);
    if (os.trial || os.busy) {
        next = 60; /* the result or the other update first */
        goto out;
    }
    size_t n;
    int st = request(s_base, HTTP_METHOD_GET, token, NULL, buf, RESP_CAP, &n);
    if (st == 401 || st == 403) {
        set_last("refused by the server (HTTP %d): check the target token", st);
        ESP_LOGW(TAG, "%s refused the target token (HTTP %d)", s_base, st);
        goto out;
    }
    if (st != 200 || nbl_hb_parse_base(buf, n, b) != 0) {
        set_last(st < 0 ? "server not reachable" : "unexpected answer (HTTP %d)", st);
        next = next < 120 ? next : 120;
        goto out;
    }
    if (b->sleep_s > 0) {
        next = b->sleep_s < 30 ? 30 : b->sleep_s > 86400 ? 86400 : b->sleep_s;
    }
    if (!s_attrs_sent || b->config_data) {
        send_attributes(token);
    }
    nvs_str(NVS_ACT, pending, sizeof(pending));
    char pending_id[24] = "";
    if (pending[0]) {
        size_t l = strcspn(pending, "|");
        snprintf(pending_id, sizeof(pending_id), "%.*s", (int)(l < sizeof(pending_id) - 1 ? l : sizeof(pending_id) - 1), pending);
    }
    if (b->cancel[0]) {
        handle_cancel(b->cancel, token, pending_id, buf);
    } else if (b->deploy[0]) {
        if (handle_deploy(b->deploy, token, pending, buf)) {
            free(buf);
            free(b);
            ESP_LOGI(TAG, "Restarting into the new firmware");
            vTaskDelay(pdMS_TO_TICKS(1000)); /* the event callback and the log get out */
            esp_restart();
        }
    } else {
        if (pending[0]) {
            nvs_put(NVS_ACT, NULL); /* the server closed that action meanwhile */
        }
        set_action("");
        set_last("no update");
    }
out:
    free(buf);
    free(b);
    if (next > 0) {
        schedule(next);
    }
    atomic_store(&s_running, false);
    vTaskDelete(NULL);
}

static void timer_cb(void *arg)
{
    (void)arg;
    bool f = false;
    if (!atomic_compare_exchange_strong(&s_running, &f, true)) {
        return;
    }
    if (xTaskCreate(poll_task, "nbl_hawkbit", TASK_STACK, NULL, 3, NULL) != pdPASS) {
        atomic_store(&s_running, false);
        esp_timer_start_once(s_timer, 60LL * 1000000);
    }
}

void nbl_hawkbit_start(const char *controller_id, const char *nbl_version)
{
    if (!CONFIG_NBL_HAWKBIT_URL[0] || s_timer) {
        return;
    }
    strlcpy(s_id, controller_id, sizeof(s_id));
    strlcpy(s_nbl_version, nbl_version, sizeof(s_nbl_version));
    if (nbl_hb_base_url(s_base, sizeof(s_base), CONFIG_NBL_HAWKBIT_URL, CONFIG_NBL_HAWKBIT_TENANT, s_id) < 0) {
        ESP_LOGE(TAG, "hawkBit disabled: URL, tenant or controller id \"%s\" not usable", s_id);
        return;
    }
    const esp_timer_create_args_t a = {.callback = timer_cb, .name = "nbl_hawkbit"};
    if (esp_timer_create(&a, &s_timer) != ESP_OK) {
        s_timer = NULL;
        return;
    }
    esp_timer_start_once(s_timer, FIRST_POLL_US);
    ESP_LOGI(TAG, "hawkBit: %s", s_base);
}

esp_err_t nbl_hawkbit_set_token(const char *token)
{
    if (token && strlen(token) >= 80) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t e = nvs_put(NVS_TOKEN, token);
    if (e == ESP_OK && token && token[0] && s_timer) {
        nbl_hawkbit_poll();
    }
    return e;
}

esp_err_t nbl_hawkbit_poll(void)
{
    char t[80];
    if (!s_timer || !load_token(t, sizeof(t))) {
        return ESP_ERR_INVALID_STATE;
    }
    esp_timer_stop(s_timer);
    return esp_timer_start_once(s_timer, 1000);
}

void nbl_hawkbit_get_status(nbl_hawkbit_status_t *s)
{
    memset(s, 0, sizeof(*s));
    s->enabled = s_timer != NULL;
    char t[80];
    s->token = s->enabled && nvs_str(NVS_TOKEN, t, sizeof(t));
    strlcpy(s->controller_id, s_id, sizeof(s->controller_id));
    taskENTER_CRITICAL(&s_mu);
    memcpy(s->action, s_action, sizeof(s->action));
    memcpy(s->last, s_last, sizeof(s->last));
    taskEXIT_CRITICAL(&s_mu);
}

#else /* !CONFIG_NBL_HAWKBIT */

#include <string.h>

#include "nbl_hawkbit_esp.h"

void nbl_hawkbit_start(const char *controller_id, const char *nbl_version)
{
    (void)controller_id, (void)nbl_version;
}

esp_err_t nbl_hawkbit_set_token(const char *token)
{
    (void)token;
    return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t nbl_hawkbit_poll(void)
{
    return ESP_ERR_NOT_SUPPORTED;
}

void nbl_hawkbit_get_status(nbl_hawkbit_status_t *s)
{
    memset(s, 0, sizeof(*s));
}

#endif
