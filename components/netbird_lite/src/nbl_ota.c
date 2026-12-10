// Firmware updates (CONFIG_NBL_OTA): an image written by the application (nbl_ota_begin/write/
// finish, e.g. an upload to its own HTTP server) or pulled from a URL (nbl_ota_check), and the
// rollback that makes it safe on a device nobody can reach: a new image runs on trial and is
// confirmed only once it had a NetBird connection for a minute; otherwise the bootloader goes
// back to the previous one (a crash or reset) or this module does (CONFIG_NBL_OTA_CONFIRM_MIN).
#include "sdkconfig.h"

#include "netbird_lite.h"

#if CONFIG_NBL_OTA

#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "esp_image_format.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nbl_crypto.h"
#include "nbl_events.h"
#include "nbl_ota.h"
#include "nvs.h"

static const char *TAG = "nbl_ota";

#define CONFIRM_STABLE_US (60LL * 1000000)   /* connected this long: the new image works */
#define FIRST_CHECK_US (5LL * 60 * 1000000)  /* first pull check after boot */
#define NVS_TRY "ota_try"                    /* "<slot>|<version>" of the image on trial */
#define NVS_BAD "ota_bad"                    /* the version rolled back last: never pulled again */
#define PULL_STACK 8192
/* image header, first segment header, then the application description */
#define HEAD_LEN (sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t) + sizeof(esp_app_desc_t))

struct nbl_ota {
    esp_ota_handle_t h;
    const esp_partition_t *part;
    uint8_t head[HEAD_LEN];
    size_t got;
    char version[32];
    const char *source; /* for the log and the events: "upload", "hawkbit" */
};

static atomic_bool s_busy;
static volatile bool s_trial;     /* the running image is pending verification */
static int64_t s_conn_since;      /* control task only */
static esp_timer_handle_t s_confirm_timer, s_pull_timer;
static portMUX_TYPE s_mu = portMUX_INITIALIZER_UNLOCKED;
static char s_last[80]; /* the last result, for nbl_ota_get_status() */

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

static bool take(const char **why)
{
    if (s_trial) {
        *why = "the running firmware is still on trial";
        return false;
    }
    bool f = false;
    if (!atomic_compare_exchange_strong(&s_busy, &f, true)) {
        *why = "another update is running";
        return false;
    }
    return true;
}

/* The image must be this application (a wrong one would boot, fail to connect and be rolled
 * back, after up to CONFIG_NBL_OTA_CONFIRM_MIN minutes offline). */
static bool desc_ok(const esp_app_desc_t *d, const char **why)
{
    if (d->magic_word != ESP_APP_DESC_MAGIC_WORD) {
        *why = "not an ESP-IDF application image";
        return false;
    }
    if (strncmp(d->project_name, esp_app_get_description()->project_name, sizeof(d->project_name)) != 0) {
        *why = "the image is another project";
        return false;
    }
    return true;
}

/* The version of the last image that was rolled back, "" if none: recorded at the rollback (the
 * slot that held it is overwritten by the next update), else the slot's own description. */
static void rolled_back_version(char *out, size_t cap)
{
    out[0] = 0;
    nvs_handle_t n;
    if (nvs_open(NBL_NVS_NS, NVS_READONLY, &n) == ESP_OK) {
        size_t l = cap;
        if (nvs_get_str(n, NVS_BAD, out, &l) != ESP_OK) {
            out[0] = 0;
        }
        nvs_close(n);
    }
    if (out[0]) {
        return;
    }
    const esp_partition_t *p = esp_ota_get_last_invalid_partition();
    esp_app_desc_t d;
    if (p && esp_ota_get_partition_description(p, &d) == ESP_OK) {
        strlcpy(out, d.version, cap);
    }
}

/* After esp_ota_set_boot_partition(): which slot and version go on trial, so that the next boot
 * can tell a rollback (it runs from another slot) from the new image. */
static void record_try(const esp_partition_t *p, const char *version)
{
    char v[64];
    snprintf(v, sizeof(v), "%.16s|%.32s", p->label, version);
    nvs_handle_t n;
    if (nvs_open(NBL_NVS_NS, NVS_READWRITE, &n) == ESP_OK) {
        nvs_set_str(n, NVS_TRY, v);
        nvs_commit(n);
        nvs_close(n);
    }
}

static void record_bad(const char *version)
{
    nvs_handle_t n;
    if (nvs_open(NBL_NVS_NS, NVS_READWRITE, &n) == ESP_OK) {
        nvs_set_str(n, NVS_BAD, version);
        nvs_commit(n);
        nvs_close(n);
    }
}

static void clear_try(void)
{
    nvs_handle_t n;
    if (nvs_open(NBL_NVS_NS, NVS_READWRITE, &n) == ESP_OK) {
        if (nvs_erase_key(n, NVS_TRY) == ESP_OK) {
            nvs_commit(n);
        }
        nvs_close(n);
    }
}

/* ---- writing an image the application received ---- */

nbl_ota_t *nbl_ota_begin(size_t size, const char **why)
{
    return nbl_ota_begin_src(size, "upload", why);
}

nbl_ota_t *nbl_ota_begin_src(size_t size, const char *source, const char **why)
{
    const char *w = NULL;
    why = why ? why : &w;
    if (!take(why)) {
        return NULL;
    }
    nbl_ota_t *o = calloc(1, sizeof(*o));
    if (!o) {
        *why = "out of memory";
        goto fail;
    }
    o->source = source;
    o->part = esp_ota_get_next_update_partition(NULL);
    if (!o->part) {
        *why = "no OTA partition (partition table with ota_0 and ota_1)";
        goto fail;
    }
    if (size && size > o->part->size) {
        *why = "the image is larger than the OTA partition";
        goto fail;
    }
    if (esp_ota_begin(o->part, OTA_WITH_SEQUENTIAL_WRITES, &o->h) != ESP_OK) {
        *why = "cannot start writing the OTA partition";
        goto fail;
    }
    ESP_LOGI(TAG, "Receiving a firmware image (%u bytes) for %s", (unsigned)size, o->part->label);
    set_last("receiving");
    return o;
fail:
    ESP_LOGW(TAG, "Firmware update refused: %s", *why);
    nbl_event_post(NBL_EVT_OTA_FAILED, NULL, "source=%s reason=%s", source, *why);
    free(o);
    atomic_store(&s_busy, false);
    return NULL;
}

esp_err_t nbl_ota_write(nbl_ota_t *o, const void *data, size_t len, const char **why)
{
    const char *w = NULL;
    why = why ? why : &w;
    const uint8_t *p = data;
    if (o->got < HEAD_LEN) { /* the head first: is it this application? */
        size_t k = HEAD_LEN - o->got < len ? HEAD_LEN - o->got : len;
        memcpy(o->head + o->got, p, k);
        o->got += k;
        p += k;
        len -= k;
        if (o->got < HEAD_LEN) {
            return ESP_OK;
        }
        const esp_image_header_t *ih = (const esp_image_header_t *)o->head;
        const esp_app_desc_t *d =
            (const esp_app_desc_t *)(o->head + sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t));
        if (ih->magic != ESP_IMAGE_HEADER_MAGIC) {
            *why = "not an ESP-IDF application image";
            return ESP_ERR_INVALID_ARG;
        }
        if (!desc_ok(d, why)) {
            return ESP_ERR_INVALID_ARG;
        }
        strlcpy(o->version, d->version, sizeof(o->version));
        ESP_LOGI(TAG, "Image version %s (running %s)", o->version, esp_app_get_description()->version);
        nbl_event_post(NBL_EVT_OTA_STARTED, NULL, "source=%s version=%s", o->source, o->version);
        if (esp_ota_write(o->h, o->head, HEAD_LEN) != ESP_OK) {
            *why = "flash write failed";
            return ESP_FAIL;
        }
    } else {
        o->got += len;
    }
    if (len && esp_ota_write(o->h, p, len) != ESP_OK) {
        *why = "flash write failed";
        return ESP_FAIL;
    }
    return ESP_OK;
}

static void installed(const esp_partition_t *p, const char *version, const char *source)
{
    record_try(p, version);
    ESP_LOGI(TAG, "Firmware %s installed in %s: on trial after the restart", version, p->label);
    set_last("installed %.32s, restart pending", version);
    nbl_event_post(NBL_EVT_OTA_INSTALLED, "A firmware update was installed: the device restarts.",
                   "source=%s version=%s", source, version);
}

esp_err_t nbl_ota_finish(nbl_ota_t *o, const char **why)
{
    const char *w = NULL;
    why = why ? why : &w;
    esp_err_t e = ESP_FAIL;
    if (o->got < HEAD_LEN) {
        *why = "the image is too short";
        esp_ota_abort(o->h);
    } else if ((e = esp_ota_end(o->h)) != ESP_OK) {
        /* esp_ota_end() checks the image, with signed app images also the signature */
        *why = e == ESP_ERR_OTA_VALIDATE_FAILED ? "the image is invalid or not signed with this device's key"
                                                 : "the image could not be finished";
    } else if ((e = esp_ota_set_boot_partition(o->part)) != ESP_OK) {
        *why = "cannot select the new image for the next boot";
    }
    if (e == ESP_OK) {
        installed(o->part, o->version, o->source);
    } else {
        e = e == ESP_OK ? ESP_FAIL : e;
        ESP_LOGW(TAG, "Firmware update failed: %s", *why);
        set_last("failed: %.60s", *why);
        nbl_event_post(NBL_EVT_OTA_FAILED, NULL, "source=%s reason=%s", o->source, *why);
    }
    free(o);
    atomic_store(&s_busy, false);
    return e;
}

void nbl_ota_abort(nbl_ota_t *o, const char *why)
{
    if (!o) {
        return;
    }
    esp_ota_abort(o->h);
    why = why ? why : "aborted";
    ESP_LOGW(TAG, "Firmware update failed: %s", why);
    set_last("failed: %.60s", why);
    nbl_event_post(NBL_EVT_OTA_FAILED, NULL, "source=%s reason=%s", o->source, why);
    free(o);
    atomic_store(&s_busy, false);
}

const char *nbl_ota_version(const nbl_ota_t *o)
{
    return o->version;
}

void nbl_ota_drop(nbl_ota_t *o)
{
    if (o) {
        esp_ota_abort(o->h);
        free(o);
        atomic_store(&s_busy, false);
    }
}

/* ---- pulling an image from a URL ---- */

static void pull_task(void *arg)
{
    char *url = arg;
    const char *why = NULL;
    char rolled[32];
    rolled_back_version(rolled, sizeof(rolled)); /* before the download overwrites that slot */
    esp_http_client_config_t hc = {
        .url = url,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 20000,
        .keep_alive_enable = true,
    };
    esp_https_ota_config_t oc = {.http_config = &hc};
    esp_https_ota_handle_t h = NULL;
    esp_app_desc_t d;
    bool started = false;
    if (esp_https_ota_begin(&oc, &h) != ESP_OK) {
        why = "cannot fetch the image URL";
        goto out;
    }
    if (esp_https_ota_get_img_desc(h, &d) != ESP_OK || !desc_ok(&d, &why)) {
        why = why ? why : "cannot read the image description";
        goto out;
    }
    if (!strncmp(d.version, esp_app_get_description()->version, sizeof(d.version))) {
        ESP_LOGI(TAG, "Firmware %s is up to date", d.version);
        set_last("up to date (%.32s)", d.version);
        goto out_quiet;
    }
    if (rolled[0] && !strncmp(d.version, rolled, sizeof(d.version))) {
        ESP_LOGW(TAG, "Not installing %s again: it was rolled back", d.version);
        set_last("skipped %.32s: rolled back before", d.version);
        goto out_quiet;
    }
    ESP_LOGI(TAG, "Downloading firmware %s (running %s)", d.version, esp_app_get_description()->version);
    nbl_event_post(NBL_EVT_OTA_STARTED, NULL, "source=url version=%s", d.version);
    set_last("downloading %.32s", d.version);
    started = true;
    esp_err_t e;
    while ((e = esp_https_ota_perform(h)) == ESP_ERR_HTTPS_OTA_IN_PROGRESS) {
    }
    if (e != ESP_OK || !esp_https_ota_is_complete_data_received(h)) {
        why = "download failed";
        goto out;
    }
    e = esp_https_ota_finish(h); /* checks the image (and its signature), sets the boot slot */
    h = NULL;
    if (e != ESP_OK) {
        why = e == ESP_ERR_OTA_VALIDATE_FAILED ? "the image is invalid or not signed with this device's key"
                                               : "the image could not be finished";
        goto out;
    }
    const esp_partition_t *boot = esp_ota_get_boot_partition();
    installed(boot, d.version, "url");
    free(url);
    vTaskDelay(pdMS_TO_TICKS(1000)); /* the event callback and the log get out */
    esp_restart();
out:
    ESP_LOGW(TAG, "Firmware update from %s failed: %s", url, why);
    set_last("failed: %.60s", why);
    if (started || strcmp(why, "cannot fetch the image URL") != 0) {
        nbl_event_post(NBL_EVT_OTA_FAILED, NULL, "source=url reason=%s", why);
    }
out_quiet:
    if (h) {
        esp_https_ota_abort(h);
    }
    free(url);
    atomic_store(&s_busy, false);
    vTaskDelete(NULL);
}

esp_err_t nbl_ota_check(const char *url)
{
    url = url && url[0] ? url : CONFIG_NBL_OTA_URL;
    if (!url[0]) {
        return ESP_ERR_INVALID_ARG;
    }
    const char *why;
    if (!take(&why)) {
        ESP_LOGI(TAG, "Update check skipped: %s", why);
        return ESP_ERR_INVALID_STATE;
    }
    char *u = strdup(url);
    if (!u || xTaskCreate(pull_task, "nbl_ota", PULL_STACK, u, 4, NULL) != pdPASS) {
        free(u);
        atomic_store(&s_busy, false);
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

static void pull_timer_cb(void *arg)
{
    (void)arg;
    if (!s_trial) {
        nbl_ota_check(NULL);
    }
}

/* ---- trial and rollback ---- */

static void confirm_timeout(void *arg)
{
    (void)arg;
    if (!s_trial) {
        return;
    }
    ESP_LOGE(TAG, "New firmware not confirmed within %d min: rolling back", CONFIG_NBL_OTA_CONFIRM_MIN);
    /* the event is posted after the restart, by the older image (nbl_ota_boot()) */
    esp_ota_mark_app_invalid_rollback_and_reboot();
}

void nbl_ota_boot(void)
{
    const esp_partition_t *run = esp_ota_get_running_partition();
    const char *ver = esp_app_get_description()->version;
    esp_ota_img_states_t st;
    s_trial = run && esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY;

    char tr[64] = "";
    size_t l = sizeof(tr);
    nvs_handle_t n;
    if (nvs_open(NBL_NVS_NS, NVS_READONLY, &n) == ESP_OK) {
        if (nvs_get_str(n, NVS_TRY, tr, &l) != ESP_OK) {
            tr[0] = 0;
        }
        nvs_close(n);
    }
    char *bar = strchr(tr, '|');
    if (bar && run) {
        *bar = 0;
        if (strcmp(tr, run->label) != 0) { /* the new image did not keep the slot */
            ESP_LOGE(TAG, "Firmware %s was rolled back; running %s", bar + 1, ver);
            set_last("rolled back from %.32s", bar + 1);
            nbl_event_post(NBL_EVT_OTA_ROLLED_BACK, "A firmware update failed and was undone.",
                           "version=%s running=%s", bar + 1, ver);
            record_bad(bar + 1);
            clear_try();
        }
    }
    if (s_trial) {
        if (!esp_ota_check_rollback_is_possible()) {
            ESP_LOGW(TAG, "Firmware %s: no older image to go back to, accepted as it is", ver);
            esp_ota_mark_app_valid_cancel_rollback();
            s_trial = false;
            clear_try();
        } else {
            ESP_LOGW(TAG, "Firmware %s on trial: accepted after 1 min connected, rolled back after %d min without",
                     ver, CONFIG_NBL_OTA_CONFIRM_MIN);
            set_last("on trial");
            const esp_timer_create_args_t a = {.callback = confirm_timeout, .name = "nbl_ota_confirm"};
            if (esp_timer_create(&a, &s_confirm_timer) != ESP_OK ||
                esp_timer_start_once(s_confirm_timer, (int64_t)CONFIG_NBL_OTA_CONFIRM_MIN * 60 * 1000000) != ESP_OK) {
                ESP_LOGE(TAG, "Rollback timer unavailable: a firmware that cannot connect stays until a reset");
            }
        }
    }
    if (CONFIG_NBL_OTA_URL[0]) {
        const esp_timer_create_args_t a = {.callback = pull_timer_cb, .name = "nbl_ota_pull"};
        if (esp_timer_create(&a, &s_pull_timer) == ESP_OK) {
            esp_timer_start_once(s_pull_timer, FIRST_CHECK_US);
        }
    }
}

void nbl_ota_tick(bool connected)
{
    static bool periodic;
    if (s_pull_timer && !periodic && !esp_timer_is_active(s_pull_timer)) {
        /* after the first check: every CONFIG_NBL_OTA_CHECK_MIN minutes */
        periodic = esp_timer_start_periodic(s_pull_timer, (int64_t)CONFIG_NBL_OTA_CHECK_MIN * 60 * 1000000) == ESP_OK;
    }
    if (!s_trial) {
        return;
    }
    int64_t now = esp_timer_get_time();
    if (!connected) {
        s_conn_since = 0;
        return;
    }
    if (!s_conn_since) {
        s_conn_since = now;
    }
    if (now - s_conn_since < CONFIRM_STABLE_US) {
        return;
    }
    if (esp_ota_mark_app_valid_cancel_rollback() != ESP_OK) {
        return;
    }
    s_trial = false;
    if (s_confirm_timer) {
        esp_timer_stop(s_confirm_timer);
    }
    clear_try();
    const char *ver = esp_app_get_description()->version;
    ESP_LOGI(TAG, "Firmware %s confirmed: connected for a minute", ver);
    set_last("confirmed %.32s", ver);
    nbl_event_post(NBL_EVT_OTA_CONFIRMED, NULL, "version=%s", ver);
}

void nbl_ota_get_status(nbl_ota_status_t *s)
{
    memset(s, 0, sizeof(*s));
    s->enabled = true;
    strlcpy(s->version, esp_app_get_description()->version, sizeof(s->version));
    const esp_partition_t *run = esp_ota_get_running_partition();
    if (run) {
        strlcpy(s->slot, run->label, sizeof(s->slot));
    }
    s->trial = s_trial;
    s->busy = atomic_load(&s_busy);
    taskENTER_CRITICAL(&s_mu);
    memcpy(s->last, s_last, sizeof(s->last));
    taskEXIT_CRITICAL(&s_mu);
}

#else /* !CONFIG_NBL_OTA */

#include <string.h>

nbl_ota_t *nbl_ota_begin(size_t size, const char **why)
{
    (void)size;
    if (why) {
        *why = "firmware updates are not enabled (CONFIG_NBL_OTA)";
    }
    return NULL;
}

esp_err_t nbl_ota_write(nbl_ota_t *o, const void *data, size_t len, const char **why)
{
    (void)o, (void)data, (void)len, (void)why;
    return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t nbl_ota_finish(nbl_ota_t *o, const char **why)
{
    (void)o, (void)why;
    return ESP_ERR_NOT_SUPPORTED;
}

void nbl_ota_abort(nbl_ota_t *o, const char *why)
{
    (void)o, (void)why;
}

esp_err_t nbl_ota_check(const char *url)
{
    (void)url;
    return ESP_ERR_NOT_SUPPORTED;
}

void nbl_ota_get_status(nbl_ota_status_t *s)
{
    memset(s, 0, sizeof(*s));
}

#endif
