// SSO login with the device authorization grant: the HTTPS requests to the identity provider, the
// polling for a confirmed code, and the renewal of a login in a task of its own.
#include "nbl_sso_esp.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nbl_https_esp.h"

static const char *TAG = "nbl_sso";

#define SSO_BUF 16384 /* token endpoint answer: access, ID and refresh token (groups claims) */
#define SSO_TOKEN_CAP 8192
#define FORM_CAP 512

int nbl_sso_post(const char *url, const char *form, char *resp, size_t cap, char **body, size_t *blen)
{
    return nbl_https("POST", url, "Accept: application/json\r\n", "application/x-www-form-urlencoded", form,
                     strlen(form), resp, cap, body, blen);
}

static bool flow_sleep(const nbl_sso_io_t *io, int s)
{
    for (int t = 0; t < s * 10 && !*io->stop; t++) {
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    return !*io->stop;
}

static void flow_err(const nbl_sso_io_t *io, const char *fmt, ...)
{
    char m[96];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m, sizeof(m), fmt, ap);
    va_end(ap);
    io->err(io->ctx, m);
}

char *nbl_sso_device_login(const nbl_sso_cfg_t *cfg, const nbl_sso_io_t *io)
{
    char *buf = heap_caps_malloc_prefer(SSO_BUF, 2, MALLOC_CAP_SPIRAM, MALLOC_CAP_8BIT);
    char *tok = malloc(SSO_TOKEN_CAP), *form = malloc(FORM_CAP);
    nbl_sso_code_t *code = malloc(sizeof(*code));
    char *got = NULL;
    if (!buf || !tok || !form || !code) {
        flow_err(io, "SSO: out of memory");
        goto out;
    }
    while (!*io->stop && !got) {
        int fl = nbl_sso_form_add(form, FORM_CAP, 0, "client_id", cfg->client_id);
        fl = nbl_sso_form_add(form, FORM_CAP, fl, "audience", cfg->audience);
        fl = nbl_sso_form_add(form, FORM_CAP, fl, "scope", cfg->scope);
        char *body;
        size_t bl;
        int hs = fl < 0 ? -1 : nbl_sso_post(cfg->device_ep, form, buf, SSO_BUF, &body, &bl);
        if (hs != 200 || nbl_sso_parse_code(body, bl, code) < 0) {
            flow_err(io, "SSO: no device code from the identity provider (HTTP %d)", hs);
            goto out;
        }
        ESP_LOGW(TAG, "SSO login: open %s and confirm the code %s (valid %d min)", code->uri, code->user_code,
                 code->expires_s / 60);
        io->show(io->ctx, code->uri, code->user_code);
        int64_t end = esp_timer_get_time() + (int64_t)code->expires_s * 1000000;
        int interval = code->interval_s;
        fl = nbl_sso_form_add(form, FORM_CAP, 0, "client_id", cfg->client_id);
        fl = nbl_sso_form_add(form, FORM_CAP, fl, "grant_type", "urn:ietf:params:oauth:grant-type:device_code");
        fl = nbl_sso_form_add(form, FORM_CAP, fl, "device_code", code->device_code);
        if (fl < 0) {
            flow_err(io, "SSO: device code too long");
            goto out;
        }
        while (flow_sleep(io, interval) && esp_timer_get_time() < end) {
            hs = nbl_sso_post(cfg->token_ep, form, buf, SSO_BUF, &body, &bl);
            if (hs == NBL_HTTPS_TOO_BIG) {
                flow_err(io, "SSO: the identity provider's token answer is larger than 16 KB "
                             "(a smaller scope or fewer claims are needed)");
                goto out;
            }
            if (hs < 0 || hs >= 500) {
                continue; /* the provider is not reachable now: the code stays valid */
            }
            if (hs == 429) {
                interval += 5; /* rate limited: as slow_down, the code stays valid */
                continue;
            }
            char err[40];
            nbl_sso_poll_t r = nbl_sso_parse_token(body, bl, cfg->use_id_token, tok, SSO_TOKEN_CAP, err,
                                                   sizeof(err));
            if (r == NBL_SSO_PENDING) {
                continue;
            }
            if (r == NBL_SSO_SLOW_DOWN) {
                interval += 5;
                continue;
            }
            if (r == NBL_SSO_TOKEN) {
                got = strdup(tok);
                if (!got) {
                    flow_err(io, "SSO: out of memory");
                    goto out;
                }
                ESP_LOGI(TAG, "SSO login confirmed");
                break;
            }
            if (r == NBL_SSO_DENIED) {
                flow_err(io, "SSO login refused at the identity provider: new code");
                break;
            }
            if (r == NBL_SSO_EXPIRED) {
                break;
            }
            char oe[8];
            if (hs != 200 && nbl_json_str(body, bl, "error", oe, sizeof(oe)) == -1) {
                continue; /* not an OAuth answer (a proxy's error page): the code stays valid */
            }
            flow_err(io, "SSO: token request failed (HTTP %d, %.40s)", hs, err[0] ? err : "?");
            goto out;
        }
    }
out:
    io->show(io->ctx, "", "");
    if (tok) {
        memset(tok, 0, SSO_TOKEN_CAP);
    }
    if (buf) {
        memset(buf, 0, SSO_BUF); /* the raw answer: access, ID and refresh token */
    }
    free(buf);
    free(tok);
    free(form);
    free(code);
    return got;
}

/* ============================== Renewal ============================== */

/* One renewal at a time. The task writes url/code/err and at the end jwt, under the lock; the
 * control task takes them with nbl_sso_renew_poll(). */
static struct {
    SemaphoreHandle_t mu;
    bool running;       /* the task exists */
    bool done;          /* it finished: jwt (or err) waits for the poll */
    volatile bool stop;
    bool changed;       /* url/code changed since the last poll */
    char url[192], code[24], err[96];
    char *jwt;
    nbl_sso_cfg_t cfg;
} R;

static void jwt_free(char *j)
{
    if (j) {
        memset(j, 0, strlen(j)); /* a bearer token: not left in freed heap */
        free(j);
    }
}

static void rn_show(void *ctx, const char *url, const char *code)
{
    (void)ctx;
    xSemaphoreTake(R.mu, portMAX_DELAY);
    strlcpy(R.url, url, sizeof(R.url));
    strlcpy(R.code, code, sizeof(R.code));
    R.changed = true;
    xSemaphoreGive(R.mu);
}

static void rn_err(void *ctx, const char *msg)
{
    (void)ctx;
    ESP_LOGW(TAG, "Renewal: %s", msg);
    xSemaphoreTake(R.mu, portMAX_DELAY);
    strlcpy(R.err, msg, sizeof(R.err));
    xSemaphoreGive(R.mu);
}

static void rn_task(void *arg)
{
    (void)arg;
    nbl_sso_io_t io = {.show = rn_show, .err = rn_err, .stop = &R.stop, .ctx = NULL};
    char *jwt = nbl_sso_device_login(&R.cfg, &io);
    xSemaphoreTake(R.mu, portMAX_DELAY);
    if (R.stop) {
        jwt_free(jwt); /* stopped: nobody takes it */
        jwt = NULL;
    } else {
        R.jwt = jwt;
        R.done = true;
    }
    R.running = false;
    xSemaphoreGive(R.mu);
    vTaskDelete(NULL);
}

int nbl_sso_renew_start(const nbl_sso_cfg_t *cfg)
{
    if (!R.mu && !(R.mu = xSemaphoreCreateMutex())) {
        return -1;
    }
    xSemaphoreTake(R.mu, portMAX_DELAY);
    bool busy = R.running || R.done;
    if (!busy) {
        R.cfg = *cfg;
        R.stop = false;
        R.changed = false;
        R.url[0] = R.code[0] = R.err[0] = 0;
        R.running = true;
    }
    xSemaphoreGive(R.mu);
    if (busy) {
        return -1;
    }
    /* HTTPS with the certificate bundle needs about 6 KB of stack */
    if (xTaskCreate(rn_task, "nbl_sso", 8192, NULL, 4, NULL) != pdPASS) {
        xSemaphoreTake(R.mu, portMAX_DELAY);
        R.running = false;
        xSemaphoreGive(R.mu);
        return -1;
    }
    return 0;
}

nbl_sso_renew_state_t nbl_sso_renew_poll(char *url, size_t ucap, char *code, size_t ccap, char **jwt, char *err,
                                         size_t ecap)
{
    if (!R.mu) {
        return NBL_RENEW_IDLE;
    }
    nbl_sso_renew_state_t s;
    xSemaphoreTake(R.mu, portMAX_DELAY);
    if (R.changed) { /* a code change first, then the end */
        strlcpy(url, R.url, ucap);
        strlcpy(code, R.code, ccap);
        R.changed = false;
        s = NBL_RENEW_CODE;
    } else if (R.done) {
        *jwt = R.jwt;
        strlcpy(err, R.err, ecap);
        R.jwt = NULL;
        R.done = false;
        s = NBL_RENEW_DONE;
    } else {
        s = R.running ? NBL_RENEW_RUNNING : NBL_RENEW_IDLE;
    }
    xSemaphoreGive(R.mu);
    return s;
}

bool nbl_sso_renew_stop(void)
{
    if (!R.mu) {
        return false;
    }
    xSemaphoreTake(R.mu, portMAX_DELAY);
    R.stop = true;
    jwt_free(R.jwt);
    R.jwt = NULL;
    R.done = false;
    R.changed = false;
    bool running = R.running;
    xSemaphoreGive(R.mu);
    return running;
}
