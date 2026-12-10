// Events: the history and the application's callback. See netbird_lite.h.
#include "nbl_events.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "esp_timer.h"
#include "freertos/FreeRTOS.h"

static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;
static nbl_event_t s_hist[NBL_EVENT_HISTORY];
static uint32_t s_seq;
static nbl_event_cb_t s_cb;
static void *s_cb_arg;

static const struct {
    nbl_ev_severity_t sev;
    nbl_ev_category_t cat;
    const char *msg;
} DEF[] = {
    [NBL_EVT_CONNECTED] = {NBL_EV_INFO, NBL_EV_CONNECTIVITY, "Connected"},
    [NBL_EVT_DISCONNECTED] = {NBL_EV_WARNING, NBL_EV_CONNECTIVITY, "Disconnected"},
    [NBL_EVT_LOGIN_REJECTED] = {NBL_EV_ERROR, NBL_EV_AUTHENTICATION, "Login rejected"},
    [NBL_EVT_SSO_REQUIRED] = {NBL_EV_WARNING, NBL_EV_AUTHENTICATION, "SSO login required"},
    [NBL_EVT_SIGNAL_UP] = {NBL_EV_INFO, NBL_EV_CONNECTIVITY, "Signal connected"},
    [NBL_EVT_SIGNAL_DOWN] = {NBL_EV_WARNING, NBL_EV_CONNECTIVITY, "Signal disconnected"},
    [NBL_EVT_RELAY_UP] = {NBL_EV_INFO, NBL_EV_CONNECTIVITY, "Relay connected"},
    [NBL_EVT_RELAY_DOWN] = {NBL_EV_WARNING, NBL_EV_CONNECTIVITY, "Relay disconnected"},
    [NBL_EVT_NETMAP_UPDATED] = {NBL_EV_INFO, NBL_EV_SYSTEM, "Network map updated"},
    [NBL_EVT_ROUTE_PEER_CHANGED] = {NBL_EV_WARNING, NBL_EV_NETWORK, "Routing peer changed"},
    [NBL_EVT_ROUTE_NO_PEER] = {NBL_EV_WARNING, NBL_EV_NETWORK, "No routing peer available"},
    [NBL_EVT_DNS_UNREACHABLE] = {NBL_EV_WARNING, NBL_EV_DNS, "Nameserver group unreachable"},
    [NBL_EVT_DNS_RECOVERED] = {NBL_EV_INFO, NBL_EV_DNS, "Nameserver group recovered"},
    [NBL_EVT_REMOTE_JOB] = {NBL_EV_INFO, NBL_EV_SYSTEM, "Remote job done"},
    [NBL_EVT_REMOTE_JOB_FAILED] = {NBL_EV_WARNING, NBL_EV_SYSTEM, "Remote job failed"},
    [NBL_EVT_OFFLINE_REBOOT] = {NBL_EV_CRITICAL, NBL_EV_SYSTEM, "Offline reboot"},
    [NBL_EVT_OTA_STARTED] = {NBL_EV_INFO, NBL_EV_SYSTEM, "Firmware update started"},
    [NBL_EVT_OTA_INSTALLED] = {NBL_EV_INFO, NBL_EV_SYSTEM, "Firmware update installed"},
    [NBL_EVT_OTA_FAILED] = {NBL_EV_WARNING, NBL_EV_SYSTEM, "Firmware update failed"},
    [NBL_EVT_OTA_CONFIRMED] = {NBL_EV_INFO, NBL_EV_SYSTEM, "Firmware update confirmed"},
    [NBL_EVT_OTA_ROLLED_BACK] = {NBL_EV_ERROR, NBL_EV_SYSTEM, "Firmware update rolled back"},
    [NBL_EVT_SSO_EXPIRING] = {NBL_EV_WARNING, NBL_EV_AUTHENTICATION, "Session expiry warning"},
    [NBL_EVT_SSO_RENEWED] = {NBL_EV_INFO, NBL_EV_AUTHENTICATION, "Session extended"},
    [NBL_EVT_SSO_RENEW_FAILED] = {NBL_EV_ERROR, NBL_EV_AUTHENTICATION, "Session extension failed"},
};

void nbl_event_post(nbl_event_id_t id, const char *user_message, const char *meta_fmt, ...)
{
    if ((unsigned)id >= sizeof(DEF) / sizeof(DEF[0])) {
        return;
    }
    nbl_event_t e = {0};
    e.id = id;
    e.severity = DEF[id].sev;
    e.category = DEF[id].cat;
    e.uptime_us = esp_timer_get_time();
    time_t t = time(NULL);
    e.time = t > 1600000000 ? (int64_t)t : 0; /* before 2020: the clock is not set */
    strlcpy(e.message, DEF[id].msg, sizeof(e.message));
    if (user_message) {
        strlcpy(e.user_message, user_message, sizeof(e.user_message));
    }
    if (meta_fmt) {
        va_list ap;
        va_start(ap, meta_fmt);
        vsnprintf(e.meta, sizeof(e.meta), meta_fmt, ap);
        va_end(ap);
    }
    taskENTER_CRITICAL(&s_lock);
    e.seq = ++s_seq;
    s_hist[(e.seq - 1) % NBL_EVENT_HISTORY] = e;
    nbl_event_cb_t cb = s_cb;
    void *arg = s_cb_arg;
    taskEXIT_CRITICAL(&s_lock);
    if (cb) {
        cb(&e, arg);
    }
}

void nbl_set_event_cb(nbl_event_cb_t cb, void *arg)
{
    taskENTER_CRITICAL(&s_lock);
    s_cb = cb;
    s_cb_arg = arg;
    taskEXIT_CRITICAL(&s_lock);
}

int nbl_get_events(nbl_event_t *out, int max)
{
    int n = 0;
    taskENTER_CRITICAL(&s_lock);
    uint32_t last = s_seq, first = last > NBL_EVENT_HISTORY ? last - NBL_EVENT_HISTORY + 1 : 1;
    if (max > 0 && last >= first && (uint32_t)max < last - first + 1) {
        first = last - (uint32_t)max + 1;
    }
    for (uint32_t s = first; s <= last && n < max; s++) {
        out[n++] = s_hist[(s - 1) % NBL_EVENT_HISTORY];
    }
    taskEXIT_CRITICAL(&s_lock);
    return n;
}
