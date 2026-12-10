// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
// netbird-lite example: joins a NetBird network and serves HTTP over the overlay.
//
//   GET  /            short greeting with the NetBird address
//   GET  /status      JSON with the client status, counters, heap and stack reserves
//   POST /echo        echoes the request body (up to 1 KB)
//   GET  /blob?n=N    N bytes of a fixed pattern (i % 251), for throughput and integrity tests
//   GET  /fetch?ip=A.B.C.D&port=N
//                     the device itself opens a TCP connection, sends "GET / HTTP/1.0" and reports
//                     the status line (shows that replies to outgoing connections pass the firewall)
//   POST /ota         firmware update: the image as the body (curl --data-binary @fw.bin), with
//                     "Authorization: Bearer <CONFIG_EXAMPLE_OTA_TOKEN>", only to the NetBird address;
//                     the device restarts into the new image on trial (CONFIG_NBL_OTA)
//   POST /ota/check[?url=U]  the same token: checks CONFIG_NBL_OTA_URL (or U) for a new image now
//   POST /hawkbit/poll        the same token: polls the hawkBit server now (CONFIG_NBL_HAWKBIT)
//   POST /hawkbit/token       the same token: the body is this device's hawkBit target token
//   POST /sso/renew   renews the SSO login now (only to the NetBird address): the code to confirm
//                     appears in /status (sso_url, sso_code)
//   TCP  8081         echo server that the test policy deliberately does NOT allow
//
// The status LED (CONFIG_EXAMPLE_STATUS_LED) shows the NetBird state: see status_led.c.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_event.h"
#include "status_led.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"
#include "netbird_lite.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"
#if CONFIG_EXAMPLE_CONNECT_WIFI
#include "esp_wifi.h"
#endif

static const char *TAG = "example";

/* Smallest free stack of a task since it started (bytes), 0 if the task does not exist. */
static unsigned stack_reserve(const char *task_name)
{
    TaskHandle_t t = xTaskGetHandle(task_name);
    return t ? (unsigned)uxTaskGetStackHighWaterMark(t) : 0;
}

static esp_err_t root_get(httpd_req_t *req)
{
    nbl_status_t st;
    nbl_get_status(&st);
    char buf[160];
    snprintf(buf, sizeof(buf), "hello from ESP32 over NetBird (%s), free heap: %u bytes\n", st.ip, (unsigned)esp_get_free_heap_size());
    httpd_resp_set_type(req, "text/plain");
    return httpd_resp_send(req, buf, HTTPD_RESP_USE_STRLEN);
}

/* Events: the callback runs in the client's task (see nbl_set_event_cb()): only log here. A
 * real device would set an LED or notify its own task. */
static const char *const EV_SEV[] = {"info", "warning", "error", "critical"};

static void on_event(const nbl_event_t *ev, void *arg)
{
    (void)arg;
    ESP_LOGI(TAG, "event %lu [%s] %s %s", (unsigned long)ev->seq, EV_SEV[ev->severity & 3], ev->message, ev->meta);
}

/* JSON string body: quotes, backslashes and control characters escaped */
static size_t json_esc(char *out, size_t cap, const char *s)
{
    size_t o = 0;
    for (; *s && o + 7 < cap; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c < 0x20) {
            o += (size_t)snprintf(out + o, cap - o, "\\u%04x", c);
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = 0;
    return o;
}

static esp_err_t events_get(httpd_req_t *req)
{
    nbl_event_t *ev = malloc(NBL_EVENT_HISTORY * sizeof(*ev));
    char *buf = malloc(4096);
    if (!ev || !buf) {
        free(ev);
        free(buf);
        return httpd_resp_send_500(req);
    }
    int n = nbl_get_events(ev, NBL_EVENT_HISTORY);
    const size_t cap = 4096; /* room is kept for the closing "]" */
    size_t o = 0;
    buf[o++] = '[';
    for (int i = 0; i < n; i++) {
        char msg[200], um[200], meta[480];
        json_esc(msg, sizeof(msg), ev[i].message);
        json_esc(um, sizeof(um), ev[i].user_message);
        json_esc(meta, sizeof(meta), ev[i].meta);
        size_t room = cap - o - 2;
        int w = snprintf(buf + o, room, "%s{\"seq\":%lu,\"id\":%d,\"severity\":\"%s\",\"category\":%d,\"uptime_s\":%lld,"
                         "\"time\":%lld,\"message\":\"%s\",\"user_message\":\"%s\",\"meta\":\"%s\"}",
                         i ? "," : "", (unsigned long)ev[i].seq, (int)ev[i].id, EV_SEV[ev[i].severity & 3],
                         (int)ev[i].category, (long long)(ev[i].uptime_us / 1000000), (long long)ev[i].time, msg, um,
                         meta);
        if (w < 0 || (size_t)w >= room) {
            break; /* does not fit: the newer events are left out, the JSON stays whole */
        }
        o += (size_t)w;
    }
    buf[o++] = ']';
    buf[o] = 0;
    httpd_resp_set_type(req, "application/json");
    esp_err_t r = httpd_resp_send(req, buf, (ssize_t)o);
    free(ev);
    free(buf);
    return r;
}

/* Text from a server (a file name, an error) inside a JSON string: no quote, backslash or control. */
static void json_safe(char *s)
{
    for (; *s; s++) {
        if (*s == '"' || *s == '\\' || (unsigned char)*s < 0x20) {
            *s = '?';
        }
    }
}

static esp_err_t status_get(httpd_req_t *req)
{
    nbl_status_t st;
    nbl_get_status(&st);
    nbl_ota_status_t ota;
    nbl_ota_get_status(&ota);
    nbl_hawkbit_status_t hb;
    nbl_hawkbit_get_status(&hb);
    json_safe(ota.last);
    json_safe(hb.last);
    json_safe(hb.action);
    char buf[1600];
    snprintf(buf, sizeof(buf),
             "{\"fw\":\"%s\",\"fw_slot\":\"%s\",\"fw_trial\":%d,\"ota\":\"%s\",\"hawkbit\":\"%s\",\"hawkbit_action\":\"%s\",\"state\":%d,\"sso_url\":\"%s\",\"sso_code\":\"%s\",\"sso_expires\":%lld,\"sso_renewing\":%d,\"ip\":\"%s\",\"pubkey\":\"%s\",\"signal\":%d,\"relay\":%d,\"relays\":%d,\"peers\":%d,\"peers_up\":%d,\"peers_direct\":%d,\"peers_idle\":%d,\"peers_waiting\":%d,"
             "\"rules\":%d,\"relay_rx\":%u,\"relay_tx\":%u,\"relay_dropped\":%u,\"relay_reconnects\":%u,"
             "\"acl_pass\":%u,\"acl_drop\":%u,\"routes\":%d,\"route_rules\":%d,\"fwd_pass\":%u,\"client_routes\":%d,\"domain_routes\":%d,\"domain_route_ips\":%d,\"domain_routes_served\":%d,\"fwd_ips\":%d,\"dns_names\":%d,"
             "\"heap\":%u,\"heap_min\":%u,\"heap_largest\":%u,"
             "\"stack_ctrl\":%u,\"stack_relay\":%u,\"stack_tcpip\":%u,\"stack_main\":%u,\"stack_fwd\":%u,\"stack_httpd\":%u}\n",
             ota.version, ota.slot, ota.trial, ota.last, hb.enabled ? hb.last : "off", hb.action, st.state, st.sso_url, st.sso_code, (long long)st.sso_expires, st.sso_renewing, st.ip, st.pubkey, st.signal_up, st.relay_up, st.relays, st.peers, st.peers_up, st.peers_direct, st.peers_idle, st.peers_waiting, st.acl_rules,
             (unsigned)st.relay_rx, (unsigned)st.relay_tx, (unsigned)st.relay_dropped, (unsigned)st.relay_reconnects,
             (unsigned)st.acl_pass, (unsigned)st.acl_drop, st.routes, st.route_rules, (unsigned)st.fwd_pass, st.client_routes, st.domain_routes, st.domain_route_ips, st.domain_routes_served, st.domain_route_fwd_ips, st.dns_names,
             (unsigned)esp_get_free_heap_size(),
             (unsigned)esp_get_minimum_free_heap_size(), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),
             stack_reserve("nbl_ctrl"), stack_reserve("nbl_relay"), stack_reserve("tiT"), stack_reserve("main"), stack_reserve("nbl_fwd"), stack_reserve("httpd"));
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, buf, HTTPD_RESP_USE_STRLEN);
}

/* ---- firmware updates ---- */

/* Requests that may change the firmware: the token, and only over NetBird (the request came to
 * the device's NetBird address, so NetBird's access policies decide who can reach it). */
static esp_err_t send_409(httpd_req_t *req, const char *msg)
{
    httpd_resp_set_status(req, "409 Conflict");
    httpd_resp_set_type(req, "text/plain");
    httpd_resp_sendstr_chunk(req, msg);
    httpd_resp_sendstr_chunk(req, "\n");
    return httpd_resp_sendstr_chunk(req, NULL);
}

/* The request came to the device's NetBird address: NetBird's access policies decided who sent it. */
static bool over_netbird(httpd_req_t *req)
{
    nbl_status_t st;
    nbl_get_status(&st);
    struct sockaddr_in local;
    socklen_t sl = sizeof(local);
    char ip[16];
    strlcpy(ip, st.ip, sizeof(ip));
    ip[strcspn(ip, "/")] = 0;
    struct in_addr nb;
    if (getsockname(httpd_req_to_sockfd(req), (struct sockaddr *)&local, &sl) != 0 || !inet_aton(ip, &nb) ||
        local.sin_addr.s_addr != nb.s_addr) {
        httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "only over NetBird");
        return false;
    }
    return true;
}

static bool ota_allowed(httpd_req_t *req)
{
    const char *tok = CONFIG_EXAMPLE_OTA_TOKEN;
    if (!tok[0]) {
        httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "OTA disabled (CONFIG_EXAMPLE_OTA_TOKEN is empty)");
        return false;
    }
    if (!over_netbird(req)) {
        return false;
    }
    char auth[96];
    if (httpd_req_get_hdr_value_str(req, "Authorization", auth, sizeof(auth)) != ESP_OK ||
        strncmp(auth, "Bearer ", 7) != 0) {
        httpd_resp_send_err(req, HTTPD_401_UNAUTHORIZED, "token required");
        return false;
    }
    const char *a = auth + 7;
    size_t al = strlen(a), tl = strlen(tok);
    unsigned d = (unsigned)(al ^ tl);
    for (size_t i = 0; i < tl; i++) { /* constant time over the token */
        d |= (unsigned)(tok[i] ^ (i < al ? a[i] : 0));
    }
    if (d) {
        ESP_LOGW(TAG, "OTA request with a wrong token");
        httpd_resp_send_err(req, HTTPD_401_UNAUTHORIZED, "wrong token");
        return false;
    }
    return true;
}

static esp_err_t ota_post(httpd_req_t *req)
{
    if (!ota_allowed(req)) {
        return ESP_OK;
    }
    if (req->content_len == 0) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "send the image as the body");
    }
    const char *why = NULL;
    nbl_ota_t *o = nbl_ota_begin(req->content_len, &why);
    if (!o) {
        return send_409(req, why);
    }
    char *buf = malloc(4096);
    size_t left = req->content_len;
    while (buf && left) {
        int n = httpd_req_recv(req, buf, left < 4096 ? left : 4096);
        if (n == HTTPD_SOCK_ERR_TIMEOUT) {
            continue;
        }
        if (n <= 0) {
            why = "the upload stopped";
            break;
        }
        if (nbl_ota_write(o, buf, (size_t)n, &why) != ESP_OK) {
            break;
        }
        left -= (size_t)n;
    }
    free(buf);
    if (left || !buf) {
        why = why ? why : "out of memory";
        nbl_ota_abort(o, why);
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, why);
    }
    if (nbl_ota_finish(o, &why) != ESP_OK) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, why);
    }
    httpd_resp_sendstr(req, "installed, restarting: the new firmware is on trial until it connects\n");
    vTaskDelay(pdMS_TO_TICKS(500));
    esp_restart();
    return ESP_OK;
}

static esp_err_t ota_check_post(httpd_req_t *req)
{
    if (!ota_allowed(req)) {
        return ESP_OK;
    }
    char q[300], url[256] = "";
    if (httpd_req_get_url_query_str(req, q, sizeof(q)) == ESP_OK) {
        httpd_query_key_value(q, "url", url, sizeof(url));
    }
    esp_err_t e = nbl_ota_check(url[0] ? url : NULL);
    if (e == ESP_ERR_INVALID_ARG) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "no URL: ?url= or CONFIG_NBL_OTA_URL");
    }
    if (e != ESP_OK) {
        return send_409(req, "busy, on trial or OTA disabled (see /status)");
    }
    return httpd_resp_sendstr(req, "checking: see \"ota\" in /status\n");
}

/* hawkBit: poll now instead of at the next interval */
static esp_err_t hawkbit_poll_post(httpd_req_t *req)
{
    if (!ota_allowed(req)) {
        return ESP_OK;
    }
    if (nbl_hawkbit_poll() != ESP_OK) {
        return send_409(req, "hawkBit is off or has no target token (see \"hawkbit\" in /status)");
    }
    return httpd_resp_sendstr(req, "polling: see \"hawkbit\" in /status\n");
}

/* hawkBit: this device's target security token, as the request body (empty: remove it) */
static esp_err_t hawkbit_token_post(httpd_req_t *req)
{
    if (!ota_allowed(req)) {
        return ESP_OK;
    }
    char t[80];
    if (req->content_len >= sizeof(t)) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "token too long");
    }
    int got = 0, n;
    while (got < (int)req->content_len && (n = httpd_req_recv(req, t + got, req->content_len - got)) > 0) {
        got += n;
    }
    t[got] = 0;
    t[strcspn(t, "\r\n")] = 0;
    esp_err_t e = nbl_hawkbit_set_token(t);
    if (e != ESP_OK) {
        return send_409(req, esp_err_to_name(e));
    }
    return httpd_resp_sendstr(req, t[0] ? "token stored\n" : "token removed\n");
}

/* ---- SSO login ---- */

/* Starts a renewal of the SSO login. Harmless to anyone who can reach it: only a person of the
 * peer's own user can confirm the code, management refuses anyone else's login. */
static esp_err_t sso_renew_post(httpd_req_t *req)
{
    if (!over_netbird(req)) {
        return ESP_OK;
    }
    esp_err_t e = nbl_sso_renew();
    if (e == ESP_ERR_NOT_SUPPORTED) {
        return send_409(req, "SSO disabled (CONFIG_NBL_SSO)");
    }
    if (e != ESP_OK) {
        return send_409(req, "not an SSO login with a deadline, or a renewal runs already (see /status)");
    }
    return httpd_resp_sendstr(req, "renewing: confirm the code shown as sso_url/sso_code in /status\n");
}

static esp_err_t echo_post(httpd_req_t *req)
{
    char buf[1024];
    if (req->content_len > sizeof(buf)) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "body too large (max 1024 bytes)");
    }
    size_t got = 0;
    while (got < req->content_len) {
        int n = httpd_req_recv(req, buf + got, req->content_len - got);
        if (n == HTTPD_SOCK_ERR_TIMEOUT) {
            continue;
        }
        if (n <= 0) {
            return ESP_FAIL;
        }
        got += (size_t)n;
    }
    return httpd_resp_send(req, buf, (ssize_t)got);
}

static esp_err_t blob_get(httpd_req_t *req)
{
    char q[32] = "";
    httpd_req_get_url_query_str(req, q, sizeof(q));
    char v[16] = "";
    httpd_query_key_value(q, "n", v, sizeof(v));
    long n = atol(v);
    if (n < 0 || n > 4 * 1024 * 1024) {
        n = 0;
    }
    httpd_resp_set_type(req, "application/octet-stream");
    char chunk[512];
    for (long off = 0; off < n;) {
        size_t m = (size_t)(n - off) < sizeof(chunk) ? (size_t)(n - off) : sizeof(chunk);
        for (size_t i = 0; i < m; i++) {
            chunk[i] = (char)((off + (long)i) % 251);
        }
        if (httpd_resp_send_chunk(req, chunk, m) != ESP_OK) {
            return ESP_FAIL;
        }
        off += (long)m;
    }
    return httpd_resp_send_chunk(req, NULL, 0);
}

/* /resolve?name=N: getaddrinfo() as any application calls it, and nbl_dns_lookup() */
static esp_err_t resolve_get(httpd_req_t *req)
{
    char q[160] = "", name[128] = "", res[256];
    httpd_req_get_url_query_str(req, q, sizeof(q));
    if (httpd_query_key_value(q, "name", name, sizeof(name)) != ESP_OK || !name[0]) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "usage: /resolve?name=NAME");
    }
    for (char *c = name; *c; c++) {
        if (*c == '"' || *c == '\\' || (unsigned char)*c < 0x20) {
            return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad name");
        }
    }
    char gai[16] = "", nbl[16] = "";
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *ai = NULL;
    int rc = getaddrinfo(name, NULL, &hints, &ai);
    if (rc == 0 && ai) {
        inet_ntoa_r(((struct sockaddr_in *)ai->ai_addr)->sin_addr, gai, sizeof(gai));
    }
    freeaddrinfo(ai);
    uint32_t ip4;
    esp_err_t e = nbl_dns_lookup(name, &ip4);
    if (e == ESP_OK) {
        struct in_addr a = {.s_addr = ip4};
        inet_ntoa_r(a, nbl, sizeof(nbl));
    }
    snprintf(res, sizeof(res), "{\"name\":\"%s\",\"getaddrinfo\":\"%s\",\"gai_rc\":%d,\"netbird\":\"%s\"}\n", name, gai,
             rc, nbl);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, res, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t fetch_get(httpd_req_t *req)
{
    char q[64] = "", ip[16] = "", port[8] = "";
    httpd_req_get_url_query_str(req, q, sizeof(q));
    httpd_query_key_value(q, "ip", ip, sizeof(ip));
    httpd_query_key_value(q, "port", port, sizeof(port));
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(port))};
    if (!inet_aton(ip, &a.sin_addr) || a.sin_port == 0) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "usage: /fetch?ip=A.B.C.D&port=N");
    }
    char res[160];
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    struct timeval tv = {.tv_sec = 5};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    /* non-blocking connect with a 5 s limit (a blocking one waits for all SYN retries) */
    int connected = -1;
    if (s >= 0) {
        int fl = fcntl(s, F_GETFL, 0);
        fcntl(s, F_SETFL, fl | O_NONBLOCK);
        if (connect(s, (struct sockaddr *)&a, sizeof(a)) == 0 || errno == EINPROGRESS) {
            fd_set wf;
            FD_ZERO(&wf);
            FD_SET(s, &wf);
            int err = 0;
            socklen_t el = sizeof(err);
            if (select(s + 1, NULL, &wf, NULL, &tv) == 1 && getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el) == 0) {
                connected = err == 0 ? 0 : -1;
                errno = err;
            } else {
                errno = ETIMEDOUT;
            }
        }
        fcntl(s, F_SETFL, fl);
    }
    if (connected != 0) {
        snprintf(res, sizeof(res), "{\"ok\":false,\"error\":\"connect failed (errno %d)\"}\n", errno);
    } else {
        static const char rq[] = "GET / HTTP/1.0\r\n\r\n";
        char buf[256];
        int total = 0, n;
        send(s, rq, sizeof(rq) - 1, 0);
        int first = recv(s, buf, sizeof(buf) - 1, 0);
        if (first > 0) {
            total = first;
            while ((n = recv(s, buf + 64, sizeof(buf) - 65, 0)) > 0) { /* keep the first line in buf */
                total += n;
            }
            buf[first < 64 ? first : 64] = 0;
            char *eol = strpbrk(buf, "\r\n");
            if (eol) {
                *eol = 0;
            }
            snprintf(res, sizeof(res), "{\"ok\":true,\"bytes\":%d,\"status\":\"%.60s\"}\n", total, buf);
        } else {
            snprintf(res, sizeof(res), "{\"ok\":false,\"error\":\"no response (errno %d)\"}\n", errno);
        }
    }
    if (s >= 0) {
        close(s);
    }
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, res, HTTPD_RESP_USE_STRLEN);
}

/* TCP echo on port 8081: deliberately NOT allowed by the test policy, so the firewall must block it */
static void echo8081_task(void *arg)
{
    (void)arg;
    int ls = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(8081), .sin_addr.s_addr = htonl(INADDR_ANY)};
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(ls, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(ls, 2) != 0) {
        ESP_LOGE(TAG, "echo8081: bind/listen failed");
        vTaskDelete(NULL);
    }
    for (;;) {
        int c = accept(ls, NULL, NULL);
        if (c < 0) {
            continue;
        }
        char buf[128];
        int n;
        while ((n = recv(c, buf, sizeof(buf), 0)) > 0) {
            send(c, buf, n, 0);
        }
        close(c);
    }
}

void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    status_led_start(); /* white blink until the network and clock are there */
    ESP_ERROR_CHECK(example_connect());
#if CONFIG_EXAMPLE_CONNECT_WIFI && CONFIG_EXAMPLE_WIFI_PS_NONE
    /* Wi-Fi modem sleep adds up to one beacon interval (~100 ms) of latency per received packet. */
    esp_wifi_set_ps(WIFI_PS_NONE);
#endif

    httpd_config_t hc = HTTPD_DEFAULT_CONFIG();
    hc.stack_size = 6144; /* the default 4096 overflowed in /status (buffer, nbl_status_t, printf) */
    hc.max_uri_handlers = 15;
    hc.lru_purge_enable = true; /* an upload that stalls does not keep the last socket */
    httpd_handle_t srv = NULL;
    if (httpd_start(&srv, &hc) == ESP_OK) {
        const httpd_uri_t uris[] = {
            {.uri = "/", .method = HTTP_GET, .handler = root_get},
            {.uri = "/status", .method = HTTP_GET, .handler = status_get},
            {.uri = "/events", .method = HTTP_GET, .handler = events_get},
            {.uri = "/echo", .method = HTTP_POST, .handler = echo_post},
            {.uri = "/blob", .method = HTTP_GET, .handler = blob_get},
            {.uri = "/fetch", .method = HTTP_GET, .handler = fetch_get},
            {.uri = "/resolve", .method = HTTP_GET, .handler = resolve_get},
            {.uri = "/ota", .method = HTTP_POST, .handler = ota_post},
            {.uri = "/ota/check", .method = HTTP_POST, .handler = ota_check_post},
            {.uri = "/hawkbit/poll", .method = HTTP_POST, .handler = hawkbit_poll_post},
            {.uri = "/hawkbit/token", .method = HTTP_POST, .handler = hawkbit_token_post},
            {.uri = "/sso/renew", .method = HTTP_POST, .handler = sso_renew_post},
        };
        for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
            httpd_register_uri_handler(srv, &uris[i]);
        }
    }

    xTaskCreate(echo8081_task, "echo8081", 3072, NULL, 4, NULL);

    ESP_LOGI(TAG, "free heap before netbird-lite: %u bytes", (unsigned)esp_get_free_heap_size());
    nbl_config_t cfg = {
        .management_url = CONFIG_EXAMPLE_NB_MGMT_URL,
        .setup_key = CONFIG_EXAMPLE_NB_SETUP_KEY[0] ? CONFIG_EXAMPLE_NB_SETUP_KEY : NULL,
        .hostname = CONFIG_EXAMPLE_NB_HOSTNAME[0] ? CONFIG_EXAMPLE_NB_HOSTNAME : NULL,
    };
    nbl_set_event_cb(on_event, NULL);
    esp_err_t err = nbl_start(&cfg);
    if (err != ESP_OK) {
        /* No reboot loop: e.g. an unregistered device without a setup key stays reachable on the LAN. */
        ESP_LOGE(TAG, "nbl_start failed: %s", esp_err_to_name(err));
    }

    for (;;) {
        nbl_status_t st;
        nbl_get_status(&st);
        ESP_LOGI(TAG, "state=%d ip=%s signal=%d relay=%d/%d peers=%d/%d direct=%d rx=%u tx=%u acl=%u/%u heap=%u min=%u err='%s'", st.state,
                 st.ip, st.signal_up, st.relay_up, st.relays, st.peers_up, st.peers, st.peers_direct, (unsigned)st.relay_rx, (unsigned)st.relay_tx,
                 (unsigned)st.acl_pass, (unsigned)st.acl_drop, (unsigned)esp_get_free_heap_size(),
                 (unsigned)esp_get_minimum_free_heap_size(), st.last_error);
        vTaskDelay(pdMS_TO_TICKS(10000));
    }
}
