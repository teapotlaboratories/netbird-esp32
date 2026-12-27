// SPDX-License-Identifier: Apache-2.0
// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
#include "nbl_relay.h"
#include "netbird_lite.h"
#include "nbl_wg.h"
#include "nbl_relaymsg.h"
#include "nbl_ws.h"

#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <unistd.h>

#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"
#include "mbedtls/sha1.h"
#include "sdkconfig.h"
#if CONFIG_VFS_SUPPORT_SELECT /* not available with CONFIG_LWIP_USE_ONLY_LWIP_SELECT */
#include "esp_vfs_eventfd.h"
#endif

static const char *TAG = "nbl_relay";

#ifdef CONFIG_NBL_RELAY_CONNS
#define NCONN CONFIG_NBL_RELAY_CONNS
#else
#define NCONN 2
#endif

#define MAX_MSG NBL_R_MAX_MSG
#define ACC_CAP (MAX_MSG + 64)
#define WS_HDR_MAX 14 /* 2 + 8 (64-bit length) + 4 (mask) */
#define HOST_CAP 128
#define URL_CAP 160
#define TXQ_DEPTH CONFIG_NBL_RELAY_TXQ
#define TXQ_CTRL_RESERVE 4 /* slots only WireGuard handshake messages may use */
#define TX_BUDGET 16                   /* packets sent per loop pass before RX gets its turn */
/* Queued packets leave as consecutive WebSocket frames in one write of up to this many bytes
 * (fewer TLS records and TCP segments than one write per packet). Holds at least one frame. */
#define TXB_CAP (16 * 1024)
#define FRAME_CAP (TXB_CAP > WS_HDR_MAX + MAX_MSG ? TXB_CAP : WS_HDR_MAX + MAX_MSG)
#define IO_TIMEOUT_US (10 * 1000000LL) /* handshake, auth response, one blocked write */
/* Upstream shared/relay/healthcheck: the server sends a health check every 25 s
 * (defaultHealthCheckInterval) and the client gives up after defaultHeartbeatTimeout =
 * 25 s + 10 s without one. Here any received frame counts. */
#define RX_SILENCE_S 35
/* Reconnect backoff as in the upstream client (shared/relay/client/guard.go: 2 s initial
 * interval, multiplier 2), with +-25 % jitter and capped at 30 s; back to 2 s after a session
 * that was up for at least 60 s. */
#define BACKOFF_MIN_MS 2000
#define BACKOFF_MAX_MS 30000
#define STABLE_SESSION_US (60 * 1000000LL)
/* A foreign relay no peer asked for in this long is closed (upstream: unused for 5 s, checked
 * every 60 s). */
#define FOREIGN_IDLE_S 30
/* Home relay race: the first candidate that accepts a TCP connection within this time wins
 * (upstream ServerPicker: the first to complete the relay handshake). */
#define PICK_TIMEOUT_MS 5000

/* Counters, written by the relay tasks and (dropped) by the lwIP tcpip thread. */
#define CNT_ADD(field, v) __atomic_fetch_add(&S.st.field, (uint32_t)(v), __ATOMIC_RELAXED)

enum { C_FREE, C_RUN, C_ENDING }; /* foreign slot: unused / task running / task about to exit */

struct txm {
    uint8_t *buf;
    uint16_t len;
};

typedef struct {
    int idx;
    volatile uint8_t state;
    volatile bool up;
    volatile bool close; /* foreign: end the task */
    char url[URL_CAP];   /* foreign: the instance URL to connect to; home: the URL in use */
    char instance[URL_CAP];
    volatile uint32_t wanted_s; /* foreign: uptime in s of the last nbl_relay_open() for it (32 bits: no torn reads) */
    /* Kept for the lifetime of the program once created: senders may still hold them. */
    QueueHandle_t txq;
    volatile int efd;    /* eventfd that wakes the task; -1: none, TX is polled */
    /* Owned by the connection's task */
    esp_tls_t *tls;
    int fd;
    uint8_t *acc;        /* received bytes; acc[acc_off..acc_len) are not parsed yet */
    size_t acc_len, acc_off;
    int64_t last_rx;     /* time of the last received frame */
    uint8_t *msg;        /* reassembled message */
    size_t msg_len;
    nbl_ws_t ws;
    uint8_t *frame;      /* outgoing WebSocket frames (FRAME_CAP bytes) */
    char why[sizeof(((nbl_relay_stats_t *)0)->last_end)]; /* why the session is ending, "" = not known */
} conn_t;

static struct {
    SemaphoreHandle_t mu;
    char urls[NBL_RELAY_URL_MAX][URL_CAP];
    int n_urls;
    char tok_payload[32], tok_sig[96], my_key[NBL_KEY_B64 + 1];
    bool configured;
    volatile bool reconfig; /* home URLs or key changed: the home session reconnects */
    volatile bool stop;
    bool efd_ok;            /* the eventfd VFS is registered */
    nbl_relay_rx_fn rx;
    nbl_relay_stats_t st;
    conn_t c[NCONN];
} S;

static uint32_t now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

static bool idle(const conn_t *c)
{
    return c->idx != NBL_RELAY_HOME && now_s() - c->wanted_s > FOREIGN_IDLE_S;
}

static bool ending(const conn_t *c)
{
    return S.stop || c->close || (c->idx == NBL_RELAY_HOME && S.reconfig);
}

/* Records why the session ends; the first reason wins (later ones are consequences). */
static void why(conn_t *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void why(conn_t *c, const char *fmt, ...)
{
    if (c->why[0]) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(c->why, sizeof(c->why), fmt, ap);
    va_end(ap);
}

static int sock_errno(int fd)
{
    int e = 0;
    socklen_t l = sizeof(e);
    return fd >= 0 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l) == 0 ? e : -1;
}

/* ---------------- Raw I/O ---------------- */

/* Waits up to 100 ms until the socket is readable (want_read) or writable. */
static void wait_sock(int fd, bool want_read)
{
    fd_set fs;
    FD_ZERO(&fs);
    FD_SET(fd, &fs);
    struct timeval tv = {.tv_sec = 0, .tv_usec = 100 * 1000};
    (void)select(fd + 1, want_read ? &fs : NULL, want_read ? NULL : &fs, NULL, &tv);
}

/* On WANT_READ/WANT_WRITE mbedTLS must be called again with the same data, once the socket is
 * ready again. Gives up after IO_TIMEOUT_US or when the connection is being stopped. */
static int tls_write_all(conn_t *c, const uint8_t *d, size_t n)
{
    int64_t t0 = esp_timer_get_time(), end = t0 + IO_TIMEOUT_US;
    size_t off = 0;
    int rc = 0;
    while (off < n) {
        ssize_t w = esp_tls_conn_write(c->tls, d + off, n - off);
        if (w > 0) {
            off += (size_t)w;
        } else if ((w == ESP_TLS_ERR_SSL_WANT_READ || w == ESP_TLS_ERR_SSL_WANT_WRITE) && !S.stop &&
                   esp_timer_get_time() < end) {
            wait_sock(c->fd, w == ESP_TLS_ERR_SSL_WANT_READ);
        } else {
            if (w == ESP_TLS_ERR_SSL_WANT_READ || w == ESP_TLS_ERR_SSL_WANT_WRITE) {
                why(c, "write stalled %d s (%u of %u bytes sent)", (int)(IO_TIMEOUT_US / 1000000), (unsigned)off,
                    (unsigned)n);
            } else {
                why(c, "write error -0x%04x, socket error %d", (unsigned)-w, sock_errno(c->fd));
            }
            rc = -1;
            break;
        }
    }
    uint32_t ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
    if (ms > __atomic_load_n(&S.st.stall_max_ms, __ATOMIC_RELAXED)) {
        __atomic_store_n(&S.st.stall_max_ms, ms, __ATOMIC_RELAXED); /* a racing writer may win: fine */
    }
    return rc;
}

/* Reads into c->acc after dropping the bytes already parsed. Returns 0 = nothing read (timeout
 * or wake-up through the eventfd), >0 = bytes read, <0 = error/EOF. select() is skipped while
 * mbedTLS still holds decrypted bytes, which the socket would not report as readable. */
static int fill(conn_t *c, int timeout_ms)
{
    if (c->acc_off) {
        memmove(c->acc, c->acc + c->acc_off, c->acc_len - c->acc_off);
        c->acc_len -= c->acc_off;
        c->acc_off = 0;
    }
    if (c->acc_len >= ACC_CAP) {
        why(c, "receive buffer full");
        return -1;
    }
    if (esp_tls_get_bytes_avail(c->tls) <= 0) {
        int efd = c->efd;
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(c->fd, &rf);
        if (efd >= 0) {
            FD_SET(efd, &rf);
        }
        struct timeval tv = {.tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000};
        int r = select((efd > c->fd ? efd : c->fd) + 1, &rf, NULL, NULL, &tv);
        if (r < 0) {
            why(c, "select failed, errno %d", errno);
            return -1;
        }
        if (efd >= 0 && FD_ISSET(efd, &rf)) {
            uint64_t v;
            (void)read(efd, &v, sizeof(v)); /* reset the counter; the caller drains the TX queue */
        }
        if (r == 0 || !FD_ISSET(c->fd, &rf)) {
            return 0;
        }
    }
    int n = esp_tls_conn_read(c->tls, c->acc + c->acc_len, ACC_CAP - c->acc_len);
    if (n == ESP_TLS_ERR_SSL_WANT_READ || n == ESP_TLS_ERR_SSL_WANT_WRITE) {
        return 0;
    }
    if (n == 0) {
        why(c, "closed by the server");
        return -1;
    }
    if (n < 0) {
        why(c, "read error -0x%04x, socket error %d", (unsigned)-n, sock_errno(c->fd));
        return -1;
    }
    c->acc_len += (size_t)n;
    return n;
}

/* ---------------- WebSocket (RFC 6455, client side only) ---------------- */

static int ws_send(conn_t *c, uint8_t opcode, const uint8_t *p, size_t n)
{
    uint8_t mask[4];
    nbl_random(mask, sizeof(mask));
    int fl = nbl_ws_build(opcode, p, n, mask, c->frame, FRAME_CAP);
    return fl < 0 ? -1 : tls_write_all(c, c->frame, (size_t)fl);
}

/* Returns 1 for a complete message (c->msg/msg_len), 0 = more data needed, <0 = closed/error.
 * Iterative: PONGs and fragments are skipped inside nbl_ws_poll(), PINGs are answered here. */
static int ws_next(conn_t *c)
{
    for (;;) {
        nbl_ws_event_t ev;
        size_t used;
        int r = nbl_ws_poll(&c->ws, c->acc + c->acc_off, c->acc_len - c->acc_off, &used, &ev);
        if (used) {
            c->acc_off += used;
            c->last_rx = esp_timer_get_time();
        }
        if (r < 0) {
            why(c, "invalid WebSocket frame");
        }
        if (r <= 0) {
            return r;
        }
        if (ev.type == NBL_WS_DATA) {
            c->msg_len = ev.len;
            return 1;
        }
        if (ev.type == NBL_WS_CLOSE) {
            why(c, "WebSocket close from the server (code %u)",
                ev.len >= 2 ? (unsigned)(ev.data[0] << 8 | ev.data[1]) : 0u);
            /* Answer with a Close frame that echoes the status code (RFC 6455 5.5.1). */
            ws_send(c, NBL_WS_OP_CLOSE, ev.data, ev.len >= 2 ? 2 : 0);
            return -1;
        }
        /* PING: ev.data points into c->acc, which only fill() moves, so it is still intact. */
        if (ws_send(c, NBL_WS_OP_PONG, ev.data, ev.len) < 0) {
            return -1;
        }
    }
}

static int ws_handshake(conn_t *c, const char *host, int port)
{
    uint8_t rnd[16];
    char key[32];
    nbl_random(rnd, sizeof(rnd));
    nbl_b64_enc(rnd, sizeof(rnd), key, sizeof(key));
    char req[400];
    int n = snprintf(req, sizeof(req),
                     "GET /relay HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nUser-Agent: netbird-lite/" NETBIRD_LITE_VERSION "\r\n\r\n",
                     host, port, key);
    if (n < 0 || n >= (int)sizeof(req) || tls_write_all(c, (const uint8_t *)req, (size_t)n) < 0) {
        return -1;
    }
    /* Expected Sec-WebSocket-Accept: base64(SHA-1(key + GUID)) */
    char cat[80];
    snprintf(cat, sizeof(cat), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    uint8_t sha[20];
    mbedtls_sha1((const unsigned char *)cat, strlen(cat), sha);
    char accept[40];
    nbl_b64_enc(sha, sizeof(sha), accept, sizeof(accept));

    int64_t end = esp_timer_get_time() + IO_TIMEOUT_US;
    while (esp_timer_get_time() < end && !ending(c)) {
        int r = nbl_ws_handshake_response((const char *)c->acc, c->acc_len, accept);
        if (r > 0) {
            c->acc_off = (size_t)r; /* frames may follow the header block */
            return 0;
        }
        if (r < 0) {
            int sl = 0;
            while (sl < 60 && (size_t)sl < c->acc_len && c->acc[sl] != '\r') {
                sl++;
            }
            ESP_LOGE(TAG, "WebSocket upgrade rejected (status line: %.*s)", sl, (const char *)c->acc);
            why(c, "WebSocket upgrade rejected");
            return -1;
        }
        if (fill(c, 500) < 0) {
            return -1;
        }
    }
    why(c, "no WebSocket upgrade response");
    return -1;
}

/* ---------------- Home relay race ---------------- */

/* Index of the candidate that accepts a TCP connection first, or -1 if none does in time. Only
 * TCP: the winner then gets a fresh TLS connection (esp_tls cannot adopt a socket). */
static int pick_home(char urls[][URL_CAP], int n)
{
    int fd[NBL_RELAY_URL_MAX];
    int maxfd = -1, open = 0, win = -1;
    int64_t t0 = esp_timer_get_time();
    for (int i = 0; i < n; i++) {
        fd[i] = -1;
        char host[HOST_CAP], port_s[8];
        uint16_t port;
        if (nbl_relay_parse_url(urls[i], host, sizeof(host), &port) < 0) {
            continue;
        }
        snprintf(port_s, sizeof(port_s), "%u", port);
        struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *res = NULL;
        if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) {
            ESP_LOGW(TAG, "relay %s: name lookup failed", host);
            continue;
        }
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s >= 0) {
            fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK);
            if (connect(s, res->ai_addr, res->ai_addrlen) == 0 || errno == EINPROGRESS) {
                fd[i] = s;
                maxfd = s > maxfd ? s : maxfd;
                open++;
            } else {
                close(s);
            }
        }
        freeaddrinfo(res);
    }
    while (open && win < 0 && !S.stop && !S.reconfig) {
        int left = PICK_TIMEOUT_MS - (int)((esp_timer_get_time() - t0) / 1000);
        if (left <= 0) {
            break;
        }
        fd_set wf;
        FD_ZERO(&wf);
        for (int i = 0; i < n; i++) {
            if (fd[i] >= 0) {
                FD_SET(fd[i], &wf);
            }
        }
        struct timeval tv = {.tv_sec = left / 1000, .tv_usec = (left % 1000) * 1000};
        if (select(maxfd + 1, NULL, &wf, NULL, &tv) <= 0) {
            break;
        }
        for (int i = 0; i < n && win < 0; i++) {
            if (fd[i] < 0 || !FD_ISSET(fd[i], &wf)) {
                continue;
            }
            int err = 0;
            socklen_t el = sizeof(err);
            if (getsockopt(fd[i], SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0) {
                win = i;
            } else {
                close(fd[i]);
                fd[i] = -1;
                open--;
            }
        }
    }
    for (int i = 0; i < n; i++) {
        if (fd[i] >= 0) {
            close(fd[i]);
        }
    }
    if (win >= 0 && n > 1) {
        ESP_LOGI(TAG, "home relay: %s answered first (%d ms)", urls[win],
                 (int)((esp_timer_get_time() - t0) / 1000));
    }
    return win;
}

/* ---------------- Relay protocol ---------------- */

static void free_txq(conn_t *c)
{
    struct txm m;
    while (xQueueReceive(c->txq, &m, 0) == pdTRUE) {
        free(m.buf);
        CNT_ADD(dropped, 1);
    }
}

/* One connection to url. Returns 0 if it ended because the connection is being stopped or
 * reconfigured (reconnect at once, or exit), -1 otherwise. *up_us receives how long it was up. */
static int relay_session(conn_t *c, const char *url, int64_t *up_us)
{
    char payload[sizeof(S.tok_payload)], sig[sizeof(S.tok_sig)], key[sizeof(S.my_key)];
    xSemaphoreTake(S.mu, portMAX_DELAY);
    strlcpy(payload, S.tok_payload, sizeof(payload));
    strlcpy(sig, S.tok_sig, sizeof(sig));
    strlcpy(key, S.my_key, sizeof(key));
    strlcpy(c->url, url, sizeof(c->url));
    xSemaphoreGive(S.mu);

    *up_us = 0;
    int64_t up_at = 0;
    c->why[0] = 0;
    /* Fresh state for every connection: no fragment or byte of the previous one survives. */
    nbl_ws_init(&c->ws, c->msg, MAX_MSG + 32);
    c->acc_len = 0;
    c->acc_off = 0;
    free_txq(c); /* packets queued for an earlier session or an earlier user of the slot */

    char host[HOST_CAP];
    uint16_t port;
    if (nbl_relay_parse_url(url, host, sizeof(host), &port) < 0) {
        goto out; /* not reached: only valid URLs are stored */
    }
    esp_tls_cfg_t cfg = {.crt_bundle_attach = esp_crt_bundle_attach, .timeout_ms = 10000};
    struct ifreq ifr = {0};
    if (nbl_wg_uplink_name(ifr.ifr_name, sizeof(ifr.ifr_name))) {
        cfg.if_name = &ifr; /* never through a route of another peer */
    }
    c->tls = esp_tls_init();
    if (!c->tls || esp_tls_conn_new_sync(host, strlen(host), port, &cfg, c->tls) != 1 ||
        esp_tls_get_conn_sockfd(c->tls, &c->fd) != ESP_OK) {
        ESP_LOGW(TAG, "TLS connection to %s:%d failed", host, port);
        why(c, "TLS connection failed");
        goto out;
    }
    /* Every relayed packet is a small write. With Nagle, a write waits until the previous one is
     * acknowledged: one extra round trip to the relay server for most packets. */
    int one = 1;
    setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (ws_handshake(c, host, port) < 0) {
        goto out;
    }

    uint8_t sigbin[32];
    int sl = nbl_b64_dec(sig, sigbin, sizeof(sigbin));
    if (sl != 32) {
        ESP_LOGE(TAG, "token signature has %d bytes instead of 32", sl);
        why(c, "invalid relay token");
        goto out;
    }
    uint8_t peer_id[NBL_RELAY_ID_LEN];
    nbl_relay_id(key, peer_id);
    uint8_t auth[2 + 4 + NBL_RELAY_ID_LEN + 1 + 32 + 64];
    int a = nbl_relay_build_auth(auth, sizeof(auth), peer_id, sigbin, payload);
    if (a < 0 || ws_send(c, NBL_WS_OP_BINARY, auth, (size_t)a) < 0) {
        goto out;
    }

    /* Wait for the auth response. On auth failure the server closes without a response. */
    int64_t end = esp_timer_get_time() + IO_TIMEOUT_US;
    for (;;) {
        int r = ws_next(c);
        if (r < 0 || ending(c)) {
            goto out;
        }
        if (r == 1) {
            break;
        }
        if (esp_timer_get_time() >= end) {
            ESP_LOGE(TAG, "auth timed out");
            why(c, "no auth response");
            goto out;
        }
        if (fill(c, 200) < 0) {
            goto out;
        }
    }
    nbl_relay_msg_t rm;
    if (nbl_relay_parse(c->msg, c->msg_len, &rm) != 0 || rm.type != NBL_R_AUTH_RESP) {
        ESP_LOGE(TAG, "auth rejected or unexpected response (type %u)", c->msg_len > 1 ? c->msg[1] : 0);
        why(c, "auth rejected");
        goto out;
    }
    size_t il = rm.payload_len < sizeof(c->instance) - 1 ? rm.payload_len : sizeof(c->instance) - 1;
    xSemaphoreTake(S.mu, portMAX_DELAY);
    memcpy(c->instance, rm.payload, il);
    c->instance[il] = 0;
    xSemaphoreGive(S.mu);
    ESP_LOGI(TAG, "%s relay connected, instance %s", c->idx == NBL_RELAY_HOME ? "home" : "foreign", c->instance);
    up_at = c->last_rx = esp_timer_get_time();
    c->up = true;

    /* Connected: main loop */
    for (;;) {
        if (idle(c)) {
            ESP_LOGI(TAG, "foreign relay %s no longer used, closing", c->instance);
            c->close = true;
        }
        if (ending(c)) {
            /* Graceful end: tell the server, as the upstream client does (writeCloseMsg). */
            static const uint8_t bye[2] = {NBL_R_PROTO, NBL_R_CLOSE};
            ws_send(c, NBL_WS_OP_BINARY, bye, sizeof(bye));
            break;
        }
        /* TX: the queued packets as consecutive frames in c->frame, written together */
        struct txm m;
        size_t fl = 0;
        uint32_t n_pk = 0, n_by = 0;
        for (int budget = TX_BUDGET; budget > 0 && xQueueReceive(c->txq, &m, 0) == pdTRUE; budget--) {
            if (fl + WS_HDR_MAX + m.len > FRAME_CAP) {
                if (tls_write_all(c, c->frame, fl) < 0) {
                    free(m.buf);
                    CNT_ADD(dropped, n_pk + 1);
                    goto out;
                }
                CNT_ADD(tx_pkts, n_pk);
                CNT_ADD(tx_bytes, n_by);
                fl = n_pk = n_by = 0;
            }
            uint8_t mask[4];
            nbl_random(mask, sizeof(mask));
            int n = nbl_ws_build(NBL_WS_OP_BINARY, m.buf, m.len, mask, c->frame + fl, FRAME_CAP - fl);
            if (n < 0) {
                CNT_ADD(dropped, 1); /* not reached: a message fits an empty buffer */
            } else {
                fl += (size_t)n;
                n_pk++;
                n_by += m.len;
            }
            free(m.buf);
        }
        if (fl) {
            if (tls_write_all(c, c->frame, fl) < 0) {
                CNT_ADD(dropped, n_pk);
                goto out;
            }
            CNT_ADD(tx_pkts, n_pk);
            CNT_ADD(tx_bytes, n_by);
        }
        /* RX */
        int r;
        while ((r = ws_next(c)) == 1) {
            if (nbl_relay_parse(c->msg, c->msg_len, &rm) != 0) {
                CNT_ADD(dropped, 1); /* unknown or client-only type, oversize transport payload */
            } else if (rm.type == NBL_R_TRANSPORT) {
                CNT_ADD(rx_pkts, 1);
                CNT_ADD(rx_bytes, c->msg_len);
                if (S.rx) {
                    S.rx(rm.id, rm.payload, rm.payload_len);
                }
            } else if (rm.type == NBL_R_HEALTH) {
                /* Echo the health check; the server drops peers that do not answer. */
                static const uint8_t hc[2] = {NBL_R_PROTO, NBL_R_HEALTH};
                if (ws_send(c, NBL_WS_OP_BINARY, hc, sizeof(hc)) < 0) {
                    goto out;
                }
            } else if (rm.type == NBL_R_CLOSE) {
                ESP_LOGW(TAG, "relay server %s is closing the connection", c->instance);
                why(c, "close message from the server");
                goto out;
            }
        }
        if (r < 0) {
            goto out;
        }
        if (esp_timer_get_time() - c->last_rx > RX_SILENCE_S * 1000000LL) {
            ESP_LOGW(TAG, "nothing received from relay %s for %d s, reconnecting", c->instance, RX_SILENCE_S);
            why(c, "nothing received for %d s", RX_SILENCE_S);
            goto out;
        }
        /* Sleep until data arrives or nbl_relay_send() wakes us, but not while TX is pending. */
        int wait_ms = uxQueueMessagesWaiting(c->txq) ? 0 : c->efd >= 0 ? 1000 : 10;
        if (fill(c, wait_ms) < 0) {
            goto out;
        }
    }
out:
    if (c->up) {
        *up_us = esp_timer_get_time() - up_at;
    }
    if (!ending(c)) {
        why(c, "unknown");
        ESP_LOGW(TAG, "%s relay %s: session ended after %d s: %s", c->idx == NBL_RELAY_HOME ? "home" : "foreign",
                 c->instance[0] ? c->instance : c->url, (int)(*up_us / 1000000), c->why);
    }
    xSemaphoreTake(S.mu, portMAX_DELAY);
    if (!ending(c)) {
        strlcpy(S.st.last_end, c->why, sizeof(S.st.last_end)); /* before up goes false: read with it */
    }
    c->instance[0] = 0;
    xSemaphoreGive(S.mu);
    c->up = false;
    if (c->tls) {
        esp_tls_conn_destroy(c->tls);
        c->tls = NULL;
    }
    c->fd = -1;
    free_txq(c);
    return ending(c) ? 0 : -1;
}

/* The eventfd lets nbl_relay_send() wake a relay task out of select() at once. Without it (no VFS
 * select support, registration failed, no eventfd left) the task polls its TX queue every 10 ms.
 * It is never closed: other threads may still write to it. */
static void efd_register(void)
{
#if CONFIG_VFS_SUPPORT_SELECT
    esp_vfs_eventfd_config_t cfg = ESP_VFS_EVENTD_CONFIG_DEFAULT();
    if (cfg.max_fds < NCONN + 3) {
        cfg.max_fds = NCONN + 3;
    }
    esp_err_t e = esp_vfs_eventfd_register(&cfg);
    /* ESP_ERR_INVALID_STATE: the application has registered the eventfd VFS already */
    S.efd_ok = e == ESP_OK || e == ESP_ERR_INVALID_STATE;
#endif
}

static void efd_open(conn_t *c)
{
#if CONFIG_VFS_SUPPORT_SELECT
    if (c->efd < 0 && S.efd_ok) {
        c->efd = eventfd(0, 0);
    }
#endif
    if (c->efd < 0) {
        ESP_LOGW(TAG, "no eventfd available, relay TX is polled every 10 ms");
    }
}

static void wake(conn_t *c)
{
    int efd = c->efd;
    if (efd >= 0) {
        uint64_t one = 1;
        (void)write(efd, &one, sizeof(one));
    }
}

static bool alloc_bufs(conn_t *c)
{
    c->acc = malloc(ACC_CAP);
    c->msg = malloc(MAX_MSG + 32);
    c->frame = malloc(FRAME_CAP);
    return c->acc && c->msg && c->frame;
}

static void free_bufs(conn_t *c)
{
    free(c->acc);
    free(c->msg);
    free(c->frame);
    c->acc = c->msg = c->frame = NULL;
}

/* Waits up to ms, returning early when the connection is being stopped or reconfigured. */
static void backoff_wait(conn_t *c, int ms)
{
    for (int i = 0; i < ms / 100 && !ending(c); i++) {
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

static int next_backoff(int ms)
{
    return ms < BACKOFF_MAX_MS / 2 ? ms * 2 : BACKOFF_MAX_MS;
}

static int jitter(int ms)
{
    /* +-25 %, so that many devices do not reconnect in lockstep */
    int w = ms - ms / 4 + (int)(esp_random() % (uint32_t)(ms / 2 + 1));
    return w > BACKOFF_MAX_MS ? BACKOFF_MAX_MS : w;
}

static void home_task(void *arg)
{
    conn_t *c = arg;
    efd_register();
    efd_open(c);
    int backoff_ms = BACKOFF_MIN_MS;
    int rot = 0; /* candidate to use when the race finds none */
    while (!S.stop) {
        char urls[NBL_RELAY_URL_MAX][URL_CAP];
        xSemaphoreTake(S.mu, portMAX_DELAY);
        bool ok = S.configured;
        int n = S.n_urls;
        memcpy(urls, S.urls, sizeof(urls));
        S.reconfig = false;
        xSemaphoreGive(S.mu);
        if (!ok) {
            vTaskDelay(pdMS_TO_TICKS(300));
            continue;
        }
        int pick = n > 1 ? pick_home(urls, n) : 0;
        if (pick < 0) {
            pick = rot++ % n;
        }
        int64_t up_us;
        if (relay_session(c, urls[pick], &up_us) == 0) {
            backoff_ms = BACKOFF_MIN_MS;
            continue; /* stopped, or reconfigured: reconnect at once */
        }
        if (up_us >= STABLE_SESSION_US) {
            backoff_ms = BACKOFF_MIN_MS;
        }
        if (!up_us) {
            rot = pick + 1; /* this one failed: without a race winner, try the next */
        }
        CNT_ADD(reconnects, 1);
        int wait_ms = jitter(backoff_ms);
        ESP_LOGW(TAG, "relay connection ended, retrying in %d ms", wait_ms);
        backoff_wait(c, wait_ms);
        backoff_ms = next_backoff(backoff_ms);
    }
    vTaskDelete(NULL);
}

static void foreign_task(void *arg)
{
    conn_t *c = arg;
    int backoff_ms = BACKOFF_MIN_MS;
    char url[URL_CAP];
    xSemaphoreTake(S.mu, portMAX_DELAY);
    strlcpy(url, c->url, sizeof(url));
    xSemaphoreGive(S.mu);
    bool ok = alloc_bufs(c);
    while (ok && !ending(c)) {
        int64_t up_us;
        if (relay_session(c, url, &up_us) == 0) {
            break; /* stopped or idle */
        }
        if (up_us >= STABLE_SESSION_US) {
            backoff_ms = BACKOFF_MIN_MS;
        }
        CNT_ADD(reconnects, 1);
        int wait_ms = jitter(backoff_ms);
        ESP_LOGW(TAG, "foreign relay %s: connection ended, retrying in %d ms", url, wait_ms);
        backoff_wait(c, wait_ms);
        backoff_ms = next_backoff(backoff_ms);
        if (idle(c)) {
            break; /* nobody needs it any more */
        }
    }
    free_bufs(c);
    xSemaphoreTake(S.mu, portMAX_DELAY);
    c->url[0] = 0;
    c->state = C_FREE; /* the slot may be reused as soon as the lock is released */
    xSemaphoreGive(S.mu);
    vTaskDelete(NULL);
}

/* ---------------- API ---------------- */

esp_err_t nbl_relay_start(nbl_relay_rx_fn rx)
{
    if (S.mu) {
        return ESP_ERR_INVALID_STATE; /* started before; there is no restart */
    }
    for (int i = 0; i < NCONN; i++) {
        S.c[i].idx = i;
        S.c[i].efd = -1;
        S.c[i].fd = -1;
    }
    conn_t *h = &S.c[NBL_RELAY_HOME];
    S.rx = rx;
    S.mu = xSemaphoreCreateMutex();
    h->txq = xQueueCreate(TXQ_DEPTH, sizeof(struct txm));
    if (S.mu && h->txq && alloc_bufs(h)) {
        h->state = C_RUN;
        if (xTaskCreate(home_task, "nbl_relay", CONFIG_NBL_RELAY_STACK, h, 5, NULL) == pdPASS) {
            return ESP_OK;
        }
    }
    h->state = C_FREE;
    free_bufs(h);
    if (h->txq) {
        vQueueDelete(h->txq);
        h->txq = NULL;
    }
    if (S.mu) {
        vSemaphoreDelete(S.mu);
        S.mu = NULL;
    }
    return ESP_ERR_NO_MEM;
}

void nbl_relay_stop(void)
{
    S.stop = true;
    for (int i = 0; i < NCONN; i++) {
        wake(&S.c[i]);
    }
}

static bool url_ok(const char *url)
{
    char host[HOST_CAP];
    uint16_t port;
    return strlen(url) < URL_CAP && nbl_relay_parse_url(url, host, sizeof(host), &port) == 0;
}

void nbl_relay_configure(const char *const *urls, int n_urls, const char *payload, const char *sig,
                         const char *my_key)
{
    char keep[NBL_RELAY_URL_MAX][URL_CAP] = {{0}};
    int n = 0;
    for (int i = 0; i < n_urls && n < NBL_RELAY_URL_MAX; i++) {
        if (url_ok(urls[i])) {
            strlcpy(keep[n++], urls[i], URL_CAP);
        } else {
            ESP_LOGW(TAG, "relay URL skipped: unsupported (rels://host[:port] only) or too long: %.80s", urls[i]);
        }
    }
    if (!n || strlen(payload) >= sizeof(S.tok_payload) || strlen(sig) >= sizeof(S.tok_sig) ||
        strlen(my_key) >= sizeof(S.my_key)) {
        ESP_LOGE(TAG, "relay configuration ignored: no usable URL or a token part too long");
        return;
    }
    if (!S.mu) {
        return;
    }
    xSemaphoreTake(S.mu, portMAX_DELAY);
    bool changed = n != S.n_urls || memcmp(keep, S.urls, sizeof(keep)) != 0 || strcmp(S.my_key, my_key) != 0;
    memcpy(S.urls, keep, sizeof(keep));
    S.n_urls = n;
    strlcpy(S.tok_payload, payload, sizeof(S.tok_payload));
    strlcpy(S.tok_sig, sig, sizeof(S.tok_sig));
    strlcpy(S.my_key, my_key, sizeof(S.my_key));
    /* A home session that is up or still connecting reconnects with the new values; a backoff
     * wait ends early. Sessions copy the configuration under S.mu. */
    if (changed) {
        S.reconfig = true;
    }
    S.configured = true;
    xSemaphoreGive(S.mu);
    if (changed) {
        wake(&S.c[NBL_RELAY_HOME]);
    }
}

bool nbl_relay_up(void)
{
    return S.c[NBL_RELAY_HOME].up;
}

void nbl_relay_get_instance(char *out, size_t cap)
{
    if (!cap) {
        return;
    }
    out[0] = 0;
    if (!S.mu) {
        return;
    }
    xSemaphoreTake(S.mu, portMAX_DELAY);
    strlcpy(out, S.c[NBL_RELAY_HOME].instance, cap);
    xSemaphoreGive(S.mu);
}

int nbl_relay_open(const char *url)
{
    if (!S.mu || S.stop || !url || !url[0]) {
        return -1;
    }
    uint32_t now = now_s();
    int r = -1;
    xSemaphoreTake(S.mu, portMAX_DELAY);
    conn_t *h = &S.c[NBL_RELAY_HOME];
    if (h->instance[0] && !strcmp(h->instance, url)) {
        r = NBL_RELAY_HOME;
    }
    for (int i = 1; r < 0 && i < NCONN; i++) {
        conn_t *c = &S.c[i];
        if (c->state == C_RUN && !c->close && !strcmp(c->url, url)) {
            c->wanted_s = now;
            r = i;
        }
    }
    bool started = false;
    for (int i = 1; r < 0 && i < NCONN && url_ok(url); i++) {
        conn_t *c = &S.c[i];
        if (c->state != C_FREE) {
            continue;
        }
        if (!c->txq) {
            c->txq = xQueueCreate(TXQ_DEPTH, sizeof(struct txm));
        }
        if (!c->txq) {
            break;
        }
        efd_open(c);
        strlcpy(c->url, url, sizeof(c->url));
        c->wanted_s = now;
        c->close = false;
        c->state = C_RUN;
        if (xTaskCreate(foreign_task, "nbl_relay_f", CONFIG_NBL_RELAY_STACK, c, 5, NULL) != pdPASS) {
            c->state = C_FREE;
            c->url[0] = 0;
            break;
        }
        started = true;
        r = i;
    }
    xSemaphoreGive(S.mu);
    if (started) {
        ESP_LOGI(TAG, "opening foreign relay %s", url);
    }
    return r;
}

bool nbl_relay_conn_up(int conn)
{
    return conn >= 0 && conn < NCONN && S.c[conn].up;
}

int nbl_relay_count(void)
{
    int n = 0;
    for (int i = 0; i < NCONN; i++) {
        n += S.c[i].up;
    }
    return n;
}

int nbl_relay_send(int conn, const uint8_t dst_id[NBL_RELAY_ID_LEN], const uint8_t *wg, size_t len)
{
    struct txm m = {NULL, 0};
    conn_t *c = conn >= 0 && conn < NCONN ? &S.c[conn] : NULL;
    if (c && c->up && len <= MAX_MSG - 2 - NBL_RELAY_ID_LEN) {
        m.len = (uint16_t)(2 + NBL_RELAY_ID_LEN + len);
        /* PSRAM first (plain malloc() if there is none): a full queue holds up to 1.4 KB per slot,
         * which internal RAM could not spare */
        m.buf = heap_caps_malloc_prefer(m.len, 2, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT, MALLOC_CAP_DEFAULT);
    }
    /* WireGuard handshake messages (initiation, response, cookie: types 1-3) keep every session
     * alive and are tiny: they go first and may use the last slots. When a slow relay path backs
     * up with forwarded traffic (exit node), dropping them would cut off the other peers. */
    bool ctrl = len >= 4 && wg[0] >= 1 && wg[0] <= 3 && !wg[1] && !wg[2] && !wg[3];
    if (m.buf && !ctrl && uxQueueSpacesAvailable(c->txq) <= TXQ_CTRL_RESERVE) {
        free(m.buf);
        m.buf = NULL;
        CNT_ADD(qfull, 1);
    }
    if (!m.buf || nbl_relay_build_transport(m.buf, m.len, dst_id, wg, len) < 0 ||
        (ctrl ? xQueueSendToFront(c->txq, &m, 0) : xQueueSend(c->txq, &m, 0)) != pdTRUE) {
        free(m.buf);
        CNT_ADD(dropped, 1);
        return -1;
    }
    wake(c);
    return 0;
}

void nbl_relay_stats(nbl_relay_stats_t *s)
{
    s->rx_pkts = __atomic_load_n(&S.st.rx_pkts, __ATOMIC_RELAXED);
    s->tx_pkts = __atomic_load_n(&S.st.tx_pkts, __ATOMIC_RELAXED);
    s->rx_bytes = __atomic_load_n(&S.st.rx_bytes, __ATOMIC_RELAXED);
    s->tx_bytes = __atomic_load_n(&S.st.tx_bytes, __ATOMIC_RELAXED);
    s->reconnects = __atomic_load_n(&S.st.reconnects, __ATOMIC_RELAXED);
    s->dropped = __atomic_load_n(&S.st.dropped, __ATOMIC_RELAXED);
    s->qfull = __atomic_load_n(&S.st.qfull, __ATOMIC_RELAXED);
    s->stall_max_ms = __atomic_load_n(&S.st.stall_max_ms, __ATOMIC_RELAXED);
    s->last_end[0] = 0;
    if (S.mu) {
        xSemaphoreTake(S.mu, portMAX_DELAY);
        strlcpy(s->last_end, S.st.last_end, sizeof(s->last_end));
        xSemaphoreGive(S.mu);
    }
}
