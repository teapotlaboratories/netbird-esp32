// SPDX-License-Identifier: Apache-2.0
// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
// NetBird relay client (WebSocket transport, relay protocol version 1). Transport only:
// auth, payload (raw WireGuard packets) and health check. No QUIC.
//
// Several relay connections, as the official client keeps them: connection 0 is the home relay,
// picked from management's URLs (the first to accept a TCP connection) and announced to peers;
// the others are "foreign" relays, opened for peers whose relay we use instead of ours and
// closed when no peer has asked for them for a while.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "nbl_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NBL_RELAY_HOME 0
#define NBL_RELAY_URL_MAX 4 /* home relay candidates */

/** Called from a relay task for every received transport message; wg is only valid during the
 *  call. Connections run in separate tasks, so calls for different connections can overlap. */
typedef void (*nbl_relay_rx_fn)(const uint8_t src_id[NBL_RELAY_ID_LEN], const uint8_t *wg, size_t len);

/** Starts the home relay task. Can be called once: later calls return ESP_ERR_INVALID_STATE (there
 *  is no restart after nbl_relay_stop()). On failure nothing stays allocated and the call may be
 *  retried. */
esp_err_t nbl_relay_start(nbl_relay_rx_fn rx);
void nbl_relay_stop(void);

/** Sets/updates the home relay candidates (rels:// URLs, up to NBL_RELAY_URL_MAX) and the token,
 *  which every relay of the deployment accepts. Thread-safe. URLs that nbl_relay_parse_url()
 *  rejects or that are too long are skipped; with none left, or a token too long, the call is
 *  logged and ignored. A changed URL list or key restarts the home session (foreign ones keep
 *  running; they pick up a new token at their next connect). */
void nbl_relay_configure(const char *const *urls, int n_urls, const char *token_payload,
                         const char *token_sig_b64, const char *my_key_b64);

/** True while the home relay is connected. */
bool nbl_relay_up(void);
/** Copies the home relay's instance URL (from its auth response) into out; "" while not
 *  connected. Thread-safe; the result is truncated to cap - 1 characters. */
void nbl_relay_get_instance(char *out, size_t cap);

/** Connection for a peer that announced relay instance url: NBL_RELAY_HOME if that is the home
 *  relay's instance, otherwise a foreign connection, opened if needed. Call it regularly while
 *  the peer uses it: a foreign connection nobody asked for in the last 30 s is closed. Returns -1
 *  if url is unusable or every connection slot is taken. Thread-safe. */
int nbl_relay_open(const char *url);
/** True while connection conn is connected. */
bool nbl_relay_conn_up(int conn);
/** Connected relay servers, home included. */
int nbl_relay_count(void);

/** Queues a WireGuard packet for sending over connection conn (the data is copied). 0 = queued,
 *  <0 = dropped. Callable from any task. */
int nbl_relay_send(int conn, const uint8_t dst_id[NBL_RELAY_ID_LEN], const uint8_t *wg, size_t len);

typedef struct {
    /* dropped: TX packets that could not be queued or sent, and received messages that were
     * rejected (unknown type, oversize transport payload). Summed over all connections. */
    uint32_t rx_pkts, tx_pkts, rx_bytes, tx_bytes, reconnects, dropped;
    uint32_t qfull;        /* of dropped: TX packets that found the connection's queue full */
    uint32_t stall_max_ms; /* longest time one write waited for the socket */
    char last_end[48];     /* why the last relay session ended ("" = none ended yet) */
} nbl_relay_stats_t;
void nbl_relay_stats(nbl_relay_stats_t *s);

#ifdef __cplusplus
}
#endif
