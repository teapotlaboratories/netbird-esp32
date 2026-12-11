// SPDX-License-Identifier: Apache-2.0
// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
// netbird-lite: lightweight NetBird client for ESP32 (ESP-IDF >= 5.4)
//
//   Management (gRPC/HTTP2, NaCl box) -> login/sync -> peers, relay token, firewall rules
//   Signal     (gRPC/HTTP2, NaCl box) -> offer/answer with remote peers
//   Relay      (WebSocket over TLS)   -> WireGuard packets when there is no direct path
//   ICE/STUN   (CONFIG_NBL_DIRECT)    -> direct UDP paths to peers, on the WireGuard port
//   WireGuard  (wireguard-lwip)       -> lwIP netif with the NetBird address
//
// DNS (CONFIG_NBL_DNS): NetBird names (A records of the network map's zones) for the device itself,
// nbl_dns_lookup() and, with CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_CUSTOM, getaddrinfo(); names in a
// nameserver group's match domains are asked from that group's servers.
//
// Routes of other peers (CONFIG_NBL_CLIENT_ROUTES): the device's own traffic for an IPv4 network
// that another peer routes goes through the tunnel to that routing peer (one per network, chosen
// as the official client does). Domain routes (CONFIG_NBL_DOMAIN_ROUTES): names in a route's
// domains are asked from the routing peer's DNS forwarder, and the addresses of the answer go
// through that peer. Not used: exit nodes of other peers.
//
// Lazy connections (CONFIG_NBL_LAZY, the account's setting by default): lazy peers start idle,
// connect on traffic from either side and are closed (GO_IDLE) after
// CONFIG_NBL_LAZY_INACTIVITY_MIN without data from them.
//
// SSO login (CONFIG_NBL_SSO): without a setup key, or when its SSO login has expired, the device
// logs in with the device authorization grant: it shows a URL and a code (log, sso_url/sso_code)
// for a person to confirm with the identity provider. Before the login expires (sso_expires,
// management 0.85.0 or newer) it warns and renews it while the tunnel still works.
//
// Not included: TURN, SSH, Rosenpass, IPv6, SSO login in a browser on the device (PKCE).
//
// Unattended devices: CONFIG_NBL_OFFLINE_REBOOT (off by default) restarts the chip after a long
// time without a network map and home relay.
//
// Routing peer (CONFIG_NBL_ROUTING, off by default): the device forwards traffic from other peers
// to the IPv4 network routes management assigns to it, including 0.0.0.0/0 (exit node), filtered
// by the route access policies and NATed to the device's own address if the route masquerades.
// Domain routes assigned to it: a DNS forwarder on the NetBird address answers the other peers
// for the route's domains, and only the addresses it handed out are forwarded.
//
// Relay: the home relay is the first of management's rels:// URLs to accept a connection. Of two
// peers on different relay servers, the one with the lower public key connects to the other's
// relay, as the official client does (CONFIG_NBL_RELAY_CONNS connections at most).
//
// Version: the device reports NetBird version 0.85.0 with the netbird-lite release as build
// metadata ("0.85.0+netbird-lite.0.4.0"), so it receives port-range rules and no longer holds the
// account's DNS forwarder port back, and peers use lazy connections with it (0.45.0 or newer).
// See NBL_VERSION in src/nbl_ctrl.c for every version gate.
//
// Inbound firewall: inbound ACCEPT and DROP rules are enforced; a rule that cannot be converted
// exactly is skipped, never widened. If a DROP rule cannot be applied, no inbound traffic is
// accepted until the next network map. Replies to connections the device opened always pass.
#pragma once

/** Version of this component (also sent as user agent and in the reported NetBird version). */
#define NETBIRD_LITE_VERSION "0.4.0"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    /** Required, e.g. "https://connect.example.com" or "https://host:33073". */
    const char *management_url;
    /** Setup key for the registration. It is only sent until the management server has accepted
     *  the device key once (flag in NVS), and again if the server reports the peer as not
     *  registered. NULL: a registered device logs in with the stored key alone; an unregistered
     *  one logs in with SSO (CONFIG_NBL_SSO, state NBL_SSO_WAIT) or fails (NBL_FATAL). */
    const char *setup_key;
    /** Peer name shown in the dashboard. NULL or "" = "esp32-xxxxxx" (last 3 bytes of the MAC). */
    const char *hostname;
} nbl_config_t;

typedef enum {
    NBL_IDLE = 0,     /* not started, or stopped */
    NBL_WAIT_TIME,    /* waiting for a valid system time (needed by TLS and WireGuard) */
    NBL_CONNECTING,   /* TLS connection to the management server */
    NBL_LOGIN,        /* GetServerKey / Login */
    NBL_SYNCED,       /* sync stream open, network map received */
    NBL_RETRY_WAIT,   /* connection lost or temporary error: retry after 1..45 s (backoff, jitter) */
    NBL_FATAL,        /* see last_error. Login rejected (setup key invalid, expired, revoked or used
                         up; peer not registered and no setup key): retried every 5 minutes, in case
                         the administrator fixes it. Or nbl_start() failed because the stored device
                         key could not be read: no retry, the key is never replaced silently. */
    NBL_SSO_WAIT,     /* CONFIG_NBL_SSO: waiting for a person to confirm sso_code at sso_url; a new
                         code when it expires */
} nbl_state_t;

typedef struct {
    nbl_state_t state;
    char pubkey[48];       /* WireGuard public key (base64), as shown in the dashboard */
    char ip[20];           /* NetBird address "a.b.c.d/p", empty until the first sync */
    char last_error[96];
    bool signal_up, relay_up; /* relay_up: the home relay (the one announced to peers) */
    int relays;            /* connected relay servers: home plus those of peers (CONFIG_NBL_RELAY_CONNS) */
    int peers;             /* remote peers in the table (at most CONFIG_NBL_MAX_PEERS) */
    int peers_up;          /* of those, peers with a WireGuard handshake in the last 3 minutes */
    int peers_direct;      /* of those, peers on a direct path (CONFIG_NBL_DIRECT), not the relay */
    int peers_idle;        /* peers with a lazy connection that is idle now (no session) */
    int peers_waiting;     /* peers of the network map without a table slot (CONFIG_NBL_MAX_PEERS);
                              one gets a slot when it offers or this device sends to it */
    int acl_rules;         /* inbound firewall entries in effect */
    uint32_t relay_rx, relay_tx, relay_dropped, relay_reconnects; /* relay packet/connection counters */
    uint32_t acl_pass, acl_drop; /* inbound packets passed/dropped by the firewall */
    int routes;            /* routing peer: IPv4 networks forwarded for other peers */
    int route_rules;       /* routing peer: route firewall entries in effect */
    int domain_routes_served; /* routing peer: domain routes served (DNS forwarder, CONFIG_NBL_ROUTING) */
    int domain_route_fwd_ips; /* routing peer: addresses its DNS forwarder handed out, forwarded to */
    int client_routes;     /* networks sent through other peers' routes now (CONFIG_NBL_CLIENT_ROUTES) */
    int domain_routes;     /* domain routes of other peers in use (CONFIG_NBL_DOMAIN_ROUTES) */
    int domain_route_ips;  /* addresses from their DNS answers sent through their routing peers */
    uint32_t fwd_pass;     /* of acl_pass: packets forwarded to a routed network */
    int dns_names;         /* NetBird names known (CONFIG_NBL_DNS), see nbl_dns_lookup() */
    char sso_url[192];     /* NBL_SSO_WAIT or sso_renewing: page to open (with the code, if the
                              provider allows) */
    char sso_code[24];     /* the code to confirm there; both "" otherwise */
    int64_t sso_expires;   /* the SSO login's deadline (seconds since 1970, UTC), 0 = none or
                              unknown (setup-key peer, expiry off, management older than 0.85.0) */
    bool sso_renewing;     /* a renewal of the login runs (sso_url/sso_code once it has a code) */
} nbl_status_t;

/** Starts the client tasks and returns immediately. Requires nvs_flash_init() and esp_netif with a
 *  network connection. Can be called once: later calls, also after nbl_stop(), return
 *  ESP_ERR_INVALID_STATE (a restart needs a reboot). Errors: ESP_ERR_INVALID_ARG (URL missing,
 *  malformed or longer than 127 characters, setup key longer than 63), an NVS error if the stored
 *  device key cannot be read (state NBL_FATAL), ESP_ERR_NO_MEM. */
esp_err_t nbl_start(const nbl_config_t *cfg);
/** Signals the tasks to stop and returns without waiting. Partial implementation: the WireGuard netif
 *  stays in place, and nbl_start() cannot be called again before a reboot. */
void nbl_stop(void);
/** Thread-safe: copies a consistent snapshot (all zero before nbl_start()). */
void nbl_get_status(nbl_status_t *out);

/** Looks up a NetBird name in the last network map: a peer ("cinnabar" or its full name) or an A
 *  record of a zone created in the dashboard. A single label is tried in each zone's search domain.
 *  Thread-safe. Returns ESP_OK and *ip4 (network byte order), ESP_ERR_NOT_FOUND (not a NetBird
 *  name: ask the normal DNS), ESP_ERR_INVALID_ARG or, without CONFIG_NBL_DNS, ESP_ERR_NOT_SUPPORTED.
 *  With CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_CUSTOM, getaddrinfo() does this by itself. */
esp_err_t nbl_dns_lookup(const char *name, uint32_t *ip4);

/** Renews the SSO login now (CONFIG_NBL_SSO), as `netbird login --extend`: the device shows a code
 *  (sso_url/sso_code, NBL_EVT_SSO_REQUIRED) while the session keeps running; once a person of the
 *  peer's user confirms it, the deadline moves (NBL_EVT_SSO_RENEWED). The device does this by itself
 *  CONFIG_NBL_SSO_RENEW_MIN minutes before the deadline. ESP_ERR_INVALID_STATE: not connected, no
 *  deadline (sso_expires 0) or a renewal runs already; ESP_ERR_NOT_SUPPORTED without CONFIG_NBL_SSO. */
esp_err_t nbl_sso_renew(void);

/** Erases the stored key and registration flag (new identity on the next start, which then needs a
 *  setup key). Call it before nbl_start(): a running client keeps its key until the next reboot. */
void nbl_forget(void);

/* ------------------------------ events ------------------------------ */

/* Events as the official client publishes them (SystemEvent: severity, category, message, user
 * message, metadata), plus the connection changes a device without a UI wants to see. The last
 * NBL_EVENT_HISTORY are kept (nbl_get_events()); a callback gets each one as it happens. */

typedef enum {
    NBL_EV_INFO = 0,
    NBL_EV_WARNING,
    NBL_EV_ERROR,
    NBL_EV_CRITICAL,
} nbl_ev_severity_t;

typedef enum {
    NBL_EV_NETWORK = 0,
    NBL_EV_DNS,
    NBL_EV_AUTHENTICATION,
    NBL_EV_CONNECTIVITY,
    NBL_EV_SYSTEM,
} nbl_ev_category_t;

typedef enum {
    NBL_EVT_CONNECTED = 0,      /* CONNECTIVITY INFO: logged in, first network map of a session */
    NBL_EVT_DISCONNECTED,       /* CONNECTIVITY WARNING: the session with management ended (meta: error) */
    NBL_EVT_LOGIN_REJECTED,     /* AUTHENTICATION ERROR: state NBL_FATAL, also a key that cannot be
                                   loaded (meta: error) */
    NBL_EVT_SSO_REQUIRED,       /* AUTHENTICATION WARNING: a person has to confirm a code (meta: code, url) */
    NBL_EVT_SIGNAL_UP,          /* CONNECTIVITY INFO: signal stream registered */
    NBL_EVT_SIGNAL_DOWN,        /* CONNECTIVITY WARNING */
    NBL_EVT_RELAY_UP,           /* CONNECTIVITY INFO: the home relay */
    NBL_EVT_RELAY_DOWN,         /* CONNECTIVITY WARNING */
    NBL_EVT_NETMAP_UPDATED,     /* SYSTEM INFO "Network map updated" (meta: serial, peers) */
    NBL_EVT_ROUTE_PEER_CHANGED, /* NETWORK WARNING "Routing peer changed" (meta: network, previous_peer, peer) */
    NBL_EVT_ROUTE_NO_PEER,      /* NETWORK WARNING "No routing peer available" (meta: network, previous_peer) */
    NBL_EVT_DNS_UNREACHABLE,    /* DNS WARNING "Nameserver group unreachable" (meta: upstreams) */
    NBL_EVT_DNS_RECOVERED,      /* DNS INFO "Nameserver group recovered" (meta: upstreams) */
    NBL_EVT_OFFLINE_REBOOT,     /* SYSTEM CRITICAL: CONFIG_NBL_OFFLINE_REBOOT restarts the chip now */
    NBL_EVT_REMOTE_JOB,         /* SYSTEM INFO: a remote job is done (meta: job, upload_key) */
    NBL_EVT_REMOTE_JOB_FAILED,  /* SYSTEM WARNING: a remote job failed or was refused (meta: job, reason) */
    NBL_EVT_OTA_STARTED,        /* SYSTEM INFO: a firmware image is being received (meta: source, version) */
    NBL_EVT_OTA_INSTALLED,      /* SYSTEM INFO: a new firmware is installed, the restart follows (meta: source, version) */
    NBL_EVT_OTA_FAILED,         /* SYSTEM WARNING: an update failed or was refused (meta: source, reason) */
    NBL_EVT_OTA_CONFIRMED,      /* SYSTEM INFO: the new firmware connected and is kept (meta: version) */
    NBL_EVT_OTA_ROLLED_BACK,    /* SYSTEM ERROR: the last update was undone (meta: version, running) */
    NBL_EVT_SSO_EXPIRING,       /* AUTHENTICATION WARNING: the SSO login expires soon (meta: expires,
                                   minutes, final=1 at CONFIG_NBL_SSO_RENEW_MIN, when the renewal starts) */
    NBL_EVT_SSO_RENEWED,        /* AUTHENTICATION INFO: the login was renewed (meta: expires) */
    NBL_EVT_SSO_RENEW_FAILED,   /* AUTHENTICATION ERROR: a renewal failed (meta: reason) */
} nbl_event_id_t;

#define NBL_EVENT_HISTORY 10

typedef struct {
    uint32_t seq;          /* 1, 2, ... since boot */
    nbl_event_id_t id;
    nbl_ev_severity_t severity;
    nbl_ev_category_t category;
    int64_t uptime_us;     /* esp_timer_get_time() */
    int64_t time;          /* wall clock (seconds since 1970), 0 if not set yet */
    char message[40];      /* the official client's text where it has the event */
    char user_message[96]; /* for a person, "" if none */
    char meta[224];        /* "key=value key=value"; the last value may contain spaces */
} nbl_event_t;

/** Called for every event in the task that produced it: the client's control task, a task in
 *  getaddrinfo() (nameserver events) or the esp_timer task (offline reboot, right before the
 *  restart). Keep it short and non-blocking (set a flag, an LED, post to a queue). NULL removes
 *  it. Can be set before nbl_start(). Events of different tasks can arrive out of sequence
 *  order (ev->seq is the order). */
typedef void (*nbl_event_cb_t)(const nbl_event_t *ev, void *arg);
void nbl_set_event_cb(nbl_event_cb_t cb, void *arg);
/** Copies up to max of the last NBL_EVENT_HISTORY events, oldest first. Thread-safe. */
int nbl_get_events(nbl_event_t *out, int max);

/* ---- Firmware updates (CONFIG_NBL_OTA) ----
 * A new image runs on trial after the restart: it is kept once it had a network map and its home
 * relay for a minute; a crash or reset before that, or CONFIG_NBL_OTA_CONFIRM_MIN minutes without
 * it, goes back to the previous image. No update is taken while the running one is on trial.
 * With signed app images (CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT) only an image signed with the
 * running image's key is installed. Without CONFIG_NBL_OTA these functions refuse. */

typedef struct nbl_ota nbl_ota_t;

/** Starts receiving an image into the free OTA slot; size = its length, 0 if unknown. NULL with
 *  the reason in *why (another update running, image on trial, no OTA partition). */
nbl_ota_t *nbl_ota_begin(size_t size, const char **why);
/** The next bytes of the image. The first ones are checked: an ESP-IDF image of the same project.
 *  On an error, call nbl_ota_abort(). */
esp_err_t nbl_ota_write(nbl_ota_t *o, const void *data, size_t len, const char **why);
/** Checks the whole image (with signed app images: its signature) and selects it for the next
 *  boot. Frees o. ESP_OK: restart (esp_restart()) to run it on trial. */
esp_err_t nbl_ota_finish(nbl_ota_t *o, const char **why);
/** Gives up an update (frees o); why goes to the log and the event. */
void nbl_ota_abort(nbl_ota_t *o, const char *why);
/** Checks the image at url (NULL: CONFIG_NBL_OTA_URL) in its own task: only its first bytes are
 *  read when its version is the running one or one that was rolled back; otherwise it is
 *  installed and the device restarts. HTTPS (certificate bundle), or HTTP with
 *  CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP. With CONFIG_NBL_OTA_URL set the client checks by itself 5
 *  minutes after start and then every CONFIG_NBL_OTA_CHECK_MIN minutes. */
esp_err_t nbl_ota_check(const char *url);

typedef struct {
    bool enabled;     /* CONFIG_NBL_OTA */
    bool trial;       /* the running image is on trial */
    bool busy;        /* an update is running */
    char version[32]; /* running firmware */
    char slot[17];    /* running partition */
    char last[80];    /* the last result: "confirmed 1.2.0", "failed: ...", "up to date (1.2.0)" */
} nbl_ota_status_t;
void nbl_ota_get_status(nbl_ota_status_t *s);

/* ---- Updates from an Eclipse hawkBit server (CONFIG_NBL_HAWKBIT) ----
 * The client polls CONFIG_NBL_HAWKBIT_URL as target "NetBird host name", installs what is assigned
 * through the update path above and reports the result. Without CONFIG_NBL_HAWKBIT these refuse. */

/** Stores this device's target security token in NVS (NULL or "": removes it) and polls soon. */
esp_err_t nbl_hawkbit_set_token(const char *token);
/** Polls now instead of at the next interval. ESP_ERR_INVALID_STATE without a URL or token. */
esp_err_t nbl_hawkbit_poll(void);

typedef struct {
    bool enabled;           /* CONFIG_NBL_HAWKBIT and a URL */
    bool token;             /* a target token is set */
    char controller_id[40]; /* the target's name on the server */
    char action[24];        /* the action being handled or awaiting its result, "" if none */
    char last[96];          /* the last result: "no update", "installed 1.2.0, restarting", ... */
} nbl_hawkbit_status_t;
void nbl_hawkbit_get_status(nbl_hawkbit_status_t *s);

#ifdef __cplusplus
}
#endif
