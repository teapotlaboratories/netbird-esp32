// SPDX-License-Identifier: Apache-2.0
// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
// Control plane: management (login/sync), signal (offer/answer), peer table, wiring to relay and WireGuard.
#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "esp_chip_info.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_sntp.h"
#include "esp_system.h"
#include "esp_attr.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "netbird_lite.h"
#include "nbl_bundle.h"
#include "nbl_croute.h"
#include "nbl_crypto.h"
#include "nbl_dns_esp.h"
#include "nbl_events.h"
#include "nbl_fwd.h"
#include "nbl_h2.h"
#if CONFIG_NBL_REMOTE_JOBS
#include "nbl_jobs_esp.h"
#endif
#include "nbl_meta.h"
#include "nbl_netmap.h"
#include "nbl_relay.h"
#include "nbl_slots.h"
#if CONFIG_NBL_SSO
#include "nbl_sso_esp.h"
#endif
#include "nbl_wg.h"
#include "nbl_wire.h"
#include "nbl_mgmt.pb.h"
#include "nbl_signal.pb.h"
#include "nvs.h"
#include "pb_decode.h"
#include "pb_encode.h"
#include "sdkconfig.h"

static const char *TAG = "nbl";

/* NetBird version we report: PeerSystemMeta.netbirdVersion (remote peers see it as
 * RemotePeerConfig.agentVersion) and Body.netBirdVersion in signal messages (only logged there).
 * The netbird-lite release travels as SemVer build metadata, which every upstream parser ignores
 * when comparing (hashicorp/go-version, x/mod/semver; version.MeetsMinVersion and
 * lazyconn.normalizeVersion cut at the first '-' and still parse "0.85.0+netbird"). A pre-release
 * suffix such as "0.1.0-nbl" would fail every ">= x" constraint of hashicorp/go-version.
 * Version gates of NetBird v0.85.0 that read it (newer features such as the IPv6 overlay, the
 * component network map, ML-KEM and source prefixes are opt-in PeerCapability flags instead,
 * which netbird-lite does not send):
 *
 *   gate (upstream source)                                       needs          with 0.85.0+...
 *   skip the deprecated SyncResponse.remotePeers duplicate       >= 0.29.3      skipped (smaller sync)
 *     (management/internals/shared/grpc/conversion.go)
 *   lazy connections with us                                     >= 0.45.0      yes, if the account
 *     (client/internal/lazyconn/support.go via conn_mgr.go;                     enables them: both roles
 *     experimental account setting, off by default)                            (lazy_policy, lazy_tick)
 *   port ranges in firewall rules                                >= 0.48.0      yes (nbl_netmap parses
 *     (shared/management/types/firewall_helpers.go)                             PortInfo.range)
 *   DNS forwarder port 22054 for the whole account               all >= 0.59.0  no longer held back by
 *     (network_map/controller/controller.go, x/mod/semver)                      this device (no DNS here)
 *   native SSH companion rule 22022 (firewall_helpers.go)        >= 0.60.0      only for peers with the
 *                                                                               SSH server flag: none
 *   remote jobs (management/server/peer.go)                      >= 0.64.0      Job stream open: debug
 *                                                                               bundles with
 *                                                                               CONFIG_NBL_REMOTE_JOBS,
 *                                                                               refused without
 *   posture check "NetBird version" (admin-configured)           >= minimum     passes up to 0.85.0
 *
 * "development", "dev-" and "ci-" versions pass every gate, so they must not be used. Re-check
 * this table when upstream adds gates (grep NewConstraint, MeetsMinVersion, semver.Compare,
 * lazyconn.IsSupported). */
#define NBL_LITE_VERSION NETBIRD_LITE_VERSION
#define NBL_VERSION "0.85.0+netbird-lite." NBL_LITE_VERSION

#define MAX_PEERS CONFIG_NBL_MAX_PEERS
/* Peers remembered from the network map: those in the table plus those waiting for a slot */
#define MAP_PEERS (CONFIG_NBL_MAP_PEERS > MAX_PEERS ? CONFIG_NBL_MAP_PEERS : MAX_PEERS)
#define SWAP_KEEP_US (120LL * 1000000) /* a peer that got a slot on demand keeps it this long */
#define CR_HEARD_MS 40000 /* a routing peer counts as connected if heard from within this */
#define CR_PROBE_MS 15000 /* a routing peer quiet this long is probed (nbl_wg_probe()), */
#define CR_PROBE_EVERY_MS 10000 /* at most this often: it answers within 10 s */
#if CONFIG_NBL_CLIENT_ROUTES
#define CROUTES CONFIG_NBL_MAX_CLIENT_ROUTES
#else
#define CROUTES 0
#endif
#if CROUTES && CONFIG_NBL_DOMAIN_ROUTES
#define DROUTES NBL_NM_MAX_DROUTES
_Static_assert(NBL_NM_MAX_DROUTES <= NBL_WG_DGROUPS, "every domain route needs a group in nbl_wg");
#else
#define DROUTES 0
#endif
#define CR_CANDS (NBL_NM_MAX_CROUTES + NBL_NM_MAX_DROUTES)
#define OFFER_EVERY_US (15LL * 1000000)
#define OFFER_MAX_SHIFT 3 /* unanswered offers back off 15, 30, 60, then every 120 s */
#define PATH_MGMT "/management.ManagementService/"
#define META_BUF 1024                 /* encoded Login/Sync request without the SSO token */
#define META_CHECK_US (30LL * 1000000) /* how often tick() looks for new network addresses */
#define PATH_SIGNAL "/signalexchange.SignalExchange/ConnectStream" /* receive only: the server never reads from it */
#define PATH_SIGNAL_SEND "/signalexchange.SignalExchange/Send"   /* sending = one unary call per message */

#define RETRY_MIN_S 2      /* management reconnect: 2..30 s, +-50 % jitter, reset once synced */
#define RETRY_MAX_S 30
#define FATAL_RETRY_S 300  /* login rejected (invalid setup key, peer not registered): every 5 min */
#define SIG_RETRY_MIN_S 1  /* signal reconnect: 1..30 s, +-50 % jitter */
#define SIG_RETRY_MAX_S 30
#define SIG_STABLE_US (60LL * 1000000)       /* a registered stream up this long resets the backoff */
#define SIG_REGISTER_US (10LL * 1000000)     /* time for the x-wiretrustee-peer-registered header */
#define SIG_OPEN_STACK 6144                  /* TLS handshake only (relay task: 3.5 KB peak) */
#define RELAY_ADDR_CAP NBL_NM_RELAY_URL_CAP  /* relay URLs incl. NUL, as nbl_relay stores them */
#define HOST_CAP 96

/* Direct connections (CONFIG_NBL_DIRECT, ICE) */
#define ICE_UFRAG_LEN 16                     /* like pion: 16 and 32 letters */
#define ICE_PWD_LEN 32
#define ICE_SID_LEN 5                        /* NetBird's ICE session ID: 5 random bytes */
#define ICE_RETRY_MIN_S 30                   /* a failed direct path: new ICE session after ... */
#define ICE_RETRY_MAX_S 600
#define ICE_QUICK_TRIES 3                    /* a lost direct path: new sessions after 1, 2, 4 s, */
#define ICE_QUICK_FIRST_MS 1000              /* as the official client's guard does (0.8 s x 2^n) */
#define STUN_REFRESH_US (120LL * 1000000)    /* server-reflexive address (and NAT mapping) refresh */
#define STUN_RESOLVE_US (1800LL * 1000000)
#define CAND_FIRST_US (300LL * 1000)         /* the peer creates its ICE agent from our offer first */
#ifdef CONFIG_NBL_WG_PORT
#define WG_PORT CONFIG_NBL_WG_PORT
#else
#define WG_PORT 51820
#endif

#define GRPC_PERMISSION_DENIED 7
#define GRPC_NOT_FOUND 5
#define GRPC_FAILED_PRECONDITION 9
#define GRPC_UNIMPLEMENTED 12

#define SSO_LOGIN_EXPIRED "login has expired" /* management: "peer login has expired, ..." */

typedef struct {
    bool used;
    char key[NBL_KEY_B64 + 1];
    uint8_t pub[32];
    uint8_t shared[32];
    uint8_t relay_id[NBL_RELAY_ID_LEN];
    int wg_slot;
    uint32_t ip4;
    bool remote_known;   /* offer or answer received from the remote peer */
    bool need_answer;    /* offer received: answered from the session loop once our relay is up */
    char remote_relay[RELAY_ADDR_CAP];
    volatile int8_t rconn; /* relay connection to the peer (read by WireGuard TX in the tcpip thread) */
    bool rconn_warned;
    bool wg_requested;
    bool up;
    int64_t last_offer_us;
    int offers;
    bool idle;           /* the peer sent GO_IDLE (lazy connection): no session, no offers until
                            it offers again or we have traffic for it */
    /* ICE: our credentials for this peer (sent in every offer and answer) */
    char ice_ufrag[ICE_UFRAG_LEN + 1], ice_pwd[ICE_PWD_LEN + 1];
    uint8_t ice_sid[ICE_SID_LEN];
    bool ice_remote;     /* the peer sent ICE credentials: its agent checks our candidates */
    int cand_sends;      /* candidate rounds still to signal */
    int64_t cand_next_us;
    bool direct;         /* last seen path, for logging */
    int64_t ice_retry_us;
    int ice_retry_s;
    int ice_quick;       /* quick new sessions left after a lost direct path */
    int ice_quick_ms;
    int64_t cr_probe_us; /* last probe as a routing peer (croutes_tick()) */
    bool lazy;           /* lazy connection by policy: starts idle, goes idle after
                            CONFIG_NBL_LAZY_INACTIVITY_MIN without data from the peer */
    int64_t heard_us;    /* last offer or answer from the peer */
    int64_t keep_until_us; /* got its slot on demand: not given up before this */
} peer_t;

static void peer_go_idle(peer_t *p);
static void peer_wake(peer_t *p);
static void lazy_wake_group(peer_t *p);
static const nbl_nm_peer_t *map_by_key(const char *key);
static peer_t *peer_swap_in(const nbl_nm_peer_t *np, const char *why);

/* Signal connection, driven by sig_service() from the session loop. Callbacks only record
 * events; nothing blocks while the management connection has to answer keepalive pings. */
typedef enum {
    SIG_IDLE,        /* no signal server known yet */
    SIG_WAIT,        /* backoff until sig_next_us */
    SIG_OPENING,     /* helper task runs the TLS handshake (dedicated connection) */
    SIG_REGISTERING, /* ConnectStream open, waiting for x-wiretrustee-peer-registered */
    SIG_UP,
} sig_state_t;

static struct {
    char mgmt_url[128], setup_key[64], hostname[40];
    uint8_t priv[32], pub[32];
    char pub_b64[NBL_KEY_B64 + 1];
    bool registered;
    uint8_t srv_shared[32];
#if CONFIG_NBL_SSO
    bool sso_needed;     /* login needs SSO: C.sso holds the provider, ctrl_task runs the flow */
    char *sso_jwt;       /* token for the next Login (heap), sent once */
    nbl_sso_cfg_t sso;
    int64_t sess_exp;    /* the SSO login's deadline (seconds since 1970), 0 = none */
    unsigned sess_done;  /* nbl_sso_step() steps taken for it */
    int64_t sess_warn_s, sess_final_s; /* the leads for it, at most half the time it had left */
    enum { RN_NONE, RN_PROVIDER, RN_CODE, RN_EXTEND } rn; /* renewal of the login */
    bool rn_want;        /* start one when synced (rn_next_us) */
    int64_t rn_next_us;
    nbl_stream_t *rn_s;  /* its GetDeviceAuthorizationFlow or ExtendAuthSession call */
    bool rn_ok;          /* that call's answer was usable */
    char *rn_jwt;        /* the confirmed token, for ExtendAuthSession (heap) */
    volatile bool rn_request; /* nbl_sso_renew() */
#endif

    nbl_h2_t *mgmt;
    nbl_stream_t *sync_s;
    bool sync_closed;
    bool restart;        /* end the session (reconnect with backoff), e.g. after a failed netif update */
    bool synced;         /* this session applied a network map */
    bool have_serial;
    uint64_t serial;     /* Serial of the last applied network map (this session) */
    char mgmt_host[HOST_CAP];
    int mgmt_port;

    sig_state_t sig_state;
    char sig_host[HOST_CAP]; /* wanted signal server, "" = none yet */
    int sig_port;
    nbl_h2_t *sig;           /* == mgmt when signal runs on the management server */
    bool sig_registered, sig_closed;
    int64_t sig_next_us, sig_deadline_us, sig_up_us;
    int sig_backoff_s;
    QueueHandle_t sig_q;     /* helper task -> control task: the opened connection or NULL */
    bool sig_inflight;
    char sig_open_host[HOST_CAP];
    int sig_open_port;

    peer_t *peers;       /* MAX_PEERS entries, allocated by nbl_start() (PSRAM if there is some) */
    nbl_nm_peer_t *map;  /* the last network map's peers (MAP_PEERS entries): in the table or waiting */
    int n_map;
    int map_logged;      /* waiting + not remembered, as last logged */
    int64_t swap_warn_us; /* last "no slot" warning */
    nbl_meta_addrs_t meta_addrs; /* network addresses in the metadata management has (or gets now) */
    int64_t meta_check_us;       /* next look at the addresses (tick) */
    bool meta_inflight;          /* SyncMeta call open */
    bool meta_resend;            /* the last SyncMeta failed */
    uint8_t meta_fails;          /* SyncMeta failures in a row: the retry backs off */
    /* remote jobs: the Job stream, a refusal to send, the job in progress */
    nbl_stream_t *job_s;
    uint32_t job_gen;            /* counts the Job streams: a result goes only to the stream it came on */
    bool job_unsupported;        /* management answered UNIMPLEMENTED: not again this session */
    int64_t job_next_us, job_retry_us, job_open_us;
    struct {                     /* refusals to send (jobs that arrive together) */
        uint8_t id[64];
        size_t len;
        const char *why;
    } job_refuse[4];
    int n_job_refuse;
    struct {
        enum { JOB_NONE, JOB_WAIT, JOB_UPLOAD } state;
        uint8_t id[64];
        size_t id_len;
        uint32_t gen;
        int64_t run_at_us;
        management_BundleParameters p;
    } job;
    uint32_t my_ip;
    uint8_t my_prefix;
    bool ip_set;
    nbl_acl_rule_t *acl_pending; /* a rule set nbl_acl_set() refused, retried by tick() */
    int acl_pending_n;
    bool routing_warned; /* routes for this device seen without CONFIG_NBL_ROUTING (logged once) */
    bool lazy_account;   /* the account's lazy connection setting (PeerConfig) */
    int64_t lazy_check_us; /* last inactivity check */
    /* Routes of other peers (CONFIG_NBL_CLIENT_ROUTES): candidates from the last network map, the
     * chosen peers, and the table in effect in lwIP */
    nbl_cr_route_t cr[CR_CANDS]; /* domain routes too: network 0, prefix 0 */
    int16_t cr_map[CR_CANDS];    /* the routing peer's entry in map[], -1 = none */
    int n_cr;
    int64_t cr_pull_us;          /* last try to get a slot for a waiting routing peer */
#if CONFIG_NBL_REMOTE_JOBS
    char anon_pool[NBL_NM_DROUTE_POOL]; /* domains of the map's domain routes (used and served), */
    size_t anon_pool_len;               /* NUL-separated, for the debug bundle's anonymizer */
#endif
    nbl_cr_sel_t cr_sel[CR_CANDS];
    int n_cr_sel;
    struct {             /* per chosen route: had a reachable peer, reported without one */
        uint32_t group, net;
        uint8_t prefix;
        bool armed, down;
        int64_t since_us;
        char peer[9];    /* key prefix of the last chosen peer */
    } cr_avail[CR_CANDS];
    int n_cr_avail;
    nbl_wg_croute_t cr_set[NBL_NM_MAX_CROUTES];
    int n_cr_set;
    nbl_wg_dgroup_t dg_set[NBL_WG_DGROUPS]; /* domain routes and their routing peers in effect */
    int n_dg_set;
    /* domain routes of the last map and those still in effect (dg_set), for the log */
    uint32_t dr_group[NBL_NM_MAX_DROUTES + NBL_WG_DGROUPS];
    char dr_name[NBL_NM_MAX_DROUTES + NBL_WG_DGROUPS][64];
    int n_dr;
    uint32_t cr_log_sig; /* what the last summary log said */
    char stun_host[HOST_CAP]; /* STUN server from management, "" = none */
    int stun_port;
    uint32_t stun_ip;         /* resolved, network order; 0 = not yet */
    int64_t stun_resolve_us, stun_query_us;

    TaskHandle_t task;
    volatile bool stop;
    nbl_status_t st;     /* working copy, written by the control task only */
    int64_t last_tick_us;
} C;

/* Published status: nbl_get_status() copies it under the mutex. Outside of C: nbl_start() clears C. */
static SemaphoreHandle_t s_st_mu;
static nbl_status_t s_st_pub;
static bool s_started;

#if CONFIG_NBL_OFFLINE_REBOOT
/* Offline reboot (CONFIG_NBL_OFFLINE_REBOOT): tick() stamps the last moment the device had a
 * network map and its home relay; a timer outside the control task restarts the chip when the
 * stamp gets too old, so a hung control task is caught too. The reboot count survives
 * esp_restart() (RTC memory, not initialised at boot) and doubles the next period. */
#define OFFLINE_MAGIC 0x6e626c72u
static volatile uint32_t s_online_s; /* uptime (s) when last connected */
static esp_timer_handle_t s_offline_timer;
static RTC_NOINIT_ATTR uint32_t s_offline_magic, s_offline_reboots;

static uint32_t uptime_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

static void offline_check(void *arg)
{
    (void)arg;
    /* s_st_pub without the mutex: one aligned word, a stale value only delays the check */
    if (s_st_pub.state == NBL_FATAL || s_st_pub.state == NBL_IDLE) {
        s_online_s = uptime_s(); /* a rejected login is not fixed by a reboot */
        return;
    }
    uint32_t n = s_offline_reboots < 3 ? s_offline_reboots : 3;
    uint32_t limit = (uint32_t)CONFIG_NBL_OFFLINE_REBOOT_MIN * 60u << n;
    uint32_t off = uptime_s() - s_online_s;
    if (off >= limit) {
        s_offline_reboots++;
        ESP_LOGE(TAG, "No NetBird connection for %lu min: rebooting (offline reboot %lu)",
                 (unsigned long)(off / 60), (unsigned long)s_offline_reboots);
        nbl_event_post(NBL_EVT_OFFLINE_REBOOT, "No NetBird connection: restarting the device.",
                       "offline_min=%lu reboot=%lu", (unsigned long)(off / 60), (unsigned long)s_offline_reboots);
        esp_restart();
    }
}

static void offline_start(void)
{
    if (s_offline_magic != OFFLINE_MAGIC || esp_reset_reason() != ESP_RST_SW) {
        s_offline_magic = OFFLINE_MAGIC;
        s_offline_reboots = 0;
    } else if (s_offline_reboots) {
        ESP_LOGW(TAG, "Started after offline reboot %lu: next one after %d min without a connection",
                 (unsigned long)s_offline_reboots,
                 CONFIG_NBL_OFFLINE_REBOOT_MIN << (s_offline_reboots < 3 ? s_offline_reboots : 3));
    }
    s_online_s = uptime_s();
    const esp_timer_create_args_t a = {.callback = offline_check, .name = "nbl_offline"};
    if (esp_timer_create(&a, &s_offline_timer) != ESP_OK ||
        esp_timer_start_periodic(s_offline_timer, 30LL * 1000000) != ESP_OK) {
        ESP_LOGE(TAG, "Offline reboot timer unavailable");
    }
}

static void offline_mark_connected(void)
{
    s_online_s = uptime_s();
    s_offline_reboots = 0;
}
#endif

/* ============================== Helpers ============================== */

static void st_publish(void)
{
    xSemaphoreTake(s_st_mu, portMAX_DELAY);
    s_st_pub = C.st;
    xSemaphoreGive(s_st_mu);
}

static void set_state(nbl_state_t s)
{
    nbl_state_t prev = C.st.state;
    C.st.state = s;
    st_publish();
    if (s == NBL_SYNCED && prev != NBL_SYNCED) {
        nbl_event_post(NBL_EVT_CONNECTED, "NetBird is connected.", "ip=%s", C.st.ip);
    } else if (prev == NBL_SYNCED && s != NBL_SYNCED) {
        nbl_event_post(NBL_EVT_DISCONNECTED, "NetBird lost its connection and is reconnecting.", "error=%s",
                       C.st.last_error);
    }
    if (s == NBL_FATAL && prev != NBL_FATAL) {
        nbl_event_post(NBL_EVT_LOGIN_REJECTED, "NetBird cannot log in until this is fixed (see meta error).",
                       "error=%s", C.st.last_error);
    }
}

static void set_err(const char *fmt, const char *a)
{
    /* A long host name or server message is cut to fit: the start is the useful part. */
    char t[sizeof(C.st.last_error) + 160];
    snprintf(t, sizeof(t), fmt, a ? a : "");
    strlcpy(C.st.last_error, t, sizeof(C.st.last_error));
    ESP_LOGW(TAG, "%s", C.st.last_error);
    st_publish();
}

/* s seconds +-50 %, in milliseconds */
static uint32_t jitter_ms(int s)
{
    uint32_t ms = (uint32_t)s * 1000;
    return ms / 2 + esp_random() % (ms + 1);
}

static int backoff_next(int s, int max)
{
    return s * 2 > max ? max : s * 2;
}

static peer_t *peer_by_key(const char *k)
{
    for (int i = 0; i < MAX_PEERS; i++) {
        if (C.peers[i].used && !strcmp(C.peers[i].key, k)) {
            return &C.peers[i];
        }
    }
    return NULL;
}

/* "https://host[:port][/...]" or "host[:port]" (the form HostConfig.uri uses) */
static int parse_url(const char *url, char *host, size_t hcap, int *port)
{
    const char *p = url;
    *port = 443;
    if (!strncmp(p, "https://", 8)) {
        p += 8;
    } else if (strstr(p, "://")) {
        return -1; /* h2c (cleartext HTTP/2) and other schemes are not supported */
    }
    const char *colon = strchr(p, ':');
    size_t hl = colon ? (size_t)(colon - p) : strcspn(p, "/");
    if (hl == 0 || hl >= hcap) {
        return -1;
    }
    memcpy(host, p, hl);
    host[hl] = 0;
    if (colon) {
        char *end;
        long v = strtol(colon + 1, &end, 10);
        if (end == colon + 1 || (*end && *end != '/') || v < 1 || v > 65535) {
            return -1;
        }
        *port = (int)v;
    }
    return 0;
}

/* ============================== Management ============================== */

static bool cb_enc_str(pb_ostream_t *s, const pb_field_t *f, void *const *arg)
{
    const char *str = *arg;
    return pb_encode_tag_for_field(s, f) && pb_encode_string(s, (const pb_byte_t *)str, strlen(str));
}


/* PeerSystemMeta, sent with Login, Sync and SyncMeta. Management keeps the last one it got and
 * shows it in the dashboard; posture checks read it. Upstream values for comparison:
 * client/system/info_linux.go (DMI serial, product and vendor), network_addr.go (addresses of
 * the interfaces that are up and have a MAC, "ip/len" and "aa:bb:.."), info.go (flags). */
static void fill_meta(management_PeerSystemMeta *m)
{
    memset(m, 0, sizeof(*m));
    strlcpy(m->hostname, C.hostname, sizeof(m->hostname));
    strlcpy(m->goOS, "freertos", sizeof(m->goOS));
    strlcpy(m->kernel, "esp-idf", sizeof(m->kernel));
    strlcpy(m->core, esp_get_idf_version(), sizeof(m->core));
    strlcpy(m->platform, CONFIG_IDF_TARGET, sizeof(m->platform));
    strlcpy(m->OS, "FreeRTOS", sizeof(m->OS));
    strlcpy(m->netbirdVersion, NBL_VERSION, sizeof(m->netbirdVersion));
    strlcpy(m->kernelVersion, esp_get_idf_version(), sizeof(m->kernelVersion));
    strlcpy(m->OSVersion, esp_get_idf_version(), sizeof(m->OSVersion));
#if CONFIG_NBL_META_DETAILS
    esp_chip_info_t ci;
    esp_chip_info(&ci);
    nbl_meta_product(m->sysProductName, sizeof(m->sysProductName), CONFIG_IDF_TARGET, ci.revision);
    strlcpy(m->sysManufacturer, "Espressif", sizeof(m->sysManufacturer));
    uint8_t mac[6];
    if (esp_efuse_mac_get_default(mac) == ESP_OK) { /* the factory MAC: unique per chip */
        snprintf(m->sysSerialNumber, sizeof(m->sysSerialNumber), "%02x%02x%02x%02x%02x%02x", mac[0], mac[1],
                 mac[2], mac[3], mac[4], mac[5]);
    }
    nbl_wg_netif_addrs(&C.meta_addrs);
    nbl_meta_set_addrs(m, &C.meta_addrs);
#endif
    /* What this build does, in the official client's terms. Not supported: Rosenpass, SSH, IPv6. */
    m->has_flags = true;
    management_Flags *f = &m->flags;
    f->disableIPv6 = true;
#if !CONFIG_NBL_CLIENT_ROUTES
    f->disableClientRoutes = true;
#endif
#if !CONFIG_NBL_ROUTING
    f->disableServerRoutes = true;
#endif
#if !CONFIG_NBL_DNS
    f->disableDNS = true;
#endif
#if !CONFIG_NBL_ACL_ENFORCE
    f->disableFirewall = true;
#endif
#if CONFIG_NBL_LAZY_ON
    f->lazyConnectionEnabled = true; /* upstream: the local opt-in, not the account setting */
#endif
#if CONFIG_NBL_REMOTE_JOBS
    f->remoteJobsAllowed = true; /* the dashboard shows peers that did not opt in */
#endif
}

/* Encrypted management envelope (EncryptedMessage): wgPubKey=1, body=2 */
static uint8_t *mgmt_envelope(const uint8_t *plain, size_t plen, size_t *out_len)
{
    uint8_t *sealed = malloc(plen + 40);
    uint8_t *env = malloc(plen + 40 + 64);
    if (!sealed || !env || nbl_box_seal(sealed, C.srv_shared, plain, plen) < 0) {
        free(sealed);
        free(env);
        return NULL;
    }
    size_t o = nbl_put_bytes(env, 0, 1, C.pub_b64, strlen(C.pub_b64));
    o = nbl_put_bytes(env, o, 2, sealed, plen + 40);
    free(sealed);
    *out_len = o;
    return env;
}

/* Decrypts the envelope in place, without another copy of the message. Returns a pointer to the
 * plaintext inside env, or NULL. */
static uint8_t *mgmt_open(uint8_t *env, size_t elen, size_t *plen)
{
    const uint8_t *body;
    size_t bl;
    if (nbl_get_bytes(env, elen, 2, &body, &bl) < 0) {
        return NULL;
    }
    uint8_t *b = env + (body - env); /* the same buffer, writable */
    int n = nbl_box_open_inplace(b, bl, C.srv_shared);
    if (n < 0) {
        return NULL;
    }
    *plen = (size_t)n;
    return b + 40;
}

static int mgmt_get_server_key(void)
{
    uint8_t *resp = NULL;
    size_t rl = 0;
    int st = -1;
    char gm[96] = "";
    int rc = nbl_h2_unary(C.mgmt, PATH_MGMT "GetServerKey", (const uint8_t *)"", 0, &resp, &rl, &st, gm,
                          sizeof(gm), 15000);
    if (rc != 0) {
        set_err("GetServerKey failed (%s)", gm[0] ? gm : "timeout/transport");
        free(resp);
        return -1;
    }
    management_ServerKeyResponse k = management_ServerKeyResponse_init_zero;
    pb_istream_t is = pb_istream_from_buffer(resp, rl);
    bool ok = pb_decode(&is, management_ServerKeyResponse_fields, &k);
    free(resp);
    uint8_t spub[32];
    if (!ok || nbl_b64_dec(k.key, spub, sizeof(spub)) != 32) {
        set_err("%s", "invalid server key");
        return -1;
    }
    return nbl_box_precompute(C.srv_shared, spub, C.priv);
}

static void reg_flag_set(bool on)
{
    C.registered = on;
    nvs_handle_t n;
    if (nvs_open(NBL_NVS_NS, NVS_READWRITE, &n) == ESP_OK) {
        if (on) {
            nvs_set_u8(n, NBL_NVS_REG, 1);
        } else {
            nvs_erase_key(n, NBL_NVS_REG);
        }
        nvs_commit(n);
        nvs_close(n);
    }
}

static void login_fatal(const char *fmt, const char *a)
{
    snprintf(C.st.last_error, sizeof(C.st.last_error), fmt, a ? a : "");
    ESP_LOGE(TAG, "%s (next attempt in %d s)", C.st.last_error, FATAL_RETRY_S);
    set_state(NBL_FATAL);
}

#if CONFIG_NBL_SSO
/* A sealed DeviceAuthorizationFlow answer (decrypted in place) into C.sso. False if unusable. */
static bool sso_provider(uint8_t *resp, size_t rl)
{
    size_t pl;
    const uint8_t *plain = mgmt_open(resp, rl, &pl);
    management_DeviceAuthorizationFlow f = management_DeviceAuthorizationFlow_init_zero;
    bool ok = false;
    if (plain) {
        pb_istream_t is = pb_istream_from_buffer(plain, pl);
        ok = pb_decode(&is, management_DeviceAuthorizationFlow_fields, &f);
    }
    const management_ProviderConfig *pc = &f.ProviderConfig;
    if (!ok || !f.has_ProviderConfig || !pc->ClientID[0] || !pc->DeviceAuthEndpoint[0] ||
        !pc->TokenEndpoint[0]) {
        return false;
    }
    memset(&C.sso, 0, sizeof(C.sso));
    strlcpy(C.sso.client_id, pc->ClientID, sizeof(C.sso.client_id));
    strlcpy(C.sso.audience, pc->Audience, sizeof(C.sso.audience));
    strlcpy(C.sso.device_ep, pc->DeviceAuthEndpoint, sizeof(C.sso.device_ep));
    strlcpy(C.sso.token_ep, pc->TokenEndpoint, sizeof(C.sso.token_ep));
    /* older management versions send no scope; the official client then asks for "openid" */
    strlcpy(C.sso.scope, pc->Scope[0] ? pc->Scope : "openid", sizeof(C.sso.scope));
    C.sso.use_id_token = pc->UseIDToken;
    return true;
}

/* GetDeviceAuthorizationFlow: the identity provider to log in with (management names it, as for
 * `netbird login --use-device-auth`). Returns 0 with C.sso filled, or -1 (state NBL_FATAL if the
 * server offers no SSO). */
static int mgmt_device_flow(void)
{
    size_t el;
    static const uint8_t none = 0;
    uint8_t *env = mgmt_envelope(&none, 0, &el); /* empty DeviceAuthorizationFlowRequest */
    if (!env) {
        return -1;
    }
    uint8_t *resp = NULL;
    size_t rl = 0;
    int st = -1;
    char gm[96] = "";
    int rc = nbl_h2_unary(C.mgmt, PATH_MGMT "GetDeviceAuthorizationFlow", env, el, &resp, &rl, &st, gm,
                          sizeof(gm), 15000);
    free(env);
    if (rc != 0) {
        free(resp);
        if (rc == -3 && (st == GRPC_NOT_FOUND || st == GRPC_PERMISSION_DENIED)) {
            login_fatal("Login needs SSO, management offers none: %.50s", gm);
        } else {
            set_err("GetDeviceAuthorizationFlow failed (%s)", gm[0] ? gm : "timeout/transport");
        }
        return -1;
    }
    bool ok = sso_provider(resp, rl);
    free(resp);
    if (!ok) {
        set_err("%s", "SSO: unusable provider configuration from management");
        return -1;
    }
    C.sso_needed = true;
    return 0;
}

static void sso_jwt_drop(void)
{
    if (C.sso_jwt) {
        memset(C.sso_jwt, 0, strlen(C.sso_jwt)); /* a bearer token: not left in freed heap */
    }
    free(C.sso_jwt);
    C.sso_jwt = NULL;
}

static void jwt_wipe(char **j)
{
    if (*j) {
        memset(*j, 0, strlen(*j)); /* a bearer token: not left in freed heap */
    }
    free(*j);
    *j = NULL;
}

static void sso_show(const char *uri, const char *code)
{
    strlcpy(C.st.sso_url, uri, sizeof(C.st.sso_url));
    strlcpy(C.st.sso_code, code, sizeof(C.st.sso_code));
    st_publish();
    if (code[0]) {
        char um[96];
        snprintf(um, sizeof(um), "Open the URL (meta url) and confirm the code %.16s.", code);
        nbl_event_post(NBL_EVT_SSO_REQUIRED, um, "code=%.16s url=%s", code, uri);
    }
}

/* ============================== SSO login deadline ============================== */

/* Management (v0.85.0) sends the SSO login's deadline with Login and with every network map
 * (sessionExpiresAt). The device warns CONFIG_NBL_SSO_WARN_H hours and CONFIG_NBL_SSO_RENEW_MIN
 * minutes before it. At the second step, or on nbl_sso_renew(), it asks for a new login while the
 * session still runs (`netbird login --extend`): a person confirms a code as at the first login,
 * over the tunnel that still works, and ExtendAuthSession moves the deadline. */
#define SESS_WARN_S ((int64_t)CONFIG_NBL_SSO_WARN_H * 3600)
#define SESS_FINAL_S ((int64_t)CONFIG_NBL_SSO_RENEW_MIN * 60)
#define RENEW_RETRY_US (300LL * 1000000)

static void at_fmt(int64_t t, char *out, size_t cap) /* "2026-12-11 03:00 UTC" */
{
    time_t tt = (time_t)t;
    struct tm tm;
    gmtime_r(&tt, &tm);
    strftime(out, cap, "%Y-%m-%d %H:%M UTC", &tm);
}

static void left_fmt(int64_t s, char *out, size_t cap) /* "3 d 4 h", "5 h 3 min", "12 min" */
{
    if (s < 0) {
        s = 0;
    }
    if (s >= 86400) {
        snprintf(out, cap, "%d d %d h", (int)(s / 86400), (int)(s % 86400 / 3600));
    } else if (s >= 3600) {
        snprintf(out, cap, "%d h %d min", (int)(s / 3600), (int)(s % 3600 / 60));
    } else {
        snprintf(out, cap, "%d min", (int)((s + 59) / 60));
    }
}

/* A sessionExpiresAt from management (present = the field was in the message). */
static void sess_apply(bool present, int64_t s, int32_t ns)
{
    int64_t d = 0;
    nbl_sess_t r = nbl_sso_deadline(present, s, ns, (int64_t)time(NULL), &d);
    if (r == NBL_SESS_KEEP) {
        return;
    }
    if (r == NBL_SESS_BAD) {
        ESP_LOGW(TAG, "SSO login deadline %lld from management is out of range, ignored", (long long)s);
    }
    if (d == C.sess_exp) {
        return;
    }
    if (d) {
        char at[32], left[24];
        at_fmt(d, at, sizeof(at));
        left_fmt(d - (int64_t)time(NULL), left, sizeof(left));
        ESP_LOGI(TAG, "SSO login expires %s (in %s)", at, left);
    } else {
        ESP_LOGI(TAG, "SSO login no longer expires");
        C.rn_want = false;
    }
    /* A lead as long as the login itself would warn (and renew) right after every renewal: at
     * most half of the time left when the deadline came, e.g. 12 h and 30 min for a 1 h login. */
    int64_t half = (d - (int64_t)time(NULL)) / 2;
    C.sess_warn_s = SESS_WARN_S < half ? SESS_WARN_S : half;
    C.sess_final_s = SESS_FINAL_S < half ? SESS_FINAL_S : half;
    C.sess_exp = d;
    C.sess_done = 0;
    C.st.sso_expires = d;
    st_publish();
}

static void renew_status(void)
{
    C.st.sso_renewing = C.rn != RN_NONE;
    st_publish();
}

static void renew_fail(const char *msg, bool again)
{
    C.rn = RN_NONE;
    snprintf(C.st.last_error, sizeof(C.st.last_error), "SSO renewal: %.80s", msg);
    ESP_LOGW(TAG, "%s%s", C.st.last_error, again ? " (again in 5 min)" : "");
    renew_status();
    nbl_event_post(NBL_EVT_SSO_RENEW_FAILED, NULL, "reason=%s", msg);
    C.rn_want = again;
    C.rn_next_us = esp_timer_get_time() + RENEW_RETRY_US;
}

static void rn_on_msg(void *ctx, const uint8_t *msg, size_t len)
{
    (void)ctx;
    if (C.rn == RN_PROVIDER) {
        C.rn_ok = sso_provider((uint8_t *)msg, len); /* the gRPC layer's own buffer, as sync_on_msg */
        return;
    }
    size_t pl;
    const uint8_t *plain = mgmt_open((uint8_t *)msg, len, &pl);
    management_ExtendAuthSessionResponse r = management_ExtendAuthSessionResponse_init_zero;
    if (plain) {
        pb_istream_t is = pb_istream_from_buffer(plain, pl);
        C.rn_ok = pb_decode(&is, management_ExtendAuthSessionResponse_fields, &r);
    }
    if (C.rn_ok) {
        sess_apply(r.has_sessionExpiresAt, r.sessionExpiresAt.seconds, r.sessionExpiresAt.nanos);
    }
}

static void rn_on_close(void *ctx, int st, const char *gm, uint32_t err)
{
    (void)ctx;
    (void)err;
    C.rn_s = NULL;
    char m[96];
    if (C.rn == RN_PROVIDER) {
        if (st == 0 && C.rn_ok && nbl_sso_renew_start(&C.sso) == 0) {
            C.rn = RN_CODE;
            return;
        }
        snprintf(m, sizeof(m), "no identity provider from management (grpc %d %.50s)", st, gm ? gm : "");
        renew_fail(m, true);
        return;
    }
    if (C.rn != RN_EXTEND) {
        return;
    }
    if (st == 0 && C.rn_ok) {
        jwt_wipe(&C.rn_jwt);
        C.rn = RN_NONE;
        char at[32] = "?";
        if (C.sess_exp) {
            at_fmt(C.sess_exp, at, sizeof(at));
        }
        ESP_LOGI(TAG, "SSO login renewed, it now expires %s", at);
        renew_status();
        nbl_event_post(NBL_EVT_SSO_RENEWED, "The login was renewed.", "expires=%s", at);
        return;
    }
    if (st < 0 || st == 4) {
        return; /* transport or timeout: sent again when the session is up (the token is kept) */
    }
    jwt_wipe(&C.rn_jwt); /* management has seen it: a rejected token stays rejected */
    bool again = st != GRPC_UNIMPLEMENTED && st != GRPC_FAILED_PRECONDITION;
    if (st == GRPC_UNIMPLEMENTED) {
        snprintf(m, sizeof(m), "management does not support it (NetBird 0.85.0 or newer needed)");
    } else {
        snprintf(m, sizeof(m), "ExtendAuthSession refused (grpc %d): %.55s", st, gm ? gm : "");
    }
    renew_fail(m, again);
}

static bool rn_call(const char *path, const uint8_t *plain, size_t plen, int timeout_ms)
{
    if (nbl_h2_free_streams(C.mgmt) < 1) {
        return false;
    }
    size_t el;
    uint8_t *env = mgmt_envelope(plain, plen, &el);
    if (!env) {
        return false;
    }
    nbl_stream_cb_t cb = {.on_msg = rn_on_msg, .on_close = rn_on_close};
    C.rn_ok = false;
    C.rn_s = nbl_h2_call(C.mgmt, path, NULL, NULL, &cb, NULL);
    bool ok = C.rn_s && nbl_h2_send(C.rn_s, env, el, true) == 0;
    if (C.rn_s) {
        nbl_h2_set_deadline(C.rn_s, timeout_ms); /* on_close follows in any case */
    }
    free(env);
    return ok || C.rn_s;
}

static void renew_begin(void)
{
    static const uint8_t none = 0; /* empty DeviceAuthorizationFlowRequest */
    C.rn = RN_PROVIDER;
    if (!rn_call(PATH_MGMT "GetDeviceAuthorizationFlow", &none, 0, 15000)) {
        C.rn = RN_NONE;
        C.rn_next_us = esp_timer_get_time() + 60LL * 1000000; /* no stream free now */
        return;
    }
    C.rn_want = false;
    ESP_LOGI(TAG, "Renewing the SSO login: asking for a new code");
    renew_status();
}

static void renew_extend(void)
{
    management_ExtendAuthSessionRequest req = management_ExtendAuthSessionRequest_init_zero;
    req.jwtToken.funcs.encode = cb_enc_str;
    req.jwtToken.arg = C.rn_jwt;
    req.has_meta = true;
    fill_meta(&req.meta);
    size_t cap = META_BUF + strlen(C.rn_jwt) + 8;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        return;
    }
    pb_ostream_t os = pb_ostream_from_buffer(buf, cap);
    if (pb_encode(&os, management_ExtendAuthSessionRequest_fields, &req)) {
        rn_call(PATH_MGMT "ExtendAuthSession", buf, os.bytes_written, 20000);
    }
    memset(buf, 0, cap);
    free(buf);
}

/* Stops a renewal (its code is withdrawn) and waits for its task. A confirmed token is kept. */
static void renew_cancel(void)
{
    for (int t = 0; nbl_sso_renew_stop() && t < 90; t++) {
        vTaskDelay(pdMS_TO_TICKS(1000)); /* an HTTPS request in progress ends within its timeout */
    }
    if (C.rn != RN_NONE && C.rn != RN_EXTEND) {
        C.rn = RN_NONE;
    }
    C.rn_want = false;
    C.st.sso_url[0] = C.st.sso_code[0] = 0;
    renew_status();
}

static void sess_service(int64_t now)
{
    if (C.rn_request) {
        C.rn_request = false;
        if (C.rn == RN_NONE && C.sess_exp) {
            ESP_LOGI(TAG, "SSO login renewal requested");
            C.rn_want = true;
            C.rn_next_us = 0;
        }
    }
    if (C.sess_exp) {
        int64_t t = (int64_t)time(NULL);
        unsigned step = nbl_sso_step(t, C.sess_exp, C.sess_warn_s, C.sess_final_s, &C.sess_done);
        char at[32], left[24], um[96];
        at_fmt(C.sess_exp, at, sizeof(at));
        left_fmt(C.sess_exp - t, left, sizeof(left));
        if (step == NBL_SSO_STEP_WARN || step == NBL_SSO_STEP_FINAL) {
            bool fin = step == NBL_SSO_STEP_FINAL;
            ESP_LOGW(TAG, "SSO login expires in %s (%s)%s", left, at, fin ? ": renewing it" : "");
            snprintf(um, sizeof(um), "The login expires in %s%s.", left,
                     fin ? ": confirm the new code to keep it" : "");
            nbl_event_post(NBL_EVT_SSO_EXPIRING, um, "expires=%s minutes=%lld final=%d", at,
                           (long long)((C.sess_exp - t + 59) / 60), fin);
            if (fin && C.rn == RN_NONE) {
                C.rn_want = true;
                C.rn_next_us = 0;
            }
        } else if (step == NBL_SSO_STEP_PAST) {
            ESP_LOGW(TAG, "SSO login expired (%s): management ends the session", at);
            C.rn_want = false;
        }
    }
    if (C.rn == RN_NONE && C.rn_want && C.synced && now >= C.rn_next_us && C.sess_exp > (int64_t)time(NULL)) {
        renew_begin();
    }
    if (C.rn == RN_CODE) {
        char url[sizeof(C.st.sso_url)], code[sizeof(C.st.sso_code)], err[96] = "";
        char *jwt = NULL;
        nbl_sso_renew_state_t r = nbl_sso_renew_poll(url, sizeof(url), code, sizeof(code), &jwt, err, sizeof(err));
        if (r == NBL_RENEW_CODE) {
            sso_show(url, code);
        } else if (r == NBL_RENEW_DONE && jwt) {
            ESP_LOGI(TAG, "New SSO login confirmed, extending the session");
            jwt_wipe(&C.rn_jwt);
            C.rn_jwt = jwt;
            C.rn = RN_EXTEND;
        } else if (r == NBL_RENEW_DONE || r == NBL_RENEW_IDLE) {
            renew_fail(err[0] ? err : "the device login ended without a token", true);
        }
    }
    if (C.rn == RN_EXTEND && !C.rn_s && C.synced && C.rn_jwt) {
        renew_extend();
    }
}
#endif

/* Login answers of NetBird v0.80.0 .. v0.85.0 (management/internals/shared/grpc/server.go Login,
 * mapError; management/server/peer.go LoginPeer/AddPeer; shared/management/status/error.go):
 *   PERMISSION_DENIED (7)    peer key unknown and no setup key or token sent ("peer is not
 *                            registered", "no peer auth method provided"); SSO peers also: "peer
 *                            login has expired", "user is blocked", "user is pending approval",
 *                            token of another user ("peer is already registered by a different
 *                            User or a Setup Key")
 *   NOT_FOUND (5)            setup key unknown, revoked, expired or used up ("setup key is invalid")
 *   FAILED_PRECONDITION (9)  registration race ("peer has been already registered", key used up
 *                            meanwhile): a retry gets the final answer
 *   INVALID_ARGUMENT (3)     the server could not decrypt the request (e.g. its key changed
 *                            between GetServerKey and Login) or our key is malformed
 *   INTERNAL (13), UNKNOWN (2, e.g. the same key logged in elsewhere), transport errors: transient
 * Only PERMISSION_DENIED after a login without setup key means "not registered": then the flag is
 * cleared and, like the official client, the setup key is sent right away. Without a setup key, and
 * for an expired SSO login (a setup key cannot renew it), CONFIG_NBL_SSO starts the device login.
 * Returns 0, -1 (state NBL_FATAL for rejections that a retry cannot fix soon) or, with
 * CONFIG_NBL_SSO, -2: SSO needed, C.sso holds the provider. */
static int mgmt_login(void)
{
    bool with_key = !C.registered && C.setup_key[0];
#if CONFIG_NBL_SSO
    bool with_jwt = C.sso_jwt != NULL;
    if (with_jwt) {
        with_key = false; /* the token alone, as `netbird up` after an SSO login */
    }
#else
    const bool with_jwt = false;
#endif
    for (int attempt = 0; attempt < 2; attempt++) {
        management_LoginRequest req = management_LoginRequest_init_zero;
        if (with_key) {
            strlcpy(req.setupKey, C.setup_key, sizeof(req.setupKey));
        }
        size_t cap = META_BUF;
#if CONFIG_NBL_SSO
        if (with_jwt) {
            req.jwtToken.funcs.encode = cb_enc_str;
            req.jwtToken.arg = C.sso_jwt;
            cap += strlen(C.sso_jwt) + 8;
        }
#endif
        req.has_meta = true;
        fill_meta(&req.meta);
        uint8_t *buf = malloc(cap);
        if (!buf) {
            return -1;
        }
        pb_ostream_t os = pb_ostream_from_buffer(buf, cap);
        if (!pb_encode(&os, management_LoginRequest_fields, &req)) {
            free(buf);
            return -1;
        }
        size_t el;
        uint8_t *env = mgmt_envelope(buf, os.bytes_written, &el);
        free(buf);
        if (!env) {
            return -1;
        }
        uint8_t *resp = NULL;
        size_t rl = 0;
        int st = -1;
        char gm[96] = "";
        int rc = nbl_h2_unary(C.mgmt, PATH_MGMT "Login", env, el, &resp, &rl, &st, gm, sizeof(gm), 20000);
        free(env);
        if (rc == 0) {
            size_t pl;
            const uint8_t *plain = mgmt_open(resp, rl, &pl);
            if (!plain) {
                free(resp);
                set_err("%s", "cannot decrypt login response");
                return -1;
            }
#if CONFIG_NBL_SSO
            management_LoginResponse lr = management_LoginResponse_init_zero; /* the deadline only */
            pb_istream_t is = pb_istream_from_buffer(plain, pl);
            if (pb_decode(&is, management_LoginResponse_fields, &lr)) {
                sess_apply(lr.has_sessionExpiresAt, lr.sessionExpiresAt.seconds, lr.sessionExpiresAt.nanos);
            }
#endif
            free(resp);
#if CONFIG_NBL_SSO
            if (with_jwt) {
                sso_jwt_drop();
                ESP_LOGI(TAG, "SSO login accepted");
            }
#endif
            if (!C.registered) {
                reg_flag_set(true);
                ESP_LOGI(TAG, "Peer registered%s", with_jwt ? "" : ", the setup key is no longer sent");
            }
            return 0;
        }
        free(resp);
        if (rc != -3) {
            set_err("Login failed (%s)", gm[0] ? gm : "timeout/transport");
            return -1; /* a token is kept for the retry */
        }
#if CONFIG_NBL_SSO
        if (with_jwt) {
            sso_jwt_drop(); /* management has seen it: a rejected token stays rejected */
            if (st == GRPC_PERMISSION_DENIED || st == GRPC_NOT_FOUND) {
                login_fatal("SSO login rejected: %.70s", gm);
                return -1;
            }
            snprintf(C.st.last_error, sizeof(C.st.last_error), "SSO login failed (grpc %d): %.55s", st, gm);
            ESP_LOGW(TAG, "%s", C.st.last_error);
            st_publish();
            return -1;
        }
        if (st == GRPC_PERMISSION_DENIED && strstr(gm, SSO_LOGIN_EXPIRED)) {
            ESP_LOGW(TAG, "Management: %s", gm);
            return mgmt_device_flow() == 0 ? -2 : -1;
        }
#endif
        if (st == GRPC_PERMISSION_DENIED && !with_key) {
            if (C.registered) {
                ESP_LOGW(TAG, "Management does not know this peer (%s)", gm);
            }
            reg_flag_set(false);
            if (C.setup_key[0]) {
                with_key = true;
                continue;
            }
#if CONFIG_NBL_SSO
            ESP_LOGI(TAG, "Peer not registered and no setup key: SSO login");
            return mgmt_device_flow() == 0 ? -2 : -1;
#else
            login_fatal("Peer not registered and no setup key: %.60s", gm);
            return -1;
#endif
        }
        if (st == GRPC_NOT_FOUND && with_key) {
            login_fatal("Setup key rejected: %.70s", gm);
            return -1;
        }
        if (st == GRPC_PERMISSION_DENIED || st == GRPC_NOT_FOUND) {
            login_fatal("Login rejected: %.75s", gm);
            return -1;
        }
        snprintf(C.st.last_error, sizeof(C.st.last_error), "Login failed (grpc %d): %.60s", st, gm);
        ESP_LOGW(TAG, "%s", C.st.last_error);
        st_publish();
        return -1;
    }
    return -1;
}

/* ============================== Signal ============================== */


static void sig_send_on_close(void *ctx, int st, const char *gm, uint32_t err)
{
    (void)ctx;
    if (st != 0) {
        ESP_LOGW(TAG, "Signal send failed (grpc %d, h2 %u): %s", st, (unsigned)err, gm);
    }
}

typedef struct {
    const uint8_t *p;
    size_t n;
} pb_bytes_t;

static bool cb_enc_bytes(pb_ostream_t *s, const pb_field_t *f, void *const *arg)
{
    const pb_bytes_t *b = *arg;
    return pb_encode_tag_for_field(s, f) && pb_encode_string(s, b->p, b->n);
}

static const char *body_name(signalexchange_Body_Type t)
{
    switch (t) {
    case signalexchange_Body_Type_OFFER:
        return "OFFER";
    case signalexchange_Body_Type_ANSWER:
        return "ANSWER";
    case signalexchange_Body_Type_CANDIDATE:
        return "CANDIDATE";
    case signalexchange_Body_Type_GO_IDLE:
        return "GO_IDLE";
    default:
        return "?";
    }
}

/* New ICE credentials and session ID for a peer: the next offer or answer restarts its agent. */
static void ice_new_creds(peer_t *p)
{
    static const char alpha[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    uint8_t r[ICE_UFRAG_LEN + ICE_PWD_LEN];
    esp_fill_random(r, sizeof(r));
    for (int i = 0; i < ICE_UFRAG_LEN; i++) {
        p->ice_ufrag[i] = alpha[r[i] % 52];
    }
    p->ice_ufrag[ICE_UFRAG_LEN] = 0;
    for (int i = 0; i < ICE_PWD_LEN; i++) {
        p->ice_pwd[i] = alpha[r[ICE_UFRAG_LEN + i] % 52];
    }
    p->ice_pwd[ICE_PWD_LEN] = 0;
    esp_fill_random(p->ice_sid, sizeof(p->ice_sid));
}

/* 0 if handed to HTTP/2; -1 otherwise (no signal stream slot free: the caller retries later) */
static int sig_send_pb(peer_t *p, const signalexchange_Body *b)
{
    if (C.sig_state != SIG_UP || !C.sig) {
        return -1;
    }
    uint8_t pb[400];
    pb_ostream_t os = pb_ostream_from_buffer(pb, sizeof(pb));
    if (!pb_encode(&os, signalexchange_Body_fields, b)) {
        return -1;
    }
    uint8_t sealed[sizeof(pb) + 40];
    int sl = nbl_box_seal(sealed, p->shared, pb, os.bytes_written);
    if (sl < 0) {
        return -1;
    }
    uint8_t env[sizeof(sealed) + 2 * (NBL_KEY_B64 + 2) + 3];
    size_t o = nbl_put_bytes(env, 0, 2, C.pub_b64, strlen(C.pub_b64));
    o = nbl_put_bytes(env, o, 3, p->key, strlen(p->key));
    o = nbl_put_bytes(env, o, 4, sealed, (size_t)sl);
    nbl_stream_cb_t cb = {.on_close = sig_send_on_close};
    nbl_stream_t *st = nbl_h2_call(C.sig, PATH_SIGNAL_SEND, NULL, NULL, &cb, NULL);
    int rc = -1;
    if (st) {
        nbl_h2_set_deadline(st, 10000); /* a lost answer must not hold a stream slot */
        rc = nbl_h2_send(st, env, o, true);
    }
    if (b->type == signalexchange_Body_Type_CANDIDATE || rc < 0) {
        ESP_LOGD(TAG, "Signal -> %.8s: %s (%u B, rc %d)", p->key, body_name(b->type), (unsigned)o, rc);
    } else {
        ESP_LOGI(TAG, "Signal -> %.8s: %s (%u B)", p->key, body_name(b->type), (unsigned)o);
    }
    return rc < 0 ? -1 : 0;
}

/* OFFER/ANSWER: our relay instance, and our ICE credentials and session if direct connections
 * are on (without them upstream peers skip ICE). Not sent: Rosenpass config (not supported),
 * relay IP. */
static int sig_send_body(peer_t *p, signalexchange_Body_Type type)
{
    if (C.sig_state != SIG_UP || !C.sig) {
        return -1;
    }
    char inst[RELAY_ADDR_CAP + 1];
    nbl_relay_get_instance(inst, sizeof(inst));
    if (strlen(inst) >= RELAY_ADDR_CAP) {
        ESP_LOGE(TAG, "Relay instance URL too long, not announced"); /* never sent truncated */
        return -1;
    }
    bool ice = nbl_wg_direct_enabled() && p->ice_ufrag[0];
    char cred[ICE_UFRAG_LEN + ICE_PWD_LEN + 2] = ":";
    pb_bytes_t sid = {p->ice_sid, sizeof(p->ice_sid)};
    signalexchange_Body b = signalexchange_Body_init_zero;
    b.type = type;
    if (ice) {
        snprintf(cred, sizeof(cred), "%s:%s", p->ice_ufrag, p->ice_pwd);
        b.sessionId.funcs.encode = cb_enc_bytes;
        b.sessionId.arg = &sid;
    }
    b.payload.funcs.encode = cb_enc_str;
    b.payload.arg = cred; /* empty credentials ":" make upstream peers skip ICE */
    b.wgListenPort = ice ? WG_PORT : 51820;
    b.netBirdVersion.funcs.encode = cb_enc_str;
    b.netBirdVersion.arg = NBL_VERSION;
    if (inst[0]) {
        b.relayServerAddress.funcs.encode = cb_enc_str;
        b.relayServerAddress.arg = inst;
    }
    if (sig_send_pb(p, &b) < 0) {
        return -1;
    }
    if (ice && p->ice_remote && !p->direct) {
        /* the peer recreates its agent from this message: candidates follow */
        p->cand_sends = 2;
        p->cand_next_us = esp_timer_get_time() + CAND_FIRST_US;
    }
    return 0;
}

static int sig_send_cand(peer_t *p, const char *cand)
{
    signalexchange_Body b = signalexchange_Body_init_zero;
    b.type = signalexchange_Body_Type_CANDIDATE;
    b.payload.funcs.encode = cb_enc_str;
    b.payload.arg = (void *)cand;
    return sig_send_pb(p, &b);
}

/* OFFER/ANSWER payload "ufrag:pwd": the peer runs an ICE agent for us with these credentials. */
static void ice_on_offer(peer_t *p, const char *payload)
{
    if (!nbl_wg_direct_enabled() || p->wg_slot < 0) {
        return;
    }
    const char *colon = strchr(payload, ':');
    if (!colon || colon == payload || !colon[1] || colon - payload > NBL_ICE_UFRAG_MAX) {
        p->ice_remote = false; /* no ICE on the other side: relay only */
        return;
    }
    char ufrag[NBL_ICE_UFRAG_MAX + 1];
    memcpy(ufrag, payload, (size_t)(colon - payload));
    ufrag[colon - payload] = 0;
    if (!p->ice_ufrag[0]) {
        ice_new_creds(p);
    }
    /* NetBird: the peer with the larger public key controls (client/internal/peer/conn.go) */
    bool controlling = strcmp(C.pub_b64, p->key) > 0;
    if (nbl_wg_ice_start((int)(p - C.peers), p->wg_slot, controlling, p->ice_ufrag, p->ice_pwd, ufrag, colon + 1) != 0) {
        ESP_LOGW(TAG, "Peer %.8s sent unusable ICE credentials", p->key);
        p->ice_remote = false;
        return;
    }
    p->ice_remote = true;
    if (!p->direct) {
        p->cand_sends = 2;
        p->cand_next_us = esp_timer_get_time() + CAND_FIRST_US;
    }
}

static void sig_on_msg(void *ctx, const uint8_t *msg, size_t len)
{
    (void)ctx;
    const uint8_t *k, *body;
    size_t kl, bl;
    if (nbl_get_bytes(msg, len, 2, &k, &kl) < 0 || nbl_get_bytes(msg, len, 4, &body, &bl) < 0 || kl > NBL_KEY_B64) {
        return;
    }
    char key[NBL_KEY_B64 + 1];
    memcpy(key, k, kl);
    key[kl] = 0;
    peer_t *p = peer_by_key(key);
    const nbl_nm_peer_t *waiting = NULL;
    uint8_t shared[32];
    if (p) {
        memcpy(shared, p->shared, 32);
    } else {
        /* a peer of the network map without a slot: an offer gets it one */
        uint8_t pub[32];
        waiting = map_by_key(key);
        if (!waiting || nbl_b64_dec(key, pub, sizeof(pub)) != 32 || nbl_box_precompute(shared, pub, C.priv) < 0) {
            ESP_LOGD(TAG, "Ignoring signal from unknown peer %.8s", key);
            return;
        }
    }
    /* Decrypted in place: msg is the gRPC layer's own reassembly buffer, allocated for this one
     * message and freed right after the callback (nbl_grpc_rx_feed). */
    uint8_t *box = (uint8_t *)msg + (body - msg);
    int n = nbl_box_open_inplace(box, bl, shared);
    char ver[32], relay[RELAY_ADDR_CAP], pl[200];
    nbl_pb_str_t va = {ver, sizeof(ver), false, false}, ra = {relay, sizeof(relay), false, false};
    nbl_pb_str_t pa = {pl, sizeof(pl), false, false};
    ver[0] = relay[0] = pl[0] = 0;
    signalexchange_Body b = signalexchange_Body_init_zero;
    b.payload.funcs.decode = nbl_pb_decode_str;
    b.payload.arg = &pa;
    b.netBirdVersion.funcs.decode = nbl_pb_decode_str;
    b.netBirdVersion.arg = &va;
    b.relayServerAddress.funcs.decode = nbl_pb_decode_str;
    b.relayServerAddress.arg = &ra;
    bool ok = false;
    if (n >= 0) {
        pb_istream_t is = pb_istream_from_buffer(box + 40, (size_t)n);
        ok = pb_decode(&is, signalexchange_Body_fields, &b);
    }
    if (!ok) {
        ESP_LOGW(TAG, "Unreadable signal message from %.8s", key);
        return;
    }
    if (!p) {
        /* only an OFFER that can be answered (a relay address) takes another peer's slot */
        if (b.type != signalexchange_Body_Type_OFFER || ra.bad || !relay[0] ||
            !(p = peer_swap_in(waiting, "it offers"))) {
            ESP_LOGD(TAG, "Signal from waiting peer %.8s ignored (type %d)", key, (int)b.type);
            return;
        }
    }
    switch (b.type) {
    case signalexchange_Body_Type_OFFER:
    case signalexchange_Body_Type_ANSWER:
        ESP_LOGI(TAG, "%s from %.8s (version %s, relay %s%s)", b.type == signalexchange_Body_Type_OFFER ? "OFFER" : "ANSWER",
                 key, va.bad ? "?" : ver, relay[0] ? relay : "-", pl[0] && pl[0] != ':' ? ", ICE" : "");
        ice_on_offer(p, pa.bad ? "" : pl);
        if (ra.bad) {
            ESP_LOGW(TAG, "Peer %.8s announced a relay URL longer than %d characters, no path to it", key,
                     RELAY_ADDR_CAP - 1);
            break;
        }
        if (!relay[0]) {
            ESP_LOGW(TAG, "Peer %.8s announced no relay server, no path to it", key);
            break;
        }
        memcpy(p->remote_relay, relay, sizeof(p->remote_relay));
        p->remote_known = true;
        p->heard_us = esp_timer_get_time();
        if (p->idle) {
            ESP_LOGI(TAG, "Peer %.8s is active again", key);
            peer_wake(p);
            lazy_wake_group(p);
        }
        /* The exchange is under way: an offer of ours now would make the peer renegotiate while
         * it sets up the relay path (after GO_IDLE that cost seconds). Offer again only if the
         * session does not come up within OFFER_EVERY_US. */
        p->last_offer_us = esp_timer_get_time();
        p->offers = 1;
        if (b.type == signalexchange_Body_Type_OFFER) {
            p->need_answer = true; /* sent from the session loop, with our relay address */
        }
        break;
    case signalexchange_Body_Type_GO_IDLE:
        peer_go_idle(p);
        break;
    case signalexchange_Body_Type_CANDIDATE: {
        nbl_cand_t c;
        int rc = pa.bad ? -1 : nbl_cand_parse(pl, strlen(pl), &c);
        if (rc == 0 && p->ice_remote) {
            char ipbuf[16];
            inet_ntop(AF_INET, &c.ip, ipbuf, sizeof(ipbuf));
            ESP_LOGI(TAG, "Candidate from %.8s: %s:%u (%s)", key, ipbuf, c.port,
                     c.type == NBL_CAND_HOST ? "host" : c.type == NBL_CAND_SRFLX ? "srflx" : c.type == NBL_CAND_PRFLX ? "prflx" : "relay");
            nbl_wg_ice_cand((int)(p - C.peers), &c);
            /* as the official client does (worker_ice.go, extraSrflxCandidate): a server-reflexive
             * candidate from a current peer (one with a candidate ID) whose port differs from its
             * base port is also tried on the base port, for a port forwarding to the WireGuard port */
            if (c.type == NBL_CAND_SRFLX && c.cid[0] && c.rel_port && c.rel_port != c.port) {
                c.port = c.rel_port;
                c.priority = NBL_ICE_PRIO_SRFLX;
                c.cid[0] = 0; /* a new candidate: the agent names it */
                nbl_wg_ice_cand((int)(p - C.peers), &c);
            }
        } else {
            ESP_LOGD(TAG, "Candidate from %.8s ignored (%d)", key, rc);
        }
        break;
    }
    default:
        break;
    }
}

static void sig_on_header(void *ctx, const char *n, const char *v)
{
    (void)ctx;
    (void)v;
    if (!strcasecmp(n, "x-wiretrustee-peer-registered")) {
        C.sig_registered = true;
    }
}

static void sig_on_close(void *ctx, int st, const char *gm, uint32_t err)
{
    (void)ctx;
    ESP_LOGW(TAG, "Signal stream closed (grpc %d, h2 %u): %s", st, (unsigned)err, gm);
    C.sig_closed = true;
}

/* Releases stream and dedicated connection (no callbacks follow). */
static void sig_drop(void)
{
    if (C.sig && C.sig != C.mgmt) {
        nbl_h2_free(C.sig);
    }
    C.sig = NULL;
    C.sig_registered = false;
    C.sig_closed = false;
    if (C.st.signal_up) {
        C.st.signal_up = false;
        st_publish();
        nbl_event_post(NBL_EVT_SIGNAL_DOWN, NULL, "server=%s", C.sig_host);
    }
}

/* Transport loss, failed connect, stream end or missing registration: retry with backoff. */
static void sig_fail(const char *why)
{
    int64_t now = esp_timer_get_time();
    if (C.sig_state == SIG_UP && now - C.sig_up_us > SIG_STABLE_US) {
        C.sig_backoff_s = SIG_RETRY_MIN_S;
    }
    sig_drop();
    uint32_t ms = jitter_ms(C.sig_backoff_s);
    C.sig_backoff_s = backoff_next(C.sig_backoff_s, SIG_RETRY_MAX_S);
    C.sig_next_us = now + (int64_t)ms * 1000;
    C.sig_state = SIG_WAIT;
    ESP_LOGW(TAG, "Signal: %s, retrying in %u ms", why, (unsigned)ms);
}

static void sig_open_stream(int64_t now)
{
    nbl_stream_cb_t cb = {.on_header = sig_on_header, .on_msg = sig_on_msg, .on_close = sig_on_close};
    C.sig_registered = false;
    C.sig_closed = false;
    if (!nbl_h2_call(C.sig, PATH_SIGNAL, "x-wiretrustee-peer-id", C.pub_b64, &cb, NULL)) {
        sig_fail("cannot open ConnectStream");
        return;
    }
    C.sig_state = SIG_REGISTERING;
    C.sig_deadline_us = now + SIG_REGISTER_US;
}

struct sig_open_req {
    char host[HOST_CAP];
    int port;
};

/* The TLS handshake takes seconds. The management server pings after 5 s without traffic and
 * closes the connection if the ACK takes longer than 2 s (grpc-go keepalive), so a dedicated
 * signal connection is opened in this short-lived task and handed over through C.sig_q; the
 * control task alone uses it afterwards. */
static void sig_open_task(void *arg)
{
    struct sig_open_req *r = arg;
    nbl_h2_t *h = nbl_h2_open(r->host, r->port, 15000);
    free(r);
    xQueueSend(C.sig_q, &h, portMAX_DELAY);
    vTaskDelete(NULL);
}

static void sig_start(int64_t now)
{
    if (C.sig_inflight) {
        return; /* a previous open still runs: wait for its result */
    }
    if (!strcmp(C.sig_host, C.mgmt_host) && C.sig_port == C.mgmt_port) {
        C.sig = C.mgmt; /* same server: share the management connection */
        sig_open_stream(now);
        return;
    }
    struct sig_open_req *r = malloc(sizeof(*r));
    if (!r) {
        sig_fail("out of memory");
        return;
    }
    strlcpy(r->host, C.sig_host, sizeof(r->host));
    r->port = C.sig_port;
    strlcpy(C.sig_open_host, C.sig_host, sizeof(C.sig_open_host));
    C.sig_open_port = C.sig_port;
    if (xTaskCreate(sig_open_task, "nbl_sigopen", SIG_OPEN_STACK, r, 5, NULL) != pdPASS) {
        free(r);
        sig_fail("cannot start the connect task");
        return;
    }
    C.sig_inflight = true;
    C.sig_state = SIG_OPENING;
}

/* Runs once per session loop iteration. Returns false if the session has to end. */
static bool sig_service(void)
{
    int64_t now = esp_timer_get_time();
    nbl_h2_t *h;
    if (C.sig_inflight && xQueueReceive(C.sig_q, &h, 0) == pdTRUE) {
        C.sig_inflight = false;
        if (C.sig_state != SIG_OPENING || strcmp(C.sig_open_host, C.sig_host) != 0 || C.sig_open_port != C.sig_port) {
            nbl_h2_free(h); /* no longer wanted */
        } else if (!h) {
            set_err("Signal connection to %s failed", C.sig_open_host);
            sig_fail("connection failed");
        } else {
            C.sig = h;
            sig_open_stream(now);
        }
    }
    switch (C.sig_state) {
    case SIG_IDLE:
        if (C.sig_host[0]) {
            C.sig_state = SIG_WAIT;
            C.sig_next_us = now;
        }
        break;
    case SIG_WAIT:
        if (now >= C.sig_next_us) {
            sig_start(now);
        }
        break;
    case SIG_OPENING:
        break;
    case SIG_REGISTERING:
    case SIG_UP:
        if (C.sig != C.mgmt && nbl_h2_run(C.sig, 0) < 0) {
            sig_fail("connection lost");
            break;
        }
        if (C.sig_closed) {
            sig_fail("stream ended");
            break;
        }
        if (C.sig_state == SIG_REGISTERING) {
            if (C.sig_registered) {
                C.sig_state = SIG_UP;
                C.sig_up_us = now;
                C.st.signal_up = true;
                st_publish();
                ESP_LOGI(TAG, "Signal stream registered");
                nbl_event_post(NBL_EVT_SIGNAL_UP, NULL, "server=%s", C.sig_host);
                for (int i = 0; i < MAX_PEERS; i++) {
                    if (C.peers[i].used && !C.peers[i].up) {
                        C.peers[i].offers = 0; /* offer again right away */
                    }
                }
            } else if (now > C.sig_deadline_us) {
                if (C.sig == C.mgmt) {
                    /* a stream on the shared connection cannot be cancelled */
                    set_err("%s", "Signal registration timed out");
                    return false;
                }
                sig_fail("no registration from the signal server");
            }
        }
        break;
    }
    return true;
}

/* Signal server from the management config. */
static void sig_want(const char *uri, int32_t proto)
{
    char host[HOST_CAP];
    int port;
    if (proto != 0 && proto != 3 /* HTTPS */) {
        set_err("Unsupported signal protocol for %s (HTTPS only)", uri);
        return;
    }
    if (parse_url(uri, host, sizeof(host), &port) < 0) {
        set_err("Cannot parse signal URI %s", uri);
        return;
    }
    if (!strcmp(host, C.sig_host) && port == C.sig_port) {
        return;
    }
    ESP_LOGI(TAG, "Signal server %s:%d", host, port);
    bool shared = C.sig && C.sig == C.mgmt;
    strlcpy(C.sig_host, host, sizeof(C.sig_host));
    C.sig_port = port;
    if (shared) {
        C.restart = true; /* the stream on the management connection cannot be cancelled */
        return;
    }
    sig_drop();
    C.sig_state = SIG_WAIT;
    C.sig_next_us = esp_timer_get_time();
    C.sig_backoff_s = SIG_RETRY_MIN_S;
}

/* Answers to offers, once our relay is up (the answer carries our relay address). */
static void sig_flush_answers(void)
{
    if (C.sig_state != SIG_UP || !nbl_relay_up()) {
        return;
    }
    for (int i = 0; i < MAX_PEERS; i++) {
        peer_t *p = &C.peers[i];
        if (p->used && p->need_answer) {
            /* without a free stream slot: again on the next loop (100 ms) */
            p->need_answer = sig_send_body(p, signalexchange_Body_Type_ANSWER) < 0;
        }
    }
}

/* ============================== Peers / network map ============================== */

static int wg_tx(int tag, const uint8_t *pkt, size_t len)
{
    int i = tag - 1;
    if (i < 0 || i >= MAX_PEERS || !C.peers[i].used) {
        return -1;
    }
    return nbl_relay_send(C.peers[i].rconn, C.peers[i].relay_id, pkt, len);
}

static void relay_rx(const uint8_t src_id[NBL_RELAY_ID_LEN], const uint8_t *wg, size_t len)
{
    for (int i = 0; i < MAX_PEERS; i++) {
        if (C.peers[i].used && !memcmp(C.peers[i].relay_id, src_id, NBL_RELAY_ID_LEN)) {
            nbl_wg_rx(i + 1, wg, len);
            return;
        }
    }
}

static void peer_remove(peer_t *p)
{
    ESP_LOGI(TAG, "Peer %.8s removed", p->key);
    nbl_wg_ice_stop((int)(p - C.peers)); /* before the WireGuard slot goes */
    if (nbl_wg_remove_peer(p->wg_slot) != ESP_OK) {
        ESP_LOGW(TAG, "WireGuard slot of peer %.8s not freed", p->key); /* inert: its tag is unused now */
    }
    memset(p, 0, sizeof(*p));
}

/* Lazy connections, as the official client decides (conn_mgr.go PeerLazyDefault): the local
 * option wins, then the peer's own state from management, then the account setting; a peer older
 * than 0.45.0 always gets a permanent connection. */
static bool lazy_policy(const nbl_nm_peer_t *np)
{
#if CONFIG_NBL_LAZY_OFF
    (void)np;
    return false;
#else
    if (!np->lazy_ok) {
        return false;
    }
#if CONFIG_NBL_LAZY_ON
    return true;
#else
    return np->lazy_state == 1 || (np->lazy_state == 0 && C.lazy_account);
#endif
#endif
}

#ifndef CONFIG_NBL_LAZY_INACTIVITY_MIN
#define CONFIG_NBL_LAZY_INACTIVITY_MIN 15 /* CONFIG_NBL_LAZY_OFF: no peer is lazy */
#endif
#define LAZY_CHECK_US (60 * 1000000LL) /* as the official inactivity manager */
#define LAZY_INACTIVE_MS ((int32_t)CONFIG_NBL_LAZY_INACTIVITY_MIN * 60000)

/* Whether peers k and j route the same network or domains (an HA group of the official client) */
static bool same_route_group(int k, int j)
{
#if CROUTES
    for (int a = 0; a < C.n_cr; a++) {
        if (C.cr[a].peer != k) {
            continue;
        }
        for (int b = 0; b < C.n_cr; b++) {
            if (C.cr[b].peer == j && C.cr[b].group == C.cr[a].group) {
                return true;
            }
        }
    }
#else
    (void)k;
    (void)j;
#endif
    return false;
}

static void peer_wake(peer_t *p)
{
    p->idle = false;
    p->offers = 0;
    nbl_wg_peer_mark_active(p->wg_slot);
}

/* A lazy peer becomes active: the other routing peers of its routes too, so that the route can
 * fail over without waiting for a connection (manager.go activateHAGroupPeers). */
static void lazy_wake_group(peer_t *p)
{
    int k = (int)(p - C.peers);
    for (int j = 0; j < MAX_PEERS; j++) {
        peer_t *q = &C.peers[j];
        if (j != k && q->used && q->lazy && q->idle && same_route_group(k, j)) {
            ESP_LOGI(TAG, "Peer %.8s woken with %.8s (same route)", q->key, p->key);
            peer_wake(q);
        }
    }
}

/* Once a minute: lazy peers without data for the threshold are closed and told so (GO_IDLE),
 * unless another routing peer of the same route is still active. */
static void lazy_tick(int64_t now)
{
    if (now - C.lazy_check_us < LAZY_CHECK_US) {
        return;
    }
    C.lazy_check_us = now;
    static bool inactive[MAX_PEERS]; /* control task only; off its stack (MAX_PEERS up to 250) */
    memset(inactive, 0, sizeof(inactive));
    for (int i = 0; i < MAX_PEERS; i++) {
        peer_t *p = &C.peers[i];
        inactive[i] = p->used && p->lazy && !p->idle && nbl_wg_peer_inactive_ms(p->wg_slot) > LAZY_INACTIVE_MS;
    }
    for (int i = 0; i < MAX_PEERS; i++) {
        peer_t *p = &C.peers[i];
        if (!inactive[i]) {
            continue;
        }
        bool defer = false;
        for (int j = 0; j < MAX_PEERS && !defer; j++) {
            const peer_t *q = &C.peers[j];
            defer = j != i && q->used && q->lazy && !q->idle && !inactive[j] && same_route_group(i, j);
        }
        if (defer) {
            ESP_LOGD(TAG, "Peer %.8s inactive, kept for its route", p->key);
            continue;
        }
        ESP_LOGI(TAG, "Peer %.8s inactive for %d min, closing the connection (lazy)", p->key,
                 CONFIG_NBL_LAZY_INACTIVITY_MIN);
        signalexchange_Body b = signalexchange_Body_init_zero;
        b.type = signalexchange_Body_Type_GO_IDLE;
        if (sig_send_pb(p, &b) < 0) {
            ESP_LOGW(TAG, "GO_IDLE to %.8s not sent", p->key); /* closed here all the same */
        }
        peer_go_idle(p);
    }
}

/* Adds a peer of the network map to a free table slot. NULL: no free slot, or an error. */
static peer_t *peer_add(const nbl_nm_peer_t *np)
{
    int idx = -1;
    for (int i = 0; i < MAX_PEERS; i++) {
        if (!C.peers[i].used) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        return NULL;
    }
    uint8_t pub[32];
    if (nbl_b64_dec(np->key, pub, sizeof(pub)) != 32) {
        ESP_LOGW(TAG, "Peer %.8s has an invalid key, skipped", np->key);
        return NULL;
    }
    peer_t *p = &C.peers[idx];
    memset(p, 0, sizeof(*p));
    strlcpy(p->key, np->key, sizeof(p->key));
    memcpy(p->pub, pub, 32);
    p->ip4 = np->ip4;
    p->wg_slot = -1;
    ice_new_creds(p);
    nbl_relay_id(p->key, p->relay_id);
    if (nbl_box_precompute(p->shared, p->pub, C.priv) < 0) {
        memset(p, 0, sizeof(*p));
        return NULL;
    }
    p->used = true; /* set before wg_add: relay RX and WireGuard TX may use the entry right away */
    p->wg_slot = nbl_wg_add_peer(p->key, p->ip4, 32, idx + 1);
    if (p->wg_slot < 0) {
        ESP_LOGE(TAG, "Failed to add WireGuard peer %.8s", p->key);
        memset(p, 0, sizeof(*p));
        return NULL;
    }
    p->lazy = lazy_policy(np);
    p->idle = p->lazy; /* no offer until there is traffic, or the peer offers */
    char ipbuf[16];
    inet_ntop(AF_INET, &p->ip4, ipbuf, sizeof(ipbuf));
    ESP_LOGI(TAG, "Peer %.8s added (%s)%s", p->key, ipbuf, p->lazy ? ", lazy" : "");
    return p;
}

/* ---------------- More peers than table slots ---------------- */

static const nbl_nm_peer_t *map_by_key(const char *key)
{
    for (int i = 0; i < C.n_map; i++) {
        if (!strcmp(C.map[i].key, key)) {
            return &C.map[i];
        }
    }
    return NULL;
}

static const nbl_nm_peer_t *map_by_ip(uint32_t ip4)
{
    for (int i = 0; i < C.n_map; i++) {
        if (C.map[i].ip4 == ip4) {
            return &C.map[i];
        }
    }
    return NULL;
}

/* Table entry k is a routing peer of a route of the last network map */
static bool peer_routes(int k)
{
#if CROUTES
    for (int a = 0; a < C.n_cr; a++) {
        if (C.cr[a].peer == k) {
            return true;
        }
    }
#else
    (void)k;
#endif
    return false;
}

/* A waiting peer that asks for a connection (it offers, or this device sends to it) gets a
 * slot: a free one, or that of a peer without a session (nbl_slot_pick()). Routing peers of
 * routes and peers that got their slot this way less than SWAP_KEEP_US ago keep theirs. */
static peer_t *peer_swap_in(const nbl_nm_peer_t *np, const char *why)
{
    nbl_slot_t *s = calloc(MAX_PEERS, sizeof(*s));
    if (!s) {
        return NULL;
    }
    int64_t now = esp_timer_get_time();
    for (int i = 0; i < MAX_PEERS; i++) {
        const peer_t *p = &C.peers[i];
        if (!p->used) {
            continue;
        }
        int64_t data_ms = now / 1000 - nbl_wg_peer_inactive_ms(p->wg_slot);
        int64_t heard_ms = p->heard_us / 1000;
        s[i] = (nbl_slot_t){.used = true, .up = p->up, .keep = now < p->keep_until_us || peer_routes(i),
                            .idle = p->idle, .heard = p->remote_known,
                            .active_ms = data_ms > heard_ms ? data_ms : heard_ms};
    }
    int v = nbl_slot_pick(s, MAX_PEERS);
    free(s);
    if (v < 0) {
        if (now - C.swap_warn_us > 60LL * 1000000) {
            C.swap_warn_us = now;
            ESP_LOGW(TAG, "Peer %.8s waits (%s): every slot holds a connected or kept peer (CONFIG_NBL_MAX_PEERS)",
                     np->key, why);
        }
        return NULL;
    }
    if (C.peers[v].used) {
        ESP_LOGI(TAG, "Peer %.8s gives its slot to %.8s (%s)", C.peers[v].key, np->key, why);
        peer_remove(&C.peers[v]);
    }
    peer_t *p = peer_add(np);
    if (p) {
        p->keep_until_us = now + SWAP_KEEP_US;
    }
    return p;
}

/* Is key the routing peer of a route (or domain route) in the network map? */
static bool map_key_routes(const nbl_netmap_t *nm, const char *key)
{
#if CROUTES
    uint32_t omask = nbl_nm_mask4(C.my_prefix), onet = C.my_ip & omask;
    for (int i = 0; i < nm->n_croutes; i++) {
        const nbl_nm_croute_t *c = &nm->croutes[i]; /* only routes croutes_apply() uses: no exit node */
        if (!strcmp(c->peer, key) && nbl_cr_check(c->net, c->prefix, onet, omask) == NBL_CR_OK) {
            return true;
        }
    }
#endif
#if DROUTES
    for (int i = 0; nm->droute_via_peer && i < nm->n_droutes; i++) {
        if (!strcmp(nm->droutes[i].peer, key)) {
            return true;
        }
    }
#endif
    (void)nm;
    (void)key;
    return false;
}

/* Free slots go to waiting peers: routing peers of routes first (they may also take the slot
 * of a peer without a session), then permanent peers, then lazy ones, in the map's order. */
static void peers_fill(const nbl_netmap_t *nm)
{
    int n = C.n_map;
    uint8_t *prio = malloc((size_t)n + 1);
    int *ord = malloc(((size_t)n + 1) * sizeof(int));
    if (!prio || !ord) {
        free(prio);
        free(ord);
        return;
    }
    for (int i = 0; i < n; i++) {
        const nbl_nm_peer_t *np = &C.map[i];
        prio[i] = peer_by_key(np->key)       ? 255
                  : map_key_routes(nm, np->key) ? NBL_SLOT_PRIO_ROUTING
                  : lazy_policy(np)          ? NBL_SLOT_PRIO_LAZY
                                             : NBL_SLOT_PRIO_PERMANENT;
    }
    nbl_slot_order(prio, n, ord);
    bool full = false;
    for (int k = 0; k < n; k++) {
        int i = ord[k];
        if (prio[i] == 255) {
            continue;
        }
        if (prio[i] == NBL_SLOT_PRIO_ROUTING) {
            peer_swap_in(&C.map[i], "routing peer");
        } else if (full || !peer_add(&C.map[i])) {
            full = true;
        }
    }
    free(prio);
    free(ord);
}

/* The overlay address of a known peer changed: its WireGuard peer is re-added with the new
 * allowed IP in the same table slot, so tag, relay ID and the signaling state (remote relay,
 * pending answer) stay valid; tick() connects it again. */
static void peer_readd(peer_t *p, uint32_t ip4)
{
    char ipbuf[16];
    inet_ntop(AF_INET, &ip4, ipbuf, sizeof(ipbuf));
    ESP_LOGI(TAG, "Peer %.8s moved to %s", p->key, ipbuf);
    nbl_wg_remove_peer(p->wg_slot); /* if this fails, nbl_wg_add_peer() replaces the old entry */
    p->ip4 = ip4;
    p->up = false;
    p->wg_requested = false;
    p->wg_slot = nbl_wg_add_peer(p->key, ip4, 32, (int)(p - C.peers) + 1);
    if (p->wg_slot < 0) {
        ESP_LOGE(TAG, "Failed to re-add WireGuard peer %.8s", p->key);
        nbl_wg_ice_stop((int)(p - C.peers));
        memset(p, 0, sizeof(*p));
        return;
    }
    nbl_wg_ice_set_slot((int)(p - C.peers), p->wg_slot); /* a direct path carries over */
}

static void croutes_tick(int64_t now_us);

/* GO_IDLE: the remote peer closed its side of a lazy connection. Like the official client, drop
 * our session too: a live session would keep sending keepalives and wake the peer up. The peer
 * comes back with an offer of its own; traffic from us for it triggers an offer (tick()). */
static void peer_go_idle(peer_t *p)
{
    if (p->idle) {
        return;
    }
    ESP_LOGI(TAG, "Peer %.8s went idle", p->key);
    nbl_wg_ice_stop((int)(p - C.peers)); /* the peer closed its ICE agent too */
    p->ice_remote = false;
    p->direct = false;
    p->cand_sends = 0;
    nbl_wg_remove_peer(p->wg_slot); /* if this fails, nbl_wg_add_peer() replaces the old entry */
    p->up = false;
    p->wg_requested = false;
    p->remote_known = false;
    p->need_answer = false;
    p->idle = true;
    p->wg_slot = nbl_wg_add_peer(p->key, p->ip4, 32, (int)(p - C.peers) + 1);
    if (p->wg_slot < 0) {
        ESP_LOGE(TAG, "Failed to re-add WireGuard peer %.8s", p->key);
        memset(p, 0, sizeof(*p));
    }
    croutes_tick(esp_timer_get_time()); /* its networks follow it to the new WireGuard slot */
}

static void apply_peerconfig(const char *address, int32_t mtu_cfg)
{
    uint32_t ip;
    int pfx;
    if (!nbl_nm_parse_ip4(address, &ip, &pfx) || pfx < 1) {
        ESP_LOGW(TAG, "Cannot parse address '%s'", address);
        return;
    }
    if (C.ip_set && ip == C.my_ip && pfx == C.my_prefix) {
        return;
    }
    int mtu = mtu_cfg > 576 && mtu_cfg <= 1420 ? mtu_cfg : CONFIG_NBL_MTU;
    if (nbl_wg_set_ip(ip, (uint8_t)pfx, mtu) != ESP_OK) {
        set_err("Setting the NetBird address %s failed, reconnecting", address);
        C.restart = true; /* the next session delivers the map again */
        return;
    }
    C.my_ip = ip;
    C.my_prefix = (uint8_t)pfx;
    C.ip_set = true;
    strlcpy(C.st.ip, address, sizeof(C.st.ip));
    ESP_LOGI(TAG, "NetBird address %s (MTU %d)", address, mtu);
}

/* Installs a rule set. If that fails the previous rules stay in force, so a copy is retried by
 * tick() every second; without memory for the copy the session restarts (fresh map). */
static void acl_apply(const nbl_acl_rule_t *rules, int n)
{
    free(C.acl_pending);
    C.acl_pending = NULL;
    if (nbl_acl_set(rules, (size_t)n) == ESP_OK) {
        C.st.acl_rules = n;
        return;
    }
    C.acl_pending = malloc(n ? (size_t)n * sizeof(*rules) : 1);
    if (!C.acl_pending) {
        set_err("%s", "Firewall update failed, reconnecting");
        C.restart = true;
        return;
    }
    memcpy(C.acl_pending, rules, (size_t)n * sizeof(*rules));
    C.acl_pending_n = n;
    ESP_LOGW(TAG, "Firewall update failed, retrying");
}

#if CONFIG_NBL_ROUTING
#define ROUTING 1
#define MAX_ROUTE_RULES CONFIG_NBL_MAX_ROUTE_RULES
#else
#define ROUTING 0
#define MAX_ROUTE_RULES 0
#endif

/* Routing peer: the IPv4 routes management assigns to this device and their firewall rules. On
 * error the session restarts, which delivers the map again; until then the previous routes stay. */
static void routes_apply(const nbl_netmap_t *nm)
{
    if (nm->routes_mine && !ROUTING) {
        if (!C.routing_warned) {
            ESP_LOGW(TAG, "%d route(s) assigned to this device ignored: enable CONFIG_NBL_ROUTING to "
                          "act as a routing peer / exit node", nm->routes_mine);
            C.routing_warned = true;
        }
        return;
    }
#if CONFIG_NBL_ROUTING
    nbl_acl_net_t nets[NBL_NM_MAX_ROUTES + NBL_NM_MAX_SDROUTES];
    bool masq = false;
    int nn = 0;
    for (int i = 0; i < nm->n_routes; i++, nn++) {
        nets[nn] = (nbl_acl_net_t){nm->routes[i].net, nbl_nm_mask4(nm->routes[i].prefix), 0};
        masq |= nm->routes[i].masquerade;
    }
    for (int i = 0; i < nm->n_sdroutes; i++, nn++) {
        nets[nn] = (nbl_acl_net_t){0, 0, nm->sdroutes[i].group};
        masq |= nm->sdroutes[i].masquerade;
    }
    esp_err_t rc = nbl_route_set(nets, (size_t)nn, nm->route_rules, (size_t)nm->n_route_rules, masq);
    if (rc == ESP_OK) {
        /* after the address sets exist: answers of the forwarder fill them */
        rc = nbl_fwd_publish(nm, C.ip_set ? C.my_ip : 0);
    }
    if (rc != ESP_OK) {
        set_err("Applying the routes failed (%s), reconnecting", esp_err_to_name(rc));
        C.restart = true;
        return;
    }
    C.st.routes = nm->n_routes;
    C.st.route_rules = nm->n_route_rules;
    C.st.domain_routes_served = nm->n_sdroutes;
    if (nm->routes_mine || nn) {
        ESP_LOGI(TAG, "Routing peer: %d network(s), %d domain route(s)%s, %d route ACL entr%s from %d rule(s): "
                      "%d not applicable, %d malformed",
                 nm->n_routes, nm->n_sdroutes, masq ? " (masquerade)" : "", nm->n_route_rules,
                 nm->n_route_rules == 1 ? "y" : "ies", nm->rfw_total, nm->rfw_skipped, nm->rfw_malformed);
        for (int i = 0; i < nm->n_routes; i++) {
            const uint8_t *b = (const uint8_t *)&nm->routes[i].net;
            ESP_LOGI(TAG, "  route %u.%u.%u.%u/%u%s", b[0], b[1], b[2], b[3], nm->routes[i].prefix,
                     nm->routes[i].prefix == 0 ? " (exit node)" : "");
        }
        for (int i = 0; i < nm->n_sdroutes; i++) {
            const char *d = nm->droute_pool + nm->sdroutes[i].off;
            ESP_LOGI(TAG, "  domain route %s%s (DNS forwarder port %u)", d, nm->sdroutes[i].n_dom > 1 ? ", ..." : "",
                     nm->dns_fwd_port);
        }
    }
    if (nm->routes_unsupported) {
        ESP_LOGW(TAG, "%d route(s) not served: only IPv4 network and domain routes are supported", nm->routes_unsupported);
    }
    if (nm->routes_truncated) {
        ESP_LOGW(TAG, "%d route(s) over the limit of %d networks and %d domain routes not served",
                 nm->routes_truncated, NBL_NM_MAX_ROUTES, NBL_NM_MAX_SDROUTES);
    }
    if (nm->rfw_truncated) {
        ESP_LOGW(TAG, "Route firewall rules truncated: %d entr%s over CONFIG_NBL_MAX_ROUTE_RULES (%d) dropped",
                 nm->rfw_truncated, nm->rfw_truncated == 1 ? "y" : "ies", MAX_ROUTE_RULES);
    }
    if (nm->route_deny_lost) {
        ESP_LOGE(TAG, "A route DROP rule could not be applied: no traffic is forwarded");
    }
#endif
}

/* ---------------- Routes of other peers (client side) ---------------- */

static void log_net(const char *what, uint32_t net, uint8_t prefix, const char *more)
{
    const uint8_t *b = (const uint8_t *)&net;
    ESP_LOGI(TAG, "%s %u.%u.%u.%u/%u%s", what, b[0], b[1], b[2], b[3], prefix, more);
}

/* A domain route's first domain, for the log */
static const char *dr_label(uint32_t group)
{
    for (int i = 0; i < C.n_dr; i++) {
        if (C.dr_group[i] == group) {
            return C.dr_name[i];
        }
    }
    return "?";
}

/* Events as the official client's route watcher publishes them: the routing peer of a network
 * changed, or none is left while the route is still in the map. */
static const char *slot_key(int slot)
{
    for (int i = 0; i < MAX_PEERS; i++) {
        if (C.peers[i].used && C.peers[i].wg_slot == slot) {
            return C.peers[i].key;
        }
    }
    return "-";
}

static void route_net_str(uint32_t net, uint8_t prefix, uint32_t group, char *out, size_t cap)
{
    if (group) {
        snprintf(out, cap, "%s", dr_label(group));
        return;
    }
    const uint8_t *b = (const uint8_t *)&net;
    snprintf(out, cap, "%u.%u.%u.%u/%u", b[0], b[1], b[2], b[3], prefix);
}

static void route_lost_event(uint32_t net, uint8_t prefix, uint32_t group, int slot)
{
    bool listed = false; /* still a route of the map: no peer for it now */
    for (int i = 0; i < C.n_cr && !listed; i++) {
        listed = group ? C.cr[i].group == group && !C.cr[i].prefix
                       : C.cr[i].net == net && C.cr[i].prefix == prefix;
    }
    if (!listed) {
        return;
    }
    char n[64];
    route_net_str(net, prefix, group, n, sizeof(n));
    nbl_event_post(NBL_EVT_ROUTE_NO_PEER, NULL, "network=%s previous_peer=%.8s", n, slot_key(slot));
}

/* Events of the official client's route watcher. "Routing peer changed": the choice moved
 * while the route had a reachable peer (not the first choices at boot, made before any peer is
 * connected). "No routing peer available": the chosen peer stays unreachable; only after the
 * route had a reachable peer, not for an idle lazy peer, once until one is back. */
#define CR_LOST_US (30 * 1000 * 1000)

static void croutes_avail(const nbl_cr_peer_t *ps, int64_t now_us)
{
    int n = 0;
    for (int i = 0; i < C.n_cr_sel && n < (int)(sizeof(C.cr_avail) / sizeof(C.cr_avail[0])); i++) {
        const nbl_cr_sel_t *s = &C.cr_sel[i];
        const peer_t *p = &C.peers[s->peer];
        int e = -1;
        for (int j = n; j < C.n_cr_avail && e < 0; j++) { /* one choice: a group's network */
            const __typeof__(C.cr_avail[0]) *c = &C.cr_avail[j];
            e = c->group == s->group && c->net == s->net && c->prefix == s->prefix ? j : -1;
        }
        if (e < 0) {
            /* a new choice: a free entry, or the last one (not one of the choices before it) */
            int cap = (int)(sizeof(C.cr_avail) / sizeof(C.cr_avail[0]));
            e = C.n_cr_avail < cap ? C.n_cr_avail++ : cap - 1;
            if (e < n) {
                continue; /* more choices than entries: not tracked */
            }
            C.cr_avail[e].group = s->group;
            C.cr_avail[e].net = s->net;
            C.cr_avail[e].prefix = s->prefix;
            C.cr_avail[e].armed = C.cr_avail[e].down = false;
            C.cr_avail[e].since_us = 0;
            C.cr_avail[e].peer[0] = 0;
        }
        if (e != n) { /* keep the entries of the chosen groups at the front */
            __typeof__(C.cr_avail[0]) t = C.cr_avail[n];
            C.cr_avail[n] = C.cr_avail[e];
            C.cr_avail[e] = t;
        }
        __typeof__(C.cr_avail[0]) *a = &C.cr_avail[n++];
        char net[64];
        uint32_t grp = !s->prefix && !s->net ? s->group : 0;
        if (a->peer[0] && strncmp(a->peer, p->key, 8) != 0 && a->armed) {
            route_net_str(s->net, s->prefix, grp, net, sizeof(net));
            nbl_event_post(NBL_EVT_ROUTE_PEER_CHANGED, NULL, "network=%s previous_peer=%s peer=%.8s", net, a->peer,
                           p->key);
        }
        strlcpy(a->peer, p->key, sizeof(a->peer));
        if (ps[s->peer].up || (p->idle && a->armed)) {
            /* heard from recently (as for the choice); an idle lazy peer counts as available, as
             * upstream, but only arms the route once it was reachable */
            a->armed = true;
            a->down = false;
            a->since_us = 0;
        } else if (a->armed && !a->down) {
            if (!a->since_us) {
                a->since_us = now_us;
            } else if (now_us - a->since_us >= CR_LOST_US) {
                a->down = true;
                route_net_str(s->net, s->prefix, grp, net, sizeof(net));
                ESP_LOGW(TAG, "No reachable routing peer for %s (peer %.8s)", net, p->key);
                nbl_event_post(NBL_EVT_ROUTE_NO_PEER, NULL, "network=%s previous_peer=%.8s", net, p->key);
            }
        }
    }
    C.n_cr_avail = n;
}

/* A routing peer still waiting for a slot (every slot was connected or kept when the map came)
 * gets one as soon as a peer without a session can give it: tried every CR_PULL_US. A lazy remote
 * routing peer would otherwise wait until it offers, which it does only for traffic of its own. */
#define CR_PULL_US (30LL * 1000000)

static void croutes_pull(int64_t now_us)
{
    if (!CROUTES || now_us - C.cr_pull_us < CR_PULL_US) {
        return;
    }
    C.cr_pull_us = now_us;
    for (int i = 0; i < C.n_cr; i++) {
        if (C.cr[i].peer < 0 && C.cr_map[i] >= 0 && C.cr_map[i] < C.n_map && !peer_by_key(C.map[C.cr_map[i]].key)) {
            peer_swap_in(&C.map[C.cr_map[i]], "routing peer");
        }
    }
}

/* Once a second and after each network map: choose the routing peers and hand the result to
 * lwIP when it changed. */
static void croutes_tick(int64_t now_us)
{
    if (!CROUTES || (!C.n_cr && !C.n_cr_sel && !C.n_cr_set && !C.n_dg_set)) {
        C.st.domain_route_ips = 0; /* no domain route: nbl_wg dropped their addresses */
        return;
    }
    /* "connected" for the choice: a session and a packet within CR_HEARD_MS, so that a routing
     * peer that went away loses its networks within about 40 s. An idle peer may send nothing
     * (WireGuard skips its keepalive while ours arrive), so a quiet one is probed. Only peers
     * that route something. */
    /* control task only (also through peer_go_idle() in the signal callback, which never runs
     * inside croutes_tick()); off its stack: MAX_PEERS can be 250 */
    static nbl_cr_peer_t ps[MAX_PEERS];
    static bool seen[MAX_PEERS];
    memset(ps, 0, sizeof(ps));
    memset(seen, 0, sizeof(seen));
    for (int i = 0; i < C.n_cr; i++) {
        int k = C.cr[i].peer;
        if (k < 0 || seen[k] || !C.peers[k].used || !C.peers[k].up) {
            continue;
        }
        seen[k] = true;
        int32_t q = nbl_wg_peer_quiet_ms(C.peers[k].wg_slot);
        ps[k].up = q >= 0 && q <= CR_HEARD_MS;
        ps[k].direct = C.peers[k].direct;
        if ((q < 0 || q >= CR_PROBE_MS) && now_us - C.peers[k].cr_probe_us >= CR_PROBE_EVERY_MS * 1000LL) {
            C.peers[k].cr_probe_us = now_us;
            nbl_wg_probe(C.peers[k].wg_slot);
        }
    }
    for (int i = 0; i < C.n_cr; i++) {
        /* the routing peer by key: it may have got a slot after the map (an offer, a swap) or
         * lost it, and a freed slot may hold another peer now */
        const char *key = C.cr_map[i] >= 0 && C.cr_map[i] < C.n_map ? C.map[C.cr_map[i]].key : NULL;
        int k = C.cr[i].peer;
        if (k >= 0 && (!C.peers[k].used || (key && strcmp(C.peers[k].key, key) != 0))) {
            C.cr[i].peer = k = -1;
        }
        if (k < 0 && key) {
            const peer_t *p = peer_by_key(key);
            C.cr[i].peer = p ? (int)(p - C.peers) : -1;
        }
    }
    C.n_cr_sel = nbl_cr_select(C.cr, C.n_cr, ps, MAX_PEERS, C.cr_sel, C.n_cr_sel, CROUTES + DROUTES, now_us / 1000);
    croutes_avail(ps, now_us);
    nbl_wg_croute_t tbl[NBL_NM_MAX_CROUTES];
    nbl_wg_dgroup_t dg[NBL_WG_DGROUPS];
    int n = 0, ndg = 0;
    for (int i = 0; i < C.n_cr_sel; i++) {
        const nbl_cr_sel_t *s = &C.cr_sel[i];
        const peer_t *p = &C.peers[s->peer];
        if (p->wg_slot < 0) {
            continue;
        }
        if (!s->prefix && !s->net) {
            if (ndg < (int)NBL_WG_DGROUPS) {
                dg[ndg++] = (nbl_wg_dgroup_t){s->group, p->wg_slot};
            }
        } else if (n < CROUTES) {
            tbl[n++] = (nbl_wg_croute_t){s->net, nbl_nm_mask4(s->prefix), p->wg_slot};
        }
    }
    bool nets_same = n == C.n_cr_set && !memcmp(tbl, C.cr_set, (size_t)n * sizeof(*tbl));
    bool dg_same = ndg == C.n_dg_set && !memcmp(dg, C.dg_set, (size_t)ndg * sizeof(*dg));
    if (!nets_same && nbl_wg_set_croutes(tbl, (size_t)n) != ESP_OK) {
        nets_same = true; /* the next tick tries again */
        n = -1;
    }
    if (!dg_same && nbl_wg_set_dgroups(dg, (size_t)ndg) != ESP_OK) {
        dg_same = true;
        ndg = -1;
    }
    /* log what changed: routes with a new peer, routes no longer used */
    for (int i = 0; i < C.n_cr_sel; i++) {
        const nbl_cr_sel_t *s = &C.cr_sel[i];
        const peer_t *p = &C.peers[s->peer];
        bool dom = !s->prefix && !s->net;
        if (p->wg_slot < 0 || (dom ? dg_same : nets_same)) {
            continue;
        }
        bool same = false;
        if (dom) {
            for (int j = 0; j < C.n_dg_set && !same; j++) {
                same = C.dg_set[j].group == s->group && C.dg_set[j].slot == p->wg_slot;
            }
        } else {
            nbl_wg_croute_t e = {s->net, nbl_nm_mask4(s->prefix), p->wg_slot};
            for (int j = 0; j < C.n_cr_set && !same; j++) {
                same = !memcmp(&e, &C.cr_set[j], sizeof(e));
            }
        }
        if (same) {
            continue;
        }
        char more[64];
        snprintf(more, sizeof(more), " via peer %.8s (metric %ld, %s)", p->key, (long)s->metric,
                 !p->up ? "not connected yet" : p->direct ? "direct" : "relayed");
        if (dom) {
            ESP_LOGI(TAG, "Domain route %s%s", dr_label(s->group), more);
        } else {
            log_net("Route", s->net, s->prefix, more);
        }
    }
    if (!nets_same) {
        for (int j = 0; j < C.n_cr_set; j++) {
            bool kept = false;
            for (int i = 0; i < n && !kept; i++) {
                kept = tbl[i].net == C.cr_set[j].net && tbl[i].mask == C.cr_set[j].mask;
            }
            if (!kept) {
                uint8_t pl = (uint8_t)__builtin_popcount(C.cr_set[j].mask);
                log_net("Route", C.cr_set[j].net, pl, " removed");
                route_lost_event(C.cr_set[j].net, pl, 0, C.cr_set[j].slot);
            }
        }
        memcpy(C.cr_set, tbl, (size_t)n * sizeof(*tbl));
        C.n_cr_set = n;
        C.st.client_routes = n;
    }
    if (!dg_same) {
        for (int j = 0; j < C.n_dg_set; j++) {
            bool kept = false;
            for (int i = 0; i < ndg && !kept; i++) {
                kept = dg[i].group == C.dg_set[j].group;
            }
            if (!kept) {
                ESP_LOGI(TAG, "Domain route %s removed", dr_label(C.dg_set[j].group));
                route_lost_event(0, 0, C.dg_set[j].group, C.dg_set[j].slot);
            }
        }
        memcpy(C.dg_set, dg, (size_t)ndg * sizeof(*dg));
        C.n_dg_set = ndg;
        C.st.domain_routes = ndg;
    }
    C.st.domain_route_ips = nbl_wg_droute_count();
}

static int16_t cr_map_index(const char *key)
{
    const nbl_nm_peer_t *m = map_by_key(key);
    return m ? (int16_t)(m - C.map) : -1;
}

/* The routes of other peers in a network map: the candidates for croutes_tick() */
static void croutes_apply(const nbl_netmap_t *nm)
{
    int exits = 0, bad = 0, own = 0, nopeer = 0;
    C.n_cr = 0;
    uint32_t omask = nbl_nm_mask4(C.my_prefix), onet = C.my_ip & omask;
    for (int i = 0; CROUTES && i < nm->n_croutes; i++) {
        const nbl_nm_croute_t *c = &nm->croutes[i];
        nbl_cr_check_t k = nbl_cr_check(c->net, c->prefix, onet, omask);
        if (k != NBL_CR_OK) {
            exits += k == NBL_CR_EXIT;
            bad += k != NBL_CR_EXIT;
            continue;
        }
        bool mine = false; /* a network this device serves itself would loop */
        for (int j = 0; j < nm->n_routes && !mine; j++) {
            mine = nm->routes[j].net == c->net && nm->routes[j].prefix == c->prefix;
        }
        if (mine) {
            own++;
            continue;
        }
        const peer_t *p = peer_by_key(c->peer);
        nopeer += !p;
        C.cr_map[C.n_cr] = cr_map_index(c->peer);
        C.cr[C.n_cr++] = (nbl_cr_route_t){c->net, c->prefix, c->group, c->metric, p ? (int)(p - C.peers) : -1};
    }
    /* domain routes: only if the routing peers resolve their domains (account setting). The names
     * of those in effect stay until the new table is applied, for the "removed" log line. */
    int keep = 0;
    for (int i = 0; i < C.n_dr; i++) {
        bool used = false;
        for (int j = 0; j < C.n_dg_set && !used; j++) {
            used = C.dg_set[j].group == C.dr_group[i];
        }
        if (used) {
            C.dr_group[keep] = C.dr_group[i];
            memmove(C.dr_name[keep], C.dr_name[i], sizeof(C.dr_name[0]));
            keep++;
        }
    }
    C.n_dr = keep;
    for (int i = 0; DROUTES && nm->droute_via_peer && i < nm->n_droutes; i++) {
        const nbl_nm_droute_t *d = &nm->droutes[i];
        const peer_t *p = peer_by_key(d->peer);
        nopeer += !p;
        C.cr_map[C.n_cr] = cr_map_index(d->peer);
        C.cr[C.n_cr++] = (nbl_cr_route_t){0, 0, d->group, d->metric, p ? (int)(p - C.peers) : -1};
        bool known = false;
        for (int j = 0; j < C.n_dr && !known; j++) {
            known = C.dr_group[j] == d->group;
        }
        if (!known && C.n_dr < (int)(sizeof(C.dr_group) / sizeof(C.dr_group[0]))) {
            C.dr_group[C.n_dr] = d->group;
            snprintf(C.dr_name[C.n_dr], sizeof(C.dr_name[0]), "%.48s%s", nm->droute_pool + d->off,
                     d->n_dom > 1 ? " and more" : "");
            C.n_dr++;
        }
    }
    /* a summary when it changes: the map is resent for every change in the account */
    uint32_t sig = nbl_cr_hash_add(NBL_CR_HASH_INIT, C.cr, (size_t)C.n_cr * sizeof(C.cr[0]));
    int counts[] = {nm->n_croutes, exits, bad, own, nopeer, nm->croutes_unsupported, nm->croutes_truncated,
                    nm->n_droutes, nm->droutes_truncated, nm->droute_via_peer};
    sig = nbl_cr_hash_add(sig, counts, sizeof(counts));
    int all = nm->n_croutes + nm->croutes_unsupported + nm->n_droutes + nm->droutes_truncated;
    if (sig != C.cr_log_sig && (all || C.cr_log_sig)) {
        C.cr_log_sig = sig;
        if (!CROUTES) {
            ESP_LOGI(TAG, "%d route(s) of other peers not used: CONFIG_NBL_CLIENT_ROUTES is off", all);
        } else {
            int dr_used = DROUTES && nm->droute_via_peer ? nm->n_droutes : 0;
            ESP_LOGI(TAG, "Routes of other peers: %d usable (%d domain route(s)), %d exit node(s) not used, %d not "
                          "usable (too wide, special or overlapping NetBird), %d served by this device, %d without "
                          "a known routing peer, %d IPv6/unreadable, %d over the limit",
                     C.n_cr, dr_used, exits, bad, own, nopeer, nm->croutes_unsupported,
                     nm->croutes_truncated + nm->droutes_truncated);
            if (nm->n_droutes > dr_used) {
                ESP_LOGW(TAG, "%d domain route(s) not used: %s", nm->n_droutes - dr_used,
                         !DROUTES ? "CONFIG_NBL_DOMAIN_ROUTES is off"
                                  : "the account does not let routing peers resolve their domains");
            }
        }
    }
    croutes_tick(esp_timer_get_time());
}

static void apply_map(const nbl_netmap_t *nm)
{
    /* the address first, as the official client does: it may change without a new serial */
    if (nm->has_peer_config) {
        apply_peerconfig(nm->address, nm->mtu);
    }
    if (!C.ip_set) {
        return; /* no address means no netif, hence no peers */
    }
    if (C.have_serial && nm->serial < C.serial) {
        /* %lu, not %llu: newlib nano printf (CONFIG_NEWLIB_NANO_FORMAT) has no 64-bit formats */
        ESP_LOGW(TAG, "Ignoring an outdated network map (serial %lu < %lu)", (unsigned long)nm->serial,
                 (unsigned long)C.serial);
        return;
    }
    C.have_serial = true;
    C.serial = nm->serial;
    C.lazy_account = nm->lazy_enabled;

    for (int i = 0; i < MAX_PEERS; i++) {
        peer_t *p = &C.peers[i];
        if (!p->used) {
            continue;
        }
        const nbl_nm_peer_t *np = NULL;
        for (int j = 0; j < nm->n_peers; j++) {
            if (!strcmp(p->key, nm->peers[j].key)) {
                np = &nm->peers[j];
                break;
            }
        }
        if (!np) {
            peer_remove(p);
            continue;
        }
        if (np->ip4 != p->ip4) {
            peer_readd(p, np->ip4);
            if (!p->used) {
                continue;
            }
        }
        bool lazy = lazy_policy(np);
        if (lazy != p->lazy) {
            ESP_LOGI(TAG, "Peer %.8s: %s connection", p->key, lazy ? "lazy" : "permanent");
            p->lazy = lazy;
            if (lazy) {
                nbl_wg_peer_mark_active(p->wg_slot); /* the full threshold from now */
            } else if (p->idle) {
                peer_wake(p); /* permanent: connect now */
            }
        }
    }
    memcpy(C.map, nm->peers, (size_t)nm->n_peers * sizeof(*C.map));
    C.n_map = nm->n_peers;
    peers_fill(nm);
    if (nm->peers_unusable) {
        ESP_LOGW(TAG, "%d peer(s) without a valid key or IPv4 address skipped", nm->peers_unusable);
    }
    int n = 0;
    for (int i = 0; i < MAX_PEERS; i++) {
        n += C.peers[i].used;
    }
    C.st.peers = n;
    C.st.peers_waiting = C.n_map - n;
    int usable = nm->peers_total - nm->peers_unusable, lost = usable - C.n_map;
    if (C.st.peers_waiting + lost != C.map_logged) {
        C.map_logged = C.st.peers_waiting + lost;
        if (C.map_logged) {
            ESP_LOGW(TAG, "%d peers in the network map: %d in the table (CONFIG_NBL_MAX_PEERS), %d waiting for a "
                          "slot, %d not remembered (CONFIG_NBL_MAP_PEERS)",
                     usable, n, C.st.peers_waiting, lost);
        }
    }

    acl_apply(nm->rules, nm->n_rules);
    routes_apply(nm);
    croutes_apply(nm);
#if CONFIG_NBL_REMOTE_JOBS
    C.anon_pool_len = nm->droute_pool_len < sizeof(C.anon_pool) ? nm->droute_pool_len : 0;
    memcpy(C.anon_pool, nm->droute_pool, C.anon_pool_len);
#endif
    ESP_LOGI(TAG, "Network map (serial %lu): %d peer(s), %d ACL entr%s from %d firewall rule(s): %d not "
                  "applicable, %d malformed",
             (unsigned long)nm->serial, n, nm->n_rules, nm->n_rules == 1 ? "y" : "ies", nm->fw_total, nm->fw_skipped,
             nm->fw_malformed);
    if (nm->fw_truncated) {
        ESP_LOGW(TAG, "Firewall rules truncated: %d entr%s over CONFIG_NBL_MAX_RULES (%d) dropped", nm->fw_truncated,
                 nm->fw_truncated == 1 ? "y" : "ies", CONFIG_NBL_MAX_RULES);
    }
    if (nm->deny_lost) {
        ESP_LOGE(TAG, "A DROP rule could not be applied (malformed or over CONFIG_NBL_MAX_RULES): "
                      "no inbound traffic is accepted");
    }
    C.synced = true;
    nbl_event_post(NBL_EVT_NETMAP_UPDATED, NULL, "serial=%lu peers=%d rules=%d", (unsigned long)nm->serial, n,
                   nm->n_rules);
    set_state(NBL_SYNCED);
}

/* ---------------- Direct connections (ICE) ---------------- */

/* "stun:host[:port]" from NetbirdConfig.stuns; "" = none */
static void stun_want(const char *uri)
{
    char host[HOST_CAP] = "";
    int port = 3478;
    if (uri[0]) {
        const char *h = uri + 5; /* after "stun:" */
        const char *c = strrchr(h, ':');
        size_t hl = c ? (size_t)(c - h) : strlen(h);
        if (c) {
            port = atoi(c + 1);
        }
        if (hl == 0 || hl >= sizeof(host) || port < 1 || port > 65535) {
            ESP_LOGW(TAG, "Unusable STUN server '%s'", uri);
            return;
        }
        memcpy(host, h, hl);
        host[hl] = 0;
    }
    if (!strcmp(host, C.stun_host) && port == C.stun_port) {
        return;
    }
    strlcpy(C.stun_host, host, sizeof(C.stun_host));
    C.stun_port = port;
    C.stun_ip = 0;
    C.stun_resolve_us = 0;
    C.stun_query_us = 0;
    if (host[0]) {
        ESP_LOGI(TAG, "STUN server %s:%d", host, port);
    }
}

static void stun_service(int64_t now)
{
    if (!C.stun_host[0]) {
        return;
    }
    if (now >= C.stun_resolve_us) {
        /* blocking DNS lookup, rare: once at start and every 30 minutes */
        struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_DGRAM}, *res = NULL;
        C.stun_resolve_us = now + STUN_RESOLVE_US;
        if (getaddrinfo(C.stun_host, NULL, &hints, &res) == 0 && res) {
            C.stun_ip = ((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
            C.stun_query_us = 0;
        } else {
            ESP_LOGW(TAG, "Cannot resolve STUN server %s", C.stun_host);
            C.stun_resolve_us = now + 60LL * 1000000;
        }
        if (res) {
            freeaddrinfo(res);
        }
    }
    if (C.stun_ip && now >= C.stun_query_us) {
        C.stun_query_us = now + STUN_REFRESH_US;
        nbl_wg_stun_query(C.stun_ip, (uint16_t)C.stun_port);
    }
}

/* Our candidates: the uplink address on the shared port, and the address the STUN server saw. */
static int send_candidates(peer_t *p)
{
    int rc = 0;
    uint32_t hip, sip;
    uint16_t hport, sport;
    int64_t age;
    char line[200];
    /* pion's extensions: our ufrag and the candidate's ID in this ICE session */
    nbl_ice_state_t st;
    nbl_wg_ice_get((int)(p - C.peers), &st);
    if (!st.started) {
        return 0;
    }
    bool host = nbl_wg_local_addr(&hip, &hport);
    if (host) {
        nbl_cand_t c = {.type = NBL_CAND_HOST, .priority = NBL_ICE_PRIO_HOST, .ip = hip, .port = hport};
        strcpy(c.cid, st.cid_host);
        if (nbl_cand_format(line, sizeof(line), &c, 0, 0, p->ice_ufrag) > 0) {
            rc |= sig_send_cand(p, line);
        }
    }
    if (nbl_wg_srflx(&sip, &sport, &age) && age < 10LL * 60 * 1000 && !(host && sip == hip && sport == hport)) {
        nbl_cand_t c = {.type = NBL_CAND_SRFLX, .priority = NBL_ICE_PRIO_SRFLX, .ip = sip, .port = sport};
        strcpy(c.cid, st.cid_srflx);
        if (nbl_cand_format(line, sizeof(line), &c, host ? hip : 0, host ? hport : 0, p->ice_ufrag) > 0) {
            rc |= sig_send_cand(p, line);
        }
    }
    return rc;
}

/* From the session loop (every ~100 ms): STUN, candidate rounds, path changes, ICE restarts. */
static void ice_service(void)
{
    if (!nbl_wg_direct_enabled()) {
        return;
    }
    int64_t now = esp_timer_get_time();
    stun_service(now);
    bool sig = C.sig_state == SIG_UP;
    for (int i = 0; i < MAX_PEERS; i++) {
        peer_t *p = &C.peers[i];
        if (!p->used) {
            continue;
        }
        /* two messages per round; keep slots free for offers and answers */
        if (sig && p->cand_sends > 0 && now >= p->cand_next_us && nbl_h2_free_streams(C.sig) >= 4) {
            if (send_candidates(p) < 0) {
                p->cand_next_us = now + 200000; /* a slot was taken meanwhile: retry the round */
                continue;
            }
            p->cand_sends--;
            /* repeated once: a candidate that arrives before the peer's agent exists is dropped */
            p->cand_next_us = now + 3000000;
        }
    }
}

/* Once a second from tick(): log path changes, count direct peers, restart failed sessions. */
static int ice_poll(int64_t now)
{
    int direct = 0;
    if (!nbl_wg_direct_enabled()) {
        return 0;
    }
    bool can_offer = C.sig_state == SIG_UP && nbl_relay_up();
    for (int i = 0; i < MAX_PEERS; i++) {
        peer_t *p = &C.peers[i];
        if (!p->used || !p->ice_remote) {
            continue;
        }
        nbl_ice_state_t st;
        nbl_wg_ice_get(i, &st);
        if (st.direct != p->direct) {
            char ipbuf[16];
            inet_ntop(AF_INET, &st.ip, ipbuf, sizeof(ipbuf));
            if (st.direct) {
                ESP_LOGI(TAG, "Peer %.8s: direct path %s:%u (%s)", p->key, ipbuf, st.port,
                         st.type == NBL_CAND_HOST ? "host" : st.type == NBL_CAND_SRFLX ? "srflx" : "prflx");
                p->ice_retry_s = 0;
                p->ice_quick = 0;
                p->cand_sends = 0;
            } else {
                ESP_LOGI(TAG, "Peer %.8s: direct path lost, using the relay", p->key);
                /* the path worked a moment ago: the peer's NAT mapping probably changed (mobile
                 * networks do that). Try again soon instead of waiting for the backoff. */
                p->ice_retry_s = 0;
                p->ice_quick = ICE_QUICK_TRIES;
                p->ice_quick_ms = ICE_QUICK_FIRST_MS;
                p->ice_retry_us = now + (int64_t)p->ice_quick_ms * 1000;
            }
            p->direct = st.direct;
        }
        direct += st.direct && p->up; /* a subset of peers_up, as documented */
        if (st.failed && !st.direct && can_offer && !p->idle && now >= p->ice_retry_us) {
            if (p->ice_quick > 0) {
                p->ice_quick--;
                p->ice_quick_ms *= 2;
                p->ice_retry_us = now + (int64_t)p->ice_quick_ms * 1000;
                ESP_LOGI(TAG, "Peer %.8s: new ICE session after a lost path (%d more quick)", p->key,
                         p->ice_quick);
                ice_new_creds(p);
                sig_send_body(p, signalexchange_Body_Type_OFFER);
                continue;
            }
            /* like the official client's guard: a new ICE session after a backoff */
            p->ice_retry_s = p->ice_retry_s ? p->ice_retry_s * 2 : ICE_RETRY_MIN_S;
            if (p->ice_retry_s > ICE_RETRY_MAX_S) {
                p->ice_retry_s = ICE_RETRY_MAX_S;
            }
            p->ice_retry_us = now + (int64_t)p->ice_retry_s * 1000000;
            if (p->ice_retry_s > ICE_RETRY_MIN_S) { /* the first failure waits a full period */
                ESP_LOGI(TAG, "Peer %.8s: new ICE session (next in %d s)", p->key, p->ice_retry_s);
                ice_new_creds(p);
                sig_send_body(p, signalexchange_Body_Type_OFFER); /* lost: the guard of the peer retries */
            }
        }
    }
    return direct;
}

#if CONFIG_NBL_DNS
/* The host of "scheme://host[:port][/...]" into out */
static void url_host(const char *url, char *out, size_t cap)
{
    const char *p = strstr(url, "://");
    p = p ? p + 3 : url;
    size_t l = strcspn(p, ":/");
    snprintf(out, cap, "%.*s", (int)(l < cap ? l : cap - 1), p);
}

/* NetBird's own servers are never resolved through a domain route (nbl_dns_set_servers()) */
static void servers_publish(const nbl_netmap_t *nm)
{
    static char relay[NBL_NM_RELAY_LIST][HOST_CAP]; /* kept: not every sync carries the relays */
    static int n_relay;
    if (nm->has_relay) {
        for (n_relay = 0; n_relay < nm->n_relay_list; n_relay++) {
            url_host(nm->relay_list[n_relay], relay[n_relay], sizeof(relay[n_relay]));
        }
    }
    const char *names[3 + NBL_NM_RELAY_LIST];
    int n = 0;
    names[n++] = C.mgmt_host;
    names[n++] = C.sig_host;
    names[n++] = C.stun_host;
    for (int i = 0; i < n_relay; i++) {
        names[n++] = relay[i];
    }
    nbl_dns_set_servers(names, n);
}
#endif

static void apply_sync(const uint8_t *pt, size_t len)
{
    nbl_netmap_t *nm = calloc(1, sizeof(*nm));
    nbl_nm_peer_t *peers = heap_caps_calloc_prefer(MAP_PEERS, sizeof(*peers), 2, MALLOC_CAP_SPIRAM, MALLOC_CAP_8BIT);
    nbl_acl_rule_t *rules = calloc(CONFIG_NBL_MAX_RULES, sizeof(*rules));
    nbl_acl_rule_t *route_rules = MAX_ROUTE_RULES ? calloc(MAX_ROUTE_RULES, sizeof(*route_rules)) : NULL;
#if CONFIG_NBL_DNS
    uint8_t *dns = malloc(CONFIG_NBL_DNS_TABLE_SIZE);
    if (!dns) {
        ESP_LOGW(TAG, "Out of memory for DNS records: NetBird names not updated");
    }
#endif
    if (!nm || !peers || !rules || (MAX_ROUTE_RULES && !route_rules)) {
        set_err("%s", "Out of memory for the network map, reconnecting");
        C.restart = true;
        goto done;
    }
    nm->peers = peers;
    nm->max_peers = MAP_PEERS;
    nm->rules = rules;
    nm->max_rules = CONFIG_NBL_MAX_RULES;
    nm->route_rules = route_rules;
    nm->max_route_rules = MAX_ROUTE_RULES;
    nm->own_key = C.pub_b64;
#if CONFIG_NBL_DNS
    nm->dns = dns;
    nm->dns_cap = CONFIG_NBL_DNS_TABLE_SIZE;
#endif
    if (nbl_netmap_decode(pt, len, nm) < 0) {
        ESP_LOGW(TAG, "Cannot decode SyncResponse: %s", nm->error ? nm->error : "?");
        goto done;
    }
    if (nm->config_too_long) {
        ESP_LOGE(TAG, "Signal URI or relay token longer than supported, ignored");
    }
    if (nm->relay_urls_too_long) {
        ESP_LOGW(TAG, "%d of %d relay URL(s) longer than %d characters ignored", nm->relay_urls_too_long,
                 nm->relay_urls, NBL_NM_RELAY_URL_CAP - 1);
    }
    if (nm->has_relay) {
        /* home relay candidates; relays of peers are opened as needed (peer_relay()) */
        const char *urls[NBL_NM_RELAY_LIST];
        int n = 0;
        for (; n < nm->n_relay_list; n++) {
            urls[n] = nm->relay_list[n];
        }
        if (!n) {
            urls[n++] = nm->relay_url; /* no rels:// URL: logged and ignored by nbl_relay */
        }
        nbl_relay_configure(urls, n, nm->relay_payload, nm->relay_sig, C.pub_b64);
    }
    if (nm->has_signal) {
        sig_want(nm->signal_uri, nm->signal_protocol);
    }
    if (nm->has_config) {
        stun_want(nm->stun_uri);
    }
#if CONFIG_NBL_SSO
    sess_apply(nm->has_session, nm->session_s, nm->session_ns);
#endif
#if CONFIG_NBL_DNS
    servers_publish(nm);
#endif
    if (nm->has_map) {
        apply_map(nm);
#if CONFIG_NBL_DNS
        if (dns) {
            nbl_dns_publish(nm);
            C.st.dns_names = nm->dns_records;
            st_publish();
        }
#endif
    }
done:
#if CONFIG_NBL_DNS
    free(dns);
#endif
    free(route_rules);
    free(rules);
    free(peers);
    free(nm);
}

static void sync_on_msg(void *ctx, const uint8_t *msg, size_t len)
{
    (void)ctx;
    size_t pl;
    /* Decrypted in place: msg is the gRPC layer's own reassembly buffer, allocated for this one
     * message and freed right after the callback (nbl_grpc_rx_feed). No second 48 KB copy. */
    const uint8_t *pt = mgmt_open((uint8_t *)msg, len, &pl);
    if (!pt) {
        ESP_LOGW(TAG, "Cannot decrypt sync message");
        return;
    }
    apply_sync(pt, pl);
}

static void sync_on_close(void *ctx, int st, const char *gm, uint32_t err)
{
    (void)ctx;
    ESP_LOGW(TAG, "Sync stream closed (grpc %d, h2 %u): %s", st, (unsigned)err, gm);
    C.sync_s = NULL;
    C.sync_closed = true;
}

/* SyncRequest and SyncMetaRequest: the same message (meta = 1), sealed for management */
static uint8_t *meta_envelope(size_t *el)
{
    management_SyncRequest req = management_SyncRequest_init_zero;
    req.has_meta = true;
    fill_meta(&req.meta);
    uint8_t *buf = malloc(META_BUF);
    if (!buf) {
        return NULL;
    }
    pb_ostream_t os = pb_ostream_from_buffer(buf, META_BUF);
    uint8_t *env = pb_encode(&os, management_SyncRequest_fields, &req) ? mgmt_envelope(buf, os.bytes_written, el)
                                                                       : NULL;
    free(buf);
    return env;
}

static int mgmt_start_sync(void)
{
    size_t el;
    uint8_t *env = meta_envelope(&el);
    if (!env) {
        set_err("%s", "Cannot start the sync stream");
        return -1;
    }
    nbl_stream_cb_t cb = {.on_msg = sync_on_msg, .on_close = sync_on_close};
    C.sync_closed = false;
    C.sync_s = nbl_h2_call(C.mgmt, PATH_MGMT "Sync", NULL, NULL, &cb, NULL);
    int rc = -1;
    if (C.sync_s) {
        rc = nbl_h2_send(C.sync_s, env, el, true);
    }
    free(env);
    if (rc < 0) {
        set_err("%s", "Cannot start the sync stream");
    }
    return rc;
}

#if CONFIG_NBL_META_DETAILS
/* New network addresses during a session (DHCP, another access point): SyncMeta, as the
 * official client sends new metadata. Management stores it and tells the other peers. */
#define META_RETRY_MAX_US (600LL * 1000000)

static void meta_on_close(void *ctx, int st, const char *gm, uint32_t err)
{
    (void)ctx;
    (void)err;
    C.meta_inflight = false;
    C.meta_resend = st != 0;
    if (st != 0) {
        /* 30 s, 1, 2, 4, 8 min, then every 10 min: a management that refuses it is not asked
         * every 30 s */
        int64_t wait = META_CHECK_US << (C.meta_fails < 5 ? C.meta_fails : 5);
        C.meta_fails += C.meta_fails < 255;
        C.meta_check_us = esp_timer_get_time() + (wait < META_RETRY_MAX_US ? wait : META_RETRY_MAX_US);
        ESP_LOGW(TAG, "SyncMeta failed (grpc %d): %s", st, gm ? gm : "");
    } else {
        C.meta_fails = 0;
        ESP_LOGI(TAG, "Metadata updated at management");
    }
}

static void meta_service(int64_t now)
{
    if (C.meta_inflight || now < C.meta_check_us || !C.synced) {
        return;
    }
    C.meta_check_us = now + META_CHECK_US;
    nbl_meta_addrs_t cur;
    nbl_wg_netif_addrs(&cur);
    if (!C.meta_resend && nbl_meta_addrs_same(&cur, &C.meta_addrs)) {
        return;
    }
    if (nbl_h2_free_streams(C.mgmt) < 1) {
        return;
    }
    ESP_LOGI(TAG, "Network addresses changed (%d now), sending them to management", cur.n);
    size_t el;
    uint8_t *env = meta_envelope(&el); /* collects them again into C.meta_addrs */
    if (!env) {
        C.meta_resend = true; /* C.meta_addrs has the new ones already: not lost, next check */
        return;
    }
    nbl_stream_cb_t cb = {.on_close = meta_on_close};
    nbl_stream_t *st = nbl_h2_call(C.mgmt, PATH_MGMT "SyncMeta", NULL, NULL, &cb, NULL);
    if (st) {
        nbl_h2_set_deadline(st, 15000);
        if (nbl_h2_send(st, env, el, true) == 0) {
            C.meta_inflight = true;
        }
    }
    C.meta_resend = !C.meta_inflight;
    free(env);
}
#endif

/* ============================== Remote jobs ============================== */

/* The Job stream (management.Job): management sends a job, the device answers on the same stream.
 * Only debug bundles exist. Opened as the official client does it, also without
 * CONFIG_NBL_REMOTE_JOBS: every job is then refused with the official client's reason, so the
 * dashboard says why instead of "peer not connected". One job at a time. */
#define JOB_RETRY_MIN_US (30LL * 1000000)
#define JOB_RETRY_MAX_US (300LL * 1000000)
#define JOB_STABLE_US (60LL * 1000000)
#define JOB_WAIT_MAX_MIN 60 /* the official client's cap for "bundle for" */
#define BUNDLE_DEFAULT_URL "https://upload.debug.netbird.io/upload-url"

static void job_on_close(void *ctx, int st, const char *gm, uint32_t err)
{
    (void)ctx;
    (void)err;
    int64_t now = esp_timer_get_time();
    C.job_s = NULL;
    C.job_gen++;
    if (C.job.state == JOB_WAIT) {
        C.job.state = JOB_NONE; /* management fails a pending job when its stream ends */
    }
    C.n_job_refuse = 0;
    if (st == 12) { /* UNIMPLEMENTED */
        C.job_unsupported = true;
        ESP_LOGW(TAG, "Management does not support remote jobs (older than 0.64.0)");
        return;
    }
    if (now - C.job_open_us > JOB_STABLE_US) {
        C.job_retry_us = JOB_RETRY_MIN_US;
    }
    C.job_next_us = now + C.job_retry_us;
    ESP_LOGW(TAG, "Job stream closed (grpc %d): %s, reopening in %d s", st, gm ? gm : "",
             (int)(C.job_retry_us / 1000000));
    C.job_retry_us = C.job_retry_us * 2 > JOB_RETRY_MAX_US ? JOB_RETRY_MAX_US : C.job_retry_us * 2;
}

static int job_send(const management_JobResponse *r)
{
    uint8_t buf[management_JobResponse_size];
    pb_ostream_t os = pb_ostream_from_buffer(buf, sizeof(buf));
    size_t el;
    uint8_t *env = pb_encode(&os, management_JobResponse_fields, r) ? mgmt_envelope(buf, os.bytes_written, &el) : NULL;
    int rc = env && C.job_s ? nbl_h2_send(C.job_s, env, el, false) : -1;
    free(env);
    return rc;
}

static void job_answer(const uint8_t *id, size_t id_len, bool ok, const char *reason, const char *key)
{
    management_JobResponse r = management_JobResponse_init_zero;
    memcpy(r.ID.bytes, id, id_len);
    r.ID.size = (pb_size_t)id_len;
    r.status = ok ? management_JobStatus_succeeded : management_JobStatus_failed;
    if (ok) {
        r.which_workload_results = management_JobResponse_bundle_tag;
        strlcpy(r.workload_results.bundle.upload_key, key, sizeof(r.workload_results.bundle.upload_key));
    } else if (reason) {
        size_t l = strlen(reason);
        l = l < sizeof(r.Reason.bytes) ? l : sizeof(r.Reason.bytes);
        memcpy(r.Reason.bytes, reason, l);
        r.Reason.size = (pb_size_t)l;
    }
    if (job_send(&r) < 0) {
        ESP_LOGW(TAG, "Cannot send the job's result to management");
    }
}

static void job_on_msg(void *ctx, const uint8_t *msg, size_t len)
{
    (void)ctx;
    size_t pl;
    const uint8_t *pt = mgmt_open((uint8_t *)msg, len, &pl);
    management_JobRequest rq = management_JobRequest_init_zero;
    pb_istream_t is = pb_istream_from_buffer(pt, pt ? pl : 0);
    if (!pt || !pb_decode(&is, management_JobRequest_fields, &rq)) {
        ESP_LOGW(TAG, "Unreadable job from management");
        return;
    }
    if (rq.ID.size == 0) {
        return;
    }
    const char *refuse = NULL;
#if CONFIG_NBL_REMOTE_JOBS
    if (rq.which_workload_parameters != management_JobRequest_bundle_tag) {
        refuse = "job not implemented";
    } else if (C.job.state != JOB_NONE) {
        refuse = "another job is still running";
    }
#else
    refuse = "remote jobs are not enabled on this peer";
#endif
    if (refuse) {
        ESP_LOGW(TAG, "Refusing remote job: %s", refuse);
        nbl_event_post(NBL_EVT_REMOTE_JOB_FAILED, NULL, "job=%s reason=%s",
                       rq.which_workload_parameters == management_JobRequest_bundle_tag ? "debug_bundle" : "other",
                       refuse);
        if (C.n_job_refuse < (int)(sizeof(C.job_refuse) / sizeof(C.job_refuse[0])) &&
            rq.ID.size <= sizeof(C.job_refuse[0].id)) {
            memcpy(C.job_refuse[C.n_job_refuse].id, rq.ID.bytes, rq.ID.size);
            C.job_refuse[C.n_job_refuse].len = rq.ID.size;
            C.job_refuse[C.n_job_refuse++].why = refuse;
        } else {
            ESP_LOGW(TAG, "Too many jobs at once: management marks this one failed when it times out");
        }
        return;
    }
#if CONFIG_NBL_REMOTE_JOBS
    const management_BundleParameters *b = &rq.workload_parameters.bundle;
    memcpy(C.job.id, rq.ID.bytes, rq.ID.size);
    C.job.id_len = rq.ID.size;
    C.job.p = *b;
    C.job.gen = C.job_gen;
    int64_t wait_min = b->bundle_for ? b->bundle_for_time : 0;
    wait_min = wait_min < 0 ? 0 : wait_min > JOB_WAIT_MAX_MIN ? JOB_WAIT_MAX_MIN : wait_min;
    C.job.run_at_us = esp_timer_get_time() + wait_min * 60 * 1000000LL;
    C.job.state = JOB_WAIT;
    /* the upload URL can carry credentials: not logged */
    ESP_LOGI(TAG, "Remote job: debug bundle (anonymize %s, level %s, logs of the next %d min first)",
             b->anonymize ? "yes" : "no", b->anonymize_level[0] ? b->anonymize_level : "default", (int)wait_min);
#endif
}

static void job_open(int64_t now)
{
    /* handshake: a JobRequest with only an ID, as the official client sends it */
    uint8_t r[16];
    esp_fill_random(r, sizeof(r));
    r[6] = (r[6] & 0x0f) | 0x40;
    r[8] = (r[8] & 0x3f) | 0x80;
    management_JobRequest hello = management_JobRequest_init_zero;
    hello.ID.size = (pb_size_t)snprintf((char *)hello.ID.bytes, sizeof(hello.ID.bytes),
                                        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                                        r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11],
                                        r[12], r[13], r[14], r[15]);
    uint8_t buf[management_JobRequest_size];
    pb_ostream_t os = pb_ostream_from_buffer(buf, sizeof(buf));
    size_t el;
    uint8_t *env = pb_encode(&os, management_JobRequest_fields, &hello) ? mgmt_envelope(buf, os.bytes_written, &el)
                                                                         : NULL;
    nbl_stream_cb_t cb = {.on_msg = job_on_msg, .on_close = job_on_close};
    C.job_open_us = now;
    C.job_next_us = now + C.job_retry_us;
    nbl_stream_t *st = env ? nbl_h2_call(C.mgmt, PATH_MGMT "Job", NULL, NULL, &cb, NULL) : NULL;
    if (st && nbl_h2_send(st, env, el, false) == 0) {
        C.job_s = st;
#if CONFIG_NBL_REMOTE_JOBS
        ESP_LOGI(TAG, "Job stream open (remote jobs allowed)");
#else
        ESP_LOGI(TAG, "Job stream open (remote jobs refused: CONFIG_NBL_REMOTE_JOBS is off)");
#endif
    }
    free(env);
}

#if CONFIG_NBL_REMOTE_JOBS
/* ----- the debug bundle: the official client's file names, contents in netbird-lite's terms ----- */

typedef struct {
    char *b;
    size_t cap, n;
} sb_t;

static void sbf(sb_t *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sbf(sb_t *s, const char *fmt, ...)
{
    if (s->n + 1 >= s->cap) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(s->b + s->n, s->cap - s->n, fmt, ap);
    va_end(ap);
    if (w > 0) {
        s->n += (size_t)w < s->cap - s->n ? (size_t)w : s->cap - s->n - 1;
    }
}

static const char *ip_str(uint32_t ip_n, char *out) /* network byte order */
{
    const uint8_t *b = (const uint8_t *)&ip_n;
    snprintf(out, 16, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    return out;
}

static const char *lazy_mode(void)
{
#if CONFIG_NBL_LAZY_ON
    return "always (CONFIG_NBL_LAZY_ON)";
#elif CONFIG_NBL_LAZY_OFF
    return "never (CONFIG_NBL_LAZY_OFF)";
#else
    return C.lazy_account ? "on (account setting)" : "off (account setting)";
#endif
}

static void bundle_status(sb_t *s)
{
    char a[16], inst[RELAY_ADDR_CAP + 1] = "";
    nbl_relay_get_instance(inst, sizeof(inst));
    int64_t now = esp_timer_get_time();
    sbf(s, "Peers detail:\n");
    int up = 0, used = 0;
    for (int i = 0; i < MAX_PEERS; i++) {
        const peer_t *p = &C.peers[i];
        if (!p->used) {
            continue;
        }
        used++;
        up += p->up;
        const char *st = p->up ? "Connected" : p->idle ? "Idle" : "Connecting";
        sbf(s, " %.8s (%s):\n  NetBird IP: %s\n  Public key: %s\n  Status: %s\n", p->key, ip_str(p->ip4, a),
            a, p->key, st);
        if (p->up) {
            sbf(s, "  Connection type: %s\n", p->direct ? "P2P" : "Relayed");
        }
        sbf(s, "  Relay server: %s\n", p->remote_relay[0] ? p->remote_relay : "-");
        sbf(s, "  ICE: %s\n", p->ice_remote ? "yes" : "no");
        sbf(s, "  Lazy connection: %s\n", p->lazy ? "yes" : "no");
        int32_t q = p->wg_slot >= 0 ? nbl_wg_peer_inactive_ms(p->wg_slot) : -1;
        if (q >= 0) {
            sbf(s, "  Last data: %ld s ago\n", (long)(q / 1000));
        }
        if (p->heard_us) {
            sbf(s, "  Last offer or answer: %ld s ago\n", (long)((now - p->heard_us) / 1000000));
        }
        sbf(s, "  Offers sent: %d\n\n", p->offers);
    }
    sbf(s, "Daemon version: %s\n", NBL_VERSION);
    sbf(s, "OS: FreeRTOS, ESP-IDF %s (%s)\n", esp_get_idf_version(), CONFIG_IDF_TARGET);
    sbf(s, "Management: %s to %s\n", C.mgmt ? "Connected" : "Disconnected", C.mgmt_url);
    if (C.sig_host[0]) {
        sbf(s, "Signal: %s to https://%s:%d\n", C.sig_state == SIG_UP ? "Connected" : "Disconnected", C.sig_host,
            C.sig_port);
    } else {
        sbf(s, "Signal: none received\n");
    }
    sbf(s, "Relays:\n  [%s] is %s\n  %d relay connection(s) open\n", inst[0] ? inst : "-",
        C.st.relay_up ? "Available" : "Unavailable", C.st.relays);
    sbf(s, "NetBird IP: %s\n", C.st.ip[0] ? C.st.ip : "-");
    sbf(s, "Interface type: Userspace (lwIP)\nQuantum resistance: false\n");
    sbf(s, "Lazy connection: %s\n", lazy_mode());
    sbf(s, "Networks served: %d (route firewall entries %d), domain routes served %d\n", C.st.routes,
        C.st.route_rules, C.st.domain_routes_served);
    sbf(s, "Networks used through other peers: %d, domain routes %d (%d addresses)\n", C.st.client_routes,
        C.st.domain_routes, C.st.domain_route_ips);
    sbf(s, "Peers count: %d/%d Connected, %d idle, %d direct, %d waiting for a slot\n", up, used, C.st.peers_idle,
        C.st.peers_direct, C.st.peers_waiting);
    sbf(s, "Firewall: %d inbound entries, %lu passed, %lu dropped, %lu forwarded\n", C.st.acl_rules,
        (unsigned long)C.st.acl_pass, (unsigned long)C.st.acl_drop, (unsigned long)C.st.fwd_pass);
    sbf(s, "Relay packets: %lu received, %lu sent, %lu dropped (%lu queue full), %lu reconnects\n",
        (unsigned long)C.st.relay_rx, (unsigned long)C.st.relay_tx, (unsigned long)C.st.relay_dropped,
        (unsigned long)C.st.relay_qfull, (unsigned long)C.st.relay_reconnects);
    sbf(s, "Relay: longest write %lu ms, last session end: %s\n", (unsigned long)C.st.relay_stall_max_ms,
        C.st.relay_last_end[0] ? C.st.relay_last_end : "-");
    sbf(s, "Last error: %s\n", C.st.last_error[0] ? C.st.last_error : "-");
}

static void bundle_netmap(sb_t *s)
{
    char a[16];
    sbf(s, "Network map serial: %llu%s\n", (unsigned long long)C.serial, C.have_serial ? "" : " (none yet)");
    sbf(s, "Peers in the map (remembered, CONFIG_NBL_MAP_PEERS): %d\n", C.n_map);
    for (int i = 0; i < C.n_map; i++) {
        const nbl_nm_peer_t *m = &C.map[i];
        sbf(s, "  %.8s %-15s %s, lazy state %d%s\n", m->key, ip_str(m->ip4, a),
            peer_by_key(m->key) ? "in the table" : "waiting", m->lazy_state, m->lazy_ok ? "" : ", version < 0.45");
    }
    sbf(s, "Routes of other peers (candidates): %d\n", C.n_cr);
    for (int i = 0; i < C.n_cr; i++) {
        const nbl_cr_route_t *r = &C.cr[i];
        const peer_t *p = r->peer >= 0 ? &C.peers[r->peer] : NULL;
        if (r->prefix) {
            sbf(s, "  %s/%u", ip_str(r->net, a), r->prefix);
        } else {
            sbf(s, "  domain route");
        }
        sbf(s, " group %08lx metric %lld peer %.8s\n", (unsigned long)r->group, (long long)r->metric,
            p && p->used ? p->key : "-");
    }
    sbf(s, "Routes in effect: %d network(s)\n", C.n_cr_set);
    for (int i = 0; i < C.n_dr; i++) {
        sbf(s, "Domain route: %s\n", C.dr_name[i]);
    }
    sbf(s, "DNS: %d NetBird name(s) known\n", C.st.dns_names);
}

/* 1 if a bool Kconfig option is set, 0 if it is not defined (as Linux's IS_ENABLED) */
#define NBL_ON_PLACEHOLDER_1 0,
#define NBL_ON_SECOND(ignored, val, ...) val
#define NBL_ON_3(arg1_or_junk) NBL_ON_SECOND(arg1_or_junk 1, 0, 0)
#define NBL_ON_2(val) NBL_ON_3(NBL_ON_PLACEHOLDER_##val)
#define NBL_ON(x) NBL_ON_2(x)

static void bundle_config(sb_t *s)
{
    sbf(s, "ManagementURL: %s\nHostname: %s\nPublicKey: %s\n", C.mgmt_url, C.hostname, C.pub_b64);
    sbf(s, "Registered: %s\nSetup key: %s (never included)\n", C.registered ? "yes" : "no",
        C.setup_key[0] ? "configured" : "none");
    sbf(s, "\nBuild settings:\n");
    sbf(s, "CONFIG_NBL_MAX_PEERS=%d\nCONFIG_NBL_MAP_PEERS=%d\n", CONFIG_NBL_MAX_PEERS, CONFIG_NBL_MAP_PEERS);
    sbf(s, "CONFIG_NBL_MAX_RULES=%d\nCONFIG_NBL_RELAY_CONNS=%d\n", CONFIG_NBL_MAX_RULES, CONFIG_NBL_RELAY_CONNS);
    sbf(s, "Lazy connections: %s\n", lazy_mode());
    static const struct {
        const char *name;
        bool on;
    } opts[] = {
        {"CONFIG_NBL_DIRECT", NBL_ON(CONFIG_NBL_DIRECT)},
        {"CONFIG_NBL_ROUTING", NBL_ON(CONFIG_NBL_ROUTING)},
        {"CONFIG_NBL_CLIENT_ROUTES", NBL_ON(CONFIG_NBL_CLIENT_ROUTES)},
        {"CONFIG_NBL_DOMAIN_ROUTES", NBL_ON(CONFIG_NBL_DOMAIN_ROUTES)},
        {"CONFIG_NBL_DNS", NBL_ON(CONFIG_NBL_DNS)},
        {"CONFIG_NBL_ACL_ENFORCE", NBL_ON(CONFIG_NBL_ACL_ENFORCE)},
        {"CONFIG_NBL_SSO", NBL_ON(CONFIG_NBL_SSO)},
        {"CONFIG_NBL_META_DETAILS", NBL_ON(CONFIG_NBL_META_DETAILS)},
        {"CONFIG_NBL_OFFLINE_REBOOT", NBL_ON(CONFIG_NBL_OFFLINE_REBOOT)},
        {"CONFIG_NBL_H2_NGHTTP2", NBL_ON(CONFIG_NBL_H2_NGHTTP2)},
    };
    for (size_t i = 0; i < sizeof(opts) / sizeof(opts[0]); i++) {
        sbf(s, "%s=%s\n", opts[i].name, opts[i].on ? "y" : "n");
    }
    sbf(s, "CONFIG_NBL_JOB_LOG_KB=%d\n", CONFIG_NBL_JOB_LOG_KB);
}

static void bundle_system(sb_t *s)
{
    esp_chip_info_t ci;
    esp_chip_info(&ci);
    sbf(s, "Chip: %s revision %d.%d, %d core(s)\n", CONFIG_IDF_TARGET, ci.revision / 100, ci.revision % 100,
        ci.cores);
    sbf(s, "ESP-IDF: %s\n", esp_get_idf_version());
    static const char *const reasons[] = {"unknown", "power-on", "external pin", "software restart",
                                          "panic", "interrupt watchdog", "task watchdog", "other watchdog",
                                          "deep sleep", "brownout", "SDIO"};
    esp_reset_reason_t rr = esp_reset_reason();
    sbf(s, "Uptime: %lld s\nReset reason: %s (%d)\n", (long long)(esp_timer_get_time() / 1000000),
        (unsigned)rr < sizeof(reasons) / sizeof(reasons[0]) ? reasons[rr] : "other", (int)rr);
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    sbf(s, "Time: %04d-%02d-%02d %02d:%02d:%02d UTC\n", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
        tm.tm_min, tm.tm_sec);
    sbf(s, "Heap: internal %u free (lowest %u), PSRAM %u free\n",
        (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
        (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
        (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    nbl_meta_addrs_t ad;
    nbl_wg_netif_addrs(&ad);
    sbf(s, "Network interfaces:\n");
    for (int i = 0; i < ad.n; i++) {
        char ip[20], mac[18];
        nbl_meta_addr_fmt(ip, sizeof(ip), ad.a[i].ip, ad.a[i].plen);
        nbl_meta_mac_fmt(mac, ad.a[i].mac);
        sbf(s, "  %s %s\n", ip, mac);
    }
}

static const char BUNDLE_README[] =
    "\nFiles:\n"
    "  status.txt       connection state, peers, relays and counters (as netbird status -d)\n"
    "  network_map.txt  the last network map: remembered peers, routes of other peers, domain routes\n"
    "  config.txt       management URL, name, public key and the build's settings (no secrets)\n"
    "  system.txt       chip, ESP-IDF, uptime, memory, network interfaces\n"
    "  client.log       the last log lines of every task (CONFIG_NBL_JOB_LOG_KB)\n"
    "\nThis bundle comes from netbird-lite, a NetBird client for ESP32 microcontrollers. It has no\n"
    "log files, routing tables or firewall of an operating system; the files describe the same\n"
    "state in its own terms.\n";

/* host of "rels://host:port/path" */
static void seed_url_host(nbl_anon_t *a, const char *url)
{
    char host[HOST_CAP];
    const char *p = strstr(url, "://");
    p = p ? p + 3 : url;
    size_t hl = strcspn(p, ":/?");
    if (hl && hl < sizeof(host)) {
        memcpy(host, p, hl);
        host[hl] = 0;
        nbl_anon_domain(a, host, NULL, 0);
    }
}

/* Seeds the anonymizer with the domains that appear in the files: servers, relays, routes. */
static void seed_domain(nbl_anon_t *a, const char *d)
{
    if (!strncmp(d, "*.", 2)) {
        d += 2; /* the route's subdomains: their base domain is replaced in every name */
    }
    if (strchr(d, '.')) {
        nbl_anon_domain(a, d, NULL, 0);
    }
}

#if CONFIG_NBL_DNS
static void seed_dns_name(const char *name, void *arg)
{
    seed_domain(arg, name);
}
#endif

static void bundle_seed(nbl_anon_t *a)
{
    nbl_anon_domain(a, C.mgmt_host, NULL, 0);
    nbl_anon_domain(a, C.sig_host, NULL, 0);
    nbl_anon_domain(a, C.stun_host, NULL, 0);
    char inst[RELAY_ADDR_CAP + 1] = "";
    nbl_relay_get_instance(inst, sizeof(inst));
    seed_url_host(a, inst);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (C.peers[i].used && C.peers[i].remote_relay[0]) {
            seed_url_host(a, C.peers[i].remote_relay);
        }
    }
    for (int i = 0; i < C.n_dr; i++) { /* routes still in effect, maybe gone from the map */
        char d[sizeof(C.dr_name[0])];
        strlcpy(d, C.dr_name[i], sizeof(d));
        d[strcspn(d, " ")] = 0; /* "example.com and more" */
        seed_domain(a, d);
    }
    for (size_t o = 0; o < C.anon_pool_len;) { /* every domain of the used and served domain routes */
        const char *d = C.anon_pool + o;
        size_t l = strnlen(d, C.anon_pool_len - o);
        seed_domain(a, d);
        o += l + 1;
    }
#if CONFIG_NBL_DNS
    nbl_dns_each_name(seed_dns_name, a); /* peers' names, DNS zones, search and match domains */
#endif
    if (a->level < NBL_ANON_STRICT) {
        return;
    }
    /* strict: the peer name and every key, also in the log's short form */
    nbl_anon_name(a, C.hostname);
    nbl_anon_key(a, C.pub_b64);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (C.peers[i].used && strlen(C.peers[i].key) == NBL_KEY_B64) {
            nbl_anon_key(a, C.peers[i].key);
        }
    }
    for (int i = 0; i < C.n_map; i++) {
        if (strlen(C.map[i].key) == NBL_KEY_B64) {
            nbl_anon_key(a, C.map[i].key);
        }
    }
}

static uint32_t anon_rnd(void)
{
    return esp_random();
}

#define BUNDLE_TXT 12288

/* Builds the zip; NULL with the reason in *why. */
static uint8_t *bundle_build(const management_BundleParameters *p, size_t *zlen, const char **why)
{
    static const char *const names[] = {"README.txt", "status.txt", "network_map.txt", "config.txt",
                                        "system.txt", "client.log"};
    enum { NF = sizeof(names) / sizeof(names[0]) };
    char *f[NF] = {0};
    size_t fl[NF] = {0};
    uint8_t *zip = NULL;
    nbl_anon_t *a = NULL;
    char *raw = NULL;
    *why = "out of memory";
    if (p->anonymize) {
        a = heap_caps_malloc_prefer(sizeof(*a), 2, MALLOC_CAP_SPIRAM, MALLOC_CAP_8BIT);
        if (!a) {
            goto out;
        }
        nbl_anon_init(a, nbl_anon_parse_level(p->anonymize_level), anon_rnd);
        bundle_seed(a);
    }
    size_t raw_cap = nbl_logcap_size() > BUNDLE_TXT ? nbl_logcap_size() : BUNDLE_TXT;
    raw = heap_caps_malloc_prefer(raw_cap, 2, MALLOC_CAP_SPIRAM, MALLOC_CAP_8BIT);
    if (!raw) {
        goto out;
    }
    size_t need = NBL_ZIP_END_NEED;
    for (int i = 0; i < NF; i++) {
        sb_t s = {raw, BUNDLE_TXT, 0};
        raw[0] = 0;
        switch (i) {
        case 0:
            sbf(&s, "NetBird debug bundle\nAnonymization level applied to this bundle: %s\n",
                !a ? "none (anonymization disabled)" : a->level == NBL_ANON_STRICT ? "strict" : "default");
            sbf(&s, "%s", BUNDLE_README);
            break;
        case 1:
            bundle_status(&s);
            break;
        case 2:
            bundle_netmap(&s);
            break;
        case 3:
            bundle_config(&s);
            break;
        case 4:
            bundle_system(&s);
            break;
        default:
            s.n = nbl_logcap_copy(raw, raw_cap);
            if (a) {
                nbl_anon_seed_wifi(a, raw, s.n); /* the Wi-Fi driver prints the SSID */
                nbl_anon_seed_keys(a, raw, s.n); /* strict: peers gone from the map */
            }
            break;
        }
        size_t cap = a ? NBL_ANON_GROWTH(s.n) : s.n + 1;
        f[i] = heap_caps_malloc_prefer(cap, 2, MALLOC_CAP_SPIRAM, MALLOC_CAP_8BIT);
        if (!f[i]) {
            goto out;
        }
        if (a) {
            /* placeholders can be longer than what they replace: a larger buffer until it all
             * fits, so that the newest log lines are not cut off */
            fl[i] = nbl_anon_text(a, raw, s.n, f[i], cap);
            for (int t = 0; t < 3 && fl[i] + 1 >= cap; t++) {
                free(f[i]);
                cap *= 2;
                f[i] = heap_caps_malloc_prefer(cap, 2, MALLOC_CAP_SPIRAM, MALLOC_CAP_8BIT);
                if (!f[i]) {
                    goto out;
                }
                fl[i] = nbl_anon_text(a, raw, s.n, f[i], cap);
            }
        } else {
            memcpy(f[i], raw, s.n);
            fl[i] = s.n;
        }
        need += nbl_zip_need(names[i], fl[i]);
    }
    free(raw);
    raw = NULL;
    if (a && a->full) {
        ESP_LOGW(TAG, "Debug bundle: an anonymizer table was full, some names or addresses may be left");
    }
    zip = heap_caps_malloc_prefer(need, 2, MALLOC_CAP_SPIRAM, MALLOC_CAP_8BIT);
    if (!zip) {
        goto out;
    }
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    nbl_zip_t z;
    nbl_zip_init(&z, zip, need, tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    for (int i = 0; i < NF; i++) {
        nbl_zip_add(&z, names[i], f[i], fl[i]);
    }
    *zlen = nbl_zip_finish(&z);
    if (!*zlen) {
        *why = "bundle does not fit";
        free(zip);
        zip = NULL;
    }
out:
    for (int i = 0; i < NF; i++) {
        free(f[i]);
    }
    free(raw);
    free(a);
    return zip;
}

static void job_run(void)
{
    const management_BundleParameters *p = &C.job.p;
    /* the build's setting wins over management's, as the official client's MDM override */
    const char *url = CONFIG_NBL_JOB_UPLOAD_URL[0] ? CONFIG_NBL_JOB_UPLOAD_URL
                      : p->upload_url[0]           ? p->upload_url
                                                   : BUNDLE_DEFAULT_URL;
    const char *why = NULL;
    if (strncmp(url, "https://", 8) != 0 || !url[8]) {
        why = "upload URL must be an https URL";
    }
    size_t zl = 0;
    uint8_t *zip = why ? NULL : bundle_build(p, &zl, &why);
    if (zip) {
        ESP_LOGI(TAG, "Debug bundle: %u bytes, uploading", (unsigned)zl);
        if (nbl_upload_start(url, C.mgmt_url, zip, zl) == 0) { /* frees zip */
            C.job.state = JOB_UPLOAD;
            return;
        }
        why = "cannot start the upload";
    }
    ESP_LOGW(TAG, "Debug bundle failed: %s", why);
    nbl_event_post(NBL_EVT_REMOTE_JOB_FAILED, NULL, "job=debug_bundle reason=%s", why);
    if (C.job.gen == C.job_gen) {
        job_answer(C.job.id, C.job.id_len, false, why, NULL);
    }
    C.job.state = JOB_NONE;
}
#endif /* CONFIG_NBL_REMOTE_JOBS */

static void job_service(int64_t now)
{
    if (!C.job_s && !C.job_unsupported && C.synced && now >= C.job_next_us && nbl_h2_free_streams(C.mgmt) > 1) {
        job_open(now);
    }
    for (int i = 0; C.job_s && i < C.n_job_refuse; i++) {
        job_answer(C.job_refuse[i].id, C.job_refuse[i].len, false, C.job_refuse[i].why, NULL);
    }
    if (C.job_s) {
        C.n_job_refuse = 0;
    }
#if CONFIG_NBL_REMOTE_JOBS
    if (C.job.state == JOB_WAIT && now >= C.job.run_at_us) {
        job_run();
    }
    nbl_upload_res_t r;
    if (C.job.state == JOB_UPLOAD && nbl_upload_poll(&r)) {
        if (r.ok) {
            nbl_event_post(NBL_EVT_REMOTE_JOB, NULL, "job=debug_bundle upload_key=%.80s", r.key);
        } else {
            nbl_event_post(NBL_EVT_REMOTE_JOB_FAILED, NULL, "job=debug_bundle reason=%.80s", r.reason);
        }
        if (C.job.gen == C.job_gen) {
            job_answer(C.job.id, C.job.id_len, r.ok, r.reason, r.key);
            ESP_LOGI(TAG, "Remote job %s", r.ok ? "done: debug bundle uploaded" : "failed");
        } else {
            ESP_LOGW(TAG, "Debug bundle job ended after its stream closed: result dropped");
        }
        C.job.state = JOB_NONE;
    }
#endif
}

/* ============================== Periodic tick ============================== */

/* The relay connection for a peer, decided as the official client does (worker_relay.go,
 * preferredRelayServer): the peer whose public key compares greater stays on its own relay, the
 * other one connects to it. -1: we have to use the peer's relay and cannot open it. */
static int peer_relay(const peer_t *p, const char *home_inst)
{
    if (strcmp(C.pub_b64, p->key) > 0 || !strcmp(p->remote_relay, home_inst)) {
        return NBL_RELAY_HOME;
    }
    return nbl_relay_open(p->remote_relay); /* also keeps it open */
}

static void update_relay(peer_t *p, const char *home_inst)
{
    int rc = peer_relay(p, home_inst);
    if (rc < 0) {
        if (!p->rconn_warned) {
            ESP_LOGW(TAG, "Peer %.8s: cannot open its relay %s (no free connection, CONFIG_NBL_RELAY_CONNS)",
                     p->key, p->remote_relay);
            p->rconn_warned = true;
        }
        return;
    }
    p->rconn_warned = false;
    if (rc != p->rconn) {
        if (rc == NBL_RELAY_HOME) {
            ESP_LOGI(TAG, "Peer %.8s: via our relay", p->key);
        } else {
            ESP_LOGI(TAG, "Peer %.8s: via its relay %s", p->key, p->remote_relay);
        }
        p->rconn = (int8_t)rc;
    }
}

static void tick(void)
{
    int64_t now = esp_timer_get_time();
    if (now - C.last_tick_us < 1000000) {
        return;
    }
    C.last_tick_us = now;
#if CONFIG_NBL_META_DETAILS
    meta_service(now);
#endif
    uint32_t missed = nbl_wg_take_missed();
    const nbl_nm_peer_t *wp = missed ? map_by_ip(missed) : NULL;
    if (wp && !peer_by_key(wp->key)) {
        peer_t *np = peer_swap_in(wp, "traffic for it");
        if (np) {
            peer_wake(np); /* offer now, lazy or not */
        }
    }

    bool relay = nbl_relay_up();
    char inst[RELAY_ADDR_CAP + 1] = "";
    if (relay) {
        nbl_relay_get_instance(inst, sizeof(inst));
    }
    int up = 0, used = 0;
    for (int i = 0; i < MAX_PEERS; i++) {
        peer_t *p = &C.peers[i];
        if (!p->used) {
            continue;
        }
        used++;
        p->up = nbl_wg_peer_up(p->wg_slot);
        up += p->up;
        if (p->up && p->idle) {
            /* the remote handshook all the same (it did not get GO_IDLE, or knows the
             * endpoint): active again, or it would never be idled, offered or relayed */
            ESP_LOGI(TAG, "Idle peer %.8s connected, active again", p->key);
            peer_wake(p);
        }
        if (relay && p->remote_known && !p->idle) {
            update_relay(p, inst); /* also while up: keeps a foreign relay open */
        }
        if (p->up) {
            continue;
        }
        if (nbl_wg_take_wanted(p->wg_slot) && p->idle) {
            ESP_LOGI(TAG, "Traffic for idle peer %.8s, reconnecting", p->key);
            peer_wake(p);
            lazy_wake_group(p);
        }
        if (p->idle) {
            continue;
        }
        /* An offline peer offers to us itself when it comes online (that resets offers), so
         * backing off only saves signal traffic for peers that stay away. */
        int shift = p->offers > 1 ? (p->offers - 1 < OFFER_MAX_SHIFT ? p->offers - 1 : OFFER_MAX_SHIFT) : 0;
        if (relay && C.sig_state == SIG_UP && nbl_h2_free_streams(C.sig) >= 2 &&
            (p->offers == 0 || now - p->last_offer_us > (OFFER_EVERY_US << shift))) {
            /* no free signal stream (a burst at start): the next tick tries again */
            if (sig_send_body(p, signalexchange_Body_Type_OFFER) == 0) {
                ESP_LOGI(TAG, "OFFER to %.8s", p->key);
                p->last_offer_us = now;
                p->offers++;
            }
        }
        if (p->remote_known && relay && !p->wg_requested && nbl_relay_conn_up(p->rconn)) {
            p->wg_requested = nbl_wg_connect(p->wg_slot) == ESP_OK; /* otherwise the next tick retries */
        }
    }
    C.st.peers_up = up;
    C.st.peers = used; /* slots change between maps too (swaps, a peer that could not be re-added) */
    C.st.peers_waiting = C.n_map > used ? C.n_map - used : 0;
    lazy_tick(now);
    int idle = 0;
    for (int i = 0; i < MAX_PEERS; i++) {
        idle += C.peers[i].used && C.peers[i].idle;
    }
    C.st.peers_idle = idle;
    C.st.peers_direct = ice_poll(now);
    croutes_pull(now);
    croutes_tick(now);
    nbl_relay_stats_t rs;
    nbl_relay_stats(&rs);
    if (relay != C.st.relay_up) {
        if (relay || !rs.last_end[0]) {
            nbl_event_post(relay ? NBL_EVT_RELAY_UP : NBL_EVT_RELAY_DOWN, NULL, "relays=%d", nbl_relay_count());
        } else {
            nbl_event_post(NBL_EVT_RELAY_DOWN, NULL, "relays=%d reason=%s", nbl_relay_count(), rs.last_end);
        }
    }
    C.st.relay_up = relay;
    C.st.relays = nbl_relay_count();
#if CONFIG_NBL_OFFLINE_REBOOT
    if (C.synced && relay) {
        offline_mark_connected();
    }
#endif
    if (C.acl_pending && nbl_acl_set(C.acl_pending, (size_t)C.acl_pending_n) == ESP_OK) {
        C.st.acl_rules = C.acl_pending_n;
        free(C.acl_pending);
        C.acl_pending = NULL;
    }

    C.st.relay_rx = rs.rx_pkts;
    C.st.relay_tx = rs.tx_pkts;
    C.st.relay_dropped = rs.dropped;
    C.st.relay_reconnects = rs.reconnects;
    C.st.relay_qfull = rs.qfull;
    C.st.relay_stall_max_ms = rs.stall_max_ms;
    strlcpy(C.st.relay_last_end, rs.last_end, sizeof(C.st.relay_last_end));
#if CONFIG_NBL_SSO
    sess_service(now);
#endif
    nbl_wg_stats_t ws;
    nbl_wg_stats(&ws);
    C.st.relay_rx_drop = ws.rx_bad;
    C.st.acl_pass = ws.acl_pass;
    C.st.acl_drop = ws.acl_drop;
    C.st.fwd_pass = ws.fwd_pass;
    st_publish();
}

/* ============================== Task ============================== */

static void wait_for_time(void)
{
    if (time(NULL) > 1700000000) {
        return;
    }
    set_state(NBL_WAIT_TIME);
#if CONFIG_NBL_SNTP
    if (!esp_sntp_enabled()) {
        esp_sntp_setoperatingmode(ESP_SNTP_OPMODE_POLL);
        esp_sntp_setservername(0, CONFIG_NBL_SNTP_SERVER);
        esp_sntp_init();
    }
#endif
    ESP_LOGI(TAG, "Waiting for a valid system time");
    while (time(NULL) < 1700000000 && !C.stop) {
        vTaskDelay(pdMS_TO_TICKS(500));
    }
}

static void session_end(void)
{
    sig_drop(); /* before the management connection: it may be shared */
    C.sig_state = SIG_IDLE;
    C.sync_s = NULL;
    C.job_s = NULL;
    C.job_gen++;
    if (C.job.state == JOB_WAIT) {
        C.job.state = JOB_NONE; /* management failed it when the stream ended */
    }
    nbl_h2_free(C.mgmt);
    C.mgmt = NULL;
#if CONFIG_NBL_SSO
    C.rn_s = NULL; /* a renewal call ended with the connection */
    if (C.rn == RN_PROVIDER) {
        C.rn = RN_NONE;
        C.rn_want = true; /* asked again in the next session */
        C.rn_next_us = 0;
    }
#endif
    /* fresh offers to every peer once the next session is up; pending answers are stale */
    for (int i = 0; i < MAX_PEERS; i++) {
        C.peers[i].offers = 0;
        C.peers[i].need_answer = false;
    }
}

/* One management session. Returns true if it applied a network map. */
static bool session(void)
{
    C.synced = false;
    C.restart = false;
    C.have_serial = false;
    C.sig_state = SIG_IDLE;
    C.sig_backoff_s = SIG_RETRY_MIN_S;
    C.meta_inflight = false; /* a SyncMeta call ends with the connection */
    C.meta_resend = false;
    C.meta_check_us = esp_timer_get_time() + META_CHECK_US;
    C.job_s = NULL;
    C.job_unsupported = false;
    C.job_next_us = 0;
    C.job_retry_us = JOB_RETRY_MIN_US;
    C.n_job_refuse = 0;
    set_state(NBL_CONNECTING);
    C.mgmt = nbl_h2_open(C.mgmt_host, C.mgmt_port, 15000);
    if (!C.mgmt) {
        set_err("Connection to management %s failed", C.mgmt_host);
        return false;
    }
    set_state(NBL_LOGIN);
    if (mgmt_get_server_key() < 0 || mgmt_login() < 0 || mgmt_start_sync() < 0) {
        session_end();
        return false;
    }
    C.st.last_error[0] = 0;
    st_publish();
    ESP_LOGI(TAG, "Login OK, sync stream open");
    while (!C.stop) {
        if (nbl_h2_run(C.mgmt, 100) < 0) {
            set_err("%s", "Management connection lost");
            break;
        }
        if (C.sync_closed) {
            set_err("%s", "Sync stream closed by server");
            break;
        }
        if (C.restart || !sig_service()) {
            break;
        }
        sig_flush_answers();
        ice_service();
        job_service(esp_timer_get_time());
        tick();
    }
    session_end();
    return C.synced;
}

#if CONFIG_NBL_SSO
static void sso_io_show(void *ctx, const char *uri, const char *code)
{
    (void)ctx;
    sso_show(uri, code);
}

static void sso_io_err(void *ctx, const char *msg)
{
    (void)ctx;
    strlcpy(C.st.last_error, msg, sizeof(C.st.last_error));
    ESP_LOGW(TAG, "%s", C.st.last_error);
    st_publish();
}

/* The device login after Login asked for it (no registration, or the login expired): shows codes
 * until a person confirms one and leaves the token in C.sso_jwt for the next Login. Returns true
 * with a token, false on stop or an error (last_error set). */
static bool sso_run(void)
{
    C.sso_needed = false;
    renew_cancel(); /* the session is gone: a renewal's code cannot extend it any more */
    if (C.rn_jwt) {
        ESP_LOGI(TAG, "Logging in with the token of the renewal");
        C.sso_jwt = C.rn_jwt; /* confirmed but not sent before the login expired: log in with it */
        C.rn_jwt = NULL;
        C.rn = RN_NONE;
        renew_status();
        return true;
    }
    C.rn = RN_NONE;
    set_state(NBL_SSO_WAIT);
    nbl_sso_io_t io = {.show = sso_io_show, .err = sso_io_err, .stop = &C.stop, .ctx = NULL};
    C.sso_jwt = nbl_sso_device_login(&C.sso, &io);
    if (C.sso_jwt) {
        ESP_LOGI(TAG, "SSO login confirmed, logging in");
    }
    return C.sso_jwt != NULL;
}
#endif

static void ctrl_task(void *arg)
{
    (void)arg;
    int backoff = RETRY_MIN_S;
    while (!C.stop) {
        wait_for_time();
        if (C.stop) {
            break;
        }
        if (session()) {
            backoff = RETRY_MIN_S; /* the session worked: retry soon */
        }
        if (C.stop) {
            break;
        }
#if CONFIG_NBL_SSO
        if (C.sso_needed && sso_run()) {
            continue; /* log in with the token right away */
        }
        if (C.stop) {
            break;
        }
#endif
        uint32_t wait_ms;
        if (C.st.state == NBL_FATAL) {
            wait_ms = FATAL_RETRY_S * 1000; /* in case the administrator fixes it */
        } else {
            set_state(NBL_RETRY_WAIT);
            wait_ms = jitter_ms(backoff);
            backoff = backoff_next(backoff, RETRY_MAX_S);
        }
        ESP_LOGI(TAG, "Next management connection in %u ms", (unsigned)wait_ms);
        for (uint32_t t = 0; t < wait_ms && !C.stop; t += 100) {
            vTaskDelay(pdMS_TO_TICKS(100));
        }
    }
    if (C.sig_inflight) { /* the connect task finishes within its 15 s timeout */
        nbl_h2_t *h = NULL;
        if (xQueueReceive(C.sig_q, &h, pdMS_TO_TICKS(30000)) == pdTRUE) {
            nbl_h2_free(h);
        }
        C.sig_inflight = false;
    }
    nbl_wg_set_croutes(NULL, 0); /* no routing peer is reachable any more */
#if CONFIG_NBL_SSO
    sso_jwt_drop(); /* a token kept for a retry */
    renew_cancel();
    jwt_wipe(&C.rn_jwt);
#endif
    set_state(NBL_IDLE);
    C.task = NULL;
    vTaskDelete(NULL);
}

/* ============================== API ============================== */

/* A start that failed after the tables were allocated: a later nbl_start() clears C. */
static void start_free(void)
{
    free(C.peers);
    free(C.map);
    C.peers = NULL;
    C.map = NULL;
    memset(C.priv, 0, sizeof(C.priv));
}

esp_err_t nbl_start(const nbl_config_t *cfg)
{
    if (s_started) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!cfg || !cfg->management_url) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_st_mu && !(s_st_mu = xSemaphoreCreateMutex())) {
        return ESP_ERR_NO_MEM;
    }
    memset(&C, 0, sizeof(C));
    if (strlen(cfg->management_url) >= sizeof(C.mgmt_url) ||
        (cfg->setup_key && strlen(cfg->setup_key) >= sizeof(C.setup_key))) {
        return ESP_ERR_INVALID_ARG;
    }
    #if CONFIG_NBL_REMOTE_JOBS
    nbl_logcap_start((size_t)CONFIG_NBL_JOB_LOG_KB * 1024); /* from here on, for debug bundles */
#endif
    strlcpy(C.mgmt_url, cfg->management_url, sizeof(C.mgmt_url));
    if (cfg->setup_key) {
        strlcpy(C.setup_key, cfg->setup_key, sizeof(C.setup_key));
    }
    if (cfg->hostname && cfg->hostname[0]) {
        strlcpy(C.hostname, cfg->hostname, sizeof(C.hostname));
    } else {
        uint8_t mac[6];
        esp_read_mac(mac, ESP_MAC_WIFI_STA);
        snprintf(C.hostname, sizeof(C.hostname), "esp32-%02x%02x%02x", mac[3], mac[4], mac[5]);
    }
    if (parse_url(C.mgmt_url, C.mgmt_host, sizeof(C.mgmt_host), &C.mgmt_port) < 0) {
        return ESP_ERR_INVALID_ARG;
    }
    /* the peer tables, in PSRAM if there is some (about 0.4 KB and 0.05 KB per entry) */
    C.peers = heap_caps_calloc_prefer(MAX_PEERS, sizeof(peer_t), 2, MALLOC_CAP_SPIRAM, MALLOC_CAP_8BIT);
    C.map = heap_caps_calloc_prefer(MAP_PEERS, sizeof(nbl_nm_peer_t), 2, MALLOC_CAP_SPIRAM, MALLOC_CAP_8BIT);
    if (!C.peers || !C.map) {
        free(C.peers);
        free(C.map);
        C.peers = NULL;
        C.map = NULL;
        return ESP_ERR_NO_MEM;
    }
    int created = 0;
    esp_err_t e = nbl_keys_load_or_create(C.priv, C.pub, &created);
    if (e != ESP_OK) {
        snprintf(C.st.last_error, sizeof(C.st.last_error), "Device key: NVS error %s, identity left unchanged",
                 esp_err_to_name(e));
        ESP_LOGE(TAG, "%s", C.st.last_error);
        set_state(NBL_FATAL);
        start_free();
        return e;
    }
    nbl_b64_enc(C.pub, 32, C.pub_b64, sizeof(C.pub_b64));
    strlcpy(C.st.pubkey, C.pub_b64, sizeof(C.st.pubkey));
    nvs_handle_t n;
    uint8_t reg = 0;
    if (nvs_open(NBL_NVS_NS, NVS_READONLY, &n) == ESP_OK) {
        nvs_get_u8(n, NBL_NVS_REG, &reg);
        nvs_close(n);
    }
    C.registered = reg == 1 && !created;
    if (!C.registered && !C.setup_key[0]) {
        ESP_LOGW(TAG, "No registration recorded and no setup key: trying a login with the stored key");
    }
    ESP_LOGI(TAG, "Key %s (%s), management %s:%d, name %s, version %s", C.pub_b64, created ? "new" : "stored",
             C.mgmt_host, C.mgmt_port, C.hostname, NBL_VERSION);

    C.sig_q = xQueueCreate(1, sizeof(nbl_h2_t *));
    if (!C.sig_q) {
        start_free();
        return ESP_ERR_NO_MEM;
    }
#if CONFIG_NBL_DNS
    nbl_dns_init();
#endif
    if (nbl_wg_init(C.priv, wg_tx) != ESP_OK) {
        vQueueDelete(C.sig_q);
        start_free();
        return ESP_FAIL;
    }
#if CONFIG_NBL_ACL_ENFORCE
    nbl_acl_enforce(true);
#else
    nbl_acl_enforce(false);
#endif
    e = nbl_relay_start(relay_rx);
    if (e != ESP_OK) {
        vQueueDelete(C.sig_q);
        start_free();
        return e;
    }
    s_started = true; /* the relay task runs: there is no second start from here on */
    st_publish();
#if CONFIG_NBL_OFFLINE_REBOOT
    offline_start();
#endif
    if (xTaskCreate(ctrl_task, "nbl_ctrl", CONFIG_NBL_CTRL_STACK, NULL, 5, &C.task) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

void nbl_stop(void)
{
    C.stop = true;
#if CONFIG_NBL_OFFLINE_REBOOT
    if (s_offline_timer) {
        esp_timer_stop(s_offline_timer);
    }
#endif
    nbl_relay_stop();
}

void nbl_get_status(nbl_status_t *out)
{
    if (!s_st_mu) {
        memset(out, 0, sizeof(*out));
        return;
    }
    xSemaphoreTake(s_st_mu, portMAX_DELAY);
    *out = s_st_pub;
    xSemaphoreGive(s_st_mu);
    out->domain_route_fwd_ips = nbl_wg_fwd_count(); /* a word, read as is */
}

esp_err_t nbl_sso_renew(void)
{
#if CONFIG_NBL_SSO
    nbl_status_t st;
    nbl_get_status(&st);
    if (!s_started || st.state != NBL_SYNCED || !st.sso_expires || st.sso_renewing) {
        return ESP_ERR_INVALID_STATE;
    }
    C.rn_request = true; /* taken by the control task within a second */
    return ESP_OK;
#else
    return ESP_ERR_NOT_SUPPORTED;
#endif
}

void nbl_forget(void)
{
    nbl_keys_erase();
}
