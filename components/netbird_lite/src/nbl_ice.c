// SPDX-License-Identifier: Apache-2.0
//
// How this agent meets pion/ice (NetBird's client, see client/internal/peer/worker_ice.go):
// - Credentials: OFFER/ANSWER payload "ufrag:pwd". Requests carry USERNAME "<their ufrag>:<our
//   ufrag>" and MESSAGE-INTEGRITY keyed with their password; responses are keyed with ours.
//   pion's UDP mux on the remote WireGuard port routes requests by that USERNAME.
// - Roles: NetBird makes the peer whose public key sorts higher the controlling agent. Both sides
//   check every candidate pair; the controlling side nominates a pair that answered with a
//   USE-CANDIDATE check. pion's controlled agent selects a nominated pair only after its own check
//   of it succeeded, so we answer every check promptly.
// - After selection pion keeps checking the pair every 4 s and gives up after 12 s without an
//   answer; NetBird then falls back to the relay. We do the same with our own keepalives, and any
//   WireGuard packet from the peer's address also counts as alive.
#include "nbl_ice.h"

#include <stdlib.h>
#include <string.h>

enum { C_WAIT, C_PROG, C_OK, C_FAIL };

typedef struct {
    uint32_t ip;
    uint16_t port;
    uint8_t type;
    uint8_t st;
    uint8_t tries;
    uint32_t prio;
    int64_t next_ms;
    uint8_t txid[12];
    char cid[NBL_CAND_ID_MAX + 1]; /* the peer's ID, or one of ours for a candidate without */
} cand_t;

typedef struct {
    int slot;
    bool controlling;
    char lufrag[NBL_ICE_UFRAG_MAX + 1], lpwd[NBL_ICE_PWD_MAX + 1];
    char rufrag[NBL_ICE_UFRAG_MAX + 1], rpwd[NBL_ICE_PWD_MAX + 1];
    char user[2 * NBL_ICE_UFRAG_MAX + 2]; /* "<rufrag>:<lufrag>" for our requests */
    char cid_host[NBL_CAND_ID_MAX + 1], cid_srflx[NBL_CAND_ID_MAX + 1]; /* ours, per session */
    uint64_t tie;
    cand_t c[NBL_ICE_MAX_CANDS];
    int nc;
    int64_t first_ok;
    int nom; /* candidate being nominated (controlling), -1 */
    uint8_t nom_tries;
    int64_t nom_next;
    uint8_t nom_txid[12];
    int sel; /* selected candidate of this session, -1 */
    bool failed;
    /* direct path, kept across sessions until it goes quiet */
    bool direct;
    uint32_t dip;
    uint16_t dport;
    uint8_t dtype;
    char dcid[NBL_CAND_ID_MAX + 1];
    int64_t last_rx, ka_next, ka_sent;
    bool ka_wait;
    uint8_t ka_txid[12];
    uint32_t rtt;
} agent_t;

static agent_t **s_a;
static int s_max;
static nbl_ice_io_t s_io;

static struct {
    bool pending;
    uint32_t ip;
    uint16_t port;
    uint8_t tries;
    int64_t next;
    uint8_t txid[12];
    bool have;
    uint32_t mip;
    uint16_t mport;
    int64_t when;
} s_srv;

int nbl_ice_init(int max, const nbl_ice_io_t *io)
{
    nbl_ice_deinit();
    s_a = calloc((size_t)max, sizeof(*s_a));
    if (!s_a) {
        return -1;
    }
    s_max = max;
    s_io = *io;
    memset(&s_srv, 0, sizeof(s_srv));
    return 0;
}

void nbl_ice_deinit(void)
{
    for (int i = 0; s_a && i < s_max; i++) {
        free(s_a[i]);
    }
    free(s_a);
    s_a = NULL;
    s_max = 0;
}

static agent_t *get(int idx)
{
    return s_a && idx >= 0 && idx < s_max ? s_a[idx] : NULL;
}

static void set_direct(agent_t *a, uint32_t ip, uint16_t port, uint8_t type, int64_t now)
{
    if (!a->direct || a->dip != ip || a->dport != port) {
        s_io.path(s_io.ctx, a->slot, ip, port);
    }
    a->direct = true;
    a->dip = ip;
    a->dport = port;
    a->dtype = type;
    a->last_rx = now;
    a->ka_next = now + NBL_ICE_KEEPALIVE_MS;
    a->failed = false;
}

static void drop_direct(agent_t *a)
{
    if (a->direct) {
        s_io.path(s_io.ctx, a->slot, 0, 0);
    }
    a->direct = false;
}

/* a candidate ID like pion's: 32 ice-chars */
static void new_cid(char out[NBL_CAND_ID_MAX + 1])
{
    static const char ch[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";
    uint8_t r[NBL_CAND_ID_MAX];
    s_io.rand(s_io.ctx, r, sizeof(r));
    for (int i = 0; i < NBL_CAND_ID_MAX; i++) {
        out[i] = ch[r[i] & 63];
    }
    out[NBL_CAND_ID_MAX] = 0;
}

static void reset_session(agent_t *a)
{
    new_cid(a->cid_host);
    new_cid(a->cid_srflx);
    a->nc = 0;
    a->first_ok = 0;
    a->nom = -1;
    a->sel = -1;
    a->failed = false;
}

static bool set_str(char *dst, size_t cap, const char *src)
{
    size_t n = src ? strlen(src) : 0;
    if (n == 0 || n >= cap) {
        return false;
    }
    memcpy(dst, src, n + 1);
    return true;
}

int nbl_ice_start(int idx, int slot, bool controlling, const char *lufrag, const char *lpwd, const char *rufrag,
                  const char *rpwd, int64_t now_ms)
{
    (void)now_ms;
    if (!s_a || idx < 0 || idx >= s_max) {
        return -1;
    }
    char lu[NBL_ICE_UFRAG_MAX + 1], lp[NBL_ICE_PWD_MAX + 1], ru[NBL_ICE_UFRAG_MAX + 1], rp[NBL_ICE_PWD_MAX + 1];
    if (!set_str(lu, sizeof(lu), lufrag) || !set_str(lp, sizeof(lp), lpwd) || !set_str(ru, sizeof(ru), rufrag) ||
        !set_str(rp, sizeof(rp), rpwd) || strchr(lu, ':') || strchr(ru, ':')) {
        return -1;
    }
    agent_t *a = s_a[idx];
    if (!a) {
        a = calloc(1, sizeof(*a));
        if (!a) {
            return -1;
        }
        s_a[idx] = a;
        s_io.rand(s_io.ctx, &a->tie, sizeof(a->tie));
        reset_session(a);
    } else if (strcmp(a->lufrag, lu) || strcmp(a->rufrag, ru) || strcmp(a->lpwd, lp) || strcmp(a->rpwd, rp)) {
        reset_session(a); /* a new session on either side; a direct path stays until it goes quiet */
    }
    a->slot = slot;
    a->controlling = controlling;
    memcpy(a->lufrag, lu, sizeof(lu));
    memcpy(a->lpwd, lp, sizeof(lp));
    memcpy(a->rufrag, ru, sizeof(ru));
    memcpy(a->rpwd, rp, sizeof(rp));
    strcpy(a->user, ru);
    strcat(a->user, ":");
    strcat(a->user, lu);
    return 0;
}

static bool usable_ip(uint32_t ip)
{
    const uint8_t *b = (const uint8_t *)&ip;
    return ip != 0 && b[0] != 0 && b[0] != 127 && b[0] < 224 && !(b[0] == 169 && b[1] == 254);
}

static int find_cand(agent_t *a, uint32_t ip, uint16_t port)
{
    for (int i = 0; i < a->nc; i++) {
        if (a->c[i].ip == ip && a->c[i].port == port) {
            return i;
        }
    }
    return -1;
}

static int add_cand(agent_t *a, uint32_t ip, uint16_t port, uint8_t type, uint32_t prio, const char *cid,
                    size_t cid_len, int64_t now)
{
    if (!usable_ip(ip) || port == 0 || type == NBL_CAND_RELAY) {
        return -1;
    }
    int i = find_cand(a, ip, port);
    if (i >= 0) {
        if (prio > a->c[i].prio) {
            a->c[i].prio = prio;
        }
        if (cid_len && a->c[i].type == NBL_CAND_PRFLX && type != NBL_CAND_PRFLX) {
            /* signaled after we learned it from a check: the peer's own ID and type win */
            memcpy(a->c[i].cid, cid, cid_len);
            a->c[i].cid[cid_len] = 0;
            a->c[i].type = type;
        }
        return i;
    }
    if (a->nc >= NBL_ICE_MAX_CANDS) {
        return -1;
    }
    cand_t *c = &a->c[a->nc];
    memset(c, 0, sizeof(*c));
    c->ip = ip;
    c->port = port;
    c->type = type;
    c->prio = prio;
    c->st = C_WAIT;
    c->next_ms = now;
    if (cid_len && nbl_cand_id_ok(cid, cid_len)) {
        memcpy(c->cid, cid, cid_len);
        c->cid[cid_len] = 0;
    } else {
        new_cid(c->cid); /* pion gives every candidate an ID, peer-reflexive ones too */
    }
    return a->nc++;
}

void nbl_ice_add_cand(int idx, const nbl_cand_t *c, int64_t now_ms)
{
    agent_t *a = get(idx);
    if (a) {
        add_cand(a, c->ip, c->port, (uint8_t)c->type, c->priority, c->cid, strlen(c->cid), now_ms);
    }
}

void nbl_ice_stop(int idx)
{
    agent_t *a = get(idx);
    if (a) {
        drop_direct(a);
        free(a);
        s_a[idx] = NULL;
    }
}

void nbl_ice_set_slot(int idx, int slot)
{
    agent_t *a = get(idx);
    if (a) {
        a->slot = slot;
        if (a->direct) { /* the re-added WireGuard peer starts on the relay */
            s_io.path(s_io.ctx, slot, a->dip, a->dport);
        }
    }
}

/* "<our cid>:<their cid>": every check leaves from our host candidate (one socket) */
static void make_pair_id(const agent_t *a, const char *rcid, char out[2 * NBL_CAND_ID_MAX + 2])
{
    strcpy(out, a->cid_host);
    strcat(out, ":");
    strcat(out, rcid);
}

static void send_check(agent_t *a, uint32_t ip, uint16_t port, const char *rcid, bool use_cand,
                       uint8_t txid[12])
{
    s_io.rand(s_io.ctx, txid, 12);
    char pid[2 * NBL_CAND_ID_MAX + 2];
    make_pair_id(a, rcid, pid);
    nbl_stun_req_t r = {.username = a->user, .key = a->rpwd, .priority = NBL_ICE_PRIO_PRFLX,
                        .controlling = a->controlling, .tiebreaker = a->tie, .use_candidate = use_cand,
                        .pair_id = pid};
    memcpy(r.txid, txid, 12);
    uint8_t b[NBL_STUN_MAX];
    int n = nbl_stun_build_request(b, sizeof(b), &r);
    if (n > 0) {
        s_io.send(s_io.ctx, ip, port, b, (size_t)n);
    }
}

static void select_cand(agent_t *a, int i, int64_t now)
{
    a->sel = i;
    a->nom = -1;
    a->c[i].st = C_OK;
    set_direct(a, a->c[i].ip, a->c[i].port, a->c[i].type, now);
    strcpy(a->dcid, a->c[i].cid);
}

static void on_request(const uint8_t *buf, size_t len, const nbl_stun_msg_t *m, uint32_t ip, uint16_t port,
                       int64_t now)
{
    if (!m->username || !m->has_integrity || (m->has_fingerprint && !m->fingerprint_ok)) {
        return;
    }
    const uint8_t *colon = memchr(m->username, ':', m->username_len);
    if (!colon) {
        return;
    }
    size_t ul = (size_t)(colon - m->username), rl = m->username_len - ul - 1;
    for (int i = 0; i < s_max; i++) {
        agent_t *a = s_a[i];
        if (!a || strlen(a->lufrag) != ul || memcmp(a->lufrag, m->username, ul)) {
            continue;
        }
        if (strlen(a->rufrag) != rl || memcmp(a->rufrag, colon + 1, rl) || !nbl_stun_check_integrity(buf, len, m, a->lpwd)) {
            return;
        }
        /* an unknown address is a peer-reflexive candidate, named like pion does: after the source
         * candidate in the sender's CANDIDATE-PAIR-ID */
        const uint8_t *src = m->pair_id;
        const uint8_t *sc = src ? memchr(src, ':', m->pair_id_len) : NULL;
        size_t sl = sc ? (size_t)(sc - src) : 0;
        if (sl && !nbl_cand_id_ok((const char *)src, sl)) {
            sl = 0;
        }
        int ci = add_cand(a, ip, port, NBL_CAND_PRFLX, m->has_priority ? m->priority : NBL_ICE_PRIO_PRFLX,
                          (const char *)src, sl, now);
        char pid[2 * NBL_CAND_ID_MAX + 2];
        bool to_direct = a->direct && a->dip == ip && a->dport == port;
        make_pair_id(a, ci >= 0 ? a->c[ci].cid : to_direct ? a->dcid : "", pid);
        uint8_t out[NBL_STUN_MAX];
        int n = nbl_stun_build_response(out, sizeof(out), m->txid, ip, port, a->lpwd,
                                        ci >= 0 || to_direct ? pid : NULL);
        if (n > 0) {
            s_io.send(s_io.ctx, ip, port, out, (size_t)n);
        }
        if (to_direct) {
            a->last_rx = now;
        }
        /* triggered check towards the sender */
        if (ci < 0) {
            return;
        }
        cand_t *c = &a->c[ci];
        if (c->st == C_WAIT || c->st == C_FAIL) { /* an outstanding check keeps its transaction */
            c->st = C_WAIT;
            c->next_ms = now;
            if (c->tries >= NBL_ICE_CHECK_TRIES) {
                c->tries = NBL_ICE_CHECK_TRIES - 3; /* the peer is alive: a few more tries */
            }
        }
        if (m->use_candidate && !a->controlling) {
            select_cand(a, ci, now);
        }
        return;
    }
}

static void on_response(const uint8_t *buf, size_t len, const nbl_stun_msg_t *m, uint32_t ip, uint16_t port,
                        int64_t now)
{
    if (s_srv.pending && !memcmp(m->txid, s_srv.txid, 12)) {
        if (ip == s_srv.ip && port == s_srv.port && m->has_mapped) {
            s_srv.pending = false;
            s_srv.have = true;
            s_srv.mip = m->mapped_ip;
            s_srv.mport = m->mapped_port;
            s_srv.when = now;
        }
        return;
    }
    if (m->has_fingerprint && !m->fingerprint_ok) {
        return;
    }
    for (int i = 0; i < s_max; i++) {
        agent_t *a = s_a[i];
        if (!a) {
            continue;
        }
        if (a->direct && a->ka_wait && !memcmp(m->txid, a->ka_txid, 12)) {
            if (ip == a->dip && port == a->dport && nbl_stun_check_integrity(buf, len, m, a->rpwd)) {
                a->last_rx = now;
                a->rtt = (uint32_t)(now - a->ka_sent);
                a->ka_wait = false;
            }
            return;
        }
        if (a->nom >= 0 && !memcmp(m->txid, a->nom_txid, 12)) {
            cand_t *c = &a->c[a->nom];
            if (ip == c->ip && port == c->port && nbl_stun_check_integrity(buf, len, m, a->rpwd)) {
                select_cand(a, a->nom, now);
            }
            return;
        }
        for (int k = 0; k < a->nc; k++) {
            cand_t *c = &a->c[k];
            if (c->st != C_OK && c->tries && !memcmp(m->txid, c->txid, 12)) {
                if (ip == c->ip && port == c->port && nbl_stun_check_integrity(buf, len, m, a->rpwd)) {
                    c->st = C_OK;
                    if (a->direct && a->dip == ip && a->dport == port) {
                        a->last_rx = now;
                    }
                    if (!a->first_ok) {
                        a->first_ok = now;
                    }
                }
                return;
            }
        }
    }
}

void nbl_ice_input(const uint8_t *buf, size_t len, uint32_t ip, uint16_t port, int64_t now_ms)
{
    nbl_stun_msg_t m;
    if (!s_a || nbl_stun_parse(buf, len, &m) < 0) {
        return;
    }
    if (m.type == NBL_STUN_BIND_REQ) {
        on_request(buf, len, &m, ip, port, now_ms);
    } else if (m.type == NBL_STUN_BIND_OK) {
        on_response(buf, len, &m, ip, port, now_ms);
    }
}

void nbl_ice_seen(uint32_t ip, uint16_t port, int64_t now_ms)
{
    for (int i = 0; s_a && i < s_max; i++) {
        agent_t *a = s_a[i];
        if (a && a->direct && a->dip == ip && a->dport == port) {
            a->last_rx = now_ms;
        }
    }
}

static int best_ok(agent_t *a)
{
    int best = -1;
    for (int i = 0; i < a->nc; i++) {
        if (a->c[i].st == C_OK && (best < 0 || a->c[i].prio > a->c[best].prio)) {
            best = i;
        }
    }
    return best;
}

static void tick_agent(agent_t *a, int64_t now)
{
    if (a->direct && now - a->last_rx > NBL_ICE_DEAD_MS) {
        drop_direct(a);
        a->sel = -1;
        a->failed = true;
    }
    if (a->direct && now >= a->ka_next) {
        a->ka_sent = now;
        a->ka_wait = true;
        a->ka_next = now + NBL_ICE_KEEPALIVE_MS;
        send_check(a, a->dip, a->dport, a->dcid, false, a->ka_txid);
    }
    if (a->sel >= 0) {
        return;
    }
    bool pending = false;
    for (int i = 0; i < a->nc; i++) {
        cand_t *c = &a->c[i];
        if ((c->st == C_WAIT || c->st == C_PROG) && now >= c->next_ms) {
            if (c->tries >= NBL_ICE_CHECK_TRIES) {
                c->st = C_FAIL;
                continue;
            }
            c->tries++;
            c->st = C_PROG;
            c->next_ms = now + NBL_ICE_CHECK_MS;
            send_check(a, c->ip, c->port, c->cid, false, c->txid);
        }
        pending |= c->st == C_WAIT || c->st == C_PROG;
    }
    if (a->controlling) {
        if (a->nom < 0 && a->first_ok && (now - a->first_ok >= NBL_ICE_NOMINATE_WAIT || !pending)) {
            a->nom = best_ok(a);
            a->nom_tries = 0;
            a->nom_next = now;
        }
        if (a->nom >= 0 && now >= a->nom_next) {
            if (a->nom_tries >= 10) {
                a->c[a->nom].st = C_FAIL;
                a->nom = -1;
                a->first_ok = best_ok(a) >= 0 ? now : 0;
            } else {
                a->nom_tries++;
                a->nom_next = now + NBL_ICE_CHECK_MS;
                send_check(a, a->c[a->nom].ip, a->c[a->nom].port, a->c[a->nom].cid, true, a->nom_txid);
            }
        }
    }
    if (a->nc > 0 && !pending && a->nom < 0 && best_ok(a) < 0 && !a->direct) {
        a->failed = true;
    }
}

void nbl_ice_tick(int64_t now_ms)
{
    for (int i = 0; s_a && i < s_max; i++) {
        if (s_a[i]) {
            tick_agent(s_a[i], now_ms);
        }
    }
    if (s_srv.pending && now_ms >= s_srv.next) {
        if (s_srv.tries >= 6) {
            s_srv.pending = false;
            return;
        }
        nbl_stun_req_t r = {0};
        memcpy(r.txid, s_srv.txid, 12);
        uint8_t b[NBL_STUN_HDR];
        int n = nbl_stun_build_request(b, sizeof(b), &r);
        if (n > 0) {
            s_io.send(s_io.ctx, s_srv.ip, s_srv.port, b, (size_t)n);
        }
        s_srv.next = now_ms + (250 << s_srv.tries);
        s_srv.tries++;
    }
}

void nbl_ice_get(int idx, nbl_ice_state_t *st)
{
    memset(st, 0, sizeof(*st));
    agent_t *a = get(idx);
    if (!a) {
        return;
    }
    st->started = true;
    st->direct = a->direct;
    st->ip = a->dip;
    st->port = a->dport;
    st->type = a->dtype;
    st->failed = a->failed;
    st->rtt_ms = a->rtt;
    st->n_cands = a->nc;
    strcpy(st->cid_host, a->cid_host);
    strcpy(st->cid_srflx, a->cid_srflx);
}

void nbl_ice_stun_query(uint32_t ip, uint16_t port, int64_t now_ms)
{
    if (!s_a || s_srv.pending) {
        return;
    }
    s_srv.pending = true;
    s_srv.ip = ip;
    s_srv.port = port;
    s_srv.tries = 0;
    s_srv.next = now_ms;
    s_io.rand(s_io.ctx, s_srv.txid, 12);
}

bool nbl_ice_srflx(uint32_t *ip, uint16_t *port, int64_t now_ms, int64_t *age_ms)
{
    if (!s_srv.have) {
        return false;
    }
    *ip = s_srv.mip;
    *port = s_srv.mport;
    if (age_ms) {
        *age_ms = now_ms - s_srv.when;
    }
    return true;
}
