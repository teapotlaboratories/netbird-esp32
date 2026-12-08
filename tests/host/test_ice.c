// SPDX-License-Identifier: Apache-2.0
// ICE agent (src/nbl_ice.c): two agents of one table talk to each other over a simulated network
// (peer 0 at A, peer 1 at B), so both roles, nomination, keepalives and the fallback to the relay
// run end to end.
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nbl_ice.h"

static int checks, fails;
#define CHECK(cond) do { checks++; if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

#define QMAX 256
typedef struct {
    uint32_t sip, dip;
    uint16_t sport, dport;
    size_t len;
    uint8_t b[NBL_STUN_MAX];
} pkt_t;
static pkt_t q[QMAX];
static int qn;
static bool drop_all;
static int bad_pair_ids; /* checks or responses whose CANDIDATE-PAIR-ID is not "<cid>:<cid>" */
static uint32_t A, B, S;
static const uint16_t AP = 51820, BP = 40000, SP = 3478;

static struct {
    int slot;
    uint32_t ip;
    uint16_t port;
    int calls;
} path[8];

static void io_send(void *ctx, uint32_t ip, uint16_t port, const uint8_t *buf, size_t len)
{
    (void)ctx;
    nbl_stun_msg_t m;
    if (ip != S && (nbl_stun_parse(buf, len, &m) != 0 || !m.pair_id)) {
        bad_pair_ids++;
    } else if (ip != S) {
        const uint8_t *col = memchr(m.pair_id, ':', m.pair_id_len);
        size_t l1 = col ? (size_t)(col - m.pair_id) : 0;
        if (!col || !nbl_cand_id_ok((const char *)m.pair_id, l1) ||
            !nbl_cand_id_ok((const char *)col + 1, m.pair_id_len - l1 - 1)) {
            bad_pair_ids++;
        }
    }
    if (drop_all || qn >= QMAX || len > NBL_STUN_MAX) {
        return;
    }
    pkt_t *p = &q[qn++];
    /* the destination tells who sent it: A talks to B and S, B talks to A */
    p->sip = ip == A ? B : A;
    p->sport = ip == A ? BP : AP;
    p->dip = ip;
    p->dport = port;
    p->len = len;
    memcpy(p->b, buf, len);
}

static void io_path(void *ctx, int slot, uint32_t ip, uint16_t port)
{
    (void)ctx;
    path[slot].slot = slot;
    path[slot].ip = ip;
    path[slot].port = port;
    path[slot].calls++;
}

static void io_rand(void *ctx, void *buf, size_t len)
{
    (void)ctx;
    for (size_t i = 0; i < len; i++) {
        ((uint8_t *)buf)[i] = (uint8_t)rand();
    }
}

static int64_t now;

/* delivers queued packets; the STUN server S answers with the sender's address */
static void pump(void)
{
    for (int round = 0; round < 8 && qn; round++) {
        pkt_t cur[QMAX];
        int n = qn;
        memcpy(cur, q, sizeof(pkt_t) * (size_t)n);
        qn = 0;
        for (int i = 0; i < n; i++) {
            pkt_t *p = &cur[i];
            if (p->dip == S) {
                nbl_stun_msg_t m;
                if (nbl_stun_parse(p->b, p->len, &m) == 0) {
                    uint8_t r[NBL_STUN_MAX];
                    uint32_t mapped = inet_addr("203.0.113.9");
                    int rl = nbl_stun_build_response(r, sizeof(r), m.txid, mapped, 61000, NULL, NULL);
                    nbl_ice_input(r, (size_t)rl, S, SP, now);
                }
                continue;
            }
            nbl_ice_input(p->b, p->len, p->sip, p->sport, now);
        }
    }
}

static void run(int ms)
{
    for (int t = 0; t < ms; t += 50) {
        now += 50;
        nbl_ice_tick(now);
        pump();
    }
}

static const char *PA = "passwordA_passwordA_passwordA_12", *PB = "passwordB_passwordB_passwordB_12";

static void setup(const char *a_rpwd)
{
    nbl_ice_io_t io = {io_send, io_path, io_rand, NULL};
    CHECK(nbl_ice_init(2, &io) == 0);
    memset(path, 0, sizeof(path));
    qn = 0;
    drop_all = false;
    /* peer 0 (us at A, controlling) talks to B; peer 1 (us at B, controlled) talks to A */
    CHECK(nbl_ice_start(0, 5, true, "ufragAAAAAAAAAAA", PA, "ufragBBBBBBBBBBB", a_rpwd, now) == 0);
    CHECK(nbl_ice_start(1, 6, false, "ufragBBBBBBBBBBB", PB, "ufragAAAAAAAAAAA", PA, now) == 0);
    nbl_cand_t cb = {.type = NBL_CAND_HOST, .priority = NBL_ICE_PRIO_HOST, .ip = B, .port = BP};
    nbl_cand_t ca = {.type = NBL_CAND_HOST, .priority = NBL_ICE_PRIO_HOST, .ip = A, .port = AP};
    nbl_ice_add_cand(0, &cb, now);
    nbl_ice_add_cand(1, &ca, now);
}

static void test_connect_and_fallback(void)
{
    setup(PB);
    run(2000);
    nbl_ice_state_t s0, s1;
    nbl_ice_get(0, &s0);
    nbl_ice_get(1, &s1);
    CHECK(s0.direct && s0.ip == B && s0.port == BP);
    CHECK(s1.direct && s1.ip == A && s1.port == AP);
    CHECK(path[5].ip == B && path[5].port == BP && path[5].calls == 1);
    CHECK(path[6].ip == A && path[6].port == AP && path[6].calls == 1);
    /* keepalives keep it up for a long time */
    run(60000);
    nbl_ice_get(0, &s0);
    nbl_ice_get(1, &s1);
    CHECK(s0.direct && s1.direct && path[5].calls == 1 && path[6].calls == 1);
    /* the same credentials again (a repeated offer) change nothing */
    CHECK(nbl_ice_start(0, 5, true, "ufragAAAAAAAAAAA", PA, "ufragBBBBBBBBBBB", PB, now) == 0);
    run(1000);
    nbl_ice_get(0, &s0);
    CHECK(s0.direct && path[5].calls == 1);
    /* the path goes silent: both sides fall back to the relay */
    drop_all = true;
    run(NBL_ICE_DEAD_MS + 1000);
    nbl_ice_get(0, &s0);
    nbl_ice_get(1, &s1);
    CHECK(!s0.direct && s0.failed && path[5].ip == 0);
    CHECK(!s1.direct && s1.failed && path[6].ip == 0);
    nbl_ice_deinit();
}

static void test_wrong_password(void)
{
    setup("not-the-password");
    run(8000);
    nbl_ice_state_t s0, s1;
    nbl_ice_get(0, &s0);
    nbl_ice_get(1, &s1);
    /* the controlling side's checks fail, so it never nominates: nobody switches */
    CHECK(!s0.direct && !s1.direct && path[5].calls == 0 && path[6].calls == 0);
    CHECK(s0.failed);
    nbl_ice_deinit();
}

static void test_wireguard_keeps_alive(void)
{
    setup(PB);
    run(2000);
    /* STUN lost, but WireGuard packets keep arriving: the path stays */
    drop_all = true;
    for (int t = 0; t < 30000; t += 1000) {
        run(1000);
        nbl_ice_seen(B, BP, now);
    }
    nbl_ice_state_t s0;
    nbl_ice_get(0, &s0);
    CHECK(s0.direct);
    nbl_ice_deinit();
}

static void test_stun_server(void)
{
    setup(PB);
    uint32_t ip;
    uint16_t port;
    CHECK(!nbl_ice_srflx(&ip, &port, now, NULL));
    nbl_ice_stun_query(S, SP, now);
    run(500);
    int64_t age;
    CHECK(nbl_ice_srflx(&ip, &port, now, &age) && ip == inet_addr("203.0.113.9") && port == 61000 && age < 500);
    nbl_ice_deinit();
}

/* Peer 1 learns A only from A's checks (no signaled candidate): the peer-reflexive candidate is
 * named after the source in A's CANDIDATE-PAIR-ID, which is peer 0's host candidate ID. */
static void test_prflx_named_by_pair_id(void)
{
    nbl_ice_io_t io = {io_send, io_path, io_rand, NULL};
    CHECK(nbl_ice_init(2, &io) == 0);
    memset(path, 0, sizeof(path));
    qn = 0;
    drop_all = false;
    bad_pair_ids = 0;
    CHECK(nbl_ice_start(0, 5, true, "ufragAAAAAAAAAAA", PA, "ufragBBBBBBBBBBB", PB, now) == 0);
    CHECK(nbl_ice_start(1, 6, false, "ufragBBBBBBBBBBB", PB, "ufragAAAAAAAAAAA", PA, now) == 0);
    nbl_cand_t cb = {.type = NBL_CAND_HOST, .priority = NBL_ICE_PRIO_HOST, .ip = B, .port = BP,
                     .cid = "PeerBhostCandidate0123456789abcd"};
    nbl_ice_add_cand(0, &cb, now);
    run(2000);
    nbl_ice_state_t s0, s1;
    nbl_ice_get(0, &s0);
    nbl_ice_get(1, &s1);
    CHECK(s0.direct && s1.direct && s1.type == NBL_CAND_PRFLX && s1.ip == A);
    CHECK(strlen(s0.cid_host) == NBL_CAND_ID_MAX && strcmp(s0.cid_host, s0.cid_srflx));
    CHECK(bad_pair_ids == 0);
    /* the prflx candidate now carries A's host ID: signaling the same candidate later keeps one entry */
    nbl_cand_t ca = {.type = NBL_CAND_HOST, .priority = NBL_ICE_PRIO_HOST, .ip = A, .port = AP};
    strcpy(ca.cid, s0.cid_host);
    nbl_ice_add_cand(1, &ca, now);
    nbl_ice_get(1, &s1);
    CHECK(s1.n_cands == 1);
    nbl_ice_deinit();
}

static void test_bad_input(void)
{
    setup(PB);
    CHECK(nbl_ice_start(0, 5, true, "", PA, "x", PB, now) == -1);
    CHECK(nbl_ice_start(0, 5, true, "a:b", PA, "x", PB, now) == -1);
    CHECK(nbl_ice_start(7, 5, true, "a", PA, "x", PB, now) == -1);
    nbl_cand_t junk = {.type = NBL_CAND_HOST, .priority = 1, .ip = inet_addr("127.0.0.1"), .port = 1};
    nbl_ice_add_cand(0, &junk, now);
    junk.ip = inet_addr("224.0.0.1");
    nbl_ice_add_cand(0, &junk, now);
    nbl_ice_state_t s0;
    nbl_ice_get(0, &s0);
    CHECK(s0.n_cands == 1);
    uint8_t garbage[64] = {0, 1, 0, 0x2c, 0x21, 0x12, 0xa4, 0x42};
    nbl_ice_input(garbage, sizeof(garbage), B, BP, now);
    nbl_ice_deinit();
}

int main(void)
{
    A = inet_addr("192.168.7.192");
    B = inet_addr("192.168.7.10");
    S = inet_addr("198.51.100.1");
    srand(1);
    test_connect_and_fallback();
    CHECK(bad_pair_ids == 0);
    test_wrong_password();
    test_wireguard_keeps_alive();
    test_stun_server();
    test_prflx_named_by_pair_id();
    test_bad_input();
    printf("test_ice: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
