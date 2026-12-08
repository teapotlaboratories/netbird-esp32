// SPDX-License-Identifier: Apache-2.0
// STUN codec and ICE candidate strings (src/nbl_stun.c): RFC 5769 test vectors, round trips of
// the messages netbird-lite builds, and candidates in the form pion/ice marshals them.
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "nbl_stun.h"

static int checks, fails;
#define CHECK(cond) do { checks++; if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

static size_t unhex(const char *h, uint8_t *out)
{
    size_t n = 0;
    for (; h[0] && h[1]; h += 2) {
        unsigned v;
        sscanf(h, "%2x", &v);
        out[n++] = (uint8_t)v;
    }
    return n;
}

static void test_primitives(void)
{
    uint8_t d[20], e[20];
    nbl_sha1((const uint8_t *)"abc", 3, d);
    unhex("a9993e364706816aba3e25717850c26c9cd0d89d", e);
    CHECK(!memcmp(d, e, 20));
    /* 56 bytes: the padding crosses into a second block */
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    nbl_sha1((const uint8_t *)two, strlen(two), d);
    unhex("84983e441c3bd26ebaae4aa1f95129e5e54670f1", e);
    CHECK(!memcmp(d, e, 20));
    /* RFC 2202 test case 2 */
    nbl_hmac_sha1((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, d);
    unhex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", e);
    CHECK(!memcmp(d, e, 20));
    CHECK(nbl_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u);
}

static void test_rfc5769(void)
{
    const char *pwd = "VOkJxbRl1RmTxUk/WvJxBt";
    uint8_t b[256];
    size_t n = unhex("000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74002400046e"
                     "0001ff80290008932ff9b151263b36000600096576746a3a68367659202020000800149aeaa70cbfd8cb56781e"
                     "f2b5b2d3f249c1b571a280280004e57a3bcf",
                     b);
    nbl_stun_msg_t m;
    CHECK(nbl_stun_is(b, n));
    CHECK(nbl_stun_parse(b, n, &m) == 0);
    CHECK(m.type == NBL_STUN_BIND_REQ);
    CHECK(m.username_len == 9 && !memcmp(m.username, "evtj:h6vY", 9));
    CHECK(m.has_priority && m.priority == 0x6e0001ff);
    CHECK(m.has_controlled && !m.has_controlling && m.tiebreaker == 0x932ff9b151263b36ULL);
    CHECK(m.has_fingerprint && m.fingerprint_ok);
    CHECK(nbl_stun_check_integrity(b, n, &m, pwd));
    CHECK(!nbl_stun_check_integrity(b, n, &m, "wrong"));
    b[30] ^= 1; /* inside SOFTWARE: integrity and fingerprint must fail */
    CHECK(nbl_stun_parse(b, n, &m) == 0 && !m.fingerprint_ok && !nbl_stun_check_integrity(b, n, &m, pwd));

    n = unhex("0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000080001a147e112a6"
              "43000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96",
              b);
    CHECK(nbl_stun_parse(b, n, &m) == 0);
    CHECK(m.type == NBL_STUN_BIND_OK && m.has_mapped && m.mapped_port == 32853);
    CHECK(m.mapped_ip == inet_addr("192.0.2.1"));
    CHECK(m.fingerprint_ok && nbl_stun_check_integrity(b, n, &m, pwd));
}

static void test_roundtrip(void)
{
    uint8_t b[NBL_STUN_MAX];
    nbl_stun_req_t r = {.username = "remoteUfrag:localUfrag", .key = "remotepassword0123456789abcdefgh",
                        .priority = NBL_ICE_PRIO_PRFLX, .controlling = true, .tiebreaker = 0x0102030405060708ULL,
                        .use_candidate = true};
    memcpy(r.txid, "0123456789ab", 12);
    int n = nbl_stun_build_request(b, sizeof(b), &r);
    CHECK(n > 0 && n % 4 == 0);
    nbl_stun_msg_t m;
    CHECK(nbl_stun_parse(b, (size_t)n, &m) == 0);
    CHECK(m.type == NBL_STUN_BIND_REQ && !memcmp(m.txid, "0123456789ab", 12));
    CHECK(m.username_len == strlen(r.username) && !memcmp(m.username, r.username, m.username_len));
    CHECK(m.use_candidate && m.has_controlling && m.tiebreaker == r.tiebreaker);
    CHECK(m.has_priority && m.priority == NBL_ICE_PRIO_PRFLX);
    CHECK(m.fingerprint_ok && nbl_stun_check_integrity(b, (size_t)n, &m, r.key));
    CHECK(nbl_stun_build_request(b, 40, &r) == -1); /* does not fit */

    /* CANDIDATE-PAIR-ID after FINGERPRINT, as pion sends it: both checks still hold */
    r.pair_id = "abcDEF0123+/abcDEF0123+/abcDEF01:Zyx987";
    n = nbl_stun_build_request(b, sizeof(b), &r);
    CHECK(n > 0 && n % 4 == 0 && nbl_stun_parse(b, (size_t)n, &m) == 0);
    CHECK(m.fingerprint_ok && nbl_stun_check_integrity(b, (size_t)n, &m, r.key));
    CHECK(m.pair_id_len == strlen(r.pair_id) && !memcmp(m.pair_id, r.pair_id, m.pair_id_len));
    CHECK(b[n - 44] == 0x81 && b[n - 43] == 0x00); /* the last attribute: 4 + 40 bytes */
    r.pair_id = NULL;

    /* plain server binding: no attributes at all */
    nbl_stun_req_t s = {0};
    n = nbl_stun_build_request(b, sizeof(b), &s);
    CHECK(n == NBL_STUN_HDR && nbl_stun_parse(b, (size_t)n, &m) == 0 && !m.has_fingerprint);

    n = nbl_stun_build_response(b, sizeof(b), r.txid, inet_addr("192.168.7.192"), 51820, "localpw", "a:b");
    CHECK(n > 0 && nbl_stun_parse(b, (size_t)n, &m) == 0 && m.pair_id_len == 3 && m.fingerprint_ok &&
          nbl_stun_check_integrity(b, (size_t)n, &m, "localpw"));
    n = nbl_stun_build_response(b, sizeof(b), r.txid, inet_addr("192.168.7.192"), 51820, "localpw", NULL);
    CHECK(n > 0 && nbl_stun_parse(b, (size_t)n, &m) == 0);
    CHECK(m.type == NBL_STUN_BIND_OK && m.has_mapped && m.mapped_port == 51820);
    CHECK(m.mapped_ip == inet_addr("192.168.7.192"));
    CHECK(m.fingerprint_ok && nbl_stun_check_integrity(b, (size_t)n, &m, "localpw"));

    /* NetBird's pion appends CANDIDATE-PAIR-ID (0x8100) after FINGERPRINT: still valid */
    {
        uint8_t t[NBL_STUN_MAX];
        memcpy(t, b, (size_t)n);
        const char *id = "1234567890:0987654321";
        size_t il = strlen(id), pad = (il + 3) & ~(size_t)3;
        t[n] = 0x81;
        t[n + 1] = 0x00;
        t[n + 2] = 0;
        t[n + 3] = (uint8_t)il;
        memset(t + n + 4, 0, pad);
        memcpy(t + n + 4, id, il);
        size_t tl = (size_t)n + 4 + pad;
        t[2] = (uint8_t)((tl - NBL_STUN_HDR) >> 8);
        t[3] = (uint8_t)(tl - NBL_STUN_HDR);
        CHECK(nbl_stun_parse(t, tl, &m) == 0 && m.fingerprint_ok && m.has_mapped && m.pair_id_len == il);
        CHECK(nbl_stun_check_integrity(t, tl, &m, "localpw"));
    }

    /* malformed: bad length, attribute overrun, truncated */
    uint8_t c[NBL_STUN_MAX];
    memcpy(c, b, (size_t)n);
    c[3] ^= 4;
    CHECK(nbl_stun_parse(c, (size_t)n, &m) == -1);
    memcpy(c, b, (size_t)n);
    c[NBL_STUN_HDR + 3] = 200; /* XOR-MAPPED-ADDRESS length past the end */
    CHECK(nbl_stun_parse(c, (size_t)n, &m) == -1);
    CHECK(nbl_stun_parse(b, (size_t)n - 4, &m) == -1);
    CHECK(!nbl_stun_is((const uint8_t *)"\x01\x00\x00\x00", 4));
    uint8_t wg[32] = {1, 0, 0, 0};
    CHECK(!nbl_stun_is(wg, sizeof(wg)));
}

static void test_candidates(void)
{
    nbl_cand_t c;
    const char *h = "2130706431 1 udp 2130706431 192.168.7.10 51820 typ host";
    CHECK(nbl_cand_parse(h, strlen(h), &c) == 0);
    CHECK(c.type == NBL_CAND_HOST && c.port == 51820 && c.ip == inet_addr("192.168.7.10"));
    CHECK(c.priority == 2130706431u);
    const char *s = "candidate:3 1 UDP 1694498815 203.0.113.5 40123 typ srflx raddr 192.168.7.10 rport 51820";
    CHECK(nbl_cand_parse(s, strlen(s), &c) == 0 && c.type == NBL_CAND_SRFLX && c.port == 40123);
    CHECK(c.rel_port == 51820 && !c.cid[0]);
    /* pion's extensions as NetBird v0.85 sends them */
    const char *x = "1 1 udp 1694498815 186.247.40.58 51820 typ srflx raddr 192.168.7.228 rport 51820 ufrag "
                    "uWsHQwXPJbXSdHvb cid WT3cRwNHIUeupBsV2b2b2HqZE4p4SJmE";
    CHECK(nbl_cand_parse(x, strlen(x), &c) == 0 && !strcmp(c.cid, "WT3cRwNHIUeupBsV2b2b2HqZE4p4SJmE"));
    const char *xh = "2 1 udp 2130706431 192.168.7.228 51820 typ host generation 0 cid a+b/1";
    CHECK(nbl_cand_parse(xh, strlen(xh), &c) == 0 && !strcmp(c.cid, "a+b/1") && c.rel_port == 0);
    const char *xbad = "2 1 udp 2130706431 192.168.7.228 51820 typ host cid bad-id"; /* ignored, still usable */
    CHECK(nbl_cand_parse(xbad, strlen(xbad), &c) == 0 && !c.cid[0]);
    CHECK(nbl_cand_id_ok("abcdefghijklmnopqrstuvwxyz012345", 32) && !nbl_cand_id_ok("abcdefghijklmnopqrstuvwxyz0123456", 33));
    CHECK(!nbl_cand_id_ok("", 0) && !nbl_cand_id_ok("a:b", 3));
    const char *e = " 1 udp 1 10.0.0.1 1 typ prflx"; /* empty foundation */
    CHECK(nbl_cand_parse(e, strlen(e), &c) == 0 && c.type == NBL_CAND_PRFLX);
    const char *v6 = "1 1 udp 2130706431 fd00::1 51820 typ host";
    CHECK(nbl_cand_parse(v6, strlen(v6), &c) == 1);
    const char *tcp = "1 1 tcp 2130706431 10.0.0.1 51820 typ host tcptype passive";
    CHECK(nbl_cand_parse(tcp, strlen(tcp), &c) == 1);
    const char *mdns = "1 1 udp 2130706431 abc.local 51820 typ host";
    CHECK(nbl_cand_parse(mdns, strlen(mdns), &c) == 1);
    const char *bad[] = {"", "1 1 udp", "1 1 udp x 10.0.0.1 1 typ host", "1 1 udp 1 10.0.0.1 70000 typ host",
                         "1 1 udp 1 10.0.0.1 1 type host", "1 1 udp 1 10.0.0.1 1 typ weird",
                         "1 1 udp 1 999.0.0.1 1 typ host"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        int rc = nbl_cand_parse(bad[i], strlen(bad[i]), &c);
        CHECK(rc != 0);
    }

    char out[160];
    nbl_cand_t mine = {.type = NBL_CAND_SRFLX, .priority = NBL_ICE_PRIO_SRFLX, .ip = inet_addr("203.0.113.5"),
                       .port = 40123, .cid = "Cid0123456789abcdefghijklmnopqrs"};
    int n = nbl_cand_format(out, sizeof(out), &mine, inet_addr("192.168.7.192"), 51820, "ufragAAAAAAAAAAA");
    CHECK(n > 0 && strstr(out, " 1 udp 1694498815 203.0.113.5 40123 typ srflx raddr 192.168.7.192 rport 51820 "
                               "ufrag ufragAAAAAAAAAAA cid Cid0123456789abcdefghijklmnopqrs"));
    CHECK(nbl_cand_parse(out, (size_t)n, &c) == 0 && c.ip == mine.ip && c.port == mine.port && c.rel_port == 51820 &&
          !strcmp(c.cid, mine.cid));
    nbl_cand_t host = {.type = NBL_CAND_HOST, .priority = NBL_ICE_PRIO_HOST, .ip = inet_addr("192.168.7.192"), .port = 51820};
    n = nbl_cand_format(out, sizeof(out), &host, 0, 0, "ufragAAAAAAAAAAA"); /* no cid: no extensions */
    CHECK(n > 0 && strstr(out, " 1 udp 2130706431 192.168.7.192 51820 typ host") && !strstr(out, "raddr") &&
          !strstr(out, "ufrag"));
    CHECK(nbl_cand_format(out, 20, &host, 0, 0, NULL) == -1);
}

int main(void)
{
    test_primitives();
    test_rfc5769();
    test_roundtrip();
    test_candidates();
    printf("test_stun: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
