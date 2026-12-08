// libFuzzer target for everything a network peer controls on the shared UDP port and in ICE
// signaling: STUN parsing and integrity checks (nbl_stun.c), candidate strings, and the ICE agent
// (nbl_ice.c) fed with arbitrary datagrams, candidates and clock steps.
//
// Input: records [ctl][len][len bytes] until the end.
//   ctl & 3 == 0: datagram from address (ctl >> 2) & 3 into nbl_ice_input()
//   ctl & 3 == 1: candidate string into nbl_cand_parse() and, if usable, nbl_ice_add_cand()
//   ctl & 3 == 2: restart agent (ctl >> 2) & 1 with credentials taken from the bytes
//   ctl & 3 == 3: clock step of len * 37 ms, then nbl_ice_tick()
// Invariants: the parser never reads past the input (ASan), a message that parsed keeps its
// reported offsets inside the buffer, and the agent only ever sends datagrams it built itself
// (valid STUN that parses back).
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "nbl_ice.h"
#include "nbl_stun.h"

static int64_t now;
static uint32_t rnd = 1;

static void io_send(void *ctx, uint32_t ip, uint16_t port, const uint8_t *buf, size_t len)
{
    (void)ctx;
    (void)ip;
    (void)port;
    nbl_stun_msg_t m;
    if (len > NBL_STUN_MAX || nbl_stun_parse(buf, len, &m) != 0) {
        abort(); /* the agent sent something that is not a valid STUN message */
    }
}

static void io_path(void *ctx, int slot, uint32_t ip, uint16_t port)
{
    (void)ctx;
    (void)ip;
    (void)port;
    if (slot < 0 || slot > 1) {
        abort();
    }
}

static void io_rand(void *ctx, void *buf, size_t len)
{
    (void)ctx;
    for (size_t i = 0; i < len; i++) {
        rnd = rnd * 1103515245u + 12345u;
        ((uint8_t *)buf)[i] = (uint8_t)(rnd >> 16);
    }
}

static uint32_t addr(unsigned i)
{
    static const uint8_t t[4][4] = {{192, 168, 7, 10}, {203, 0, 113, 5}, {10, 0, 0, 1}, {198, 51, 100, 1}};
    uint32_t v;
    memcpy(&v, t[i & 3], 4);
    return v;
}

static void creds(const uint8_t *d, size_t n, char *out, size_t cap, const char *dflt)
{
    size_t k = 0;
    for (size_t i = 0; i < n && k + 1 < cap; i++) {
        char c = (char)d[i];
        if (c > ' ' && c < 127) {
            out[k++] = c;
        }
    }
    out[k] = 0;
    if (!k) {
        strcpy(out, dflt);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    nbl_ice_io_t io = {io_send, io_path, io_rand, NULL};
    now = 1000;
    if (nbl_ice_init(2, &io) != 0) {
        return 0;
    }
    nbl_ice_start(0, 0, true, "localufrag000000", "localpassword0000000000000000000", "remoteufrag00000",
                  "remotepassword000000000000000000", now);
    nbl_ice_start(1, 1, false, "otherufrag000000", "otherpassword0000000000000000000", "peerufrag0000000",
                  "peerpassword00000000000000000000", now);
    nbl_ice_stun_query(addr(3), 3478, now);
    size_t o = 0;
    while (o + 2 <= size) {
        uint8_t ctl = data[o], len = data[o + 1];
        o += 2;
        if (len > size - o) {
            len = (uint8_t)(size - o);
        }
        const uint8_t *d = data + o;
        o += len;
        switch (ctl & 3) {
        case 0: {
            nbl_stun_msg_t m;
            if (nbl_stun_parse(d, len, &m) == 0) {
                if (m.username && (m.username < d || m.username + m.username_len > d + len)) {
                    abort();
                }
                if (m.has_integrity && m.integrity_off + 24 > len) {
                    abort();
                }
                nbl_stun_check_integrity(d, len, &m, "localpassword0000000000000000000");
            }
            nbl_ice_input(d, len, addr((ctl >> 2) & 3), (uint16_t)(51820 + ((ctl >> 4) & 3)), now);
            break;
        }
        case 1: {
            nbl_cand_t c;
            if (nbl_cand_parse((const char *)d, len, &c) == 0) {
                nbl_ice_add_cand((ctl >> 2) & 1, &c, now);
            }
            break;
        }
        case 2: {
            char u[NBL_ICE_UFRAG_MAX + 1], p[NBL_ICE_PWD_MAX + 1];
            size_t h = len / 2;
            creds(d, h, u, sizeof(u), "x");
            creds(d + h, len - h, p, sizeof(p), "y");
            int i = (ctl >> 2) & 1;
            nbl_ice_start(i, i, i == 0, i ? "otherufrag000000" : "localufrag000000",
                          i ? "otherpassword0000000000000000000" : "localpassword0000000000000000000", u, p, now);
            break;
        }
        default:
            now += (int64_t)len * 37;
            nbl_ice_tick(now);
            break;
        }
    }
    nbl_ice_state_t st;
    nbl_ice_get(0, &st);
    nbl_ice_deinit();
    return 0;
}
