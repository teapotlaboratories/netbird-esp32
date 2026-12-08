// SPDX-License-Identifier: Apache-2.0
#include "nbl_stun.h"

#include <stdio.h>
#include <string.h>

#define A_MAPPED 0x0001
#define A_USERNAME 0x0006
#define A_INTEGRITY 0x0008
#define A_ERROR 0x0009
#define A_XOR_MAPPED 0x0020
#define A_PRIORITY 0x0024
#define A_USE_CAND 0x0025
#define A_FINGERPRINT 0x8028
#define A_CONTROLLED 0x8029
#define A_CONTROLLING 0x802A
#define FP_XOR 0x5354554eu

/* ---------------- SHA-1, HMAC-SHA1, CRC-32 ---------------- */

static uint32_t rol(uint32_t x, int n)
{
    return (x << n) | (x >> (32 - n));
}

typedef struct {
    uint32_t h[5];
    uint64_t n;
    uint8_t b[64];
    size_t bl;
} sha1_t;

static void sha1_block(sha1_t *s, const uint8_t *p)
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    }
    for (int i = 16; i < 80; i++) {
        w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rol(b, 30);
        b = a;
        a = t;
    }
    s->h[0] += a;
    s->h[1] += b;
    s->h[2] += c;
    s->h[3] += d;
    s->h[4] += e;
}

static void sha1_init(sha1_t *s)
{
    static const uint32_t iv[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    memcpy(s->h, iv, sizeof(iv));
    s->n = 0;
    s->bl = 0;
}

static void sha1_update(sha1_t *s, const uint8_t *d, size_t len)
{
    s->n += len;
    while (len) {
        size_t k = 64 - s->bl < len ? 64 - s->bl : len;
        memcpy(s->b + s->bl, d, k);
        s->bl += k;
        d += k;
        len -= k;
        if (s->bl == 64) {
            sha1_block(s, s->b);
            s->bl = 0;
        }
    }
}

static void sha1_final(sha1_t *s, uint8_t out[20])
{
    uint64_t bits = s->n * 8;
    uint8_t pad = 0x80;
    sha1_update(s, &pad, 1);
    pad = 0;
    while (s->bl != 56) {
        sha1_update(s, &pad, 1);
    }
    uint8_t l[8];
    for (int i = 0; i < 8; i++) {
        l[i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    sha1_update(s, l, 8);
    for (int i = 0; i < 5; i++) {
        out[4 * i] = (uint8_t)(s->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(s->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(s->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)s->h[i];
    }
}

void nbl_sha1(const uint8_t *data, size_t len, uint8_t out[20])
{
    sha1_t s;
    sha1_init(&s);
    sha1_update(&s, data, len);
    sha1_final(&s, out);
}

void nbl_hmac_sha1(const uint8_t *key, size_t klen, const uint8_t *data, size_t len, uint8_t out[20])
{
    uint8_t k[64] = {0}, pad[64], inner[20];
    if (klen > 64) {
        nbl_sha1(key, klen, k);
    } else if (klen) {
        memcpy(k, key, klen);
    }
    sha1_t s;
    for (int i = 0; i < 64; i++) {
        pad[i] = k[i] ^ 0x36;
    }
    sha1_init(&s);
    sha1_update(&s, pad, 64);
    sha1_update(&s, data, len);
    sha1_final(&s, inner);
    for (int i = 0; i < 64; i++) {
        pad[i] = k[i] ^ 0x5c;
    }
    sha1_init(&s);
    sha1_update(&s, pad, 64);
    sha1_update(&s, inner, 20);
    sha1_final(&s, out);
}

static uint32_t crc_upd(uint32_t c, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        c ^= data[i];
        for (int j = 0; j < 8; j++) {
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
        }
    }
    return c;
}

uint32_t nbl_crc32(const uint8_t *data, size_t len)
{
    return ~crc_upd(0xFFFFFFFFu, data, len);
}

/* ---------------- Parsing ---------------- */

static uint16_t g16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}

static uint32_t g32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void p16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void p32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

bool nbl_stun_is(const uint8_t *buf, size_t len)
{
    return len >= NBL_STUN_HDR && (buf[0] & 0xC0) == 0 && g32(buf + 4) == NBL_STUN_COOKIE;
}

int nbl_stun_parse(const uint8_t *buf, size_t len, nbl_stun_msg_t *m)
{
    memset(m, 0, sizeof(*m));
    if (!nbl_stun_is(buf, len)) {
        return -1;
    }
    size_t mlen = g16(buf + 2);
    if ((mlen & 3) || NBL_STUN_HDR + mlen != len) {
        return -1;
    }
    m->type = g16(buf);
    memcpy(m->txid, buf + 8, 12);
    size_t o = NBL_STUN_HDR;
    bool after_mi = false;
    while (o < len) {
        if (len - o < 4) {
            return -1;
        }
        uint16_t t = g16(buf + o), al = g16(buf + o + 2);
        size_t padded = ((size_t)al + 3) & ~(size_t)3;
        if (padded > len - o - 4) {
            return -1;
        }
        const uint8_t *v = buf + o + 4;
        if (t == NBL_STUN_PAIR_ID) { /* wherever it is: pion puts it after FINGERPRINT */
            m->pair_id = v;
            m->pair_id_len = al;
        } else if (t == A_FINGERPRINT) {
            if (al != 4 || m->has_fingerprint) {
                return -1;
            }
            m->has_fingerprint = true;
            uint8_t tmp[NBL_STUN_HDR];
            memcpy(tmp, buf, NBL_STUN_HDR); /* length field as when the fingerprint was computed */
            p16(tmp + 2, (uint16_t)(o + 8 - NBL_STUN_HDR));
            /* CRC over the header (length as when computed) and the attributes before it */
            uint32_t crc = ~crc_upd(crc_upd(0xFFFFFFFFu, tmp, NBL_STUN_HDR), buf + NBL_STUN_HDR, o - NBL_STUN_HDR);
            m->fingerprint_ok = (crc ^ FP_XOR) == g32(v);
        } else if (!after_mi && !m->has_fingerprint) {
            switch (t) {
            case A_USERNAME:
                m->username = v;
                m->username_len = al;
                break;
            case A_INTEGRITY:
                if (al != 20) {
                    return -1;
                }
                m->has_integrity = true;
                m->integrity_off = o;
                after_mi = true;
                break;
            case A_USE_CAND:
                m->use_candidate = true;
                break;
            case A_PRIORITY:
                if (al != 4) {
                    return -1;
                }
                m->has_priority = true;
                m->priority = g32(v);
                break;
            case A_CONTROLLING:
            case A_CONTROLLED:
                if (al != 8) {
                    return -1;
                }
                (t == A_CONTROLLING ? &m->has_controlling : &m->has_controlled)[0] = true;
                m->tiebreaker = (uint64_t)g32(v) << 32 | g32(v + 4);
                break;
            case A_XOR_MAPPED:
            case A_MAPPED:
                if (al < 8 || v[1] != 0x01) {
                    break; /* IPv6 or malformed: ignored */
                }
                if (t == A_XOR_MAPPED || !m->has_mapped) {
                    uint16_t port = g16(v + 2);
                    uint32_t ip = g32(v + 4);
                    if (t == A_XOR_MAPPED) {
                        port ^= (uint16_t)(NBL_STUN_COOKIE >> 16);
                        ip ^= NBL_STUN_COOKIE;
                    }
                    m->has_mapped = true;
                    m->mapped_port = port;
                    uint8_t b[4];
                    p32(b, ip);
                    memcpy(&m->mapped_ip, b, 4);
                }
                break;
            case A_ERROR:
                if (al < 4) {
                    return -1;
                }
                m->error_code = (uint16_t)((v[2] & 7) * 100 + v[3]);
                break;
            default:
                break;
            }
        }
        o += 4 + padded;
    }
    return 0;
}

bool nbl_stun_check_integrity(const uint8_t *buf, size_t len, const nbl_stun_msg_t *m, const char *key)
{
    if (!m->has_integrity || !key || m->integrity_off + 24 > len) {
        return false;
    }
    size_t o = m->integrity_off;
    uint8_t hdr[NBL_STUN_HDR];
    memcpy(hdr, buf, NBL_STUN_HDR);
    p16(hdr + 2, (uint16_t)(o + 24 - NBL_STUN_HDR));
    /* HMAC over the header (with adjusted length) and the attributes before MESSAGE-INTEGRITY */
    uint8_t tmp[NBL_STUN_MAX];
    if (o > sizeof(tmp)) {
        return false;
    }
    memcpy(tmp, hdr, NBL_STUN_HDR);
    memcpy(tmp + NBL_STUN_HDR, buf + NBL_STUN_HDR, o - NBL_STUN_HDR);
    uint8_t mac[20];
    nbl_hmac_sha1((const uint8_t *)key, strlen(key), tmp, o, mac);
    uint8_t diff = 0;
    for (int i = 0; i < 20; i++) {
        diff |= mac[i] ^ buf[o + 4 + i];
    }
    return diff == 0;
}

/* ---------------- Building ---------------- */

typedef struct {
    uint8_t *b;
    size_t cap, n;
    bool err;
} wr_t;

static uint8_t *attr(wr_t *w, uint16_t t, size_t len)
{
    size_t padded = (len + 3) & ~(size_t)3;
    if (w->err || w->n + 4 + padded > w->cap) {
        w->err = true;
        return NULL;
    }
    uint8_t *p = w->b + w->n;
    p16(p, t);
    p16(p + 2, (uint16_t)len);
    memset(p + 4, 0, padded);
    w->n += 4 + padded;
    p16(w->b + 2, (uint16_t)(w->n - NBL_STUN_HDR));
    return p + 4;
}

static void hdr(wr_t *w, uint16_t type, const uint8_t txid[12])
{
    if (w->cap < NBL_STUN_HDR) {
        w->err = true;
        return;
    }
    p16(w->b, type);
    p16(w->b + 2, 0);
    p32(w->b + 4, NBL_STUN_COOKIE);
    memcpy(w->b + 8, txid, 12);
    w->n = NBL_STUN_HDR;
}

/* after finish(): the length field then covers it, the integrity and fingerprint values do not */
static void pair_id(wr_t *w, const char *id)
{
    if (id && id[0]) {
        size_t l = strlen(id);
        uint8_t *v = attr(w, NBL_STUN_PAIR_ID, l);
        if (v) {
            memcpy(v, id, l);
        }
    }
}

static void finish(wr_t *w, const char *key)
{
    if (key) {
        size_t before = w->n;
        uint8_t *v = attr(w, A_INTEGRITY, 20); /* sets the length field to include it */
        if (v) {
            uint8_t mac[20];
            nbl_hmac_sha1((const uint8_t *)key, strlen(key), w->b, before, mac);
            memcpy(v, mac, 20);
        }
    }
    size_t before = w->n;
    uint8_t *v = attr(w, A_FINGERPRINT, 4);
    if (v) {
        p32(v, nbl_crc32(w->b, before) ^ FP_XOR);
    }
}

int nbl_stun_build_request(uint8_t *out, size_t cap, const nbl_stun_req_t *r)
{
    wr_t w = {out, cap, 0, false};
    hdr(&w, NBL_STUN_BIND_REQ, r->txid);
    if (r->username) {
        size_t ul = strlen(r->username);
        uint8_t *v = attr(&w, A_USERNAME, ul);
        if (v) {
            memcpy(v, r->username, ul);
        }
        v = attr(&w, r->controlling ? A_CONTROLLING : A_CONTROLLED, 8);
        if (v) {
            p32(v, (uint32_t)(r->tiebreaker >> 32));
            p32(v + 4, (uint32_t)r->tiebreaker);
        }
        if (r->use_candidate) {
            attr(&w, A_USE_CAND, 0);
        }
    }
    if (r->priority) {
        uint8_t *v = attr(&w, A_PRIORITY, 4);
        if (v) {
            p32(v, r->priority);
        }
    }
    if (r->username || r->key) {
        finish(&w, r->key);
        pair_id(&w, r->pair_id);
    }
    return w.err ? -1 : (int)w.n;
}

int nbl_stun_build_response(uint8_t *out, size_t cap, const uint8_t txid[12], uint32_t ip, uint16_t port,
                            const char *key, const char *pid)
{
    wr_t w = {out, cap, 0, false};
    hdr(&w, NBL_STUN_BIND_OK, txid);
    uint8_t *v = attr(&w, A_XOR_MAPPED, 8);
    if (v) {
        uint8_t b[4];
        memcpy(b, &ip, 4);
        v[1] = 0x01;
        p16(v + 2, port ^ (uint16_t)(NBL_STUN_COOKIE >> 16));
        p32(v + 4, g32(b) ^ NBL_STUN_COOKIE);
    }
    finish(&w, key);
    pair_id(&w, pid);
    return w.err ? -1 : (int)w.n;
}

/* ---------------- Candidates ---------------- */

/* next space-separated token of s[*pos..len) */
static bool tok(const char *s, size_t len, size_t *pos, const char **t, size_t *tl)
{
    size_t p = *pos;
    while (p < len && s[p] == ' ') {
        p++;
    }
    size_t b = p;
    while (p < len && s[p] != ' ') {
        p++;
    }
    *pos = p;
    *t = s + b;
    *tl = p - b;
    return *tl > 0;
}

static bool tok_is(const char *t, size_t tl, const char *w)
{
    size_t wl = strlen(w);
    if (tl != wl) {
        return false;
    }
    for (size_t i = 0; i < tl; i++) {
        char c = t[i];
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
        if (c != w[i]) {
            return false;
        }
    }
    return true;
}

static bool tok_u32(const char *t, size_t tl, uint32_t max, uint32_t *out)
{
    if (tl == 0 || tl > 10) {
        return false;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < tl; i++) {
        if (t[i] < '0' || t[i] > '9') {
            return false;
        }
        v = v * 10 + (uint64_t)(t[i] - '0');
    }
    if (v > max) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

/* 1: dotted IPv4; 0: something else (IPv6, name); -1: empty */
static int tok_ip4(const char *t, size_t tl, uint32_t *ip)
{
    uint8_t b[4];
    int part = 0;
    uint32_t v = 0;
    size_t digits = 0;
    for (size_t i = 0; i <= tl; i++) {
        if (i == tl || t[i] == '.') {
            if (!digits || v > 255 || part > 3) {
                return 0;
            }
            b[part++] = (uint8_t)v;
            v = 0;
            digits = 0;
        } else if (t[i] >= '0' && t[i] <= '9' && digits < 3) {
            v = v * 10 + (uint32_t)(t[i] - '0');
            digits++;
        } else {
            return 0;
        }
    }
    if (part != 4) {
        return 0;
    }
    memcpy(ip, b, 4);
    return 1;
}

int nbl_cand_parse(const char *s, size_t len, nbl_cand_t *c)
{
    memset(c, 0, sizeof(*c));
    if (len >= 10 && !memcmp(s, "candidate:", 10)) {
        s += 10;
        len -= 10;
    }
    size_t pos = 0;
    const char *t;
    size_t tl;
    uint32_t comp, prio, port;
    /* foundation (may be empty: pion marshals an empty one as a leading space) */
    if (len && s[0] != ' ' && !tok(s, len, &pos, &t, &tl)) {
        return -1;
    }
    if (!tok(s, len, &pos, &t, &tl) || !tok_u32(t, tl, 256, &comp)) {
        return -1;
    }
    const char *tr;
    size_t trl;
    if (!tok(s, len, &pos, &tr, &trl)) {
        return -1;
    }
    if (!tok(s, len, &pos, &t, &tl) || !tok_u32(t, tl, 0xFFFFFFFFu, &prio)) {
        return -1;
    }
    const char *addr;
    size_t al;
    if (!tok(s, len, &pos, &addr, &al)) {
        return -1;
    }
    if (!tok(s, len, &pos, &t, &tl) || !tok_u32(t, tl, 65535, &port)) {
        return -1;
    }
    if (!tok(s, len, &pos, &t, &tl) || !tok_is(t, tl, "typ") || !tok(s, len, &pos, &t, &tl)) {
        return -1;
    }
    if (tok_is(t, tl, "host")) {
        c->type = NBL_CAND_HOST;
    } else if (tok_is(t, tl, "srflx")) {
        c->type = NBL_CAND_SRFLX;
    } else if (tok_is(t, tl, "prflx")) {
        c->type = NBL_CAND_PRFLX;
    } else if (tok_is(t, tl, "relay")) {
        c->type = NBL_CAND_RELAY;
    } else {
        return -1;
    }
    /* [raddr <a> rport <p>] and extensions as key/value pairs; unknown keys are skipped */
    const char *k;
    size_t kl;
    while (tok(s, len, &pos, &k, &kl)) {
        if (!tok(s, len, &pos, &t, &tl)) {
            break;
        }
        uint32_t v;
        if (tok_is(k, kl, "rport") && tok_u32(t, tl, 65535, &v)) {
            c->rel_port = (uint16_t)v;
        } else if (tok_is(k, kl, "cid") && nbl_cand_id_ok(t, tl)) {
            memcpy(c->cid, t, tl);
            c->cid[tl] = 0;
        }
    }
    c->priority = prio;
    c->port = (uint16_t)port;
    bool udp = tok_is(tr, trl, "udp");
    if (comp != 1 || !udp || port == 0 || tok_ip4(addr, al, &c->ip) != 1) {
        return 1;
    }
    return 0;
}

bool nbl_cand_id_ok(const char *s, size_t len)
{
    if (len == 0 || len > NBL_CAND_ID_MAX) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char ch = s[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '+' ||
              ch == '/')) {
            return false;
        }
    }
    return true;
}

int nbl_cand_format(char *out, size_t cap, const nbl_cand_t *c, uint32_t rel_ip, uint16_t rel_port,
                    const char *ufrag)
{
    static const char *const types[] = {"host", "srflx", "prflx", "relay"};
    const uint8_t *a = (const uint8_t *)&c->ip;
    const uint8_t *r = (const uint8_t *)&rel_ip;
    /* foundation: any 1..32 ice-chars; derived from type and address like pion's crc32 */
    uint8_t f[5] = {(uint8_t)c->type, a[0], a[1], a[2], a[3]};
    int n = snprintf(out, cap, "%u 1 udp %u %u.%u.%u.%u %u typ %s", (unsigned)nbl_crc32(f, sizeof(f)),
                     (unsigned)c->priority, a[0], a[1], a[2], a[3], (unsigned)c->port, types[c->type & 3]);
    if (n > 0 && (size_t)n < cap && c->type == NBL_CAND_SRFLX && rel_ip && rel_port) {
        int m = snprintf(out + n, cap - (size_t)n, " raddr %u.%u.%u.%u rport %u", r[0], r[1], r[2], r[3],
                         (unsigned)rel_port);
        n = m < 0 ? -1 : n + m;
    }
    if (n > 0 && (size_t)n < cap && ufrag && ufrag[0] && c->cid[0]) {
        int m = snprintf(out + n, cap - (size_t)n, " ufrag %s cid %s", ufrag, c->cid);
        n = m < 0 ? -1 : n + m;
    }
    return n < 0 || (size_t)n >= cap ? -1 : n;
}
