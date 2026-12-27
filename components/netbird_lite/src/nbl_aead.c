// SPDX-License-Identifier: Apache-2.0
#include "nbl_aead.h"

#include <string.h>

#ifdef ESP_PLATFORM
#include "esp_attr.h"
#define HOT IRAM_ATTR /* about 2 KB that run for every packet: no waiting for the flash cache */
#else
#define HOT
#endif

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "nbl_aead.c needs a little-endian CPU"
#endif

#define ALIGNED(p) (((uintptr_t)(p) & 3) == 0)
typedef uint32_t __attribute__((may_alias)) word_t;

static inline uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void wipe(void *p, size_t n)
{
    memset(p, 0, n);
    __asm__ __volatile__("" : : "r"(p) : "memory"); /* keeps the memset */
}

/* ---------------- ChaCha20 ---------------- */

#define ROTL(v, n) ((v) << (n) | (v) >> (32 - (n)))
#define QR(a, b, c, d) \
    a += b; d ^= a; d = ROTL(d, 16); \
    c += d; b ^= c; b = ROTL(b, 12); \
    a += b; d ^= a; d = ROTL(d, 8);  \
    c += d; b ^= c; b = ROTL(b, 7)

static void chacha_init(uint32_t s[16], const uint8_t key[32], uint64_t nonce)
{
    s[0] = 0x61707865;
    s[1] = 0x3320646e;
    s[2] = 0x79622d32;
    s[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) {
        s[4 + i] = rd32(key + 4 * i);
    }
    s[12] = 0;
    s[13] = 0;
    s[14] = (uint32_t)nonce;
    s[15] = (uint32_t)(nonce >> 32);
}

/* One key stream block into k; the block counter s[12] goes up. */
static HOT void chacha_block(uint32_t s[16], uint32_t k[16])
{
    uint32_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4], x5 = s[5], x6 = s[6], x7 = s[7];
    uint32_t x8 = s[8], x9 = s[9], x10 = s[10], x11 = s[11], x12 = s[12], x13 = s[13], x14 = s[14], x15 = s[15];
    for (int i = 0; i < 10; i++) {
        QR(x0, x4, x8, x12);
        QR(x1, x5, x9, x13);
        QR(x2, x6, x10, x14);
        QR(x3, x7, x11, x15);
        QR(x0, x5, x10, x15);
        QR(x1, x6, x11, x12);
        QR(x2, x7, x8, x13);
        QR(x3, x4, x9, x14);
    }
    k[0] = x0 + s[0];
    k[1] = x1 + s[1];
    k[2] = x2 + s[2];
    k[3] = x3 + s[3];
    k[4] = x4 + s[4];
    k[5] = x5 + s[5];
    k[6] = x6 + s[6];
    k[7] = x7 + s[7];
    k[8] = x8 + s[8];
    k[9] = x9 + s[9];
    k[10] = x10 + s[10];
    k[11] = x11 + s[11];
    k[12] = x12 + s[12];
    k[13] = x13 + s[13];
    k[14] = x14 + s[14];
    k[15] = x15 + s[15];
    s[12]++;
}

static HOT void chacha_xor(uint32_t s[16], uint8_t *dst, const uint8_t *src, size_t len)
{
    uint32_t k[16];
    bool words = ALIGNED(dst) && ALIGNED(src);
    while (len >= 64) {
        chacha_block(s, k);
        if (words) {
            const word_t *in = (const word_t *)src;
            word_t *out = (word_t *)dst;
            for (int i = 0; i < 16; i += 4) {
                uint32_t a = in[i] ^ k[i], b = in[i + 1] ^ k[i + 1];
                uint32_t c = in[i + 2] ^ k[i + 2], d = in[i + 3] ^ k[i + 3];
                out[i] = a;
                out[i + 1] = b;
                out[i + 2] = c;
                out[i + 3] = d;
            }
        } else {
            for (int i = 0; i < 16; i++) {
                wr32(dst + 4 * i, rd32(src + 4 * i) ^ k[i]);
            }
        }
        dst += 64;
        src += 64;
        len -= 64;
    }
    if (len) {
        chacha_block(s, k);
        const uint8_t *kb = (const uint8_t *)k;
        for (size_t i = 0; i < len; i++) {
            dst[i] = src[i] ^ kb[i];
        }
    }
    wipe(k, sizeof(k));
}

/* ---------------- Poly1305 ---------------- */

typedef struct {
    uint32_t r[4], h[5], pad[4];
} poly_t;

static void poly_init(poly_t *p, const uint32_t key[8])
{
    p->r[0] = key[0] & 0x0fffffff;
    p->r[1] = key[1] & 0x0ffffffc;
    p->r[2] = key[2] & 0x0ffffffc;
    p->r[3] = key[3] & 0x0ffffffc;
    memset(p->h, 0, sizeof(p->h));
    memcpy(p->pad, key + 4, sizeof(p->pad));
}

/* h = (h + block) * r mod 2^130 - 5 for n full 16-byte blocks. h stays below 2^130 + a little (h4
 * at most 4); r < 2^124 with the low two bits of r1..r3 clear, so 5/4 * r1..r3 are exact and
 * every sum of products fits in 64 bits. */
static HOT void poly_blocks(poly_t *p, const uint8_t *m, size_t n)
{
    const uint32_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], r3 = p->r[3];
    const uint32_t s1 = r1 + (r1 >> 2), s2 = r2 + (r2 >> 2), s3 = r3 + (r3 >> 2);
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4];
    bool words = ALIGNED(m);
    while (n--) {
        uint64_t d0, d1, d2, d3;
        if (words) {
            const word_t *w = (const word_t *)m;
            d0 = (uint64_t)h0 + w[0];
            d1 = (uint64_t)h1 + (d0 >> 32) + w[1];
            d2 = (uint64_t)h2 + (d1 >> 32) + w[2];
            d3 = (uint64_t)h3 + (d2 >> 32) + w[3];
        } else {
            d0 = (uint64_t)h0 + rd32(m);
            d1 = (uint64_t)h1 + (d0 >> 32) + rd32(m + 4);
            d2 = (uint64_t)h2 + (d1 >> 32) + rd32(m + 8);
            d3 = (uint64_t)h3 + (d2 >> 32) + rd32(m + 12);
        }
        h0 = (uint32_t)d0;
        h1 = (uint32_t)d1;
        h2 = (uint32_t)d2;
        h3 = (uint32_t)d3;
        h4 += (uint32_t)(d3 >> 32) + 1;

        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s3 + (uint64_t)h2 * s2 + (uint64_t)h3 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + h4 * s1;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s3 + h4 * s2;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + h4 * s3;
        h4 *= r0;

        h0 = (uint32_t)d0;
        d1 += d0 >> 32;
        h1 = (uint32_t)d1;
        d2 += d1 >> 32;
        h2 = (uint32_t)d2;
        d3 += d2 >> 32;
        h3 = (uint32_t)d3;
        h4 += (uint32_t)(d3 >> 32);

        /* 2^130 = 5: the bits from 130 on come back times 5 */
        uint32_t c = (h4 >> 2) + (h4 & ~3u);
        h4 &= 3;
        h0 += c;
        c = h0 < c;
        h1 += c;
        c = h1 < c;
        h2 += c;
        c = h2 < c;
        h3 += c;
        c = h3 < c;
        h4 += c;
        m += 16;
    }
    p->h[0] = h0;
    p->h[1] = h1;
    p->h[2] = h2;
    p->h[3] = h3;
    p->h[4] = h4;
}

/* Data padded with zeros to a multiple of 16 bytes, as the AEAD construction does. */
static void poly_padded(poly_t *p, const uint8_t *m, size_t len)
{
    poly_blocks(p, m, len / 16);
    if (len % 16) {
        uint32_t b[4] = {0};
        memcpy(b, m + (len & ~(size_t)15), len % 16);
        poly_blocks(p, (const uint8_t *)b, 1);
    }
}

static void poly_finish(poly_t *p, uint32_t tag[4])
{
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4];
    /* g = h + 5; if that reaches 2^130, h >= 2^130 - 5 and g mod 2^130 is the reduced value */
    uint64_t t = (uint64_t)h0 + 5;
    uint32_t g0 = (uint32_t)t;
    t = (uint64_t)h1 + (t >> 32);
    uint32_t g1 = (uint32_t)t;
    t = (uint64_t)h2 + (t >> 32);
    uint32_t g2 = (uint32_t)t;
    t = (uint64_t)h3 + (t >> 32);
    uint32_t g3 = (uint32_t)t;
    uint32_t g4 = h4 + (uint32_t)(t >> 32);
    uint32_t mask = 0u - (g4 >> 2 != 0);
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);
    h3 = (h3 & ~mask) | (g3 & mask);
    t = (uint64_t)h0 + p->pad[0];
    tag[0] = (uint32_t)t;
    t = (uint64_t)h1 + p->pad[1] + (t >> 32);
    tag[1] = (uint32_t)t;
    t = (uint64_t)h2 + p->pad[2] + (t >> 32);
    tag[2] = (uint32_t)t;
    tag[3] = h3 + p->pad[3] + (uint32_t)(t >> 32);
}

/* ---------------- AEAD ---------------- */

static void aead_start(uint32_t s[16], poly_t *p, const uint8_t key[32], uint64_t nonce)
{
    uint32_t k[16];
    chacha_init(s, key, nonce);
    chacha_block(s, k);
    poly_init(p, k);
    wipe(k, sizeof(k));
}

static void aead_tag(poly_t *p, const uint8_t *ad, size_t ad_len, const uint8_t *ct, size_t len, uint32_t tag[4])
{
    poly_padded(p, ad, ad_len);
    poly_padded(p, ct, len);
    uint32_t l[4] = {(uint32_t)ad_len, (uint32_t)((uint64_t)ad_len >> 32), (uint32_t)len, (uint32_t)((uint64_t)len >> 32)};
    poly_blocks(p, (const uint8_t *)l, 1);
    poly_finish(p, tag);
}

void nbl_aead_encrypt(uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *ad, size_t ad_len,
                      uint64_t nonce, const uint8_t key[32])
{
    uint32_t s[16], tag[4];
    poly_t p;
    aead_start(s, &p, key, nonce);
    chacha_xor(s, dst, src, len);
    aead_tag(&p, ad, ad_len, dst, len, tag);
    memcpy(dst + len, tag, sizeof(tag));
    wipe(s, sizeof(s));
    wipe(&p, sizeof(p));
}

bool nbl_aead_decrypt(uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *ad, size_t ad_len,
                      uint64_t nonce, const uint8_t key[32])
{
    if (len < 16) {
        return false;
    }
    len -= 16;
    uint32_t s[16], tag[4], diff = 0;
    poly_t p;
    aead_start(s, &p, key, nonce);
    aead_tag(&p, ad, ad_len, src, len, tag);
    for (int i = 0; i < 4; i++) {
        diff |= tag[i] ^ rd32(src + len + 4 * i);
    }
    if (!diff) {
        chacha_xor(s, dst, src, len);
    }
    wipe(s, sizeof(s));
    wipe(&p, sizeof(p));
    wipe(tag, sizeof(tag));
    return !diff;
}
