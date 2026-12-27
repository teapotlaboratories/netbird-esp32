// SPDX-License-Identifier: Apache-2.0
// nbl_aead.c against known vectors and, for random and extreme inputs, the vendored reference code.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto/refc/chacha20poly1305.h"
#include "nbl_aead.h"

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static uint32_t rng = 2463534242u;
static uint8_t rnd(void)
{
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return (uint8_t)(rng >> 11);
}

static void fill(uint8_t *p, size_t n, int mode)
{
    for (size_t i = 0; i < n; i++) {
        p[i] = mode == 0 ? rnd() : mode == 1 ? 0xff : mode == 2 ? 0 : (rnd() & 1 ? 0xff : 0);
    }
}

/* Offsets: every alignment of source, destination and additional data; in place as well. */
static void compare(size_t len, size_t ad_len, int so, int dofs, int mode)
{
    static uint8_t in[2100], ad[80], a[2100], b[2100], back[2100];
    uint8_t key[32];
    uint64_t nonce = 0;
    fill(key, 32, mode == 1 ? 0 : mode);
    fill(in, sizeof(in), mode);
    fill(ad, sizeof(ad), mode);
    fill((uint8_t *)&nonce, 8, mode);
    chacha20poly1305_encrypt(a, in + so, len, ad + so, ad_len, nonce, key);
    memset(b, 0xa5, sizeof(b));
    nbl_aead_encrypt(b + dofs, in + so, len, ad + so, ad_len, nonce, key);
    CHECK(!memcmp(a, b + dofs, len + 16));
    CHECK(b[dofs + len + 16] == 0xa5 && (!dofs || b[dofs - 1] == 0xa5));
    CHECK(chacha20poly1305_decrypt(back, b + dofs, len + 16, ad + so, ad_len, nonce, key) && !memcmp(back, in + so, len));
    memset(back, 0x5a, sizeof(back));
    CHECK(nbl_aead_decrypt(back + so, b + dofs, len + 16, ad + so, ad_len, nonce, key));
    CHECK(!memcmp(back + so, in + so, len) && back[so + len] == 0x5a);
    /* any changed bit is refused and nothing is written */
    size_t at = rnd() * 256u + rnd();
    b[dofs + at % (len + 16)] ^= (uint8_t)(1u << (rnd() & 7));
    memset(back, 0x5a, sizeof(back));
    CHECK(!nbl_aead_decrypt(back, b + dofs, len + 16, ad + so, ad_len, nonce, key));
    for (size_t i = 0; i < len; i++) {
        CHECK(back[i] == 0x5a);
    }
    /* in place */
    memcpy(b + dofs, in + so, len);
    nbl_aead_encrypt(b + dofs, b + dofs, len, ad + so, ad_len, nonce, key);
    CHECK(!memcmp(a, b + dofs, len + 16));
    CHECK(nbl_aead_decrypt(b + dofs, b + dofs, len + 16, ad + so, ad_len, nonce, key) && !memcmp(b + dofs, in + so, len));
}

int main(void)
{
    /* RFC 8439, A.5 decrypted with a 96-bit nonce whose first word is 0, as WireGuard's */
    static const uint8_t key[32] = {0x1c, 0x92, 0x40, 0xa5, 0xeb, 0x55, 0xd3, 0x8a, 0xf3, 0x33, 0x88, 0x86, 0x04, 0xf6, 0xb5, 0xf0,
                                    0x47, 0x39, 0x17, 0xc1, 0x40, 0x2b, 0x80, 0x09, 0x9d, 0xca, 0x5c, 0xbc, 0x20, 0x70, 0x75, 0xc0};
    static const uint8_t ad[12] = {0xf3, 0x33, 0x88, 0x86, 0, 0, 0, 0, 0, 0, 0x4e, 0x91};
    static const uint8_t ct16[16] = {0x64, 0xa0, 0x86, 0x15, 0x75, 0x86, 0x1a, 0xf4, 0x60, 0xf0, 0x62, 0xc7, 0x9b, 0xe6, 0x43, 0xbd};
    static const char pt[] = "Internet-Drafts are draft documents valid for a maximum of six months and may be updated, "
                             "replaced, or obsoleted by other documents at any time. It is inappropriate to use "
                             "Internet-Drafts as reference material or to cite them other than as /\xe2\x80\x9cwork in "
                             "progress./\xe2\x80\x9d";
    static const uint8_t tag[16] = {0xee, 0xad, 0x9d, 0x67, 0x89, 0x0c, 0xbb, 0x22, 0x39, 0x23, 0x36, 0xfe, 0xa1, 0x85, 0x1f, 0x38};
    uint8_t out[400];
    size_t n = sizeof(pt) - 1;
    CHECK(n == 265);
    nbl_aead_encrypt(out, (const uint8_t *)pt, n, ad, sizeof(ad), 0x0807060504030201ULL, key);
    CHECK(!memcmp(out, ct16, 16) && !memcmp(out + n, tag, 16));
    CHECK(!nbl_aead_decrypt(out, out, 15, ad, sizeof(ad), 0, key));

    int runs = 0;
    for (size_t len = 0; len <= 300; len++) {
        for (int mode = 0; mode < 4; mode++, runs++) {
            compare(len, len % 65, (int)(len & 3), (int)(len >> 2 & 3), mode);
        }
    }
    for (int i = 0; i < 40000; i++, runs++) {
        compare(((size_t)rnd() << 8 | rnd()) % 1500, rnd() % 65, rnd() & 3, rnd() & 3, rnd() & 3);
    }
    printf("aead: RFC 8439 vector and %d comparisons passed\n", runs);
    return 0;
}
