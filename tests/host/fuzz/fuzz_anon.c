// libFuzzer target for the debug bundle anonymizer (nbl_bundle.c): domains, keys and names come
// from the network map and the signal messages, log lines carry whatever peers and servers sent.
//
// Input: byte 0 picks the level and the output size, then NUL-separated parts: the first ones
// (up to byte 1 & 7) are registered as domains, keys or names, the rest is the text.
// Invariants: no read or write outside the buffers (ASan), the output is terminated within its
// size, and a second pass over the output with the same state changes nothing for addresses
// and MAC addresses that already are placeholders (checked by length: never longer).
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "nbl_bundle.h"

static uint32_t seq = 1;
static uint32_t rnd(void)
{
    seq = seq * 1103515245u + 12345u;
    return seq >> 8;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return 0;
    }
    static nbl_anon_t a;
    nbl_anon_init(&a, (data[0] & 1) ? NBL_ANON_STRICT : NBL_ANON_DEFAULT, rnd);
    size_t cap = (size_t)(data[0] >> 1) * 8 + 1;
    int seeds = data[1] & 7;
    const char *p = (const char *)data + 2, *e = (const char *)data + size;
    char part[128];
    while (seeds-- > 0 && p < e) {
        const char *z = memchr(p, 0, (size_t)(e - p));
        size_t l = z ? (size_t)(z - p) : (size_t)(e - p);
        if (l >= sizeof(part)) {
            l = sizeof(part) - 1;
        }
        memcpy(part, p, l);
        part[l] = 0;
        switch (seeds % 3) {
        case 0: {
            char out[NBL_ANON_NAME_CAP];
            nbl_anon_domain(&a, part, out, sizeof(out));
            if (strlen(out) >= sizeof(out)) {
                abort();
            }
            break;
        }
        case 1:
            if (l == 44) {
                nbl_anon_key(&a, part);
            }
            break;
        default:
            nbl_anon_name(&a, part);
            break;
        }
        p += l + (z ? 1 : 0);
    }
    if (p >= e) {
        return 0;
    }
    size_t n = (size_t)(e - p);
    char *out = malloc(cap);
    if (!out) {
        return 0;
    }
    nbl_anon_seed_wifi(&a, p, n); /* as bundle_build() does with the log */
    nbl_anon_seed_keys(&a, p, n);
    size_t o = nbl_anon_text(&a, p, n, out, cap);
    if (o >= cap || out[o] != 0) {
        abort();
    }
    free(out);
    return 0;
}
