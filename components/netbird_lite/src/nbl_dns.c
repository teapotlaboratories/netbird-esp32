// SPDX-License-Identifier: Apache-2.0
#include "nbl_dns.h"

#include <string.h>

int nbl_dns_norm(const char *name, size_t len, char *out, size_t cap, bool *fqdn)
{
    bool dot = len > 0 && name[len - 1] == '.';
    if (fqdn) {
        *fqdn = dot;
    }
    if (dot) {
        len--;
    }
    if (len == 0 || len >= cap) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        char c = name[i];
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        } else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) {
            return -1;
        }
        if (c == '.' && (i == 0 || out[i - 1] == '.')) {
            return -1; /* empty label */
        }
        out[i] = c;
    }
    if (out[len - 1] == '.') {
        return -1;
    }
    out[len] = 0;
    return (int)len;
}

/* len_max() is POSIX, not C11 */
static size_t len_max(const char *s, size_t max)
{
    const char *e = memchr(s, 0, max);
    return e ? (size_t)(e - s) : max;
}

static bool find_exact(const uint8_t *rec, size_t len, const char *name, uint32_t *ip4)
{
    size_t i = 0;
    while (i + 5 <= len) {
        const char *n = (const char *)rec + i + 4;
        size_t nl = len_max(n, len - i - 4);
        if (i + 4 + nl >= len) {
            return false; /* no NUL: broken table */
        }
        if (!strcmp(n, name)) {
            memcpy(ip4, rec + i, 4);
            return true;
        }
        i += 4 + nl + 1;
    }
    return false;
}

bool nbl_dns_find(const uint8_t *rec, size_t len, const char (*search)[NBL_DNS_NAME_CAP], int n_search,
                  const char *name, uint32_t *ip4)
{
    char q[NBL_DNS_NAME_CAP], full[NBL_DNS_NAME_CAP];
    bool fqdn;
    int ql = nbl_dns_norm(name, strlen(name), q, sizeof(q), &fqdn);
    if (ql < 0 || !rec) {
        return false;
    }
    if (find_exact(rec, len, q, ip4)) {
        return true;
    }
    if (fqdn || strchr(q, '.')) {
        return false;
    }
    for (int z = 0; z < n_search; z++) {
        size_t dl = len_max(search[z], NBL_DNS_NAME_CAP);
        if (dl == 0 || dl == NBL_DNS_NAME_CAP || (size_t)ql + 1 + dl >= sizeof(full)) {
            continue;
        }
        memcpy(full, q, (size_t)ql);
        full[ql] = '.';
        memcpy(full + ql + 1, search[z], dl + 1);
        if (find_exact(rec, len, full, ip4)) {
            return true;
        }
    }
    return false;
}
