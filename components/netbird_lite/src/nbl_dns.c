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

static bool in_domain(const char *name, size_t nl, const char *d, size_t dl)
{
    return dl && nl >= dl && !memcmp(name + nl - dl, d, dl) && (nl == dl || name[nl - dl - 1] == '.');
}

int nbl_dns_ns_pick(const nbl_dns_ns_t *g, int n, const char *name, bool use_primary)
{
    size_t nl = strlen(name), best_len = 0;
    int best = -1, primary = -1;
    for (int i = 0; i < n; i++) {
        if (!g[i].n_ip) {
            continue;
        }
        if (g[i].primary && primary < 0) {
            primary = i;
        }
        for (int d = 0; d < g[i].n_domain; d++) {
            size_t dl = len_max(g[i].domain[d], NBL_DNS_NAME_CAP);
            if (dl < NBL_DNS_NAME_CAP && dl > best_len && in_domain(name, nl, g[i].domain[d], dl)) {
                best = i;
                best_len = dl;
            }
        }
    }
    return best >= 0 ? best : use_primary ? primary : -1;
}

int nbl_dns_query(uint8_t *buf, size_t cap, uint16_t id, const char *name)
{
    size_t nl = strlen(name);
    if (nl == 0 || nl > 253 || cap < 12 + nl + 2 + 4) {
        return -1;
    }
    memset(buf, 0, 12);
    buf[0] = (uint8_t)(id >> 8);
    buf[1] = (uint8_t)id;
    buf[2] = 0x01; /* RD */
    buf[5] = 1;    /* QDCOUNT */
    size_t o = 12;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0 || l > 63) {
            return -1;
        }
        buf[o++] = (uint8_t)l;
        memcpy(buf + o, p, l);
        o += l;
        p += l + (dot ? 1 : 0);
        if (dot && !*p) {
            return -1;
        }
    }
    buf[o++] = 0;
    buf[o++] = 0;
    buf[o++] = 1; /* QTYPE A */
    buf[o++] = 0;
    buf[o++] = 1; /* QCLASS IN */
    return (int)o;
}

/* Skips a (possibly compressed) name at *o. */
static bool skip_name(const uint8_t *b, size_t len, size_t *o)
{
    for (int labels = 0; labels < 128; labels++) {
        if (*o >= len) {
            return false;
        }
        uint8_t l = b[*o];
        if ((l & 0xc0) == 0xc0) {
            *o += 2;
            return *o <= len;
        }
        if (l & 0xc0) {
            return false;
        }
        *o += 1 + (size_t)l;
        if (l == 0) {
            return *o <= len;
        }
    }
    return false;
}

static char lc(uint8_t c)
{
    return (char)(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
}

nbl_dns_ans_t nbl_dns_answer_all(const uint8_t *b, size_t len, const uint8_t *q, size_t qlen, uint32_t *ip4,
                                 int cap, int *n)
{
    *n = 0;
    if (len < 12 || qlen < 12 || b[0] != q[0] || b[1] != q[1] || !(b[2] & 0x80) || (b[2] & 0x78)) {
        return NBL_DNS_ANS_FAIL; /* other ID, not a response, or not a standard query */
    }
    if (b[2] & 0x02) {
        return NBL_DNS_ANS_FAIL; /* truncated: no TCP fallback */
    }
    unsigned rcode = b[3] & 0x0f;
    if (rcode == 3) {
        return NBL_DNS_ANS_NONE;
    }
    if (rcode != 0 || b[4] != 0 || b[5] != 1) {
        return NBL_DNS_ANS_FAIL;
    }
    /* the question must be ours (case may differ: RFC 4343, 0x20 randomisation) */
    size_t qs = qlen - 12;
    if (len < 12 + qs) {
        return NBL_DNS_ANS_FAIL;
    }
    for (size_t i = 0; i < qs; i++) {
        if (lc(b[12 + i]) != lc(q[12 + i])) {
            return NBL_DNS_ANS_FAIL;
        }
    }
    size_t o = 12 + qs;
    unsigned an = (unsigned)b[6] << 8 | b[7];
    for (unsigned i = 0; i < an; i++) {
        if (!skip_name(b, len, &o) || o + 10 > len) {
            return *n ? NBL_DNS_ANS_A : NBL_DNS_ANS_FAIL;
        }
        unsigned type = (unsigned)b[o] << 8 | b[o + 1], cls = (unsigned)b[o + 2] << 8 | b[o + 3];
        size_t rdl = (size_t)b[o + 8] << 8 | b[o + 9];
        o += 10;
        if (o + rdl > len) {
            return *n ? NBL_DNS_ANS_A : NBL_DNS_ANS_FAIL;
        }
        if (type == 1 && cls == 1 && rdl == 4) {
            uint32_t a4;
            memcpy(&a4, b + o, 4);
            bool dup = false;
            for (int k = 0; k < *n && !dup; k++) {
                dup = ip4[k] == a4;
            }
            if (!dup && *n < cap) {
                ip4[(*n)++] = a4;
            }
        }
        o += rdl; /* CNAME and others: the A records follow */
    }
    return *n ? NBL_DNS_ANS_A : NBL_DNS_ANS_NONE;
}

nbl_dns_ans_t nbl_dns_answer(const uint8_t *b, size_t len, const uint8_t *q, size_t qlen, uint32_t *ip4)
{
    int n;
    return nbl_dns_answer_all(b, len, q, qlen, ip4, 1, &n);
}

int nbl_dns_droute_match(const char *pattern, const char *name)
{
    size_t pl = strlen(pattern), nl = strlen(name);
    if (pl > 2 && pattern[0] == '*' && pattern[1] == '.') {
        /* subdomains only, as the official client's DNS route handler (not the apex) */
        return nl > pl - 1 && in_domain(name, nl, pattern + 2, pl - 2) ? (int)(pl - 2) : -1;
    }
    return pl == nl && !memcmp(pattern, name, nl) ? (int)nl + NBL_DNS_NAME_CAP : -1;
}

int nbl_dns_fwd_match(const char *pattern, const char *name)
{
    size_t pl = strlen(pattern), nl = strlen(name);
    if (pl > 2 && pattern[0] == '*' && pattern[1] == '.') {
        /* the routing peer's forwarder: the domain itself and its subdomains */
        return in_domain(name, nl, pattern + 2, pl - 2) ? (int)(pl - 2) : -1;
    }
    return pl == nl && !memcmp(pattern, name, nl) ? (int)nl + NBL_DNS_NAME_CAP : -1;
}

int nbl_dns_parse_query(const uint8_t *b, size_t len, char *name, size_t cap, uint16_t *qtype, size_t *qend)
{
    /* a standard query (QR 0, opcode 0) with exactly one question; further sections (EDNS) ignored */
    if (len < 12 || (b[2] & 0x80) || (b[2] & 0x78) || b[4] != 0 || b[5] != 1 || cap == 0) {
        return -1;
    }
    size_t o = 12, n = 0;
    for (;;) {
        if (o >= len) {
            return -1;
        }
        uint8_t l = b[o++];
        if (l == 0) {
            break;
        }
        if (l > 63 || o + l > len || n + l + 1 >= cap) {
            return -1; /* compression is not allowed in a question */
        }
        if (n) {
            name[n++] = '.';
        }
        for (uint8_t i = 0; i < l; i++) {
            name[n++] = lc(b[o + i]);
        }
        o += l;
    }
    name[n] = 0;
    if (o + 4 > len || b[o + 2] != 0 || b[o + 3] != 1) {
        return -1; /* class IN only */
    }
    *qtype = (uint16_t)(b[o] << 8 | b[o + 1]);
    *qend = o + 4;
    return 0;
}

int nbl_dns_reply(uint8_t *out, size_t cap, const uint8_t *q, size_t qend, unsigned rcode, const uint32_t *ip4,
                  int n, uint32_t ttl)
{
    if (qend < 12 || cap < qend || n < 0 || (size_t)n * 16 > cap - qend || n > 0xff) {
        return -1;
    }
    memcpy(out, q, qend);
    out[2] = (uint8_t)(0x80 | (q[2] & 0x01)); /* QR, opcode 0, RD as asked */
    out[3] = (uint8_t)(0x80 | (rcode & 0x0f)); /* RA */
    out[6] = 0;
    out[7] = (uint8_t)n;
    memset(out + 8, 0, 4); /* no authority or additional records */
    size_t o = qend;
    for (int i = 0; i < n; i++) {
        const uint8_t rr[] = {0xc0, 12, 0, 1, 0, 1, (uint8_t)(ttl >> 24), (uint8_t)(ttl >> 16),
                              (uint8_t)(ttl >> 8), (uint8_t)ttl, 0, 4};
        memcpy(out + o, rr, sizeof(rr));
        memcpy(out + o + sizeof(rr), &ip4[i], 4);
        o += 16;
    }
    return (int)o;
}
