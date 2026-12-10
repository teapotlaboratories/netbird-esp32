// Debug bundles for remote jobs: zip archive, anonymizer, log ring. See nbl_bundle.h.
#include "nbl_bundle.h"

#include <stdio.h>
#include <string.h>

uint32_t nbl_zip_crc32(uint32_t crc, const void *data, size_t n)
{
    static const uint32_t t[16] = {
        0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac, 0x76dc4190, 0x6b6b51f4, 0x4db26158, 0x5005713c,
        0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c, 0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c,
    };
    const uint8_t *p = data;
    crc = ~crc;
    for (size_t i = 0; i < n; i++) {
        crc ^= p[i];
        crc = (crc >> 4) ^ t[crc & 15];
        crc = (crc >> 4) ^ t[crc & 15];
    }
    return ~crc;
}

/* ------------------------------ zip archive ------------------------------ */

#define ZIP_LOCAL 30
#define ZIP_CENTRAL 46
#define ZIP_FLAGS 0x0800 /* UTF-8 names */

static void put16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
    put16(p, v);
    put16(p + 2, v >> 16);
}

size_t nbl_zip_need(const char *name, size_t n)
{
    return ZIP_LOCAL + ZIP_CENTRAL + 2 * strlen(name) + n;
}

void nbl_zip_init(nbl_zip_t *z, uint8_t *buf, size_t cap, int year, int month, int day, int hour, int min, int sec)
{
    memset(z, 0, sizeof(*z));
    z->buf = buf;
    z->cap = cap;
    if (year < 1980 || year > 2107 || month < 1 || month > 12 || day < 1 || day > 31) {
        year = 1980; /* clock not set: the earliest date zip can store */
        month = day = 1;
        hour = min = sec = 0;
    }
    z->dos_time = (uint16_t)((hour << 11) | (min << 5) | (sec / 2));
    z->dos_date = (uint16_t)(((year - 1980) << 9) | (month << 5) | day);
}

void nbl_zip_add(nbl_zip_t *z, const char *name, const void *data, size_t n)
{
    size_t nl = strlen(name);
    /* the central directory entry and the end record must still fit afterwards */
    size_t reserve = NBL_ZIP_END_NEED;
    for (int i = 0; i < z->n; i++) {
        reserve += ZIP_CENTRAL + strlen(z->f[i].name);
    }
    if (z->err || z->n >= NBL_ZIP_FILES || nl > 0xffff || n > 0xffffffffu ||
        z->len + ZIP_LOCAL + nl + n + ZIP_CENTRAL + nl + reserve > z->cap) {
        z->err = true;
        return;
    }
    uint8_t *h = z->buf + z->len;
    uint32_t crc = nbl_zip_crc32(0, data, n);
    put32(h, 0x04034b50);
    put16(h + 4, 20);
    put16(h + 6, ZIP_FLAGS);
    put16(h + 8, 0); /* stored */
    put16(h + 10, z->dos_time);
    put16(h + 12, z->dos_date);
    put32(h + 14, crc);
    put32(h + 18, (uint32_t)n);
    put32(h + 22, (uint32_t)n);
    put16(h + 26, (uint32_t)nl);
    put16(h + 28, 0);
    memcpy(h + ZIP_LOCAL, name, nl);
    if (n) {
        memcpy(h + ZIP_LOCAL + nl, data, n);
    }
    z->f[z->n].name = name;
    z->f[z->n].crc = crc;
    z->f[z->n].size = (uint32_t)n;
    z->f[z->n].off = (uint32_t)z->len;
    z->n++;
    z->len += ZIP_LOCAL + nl + n;
}

size_t nbl_zip_finish(nbl_zip_t *z)
{
    if (z->err) {
        return 0;
    }
    size_t cd = z->len;
    for (int i = 0; i < z->n; i++) {
        size_t nl = strlen(z->f[i].name);
        if (z->len + ZIP_CENTRAL + nl + NBL_ZIP_END_NEED > z->cap) {
            z->err = true;
            return 0;
        }
        uint8_t *h = z->buf + z->len;
        memset(h, 0, ZIP_CENTRAL);
        put32(h, 0x02014b50);
        put16(h + 4, 20); /* made by: MS-DOS, version 2.0 */
        put16(h + 6, 20);
        put16(h + 8, ZIP_FLAGS);
        put16(h + 12, z->dos_time);
        put16(h + 14, z->dos_date);
        put32(h + 16, z->f[i].crc);
        put32(h + 20, z->f[i].size);
        put32(h + 24, z->f[i].size);
        put16(h + 28, (uint32_t)nl);
        put32(h + 42, z->f[i].off);
        memcpy(h + ZIP_CENTRAL, z->f[i].name, nl);
        z->len += ZIP_CENTRAL + nl;
    }
    uint8_t *e = z->buf + z->len;
    memset(e, 0, NBL_ZIP_END_NEED);
    put32(e, 0x06054b50);
    put16(e + 8, (uint32_t)z->n);
    put16(e + 10, (uint32_t)z->n);
    put32(e + 12, (uint32_t)(z->len - cd));
    put32(e + 16, (uint32_t)cd);
    z->len += NBL_ZIP_END_NEED;
    return z->len;
}

/* ------------------------------ anonymizer ------------------------------ */

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))
#define ANON_PUB_START IP4(198, 51, 100, 0)
#define ANON_INT_START IP4(198, 18, 0, 0)
#define ANON_OVERFLOW IP4(192, 0, 2, 1) /* table full: still hidden, no longer consistent */

static const char *const PROTECTED[] = {"netbird.io", "netbird.selfhosted", "netbird.cloud", "netbird.stage"};
#define INFRA_DOMAIN "netbird.io"
#define ANON_TLD ".domain"

static char lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static bool is_word(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static bool is_label(char c)
{
    return is_word(c) || c == '-';
}

static int hexv(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = lower(c);
    return (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

static bool is_b64(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '+' || c == '/';
}

nbl_anon_level_t nbl_anon_parse_level(const char *s)
{
    if (!s || !s[0]) {
        return NBL_ANON_DEFAULT;
    }
    const char *d = "default";
    size_t i = 0;
    for (; s[i] && d[i] && lower(s[i]) == d[i]; i++) {
    }
    return (!s[i] && !d[i]) ? NBL_ANON_DEFAULT : NBL_ANON_STRICT;
}

void nbl_anon_init(nbl_anon_t *a, nbl_anon_level_t level, uint32_t (*rnd)(void))
{
    memset(a, 0, sizeof(*a));
    a->level = level;
    a->next_pub = ANON_PUB_START;
    a->next_int = ANON_INT_START;
    a->rnd = rnd;
}

static bool ip_in(uint32_t ip, uint32_t net, int prefix)
{
    uint32_t m = prefix ? ~0u << (32 - prefix) : 0;
    return (ip & m) == (net & m);
}

static bool ip_internal(uint32_t ip)
{
    return ip_in(ip, IP4(10, 0, 0, 0), 8) || ip_in(ip, IP4(172, 16, 0, 0), 12) ||
           ip_in(ip, IP4(192, 168, 0, 0), 16) || ip_in(ip, IP4(100, 64, 0, 0), 10) ||
           ip_in(ip, IP4(169, 254, 0, 0), 16);
}

static bool ip_kept(const nbl_anon_t *a, uint32_t ip)
{
    static const uint32_t well_known[] = {
        IP4(8, 8, 8, 8), IP4(8, 8, 4, 4), IP4(1, 1, 1, 1), IP4(1, 0, 0, 1),
        IP4(9, 9, 9, 9), IP4(149, 112, 112, 112), IP4(128, 0, 0, 0),
    };
    if (ip_in(ip, IP4(127, 0, 0, 0), 8) || ip == 0 || ip_in(ip, IP4(224, 0, 0, 0), 4) ||
        ip_in(ip, IP4(255, 0, 0, 0), 8) /* netmasks and broadcast */ || ip == ANON_OVERFLOW) {
        return true;
    }
    for (size_t i = 0; i < sizeof(well_known) / sizeof(well_known[0]); i++) {
        if (ip == well_known[i]) {
            return true;
        }
    }
    return (ip >= ANON_PUB_START && ip < a->next_pub) || (ip >= ANON_INT_START && ip < a->next_int);
}

uint32_t nbl_anon_ip(nbl_anon_t *a, uint32_t ip)
{
    if (ip_kept(a, ip)) {
        return ip;
    }
    bool internal = ip_internal(ip);
    if (internal && a->level < NBL_ANON_STRICT) {
        return ip;
    }
    for (int i = 0; i < a->n_ip; i++) {
        if (a->ip_from[i] == ip) {
            return a->ip_to[i];
        }
    }
    if (a->n_ip >= NBL_ANON_IPS) {
        a->full = true;
        return ANON_OVERFLOW;
    }
    uint32_t to = internal ? a->next_int++ : a->next_pub++;
    a->ip_from[a->n_ip] = ip;
    a->ip_to[a->n_ip++] = to;
    return to;
}

static void rand_str(nbl_anon_t *a, char *out, int n)
{
    static const char letters[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (int i = 0; i < n; i++) {
        out[i] = letters[(a->rnd ? a->rnd() : (uint32_t)i * 7u) % 62u];
    }
    out[n] = 0;
}

/* Registers from -> to for the text passes, longest first (a longer name wins over its base). */
static void dom_put(nbl_anon_t *a, const char *from, const char *to)
{
    size_t fl = strlen(from);
    if (!strcmp(from, to)) {
        return;
    }
    if (fl >= NBL_ANON_NAME_CAP || strlen(to) >= NBL_ANON_NAME_CAP || a->n_dom >= NBL_ANON_DOMAINS) {
        a->full = true; /* left as it is in the text */
        return;
    }
    int at = a->n_dom;
    for (int i = 0; i < a->n_dom; i++) {
        if (!strcmp(a->dom[i].from, from)) {
            return;
        }
        if (at == a->n_dom && strlen(a->dom[i].from) < fl) {
            at = i;
        }
    }
    memmove(&a->dom[at + 1], &a->dom[at], (size_t)(a->n_dom - at) * sizeof(a->dom[0]));
    strcpy(a->dom[at].from, from);
    strcpy(a->dom[at].to, to);
    a->n_dom++;
}

static const char *dom_get(const nbl_anon_t *a, const char *from)
{
    for (int i = 0; i < a->n_dom; i++) {
        if (!strcmp(a->dom[i].from, from)) {
            return a->dom[i].to;
        }
    }
    return NULL;
}

/* Each label of prefix ("a.b") replaced with "<what>-<n>", the same label always the same number.
 * Returns false if the result does not fit. */
static bool anon_labels(nbl_anon_t *a, const char *prefix, size_t pl, const char *what, char *out, size_t cap)
{
    size_t o = 0;
    if (!cap) {
        return false;
    }
    out[0] = 0; /* also the result for an empty prefix (".example.com") */
    for (size_t s = 0; s < pl;) {
        size_t e = s;
        while (e < pl && prefix[e] != '.') {
            e++;
        }
        char lab[NBL_ANON_NAME_CAP];
        size_t ll = e - s;
        if (ll >= sizeof(lab)) {
            return false;
        }
        memcpy(lab, prefix + s, ll);
        lab[ll] = 0;
        const char *to = lab;
        if (strcmp(lab, "*") != 0) {
            to = NULL;
            for (int i = 0; i < a->n_lab && !to; i++) {
                if (!strcmp(a->lab[i].from, lab) || !strcmp(a->lab[i].to, lab)) {
                    to = a->lab[i].to;
                }
            }
            if (!to) {
                if (a->n_lab >= NBL_ANON_LABELS) {
                    a->full = true;
                    return false;
                }
                strcpy(a->lab[a->n_lab].from, lab);
                snprintf(a->lab[a->n_lab].to, sizeof(a->lab[0].to), "%s-%d", what, a->n_lab + 1);
                to = a->lab[a->n_lab++].to;
            }
        }
        int w = snprintf(out + o, cap - o, "%s%s", o ? "." : "", to);
        if (w < 0 || (size_t)w >= cap - o) {
            return false;
        }
        o += (size_t)w;
        s = e + 1;
    }
    return true;
}

static bool ends_with(const char *s, size_t sl, const char *suf)
{
    size_t n = strlen(suf);
    return sl >= n && !memcmp(s + sl - n, suf, n);
}

void nbl_anon_domain(nbl_anon_t *a, const char *domain, char *out, size_t cap)
{
    char d[NBL_ANON_NAME_CAP], res[NBL_ANON_NAME_CAP];
    size_t dl = strlen(domain);
    bool dot = dl && domain[dl - 1] == '.';
    if (dot) {
        dl--;
    }
    if (out && cap) {
        snprintf(out, cap, "%s", domain);
    }
    bool numeric = true;
    for (size_t i = 0; i < dl; i++) {
        numeric = numeric && ((domain[i] >= '0' && domain[i] <= '9') || domain[i] == '.');
    }
    if (dl == 0 || dl >= sizeof(d) || numeric) {
        return; /* empty, too long to keep, or an address (the address passes handle it) */
    }
    for (size_t i = 0; i < dl; i++) {
        d[i] = lower(domain[i]);
    }
    d[dl] = 0;
    if (ends_with(d, dl, ANON_TLD)) {
        return;
    }
    const char *known = dom_get(a, d);
    if (known) {
        if (out && cap) {
            snprintf(out, cap, "%s%s", known, dot ? "." : "");
        }
        return;
    }
    for (size_t i = 0; i < sizeof(PROTECTED) / sizeof(PROTECTED[0]); i++) {
        const char *p = PROTECTED[i];
        size_t pl = strlen(p);
        if (strcmp(d, p) != 0 && !(dl > pl && ends_with(d, dl, p) && d[dl - pl - 1] == '.')) {
            continue;
        }
        if (a->level < NBL_ANON_STRICT || dl == pl || !strcmp(p, INFRA_DOMAIN)) {
            return;
        }
        if (!anon_labels(a, d, dl - pl - 1, "peer", res, sizeof(res) - pl - 1)) {
            return;
        }
        strcat(res, ".");
        strcat(res, p);
        dom_put(a, d, res);
        if (out && cap) {
            snprintf(out, cap, "%s%s", res, dot ? "." : "");
        }
        return;
    }
    /* the last two labels: the part the placeholder replaces */
    const char *base = d + dl;
    int dots = 0;
    while (base > d) {
        base--;
        if (*base == '.' && ++dots == 2) {
            base++;
            break;
        }
    }
    if (dots == 0) {
        return; /* a single label */
    }
    const char *anon_base = dom_get(a, base);
    char nb[24];
    if (!anon_base) {
        char r[6];
        rand_str(a, r, 5);
        snprintf(nb, sizeof(nb), "anon-%s" ANON_TLD, r);
        dom_put(a, base, nb);
        anon_base = dom_get(a, base);
        if (!anon_base) {
            return; /* table full */
        }
    }
    size_t prefix = (size_t)(base - d);
    if (prefix == 0) {
        snprintf(res, sizeof(res), "%s", anon_base);
    } else if (a->level >= NBL_ANON_STRICT) {
        if (!anon_labels(a, d, prefix - 1, "host", res, sizeof(res) - strlen(anon_base) - 1)) {
            return;
        }
        strcat(res, ".");
        strcat(res, anon_base);
        dom_put(a, d, res);
    } else {
        /* the labels in front stay; the text passes replace the base wherever it occurs */
        snprintf(res, sizeof(res), "%.*s%s", (int)prefix, d, anon_base);
    }
    if (out && cap) {
        snprintf(out, cap, "%s%s", res, dot ? "." : "");
    }
}

void nbl_anon_name(nbl_anon_t *a, const char *name)
{
    char res[NBL_ANON_NAME_CAP];
    if (a->level < NBL_ANON_STRICT || !name[0] || strlen(name) >= NBL_ANON_NAME_CAP || strchr(name, '.')) {
        return;
    }
    char low[NBL_ANON_NAME_CAP];
    size_t l = strlen(name);
    for (size_t i = 0; i <= l; i++) {
        low[i] = lower(name[i]);
    }
    if (anon_labels(a, low, l, "peer", res, sizeof(res))) {
        dom_put(a, low, res);
    }
}

static void b64(const uint8_t *in, size_t n, char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < n ? (uint32_t)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        out[o++] = t[(v >> 18) & 63];
        out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < n ? t[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? t[v & 63] : '=';
    }
    out[o] = 0;
}

const char *nbl_anon_key(nbl_anon_t *a, const char *key)
{
    for (int i = 0; i < a->n_key; i++) {
        if (!memcmp(a->key_from[i], key, 44) || !memcmp(a->key_to[i], key, 44)) {
            return a->key_to[i];
        }
    }
    if (a->n_key >= NBL_ANON_KEYS) {
        a->full = true; /* the overflow placeholder, and its short form stays */
        return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    }
    uint8_t r[32];
    for (int i = 0; i < 32; i++) {
        r[i] = (uint8_t)(a->rnd ? a->rnd() : (uint32_t)i);
    }
    memcpy(a->key_from[a->n_key], key, 44);
    a->key_from[a->n_key][44] = 0;
    b64(r, 32, a->key_to[a->n_key]);
    return a->key_to[a->n_key++];
}

/* Matches an IPv4 address at s (not preceded by a word character: checked by the caller), as
 * the official client's pattern \b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b. Returns its length or 0;
 * *valid is false if an octet is over 255 (left as it is, as there). */
static size_t match_ip(const char *s, size_t n, uint32_t *ip, bool *valid)
{
    size_t i = 0;
    uint32_t v = 0;
    *valid = true;
    for (int part = 0; part < 4; part++) {
        size_t d = 0;
        unsigned o = 0;
        while (i < n && d < 3 && s[i] >= '0' && s[i] <= '9') {
            o = o * 10 + (unsigned)(s[i] - '0');
            i++;
            d++;
        }
        if (d == 0) {
            return 0;
        }
        if (o > 255) {
            *valid = false;
        }
        v = v << 8 | (o & 0xff);
        if (part < 3) {
            if (i >= n || s[i] != '.') {
                return 0;
            }
            i++;
        }
    }
    if (i < n && is_word(s[i])) {
        return 0;
    }
    *ip = v;
    return i;
}

static size_t match_mac(const char *s, size_t n, uint8_t mac[6])
{
    if (n < 17) {
        return 0;
    }
    char sep = s[2];
    if (sep != ':' && sep != '-') {
        return 0;
    }
    for (int k = 0; k < 6; k++) {
        int h = hexv(s[k * 3]), l = hexv(s[k * 3 + 1]);
        if (h < 0 || l < 0 || (k < 5 && s[k * 3 + 2] != sep)) {
            return 0;
        }
        mac[k] = (uint8_t)(h << 4 | l);
    }
    if (n > 17 && is_word(s[17])) {
        return 0;
    }
    return 17;
}

static int anon_mac(nbl_anon_t *a, const uint8_t mac[6])
{
    for (int i = 0; i < a->n_mac; i++) {
        if (!memcmp(a->mac_from[i], mac, 6)) {
            return i + 1;
        }
    }
    if (a->n_mac >= NBL_ANON_MACS) {
        return 0xffffff;
    }
    memcpy(a->mac_from[a->n_mac], mac, 6);
    return ++a->n_mac;
}

/* ---- IPv6 (as the official client: link-local is internal, ULA and global are public at the
 * default level; 2001:db8:ffff:: and, strict, 2001:db8:1:: are the placeholder pools) ---- */

static bool hexc(char c)
{
    return hexv(c) >= 0;
}

/* An IPv6 address at s (no zone, prefix or port): its length, or 0. Needs two colons; an IPv4
 * tail (::ffff:a.b.c.d) is left to the IPv4 pass. */
static size_t match_ip6(const char *s, size_t n, uint8_t ip[16])
{
    size_t e = 0;
    while (e < n && e < 40 && (hexc(s[e]) || s[e] == ':')) {
        e++;
    }
    if (e < n && (s[e] == '.' && e + 1 < n && s[e + 1] >= '0' && s[e + 1] <= '9')) {
        return 0;
    }
    if (e >= 2 && s[e - 1] == ':' && s[e - 2] != ':') {
        e--; /* "fe80::1:" before a port or a colon in the text */
    }
    if (e < n && (is_word(s[e]) || s[e] == ':')) {
        return 0;
    }
    uint16_t g[8];
    int ng = 0, gap = -1, colons = 0;
    size_t i = 0;
    if (e >= 2 && s[0] == ':' && s[1] == ':') {
        gap = 0;
        i = 2;
        colons = 2;
    } else if (e && s[0] == ':') {
        return 0;
    }
    while (i < e) {
        size_t d = 0;
        unsigned v = 0;
        while (i < e && d < 5 && hexc(s[i])) {
            v = v << 4 | (unsigned)hexv(s[i]);
            i++;
            d++;
        }
        if (d == 0 || d > 4 || ng == 8) {
            return 0;
        }
        g[ng++] = (uint16_t)v;
        if (i == e) {
            break;
        }
        i++; /* ':' */
        colons++;
        if (i < e && s[i] == ':') {
            if (gap >= 0) {
                return 0;
            }
            gap = ng;
            i++;
            colons++;
            if (i == e) {
                break;
            }
        } else if (i == e) {
            return 0; /* a single trailing colon */
        }
    }
    if (colons < 2 || (gap < 0 && ng != 8) || (gap >= 0 && ng > 7)) {
        return 0;
    }
    memset(ip, 0, 16);
    int tail = gap < 0 ? 0 : ng - gap, head = gap < 0 ? ng : gap;
    for (int k = 0; k < head; k++) {
        ip[2 * k] = (uint8_t)(g[k] >> 8);
        ip[2 * k + 1] = (uint8_t)g[k];
    }
    for (int k = 0; k < tail; k++) {
        int at = 8 - tail + k;
        ip[2 * at] = (uint8_t)(g[head + k] >> 8);
        ip[2 * at + 1] = (uint8_t)g[head + k];
    }
    return e;
}

/* The placeholder text of an IPv6 address into out, or 0 if it stays as it is. */
static int anon_ip6(nbl_anon_t *a, const uint8_t ip[16], char *out, size_t cap)
{
    static const uint8_t zero[16];
    bool unspec_or_loop = !memcmp(ip, zero, 15) && ip[15] <= 1;
    bool multicast = ip[0] == 0xff;
    bool doc = ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8; /* incl. the pools */
    bool mapped = !memcmp(ip, zero, 10) && ip[10] == 0xff && ip[11] == 0xff;
    if (unspec_or_loop || multicast || doc || mapped) {
        return 0;
    }
    bool link_local = ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80;
    bool ula = (ip[0] & 0xfe) == 0xfc;
    if (link_local && a->level < NBL_ANON_STRICT) {
        return 0;
    }
    bool internal = a->level >= NBL_ANON_STRICT && (link_local || ula);
    uint16_t to = 0xffff;
    for (int i = 0; i < a->n_ip6 && to == 0xffff; i++) {
        if (!memcmp(a->ip6_from[i], ip, 16)) {
            to = a->ip6_to[i];
        }
    }
    if (to == 0xffff) {
        if (a->n_ip6 >= NBL_ANON_IP6S) {
            a->full = true;
            return snprintf(out, cap, "2001:db8:ffff::ffff");
        }
        to = internal ? (uint16_t)(0x8000 | a->next6_int++) : a->next6_pub++;
        memcpy(a->ip6_from[a->n_ip6], ip, 16);
        a->ip6_to[a->n_ip6++] = to;
    }
    const char *pool = to & 0x8000 ? "2001:db8:1::" : "2001:db8:ffff::";
    unsigned k = to & 0x7fff;
    return k ? snprintf(out, cap, "%s%x", pool, k) : snprintf(out, cap, "%s", pool);
}

void nbl_anon_literal(nbl_anon_t *a, const char *s, size_t n, const char *what)
{
    if (n < 3) {
        return;
    }
    if (n >= NBL_ANON_LIT_CAP || a->n_lit >= NBL_ANON_LITS) {
        a->full = true;
        return;
    }
    for (int i = 0; i < a->n_lit; i++) {
        if (strlen(a->lit_from[i]) == n && !memcmp(a->lit_from[i], s, n)) {
            return;
        }
    }
    memcpy(a->lit_from[a->n_lit], s, n);
    a->lit_from[a->n_lit][n] = 0;
    snprintf(a->lit_to[a->n_lit], sizeof(a->lit_to[0]), "%.8s-%c", what, (char)('1' + a->n_lit));
    a->n_lit++;
}

static void seed_between(nbl_anon_t *a, const char *t, size_t n, const char *pre, const char *post)
{
    size_t pl = strlen(pre), ql = strlen(post);
    for (size_t i = 0; i + pl < n; i++) {
        if (memcmp(t + i, pre, pl) != 0) {
            continue;
        }
        size_t b = i + pl;
        for (size_t e = b; e < n && e - b <= NBL_ANON_LIT_CAP && t[e] != '\n'; e++) {
            if (e + ql <= n && !memcmp(t + e, post, ql)) {
                nbl_anon_literal(a, t + b, e - b, "ssid");
                break;
            }
        }
    }
}

void nbl_anon_seed_keys(nbl_anon_t *a, const char *t, size_t n)
{
    static const char *const pre[] = {"Peer ", "peer ", "from ", "to ", "-> ", "with ", "peer="};
    if (a->level < NBL_ANON_STRICT) {
        return;
    }
    for (size_t i = 0; i < n; i++) {
        for (size_t k = 0; k < sizeof(pre) / sizeof(pre[0]); k++) {
            size_t pl = strlen(pre[k]);
            if (i + pl + NBL_ANON_KEY_PREFIX > n || memcmp(t + i, pre[k], pl) != 0 ||
                (i > 0 && is_word(t[i - 1]) && pre[k][pl - 1] == ' ' && pre[k][0] != '-')) {
                continue;
            }
            const char *s = t + i + pl;
            size_t j = 0;
            bool shape = false;
            while (j < NBL_ANON_KEY_PREFIX && is_b64(s[j])) {
                shape |= (s[j] >= '0' && s[j] <= '9') || s[j] == '+' || s[j] == '/' || (j && s[j] >= 'A' && s[j] <= 'Z');
                j++;
            }
            size_t e = i + pl + j;
            if (j != NBL_ANON_KEY_PREFIX || !shape || (e < n && is_b64(t[e]))) {
                continue;
            }
            bool known = false;
            for (int q = 0; q < a->n_key && !known; q++) {
                known = !memcmp(a->key_from[q], s, NBL_ANON_KEY_PREFIX);
            }
            if (!known) {
                /* a key of which only the prefix is known: the rest can never match text */
                char k44[45];
                memcpy(k44, s, NBL_ANON_KEY_PREFIX);
                memset(k44 + NBL_ANON_KEY_PREFIX, '.', 43 - NBL_ANON_KEY_PREFIX);
                k44[43] = '=';
                k44[44] = 0;
                nbl_anon_key(a, k44);
            }
        }
    }
}

void nbl_anon_seed_wifi(nbl_anon_t *a, const char *text, size_t n)
{
    seed_between(a, text, n, "wifi:connected with ", ", aid");
    seed_between(a, text, n, "Connecting to ", "...");
}

typedef struct {
    char *out;
    size_t cap, o;
} wr_t;

static void wr(wr_t *w, const char *s, size_t n)
{
    if (w->o + 1 >= w->cap) {
        return;
    }
    if (n > w->cap - 1 - w->o) {
        n = w->cap - 1 - w->o;
    }
    memcpy(w->out + w->o, s, n);
    w->o += n;
}

size_t nbl_anon_text(nbl_anon_t *a, const char *in, size_t n, char *out, size_t cap)
{
    if (!cap) {
        return 0;
    }
    wr_t w = {out, cap, 0};
    size_t i = 0;
    while (i < n && w.o + 1 < cap) {
        const char *s = in + i;
        size_t left = n - i;
        char prev = i ? in[i - 1] : ' ';
        char tmp[64];
        bool lit = false;
        for (int k = 0; k < a->n_lit && !lit; k++) {
            size_t fl = strlen(a->lit_from[k]);
            if (fl <= left && !memcmp(s, a->lit_from[k], fl)) {
                wr(&w, a->lit_to[k], strlen(a->lit_to[k]));
                i += fl;
                lit = true;
            }
        }
        if (lit) {
            continue;
        }
        if (!is_label(prev)) {
            bool hit = false;
            for (int k = 0; k < a->n_dom && !hit; k++) {
                size_t fl = strlen(a->dom[k].from);
                if (fl > left) {
                    continue;
                }
                size_t j = 0;
                while (j < fl && lower(s[j]) == a->dom[k].from[j]) {
                    j++;
                }
                if (j == fl && (fl == left || !is_label(s[fl]))) {
                    wr(&w, a->dom[k].to, strlen(a->dom[k].to));
                    i += fl;
                    hit = true;
                }
            }
            if (hit) {
                continue;
            }
        }
        if (a->level >= NBL_ANON_STRICT && !is_b64(prev)) {
            size_t j = 0;
            while (j < 43 && j < left && is_b64(s[j])) {
                j++;
            }
            if (j == 43 && left >= 44 && s[43] == '=') {
                wr(&w, nbl_anon_key(a, s), 44);
                i += 44;
                continue;
            }
            /* the short form the log prints: the first 8 characters of a known key */
            bool hit = false;
            bool short_form = j >= NBL_ANON_KEY_PREFIX && (j == NBL_ANON_KEY_PREFIX || !is_b64(s[NBL_ANON_KEY_PREFIX]));
            for (int k = 0; short_form && k < a->n_key && !hit; k++) {
                if (!memcmp(s, a->key_from[k], NBL_ANON_KEY_PREFIX)) {
                    wr(&w, a->key_to[k], NBL_ANON_KEY_PREFIX);
                    i += NBL_ANON_KEY_PREFIX;
                    hit = true;
                }
            }
            if (hit) {
                continue;
            }
        }
        if (!is_word(prev) && hexv(s[0]) >= 0) {
            uint8_t mac[6];
            size_t ml = match_mac(s, left, mac);
            if (ml) {
                bool zero = !(mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]);
                bool placeholder = mac[0] == 2 && !mac[1] && !mac[2];
                if ((mac[0] & 1) || zero || placeholder) {
                    wr(&w, s, ml);
                } else {
                    int k = anon_mac(a, mac);
                    char sep = s[2];
                    int l = snprintf(tmp, sizeof(tmp), "02%c00%c00%c%02x%c%02x%c%02x", sep, sep, sep, (k >> 16) & 0xff,
                                     sep, (k >> 8) & 0xff, sep, k & 0xff);
                    wr(&w, tmp, (size_t)l);
                }
                i += ml;
                continue;
            }
        }
        if (!is_word(prev) && prev != ':' && prev != '.' && (hexc(s[0]) || s[0] == ':')) {
            uint8_t ip6[16];
            size_t l6 = match_ip6(s, left, ip6);
            if (l6) {
                int l = anon_ip6(a, ip6, tmp, sizeof(tmp));
                wr(&w, l > 0 ? tmp : s, l > 0 ? (size_t)l : l6);
                i += l6;
                continue;
            }
        }
        if (!is_word(prev) && s[0] >= '0' && s[0] <= '9') {
            uint32_t ip;
            bool valid;
            size_t il = match_ip(s, left, &ip, &valid);
            if (il) {
                if (valid) {
                    uint32_t to = nbl_anon_ip(a, ip);
                    int l = snprintf(tmp, sizeof(tmp), "%u.%u.%u.%u", (unsigned)(to >> 24), (unsigned)(to >> 16 & 255),
                                     (unsigned)(to >> 8 & 255), (unsigned)(to & 255));
                    wr(&w, tmp, (size_t)l);
                } else {
                    wr(&w, s, il);
                }
                i += il;
                continue;
            }
        }
        wr(&w, s, 1);
        i++;
    }
    out[w.o] = 0;
    return w.o;
}

/* ------------------------------ log ring ------------------------------ */

void nbl_ring_init(nbl_ring_t *r, char *buf, size_t cap)
{
    r->buf = buf;
    r->cap = cap;
    r->head = 0;
    r->len = 0;
}

static void ring_byte(nbl_ring_t *r, char c)
{
    r->buf[r->head] = c;
    r->head = (r->head + 1) % r->cap;
    if (r->len < r->cap) {
        r->len++;
    }
}

void nbl_ring_put(nbl_ring_t *r, const char *s, size_t n)
{
    if (!r->buf || !r->cap) {
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\033' && i + 1 < n && s[i + 1] == '[') {
            size_t j = i + 2;
            while (j < n && ((s[j] >= '0' && s[j] <= '9') || s[j] == ';')) {
                j++;
            }
            if (j < n) {
                i = j; /* the final letter */
                continue;
            }
        }
        ring_byte(r, s[i]);
    }
}

size_t nbl_ring_copy(const nbl_ring_t *r, char *out, size_t cap)
{
    if (!r->buf || !cap) {
        return 0;
    }
    size_t start = (r->head + r->cap - r->len) % r->cap, n = r->len, skip = 0;
    if (r->len == r->cap) {
        /* wrapped: the first line is cut, start after it */
        while (skip < n && r->buf[(start + skip) % r->cap] != '\n') {
            skip++;
        }
        if (skip < n) {
            skip++;
        }
    }
    size_t o = 0;
    for (size_t k = skip; k < n && o + 1 < cap; k++) {
        out[o++] = r->buf[(start + k) % r->cap];
    }
    out[o] = 0;
    return o;
}
