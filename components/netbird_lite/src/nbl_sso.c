// SSO login with the device authorization grant: platform-independent parts (see nbl_sso.h).
#include "nbl_sso.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int nbl_sso_url(const char *url, char *host, size_t hcap, int *port, char *path, size_t pcap)
{
    if (strncmp(url, "https://", 8) != 0) {
        return -1; /* the token travels in these requests: TLS only */
    }
    const char *p = url + 8;
    size_t hl = strcspn(p, ":/?#");
    if (hl == 0 || hl >= hcap) {
        return -1;
    }
    memcpy(host, p, hl);
    host[hl] = 0;
    p += hl;
    *port = 443;
    if (*p == ':') {
        long v = 0;
        int digits = 0;
        for (p++; *p >= '0' && *p <= '9' && digits < 6; p++, digits++) {
            v = v * 10 + (*p - '0');
        }
        if (digits == 0 || v < 1 || v > 65535 || (*p && *p != '/' && *p != '?')) {
            return -1;
        }
        *port = (int)v;
    }
    const char *frag = strchr(p, '#');
    size_t pl = frag ? (size_t)(frag - p) : strlen(p);
    if (pl + 2 > pcap) {
        return -1;
    }
    size_t o = 0;
    if (*p != '/') {
        path[o++] = '/';
    }
    memcpy(path + o, p, pl);
    path[o + pl] = 0;
    return 0;
}

int nbl_sso_form_add(char *out, size_t cap, int pos, const char *k, const char *v)
{
    static const char hex[] = "0123456789ABCDEF";
    if (pos < 0 || (size_t)pos >= cap) {
        return -1;
    }
    size_t o = (size_t)pos;
    const char *parts[2] = {k, v};
    if (o > 0) {
        if (o + 1 >= cap) {
            goto full;
        }
        out[o++] = '&';
    }
    for (int i = 0; i < 2; i++) {
        if (i == 1) {
            if (o + 1 >= cap) {
                goto full;
            }
            out[o++] = '=';
        }
        for (const unsigned char *s = (const unsigned char *)parts[i]; *s; s++) {
            bool plain = (*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') ||
                         *s == '-' || *s == '.' || *s == '_' || *s == '~';
            if (o + (plain ? 1 : 3) >= cap) {
                goto full;
            }
            if (plain) {
                out[o++] = (char)*s;
            } else {
                out[o++] = '%';
                out[o++] = hex[*s >> 4];
                out[o++] = hex[*s & 15];
            }
        }
    }
    out[o] = 0;
    return (int)o;
full:
    out[pos] = 0;
    return -1;
}

/* ---------------------------------- JSON ---------------------------------- */

static const char *skip_ws(const char *p, const char *e)
{
    while (p < e && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
        p++;
    }
    return p;
}

static int hexval(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* p at the opening quote. Decodes into out (if not NULL); *len gets the decoded length, or
 * cap when it did not fit. Returns the position after the closing quote, or NULL. */
static const char *json_string(const char *p, const char *e, char *out, size_t cap, size_t *len)
{
    size_t o = 0;
    bool over = false;
    for (p++; p < e; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"') {
            if (out && cap) {
                out[over ? cap - 1 : o] = 0;
            }
            *len = over ? cap : o;
            return p + 1;
        }
        if (c < 0x20) {
            return NULL;
        }
        if (c == '\\') {
            if (++p >= e) {
                return NULL;
            }
            switch (*p) {
            case '"': case '\\': case '/': c = (unsigned char)*p; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                if (e - p < 5) {
                    return NULL;
                }
                int v = 0;
                for (int i = 1; i <= 4; i++) {
                    int h = hexval(p[i]);
                    if (h < 0) {
                        return NULL;
                    }
                    v = v << 4 | h;
                }
                p += 4;
                c = v < 0x80 ? (unsigned char)v : '?'; /* the values we use are ASCII */
                break;
            }
            default:
                return NULL;
            }
        }
        if (c < 0x20 || c == 0x7f) {
            c = '?'; /* an escaped control character (\n, \u001b): not into logs or URLs */
        }
        if (out && !over) {
            if (o + 1 >= cap) {
                over = true;
            } else {
                out[o++] = (char)c;
            }
        }
    }
    return NULL;
}

/* Skips one value of any type. Returns the position after it, or NULL. */
static const char *json_skip(const char *p, const char *e)
{
    size_t l;
    if (p >= e) {
        return NULL;
    }
    if (*p == '"') {
        return json_string(p, e, NULL, 0, &l);
    }
    if (*p == '{' || *p == '[') {
        int depth = 0;
        while (p < e) {
            if (*p == '"') {
                if (!(p = json_string(p, e, NULL, 0, &l))) {
                    return NULL;
                }
                continue;
            }
            if (*p == '{' || *p == '[') {
                depth++;
            } else if (*p == '}' || *p == ']') {
                if (--depth == 0) {
                    return p + 1;
                }
            }
            p++;
        }
        return NULL;
    }
    const char *s = p;
    while (p < e && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\r' &&
           *p != '\n') {
        p++;
    }
    return p > s ? p : NULL;
}

/* Returns the position of the value of the top-level member key, or NULL. */
static const char *json_find(const char *js, size_t n, const char *key)
{
    const char *p = js, *e = js + n;
    p = skip_ws(p, e);
    if (p >= e || *p != '{') {
        return NULL;
    }
    p++;
    for (;;) {
        p = skip_ws(p, e);
        if (p >= e || *p != '"') {
            return NULL; /* also "}": not found */
        }
        char k[40];
        size_t kl;
        if (!(p = json_string(p, e, k, sizeof(k), &kl))) {
            return NULL;
        }
        p = skip_ws(p, e);
        if (p >= e || *p != ':') {
            return NULL;
        }
        p = skip_ws(p + 1, e);
        if (kl < sizeof(k) && !strcmp(k, key)) {
            return p < e ? p : NULL;
        }
        if (!(p = json_skip(p, e))) {
            return NULL;
        }
        p = skip_ws(p, e);
        if (p >= e || *p != ',') {
            return NULL;
        }
        p++;
    }
}

int nbl_json_str(const char *js, size_t n, const char *key, char *out, size_t cap)
{
    const char *p = json_find(js, n, key);
    size_t l;
    if (!p || *p != '"' || cap == 0 || !json_string(p, js + n, out, cap, &l)) {
        if (cap) {
            out[0] = 0;
        }
        return -1;
    }
    if (l >= cap) {
        out[0] = 0;
        return -2;
    }
    return 0;
}

int nbl_json_int(const char *js, size_t n, const char *key, long *v)
{
    const char *p = json_find(js, n, key), *e = js + n;
    if (!p || *p < '0' || *p > '9') {
        return -1;
    }
    long r = 0;
    for (; p < e && *p >= '0' && *p <= '9'; p++) {
        if (r > 100000000L) {
            return -1;
        }
        r = r * 10 + (*p - '0');
    }
    if (p < e && (*p == '.' || *p == 'e' || *p == 'E')) {
        return -1; /* 5.9e3 is not 5: the caller's default instead */
    }
    *v = r;
    return 0;
}

int nbl_json_get(const char *js, size_t n, const char *key, const char **v, size_t *vn)
{
    const char *p = json_find(js, n, key), *q;
    if (!p || !(q = json_skip(p, js + n))) {
        return -1;
    }
    *v = p;
    *vn = (size_t)(q - p);
    return 0;
}

int nbl_json_at(const char *js, size_t n, size_t i, const char **v, size_t *vn)
{
    const char *p = js, *e = js + n;
    p = skip_ws(p, e);
    if (p >= e || *p != '[') {
        return -1;
    }
    p = skip_ws(p + 1, e);
    for (size_t k = 0;; k++) {
        if (p >= e || *p == ']') {
            return -1;
        }
        const char *q = json_skip(p, e);
        if (!q) {
            return -1;
        }
        if (k == i) {
            *v = p;
            *vn = (size_t)(q - p);
            return 0;
        }
        p = skip_ws(q, e);
        if (p >= e || *p != ',') {
            return -1;
        }
        p = skip_ws(p + 1, e);
    }
}

/* ---------------------------------- HTTP ---------------------------------- */

static const char *find(const char *p, const char *e, const char *s)
{
    size_t l = strlen(s);
    for (; (size_t)(e - p) >= l; p++) {
        if (!memcmp(p, s, l)) {
            return p;
        }
    }
    return NULL;
}

static bool hdr_is(const char *line, const char *le, const char *name)
{
    size_t l = strlen(name);
    if ((size_t)(le - line) < l) {
        return false;
    }
    for (size_t i = 0; i < l; i++) {
        char c = line[i];
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
        if (c != name[i]) {
            return false;
        }
    }
    return true;
}

/* The status line and the headers: the status, the end of the headers (*he: the "\r\n\r\n"),
 * Content-Length (-1: none) and chunked. -1: not (yet) a complete head, or malformed. */
static int http_head(const char *buf, size_t n, const char **he_out, long *clen_out, bool *chunked_out)
{
    const char *e = buf + n;
    if (n < 13 || memcmp(buf, "HTTP/1.", 7) != 0 || buf[8] != ' ') {
        return -1;
    }
    int status = 0;
    for (int i = 9; i < 12; i++) {
        if (buf[i] < '0' || buf[i] > '9') {
            return -1;
        }
        status = status * 10 + (buf[i] - '0');
    }
    if (buf[12] != ' ' && buf[12] != '\r') {
        return -1; /* "HTTP/1.1 2000" */
    }
    const char *he = find(buf, e, "\r\n\r\n");
    if (!he) {
        return -1;
    }
    long clen = -1;
    bool chunked = false;
    for (const char *l = find(buf, he, "\r\n"); l && l < he; l = find(l + 2, he + 2, "\r\n")) {
        const char *ls = l + 2, *le = find(ls, he + 2, "\r\n");
        if (!le) {
            break;
        }
        if (hdr_is(ls, le, "content-length:")) {
            const char *q = ls + 15;
            while (q < le && (*q == ' ' || *q == '\t')) {
                q++;
            }
            long v = 0;
            int digits = 0;
            for (; q < le && *q >= '0' && *q <= '9'; q++, digits++) {
                if (v > 10000000L) {
                    return -1;
                }
                v = v * 10 + (*q - '0');
            }
            while (q < le && (*q == ' ' || *q == '\t')) {
                q++;
            }
            if (!digits || q != le || (clen >= 0 && clen != v)) {
                return -1; /* "-5", junk, or two that differ (RFC 9112 6.3) */
            }
            clen = v;
        } else if (hdr_is(ls, le, "transfer-encoding:") && find(ls, le, "chunked")) {
            chunked = true;
        }
        if (le >= he) {
            break;
        }
    }
    *he_out = he;
    *clen_out = clen;
    *chunked_out = chunked;
    return status;
}

bool nbl_http_complete(const char *buf, size_t n)
{
    const char *he, *e = buf + n;
    long clen;
    bool chunked;
    int status = http_head(buf, n, &he, &clen, &chunked);
    if (status < 0) {
        return false;
    }
    const char *r = he + 4;
    if (status == 204 || status == 304 || (status >= 100 && status < 200)) {
        return true; /* no body */
    }
    if (chunked) {
        for (;;) {
            size_t sz = 0;
            int digits = 0;
            for (; r < e && hexval(*r) >= 0; r++, digits++) {
                if (sz > 0x1000000) {
                    return true; /* malformed: nothing more to wait for */
                }
                sz = sz << 4 | (size_t)hexval(*r);
            }
            const char *crlf = find(r, e, "\r\n");
            if (!digits || !crlf) {
                return false;
            }
            r = crlf + 2;
            if (sz == 0) {
                return true; /* trailers, if any, are not needed */
            }
            if ((size_t)(e - r) < sz + 2) {
                return false;
            }
            r += sz + 2;
        }
    }
    return clen >= 0 && (size_t)(e - r) >= (size_t)clen; /* neither: until the server closes */
}

int nbl_http_response(char *buf, size_t n, char **body, size_t *blen)
{
    const char *e = buf + n;
    const char *he;
    long clen;
    bool chunked;
    int status = http_head(buf, n, &he, &clen, &chunked);
    if (status < 0) {
        return -1;
    }
    char *b = (char *)he + 4;
    if (chunked) {
        char *r = b, *w = b;
        for (;;) {
            size_t sz = 0;
            int digits = 0;
            for (; r < e && hexval(*r) >= 0; r++, digits++) {
                if (sz > 0x1000000) {
                    return -1;
                }
                sz = sz << 4 | (size_t)hexval(*r);
            }
            const char *crlf = find(r, e, "\r\n"); /* chunk extensions are skipped */
            if (!digits || !crlf) {
                return -1;
            }
            r = (char *)crlf + 2;
            if (sz == 0) {
                break;
            }
            if ((size_t)(e - r) < sz + 2 || memcmp(r + sz, "\r\n", 2) != 0) {
                return -1;
            }
            memmove(w, r, sz);
            w += sz;
            r += sz + 2;
        }
        *body = b;
        *blen = (size_t)(w - b);
        return status;
    }
    size_t avail = (size_t)(e - b);
    if (clen >= 0) {
        if ((size_t)clen > avail) {
            return -1;
        }
        avail = (size_t)clen;
    }
    *body = b;
    *blen = avail;
    return status;
}

/* ---------------------------------- OAuth ---------------------------------- */

int nbl_sso_parse_code(const char *js, size_t n, nbl_sso_code_t *c)
{
    memset(c, 0, sizeof(*c));
    long v;
    if (nbl_json_str(js, n, "device_code", c->device_code, sizeof(c->device_code)) < 0 ||
        nbl_json_str(js, n, "user_code", c->user_code, sizeof(c->user_code)) < 0 || !c->device_code[0] ||
        !c->user_code[0]) {
        return -1;
    }
    if (nbl_json_str(js, n, "verification_uri_complete", c->uri, sizeof(c->uri)) < 0 || !c->uri[0]) {
        /* Auth0 and some others call it verification_url */
        if ((nbl_json_str(js, n, "verification_uri", c->uri, sizeof(c->uri)) < 0 || !c->uri[0]) &&
            (nbl_json_str(js, n, "verification_url", c->uri, sizeof(c->uri)) < 0 || !c->uri[0])) {
            return -1;
        }
    }
    /* RFC 8628 3.5: at least the provider's interval; 5 s if it gives none */
    c->interval_s = nbl_json_int(js, n, "interval", &v) == 0 && v >= 1 ? (int)(v < 600 ? v : 600) : 5;
    /* a short lifetime stays short (the code expires at the provider all the same) */
    c->expires_s = nbl_json_int(js, n, "expires_in", &v) == 0 && v >= 1 ? (int)(v < 86400 ? v : 86400) : 600;
    return 0;
}

nbl_sso_poll_t nbl_sso_parse_token(const char *js, size_t n, bool use_id, char *tok, size_t cap,
                                   char *err, size_t ecap)
{
    if (ecap) {
        err[0] = 0;
    }
    if (cap) {
        tok[0] = 0;
    }
    char e[40];
    int er = nbl_json_str(js, n, "error", e, sizeof(e));
    if (er == 0 && e[0]) {
        if (!strcmp(e, "authorization_pending")) {
            return NBL_SSO_PENDING;
        }
        if (!strcmp(e, "slow_down")) {
            return NBL_SSO_SLOW_DOWN;
        }
        if (!strcmp(e, "access_denied")) {
            return NBL_SSO_DENIED;
        }
        if (!strcmp(e, "expired_token")) {
            return NBL_SSO_EXPIRED;
        }
        if (ecap) {
            strncpy(err, e, ecap - 1);
            err[ecap - 1] = 0;
        }
        return NBL_SSO_ERROR;
    }
    if (er == -2) {
        return NBL_SSO_ERROR;
    }
    int r = nbl_json_str(js, n, use_id ? "id_token" : "access_token", tok, cap);
    if (r < 0 || !tok[0]) {
        if (ecap) {
            strncpy(err, r == -2 ? "token too long" : "no token in the answer", ecap - 1);
            err[ecap - 1] = 0;
        }
        return NBL_SSO_ERROR;
    }
    return NBL_SSO_TOKEN;
}

/* ============================== Login deadline ============================== */

#define SESS_PAST_MAX (30LL * 86400)        /* sessionwatch maxPastHorizon */
#define SESS_AHEAD_MAX (3650LL * 86400)     /* maxDeadlineHorizon: 10 years */

nbl_sess_t nbl_sso_deadline(bool present, int64_t s, int32_t ns, int64_t now, int64_t *deadline)
{
    if (!present) {
        return NBL_SESS_KEEP;
    }
    if (s == 0 && ns == 0) {
        return NBL_SESS_NONE;
    }
    if (s < 0 || s > now + SESS_AHEAD_MAX || s < now - SESS_PAST_MAX) {
        return NBL_SESS_BAD;
    }
    *deadline = s;
    return NBL_SESS_SET;
}

unsigned nbl_sso_step(int64_t now, int64_t deadline, int64_t warn_s, int64_t final_s, unsigned *done)
{
    int64_t left = deadline - now;
    unsigned step = 0;
    if (left <= 0) {
        step = NBL_SSO_STEP_PAST;
    } else if (final_s > 0 && left <= final_s) {
        step = NBL_SSO_STEP_FINAL;
    } else if (warn_s > 0 && left <= warn_s) {
        step = NBL_SSO_STEP_WARN;
    }
    if (!step || (*done & step)) {
        return 0;
    }
    *done |= step | (step - 1); /* the earlier steps are over */
    return step;
}
