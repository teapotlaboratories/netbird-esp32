// Updates from an Eclipse hawkBit server: platform-independent parts (see nbl_hawkbit.h).
#include "nbl_hawkbit.h"

#include <stdio.h>
#include <string.h>

#include "nbl_sso.h" /* nbl_json_* */

/* The member reached by following keys from the object js. Returns 0 or -1. */
static int path(const char *js, size_t n, const char *const *keys, size_t k, const char **v, size_t *vn)
{
    const char *p = js;
    size_t pn = n;
    for (size_t i = 0; i < k; i++) {
        if (nbl_json_get(p, pn, keys[i], &p, &pn) != 0) {
            return -1;
        }
    }
    *v = p;
    *vn = pn;
    return 0;
}

/* _links.<name>.href of the object js into out (cap NBL_HB_HREF); "" if absent. */
static void link(const char *js, size_t n, const char *name, char *out)
{
    const char *keys[] = {"_links", name};
    const char *v;
    size_t vn;
    if (path(js, n, keys, 2, &v, &vn) != 0 || nbl_json_str(v, vn, "href", out, NBL_HB_HREF) != 0) {
        out[0] = 0;
    }
}

long nbl_hb_duration(const char *s)
{
    long f[3];
    for (int i = 0; i < 3; i++) {
        if (s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9') {
            return -1;
        }
        f[i] = (s[0] - '0') * 10 + (s[1] - '0');
        s += 2;
        if (*s != (i < 2 ? ':' : 0)) {
            return -1;
        }
        s += i < 2;
    }
    if (f[1] > 59 || f[2] > 59) {
        return -1;
    }
    return f[0] * 3600 + f[1] * 60 + f[2];
}

int nbl_hb_parse_base(const char *js, size_t n, nbl_hb_base_t *b)
{
    memset(b, 0, sizeof(*b));
    b->sleep_s = -1;
    const char *v;
    size_t vn;
    if (nbl_json_get(js, n, "_links", &v, &vn) != 0 && nbl_json_get(js, n, "config", &v, &vn) != 0) {
        /* neither member: still a valid answer if it is an object ({} when nothing is assigned) */
        const char *p = js;
        while (p < js + n && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) {
            p++;
        }
        if (p >= js + n || *p != '{') {
            return -1;
        }
    }
    const char *keys[] = {"config", "polling"};
    char sl[16];
    if (path(js, n, keys, 2, &v, &vn) == 0 && nbl_json_str(v, vn, "sleep", sl, sizeof(sl)) == 0) {
        b->sleep_s = nbl_hb_duration(sl);
    }
    link(js, n, "deploymentBase", b->deploy);
    link(js, n, "cancelAction", b->cancel);
    char cd[NBL_HB_HREF];
    link(js, n, "configData", cd);
    b->config_data = cd[0] != 0;
    return 0;
}

static nbl_hb_handling_t handling(const char *js, size_t n, const char *key)
{
    char h[12];
    if (nbl_json_str(js, n, key, h, sizeof(h)) != 0) {
        return NBL_HB_FORCED; /* absent: hawkBit's default */
    }
    return !strcmp(h, "skip") ? NBL_HB_SKIP : !strcmp(h, "attempt") ? NBL_HB_ATTEMPT : NBL_HB_FORCED;
}

static int hex32(const char *s, uint8_t *out)
{
    for (int i = 0; i < 32; i++) {
        int b = 0;
        for (int j = 0; j < 2; j++) {
            char c = s[2 * i + j];
            int h = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (h < 0) {
                return -1;
            }
            b = b << 4 | h;
        }
        out[i] = (uint8_t)b;
    }
    return s[64] == 0 ? 0 : -1;
}

static bool ends_with_bin(const char *s)
{
    size_t l = strlen(s);
    return l > 4 && !strcmp(s + l - 4, ".bin");
}

int nbl_hb_parse_deploy(const char *js, size_t n, nbl_hb_deploy_t *d, const char **why)
{
    memset(d, 0, sizeof(*d));
    const char *dep, *chunks;
    size_t depn, chunksn;
    if (nbl_json_str(js, n, "id", d->id, sizeof(d->id)) != 0 || !d->id[0]) {
        *why = "deployment without an action id";
        return -1;
    }
    if (nbl_json_get(js, n, "deployment", &dep, &depn) != 0 || nbl_json_get(dep, depn, "chunks", &chunks, &chunksn) != 0) {
        *why = "deployment without chunks";
        return -1;
    }
    d->download = handling(dep, depn, "download");
    d->update = handling(dep, depn, "update");
    char mw[16];
    d->window_closed = nbl_json_str(dep, depn, "maintenanceWindow", mw, sizeof(mw)) == 0 && !strcmp(mw, "unavailable");

    int found = 0;
    const char *chunk;
    size_t chunkn;
    for (size_t c = 0; nbl_json_at(chunks, chunksn, c, &chunk, &chunkn) == 0; c++) {
        const char *arts, *art;
        size_t artsn, artn;
        if (nbl_json_get(chunk, chunkn, "artifacts", &arts, &artsn) != 0) {
            continue;
        }
        for (size_t a = 0; nbl_json_at(arts, artsn, a, &art, &artn) == 0; a++) {
            char fn[sizeof(d->filename)];
            if (nbl_json_str(art, artn, "filename", fn, sizeof(fn)) != 0 || !ends_with_bin(fn)) {
                continue;
            }
            if (++found > 1) {
                *why = "the deployment holds more than one .bin artifact";
                return -1;
            }
            strcpy(d->filename, fn);
            if (nbl_json_str(chunk, chunkn, "version", d->version, sizeof(d->version)) != 0) {
                d->version[0] = 0;
            }
            const char *h;
            size_t hn;
            char hex[65];
            if (nbl_json_get(art, artn, "hashes", &h, &hn) != 0 || nbl_json_str(h, hn, "sha256", hex, sizeof(hex)) != 0 ||
                hex32(hex, d->sha256) != 0) {
                *why = "the artifact has no SHA-256";
                return -1;
            }
            if (nbl_json_int(art, artn, "size", &d->size) != 0 || d->size <= 0) {
                *why = "the artifact has no size";
                return -1;
            }
            link(art, artn, "download", d->url);
            if (!d->url[0]) {
                link(art, artn, "download-http", d->url);
            }
            if (!d->url[0]) {
                *why = "the artifact has no download link";
                return -1;
            }
        }
    }
    if (!found) {
        *why = "the deployment holds no .bin artifact";
        return -1;
    }
    return 0;
}

int nbl_hb_parse_cancel(const char *js, size_t n, char *stop_id, size_t cap)
{
    const char *c;
    size_t cn;
    if (nbl_json_get(js, n, "cancelAction", &c, &cn) != 0 || nbl_json_str(c, cn, "stopId", stop_id, cap) != 0 || !stop_id[0]) {
        if (cap) {
            stop_id[0] = 0;
        }
        return -1;
    }
    return 0;
}

int nbl_hb_href_id(const char *href, char *id, size_t cap)
{
    const char *q = strchr(href, '?');
    const char *e = q ? q : href + strlen(href);
    const char *s = e;
    while (s > href && s[-1] >= '0' && s[-1] <= '9') {
        s--;
    }
    size_t l = (size_t)(e - s);
    if (l == 0 || l >= cap || s == href || s[-1] != '/') {
        if (cap) {
            id[0] = 0;
        }
        return -1;
    }
    memcpy(id, s, l);
    id[l] = 0;
    return 0;
}

/* Appends s as a JSON string (with quotes). Returns the new position, or -1. */
static int jstr(char *out, size_t cap, int pos, const char *s)
{
    if (pos < 0) {
        return -1;
    }
    size_t o = (size_t)pos;
    if (o + 1 >= cap) {
        return -1;
    }
    out[o++] = '"';
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        char esc[8];
        size_t el;
        if (c == '"' || c == '\\') {
            esc[0] = '\\', esc[1] = (char)c, el = 2;
        } else if (c < 0x20 || c == 0x7f) {
            el = (size_t)snprintf(esc, sizeof(esc), "\\u%04x", c);
        } else {
            esc[0] = (char)c, el = 1;
        }
        if (o + el + 2 > cap) {
            return -1;
        }
        memcpy(out + o, esc, el);
        o += el;
    }
    out[o++] = '"';
    out[o] = 0;
    return (int)o;
}

static int lit(char *out, size_t cap, int pos, const char *s)
{
    if (pos < 0) {
        return -1;
    }
    size_t l = strlen(s);
    if ((size_t)pos + l + 1 > cap) {
        return -1;
    }
    memcpy(out + pos, s, l + 1);
    return pos + (int)l;
}

int nbl_hb_feedback(char *out, size_t cap, const char *execution, const char *finished, const char *detail)
{
    int p = lit(out, cap, 0, "{\"status\":{\"execution\":");
    p = jstr(out, cap, p, execution);
    p = lit(out, cap, p, ",\"result\":{\"finished\":");
    p = jstr(out, cap, p, finished);
    p = lit(out, cap, p, "}");
    if (detail && detail[0]) {
        p = lit(out, cap, p, ",\"details\":[");
        p = jstr(out, cap, p, detail);
        p = lit(out, cap, p, "]");
    }
    p = lit(out, cap, p, "}}");
    if (p < 0 && cap) {
        out[0] = 0;
    }
    return p;
}

int nbl_hb_attributes(char *out, size_t cap, const char *const *kv, size_t n)
{
    int p = lit(out, cap, 0, "{\"mode\":\"merge\",\"data\":{");
    for (size_t i = 0; i < n; i++) {
        if (i) {
            p = lit(out, cap, p, ",");
        }
        p = jstr(out, cap, p, kv[2 * i]);
        p = lit(out, cap, p, ":");
        p = jstr(out, cap, p, kv[2 * i + 1] ? kv[2 * i + 1] : "");
    }
    p = lit(out, cap, p, "}}");
    if (p < 0 && cap) {
        out[0] = 0;
    }
    return p;
}

static bool url_safe(const char *s)
{
    if (!s[0]) {
        return false;
    }
    for (; *s; s++) {
        char c = *s;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
              c == '_' || c == '~')) {
            return false;
        }
    }
    return true;
}

int nbl_hb_base_url(char *out, size_t cap, const char *base, const char *tenant, const char *id)
{
    if (!url_safe(tenant) || !url_safe(id) || strncmp(base, "http", 4) != 0) {
        if (cap) {
            out[0] = 0;
        }
        return -1;
    }
    size_t bl = strlen(base);
    while (bl && base[bl - 1] == '/') {
        bl--;
    }
    int l = snprintf(out, cap, "%.*s/%s/controller/v1/%s", (int)bl, base, tenant, id);
    if (l < 0 || (size_t)l >= cap) {
        if (cap) {
            out[0] = 0;
        }
        return -1;
    }
    return l;
}

nbl_hb_outcome_t nbl_hb_outcome(const char *expected, const char *running, bool trial)
{
    if (!strcmp(expected, running)) {
        return trial ? NBL_HB_WAIT : NBL_HB_SUCCESS;
    }
    return NBL_HB_FAILURE; /* the older image runs again: rolled back */
}
