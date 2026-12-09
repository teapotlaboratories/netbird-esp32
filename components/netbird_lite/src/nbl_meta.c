// Peer metadata: platform-independent parts (see nbl_meta.h).
#include "nbl_meta.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "pb_encode.h"

int nbl_meta_addr_fmt(char *out, size_t cap, uint32_t ip, int plen)
{
    const uint8_t *b = (const uint8_t *)&ip;
    int n = snprintf(out, cap, "%u.%u.%u.%u/%d", b[0], b[1], b[2], b[3], plen);
    if (n < 0 || (size_t)n >= cap) {
        if (cap) {
            out[0] = 0;
        }
        return -1;
    }
    return n;
}

void nbl_meta_mac_fmt(char *out, const uint8_t mac[6])
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

int nbl_meta_prefix_len(uint32_t mask)
{
    const uint8_t *b = (const uint8_t *)&mask;
    uint32_t h = (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
    int n = 0;
    while (n < 32 && (h & (0x80000000u >> n))) {
        n++;
    }
    /* the remaining bits must all be zero */
    return (n == 32 || (h << n) == 0) ? n : -1;
}

static uint32_t host_order(uint32_t ip)
{
    const uint8_t *b = (const uint8_t *)&ip;
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}

bool nbl_meta_addrs_add(nbl_meta_addrs_t *l, uint32_t ip, int plen, const uint8_t mac[6])
{
    if (!ip || plen < 0 || plen > 32 || l->n >= NBL_META_ADDRS) {
        return false;
    }
    int at = 0;
    for (; at < l->n; at++) {
        if (l->a[at].ip == ip) {
            return false;
        }
        if (host_order(l->a[at].ip) > host_order(ip)) {
            break;
        }
    }
    memmove(&l->a[at + 1], &l->a[at], (size_t)(l->n - at) * sizeof(l->a[0]));
    l->a[at].ip = ip;
    l->a[at].plen = (uint8_t)plen;
    memcpy(l->a[at].mac, mac, 6);
    l->n++;
    return true;
}

bool nbl_meta_addrs_same(const nbl_meta_addrs_t *a, const nbl_meta_addrs_t *b)
{
    if (a->n != b->n) {
        return false;
    }
    for (int i = 0; i < a->n; i++) {
        if (a->a[i].ip != b->a[i].ip || a->a[i].plen != b->a[i].plen || memcmp(a->a[i].mac, b->a[i].mac, 6)) {
            return false;
        }
    }
    return true;
}

void nbl_meta_product(char *out, size_t cap, const char *target, int revision)
{
    char name[24];
    size_t o = 0;
    for (size_t i = 0; target[i] && o + 2 < sizeof(name); i++) {
        if (i == 5 && !strncmp(target, "esp32", 5)) {
            name[o++] = '-'; /* esp32s3 -> ESP32-S3 */
        }
        name[o++] = (char)toupper((unsigned char)target[i]);
    }
    name[o] = 0;
    if (revision < 0) {
        snprintf(out, cap, "%s", name);
    } else {
        snprintf(out, cap, "%s rev %d.%d", name, revision / 100, revision % 100);
    }
}

static bool enc_addrs(pb_ostream_t *s, const pb_field_t *f, void *const *arg)
{
    const nbl_meta_addrs_t *l = *arg;
    for (int i = 0; i < l->n; i++) {
        management_NetworkAddress na = management_NetworkAddress_init_zero;
        if (nbl_meta_addr_fmt(na.netIP, sizeof(na.netIP), l->a[i].ip, l->a[i].plen) < 0) {
            continue;
        }
        nbl_meta_mac_fmt(na.mac, l->a[i].mac);
        if (!pb_encode_tag_for_field(s, f) || !pb_encode_submessage(s, management_NetworkAddress_fields, &na)) {
            return false;
        }
    }
    return true;
}

void nbl_meta_set_addrs(management_PeerSystemMeta *m, const nbl_meta_addrs_t *l)
{
    m->networkAddresses.funcs.encode = enc_addrs;
    m->networkAddresses.arg = (void *)l;
}
