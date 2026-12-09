// Host unit tests for the peer metadata helpers (nbl_meta.c): address and MAC formats, prefix
// lengths, the sorted address list, the product name and the PeerSystemMeta wire format.
#define _GNU_SOURCE /* memmem */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nbl_meta.h"
#include "pb_decode.h"
#include "pb_encode.h"

static int fails, checks;
#define CHECK(cond) do { checks++; if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

static uint32_t ip4(int a, int b, int c, int d)
{
    uint8_t x[4] = {(uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d};
    uint32_t v;
    memcpy(&v, x, 4);
    return v;
}

static void test_format(void)
{
    char s[20];
    CHECK(nbl_meta_addr_fmt(s, sizeof(s), ip4(192, 168, 7, 218), 24) == 16 && !strcmp(s, "192.168.7.218/24"));
    CHECK(nbl_meta_addr_fmt(s, sizeof(s), ip4(255, 255, 255, 255), 32) == 18);
    CHECK(nbl_meta_addr_fmt(s, 10, ip4(10, 0, 0, 1), 8) == -1 && s[0] == 0);
    uint8_t mac[6] = {0xE4, 0xB3, 0x23, 0x0a, 0x00, 0xff};
    char m[18];
    nbl_meta_mac_fmt(m, mac);
    CHECK(!strcmp(m, "e4:b3:23:0a:00:ff"));
}

static void test_prefix(void)
{
    CHECK(nbl_meta_prefix_len(ip4(255, 255, 255, 0)) == 24);
    CHECK(nbl_meta_prefix_len(ip4(255, 255, 255, 255)) == 32);
    CHECK(nbl_meta_prefix_len(ip4(0, 0, 0, 0)) == 0);
    CHECK(nbl_meta_prefix_len(ip4(255, 255, 240, 0)) == 20);
    CHECK(nbl_meta_prefix_len(ip4(128, 0, 0, 0)) == 1);
    CHECK(nbl_meta_prefix_len(ip4(255, 0, 255, 0)) == -1);
    CHECK(nbl_meta_prefix_len(ip4(0, 0, 0, 255)) == -1);
}

static void test_list(void)
{
    uint8_t m1[6] = {1, 2, 3, 4, 5, 6}, m2[6] = {1, 2, 3, 4, 5, 7};
    nbl_meta_addrs_t a = {0}, b = {0};
    CHECK(nbl_meta_addrs_add(&a, ip4(192, 168, 4, 1), 24, m2));
    CHECK(nbl_meta_addrs_add(&a, ip4(10, 66, 0, 191), 24, m1));
    CHECK(!nbl_meta_addrs_add(&a, ip4(10, 66, 0, 191), 24, m1)); /* duplicate */
    CHECK(!nbl_meta_addrs_add(&a, 0, 0, m1));                     /* no address yet */
    CHECK(!nbl_meta_addrs_add(&a, ip4(1, 2, 3, 4), -1, m1));      /* odd netmask */
    CHECK(a.n == 2 && a.a[0].ip == ip4(10, 66, 0, 191) && a.a[1].ip == ip4(192, 168, 4, 1));
    /* the same set in another order compares equal */
    CHECK(nbl_meta_addrs_add(&b, ip4(10, 66, 0, 191), 24, m1));
    CHECK(!nbl_meta_addrs_same(&a, &b));
    CHECK(nbl_meta_addrs_add(&b, ip4(192, 168, 4, 1), 24, m2));
    CHECK(nbl_meta_addrs_same(&a, &b));
    b.a[1].plen = 16;
    CHECK(!nbl_meta_addrs_same(&a, &b));
    b.a[1].plen = 24;
    b.a[1].mac[0] = 9;
    CHECK(!nbl_meta_addrs_same(&a, &b));
    /* full */
    nbl_meta_addrs_t c = {0};
    for (int i = 0; i < NBL_META_ADDRS; i++) {
        CHECK(nbl_meta_addrs_add(&c, ip4(10, 0, 0, 10 - i), 8, m1));
    }
    CHECK(!nbl_meta_addrs_add(&c, ip4(10, 0, 0, 100), 8, m1));
    CHECK(c.n == NBL_META_ADDRS);
    for (int i = 1; i < c.n; i++) {
        CHECK(((uint8_t *)&c.a[i - 1].ip)[3] < ((uint8_t *)&c.a[i].ip)[3]);
    }
}

static void test_product(void)
{
    char p[40];
    nbl_meta_product(p, sizeof(p), "esp32s3", 2);
    CHECK(!strcmp(p, "ESP32-S3 rev 0.2"));
    nbl_meta_product(p, sizeof(p), "esp32", 301);
    CHECK(!strcmp(p, "ESP32 rev 3.1"));
    nbl_meta_product(p, sizeof(p), "esp32c6", -1);
    CHECK(!strcmp(p, "ESP32-C6"));
    nbl_meta_product(p, 9, "esp32s3", 2);
    CHECK(!strcmp(p, "ESP32-S3"));
}

/* decoding side of networkAddresses, as management reads them */
struct got {
    int n;
    char ip[4][20], mac[4][18];
};

static bool dec_addr(pb_istream_t *s, const pb_field_t *f, void **arg)
{
    (void)f;
    struct got *g = *arg;
    management_NetworkAddress na = management_NetworkAddress_init_zero;
    if (!pb_decode(s, management_NetworkAddress_fields, &na) || g->n >= 4) {
        return false;
    }
    strcpy(g->ip[g->n], na.netIP);
    strcpy(g->mac[g->n], na.mac);
    g->n++;
    return true;
}

static void test_wire(void)
{
    uint8_t m1[6] = {0xe4, 0xb3, 0x23, 1, 2, 3}, m2[6] = {0xe6, 0xb3, 0x23, 1, 2, 3};
    nbl_meta_addrs_t l = {0};
    nbl_meta_addrs_add(&l, ip4(192, 168, 4, 1), 24, m2);
    nbl_meta_addrs_add(&l, ip4(10, 66, 0, 191), 24, m1);

    management_SyncMetaRequest req = management_SyncMetaRequest_init_zero;
    req.has_meta = true;
    strcpy(req.meta.hostname, "esp32-s3-router");
    strcpy(req.meta.sysSerialNumber, "e4b323010203");
    strcpy(req.meta.sysProductName, "ESP32-S3 rev 0.2");
    strcpy(req.meta.sysManufacturer, "Espressif");
    req.meta.has_flags = true;
    req.meta.flags.disableIPv6 = true;
    req.meta.flags.disableClientRoutes = true;
    nbl_meta_set_addrs(&req.meta, &l);
    uint8_t buf[1024];
    pb_ostream_t os = pb_ostream_from_buffer(buf, sizeof(buf));
    CHECK(pb_encode(&os, management_SyncMetaRequest_fields, &req));

    management_SyncMetaRequest out = management_SyncMetaRequest_init_zero;
    struct got g = {0};
    out.meta.networkAddresses.funcs.decode = dec_addr;
    out.meta.networkAddresses.arg = &g;
    pb_istream_t is = pb_istream_from_buffer(buf, os.bytes_written);
    CHECK(pb_decode(&is, management_SyncMetaRequest_fields, &out));
    CHECK(out.has_meta && !strcmp(out.meta.hostname, "esp32-s3-router"));
    CHECK(!strcmp(out.meta.sysSerialNumber, "e4b323010203") && !strcmp(out.meta.sysManufacturer, "Espressif"));
    CHECK(!strcmp(out.meta.sysProductName, "ESP32-S3 rev 0.2"));
    CHECK(out.meta.has_flags && out.meta.flags.disableIPv6 && out.meta.flags.disableClientRoutes &&
          !out.meta.flags.disableDNS && !out.meta.flags.lazyConnectionEnabled);
    CHECK(g.n == 2 && !strcmp(g.ip[0], "10.66.0.191/24") && !strcmp(g.mac[0], "e4:b3:23:01:02:03"));
    CHECK(!strcmp(g.ip[1], "192.168.4.1/24") && !strcmp(g.mac[1], "e6:b3:23:01:02:03"));

    /* field numbers as upstream: networkAddresses 11, serial 12, product 13, vendor 14, flags 17;
     * NetworkAddress netIP 1, mac 2; Flags disableIPv6 16 */
    CHECK(memmem(buf, os.bytes_written, "\x5a\x23\x0a\x0e" "10.66.0.191/24\x12\x11", 20) != NULL);
    CHECK(memmem(buf, os.bytes_written, "\x62\x0c" "e4b323010203", 14) != NULL);
    CHECK(memmem(buf, os.bytes_written, "\x6a\x10" "ESP32-S3 rev 0.2", 18) != NULL);
    CHECK(memmem(buf, os.bytes_written, "\x72\x09" "Espressif", 11) != NULL);
    CHECK(memmem(buf, os.bytes_written, "\x8a\x01\x05\x20\x01\x80\x01\x01", 8) != NULL);

    /* a full list of the longest addresses still fits the device's buffer with every string full */
    nbl_meta_addrs_t big = {0};
    for (int i = 0; i < NBL_META_ADDRS; i++) {
        nbl_meta_addrs_add(&big, ip4(255, 255, 255, 250 + i), 32, m1);
    }
    management_LoginRequest lr = management_LoginRequest_init_zero;
    memset(lr.setupKey, 'k', sizeof(lr.setupKey) - 1);
    lr.has_meta = true;
    management_PeerSystemMeta *m = &lr.meta;
    memset(m->hostname, 'h', sizeof(m->hostname) - 1);
    memset(m->goOS, 'g', sizeof(m->goOS) - 1);
    memset(m->kernel, 'k', sizeof(m->kernel) - 1);
    memset(m->core, 'c', sizeof(m->core) - 1);
    memset(m->platform, 'p', sizeof(m->platform) - 1);
    memset(m->OS, 'o', sizeof(m->OS) - 1);
    memset(m->netbirdVersion, 'n', sizeof(m->netbirdVersion) - 1);
    memset(m->uiVersion, 'u', sizeof(m->uiVersion) - 1);
    memset(m->kernelVersion, 'v', sizeof(m->kernelVersion) - 1);
    memset(m->OSVersion, 'w', sizeof(m->OSVersion) - 1);
    memset(m->sysSerialNumber, 's', sizeof(m->sysSerialNumber) - 1);
    memset(m->sysProductName, 'r', sizeof(m->sysProductName) - 1);
    memset(m->sysManufacturer, 'm', sizeof(m->sysManufacturer) - 1);
    m->has_flags = true;
    memset(&m->flags, 1, sizeof(m->flags));
    nbl_meta_set_addrs(m, &big);
    os = pb_ostream_from_buffer(buf, sizeof(buf));
    CHECK(pb_encode(&os, management_LoginRequest_fields, &lr));
    printf("largest Login request: %u bytes\n", (unsigned)os.bytes_written);
    CHECK(os.bytes_written < 1024 - 16);
}

int main(void)
{
    test_format();
    test_prefix();
    test_list();
    test_product();
    test_wire();
    printf("test_meta: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
