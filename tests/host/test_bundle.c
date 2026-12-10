// Host unit tests for the debug bundle helpers (nbl_bundle.c): CRC-32, the zip archive, the
// anonymizer (the official client's rules) and the log ring. With an argument, writes a sample
// archive there for an independent check (run.sh reads it with Python's zipfile).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nbl_bundle.h"

static int fails, checks;
#define CHECK(cond) do { checks++; if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

static uint32_t seq;
static uint32_t rnd(void)
{
    seq = seq * 1103515245u + 12345u;
    return seq >> 8;
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void test_crc(void)
{
    CHECK(nbl_zip_crc32(0, "123456789", 9) == 0xcbf43926u);
    CHECK(nbl_zip_crc32(0, "", 0) == 0);
    /* in pieces: the same result */
    CHECK(nbl_zip_crc32(nbl_zip_crc32(0, "12345", 5), "6789", 4) == 0xcbf43926u);
}

static size_t make_zip(uint8_t *buf, size_t cap, nbl_zip_t *z)
{
    nbl_zip_init(z, buf, cap, 2026, 12, 9, 17, 46, 31);
    nbl_zip_add(z, "README.txt", "hello\n", 6);
    nbl_zip_add(z, "status.txt", "", 0);
    nbl_zip_add(z, "client.log", "I (1) nbl: x\n", 13);
    return nbl_zip_finish(z);
}

static void test_zip(const char *path)
{
    static uint8_t buf[1024];
    nbl_zip_t z;
    size_t n = make_zip(buf, sizeof(buf), &z);
    size_t need = nbl_zip_need("README.txt", 6) + nbl_zip_need("status.txt", 0) + nbl_zip_need("client.log", 13) +
                  NBL_ZIP_END_NEED;
    CHECK(n == need);
    CHECK(rd32(buf) == 0x04034b50u);
    CHECK(rd32(buf + 14) == nbl_zip_crc32(0, "hello\n", 6));
    CHECK(rd32(buf + n - 22) == 0x06054b50u);
    CHECK(buf[n - 22 + 10] == 3);
    /* the central directory starts where the end record says */
    uint32_t cd = rd32(buf + n - 22 + 16);
    CHECK(cd < n && rd32(buf + cd) == 0x02014b50u);
    /* date 2026-12-09 */
    CHECK((uint16_t)(buf[12] | buf[13] << 8) == (uint16_t)(((2026 - 1980) << 9) | (12 << 5) | 9));

    /* exactly enough room works, one byte less does not */
    static uint8_t b2[1024];
    nbl_zip_t z2;
    CHECK(make_zip(b2, need, &z2) == need && !memcmp(b2, buf, need));
    CHECK(make_zip(b2, need - 1, &z2) == 0 && z2.err);

    /* too many files */
    nbl_zip_init(&z2, b2, sizeof(b2), 2026, 1, 1, 0, 0, 0);
    for (int i = 0; i <= NBL_ZIP_FILES; i++) {
        nbl_zip_add(&z2, "a", "x", 1);
    }
    CHECK(z2.err && nbl_zip_finish(&z2) == 0);

    /* clock not set: 1980-01-01 */
    nbl_zip_init(&z2, b2, sizeof(b2), 1970, 1, 1, 0, 0, 0);
    CHECK(z2.dos_date == ((1 << 5) | 1) && z2.dos_time == 0);

    if (path) {
        FILE *f = fopen(path, "wb");
        CHECK(f && fwrite(buf, 1, n, f) == n);
        if (f) {
            fclose(f);
        }
    }
}

static const char *anon(nbl_anon_t *a, const char *in)
{
    static char out[2048];
    nbl_anon_text(a, in, strlen(in), out, sizeof(out));
    return out;
}

static void test_anon_ip(void)
{
    nbl_anon_t a;
    nbl_anon_init(&a, NBL_ANON_DEFAULT, rnd);
    /* public addresses: 198.51.100.0 upwards, the same address the same placeholder */
    CHECK(!strcmp(anon(&a, "from 203.0.113.7:51820 and 203.0.113.7"), "from 198.51.100.0:51820 and 198.51.100.0"));
    CHECK(!strcmp(anon(&a, "relay 34.1.2.3"), "relay 198.51.100.1"));
    /* internal ranges stay at the default level */
    CHECK(!strcmp(anon(&a, "100.64.179.29/16 192.168.7.218 10.1.2.3 172.16.0.1 169.254.1.1"),
                  "100.64.179.29/16 192.168.7.218 10.1.2.3 172.16.0.1 169.254.1.1"));
    /* kept: loopback, unspecified, multicast, netmasks, well-known resolvers, placeholders */
    CHECK(!strcmp(anon(&a, "127.0.0.1 0.0.0.0 224.0.0.251 255.255.255.0 8.8.8.8 1.1.1.1 198.51.100.0"),
                  "127.0.0.1 0.0.0.0 224.0.0.251 255.255.255.0 8.8.8.8 1.1.1.1 198.51.100.0"));
    /* not addresses: octet over 255, inside a word, version numbers */
    CHECK(!strcmp(anon(&a, "999.1.1.1 v1.2.3.4x 0.85.0 abc1.2.3.4"), "999.1.1.1 v1.2.3.4x 0.85.0 abc1.2.3.4"));
    CHECK(nbl_anon_ip(&a, 0xcb007107u) == 0xc6336400u); /* 203.0.113.7 -> 198.51.100.0 */

    nbl_anon_init(&a, NBL_ANON_STRICT, rnd);
    CHECK(!strcmp(anon(&a, "100.64.179.29 192.168.7.218 100.64.179.29 5.6.7.8"),
                  "198.18.0.0 198.18.0.1 198.18.0.0 198.51.100.0"));

    /* table full: still hidden */
    nbl_anon_init(&a, NBL_ANON_DEFAULT, rnd);
    for (int i = 0; i < NBL_ANON_IPS; i++) {
        nbl_anon_ip(&a, 0x05000000u + (uint32_t)i);
    }
    CHECK(nbl_anon_ip(&a, 0x06060606u) == 0xc0000201u);
}

static void test_anon_domain(void)
{
    nbl_anon_t a;
    char o[64];
    seq = 1;
    nbl_anon_init(&a, NBL_ANON_DEFAULT, rnd);
    nbl_anon_domain(&a, "api.example.com", o, sizeof(o));
    CHECK(!strncmp(o, "api.anon-", 9) && strlen(o) == 4 + 10 + 7 && !strcmp(o + strlen(o) - 7, ".domain"));
    char base[64];
    snprintf(base, sizeof(base), "%s", o + 4);
    /* the base is replaced everywhere, the labels in front stay */
    char want[256];
    snprintf(want, sizeof(want), "https://signal.%s:443 and %s", base, base);
    CHECK(!strcmp(anon(&a, "https://signal.example.com:443 and EXAMPLE.com"), want));
    /* not inside another name */
    CHECK(!strcmp(anon(&a, "myexample.com example.community"), "myexample.com example.community"));
    /* the same domain again: the same placeholder */
    nbl_anon_domain(&a, "relay.example.com.", o, sizeof(o));
    snprintf(want, sizeof(want), "relay.%s.", base);
    CHECK(!strcmp(o, want));
    /* NetBird's own domains stay at the default level; single labels and addresses are not domains */
    nbl_anon_domain(&a, "nb-peer1.netbird.selfhosted", o, sizeof(o));
    CHECK(!strcmp(o, "nb-peer1.netbird.selfhosted"));
    nbl_anon_domain(&a, "localhost", o, sizeof(o));
    CHECK(!strcmp(o, "localhost"));
    nbl_anon_domain(&a, "203.0.113.1", o, sizeof(o));
    CHECK(!strcmp(o, "203.0.113.1"));
    CHECK(!strcmp(anon(&a, "nb-peer1.netbird.selfhosted"), "nb-peer1.netbird.selfhosted"));
    /* placeholders are left alone */
    nbl_anon_domain(&a, "x.anon-abcde.domain", o, sizeof(o));
    CHECK(!strcmp(o, "x.anon-abcde.domain"));

    /* strict: peer names under NetBird's domains and host labels of other domains */
    nbl_anon_init(&a, NBL_ANON_STRICT, rnd);
    nbl_anon_domain(&a, "nb-peer1.netbird.selfhosted", o, sizeof(o));
    CHECK(!strcmp(o, "peer-1.netbird.selfhosted"));
    nbl_anon_domain(&a, "api.netbird.io", o, sizeof(o));
    CHECK(!strcmp(o, "api.netbird.io")); /* infrastructure only, never peer names */
    nbl_anon_domain(&a, "a.b.example.org", o, sizeof(o));
    CHECK(!strncmp(o, "host-2.host-3.anon-", 19));
    /* nothing in front of the base or a protected suffix (found by fuzz_anon) */
    nbl_anon_domain(&a, ".netbird.selfhosted", o, sizeof(o));
    CHECK(!strcmp(o, ".netbird.selfhosted"));
    nbl_anon_domain(&a, ".example.net", o, sizeof(o));
    CHECK(strlen(o) < sizeof(o));
    nbl_anon_domain(&a, "*.example.org", o, sizeof(o));
    CHECK(!strncmp(o, "*.anon-", 7));
    CHECK(!strcmp(anon(&a, "peer nb-peer1.netbird.selfhosted up"), "peer peer-1.netbird.selfhosted up"));
}

static void test_anon_mac_key(void)
{
    nbl_anon_t a;
    nbl_anon_init(&a, NBL_ANON_DEFAULT, rnd);
    CHECK(!strcmp(anon(&a, "mac e4:b3:23:0a:00:ff E4-B3-23-0A-00-FF 7c:df:a1:00:00:01"),
                  "mac 02:00:00:00:00:01 02-00-00-00-00-01 02:00:00:00:00:02"));
    /* broadcast, multicast and zero stay */
    CHECK(!strcmp(anon(&a, "ff:ff:ff:ff:ff:ff 01:00:5e:00:00:fb 00:00:00:00:00:00"),
                  "ff:ff:ff:ff:ff:ff 01:00:5e:00:00:fb 00:00:00:00:00:00"));
    /* keys only at the strict level */
    const char *key = "mi5f8VSLabcdefghijklmnopqrstuvwxyz0123456789=";
    CHECK(strlen(key) == 45);
    const char *k44 = "mi5f8VSLabcdefghijklmnopqrstuvwxyz012345678=";
    CHECK(!strcmp(anon(&a, k44), k44));
    nbl_anon_init(&a, NBL_ANON_STRICT, rnd);
    char first[64];
    snprintf(first, sizeof(first), "%s", anon(&a, k44));
    CHECK(strlen(first) == 44 && strcmp(first, k44) != 0 && first[43] == '=');
    CHECK(!strcmp(anon(&a, k44), first));
    /* the log's short form of a registered key: its placeholder's first 8 characters */
    char want[64];
    snprintf(want, sizeof(want), "Peer %.8s up, %.8s", first, first);
    CHECK(!strcmp(anon(&a, "Peer mi5f8VSL up, mi5f8VSL"), want));
    /* not inside a longer word, and unknown prefixes stay */
    CHECK(!strcmp(anon(&a, "xmi5f8VSL mi5f8VSLx Ab12Cd34"), "xmi5f8VSL mi5f8VSLx Ab12Cd34"));
    /* the default level leaves short forms alone */
    nbl_anon_t d;
    nbl_anon_init(&d, NBL_ANON_DEFAULT, rnd);
    nbl_anon_key(&d, k44);
    CHECK(!strcmp(anon(&d, "Peer mi5f8VSL up"), "Peer mi5f8VSL up"));
    /* the device's name: strict only */
    nbl_anon_name(&d, "esp32-s3-router");
    CHECK(!strcmp(anon(&d, "name esp32-s3-router"), "name esp32-s3-router"));
    nbl_anon_name(&a, "esp32-s3-router");
    CHECK(!strcmp(anon(&a, "name esp32-s3-router, esp32-s3-router2"), "name peer-1, esp32-s3-router2"));
}

static void test_anon_misc(void)
{
    CHECK(nbl_anon_parse_level("") == NBL_ANON_DEFAULT);
    CHECK(nbl_anon_parse_level(NULL) == NBL_ANON_DEFAULT);
    CHECK(nbl_anon_parse_level("Default") == NBL_ANON_DEFAULT);
    CHECK(nbl_anon_parse_level("strict") == NBL_ANON_STRICT);
    CHECK(nbl_anon_parse_level("defaultx") == NBL_ANON_STRICT); /* unknown: strict */
    CHECK(nbl_anon_parse_level("paranoid") == NBL_ANON_STRICT);

    /* output limit: always terminated */
    nbl_anon_t a;
    nbl_anon_init(&a, NBL_ANON_DEFAULT, rnd);
    char small[8];
    size_t n = nbl_anon_text(&a, "203.0.113.9 is public", 21, small, sizeof(small));
    CHECK(n == 7 && small[7] == 0 && !strcmp(small, "198.51."));
    CHECK(nbl_anon_text(&a, "x", 1, small, 0) == 0);
}

static void test_ring(void)
{
    char buf[32], out[64];
    nbl_ring_t r;
    nbl_ring_init(&r, buf, sizeof(buf));
    CHECK(nbl_ring_copy(&r, out, sizeof(out)) == 0 && out[0] == 0);
    nbl_ring_put(&r, "\033[0;32mI (1) a: one\033[0m\n", 24);
    CHECK(!strcmp(out, "") && nbl_ring_copy(&r, out, sizeof(out)) == 13 && !strcmp(out, "I (1) a: one\n"));
    nbl_ring_put(&r, "I (2) a: two\n", 13);
    nbl_ring_put(&r, "I (3) a: three\n", 15); /* 41 bytes: wraps */
    nbl_ring_copy(&r, out, sizeof(out));
    CHECK(!strcmp(out, "I (2) a: two\nI (3) a: three\n")); /* the cut first line is left out */
    /* small output buffer */
    char s4[4];
    CHECK(nbl_ring_copy(&r, s4, sizeof(s4)) == 3 && !strcmp(s4, "I ("));
    /* unused ring */
    nbl_ring_t z = {0};
    nbl_ring_put(&z, "x", 1);
    CHECK(nbl_ring_copy(&z, out, sizeof(out)) == 0);
}

static void test_anon_ip6(void)
{
    nbl_anon_t a;
    nbl_anon_init(&a, NBL_ANON_DEFAULT, rnd);
    /* public and ULA: the public pool; link-local, loopback, multicast, documentation stay */
    CHECK(!strcmp(anon(&a, "peer 2a01:4f8:1:2::5 up"), "peer 2001:db8:ffff:: up"));
    CHECK(!strcmp(anon(&a, "again [2a01:4f8:1:2::5]:51820"), "again [2001:db8:ffff::]:51820"));
    CHECK(!strcmp(anon(&a, "ula fd00:1:2:3::9/64"), "ula 2001:db8:ffff::1/64"));
    CHECK(!strcmp(anon(&a, "ll fe80::aa:56ff:fe78:9abc%st1"), "ll fe80::aa:56ff:fe78:9abc%st1"));
    CHECK(!strcmp(anon(&a, "lo ::1 any :: mc ff02::1 doc 2001:db8::7"), "lo ::1 any :: mc ff02::1 doc 2001:db8::7"));
    CHECK(!strcmp(anon(&a, "full 2a00:1450:4001:0828:0000:0000:0000:200e."),
                  "full 2001:db8:ffff::2."));
    /* not addresses: times, MACs (their own pass), hex words, IPv4-mapped (IPv4 pass) */
    CHECK(!strcmp(anon(&a, "at 12:34:56 dead:beef cafe::babe::1"), "at 12:34:56 dead:beef cafe::babe::1"));
    CHECK(!strcmp(anon(&a, "mapped ::ffff:203.0.113.9"), "mapped ::ffff:198.51.100.0"));
    /* strict: link-local and ULA from the internal pool */
    nbl_anon_init(&a, NBL_ANON_STRICT, rnd);
    CHECK(!strcmp(anon(&a, "ll fe80::1 ula fd00::2 pub 2a01::3"), "ll 2001:db8:1:: ula 2001:db8:1::1 pub 2001:db8:ffff::"));
    CHECK(!a.full);
}

static void test_anon_literal(void)
{
    nbl_anon_t a;
    nbl_anon_init(&a, NBL_ANON_DEFAULT, rnd);
    const char *log = "I (512) example_connect: Connecting to Home Net 5G...\n"
                      "I (900) wifi:connected with Home Net 5G, aid = 1, channel 6, BW20, bssid = 12:34:56:78:9a:bc\n"
                      "I (950) wifi:connected with Lab, aid = 2, channel 1\n";
    nbl_anon_seed_wifi(&a, log, strlen(log));
    CHECK(a.n_lit == 2);
    const char *out = anon(&a, log);
    CHECK(!strstr(out, "Home Net") && !strstr(out, "Lab,") && strstr(out, "Connecting to ssid-1...") &&
          strstr(out, "connected with ssid-2, aid") && strstr(out, "bssid = 02:00:00:00:00:01"));
    /* too long or too short: ignored (too long is flagged) */
    nbl_anon_literal(&a, "ab", 2, "ssid");
    CHECK(a.n_lit == 2 && !a.full);
    nbl_anon_literal(&a, "0123456789012345678901234567890123", 34, "ssid");
    CHECK(a.n_lit == 2 && a.full);
}

static void test_anon_seed_keys(void)
{
    nbl_anon_t a;
    const char *log = "I (1) nbl: Peer Gone1abc added (100.64.1.2), lazy\n"
                      "I (2) nbl: OFFER to Gone1abc\n"
                      "I (3) nbl: Peer inactive for 2 min; Peer Received; from relayhost\n"
                      "I (4) example: event 6 [warning] No routing peer previous_peer=xY+/ab12\n";
    nbl_anon_init(&a, NBL_ANON_DEFAULT, rnd);
    nbl_anon_seed_keys(&a, log, strlen(log));
    CHECK(a.n_key == 0); /* default level: keys stay */
    nbl_anon_init(&a, NBL_ANON_STRICT, rnd);
    nbl_anon_seed_keys(&a, log, strlen(log));
    CHECK(a.n_key == 2); /* not "inactive", "Received", "relayhos" */
    const char *out = anon(&a, log);
    CHECK(!strstr(out, "Gone1abc") && !strstr(out, "xY+/ab12") && strstr(out, "Peer inactive") &&
          strstr(out, "Peer Received") && strstr(out, "from relayhost"));
}

static void test_anon_full(void)
{
    /* a full domain table is flagged; growth: short names get long placeholders */
    nbl_anon_t *a = malloc(sizeof(*a));
    nbl_anon_init(a, NBL_ANON_DEFAULT, rnd);
    char d[48];
    for (int i = 0; i < NBL_ANON_DOMAINS + 5; i++) {
        snprintf(d, sizeof(d), "h%d.site%d.com", i, i);
        nbl_anon_domain(a, d, NULL, 0);
    }
    CHECK(a->full);
    nbl_anon_init(a, NBL_ANON_DEFAULT, rnd);
    nbl_anon_domain(a, "m.io", NULL, 0);
    char in[400], out[sizeof(in) * 6];
    size_t n = 0;
    while (n + 5 < sizeof(in)) {
        memcpy(in + n, "m.io ", 5);
        n += 5;
    }
    size_t cap = NBL_ANON_GROWTH(n);
    size_t got = nbl_anon_text(a, in, n, out, cap);
    CHECK(got + 1 == cap); /* cut: the caller retries with a larger buffer */
    got = nbl_anon_text(a, in, n, out, sizeof(out));
    CHECK(got + 1 < sizeof(out) && !strstr(out, "m.io"));
    free(a);
}

int main(int argc, char **argv)
{
    test_crc();
    test_zip(argc > 1 ? argv[1] : NULL);
    test_anon_ip();
    test_anon_domain();
    test_anon_mac_key();
    test_anon_misc();
    test_anon_ip6();
    test_anon_literal();
    test_anon_seed_keys();
    test_anon_full();
    test_ring();
    printf("test_bundle: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
