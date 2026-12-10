// Debug bundles for remote jobs (CONFIG_NBL_REMOTE_JOBS): a zip archive (stored, no compression),
// the anonymizer the official client applies to its bundles, and the ring buffer that keeps the
// recent log lines. Platform-independent (host tests).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint32_t nbl_zip_crc32(uint32_t crc, const void *data, size_t n);

/* ------------------------------ zip archive ------------------------------ */

#define NBL_ZIP_FILES 10

typedef struct {
    uint8_t *buf;
    size_t cap, len;
    uint16_t dos_time, dos_date; /* modification time of every file */
    int n;
    struct {
        const char *name; /* must stay valid until nbl_zip_finish() */
        uint32_t crc, size, off;
    } f[NBL_ZIP_FILES];
    bool err; /* out of space or too many files: the archive is unusable */
} nbl_zip_t;

/** Starts an archive in buf. year 1980-2107, month 1-12, day 1-31. */
void nbl_zip_init(nbl_zip_t *z, uint8_t *buf, size_t cap, int year, int month, int day, int hour, int min,
                  int sec);
/** Adds a file (stored). On failure sets z->err. */
void nbl_zip_add(nbl_zip_t *z, const char *name, const void *data, size_t n);
/** Writes the central directory. Returns the archive's length, or 0 if it failed. */
size_t nbl_zip_finish(nbl_zip_t *z);
/** Room a file needs in the archive (headers included), for sizing the buffer. */
size_t nbl_zip_need(const char *name, size_t n);
#define NBL_ZIP_END_NEED 22

/* ------------------------------ anonymizer ------------------------------ */

/* As the official client (client/anonymize): public addresses, MAC addresses and the domains it
 * is told about are replaced at both levels; the strict level replaces internal addresses
 * (RFC 1918, CGNAT, link-local) and the names of peers under NetBird's own domains too, and
 * full WireGuard keys. The same input always gets the same placeholder within one bundle. */
typedef enum {
    NBL_ANON_DEFAULT = 0,
    NBL_ANON_STRICT = 1,
} nbl_anon_level_t;

#define NBL_ANON_IPS 96
#define NBL_ANON_DOMAINS 96
#define NBL_ANON_LABELS 64
#define NBL_ANON_IP6S 32
#define NBL_ANON_LITS 4
#define NBL_ANON_LIT_CAP 33 /* an SSID: up to 32 bytes */
#define NBL_ANON_MACS 16
#define NBL_ANON_KEYS 80
#define NBL_ANON_NAME_CAP 64

typedef struct {
    nbl_anon_level_t level;
    uint32_t ip_from[NBL_ANON_IPS], ip_to[NBL_ANON_IPS]; /* host byte order */
    int n_ip;
    uint32_t next_pub, next_int; /* next placeholder of each pool */
    struct {
        char from[NBL_ANON_NAME_CAP], to[NBL_ANON_NAME_CAP];
    } dom[NBL_ANON_DOMAINS];
    int n_dom;
    struct {
        char from[NBL_ANON_NAME_CAP], to[24];
    } lab[NBL_ANON_LABELS];
    int n_lab;
    uint8_t mac_from[NBL_ANON_MACS][6];
    int n_mac;
    char key_from[NBL_ANON_KEYS][45], key_to[NBL_ANON_KEYS][45];
    int n_key;
    uint8_t ip6_from[NBL_ANON_IP6S][16];
    uint16_t ip6_to[NBL_ANON_IP6S]; /* index in its pool; bit 15: the internal pool */
    int n_ip6;
    uint16_t next6_pub, next6_int;
    char lit_from[NBL_ANON_LITS][NBL_ANON_LIT_CAP], lit_to[NBL_ANON_LITS][16];
    int n_lit;
    bool full; /* a table was full: something may be left as it was */
    uint32_t (*rnd)(void); /* random numbers for domain and key placeholders */
} nbl_anon_t;

/** level: from BundleParameters.anonymize_level, as ParseLevel: "" and "default" are the default
 *  level, anything else strict. */
nbl_anon_level_t nbl_anon_parse_level(const char *s);
void nbl_anon_init(nbl_anon_t *a, nbl_anon_level_t level, uint32_t (*rnd)(void));
/** Registers a domain (a server, a peer's name, a route's domain) so that the text passes replace
 *  it; also returns its placeholder in out (may be NULL). */
void nbl_anon_domain(nbl_anon_t *a, const char *domain, char *out, size_t cap);
/** Strict level: registers a peer name (one label, the device's own name) for the text passes,
 *  replaced with "peer-<n>". Nothing at the default level. */
void nbl_anon_name(nbl_anon_t *a, const char *name);
/** Placeholder of a full WireGuard key (44 characters): the same random key every time. At the
 *  strict level the text passes replace a registered key also where only its first
 *  NBL_ANON_KEY_PREFIX characters appear (the log's short form). */
const char *nbl_anon_key(nbl_anon_t *a, const char *key);
#define NBL_ANON_KEY_PREFIX 8
/** Placeholder of an IPv4 address (host byte order); the address itself if it stays. */
uint32_t nbl_anon_ip(nbl_anon_t *a, uint32_t ip);
/** Registers a string replaced wherever it appears, at both levels: "<what>-<n>" (an SSID). Up to
 *  NBL_ANON_LIT_CAP - 1 bytes; shorter than 3 bytes is ignored. */
void nbl_anon_literal(nbl_anon_t *a, const char *s, size_t n, const char *what);
/** Finds the Wi-Fi network names ESP-IDF's own log lines print ("wifi:connected with <SSID>,
 *  aid", the examples' "Connecting to <SSID>...") in text and registers them as literals. */
void nbl_anon_seed_wifi(nbl_anon_t *a, const char *text, size_t n);
/** Strict level: registers the 8-character key prefixes the log prints after "Peer ", "from ",
 *  "to ", "-> ", "with " and "peer=" that no registered key has, so that peers which left the
 *  map before the bundle are replaced too. Ordinary words are skipped by their shape (a prefix
 *  needs a digit, '+', '/' or a capital after the first character). */
void nbl_anon_seed_keys(nbl_anon_t *a, const char *text, size_t n);
/** Copies text to out with every address (IPv4 and IPv6), MAC address, registered domain,
 *  literal and (strict) full WireGuard key replaced. Returns the output length; stops at cap - 1
 *  (always terminated): a result of cap - 1 may be cut, retry with a larger out. */
size_t nbl_anon_text(nbl_anon_t *a, const char *in, size_t n, char *out, size_t cap);
/** A first size for out in nbl_anon_text(): placeholders can be several times longer than what
 *  they replace (a 3-character IPv6 address, a short domain), so this is not a bound. */
#define NBL_ANON_GROWTH(n) ((n) + (n) / 2 + 256)

/* ------------------------------ log ring ------------------------------ */

typedef struct {
    char *buf;
    size_t cap;
    size_t head; /* next write position */
    size_t len;  /* bytes in use (<= cap) */
} nbl_ring_t;

void nbl_ring_init(nbl_ring_t *r, char *buf, size_t cap);
/** Appends text; the oldest whole lines make room. ANSI color sequences are left out. */
void nbl_ring_put(nbl_ring_t *r, const char *s, size_t n);
/** Copies the content, oldest first, starting at a line boundary. Returns the length. */
size_t nbl_ring_copy(const nbl_ring_t *r, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
