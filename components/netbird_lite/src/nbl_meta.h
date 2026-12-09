// Peer metadata (PeerSystemMeta) beyond name, OS and versions: the device's network addresses,
// its hardware and its settings. Management stores them and shows them in the dashboard; the
// network range posture check matches the addresses. This file holds the platform-independent
// parts; nbl_ctrl.c collects the values.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nbl_mgmt.pb.h"

#define NBL_META_ADDRS 4 /* uplink, SoftAP, Ethernet, one more */

/* One IPv4 address of a network interface (not the WireGuard one) */
typedef struct {
    uint32_t ip;     /* network byte order */
    uint8_t plen;    /* prefix length of the interface's network */
    uint8_t mac[6];
} nbl_meta_addr_t;

typedef struct {
    nbl_meta_addr_t a[NBL_META_ADDRS];
    int n;
} nbl_meta_addrs_t;

/** "192.168.1.5/24", as the official client sends it (the address with the length of its
 *  network). Returns the length or -1 if it does not fit. */
int nbl_meta_addr_fmt(char *out, size_t cap, uint32_t ip, int plen);
/** "aa:bb:cc:dd:ee:ff" (lower case); out holds at least 18 bytes. */
void nbl_meta_mac_fmt(char *out, const uint8_t mac[6]);
/** Prefix length of a netmask (network byte order); -1 if its bits are not contiguous. */
int nbl_meta_prefix_len(uint32_t mask);
/** Adds an address unless it is there already (same IP) or the list is full; keeps the list
 *  sorted, so two lists can be compared with nbl_meta_addrs_same(). Returns false if it was not
 *  added. Ignores 0.0.0.0. */
bool nbl_meta_addrs_add(nbl_meta_addrs_t *l, uint32_t ip, int plen, const uint8_t mac[6]);
bool nbl_meta_addrs_same(const nbl_meta_addrs_t *a, const nbl_meta_addrs_t *b);
/** Product name from the IDF target and the chip revision (major * 100 + minor):
 *  ("esp32s3", 2) -> "ESP32-S3 rev 0.2", ("esp32", 301) -> "ESP32 rev 3.1". */
void nbl_meta_product(char *out, size_t cap, const char *target, int revision);
/** Points m->networkAddresses at l (encoding only; l must outlive the encoding). */
void nbl_meta_set_addrs(management_PeerSystemMeta *m, const nbl_meta_addrs_t *l);
