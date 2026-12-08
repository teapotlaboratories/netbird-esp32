// SPDX-License-Identifier: Apache-2.0
// NetBird names: lookup in the A records of the network map's custom zones (nbl_netmap.h writes
// them). Pure C, unit-tested on the host (tests/host/test_rules.c).
//
// Record format: [IPv4 address, 4 bytes, network order][name, lower case, no final dot][NUL],
// repeated. A name with a single label ("cinnabar") is also tried in each search domain, as the
// official client sets them up on the host; a name with a final dot is never expanded.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NBL_DNS_NAME_CAP 128 /* name without the final dot, including the NUL */

/** Normalises a DNS name into out (cap bytes): lower case, a final dot removed. Returns the
 *  length, or -1 if it is empty, does not fit or contains characters other than letters, digits,
 *  '-', '_' and '.'. *fqdn (if not NULL) tells whether it ended with a dot. */
int nbl_dns_norm(const char *name, size_t len, char *out, size_t cap, bool *fqdn);

/** Looks name up in the records rec[0..len) and, for a single label, in the search domains.
 *  Returns true and *ip4 (network order) if found. */
bool nbl_dns_find(const uint8_t *rec, size_t len, const char (*search)[NBL_DNS_NAME_CAP], int n_search,
                  const char *name, uint32_t *ip4);

#ifdef __cplusplus
}
#endif
