// SPDX-License-Identifier: Apache-2.0
// NetBird names: lookup in the A records of the network map's custom zones (nbl_netmap.h writes
// them). Pure C, unit-tested on the host (tests/host/test_rules.c).
//
// Nameserver groups: a name in one of a group's domains (the longest matching domain wins) is
// asked from that group's servers; the primary group serves all other names. nbl_dns_query() and
// nbl_dns_answer() build and read the plain DNS messages (RFC 1035) for that.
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

#define NBL_DNS_NS_GROUPS 4  /* nameserver groups kept */
#define NBL_DNS_NS_SERVERS 3 /* IPv4 UDP servers per group */
#define NBL_DNS_NS_DOMAINS 4 /* domains per group */

typedef struct {
    uint32_t ip[NBL_DNS_NS_SERVERS]; /* network order */
    uint16_t port[NBL_DNS_NS_SERVERS];
    int n_ip;
    bool primary;
    bool search; /* SearchDomainsEnabled: the domains are search domains too */
    char domain[NBL_DNS_NS_DOMAINS][NBL_DNS_NAME_CAP];
    int n_domain;
} nbl_dns_ns_t;

/** Normalises a DNS name into out (cap bytes): lower case, a final dot removed. Returns the
 *  length, or -1 if it is empty, does not fit or contains characters other than letters, digits,
 *  '-', '_' and '.'. *fqdn (if not NULL) tells whether it ended with a dot. */
int nbl_dns_norm(const char *name, size_t len, char *out, size_t cap, bool *fqdn);

/** Looks name up in the records rec[0..len) and, for a single label, in the search domains.
 *  Returns true and *ip4 (network order) if found. */
bool nbl_dns_find(const uint8_t *rec, size_t len, const char (*search)[NBL_DNS_NAME_CAP], int n_search,
                  const char *name, uint32_t *ip4);

/** The group for a normalised name: the match-domain group with the longest domain that equals
 *  name or is a parent of it; otherwise the primary group if use_primary; otherwise -1. */
int nbl_dns_ns_pick(const nbl_dns_ns_t *g, int n, const char *name, bool use_primary);

/** Writes a recursive query for the A record of a normalised name. Returns its length or -1. */
int nbl_dns_query(uint8_t *buf, size_t cap, uint16_t id, const char *name);

typedef enum {
    NBL_DNS_ANS_A,    /* *ip4 is the first A record of the answer */
    NBL_DNS_ANS_NONE, /* NXDOMAIN, or no A record */
    NBL_DNS_ANS_FAIL, /* not an answer to this query, malformed, or a server error */
} nbl_dns_ans_t;

/** Reads the response to the query q[0..qlen) (as built by nbl_dns_query). */
nbl_dns_ans_t nbl_dns_answer(const uint8_t *buf, size_t len, const uint8_t *q, size_t qlen, uint32_t *ip4);

/** Like nbl_dns_answer(), with all A records: up to cap distinct addresses into ip4[], *n of
 *  them. NBL_DNS_ANS_A if there is at least one. */
nbl_dns_ans_t nbl_dns_answer_all(const uint8_t *buf, size_t len, const uint8_t *q, size_t qlen, uint32_t *ip4,
                                 int cap, int *n);

/** Domain routes: how a domain of a route matches a normalised name. "*.example.com" matches the
 *  subdomains only (as the official client's DNS route handler), any other pattern the name
 *  itself. Returns -1 for no match, otherwise a score: an exact match beats any wildcard, and a
 *  longer wildcard beats a shorter one. */
int nbl_dns_droute_match(const char *pattern, const char *name);

/* DNS forwarder of a routing peer (domain routes it serves): */

/** How a route domain matches a normalised name on the routing peer's forwarder: like
 *  nbl_dns_droute_match(), but "*.example.com" also matches example.com itself. */
int nbl_dns_fwd_match(const char *pattern, const char *name);

/** Reads a standard query with one question (class IN): the name (lower case, no final dot) into
 *  name[cap], its type, and where the question ends. 0, or -1 if it is not such a query. */
int nbl_dns_parse_query(const uint8_t *buf, size_t len, char *name, size_t cap, uint16_t *qtype, size_t *qend);

/** Writes the response to the query q (its first qend bytes, from nbl_dns_parse_query()): rcode
 *  (0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED) and n A records for the question's name with
 *  ttl. Returns the length, or -1 if it does not fit into cap. */
int nbl_dns_reply(uint8_t *out, size_t cap, const uint8_t *q, size_t qend, unsigned rcode, const uint32_t *ip4,
                  int n, uint32_t ttl);

#ifdef __cplusplus
}
#endif
