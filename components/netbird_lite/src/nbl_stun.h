// SPDX-License-Identifier: Apache-2.0
// STUN (RFC 5389) messages for ICE connectivity checks (RFC 8445) and server-reflexive address
// discovery, and ICE candidate strings as NetBird's pion/ice marshals them. Pure code, no I/O:
// built and fuzzed on the host (tests/host).
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NBL_STUN_HDR 20
#define NBL_STUN_COOKIE 0x2112A442u
#define NBL_STUN_BIND_REQ 0x0001
#define NBL_STUN_BIND_OK 0x0101
#define NBL_STUN_BIND_ERR 0x0111
#define NBL_STUN_MAX 548 /* largest message built here; also the receive limit */

/* ICE credential limits (pion uses 16 and 32 characters; RFC 8445 allows up to 256/256). */
#define NBL_ICE_UFRAG_MAX 64
#define NBL_ICE_PWD_MAX 128

/* Candidate priorities as pion computes them for UDP: (type << 24) | (65535 << 8) | (256 - 1) */
#define NBL_ICE_PRIO(type_pref) (((uint32_t)(type_pref) << 24) | (65535u << 8) | 255u)
#define NBL_ICE_PRIO_HOST NBL_ICE_PRIO(126)
#define NBL_ICE_PRIO_PRFLX NBL_ICE_PRIO(110)
#define NBL_ICE_PRIO_SRFLX NBL_ICE_PRIO(100)

/* True if buf looks like a STUN message (first two bits zero, magic cookie): WireGuard messages
 * start with type 1..4 followed by three zero bytes, so the two never collide. */
bool nbl_stun_is(const uint8_t *buf, size_t len);

typedef struct {
    uint16_t type;
    uint8_t txid[12];
    const uint8_t *username; /* not terminated */
    size_t username_len;
    bool has_integrity;
    bool has_fingerprint;
    bool fingerprint_ok;
    bool use_candidate;
    bool has_controlling, has_controlled;
    uint64_t tiebreaker;
    bool has_priority;
    uint32_t priority;
    bool has_mapped;       /* XOR-MAPPED-ADDRESS (or MAPPED-ADDRESS), IPv4 only */
    uint32_t mapped_ip;    /* network byte order */
    uint16_t mapped_port;  /* host byte order */
    uint16_t error_code;   /* error responses: 300..699, 0 if absent */
    size_t integrity_off;  /* offset of the MESSAGE-INTEGRITY attribute header */
    const uint8_t *pair_id; /* CANDIDATE-PAIR-ID value, not terminated (unauthenticated) */
    size_t pair_id_len;
} nbl_stun_msg_t;

/* Parses a STUN message. 0 on success, -1 if malformed. Attributes are bounds-checked; unknown
 * ones are skipped. Attributes after MESSAGE-INTEGRITY other than FINGERPRINT are ignored, and so
 * is anything after FINGERPRINT: NetBird's pion fork appends its CANDIDATE-PAIR-ID (0x8100)
 * there, outside the integrity and fingerprint checks. */
int nbl_stun_parse(const uint8_t *buf, size_t len, nbl_stun_msg_t *m);

/* Checks MESSAGE-INTEGRITY (short-term credentials: key = password). */
bool nbl_stun_check_integrity(const uint8_t *buf, size_t len, const nbl_stun_msg_t *m, const char *key);

typedef struct {
    uint8_t txid[12];
    const char *username;    /* "remote_ufrag:local_ufrag" or NULL (server binding) */
    const char *key;         /* password for MESSAGE-INTEGRITY or NULL */
    uint32_t priority;       /* 0: no PRIORITY attribute */
    bool controlling;        /* ICE-CONTROLLING, else ICE-CONTROLLED (only with username) */
    uint64_t tiebreaker;
    bool use_candidate;
    const char *pair_id;     /* CANDIDATE-PAIR-ID after FINGERPRINT, as NetBird's pion adds it; or NULL */
} nbl_stun_req_t;

/* NetBird's pion fork appends CANDIDATE-PAIR-ID (0x8100) "<local cid>:<remote cid>" to every check
 * and response it sends, after FINGERPRINT and so outside both checks. pion uses the sender's ID to
 * name a peer-reflexive candidate. */
#define NBL_STUN_PAIR_ID 0x8100

/* Builds a Binding request. Returns the length or -1 if it does not fit. */
int nbl_stun_build_request(uint8_t *out, size_t cap, const nbl_stun_req_t *r);

/* Builds a Binding success response to txid with XOR-MAPPED-ADDRESS = ip:port (network order IP,
 * host order port), MESSAGE-INTEGRITY with key (if not NULL) and FINGERPRINT. */
int nbl_stun_build_response(uint8_t *out, size_t cap, const uint8_t txid[12], uint32_t ip, uint16_t port,
                            const char *key, const char *pair_id);

/* Primitives, exposed for tests. */
void nbl_sha1(const uint8_t *data, size_t len, uint8_t out[20]);
void nbl_hmac_sha1(const uint8_t *key, size_t klen, const uint8_t *data, size_t len, uint8_t out[20]);
uint32_t nbl_crc32(const uint8_t *data, size_t len);

/* ---- ICE candidates ---- */

typedef enum { NBL_CAND_HOST, NBL_CAND_SRFLX, NBL_CAND_PRFLX, NBL_CAND_RELAY } nbl_cand_type_t;

/* Candidate ID, the "cid" extension of pion's candidates: 1..32 ice-chars (ALPHA DIGIT + /),
 * without the "candidate:" prefix. */
#define NBL_CAND_ID_MAX 32

typedef struct {
    nbl_cand_type_t type;
    uint32_t priority;
    uint32_t ip;       /* network byte order */
    uint16_t port;     /* host byte order */
    uint16_t rel_port; /* rport, 0 if absent */
    char cid[NBL_CAND_ID_MAX + 1]; /* "cid" extension, "" if absent */
} nbl_cand_t;

/* Parses "[candidate:]<foundation> <component> <transport> <priority> <address> <port> typ <type>
 * [raddr <a> rport <p>] [extensions]". 0: a usable IPv4 UDP candidate for component 1; -1:
 * malformed; 1: valid but not usable here (IPv6, TCP, mDNS name, other component). */
int nbl_cand_parse(const char *s, size_t len, nbl_cand_t *c);

/* Formats a candidate the way pion marshals it (raddr/rport only for srflx: related ip:port), with
 * pion's extensions "ufrag <ufrag> cid <c->cid>" when ufrag and c->cid are set. Returns the length
 * or -1. */
int nbl_cand_format(char *out, size_t cap, const nbl_cand_t *c, uint32_t rel_ip, uint16_t rel_port,
                    const char *ufrag);

/* True if s is a valid candidate ID (see NBL_CAND_ID_MAX). */
bool nbl_cand_id_ok(const char *s, size_t len);

#ifdef __cplusplus
}
#endif
