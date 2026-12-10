// SSO login with the OAuth 2.0 Device Authorization Grant (RFC 8628), as `netbird login
// --use-device-auth` does it: management names the identity provider's endpoints
// (GetDeviceAuthorizationFlow), the device asks the provider for a user code, a person enters it
// on another device, and the access token (or ID token) goes to management in the next Login.
// This file holds the platform-independent parts (URL, form, HTTP/1.1 response and JSON handling);
// nbl_sso_esp.c sends the requests.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char client_id[128];
    char audience[160];
    char device_ep[160]; /* device authorization endpoint (https URL) */
    char token_ep[160];  /* token endpoint (https URL) */
    char scope[128];
    bool use_id_token;   /* send the ID token to management instead of the access token */
} nbl_sso_cfg_t;

typedef struct {
    char device_code[160];
    char user_code[24];
    char uri[192];       /* verification_uri_complete, else verification_uri */
    int interval_s;      /* polling interval (RFC 8628 3.2: 5 s if absent) */
    int expires_s;       /* lifetime of the codes */
} nbl_sso_code_t;

typedef enum {
    NBL_SSO_TOKEN = 0,   /* token copied out */
    NBL_SSO_PENDING,     /* authorization_pending: poll again */
    NBL_SSO_SLOW_DOWN,   /* slow_down: poll again, 5 s slower (RFC 8628 3.5) */
    NBL_SSO_DENIED,      /* access_denied: the person refused */
    NBL_SSO_EXPIRED,     /* expired_token: start again with a new code */
    NBL_SSO_ERROR,       /* any other answer (err holds the provider's error, if any) */
} nbl_sso_poll_t;

/** Splits "https://host[:port][/path]". path gets "/" when the URL has none. Returns 0 or -1
 *  (another scheme, empty or long host, bad port, long path). */
int nbl_sso_url(const char *url, char *host, size_t hcap, int *port, char *path, size_t pcap);

/** Appends "k=v" (with '&' when pos > 0) to out, form-encoded (application/x-www-form-urlencoded).
 *  Returns the new length, or -1 if it does not fit (out stays terminated). */
int nbl_sso_form_add(char *out, size_t cap, int pos, const char *k, const char *v);

/** Finds the top-level member key of a JSON object and copies its string value (escapes decoded;
 *  \u escapes only below 0x80). Returns 0, -1 (missing, not a string, malformed JSON) or -2 (too
 *  long for cap). */
int nbl_json_str(const char *js, size_t n, const char *key, char *out, size_t cap);
/** As nbl_json_str for a non-negative integer member. Returns 0 or -1. */
int nbl_json_int(const char *js, size_t n, const char *key, long *v);
/** The value of the top-level member key, of any type: *v points into js, *vn is its length (a
 *  nested object or array to search with these functions again). Returns 0 or -1. */
int nbl_json_get(const char *js, size_t n, const char *key, const char **v, size_t *vn);
/** Element i (from 0) of the JSON array js, of any type, as nbl_json_get. Returns 0 or -1 (not an
 *  array, fewer elements, malformed). */
int nbl_json_at(const char *js, size_t n, size_t i, const char **v, size_t *vn);

/** Parses an HTTP/1.1 response held whole in buf (the server closed the connection or the body
 *  is complete). Decodes a chunked body in place. Returns the status code with *body and *blen set,
 *  or -1 (malformed or incomplete). */
int nbl_http_response(char *buf, size_t n, char **body, size_t *blen);

/** True once buf holds a whole answer: its head and a body as long as Content-Length says, or a
 *  chunked body up to the last chunk (or a status without a body). False while more is needed,
 *  also for an answer with neither (it ends when the server closes). */
bool nbl_http_complete(const char *buf, size_t n);

/** The device authorization answer (RFC 8628 3.2). Returns 0, or -1 if a required member is
 *  missing or too long. */
int nbl_sso_parse_code(const char *js, size_t n, nbl_sso_code_t *c);

/** The token endpoint answer (RFC 8628 3.5, RFC 6749 5.1 and 5.2). tok receives the access token
 *  (or the ID token with use_id). err receives the provider's error code for NBL_SSO_ERROR. */
nbl_sso_poll_t nbl_sso_parse_token(const char *js, size_t n, bool use_id, char *tok, size_t cap,
                                   char *err, size_t ecap);

/* ---- The SSO login's deadline (sessionExpiresAt of LoginResponse, SyncResponse and
 * ExtendAuthSessionResponse, NetBird v0.85.0), checked as the official client does
 * (client/internal/auth/sessionwatch). ---- */

typedef enum {
    NBL_SESS_KEEP = 0, /* field absent: no news, the deadline known stays */
    NBL_SESS_NONE,     /* seconds = nanos = 0: no deadline (expiry off, or not an SSO peer) */
    NBL_SESS_SET,      /* *deadline is the new deadline (seconds since 1970, UTC) */
    NBL_SESS_BAD,      /* before 1970, more than 30 days past or more than 10 years ahead: dropped */
} nbl_sess_t;

nbl_sess_t nbl_sso_deadline(bool present, int64_t s, int32_t ns, int64_t now, int64_t *deadline);

/* Steps before a deadline, each taken once per deadline (bits of *done): */
#define NBL_SSO_STEP_WARN 1u  /* warn_s or less left: the first warning */
#define NBL_SSO_STEP_FINAL 2u /* final_s or less left: the last warning (and the renewal) */
#define NBL_SSO_STEP_PAST 4u  /* the deadline has passed */

/** The step due at now, if any, and records it (with the earlier ones, which are then skipped) in
 *  *done. 0 = nothing new. A step whose lead is 0 is never due. Clear *done for a new deadline. */
unsigned nbl_sso_step(int64_t now, int64_t deadline, int64_t warn_s, int64_t final_s, unsigned *done);
