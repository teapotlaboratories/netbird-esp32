// SSO login with the device authorization grant: HTTPS requests to the identity provider, the
// polling for a confirmed code, and the renewal of a login while the session runs.
#pragma once

#include <stdbool.h>
#include <stddef.h>

#include "nbl_https_esp.h"
#include "nbl_sso.h"

/** POSTs the form to an https URL (certificate checked against the bundle, over the uplink) and
 *  reads the whole answer into resp. Returns the HTTP status with *body (terminated) and *blen
 *  set, NBL_HTTPS_TOO_BIG (answer larger than cap) or -1. Blocks up to about 70 s. */
int nbl_sso_post(const char *url, const char *form, char *resp, size_t cap, char **body, size_t *blen);

typedef struct {
    /** A new code to show; "" and "" when the login ends (confirmed, stopped or failed). */
    void (*show)(void *ctx, const char *url, const char *code);
    /** An error for the log and last_error (some end the login, "refused" asks for a new code). */
    void (*err)(void *ctx, const char *msg);
    volatile bool *stop; /* checked every 100 ms between requests */
    void *ctx;
} nbl_sso_io_t;

/** The device authorization grant (RFC 8628) with the provider cfg names: shows a code until a
 *  person confirms it (a new one whenever it expires). Returns the token (heap, caller wipes and
 *  frees it), or NULL on stop or an error. Blocks. */
char *nbl_sso_device_login(const nbl_sso_cfg_t *cfg, const nbl_sso_io_t *io);

/* Renewal of a login before it expires: nbl_sso_device_login() in a task of its own, so that the
 * control task keeps the session going. One at a time; only the control task calls these. */

typedef enum {
    NBL_RENEW_IDLE = 0, /* no renewal */
    NBL_RENEW_RUNNING,  /* waiting for a person, nothing new */
    NBL_RENEW_CODE,     /* url/code changed (both "" once it ends) */
    NBL_RENEW_DONE,     /* finished: *jwt holds the token (caller wipes and frees it), or NULL with err */
} nbl_sso_renew_state_t;

/** Starts a renewal with a copy of cfg. 0, or -1 (one is running or its result is not taken yet,
 *  or no memory). */
int nbl_sso_renew_start(const nbl_sso_cfg_t *cfg);
nbl_sso_renew_state_t nbl_sso_renew_poll(char *url, size_t ucap, char *code, size_t ccap, char **jwt, char *err,
                                         size_t ecap);
/** Ends a renewal (its code is withdrawn, a token not taken yet is dropped). Returns true while its
 *  task still runs: it ends within a few seconds, at most when an HTTPS request times out. */
bool nbl_sso_renew_stop(void);
