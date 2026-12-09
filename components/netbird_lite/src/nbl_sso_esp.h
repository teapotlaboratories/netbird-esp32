// SSO login with the device authorization grant: HTTPS requests to the identity provider.
#pragma once

#include <stddef.h>

#include "nbl_sso.h"

/** POSTs the form to an https URL (certificate checked against the bundle, over the uplink) and
 *  reads the whole answer into resp. Returns the HTTP status with *body (terminated) and *blen
 *  set, or -1. Blocks up to about 30 s. */
int nbl_sso_post(const char *url, const char *form, char *resp, size_t cap, char **body, size_t *blen);
