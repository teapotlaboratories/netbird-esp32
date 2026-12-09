// HTTPS requests outside the NetBird protocols: the identity provider (SSO) and the upload service
// for debug bundles (remote jobs).
#pragma once

#include <stddef.h>

/** One request to an https URL (certificate checked against the bundle, over the uplink, never
 *  through a route of another peer). hdrs: extra header lines, each ending in "\r\n", or NULL.
 *  ctype and body are sent when body is not NULL. Reads the whole answer into resp. Returns the
 *  HTTP status with *rbody (terminated) and *rblen set, or -1. Blocks up to about 40 s. */
int nbl_https(const char *method, const char *url, const char *hdrs, const char *ctype, const void *body,
              size_t blen, char *resp, size_t cap, char **rbody, size_t *rblen);
