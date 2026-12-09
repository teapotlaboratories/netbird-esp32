// Remote jobs (CONFIG_NBL_REMOTE_JOBS): the log kept for debug bundles and the upload of a bundle
// in a task of its own, so that the control task keeps serving the connections meanwhile.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Keeps the last bytes of every log line (all tasks, esp_log) from now on, in PSRAM if there is
 *  some. Lines still go to the previous output. Called once by nbl_start(). */
void nbl_logcap_start(size_t bytes);
/** Copies the kept log, oldest line first. Returns its length. */
size_t nbl_logcap_copy(char *out, size_t cap);
/** Room nbl_logcap_copy() needs. */
size_t nbl_logcap_size(void);

typedef struct {
    bool ok;
    char key[160];    /* the upload service's key for the bundle (BundleResult.upload_key) */
    char reason[128]; /* why it failed */
} nbl_upload_res_t;

/** Uploads data (heap, freed by the upload) as the official client does: asks the service at
 *  svc_url for an upload URL (id = SHA-256 of mgmt_url), then PUTs the data there. Returns 0 if the
 *  upload task started, -1 otherwise (data freed). */
int nbl_upload_start(const char *svc_url, const char *mgmt_url, uint8_t *data, size_t len);
/** true once the upload finished, with its result (then the next upload may start). */
bool nbl_upload_poll(nbl_upload_res_t *res);
