// Updates from an Eclipse hawkBit server (CONFIG_NBL_HAWKBIT), DDI API v1: the platform-independent
// parts (reading the server's answers, writing feedback). nbl_hawkbit_esp.c polls and installs.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NBL_HB_HREF 256

typedef struct {
    long sleep_s;              /* config.polling.sleep in seconds, -1 if absent or malformed */
    char deploy[NBL_HB_HREF];  /* _links.deploymentBase.href: an update to install, "" if none */
    char cancel[NBL_HB_HREF];  /* _links.cancelAction.href: an update the server takes back */
    bool config_data;          /* _links.configData: the server asks for the device attributes */
} nbl_hb_base_t;

typedef enum { NBL_HB_FORCED = 0, NBL_HB_ATTEMPT, NBL_HB_SKIP } nbl_hb_handling_t;

typedef struct {
    char id[24];               /* action id */
    nbl_hb_handling_t download, update;
    bool window_closed;        /* maintenanceWindow "unavailable": wait */
    char version[64];          /* the software module's version (hawkBit's, not the image's) */
    char filename[96];
    char url[NBL_HB_HREF];     /* download (https) or download-http */
    uint8_t sha256[32];
    long size;
} nbl_hb_deploy_t;

/** "HH:MM:SS" to seconds, or -1. */
long nbl_hb_duration(const char *s);

/** Reads the controller base resource (GET {url}/{tenant}/controller/v1/{id}). Returns 0 or -1
 *  (not a JSON object). Absent links stay empty. */
int nbl_hb_parse_base(const char *js, size_t n, nbl_hb_base_t *b);

/** Reads a deploymentBase resource. The deployment must hold exactly one artifact whose name ends
 *  in ".bin" (other artifacts, e.g. signatures or notes, are ignored), with its SHA-256, size and
 *  a download link. Returns 0, or -1 with *why set (the reason goes back to the server). */
int nbl_hb_parse_deploy(const char *js, size_t n, nbl_hb_deploy_t *d, const char **why);

/** Reads a cancelAction resource: copies cancelAction.stopId. Returns 0 or -1. */
int nbl_hb_parse_cancel(const char *js, size_t n, char *stop_id, size_t cap);

/** The action id at the end of a deploymentBase or cancelAction href ("…/deploymentBase/12?c=…").
 *  Returns 0 or -1. */
int nbl_hb_href_id(const char *href, char *id, size_t cap);

/** Feedback for an action: {"status":{"execution":…,"result":{"finished":…},"details":[detail]}}.
 *  execution: proceeding, closed, rejected, canceled, downloaded; finished: none, success, failure.
 *  detail may be NULL. Returns the length, or -1 if it does not fit. */
int nbl_hb_feedback(char *out, size_t cap, const char *execution, const char *finished, const char *detail);

/** Device attributes: {"mode":"merge","data":{k0:v0,…}} from n key/value pairs (kv[2i], kv[2i+1]).
 *  Returns the length, or -1 if it does not fit. */
int nbl_hb_attributes(char *out, size_t cap, const char *const *kv, size_t n);

/** The URL of the controller base resource: {base}/{tenant}/controller/v1/{controller id}. Returns
 *  the length, or -1 (does not fit, or an id or tenant with characters a URL path cannot carry). */
int nbl_hb_base_url(char *out, size_t cap, const char *base, const char *tenant, const char *id);

typedef enum { NBL_HB_WAIT = 0, NBL_HB_SUCCESS, NBL_HB_FAILURE } nbl_hb_outcome_t;

/** After an install and restart: the image expected and the one running. While the new image is
 *  on trial: wait. Then the expected version running is success; anything else is a rollback. */
nbl_hb_outcome_t nbl_hb_outcome(const char *expected, const char *running, bool trial);
