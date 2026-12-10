// Firmware updates: the parts the client's control task drives (nbl_ota.c).
#pragma once

#include <stdbool.h>

/** At nbl_start(): is the running image on trial (it then starts the rollback timer), was the
 *  last update rolled back (event), and the first pull check. */
void nbl_ota_boot(void);
/** Every tick of the control task: connected = network map and home relay. Confirms an image on
 *  trial after a minute connected; arms the periodic pull check. */
void nbl_ota_tick(bool connected);

#include "netbird_lite.h"

/** nbl_ota_begin() for another source than an upload: source names it in the log and events. */
nbl_ota_t *nbl_ota_begin_src(size_t size, const char *source, const char **why);
/** The image's version once its first bytes were written, "" before. */
const char *nbl_ota_version(const nbl_ota_t *o);
/** Gives up quietly (no failure event): e.g. the image turned out to be the running one. */
void nbl_ota_drop(nbl_ota_t *o);
