// Firmware updates: the parts the client's control task drives (nbl_ota.c).
#pragma once

#include <stdbool.h>

/** At nbl_start(): is the running image on trial (it then starts the rollback timer), was the
 *  last update rolled back (event), and the first pull check. */
void nbl_ota_boot(void);
/** Every tick of the control task: connected = network map and home relay. Confirms an image on
 *  trial after a minute connected; arms the periodic pull check. */
void nbl_ota_tick(bool connected);
