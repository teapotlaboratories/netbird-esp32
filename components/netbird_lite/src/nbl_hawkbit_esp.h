// Updates from an Eclipse hawkBit server: the part the client's start drives (nbl_hawkbit_esp.c).
#pragma once

/** At nbl_start(): with CONFIG_NBL_HAWKBIT_URL set, the first poll 30 s later as target
 *  controller_id (the NetBird host name); nbl_version goes into the device attributes. */
void nbl_hawkbit_start(const char *controller_id, const char *nbl_version);
