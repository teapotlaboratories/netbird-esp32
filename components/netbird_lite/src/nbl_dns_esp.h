// SPDX-License-Identifier: Apache-2.0
// Internal: the control task publishes the NetBird names of each network map (nbl_dns_esp.c).
#pragma once
#include "nbl_netmap.h"

#if CONFIG_NBL_DNS
void nbl_dns_init(void);
void nbl_dns_publish(const nbl_netmap_t *nm);
#endif
