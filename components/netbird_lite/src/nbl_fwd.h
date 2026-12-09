// SPDX-License-Identifier: Apache-2.0
// Internal: the DNS forwarder of a routing peer that serves domain routes (CONFIG_NBL_ROUTING).
#pragma once
#include <stdint.h>

#include "esp_err.h"
#include "nbl_netmap.h"

/** The domain routes of nm this device serves: the forwarder answers on local_ip:nm->dns_fwd_port
 *  (network byte order address) for their domains, and their address sets fill with what it
 *  hands out. With none, or local_ip 0, it stops listening. */
esp_err_t nbl_fwd_publish(const nbl_netmap_t *nm, uint32_t local_ip);

/** Queries answered since start, and those refused (not a served domain). */
void nbl_fwd_counts(int *answered, int *refused);
