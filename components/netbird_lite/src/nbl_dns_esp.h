// SPDX-License-Identifier: Apache-2.0
// Internal: the control task publishes the NetBird names of each network map (nbl_dns_esp.c).
#pragma once
#include "nbl_netmap.h"

#if CONFIG_NBL_DNS
void nbl_dns_init(void);
void nbl_dns_publish(const nbl_netmap_t *nm);
/** NetBird's own server names (management, signal, relays, STUN): never resolved through a
 *  domain route. */
void nbl_dns_set_servers(const char *const *names, int n);
/** Calls cb for every name of the last map's DNS config: the records' names, the search domains
 *  and the nameserver groups' match domains (for the debug bundle's anonymizer). cb must not call
 *  back into nbl_dns. */
void nbl_dns_each_name(void (*cb)(const char *name, void *arg), void *arg);
#endif
