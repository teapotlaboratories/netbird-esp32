# Testing status

What has been tested on hardware (ESP32-S3) and what is still to be tested, per feature. The
details of each test are in [PROTOCOL-NOTES.md](PROTOCOL-NOTES.md). Host tests and fuzzers
(`tests/host/run.sh`) cover the parsers, rules and route choice; this list is about the device.

Test setup: the production NetBird server, and a self-hosted test server (v0.85.0) with
official clients in Docker as test peers. The ESP32-S3 sits behind an isolated test access
point with NAT.

## For every change

- [ ] Flash the production firmware and check the phone's exit node through the device.
- [ ] Builds for the other chips (ESP32, ESP32-C6) are checked in CI only; run them on hardware
      after larger changes.

## Routing peer and exit node (`CONFIG_NBL_ROUTING`)

Tested: routing for the access point's subnet behind NAT (ICMP, TCP, UDP from other peers);
exit node for the phone (over 300,000 packets, heap stable); recovery after the upstream
address changed (VPN switched on); routing peer and exit node while the device also uses routes
of other peers.

To test:
- [ ] A run of several days as exit node.
- [ ] Many parallel connections (NAPT table full) and throughput under load.
- [ ] Policies limited to ports or protocols for routed networks.
- [ ] Several networks served at once.
- [ ] Roaming to another Wi-Fi access point, power saving.

## Peers, GO_IDLE, peer limit

To test:
- [ ] An account with lazy connections on: GO_IDLE from official clients and the reconnect on
      traffic, over a long run (the passive role).

## Lazy connections of our own (`CONFIG_NBL_LAZY`)

Tested on the test server (threshold 2 minutes): peers start idle; an offer from a peer wakes
it and the other routing peer of its route; closing after the threshold with GO_IDLE (the
official clients show the device as Idle); waking by traffic from the device and from a peer.

To test:
- [ ] The default 15 minutes, over hours, with a peer that sends now and then.
- [ ] A routing peer: traffic to its network or domain wakes it, failover to the other one.
- [ ] `CONFIG_NBL_LAZY_ON` and `_OFF`, a peer older than 0.45.0, a per-peer state from management.
- [ ] The production account (lazy connections off there: nothing must change).
- [ ] Close to the 64-peer limit on hardware (memory, connection setup time).

## SSO login (`CONFIG_NBL_SSO`)

Tested on the test server (embedded IdP): an unregistered device without a setup key showed a
code, registered as the admin's peer once it was confirmed and passed traffic; a reboot logged
in without a new code; after the peer session expiration (1 h) the device showed a new code and
came back on the same peer and address once it was confirmed. Production firmware unchanged.

To test:
- [ ] Another identity provider (Zitadel, Auth0, Keycloak, NetBird cloud), with `UseIDToken`.
- [ ] A refused code (`access_denied`), a code left to expire (a new one follows), slow_down.
- [ ] A user pending approval or blocked; a token of another user for an existing peer.
- [ ] Peer approval on, and the provider not reachable while the device waits.

## Routing peer waiting for a slot

Tested with one slot (`build-slot1`, test server): nb-peer2 (no route) held the slot connected,
a new map made nb-peer1 the routing peer of `*.sslip.io`, which had to wait; after nb-peer2
stopped, nb-peer1 got the slot through the 30 s retry and the domain route was used at once
(`1-2-3-7.sslip.io` resolved through it) without a new map.

## Peer up count

`peers_up` with both test peers stopped (lazy connections off): 0 after 134 to 139 s (was still
2 after more than 6 minutes), 2 again 6 to 37 s after they were started. On the production
account (35 peers): count stable over 12 minutes of rekeys.

## Events

Tested on the test server (`/events` and the example's log): connected, signal and relay up at
boot; disconnected, signal and relay down and everything back after a restart of the management
container; "Routing peer changed" when the preferred routing peer of `*.sslip.io` stopped and
again when it was back, none at boot (also on the production account, where the first choices
move to the peer that connects first); "No routing peer available" for both domain routes 70 s after both
routing peers stopped (lazy connections off), no event when they came back; a nameserver group
on a peer's address: unreachable at the first query after the peer stopped, recovered at the
first query after it was back; a refused remote job.

To test:
- [ ] Login rejected (a used-up setup key), SSO required, offline reboot (the event before the
  restart).
- [ ] A remote job that succeeds (`CONFIG_NBL_REMOTE_JOBS`).
- [ ] Network routes (not only domain routes): a changed and a lost routing peer.
- [ ] Many events at once on the production account (35 peers): the callback's stack use.

## Remote jobs (`CONFIG_NBL_REMOTE_JOBS`)

Tested on the test server with NetBird's upload server (`netbirdio/upload:0.85.0`, local
directory, behind the server's traefik), jobs created with the REST API: a bundle without
anonymization (6 files, valid zip, 7 KB, done 2 s after the request), the default and the strict
level (strict: no server name, key, key prefix, device name, internal address or MAC address
left), `bundle_for` 1 minute (uploaded after 65 s), an `http://` upload URL and one answering 404
(failed with the reason in the job), the option off (refused, `remote_jobs_allowed` false), the
Job stream back after a restart of the management container and a job right after it. The host
tests check the zip with Python's zipfile; `fuzz_anon` fuzzes the anonymizer.

To test:
- [ ] "Create Debug Bundle" in the dashboard (uploads to NetBird's service unless
  `CONFIG_NBL_JOB_UPLOAD_URL` is set).
- [ ] A board without PSRAM (ESP32-C6): memory while a bundle is built and uploaded.
- [ ] A large log (`CONFIG_NBL_JOB_LOG_KB` 256) and a slow uplink.
- [ ] Management older than 0.64.0 (stream unimplemented: logged once, not reopened).

## More peers than slots (`CONFIG_NBL_MAX_PEERS`, `CONFIG_NBL_MAP_PEERS`)

Tested on the test server: 102 peers (100 placeholders registered with a setup key) in a
128-slot table, traffic from both real peers, then all 100 deleted at once; with one slot and
two real peers (routes off, 1-minute lazy timeout): the waiting peer's offer took the idle
peer's slot, the other's offer waited while that peer was connected, and once it went idle a
connection from the device took the slot back (`traffic for it`); counts with 102 peers and 64
remembered.

To test:
- [ ] Lazy connections off: waiting peers get a slot only as peers drop out.
- [ ] A routing peer among the waiting ones (it must get a slot first and keep it).
- [ ] A board without PSRAM (ESP32-C6) with 4 slots on the production account (35 peers).
- [ ] Two waiting peers offering at the same moment, several times (no thrashing).

## Peer metadata (`CONFIG_NBL_META_DETAILS`)

Tested on the test server: the stored metadata (address, MAC, serial, chip, manufacturer, flags);
a network range posture check that allows the device's LAN, one that does not, and one that
denies it; an interface added and removed at runtime (`SyncMeta` each time, the posture check
followed).

To test:
- [ ] A real address change: a new DHCP lease, another access point, Ethernet.
- [ ] The SoftAP of a routing peer in the list.
- [ ] Builds without routing, client routes, DNS or the firewall: their flags in the dashboard.
- [ ] The option off: no addresses or hardware details in the store.
- [ ] A management server that does not answer `SyncMeta` (the device retries every 30 s).

## Direct connections (ICE, `CONFIG_NBL_DIRECT`)

Tested: direct path through three NATs to the phone on mobile data (up 1.6 s after the answer);
direct path to a peer on the next network (host candidate); loss of the direct path, back to
the relay, and the direct path again when the peer returns.

To test:
- [ ] Symmetric NAT on both sides: the device must stay on the relay without errors.
- [ ] Two peers on the same LAN as the device.
- [ ] The phone switching between Wi-Fi and mobile data while connected directly.
- [ ] Several STUN servers, one of them unreachable.
- [ ] A run of several days with direct connections.

## Several relay servers

To test:
- [ ] Connections to a foreign relay, the relay of another peer (needs a second relay server,
      for example on the test server).
- [ ] Fallback to the next home relay URL when the first one is down.

## Offline reboot (`CONFIG_NBL_OFFLINE_REBOOT`)

Tested: a 1-minute period and a 2-minute Wi-Fi outage.

To test:
- [ ] A long unattended run with the default period, and outages of the server alone (Wi-Fi up).

## Firmware updates (`CONFIG_NBL_OTA`)

ESP32-S3 against the self-hosted test server (2026-12-10). Signed app images (RSA-3072),
`CONFIG_NBL_OTA_CONFIRM_MIN=2` for the test, images pushed from a NetBird peer (official client
0.85.0 in a container) and pulled over plain HTTP from that peer:

- The first USB flash moved the device from the single-app table to `partitions_ota.csv`; it
  kept its key and peer.
- `POST /ota` to the LAN address: 403; wrong token: 401; an unsigned image and one signed with
  another key were received in full and refused at the signature check; the running firmware
  stayed.
- A signed image (964 KB) took 21 s over the relay, ran on trial and was confirmed 62 s after
  it connected.
- An image with an unreachable management URL was rolled back after 2 minutes; the older
  firmware posted `NBL_EVT_OTA_ROLLED_BACK`. Pulled again, also after another update had reused
  its slot: skipped.
- Pull: the running version gave "up to date" without a download; a new version was installed
  and confirmed. With `CONFIG_NBL_OTA_URL` set, a new file at the URL was installed by the
  automatic check 5 minutes after start, and the new firmware's own check found itself up to
  date.

## NetBird names (`CONFIG_NBL_DNS`)

Tested: 47 names from 4 zones; short and full names, any case, a final dot; unknown and public
names go on to the normal DNS.

To test:
- [ ] Names added, renamed and removed at runtime (peer renamed in the dashboard).
- [ ] Zones close to the configured limits.

## Nameserver groups (`CONFIG_NBL_DNS_NAMESERVERS`)

Tested: a match-domain group (1.1.1.1 for `example.org`) with search domains; an answer without
an A record is final; other domains go to the DHCP server; disabling the group at runtime.

To test:
- [ ] The primary group (`CONFIG_NBL_DNS_PRIMARY`).
- [ ] Several servers in a group, the first one unreachable (2 s, then the next).
- [ ] A server on a port other than 53.
- [ ] Several groups with overlapping match domains (the longest must win).

## Routes of other peers (`CONFIG_NBL_CLIENT_ROUTES`)

Tested on the test server: route through a relayed and through a direct routing peer; a route
that covers the server (the device stays connected); a route around the device's LAN (LAN
traffic stays on the LAN); routes enabled, disabled and moved to another group at runtime;
longest prefix across two routing peers; exit node, too-wide, loopback, overlay and domain
routes refused; failover after 40 s, back to a better peer at once, to a peer that is only
better by being direct after 30 s; the option off.

To test:
- [x] The production firmware with the phone's exit node through the device, while it uses 4
      routes of other peers on the production account (2026-12-09).
- [ ] A routing peer on another network behind NAT (all test peers ran on the test VM).
- [ ] A run of several hours with traffic through a route.
- [ ] More than 3 routing peers, and the 16-network limit, on hardware.

## Domain routes of other peers (`CONFIG_NBL_DOMAIN_ROUTES`)

Tested on the test server: an exact domain and a wildcard (subdomains, not the apex); the test
server's own name inside a wildcard stays off the route; a second routing peer with a lower
metric takes over with the addresses; failover after the routing peer was stopped (lookups fail
for 8 s, work again after about 30 s); the account setting off and on.

To test:
- [ ] `keep_route` off with a domain whose addresses change (old addresses must go).
- [ ] More addresses than `CONFIG_NBL_MAX_DOMAIN_ROUTE_IPS` (the oldest must make room).
- [ ] A domain route on the production account, with a routing peer on another network.
- [ ] Forwarder port 5353 (an account with a peer older than 0.59.0).
- [ ] The option off on hardware.

## Serving domain routes (`CONFIG_NBL_ROUTING`)

Tested on the test server with an official client: lookup through the device's forwarder, ping
and TCP through the device (masquerade); traffic to an address the forwarder has not handed out
(after a restart) is dropped until the client resolves again; REFUSED outside the domains, the
apex of a wildcard answered, NXDOMAIN passed on, a route with two domains; access control groups
without a policy drop everything, a TCP/53 policy lets only TCP/53 through.

To test:
- [ ] Without masquerade (a LAN with a route back to the NetBird network).
- [ ] More addresses than `CONFIG_NBL_MAX_FWD_DOMAIN_IPS` (the oldest must stop forwarding).
- [ ] Two routing peers for the same domains (the device and an official client), failover.
- [ ] Forwarder port 5353 (an account with a peer older than 0.59.0).
- [ ] The production account, and the ESP32-C6.
