# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.5.4] - 2026-12-29

### Changed

- Faster WireGuard encryption: ChaCha20-Poly1305 written for 32-bit CPUs (`nbl_aead.c`), its inner
  loops in IRAM. On an ESP32-S3 51 instead of 71 cycles per byte; as an exit node over direct
  connections 8.4 instead of 4.6 Mbit/s (240 MHz, `-O2`). The host tests compare it with the
  previous code. No Espressif chip that ESP-IDF 5.4 supports has hardware for this cipher.
- Relay: outgoing WebSocket frames are masked a word at a time instead of byte by byte.
- README Tuning: the ESP32-S3's 32 KB instruction cache.

### Fixed

- README and the ESP32-S3 example defaults: a board without PSRAM starts with them, but the tunnel never
  comes up (64 peers do not fit); it needs `CONFIG_NBL_MAX_PEERS` of 8 or less.

## [0.5.3] - 2026-12-27

### Added

- `CONFIG_NBL_RELAY_TXQ`: length of the send queue of each relay connection, still 24 packets by
  default. A longer one is faster for one client and slower to respond with several (see its help).
- `nbl_status_t.relay_rx_drop`: received relay packets dropped before WireGuard.

### Changed

- Packets that wait for a relay connection are kept in PSRAM if there is some.

### Fixed

- README Tuning: a larger TCP window needs a larger `CONFIG_LWIP_TCP_RECVMBOX_SIZE`. The advice to
  keep it at 16 made lwIP drop received segments, and uploads through an exit node collapsed.

## [0.5.2] - 2026-12-16

### Added

- Relay diagnostics: why the last relay session ended (`relay_last_end` in `nbl_status_t`, also
  in the "Relay disconnected" event as `reason=` and in the debug bundle's status), the longest
  time one relay write waited for its socket (`relay_stall_max_ms`) and how many of the dropped
  packets found a relay queue full (`relay_qfull`).

### Changed

- ESP32-S3 example: `CONFIG_MBEDTLS_DEFAULT_MEM_ALLOC=y`. With mbedTLS buffers in internal RAM
  only, a TLS record buffer allocation failed under exit-node load (`MBEDTLS_ERR_SSL_ALLOC_FAILED`)
  and the relay connection restarted; with large buffers in PSRAM no restart in the same tests.
- README Tuning: the receive queues, not the TCP window, bound the Wi-Fi RX buffers lwIP holds.

## [0.5.1] - 2026-12-15

### Fixed

- Relay, management and signal connections now set `TCP_NODELAY`. With Nagle's algorithm every
  small write waited until the previous one was acknowledged. On a production relay path with a
  235 ms round trip, 23 of 37 relayed packets in a capture waited a full round trip. The other
  client's ping during an exit-node download dropped from 2.3 s to 0.28 s, worst-case idle ping
  from 729 to 515 ms.
- Relay: a write that cannot proceed waits for the socket instead of sleeping one tick (10 ms at
  `CONFIG_FREERTOS_HZ=100`).
- A long host name in an error message no longer fails `-O2` builds (`-Wformat-truncation`).

### Changed

- Relay: queued packets leave as consecutive WebSocket frames in one write (up to 16 KB) instead
  of one TLS record each. Exit node over a LAN relay (ESP32-S3, 160 MHz): download 1.68 → 2.2
  Mbit/s, upload 1.23 → 2.66 Mbit/s. The send buffer per relay connection grows from 8.8 to
  16 KB.

## [0.5.0] - 2026-12-12

### Removed

- Firmware updates and hawkBit (`CONFIG_NBL_OTA*`, `CONFIG_NBL_HAWKBIT*`, `nbl_ota_*()`,
  `nbl_hawkbit_*()`, the `NBL_EVT_OTA_*` events): netbird-lite is a library for NetBird only, and
  updates belong to the application. The README shows how an application confirms a new image
  with `nbl_get_status()` (`NBL_SYNCED` and the home relay) for the bootloader's rollback.
  Breaking: the event numbers after `NBL_EVT_REMOTE_JOB_FAILED` changed; use the names.
- Example: `POST /ota`, `/ota/check`, `/hawkbit/poll`, `/hawkbit/token`, the OTA token, the status
  LED and the two-slot partition table (one 1.5 MB app partition now). It stays a test and
  demonstration app for the library.

## [0.4.0] - 2026-12-11

### Changed

- Maintained by Teapot Laboratories from here on (repository teapotlaboratories/netbird-esp32);
  releases up to 0.3.0 were developed and published by Insight-IT GmbH. No longer published in
  the ESP Component Registry: use the component as a git dependency. README and component README
  brought up to date (sizes, tested versions, port ranges).
- Example: the firmware version is `<component version>+g<commit>` (`.dirty` for uncommitted
  changes), e.g. `0.3.0+gc8ab726`, instead of `git describe` (`v0.3.0-40-gc8ab726`).

### Added

- Updates from an Eclipse hawkBit server (`CONFIG_NBL_HAWKBIT`, DDI API): the device polls as
  target "NetBird host name", installs an assigned firmware through the OTA path (same project,
  SHA-256 from hawkBit, signature, trial, rollback) and reports progress and the result: success
  once the new firmware is confirmed, failure with the reason, or after a rollback. Cancels,
  `skip` and maintenance windows are honoured; device attributes are sent once per start. The
  target token is kept in NVS (`nbl_hawkbit_set_token()`). The example: `POST /hawkbit/token`,
  `POST /hawkbit/poll`, `hawkbit` in `/status`. Tested on an ESP32-S3 with hawkBit 1.2.1.
- Example: status LED (`CONFIG_EXAMPLE_STATUS_LED`) for whoever is on site: connected, no
  relay, connecting, SSO code to confirm, login expiring, firmware update or trial, login
  rejected. WS2812 RGB LED (GPIO48 on the ESP32-S3-DevKitC-1 v1.0) or a plain LED.
- SSO login expiry: the device reads the login's deadline that management 0.85.0 and newer send
  (`nbl_status_t.sso_expires`), warns `CONFIG_NBL_SSO_WARN_H` hours before it and renews the login
  `CONFIG_NBL_SSO_RENEW_MIN` minutes before it while the tunnel still works: a person confirms a
  new code and `ExtendAuthSession` moves the deadline without a reconnect. `nbl_sso_renew()` starts
  a renewal at once (the example: `POST /sso/renew`). Events `NBL_EVT_SSO_EXPIRING`,
  `NBL_EVT_SSO_RENEWED`, `NBL_EVT_SSO_RENEW_FAILED`.
- Firmware updates (`CONFIG_NBL_OTA`): `nbl_ota_begin/write/finish()` install an image the
  application received, `nbl_ota_check()` and `CONFIG_NBL_OTA_URL` pull one from a URL (only its
  first bytes when the version did not change). A new firmware runs on trial and is rolled back
  unless it connects to NetBird within `CONFIG_NBL_OTA_CONFIRM_MIN` minutes; a rolled-back version
  is not pulled again. Works with signed app images. Events `NBL_EVT_OTA_*`. The example uses two
  OTA partitions (`partitions_ota.csv`) and accepts `POST /ota` with a token over NetBird only.
- Events: `nbl_set_event_cb()` and `nbl_get_events()` (the last 10). The official client's
  system events where netbird-lite has the feature (network map updated, routing peer changed, no
  routing peer available, nameserver group unreachable and recovered) with its messages and
  metadata, plus connected, disconnected, login rejected, SSO required, signal and relay up and
  down, remote job results and the offline reboot. The example logs them and shows them on
  `/events`.
- Remote jobs: the device keeps management's `Job` stream open, as the official client does.
  With `CONFIG_NBL_REMOTE_JOBS` (off by default) "Create Debug Bundle" in the dashboard gets a zip
  archive with the device's status, network map summary, settings, system data and the last
  `CONFIG_NBL_JOB_LOG_KB` (16) KB of log lines, anonymized at the default or strict level as the
  official client does it, and uploaded to the request's upload service or
  `CONFIG_NBL_JOB_UPLOAD_URL`. Without it jobs are refused with the official client's reason.
  The metadata reports the setting (`remoteJobsAllowed`).
- More peers than table slots: peers of the network map beyond `CONFIG_NBL_MAX_PEERS` wait
  (`CONFIG_NBL_MAP_PEERS`, 64) and get a slot when they offer a connection or the device sends
  to them, taking the slot of a peer without a session (idle lazy peers first). Routing peers of
  routes get slots first. `nbl_status_t.peers_waiting`; `/status` shows it.
- Peer metadata as the official client sends it (`CONFIG_NBL_META_DETAILS`, on by default): the
  IPv4 addresses and MACs of the network interfaces, the chip as product name, Espressif as
  manufacturer, the factory MAC as serial number, and settings flags that follow the build
  (IPv6, routes, DNS, firewall, lazy connections). New addresses during a session go to
  management with `SyncMeta` within 30 seconds. Network range posture checks now match the
  device's LAN.
- SSO login with the device flow (`CONFIG_NBL_SSO`, on by default), as `netbird login
  --use-device-auth`: a device without a setup key, or whose SSO login has expired, gets the
  identity provider from management, shows a URL and a code (log, `nbl_status_t.sso_url` and
  `sso_code`, state `NBL_SSO_WAIT`, the example's `/status`) and logs in with the token once a
  person confirms the code. A new code replaces an expired one.
- Lazy connections of our own (`CONFIG_NBL_LAZY`, as the account says by default): lazy peers
  start idle and connect on the first packet from either side; after
  `CONFIG_NBL_LAZY_INACTIVITY_MIN` (15) minutes without data the device closes the connection
  and sends `GO_IDLE`. Routing peers of one route wake and stay up together; peers older than
  0.45.0 and peers management marks permanent stay connected. `nbl_status_t.peers_idle`;
  `/status` shows it.
- Serving domain routes (`CONFIG_NBL_ROUTING`): the device answers other peers' DNS queries for
  the route's domains on its NetBird address (the forwarder port the server sends) and forwards
  their traffic only to the addresses it handed out (`CONFIG_NBL_MAX_FWD_DOMAIN_IPS`, 64), with
  the route's firewall rules for domain routes. `nbl_status_t.domain_routes_served` and
  `domain_route_fwd_ips`; `/status` shows them.
- Domain routes of other peers (`CONFIG_NBL_DOMAIN_ROUTES`, on by default): names in a route's
  domains (`example.com`, `*.example.com`) are asked from the routing peer's DNS forwarder
  through the tunnel, and the addresses of the answer are sent through that peer, as on the
  official client (`keep_route`, routing peer choice and failover as for network routes). The
  NetBird server names are never resolved through a route. `nbl_status_t.domain_routes` and
  `domain_route_ips`; `/status` shows them.
- Routes of other peers (`CONFIG_NBL_CLIENT_ROUTES`, on by default): the device's own traffic for
  an IPv4 network that another peer routes goes through the tunnel to that peer. One routing peer
  per network, chosen as the official client does (connected, metric, direct path; 30 s delay for
  a switch that only gains a direct path). Server connections are bound to the uplink, so a route
  covering a server cannot cut the device off. Not used: exit nodes of other peers. `nbl_status_t.client_routes`; `/status` shows it.
- NetBird names (`CONFIG_NBL_DNS`, on by default): the A records of the network map's DNS zones
  (peer names and dashboard zones) for `nbl_dns_lookup()` and, with
  `CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_CUSTOM` (set in the example), `getaddrinfo()`. Short names
  resolve in the zones' search domains; other names go to the normal DNS. `nbl_status_t.dns_names`;
  example page `/resolve?name=`.
- Nameserver groups (`CONFIG_NBL_DNS_NAMESERVERS`, on by default): names in a group's match
  domains are asked from the group's servers over UDP; with search domains enabled, single
  labels are tried in them. A primary group is used for all other names only with
  `CONFIG_NBL_DNS_PRIMARY` (off by default).
- Direct peer-to-peer connections (`CONFIG_NBL_DIRECT`, on by default): ICE compatible with the
  official client, with host and STUN server-reflexive candidates on one UDP port
  (`CONFIG_NBL_WG_PORT`, 51820) shared with WireGuard. Falls back to the relay when the direct
  path goes quiet and retries later. `nbl_status_t.peers_direct` counts direct peers. Matches pion on the
  wire: `ufrag`/`cid` candidate extensions and the CANDIDATE-PAIR-ID STUN attribute.
- Several relay servers (`CONFIG_NBL_RELAY_CONNS`, default 2): the home relay is the first of
  management's relay URLs to accept a connection; a peer whose public key is greater keeps its
  own relay, and the device connects to it (a foreign relay, closed when unused), as the official
  client does. `nbl_status_t.relays` counts connected relay servers.
- Routing peer and exit node (`CONFIG_NBL_ROUTING`): serves IPv4 network routes assigned to the
  device, filtered by the route access policies, with lwIP NAPT for masquerading routes.
- Passive lazy connections: `GO_IDLE` from a peer drops the session and stops offers; an offer
  from the peer or traffic for it reconnects.
- `CONFIG_NBL_OFFLINE_REBOOT` (off by default): restart the chip after
  `CONFIG_NBL_OFFLINE_REBOOT_MIN` (default 15) minutes without a network map and home relay, for
  unattended devices; the period doubles after each such reboot (up to 8 times) until the device
  is connected again.
- ESP32-S3 example defaults: PSRAM, Wi-Fi/lwIP buffers in PSRAM, 64 peers, 128 firewall
  entries, and a 6 KB lwIP TCP/IP task stack for forwarding (4 KB left 0.7 KB as an exit node).

### Changed

- `CONFIG_NBL_MAX_PEERS` goes up to 250 (was 64). The peer table is allocated at start, in
  PSRAM when there is some: the ESP32-S3 example with 64 peers keeps about 29 KB more internal
  RAM free.

- Reported version `0.85.0+netbird-lite.0.4.0` (was 0.44.0): port-range rules are delivered,
  and the account's DNS forwarder port is no longer held back.
- `CONFIG_NBL_MAX_PEERS` allows up to 64 peers (was 8).
- Unanswered offers back off from 15 s to 120 s.
- Example: Wi-Fi is retried forever (`CONFIG_EXAMPLE_WIFI_CONN_MAX_RETRY`); `example_connect()`
  gave up after 6 retries, leaving the device offline after a short Wi-Fi outage.
- A lost direct path is retried after 1, 2 and 4 s (was 30 s, backing off to 600 s), like the
  official client's guard; a phone's mobile NAT mapping changes often.
- Relay send queue: WireGuard handshake messages go first and may use the last slots, so a
  queue full of forwarded traffic (exit node) does not hold back other peers' handshakes.

### Fixed

- HTTPS requests (SSO, debug bundle uploads) waited for the server to close the connection, up to
  30 s, even when the answer was complete; they stop at its end now. An answer cut off by the
  buffer is no longer taken as whole when it has no Content-Length.
- A new network address was not sent to management when the metadata could not be built (no
  memory) at that moment; and a refused SyncMeta was repeated every 30 s, now it backs off to
  10 min.
- Debug bundles: anonymization left the domains of served domain routes, all but one domain of
  a route with several, the DNS search and match domains, other peers' names, IPv6 addresses and
  the Wi-Fi network name readable; they are replaced now as the official client does (IPv6 with
  its pools). The anonymized log was cut off at the end when placeholders were longer than the
  text they replaced; the buffer now grows until it fits.
- Example: `/events` could send bytes past its 4 KB buffer when the events held many characters
  that need escaping; events that do not fit are left out now and the JSON stays whole.
- SSO: a token answer over 8 KB (tokens with many group claims) never completed the login; the
  buffer is 16 KB now (PSRAM if there is some) and a larger answer is reported. The provider's
  polling interval is kept above 60 s (RFC 8628), a 429 or a proxy's error page no longer
  cancels the code, and the provider's raw answer and the token are wiped from RAM after use.
- HTTPS requests (SSO, debug bundle upload) send the port in `Host` when it is not 443 (S3
  presigned URLs sign it) and refuse URLs with spaces or control characters.
- A routing peer that got its table slot after the network map (by an offer, or once a slot
  was free) was not used for its routes until the next map, and could lose the slot again;
  one still waiting now retries every 30 s. Exit nodes and routes the device does not use no
  longer give their peers slot priority. The peer counts follow every slot change.
- A peer that went away counted as connected (`peers_up`) for up to 9 minutes: the previous
  WireGuard keypair kept it "up" until the session reset. A peer is now up while its current
  keypair is usable (a handshake within 180 s, renewed every 2 minutes in a live session), and
  an offer to reconnect follows when it is not. The official client gives up after 3.5 minutes.
- Example: the HTTP server task overflowed its 4 KB stack in `/status` (about 4.2 KB used);
  now 6 KB, and `/status` shows `stack_httpd`.

## [0.3.0] - 2026-10-14

### Changed

- License: Apache-2.0 with a NOTICE file (was MIT). Releases up to 0.2.0 stay MIT; the change
  applies to 0.3.0 and later. See LICENSE and NOTICE.
- Reported version `0.44.0+netbird-lite.0.3.0`.
- `tools/e2e_test.sh` sends the echo request as `text/plain` so that servers which parse form
  bodies (Arduino's WebServer) return it unchanged.
- The README states memory use precisely (heap vs. static RAM) and flash per chip.

## [0.2.0] - 2026-10-14

First public release. Developed by Insight-IT GmbH.

### Features

- NetBird peer on ESP32 as an ESP-IDF component: registration with a setup key and a persistent
  WireGuard identity in NVS, management `Login`/`Sync`, signal offer/answer, relay transport over
  WebSocket/TLS, WireGuard via a patched wireguard-lwip, lwIP interface with the NetBird address.
- Own minimal HTTP/2 client with HPACK and Huffman decoding; nghttp2 stays selectable as a
  reference backend (`CONFIG_NBL_H2_NGHTTP2`, opt-in dependency).
- Stateful inbound firewall from the NetBird access policies: connection tracking for TCP, UDP
  and ICMP echo, `DROP` rules before `ACCEPT` rules, destination check, fragment handling,
  fail-closed rule parsing.
- Self-healing: reconnects with backoff and jitter after management, signal or relay outages,
  re-registers when the peer was deleted on the server, applies policy changes live.
- Reports `0.44.0+netbird-lite.0.2.0` so that NetBird servers and peers switch on exactly the
  features this client implements (see `docs/PROTOCOL-NOTES.md`).
- Example application with `/`, `/status`, `/echo`, `/blob`, `/fetch` and a filtered test port.
- Host test suite: unit tests under ASan/UBSan and five libFuzzer targets for every parser that
  sees network data; QEMU and hardware end-to-end and soak tests; CI on GitHub Actions.

### Performance (ESP32-C6 over a NetBird relay, measured)

- Ping 168 -> 46-50 ms, 200 KB download 55 -> 143-146 kB/s, free heap while connected
  172 -> 229 KB compared with the first internal version on ESP-IDF defaults.

### Security fixes found by review and fuzzing before the release

- No traffic for NetBird addresses leaves unencrypted through the default route while no
  WireGuard session exists (the interface link stays up).
- A hostile relay can no longer overflow the relay task stack with control frames, and a
  hostile signal server can no longer hang the control task with oversized length fields.
- One oversized field in a network map no longer makes the device discard the whole map.
- The device key is never replaced silently after an NVS read error; optional entropy source for
  key generation on boards without Wi-Fi/Bluetooth (`CONFIG_NBL_KEYGEN_ENTROPY_SOURCE`).

[0.2.0]: https://github.com/teapotlaboratories/netbird-esp32/tree/v0.2.0

[0.3.0]: https://github.com/teapotlaboratories/netbird-esp32/tree/v0.3.0

[0.4.0]: https://github.com/teapotlaboratories/netbird-esp32/tree/v0.4.0

[0.5.0]: https://github.com/teapotlaboratories/netbird-esp32/tree/v0.5.0

[0.5.1]: https://github.com/teapotlaboratories/netbird-esp32/tree/v0.5.1

[0.5.2]: https://github.com/teapotlaboratories/netbird-esp32/tree/v0.5.2
[0.5.3]: https://github.com/teapotlaboratories/netbird-esp32/tree/v0.5.3
[0.5.4]: https://github.com/teapotlaboratories/netbird-esp32/tree/v0.5.4
