# netbird_lite

A NetBird client for ESP32 microcontrollers, packaged as an ESP-IDF component. The device joins a
[NetBird](https://netbird.io) network as a regular peer: other peers reach it under its NetBird IP,
NetBird access policies decide who may talk to it, and it needs no port forwarding, no public IP
and no VPN gateway in front of it.

> netbird-lite is an independent project. It is not affiliated with or endorsed by NetBird GmbH.

Documentation, measurements, test setup and protocol notes:
https://github.com/teapotlaboratories/netbird-esp32

## Usage

```c
#include "netbird_lite.h"

ESP_ERROR_CHECK(nvs_flash_init());          /* the WireGuard key is stored in NVS */
/* bring up Wi-Fi or Ethernet and wait for an IP address */
nbl_config_t cfg = {
    .management_url = "https://netbird.example.com",
    .setup_key      = "XXXXXXXX-...",          /* only needed for the first registration */
    .hostname       = "esp32-demo",            /* NULL: "esp32-<MAC>" */
};
ESP_ERROR_CHECK(nbl_start(&cfg));            /* starts the tasks and returns immediately */
```

Once connected, the device has a normal lwIP interface with its NetBird address, so sockets,
`esp_http_server` and MQTT work over it unchanged. `nbl_get_status()` reports the state, the
NetBird address, the peer count and relay/firewall counters; `nbl_set_event_cb()` and
`nbl_get_events()` report connection, route, nameserver and job events as they happen. Options are under
`idf.py menuconfig` -> *netbird-lite*. A complete example app is in the repository
(`examples/basic`).

## Footprint

With ESP-IDF 5.4.1, `-Os` and the example's settings (direct connections, routing, DNS, SSO,
firmware updates and hawkBit included): about 104 KB of flash on ESP32, 123 KB on ESP32-C6, plus
18 KB of static RAM. Most features can be left out in Kconfig. Release 0.2.0 measured 46-50 ms
ping and 143-146 kB/s for a 200 KB download through the relay on an ESP32-C6 over Wi-Fi.

## Limits

- Direct peer-to-peer connections over UDP (ICE with STUN, no TURN); otherwise the NetBird relay.
  TLS relays only; several relay servers (`CONFIG_NBL_RELAY_CONNS`).
- IPv4 only. No SSH, no exit nodes of other peers; their IPv4 network routes and domain routes
  are used (`CONFIG_NBL_CLIENT_ROUTES`, `CONFIG_NBL_DOMAIN_ROUTES`), and the device can serve
  network and domain routes itself (`CONFIG_NBL_ROUTING`). DNS: NetBird
  names resolve on the device (`CONFIG_NBL_DNS`, `nbl_dns_lookup()`, lwIP resolve hook), and
  nameserver groups for their match domains (`CONFIG_NBL_DNS_NAMESERVERS`). Lazy connections as on the official client (`CONFIG_NBL_LAZY`). Login with a setup key or
  SSO with the device flow (`CONFIG_NBL_SSO`): the device shows a URL and a code to confirm.
- Peer metadata as the official client sends it: network addresses and MACs, chip, settings
  (`CONFIG_NBL_META_DETAILS`), updated with `SyncMeta` when the addresses change. Posture checks
  that management evaluates from it work (network range, NetBird version, location); process and
  certificate checks do not.
- Remote jobs: debug bundles from the dashboard with `CONFIG_NBL_REMOTE_JOBS` (status, network map,
  settings, last log lines; anonymized on request), refused without it.
- Firmware updates (`CONFIG_NBL_OTA`): an image uploaded over NetBird or pulled from a URL, or
  assigned in an Eclipse hawkBit server (`CONFIG_NBL_HAWKBIT`); signed images, trial and
  rollback.
- Inbound filtering only (port ranges included).
- At most `CONFIG_NBL_MAX_PEERS` connections at a time (default 4, up to 250); further peers of
  the network map (`CONFIG_NBL_MAP_PEERS`) wait and get a slot when they offer a connection or the
  device sends to them.

Tested against self-hosted NetBird v0.80.0 to v0.85.0 on ESP32-C6 and ESP32-S3 hardware and on
ESP32 under QEMU.

## License

Apache-2.0, see `LICENSE`. If you distribute netbird-lite or a modified version of it, keep the
`NOTICE` file with it (section 4 of the license). Releases up to 0.2.0 were published under the
MIT license. Vendored third-party code and its licences are listed in `THIRD_PARTY_NOTICES.md`.

netbird-lite was originally developed by Insight-IT GmbH, Berlin, up to release 0.3.0; this
version is changed and extended by Teapot Laboratories (see `CHANGELOG.md`).

Copyright © 2026 Insight-IT GmbH, Berlin — https://www.insight-it.de (netbird-lite up to 0.3.0)
Copyright © 2026 Teapot Laboratories (changes since 0.3.0)
