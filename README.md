# netbird-lite

**A NetBird client for ESP32 microcontrollers.**

[![CI](https://github.com/insight-it-gmbh/netbird-esp32/actions/workflows/ci.yml/badge.svg)](https://github.com/insight-it-gmbh/netbird-esp32/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![ESP-IDF 5.x](https://img.shields.io/badge/ESP--IDF-5.x-E7352C.svg)](https://github.com/espressif/esp-idf)
[![Component Registry](https://components.espressif.com/components/insight-it-gmbh/netbird_lite/badge.svg)](https://components.espressif.com/components/insight-it-gmbh/netbird_lite)
[![Made by Insight-IT GmbH](https://img.shields.io/badge/Made%20by-Insight--IT%20GmbH-9DCD5A.svg)](https://www.insight-it.de)

netbird-lite puts an ESP32 into a [NetBird](https://netbird.io) network as a regular peer. Other
peers reach it under its NetBird IP, NetBird access policies decide who may talk to it, and it
needs no port forwarding, no public IP and no VPN gateway in front of it. It is an ESP-IDF
component written in C: 54 KB of flash on ESP32 and 63 KB on ESP32-C6, and while connected
about 65 KB of heap (both task stacks and two TLS connections included) plus 21 KB of static RAM.

> netbird-lite is an independent project. It is not affiliated with or endorsed by NetBird GmbH.

## Why this exists

The official NetBird client is written in Go. On Linux (x86-64, v0.80.0) its binary is 41 MB and
the running daemon uses about 50 MB of RAM; an ESP32 has about 0.5 MB. Running NetBird on an
ESP32 has been a long-standing community request
([netbirdio/netbird#7976](https://github.com/netbirdio/netbird/discussions/7976)). netbird-lite
implements the part of the protocol a small device needs, and nothing else.

We built it because we wanted small devices in our own NetBird network, and released it under
the Apache-2.0 license in case it is useful to you too.

## What it does

| Part | Implementation | Purpose |
|---|---|---|
| Management | gRPC over HTTP/2 over TLS, payloads sealed with NaCl box | `GetServerKey`, `Login` with a setup key or an SSO token, `Sync` stream (network map, peers, firewall rules, relay tokens), `SyncMeta`, `Job` stream |
| Signal | gRPC, NaCl box | offer/answer with remote peers (`ConnectStream` to receive, unary `Send` to send) |
| HTTP/2 | own minimal client (`nbl_h2p`, HPACK + Huffman, ~15 KB); nghttp2 selectable | RFC 9113 / RFC 7541 subset needed for gRPC |
| Relay | WebSocket (RFC 6455) over TLS, NetBird relay protocol | carries the WireGuard packets; authenticated with the HMAC token from management |
| WireGuard | [wireguard-lwip](https://github.com/smartalock/wireguard-lwip), small patch | lwIP network interface with the NetBird IP; transport is the relay instead of UDP |
| Firewall | inbound filter at the interface (`nbl_acl`) | enforces the access policies from the network map (peer IP, protocol, port) |
| Protobuf | nanopb with only the fields used | field numbers identical to upstream |
| DNS | A records of the network map's zones, lwIP resolve hook (`CONFIG_NBL_DNS`) | `getaddrinfo("cinnabar")` on the device finds NetBird peers and dashboard records |
| Routes | other peers' IPv4 network routes, lwIP route hook (`CONFIG_NBL_CLIENT_ROUTES`) | the device reaches a LAN behind another routing peer |
| Domain routes | the routing peer's DNS forwarder, lwIP resolve and route hooks (`CONFIG_NBL_DOMAIN_ROUTES`) | `api.example.com` from the device goes through the routing peer of a route for `*.example.com` |
| SSO login | OAuth 2.0 device authorization grant (RFC 8628) over HTTPS/1.1 (`CONFIG_NBL_SSO`) | a device without a setup key shows a URL and a code; a person confirms it with the identity provider |
| Peer metadata | `PeerSystemMeta` with every login and sync, `SyncMeta` when the addresses change (`CONFIG_NBL_META_DETAILS`) | the dashboard shows the device's addresses, chip and settings; network range posture checks match its LAN |
| Remote jobs | `Job` stream, a zip archive uploaded over HTTPS (`CONFIG_NBL_REMOTE_JOBS`) | "Create Debug Bundle" in the dashboard collects the device's status, network map, settings and last log lines, anonymized on request |
| Firmware updates | an image uploaded to the device over NetBird or pulled from a URL, signed app images, rollback unless the new firmware connects (`CONFIG_NBL_OTA`) | an unattended device is updated remotely and cannot be lost to a bad image |
| Events | the official client's system events (severity, category, message, metadata) plus connection changes; a callback and the last 10 | the application lights an LED when the device lost NetBird, a routing peer or a nameserver group |

Once connected, the device has a normal lwIP interface with its NetBird address. Sockets,
`esp_http_server`, MQTT clients and everything else work over it unchanged.

Behaviour that is tested end to end (see [Testing](#testing)): registration with a setup key and
a persistent identity, ICMP, TCP and HTTP from other peers, 200 KB transfers with checksum,
ports outside the policy stay closed, policy changes apply live, the device re-registers by itself
when its peer is deleted on the server, and it recovers on its own when the management, signal or
relay connection drops.

## What it deliberately does not do

- **Direct connections over UDP only, IPv4, no TURN.** With `CONFIG_NBL_DIRECT` (default on) the
  device negotiates direct peer-to-peer paths with ICE, like the official client: host and
  server-reflexive (STUN) candidates on one UDP port, shared with WireGuard. Peers it cannot reach
  directly (symmetric NAT on both sides, blocked UDP) stay on the NetBird relay, which only sees
  WireGuard ciphertext.
- Only TLS relays (`rels://`), no QUIC relay. Several relay servers work as with the official
  client: the home relay is the first of management's relay URLs to accept a connection, and of
  two peers on different relays the one with the lower public key connects to the other's
  (`CONFIG_NBL_RELAY_CONNS`, default 2: home plus one).
- IPv4 only. No SSH, Rosenpass. Posture checks only as far as management evaluates them from
  what the device reports, see [Peer metadata](#peer-metadata). DNS only for the device itself: NetBird names
  resolve on the device and match-domain nameserver groups are used (see
  [NetBird names](#netbird-names)), but the device answers no DNS queries from other peers
  (only the forwarder of the domain routes it serves). Lazy connections as on the official
  client, see [Lazy connections](#lazy-connections). The device uses
  other peers' IPv4 network routes and domain routes (see [Routes of other
  peers](#routes-of-other-peers)) but not their exit nodes; it can *serve* IPv4 network and
  domain routes itself, see
  [Routing peer and exit node](#routing-peer-and-exit-node).
- SSO only with the device flow (a code confirmed on another device), see
  [SSO login](#sso-login); no browser login on the device itself.
- Inbound filtering only; outbound traffic is not filtered.
- No traffic events (flow logs). The official client reports each connection to a flow receiver
  when management sends `FlowConfig`, which only NetBird Cloud does: self-hosted management
  (0.85) never sends it, see [PROTOCOL-NOTES](docs/PROTOCOL-NOTES.md#traffic-events-flow-logs).
  The device's [events](#events) and [debug bundles](#remote-jobs-debug-bundles) work on both.
- At most `CONFIG_NBL_MAX_PEERS` connections at a time (default 4, up to 250); further peers of
  the network map wait for a slot, see [More peers than slots](#more-peers-than-slots).

## Measured performance

ESP32-C6 (Wi-Fi, no PSRAM) and ESP32 under QEMU, ESP-IDF 5.4.1, `-Os`, against a self-hosted
NetBird v0.80.0. Ping and transfers from another peer through the relay; the plain network round
trip from that peer to the relay server is 17 ms.

| | ESP32-C6, Wi-Fi | ESP32 in QEMU, Ethernet |
|---|---|---|
| Ping through the relay (3 x 20 pings) | 46-50 ms | 38 ms |
| 200 KB HTTP download from the device, SHA-256 checked | 143-146 kB/s | 144-192 kB/s |
| Free heap while connected / lowest during transfers | 229 KB / 164 KB | 172 KB / 109 KB |
| Firmware image of the example app | 943 KB | 545 KB |

The first internal version, on plain ESP-IDF defaults, measured 168 ms and 55 kB/s on the same
ESP32-C6 with 172 KB of free heap. What changed is listed under [Tuning](#tuning).

Most of the latency is the relay path (twice the round trip to the relay server). A direct path
avoids it: an ESP32-S3 on Wi-Fi with the relay ~100 ms away answers a peer on the same LAN in
2.5-4.6 ms direct (`CONFIG_NBL_DIRECT`) instead of ~230 ms through the relay. When the direct path
goes quiet for 15 s the device falls back to the relay and tries ICE again later (30 s, doubling
to 10 min). Wi-Fi power
save adds up to ~100 ms on the device side; the example turns it off with
`CONFIG_EXAMPLE_WIFI_PS_NONE`. Throughput is limited by the TCP window over the relay round trip,
see [Tuning](#tuning).

## Quick start

Requirements: ESP-IDF 5.x (developed with 5.4.1), a NetBird management server (tested:
self-hosted v0.80.0), a setup key (or a user who confirms an [SSO login](#sso-login)), and a
policy that lets your other peers reach the device.

```bash
git clone https://github.com/insight-it-gmbh/netbird-esp32.git
cd netbird-esp32/examples/basic
cat > sdkconfig.defaults.local <<'EOF'
CONFIG_EXAMPLE_NB_MGMT_URL="https://netbird.example.com"
CONFIG_EXAMPLE_NB_SETUP_KEY="XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX"
CONFIG_EXAMPLE_NB_HOSTNAME="esp32-demo"
CONFIG_EXAMPLE_CONNECT_WIFI=y
CONFIG_EXAMPLE_WIFI_SSID="your-ssid"
CONFIG_EXAMPLE_WIFI_PASSWORD="your-password"
EOF
cd ../..
tools/build.sh esp32c6          # or esp32s3, or qemu
idf.py -C examples/basic -B examples/basic/build-esp32c6 -p /dev/ttyUSB0 flash monitor
```

`sdkconfig.defaults.local` is git-ignored. After a few seconds the peer shows up in the NetBird
dashboard; then, from another peer:

```console
$ curl http://<device-netbird-ip>/
hello from ESP32 over NetBird (100.92.10.20/16), free heap: 231824 bytes
$ curl http://<device-netbird-ip>/status
```

## Using the component

The component is published in the
[ESP Component Registry](https://components.espressif.com/components/insight-it-gmbh/netbird_lite):

```bash
idf.py add-dependency "insight-it-gmbh/netbird_lite^0.3.0"
```

Or add it as a git dependency (`main/idf_component.yml`):

```yaml
dependencies:
  netbird_lite:
    git: https://github.com/insight-it-gmbh/netbird-esp32.git
    path: components/netbird_lite
```

or copy `components/netbird_lite` into your project's `components/` directory. Then:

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

nbl_status_t st;
nbl_get_status(&st);                         /* state, ip, peers_up, relay_up, counters ... */
```

Kconfig (`idf.py menuconfig` -> *netbird-lite*):

| Option | Default | Meaning |
|---|---|---|
| `NBL_H2_LITE` / `NBL_H2_NGHTTP2` | lite | HTTP/2 implementation. nghttp2 needs `idf.py add-dependency "espressif/nghttp^1.65.0"` and costs about 70 KB more flash |
| `NBL_MAX_PEERS` | 4 | peer table slots (1-250), about 1.2 KB of RAM each, allocated at start (in PSRAM if there is some); above 8 only with PSRAM (ESP32-S3 example: 64) |
| `NBL_MAP_PEERS` | 64 | peers remembered from the network map (at least `NBL_MAX_PEERS`), 52 bytes each; the rest [wait for a slot](#more-peers-than-slots) |
| `NBL_SSO` | y | [SSO login](#sso-login) with the device flow when there is no setup key or the SSO session expired; about 7 KB of flash |
| `NBL_SSO_WARN_H` | 24 | hours before the SSO login expires that the device warns (0: no early warning) |
| `NBL_SSO_RENEW_MIN` | 60 | minutes before the SSO login expires that the device renews it with a new code while connected (0: only on `nbl_sso_renew()`) |
| `NBL_META_DETAILS` | y | report network addresses, MACs, chip and factory MAC to management, see [Peer metadata](#peer-metadata); about 1.5 KB of flash |
| `NBL_REMOTE_JOBS` | n | run [remote jobs](#remote-jobs-debug-bundles) (debug bundles); off: refuse them. About 15 KB of flash |
| `NBL_JOB_LOG_KB` | 16 | log kept for debug bundles (2-512 KB, PSRAM if there is some) |
| `NBL_JOB_UPLOAD_URL` | "" | your own upload service for debug bundles, overrides the request's |
| `NBL_OTA` | n | [firmware updates](#firmware-updates) with rollback; needs two OTA partitions. About 40 KB of flash (ESP-IDF's HTTP client and OTA) |
| `NBL_OTA_CONFIRM_MIN` | 10 | minutes a new firmware has to connect before it is rolled back |
| `NBL_OTA_URL`, `NBL_OTA_CHECK_MIN` | "", 360 | image the client checks by itself 5 minutes after start and then every so many minutes |
| `NBL_HAWKBIT` | n | [updates from a hawkBit server](#updates-from-hawkbit); needs `NBL_OTA` |
| `NBL_HAWKBIT_URL`, `NBL_HAWKBIT_TENANT` | "", "DEFAULT" | the server; empty: the client stays off |
| `NBL_HAWKBIT_TOKEN` | "" | target token copied to NVS at the first start (per device, not in shared images) |
| `NBL_HAWKBIT_POLL_S` | 300 | seconds between polls when the server sends no interval |
| `NBL_DIRECT` | y | direct peer-to-peer connections (ICE over UDP); off: relay only |
| `NBL_WG_PORT` | 51820 | UDP port for direct connections (WireGuard and STUN share it) |
| `NBL_RELAY_CONNS` | 2 | relay server connections: home plus relays of peers (1-8); each extra one is opened only while needed, ~27 KB buffers + TLS + task (ESP32-S3 example: 4) |
| `NBL_MAX_RULES` | 32 | inbound firewall rules |
| `NBL_ACL_ENFORCE` | y | enforce the NetBird access policies on inbound traffic |
| `NBL_CT_ENTRIES` | 16 | connection tracking entries (16 bytes each) |
| `NBL_MTU` | 1280 | WireGuard MTU, unless management sends one |
| `NBL_SNTP`, `NBL_SNTP_SERVER` | y, pool.ntp.org | set the clock if nobody else does (TLS and WireGuard need it) |
| `NBL_KEYGEN_ENTROPY_SOURCE` | n | entropy source for the first key generation on Ethernet-only boards, see [Security](#security) |
| `NBL_CTRL_STACK`, `NBL_RELAY_STACK` | 10240, 6144 | task stacks; measured peaks about 6.3 KB and 4 KB |

`nbl_get_status()` returns the state, the NetBird address, the WireGuard public key, the peer
count and relay/firewall counters; `nbl_forget()` erases the stored identity. For changes as they
happen see [Events](#events).

## Routing peer and exit node

With `CONFIG_NBL_ROUTING=y` (off by default) the device can be the routing peer of a NetBird
network route, a domain route or an exit node: other peers reach the device's LAN, some
domains, or the internet, through it.

1. Build with `CONFIG_NBL_ROUTING=y`. This selects `CONFIG_LWIP_IP_FORWARD` and
   `CONFIG_LWIP_IPV4_NAPT`.
2. In the NetBird dashboard, create a network route (for example `192.168.1.0/24`), a domain
   route (for example `*.example.com`) or an exit node (`0.0.0.0/0`) with the ESP32 as its
   routing peer. Leave *Masquerade* on unless the routed network has a route back to the
   NetBird network through the device.
3. Allow the traffic with an access control group policy on the route. A route without access
   control groups gets the server's default "allow all".

How it works: management sends the routing peer its routes (`NetworkMap.Routes`, where `Peer` is
its own key) and the matching `routesFirewallRules`. A decrypted packet for an address other than
the device's own is passed to lwIP for forwarding only if all of these hold:

- its destination lies in one of the routes the device serves;
- its destination is not in the NetBird network itself, nor a special address;
- a route firewall rule matches (source, destination, protocol and port, DROP before ACCEPT).

With masquerade, lwIP NAPT (enabled on the NetBird interface) rewrites the source to the device's
own address on the outgoing interface. Replies are translated back and sent into the tunnel.

Domain routes work as on the official routing peer. The device runs a DNS forwarder on its
NetBird address (UDP, the port the management server sends: 22054, or 5353 on older accounts),
which other peers ask for the route's domains. It resolves the name with the device's own DNS
servers and answers with the A records (TTL 60). Only these addresses join the route: traffic
to an address the forwarder has not handed out is not forwarded, even inside the domains.
`*.example.com` covers example.com itself as well. Names outside the domains get REFUSED, AAAA
and other types an empty answer. The forwarder's port is open to every peer.

Limits:

- IPv4 only. IPv6 routes and IPv6 rules are skipped and logged.
- At most 8 network routes, 4 domain routes and `CONFIG_NBL_MAX_ROUTE_RULES` (default 16)
  route ACL entries; a route DROP rule that does not fit disables forwarding.
- Domain routes: at most `CONFIG_NBL_MAX_FWD_DOMAIN_IPS` (64) addresses, the least recently
  resolved one makes room. The forwarder answers over UDP only (the official clients ask over
  UDP; the device's answers stay under 512 bytes), one query at a time, and needs the account
  setting that lets routing peers resolve the domains (on by default). The addresses are
  forgotten on a restart, until the peers ask again: the official client keeps its addresses,
  so its traffic to them stops until the application resolves the name again.
- Clients without a direct connection (`CONFIG_NBL_DIRECT`) go through the relay, whose single
  TLS connection all relayed peers share: throughput is that of the relay (~1.2 Mbit/s and
  ~50 ms on an ESP32-C6). This is fine for reaching a few LAN devices or light traffic, but
  not for general browsing.
- An exit node marked for auto-apply in the dashboard is used by every peer in its distribution
  group, for all their internet traffic. Turn auto-apply off or narrow the group.
- lwIP forwarding is global: the device may also forward between its other interfaces.
- The NAPT table holds `IP_NAPT_MAX` (512) entries, allocated (about 16 KB: 512 x 32 bytes) when the first
  masqueraded route arrives.
- `nbl_status_t` reports `routes`, `route_rules`, `fwd_pass` (forwarded packets),
  `domain_routes_served` and `domain_route_fwd_ips`. The example's `/status` page shows them.

## Routes of other peers

With `CONFIG_NBL_CLIENT_ROUTES` (default on) the device uses the network routes that other
peers serve, as the official client does: when a route's distribution group includes the device,
the device's own traffic to that network (sockets, `esp_http_client`, MQTT) goes through the
tunnel to the routing peer.

- With several routing peers for one network (the same network identifier) the device picks one
  in the official client's order: a connected peer before one that is not, then the lower metric,
  then a direct path before the relay. A tie keeps the current peer; a peer that wins only by
  being direct takes over after 30 s. A routing peer counts as connected while packets from it
  arrive; one that has been quiet for 15 s gets a ping through the tunnel, which its WireGuard
  answers even if its firewall drops the ping. So the device moves to another one about 40 s
  after the routing peer goes away.
- The LAN the device is directly connected to keeps going to the LAN, even inside a wider route.
- The connections to the management, signal and relay servers are bound to the uplink
  interface, and WireGuard and STUN traffic never follows these routes: a route that covers a
  server's address does not cut the device off.
- Replies from the routed network are accepted only from the chosen routing peer. Connections
  started from the routed network to the device are dropped unless a policy allows their source,
  as on the official client.
- Traffic the device forwards for others (`CONFIG_NBL_ROUTING`) does not follow these routes.

Not used, and logged: exit nodes (0.0.0.0/0) of other peers, IPv6 routes,
networks as wide as /7 or wider, special networks (loopback, link-local, multicast), networks
that overlap the NetBird network, and networks the device serves itself. At most
`CONFIG_NBL_MAX_CLIENT_ROUTES` (16) networks and 16 route entries per network map. The device
logs each network with its routing peer (`Route 10.1.2.0/24 via peer AbCdEfGh (metric 9999,
relayed)`), and `nbl_status_t.client_routes` counts them. ESP-IDF's IPv4 route hook is not a
weak symbol, so the component links with `--wrap=ip4_route_src_hook`; turn the option off if
your project wraps it too.

### Domain routes

With `CONFIG_NBL_DOMAIN_ROUTES` (default on, needs `CONFIG_NBL_DNS` and the lwIP resolve hook)
the device also uses other peers' domain routes, as the official client does:

- A name that matches a route's domains is asked from the routing peer's DNS forwarder, through
  the tunnel, when the application resolves it (`getaddrinfo()`, `gethostbyname()`; not the raw
  `dns_gethostbyname()` API, which SNTP uses). `*.example.com` covers the subdomains of
  example.com, not example.com itself; an exact domain wins over a wildcard.
- The addresses of the answer are then sent through that routing peer, like /32 network routes.
  With `keep_route` they stay until the route is gone; without it each answer replaces the
  name's earlier addresses. At most `CONFIG_NBL_MAX_DOMAIN_ROUTE_IPS` (32) addresses: the least
  recently resolved one makes room.
- No other DNS server is asked for these names: if the routing peer does not answer within 8 s,
  or the name does not exist, the lookup fails, as on the official client.
- The routing peer is chosen as for network routes. After a switch the addresses go to the new
  peer, which forwards traffic only to addresses its own forwarder gave out for the route: an
  application's next lookup of the name (every `getaddrinfo()` asks again) makes them work
  there, as on the official client.
- The names of the NetBird servers (management, signal, relays, STUN) are never sent to a
  routing peer, even inside a route's domains.
- Only with the account setting that lets routing peers resolve the domains (on by default).
  Without it the official client resolves the domains itself every minute; netbird-lite does
  not, and logs the routes as not used.

The device logs each domain route with its routing peer (`Domain route *.example.com via peer
AbCdEfGh ...`); `nbl_status_t.domain_routes` and `domain_route_ips` count the routes and the
addresses in use.

## Lazy connections

With lazy connections (an experimental account setting, off by default) a peer is connected
only while there is traffic. netbird-lite follows the official client (`CONFIG_NBL_LAZY`: as
the account and management say, always, or never):

- A lazy peer starts idle: no offer, no session, no keepalives. The first packet for it (a
  socket, a route through it, a DNS query to its forwarder) or an offer from it connects it.
- After `CONFIG_NBL_LAZY_INACTIVITY_MIN` (15) minutes without data from the peer (keepalives do
  not count, checked once a minute) the device closes the connection and tells the peer
  (`GO_IDLE`). A peer that sends `GO_IDLE` itself is closed the same way.
- The routing peers of one route wake and stay up together: when one connects the others do
  too, and one is not closed while another is still active, so the route can fail over.
- Peers older than NetBird 0.45.0, and peers management marks as permanent, always stay
  connected. `nbl_status_t.peers_idle` counts the idle peers; `/status` shows it.

## More peers than slots

The peer table has `CONFIG_NBL_MAX_PEERS` slots, each with a WireGuard entry. When the network
map has more peers, netbird-lite remembers up to `CONFIG_NBL_MAP_PEERS` of them and hands out
the slots by need, so a small board can still reach any peer of a large network:

- Free slots go to routing peers of the routes in the map first, then to permanent peers, then
  to lazy ones, in the map's order. Routing peers may take the slot of a peer without a session;
  one that finds none keeps trying every 30 s, and its routes are used as soon as it has a slot.
  Exit nodes and routes the device does not use give no priority.
- A waiting peer gets a slot when it offers a connection (another peer wants to reach the
  device) or when the device sends to its address. The first packet is lost; the
  application's retry (a TCP SYN after a second) gets through.
- The slot comes from a peer without a session: an idle lazy peer first, then one that never
  answered, then one whose session went down, the longest inactive of them. Connected peers,
  routing peers of routes and peers that got their slot this way in the last two minutes keep
  theirs. If none can go, the peer keeps waiting (logged once a minute).
- `nbl_status_t.peers_waiting` counts the waiting peers; `/status` shows it. The log says when
  the map has more peers than slots, and how many are not remembered at all.

With lazy connections on, idle peers give their slots up at once, so a 4-slot board serves
whichever peers are in use. Without them every peer stays connected once it has a slot, and
waiting peers get one only as peers drop out.

## SSO login

A device can also register as a user's peer, without a setup key, as `netbird login
--use-device-auth` does (`CONFIG_NBL_SSO`, default on):

- With no setup key (`setup_key = NULL`) and no registration on the server, or when its SSO login
  has expired, the device asks management for the identity provider (`GetDeviceAuthorizationFlow`)
  and the provider for a code. It logs `SSO login: open https://.../device?user_code=ABCD-EFGH
  and confirm the code ABCD-EFGH` and shows both in `nbl_status_t` (`sso_url`, `sso_code`, state
  `NBL_SSO_WAIT`; the example's `/status` too).
- A person opens the URL on a phone or computer, logs in and confirms the code. The device polls
  the provider, sends the token to management and is registered as that user's peer. A new
  code replaces an expired one until someone confirms it.
- The device logs in with its key alone after that, also after a reboot, until the account's
  peer session expiration (24 h by default, Settings > Authentication) runs out. Management then
  ends the session and the device shows a new code: an unattended device needs a person again,
  so use setup keys for those, or turn the expiration off for the peer in the dashboard.
- Management 0.85.0 and newer tell the device when its login expires (`nbl_status_t.sso_expires`,
  logged as `SSO login expires 2026-12-11 09:46 UTC (in 23 h 59 min)`). The device warns
  `CONFIG_NBL_SSO_WARN_H` (24) hours before (log, `NBL_EVT_SSO_EXPIRING`) and renews the login
  `CONFIG_NBL_SSO_RENEW_MIN` (60) minutes before, as `netbird login --extend` does: it shows a new
  code while the tunnel still works (`sso_url`, `sso_code`, `sso_renewing`, `NBL_EVT_SSO_REQUIRED`),
  so a person of the peer's user can read it from afar and confirm it, and management moves the
  deadline without a reconnect (`ExtendAuthSession`, `NBL_EVT_SSO_RENEWED`). Both leads are at most
  half of the time the login had left when the device learned the deadline, so a 1 h login warns
  and renews at 30 min. `nbl_sso_renew()` (the example's `POST /sso/renew` over NetBird) starts a
  renewal at once. A code nobody confirms is replaced until the deadline; after it, the device
  logs in with a new code as before (or with the renewal's token, if it was confirmed too late).
- The provider's certificate is checked against the certificate bundle, like management's. The
  token is only kept in RAM until management has accepted it (it is sent again only if the
  connection failed), and wiped then; so is the provider's raw answer. The provider's polling
  interval is kept (RFC 8628), a busy provider (429) or a proxy's error page does not cancel
  the code, and an answer over 16 KB (a token with many group claims) is reported as such.

## Peer metadata

With every login and sync the device tells management what it is, as the official client does
(`PeerSystemMeta`). Management stores it, shows it in the dashboard and evaluates posture
checks with it:

| Field | Value |
|---|---|
| Name, OS, versions | hostname, `FreeRTOS`, the ESP-IDF version, `0.85.0+netbird-lite.<version>` |
| Network addresses | IPv4 address with prefix length and MAC of each interface that is up and has a MAC (station, SoftAP, Ethernet; not the NetBird one; at most 4), e.g. `10.66.0.191/24`, `10:20:ba:4d:f8:e0` |
| Product, manufacturer, serial | `ESP32-S3 rev 0.2`, `Espressif`, the factory MAC (`1020ba4df8e0`) |
| Settings flags | IPv6 off; client routes, serving routes, DNS and firewall off when the build leaves them out; lazy connections on with `CONFIG_NBL_LAZY_ON` |

The addresses, product, manufacturer and serial come with `CONFIG_NBL_META_DETAILS` (default
on); without it the device reports only the first and last rows. When the addresses change
during a session (a new DHCP lease, another access point, a SoftAP started), the device notices
within 30 seconds and sends them again (`SyncMeta`); management applies its posture checks to
them at once.

Posture checks, as management evaluates them for this device:

- **Peer network range**: matches the addresses above and the public address management sees.
  Before this, only the public address was known, so a range for the device's LAN never matched.
- **NetBird version**: compares `0.85.0` (the build suffix is ignored).
- **OS version**: has no rule for FreeRTOS and lets the device pass.
- **Location**: from the public address, on the server; nothing on the device.
- **Process** and **certificate** checks: not supported; a policy with one of them excludes the
  device.

## Remote jobs (debug bundles)

In the dashboard a peer has a "Remote Jobs" tab with "Create Debug Bundle" (also
`POST /api/peers/{id}/jobs`). Management sends the job over the `Job` stream, which the device keeps
open as the official client does, and shows the result: an upload key for the bundle, or why it
failed.

- Without `CONFIG_NBL_REMOTE_JOBS` (the default) every job is refused with "remote jobs are not
  enabled on this peer", as by an official client without `--allow-remote-jobs`; nothing leaves the
  device.
- With it, the device builds a zip archive with the official client's file names, the contents in
  its own terms: `README.txt`, `status.txt` (peers, connection types, relays, counters, as
  `netbird status -d`), `network_map.txt` (remembered peers, routes of other peers, domain
  routes), `config.txt` (management URL, name, public key, build settings; never the setup key or
  a private key), `system.txt` (chip, uptime, memory, network interfaces) and `client.log`, the
  last `CONFIG_NBL_JOB_LOG_KB` (16) KB of log lines from every task, kept from `nbl_start()` on.
- "Collect logs for N minutes" waits that long (at most 60) before the bundle is built.
- "Anonymize" follows the official client's rules: public IPv4 and IPv6 addresses (IPv6 ULA
  too), MAC addresses and the domains of the servers, relays, used and served domain routes, DNS
  zones, search and match domains are replaced at both levels, and so is the Wi-Fi network name
  the Wi-Fi driver logs; the strict level replaces internal addresses (RFC 1918, CGNAT,
  link-local), peer names under NetBird's domains, the device's name and every key it knows
  (also the 8-character form the log prints, including that of peers no longer in the map) too. The same value gets the same placeholder
  throughout the bundle. NetBird's own domains (`netbird.selfhosted`, `netbird.cloud`) stay, as
  in the official client. If a table runs full (96 domains, 96 IPv4 and 32 IPv6 addresses), the
  rest may stay readable and the device logs it.
- The bundle goes to the upload service the request names, or NetBird's own
  (`upload.debug.netbird.io`, meant for NetBird's support) if it names none, which is what the
  dashboard does. To keep bundles on your own server, run NetBird's `upload-server`
  (`netbirdio/upload` image, local directory or S3) behind TLS and set `CONFIG_NBL_JOB_UPLOAD_URL`
  to its `https://.../upload-url`; it overrides the request's URL. Only https URLs are used.
- The upload runs in a task of its own (about 30 KB of internal RAM for TLS while it lasts); the
  connections are served meanwhile. A bundle of the test device is 7 to 8 KB.

## Events

The official client publishes system events (shown by its UI and `netbird status`); netbird-lite
produces the same ones where it has the feature, plus the connection changes a device without a
screen needs to signal:

| Event | Severity | When | Metadata |
|---|---|---|---|
| `NBL_EVT_CONNECTED` | info | logged in, first network map of a session | `ip` |
| `NBL_EVT_DISCONNECTED` | warning | the session with management ended; the client reconnects by itself | `error` |
| `NBL_EVT_LOGIN_REJECTED` | error | state `NBL_FATAL` (setup key refused, peer blocked, a stored key that cannot be loaded) | `error` |
| `NBL_EVT_SSO_REQUIRED` | warning | [SSO login](#sso-login): a person has to confirm a code | `code`, `url` (whole) |
| `NBL_EVT_SIGNAL_UP` / `_DOWN` | info / warning | signal stream registered / lost | `server` |
| `NBL_EVT_RELAY_UP` / `_DOWN` | info / warning | home relay connected / lost | `relays` |
| `NBL_EVT_NETMAP_UPDATED` | info | "Network map updated", each map | `serial`, `peers`, `rules` |
| `NBL_EVT_ROUTE_PEER_CHANGED` | warning | "Routing peer changed" for a route or domain route | `network`, `previous_peer`, `peer` |
| `NBL_EVT_ROUTE_NO_PEER` | warning | "No routing peer available": the chosen routing peer not heard from for 70 s (40 s, then 30 s) and no other one, or gone from the map | `network`, `previous_peer` |
| `NBL_EVT_DNS_UNREACHABLE` / `_RECOVERED` | warning / info | "Nameserver group unreachable" / "recovered": none of a group's servers replied to queries for 30 s (two at least) / one replies again | `upstreams` |
| `NBL_EVT_REMOTE_JOB` / `_FAILED` | info / warning | a [remote job](#remote-jobs-debug-bundles) done / failed or refused | `job`, `upload_key` or `reason` |
| `NBL_EVT_OFFLINE_REBOOT` | critical | [offline reboot](#unattended-devices), right before the restart | `offline_min`, `reboot` |
| `NBL_EVT_OTA_STARTED` / `_INSTALLED` | info | a [firmware update](#firmware-updates) is received / installed, the restart follows | `source`, `version` |
| `NBL_EVT_OTA_FAILED` | warning | an update failed or was refused (signature, wrong project, download) | `source`, `reason` |
| `NBL_EVT_OTA_CONFIRMED` | info | the new firmware connected for a minute and is kept | `version` |
| `NBL_EVT_OTA_ROLLED_BACK` | error | posted by the older firmware after the bootloader or the timeout undid an update | `version`, `running` |

```c
static void on_event(const nbl_event_t *ev, void *arg)
{
    if (ev->severity >= NBL_EV_WARNING) {
        /* set an LED, notify a task: no blocking calls here */
    }
}

nbl_set_event_cb(on_event, NULL);   /* before or after nbl_start() */
nbl_event_t ev[NBL_EVENT_HISTORY];
int n = nbl_get_events(ev, NBL_EVENT_HISTORY);   /* the last 10, oldest first */
```

Each event has a sequence number, the uptime, the wall-clock time (0 before the clock is set),
the official client's message where it has the event, a message for a person and the metadata as
`key=value` text. The callback runs in the task that produced the event: the client's task,
a task that called `getaddrinfo()` (nameserver events) or the timer task (offline reboot), so
events from different tasks can reach the callback in another order than their sequence
numbers; `nbl_get_events()` is always in order. As
in the official client, an idle lazy routing peer counts as available (its loss is noticed only
once there is traffic for it), and nameserver health is learned from queries: a group nobody asks
is never reported. A route's peer change counts only once the route had a reachable peer, so
the choices at boot, made before any peer is connected, are not reported. The example logs every event and shows the history on
`/events`.

Not produced: the official client's events for features netbird-lite does not have (exit
nodes, network selection, MDM, updates, posture certificates, session deadline) and
traffic events (flow logs, NetBird Cloud only).

## NetBird names

With `CONFIG_NBL_DNS` (default on) the device keeps the A records of the network map's DNS
zones: the peer zone (`cinnabar.netbird.cloud`, or your own domain on a self-hosted server) and
zones created in the dashboard. `nbl_dns_lookup()` looks names up in them. With
`CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_CUSTOM=y` (set in the example), `getaddrinfo()`, and so
`esp_http_client`, MQTT and anything else that resolves names, asks netbird-lite first:

- a full name (`cinnabar.netbird.cloud`, with or without the final dot, any case) or, as on a
  host running the official client, a single label (`cinnabar`) in each zone's search domain;
- other names, and NetBird names that are not found, go to the normal DNS servers, so a NetBird
  zone cannot make the management or relay servers unreachable;
- the names follow the network map, and none are kept while DNS management is disabled for the
  device's group in the dashboard.

Nameserver groups (`CONFIG_NBL_DNS_NAMESERVERS`, default on): a name in a group's match domain
(`corp.example` and everything under it) is asked from that group's servers over UDP, as the
official client does, after the NetBird names. With "search domains" enabled for the group, a
single label is tried in its domains too. An answer without an address from the group's server
is final; when none of its servers answers (2 s each) the normal DNS servers are asked. A
primary group (no match domains) is used for all other names only with `CONFIG_NBL_DNS_PRIMARY`
(default off), so by default the device keeps the DNS servers it got from DHCP for the
management and relay servers and the rest of the internet. Up to 4 groups, 3 IPv4 servers and
4 domains each; the device logs the groups it uses and those it cannot.

Not supported: AAAA and CNAME records (skipped), DNS over TCP or IPv6 servers, answering DNS
queries from other peers. Space: `CONFIG_NBL_DNS_TABLE_SIZE`
(4096 bytes, about 35 bytes per name); names that do not fit are logged. The example's
`/resolve?name=N` page shows what `getaddrinfo()` and `nbl_dns_lookup()` return, and `/status`
shows `dns_names`.

## Firmware updates

With `CONFIG_NBL_OTA` (on in the example) a new firmware reaches the device in three ways:

- **Upload over NetBird:** the application passes an image to `nbl_ota_begin()`,
  `nbl_ota_write()` and `nbl_ota_finish()`. The example does that for `POST /ota` with a bearer
  token (`CONFIG_EXAMPLE_OTA_TOKEN`, empty: off), and only for requests to the device's NetBird
  address, so the access policies decide who can try:
  ```console
  $ curl -H "Authorization: Bearer $TOKEN" --data-binary @build/nbl_example.bin http://<device-netbird-ip>/ota
  installed, restarting: the new firmware is on trial until it connects
  ```
- **Pull from a URL:** `nbl_ota_check(url)`, or `CONFIG_NBL_OTA_URL`, which the client checks by
  itself 5 minutes after start and then every `CONFIG_NBL_OTA_CHECK_MIN` minutes. Only the start
  of the image is read: when its version is the running one, or one that was rolled back on this
  device, nothing more is fetched. The example's `POST /ota/check[?url=...]` (same token) checks
  now. HTTPS with a CA from the certificate bundle; plain HTTP needs
  `CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP` and is reasonable to a server on a NetBird address (the
  tunnel encrypts it) with signed images. Publish a new version by replacing the file.
- **From an [Eclipse hawkBit](https://eclipse.dev/hawkbit/) server:** see below.

The version is ESP-IDF's application version (`PROJECT_VER`). The example sets it to
`<version>+g<commit>`, e.g. `0.3.0+gc8ab726`: the number from the component's `idf_component.yml`,
the commit from git, `.dirty` added when tracked files differ from it. Every way refuses
an image of another project.

**Rollback.** `CONFIG_NBL_OTA` enables the bootloader's rollback support. A new firmware runs on
trial: it is kept once it had a network map and its home relay for one minute. A crash or reset
before that, or `CONFIG_NBL_OTA_CONFIRM_MIN` (10) minutes without a connection, boots the
previous firmware again, which then posts `NBL_EVT_OTA_ROLLED_BACK`. A rolled-back version is
never pulled again; an upload by a person still installs it. While a firmware is on trial no
other update is taken. If the management server itself is down during the trial, the update is
rolled back too; it can be repeated later.

**Signed images.** Enable *Require signed app images* (`CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT`,
RSA scheme, *Verify app signature on update*) and give the build your key
(`CONFIG_SECURE_BOOT_SIGNING_KEY`, outside the repository; create it with
`espsecure.py generate_signing_key --version 2 --scheme rsa3072 key.pem`). The build then signs
`nbl_example.bin`, and the device installs only images signed with the same key as the running
one: a leaked upload token or a changed file on the update server cannot install foreign
firmware. This burns no eFuses and is not secure boot: someone with the device in hand can still
flash anything over USB. **Keep the key safe and backed up**: without it, updates need USB again.

### Updates from hawkBit

With `CONFIG_NBL_HAWKBIT` and `CONFIG_NBL_HAWKBIT_URL` set, the device polls a hawkBit server
(DDI API, tested with hawkBit 1.2.1) as the target whose controller id is its NetBird host name.
A firmware assigned to it in hawkBit goes through the same checks as an upload (same project,
signature, trial, rollback), and the device reports each step back:

1. The deployment must hold one artifact whose name ends in `.bin`; other files are ignored.
   Feedback "downloading"; the image streams into the free OTA slot. An image of the running
   version stops after its first bytes and is reported as success ("already running").
2. Before the image is selected its size and SHA-256 must match what hawkBit says, then the
   signature is checked. Any refusal closes the action as failed with the reason (for example
   "the image is invalid or not signed with this device's key"); the device keeps running. A
   download that breaks off is tried again at the next polls, 3 times in all.
3. "installed …, restarting": the action id and version go to NVS, the device restarts into the
   new firmware on trial.
4. Once the new firmware is confirmed, its first poll closes the action as success. After a
   rollback, the older firmware closes it as failure ("rolled back: running A, not B").

A cancel in hawkBit is confirmed while nothing was written, and refused once the image is
installed (its result follows). `skip` and a closed maintenance window make the device wait. The
first poll is 30 seconds after start, then at the interval the server sends (its tenant setting,
default 5 minutes), with ±10 % jitter; `CONFIG_NBL_HAWKBIT_POLL_S` (300) when it sends none.
Each poll also sends the device attributes once per start: version, project, slot, chip,
ESP-IDF and NetBird versions, NetBird address.

**Setup.** In hawkBit, create a software module type and a distribution set type (for example
`esp32-netbird`), and a target per device with its NetBird host name as controller id and a
security token. hawkBit must have target token authentication enabled
(`authentication.targettoken.enabled`). The device needs its token: `nbl_hawkbit_set_token()`
stores it in NVS. `CONFIG_NBL_HAWKBIT_TOKEN` is copied to NVS at the first start; leave it empty
in images you deploy to several devices, since every target has its own token. The example
stores one sent to `POST /hawkbit/token` and polls at once on `POST /hawkbit/poll` (both with the
OTA token, over NetBird only); `/status` shows `hawkbit` and `hawkbit_action`.

```console
$ curl -H "Authorization: Bearer $TOKEN" --data-binary "$TARGET_TOKEN" http://<device-netbird-ip>/hawkbit/token
token stored
```

hawkBit is an addition: a manual upload (`POST /ota`) and a pull from a URL keep working next to
it, with the same checks, trial and rollback. One update runs at a time; the other way gets
"another update is running" (the example: 409) and can be repeated. An assignment that is open
in hawkBit is still installed at the next poll, also over a version uploaded by hand: to keep
that one, cancel the assignment or assign nothing to the device.

Reach hawkBit over HTTPS, or over NetBird (put the server on a NetBird peer): with plain HTTP on
a shared network the token can be read. Use signed images in any case: whoever controls the
server or its artifact store could otherwise install anything.

Moving an existing device to the OTA layout (`partitions_ota.csv`, two slots of 1.94 MB in 4 MB
of flash) and to the rollback bootloader needs one flash over USB. NVS stays where it was, so the
device keeps its NetBird identity.

## Unattended devices

For a device nobody can reach to power-cycle (a routing peer at a remote site):

- [Firmware updates](#firmware-updates) over NetBird, with rollback if a new firmware cannot
  connect.

- `CONFIG_NBL_OFFLINE_REBOOT=y` (off by default), `CONFIG_NBL_OFFLINE_REBOOT_MIN` (default 15):
  the chip restarts when it has gone that long without a network map and its home relay. The
  client already retries every connection by itself; this catches what retrying cannot fix (a
  wedged Wi-Fi driver, fragmented memory, a stuck task). The check runs in a timer outside the
  client's task. After such a reboot the next one waits twice as long (up to 8 times) until the
  device is connected again, and a rejected login (`NBL_FATAL`) never triggers it.
- The example retries Wi-Fi forever (`CONFIG_EXAMPLE_WIFI_CONN_MAX_RETRY=2147483647`). ESP-IDF's
  `example_connect()` otherwise gives up after 6 retries (about 15 s) and never tries again.
- [SSO login](#sso-login) warnings and renewal while the tunnel works, or no login expiry at all.
- The example's status LED (`CONFIG_EXAMPLE_STATUS_LED`, on by default for the ESP32-S3, C6 and
  C3) tells whoever is on site what the device is doing:

  | LED | Meaning |
  |---|---|
  | green | connected: network map and home relay |
  | yellow | connected, but the home relay is down |
  | green, magenta blink every 2 s | the SSO login expires within `CONFIG_NBL_SSO_WARN_H` hours |
  | green, cyan blink every 2 s | new firmware on trial |
  | blue, slow blink | connecting to NetBird |
  | white, slow blink | starting: no network or clock yet |
  | magenta, fast blink | an SSO code waits for a person (`sso_url`, `sso_code` in `/status`) |
  | cyan, fast blink | firmware update in progress |
  | red, double flash | login rejected (`last_error`) |

  An addressable RGB LED (WS2812, `CONFIG_EXAMPLE_STATUS_LED_GPIO`: 48 on the ESP32-S3-DevKitC-1
  v1.0 and its clones, 38 on v1.1, 8 on the C6 and C3 boards) or a plain LED
  (`CONFIG_EXAMPLE_STATUS_LED_PLAIN`), which shows each state as its own blink pattern. On
  YD-ESP32-S3 clones the "RGB" solder pad must be closed for the LED to work.

## Tuning

The client itself needs no tuning, but the ESP-IDF defaults are sized for minimal memory, not
for a tunnel with a 40-100 ms round trip. The example ships with these settings
(`examples/basic/sdkconfig.defaults`); every number below was measured on the ESP32-C6:

| Configuration (ESP32-C6, Wi-Fi, one relay) | Ping | 200 KB download | Free heap |
|---|---|---|---|
| first internal version, ESP-IDF defaults | 168 ms | 55 kB/s | 172 KB |
| + relay task woken for every outgoing packet (in the client) | 107 ms | 81 kB/s | 171 KB |
| + Wi-Fi power save off, TCP window 16 segments | 48 ms | 150 kB/s | 171 KB |
| + TLS buffers only while in use, smaller lwIP thread stack | 48 ms | 146 kB/s | 237 KB |
| release 0.2.0 (all fixes, example defaults) | 46-50 ms | 143-146 kB/s | 229 KB |

The settings, all in the example's `sdkconfig.defaults`:

- `CONFIG_LWIP_TCP_SND_BUF_DEFAULT=23040`, `CONFIG_LWIP_TCP_WND_DEFAULT=23040`,
  `CONFIG_LWIP_TCP_RECVMBOX_SIZE=16`: a window of 16 instead of 4 segments. The memory is only used
  while data is in flight (the lowest free heap during a transfer dropped by about 40 KB).
- `CONFIG_MBEDTLS_DYNAMIC_BUFFER=y`, `CONFIG_MBEDTLS_DYNAMIC_FREE_CONFIG_DATA=y`,
  `CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE=n`: 60 KB more free heap. No throughput cost on the
  ESP32-C6; under QEMU emulation it halves throughput, so leave it off for QEMU benchmarks.
- `CONFIG_LWIP_TCPIP_TASK_STACK_SIZE=4096`: WireGuard runs in the lwIP thread; measured peak 1.4 KB.
- ESP32-S3 (`examples/basic/sdkconfig.defaults.esp32s3`, applied automatically for that target):
  PSRAM on (octal; switch to `CONFIG_SPIRAM_MODE_QUAD` for quad-PSRAM modules) with
  `CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP=y`, so Wi-Fi and lwIP buffers leave internal RAM to TLS,
  WireGuard and, on a routing peer, NAPT. Boards without PSRAM still boot. Also 64 peers, 128
  firewall entries and a 6 KB lwIP thread stack (forwarding as an exit node under load left only
  0.7 KB of 4 KB).
- `CONFIG_EXAMPLE_WIFI_PS_NONE=y` (example option): Wi-Fi modem sleep delays every received
  packet by up to a beacon interval. Turn it off for battery-powered devices.

## Testing

| Level | What | How |
|---|---|---|
| Host | unit tests for the parsers (WebSocket, relay messages, gRPC framing, ACL, HTTP/2 + HPACK incl. RFC 7541 test vectors), built with ASan + UBSan | `tests/host/run.sh` |
| Host | libFuzzer targets for every parser that sees server data, plus regression inputs | `tests/host/run.sh 60` (seconds per target) |
| QEMU | ESP32 with emulated Ethernet against a real NetBird server | `tools/build.sh qemu && tools/qemu_run.sh 300` |
| End to end | ping, HTTP, echo, 200 KB transfer with SHA-256, closed port really closed, ACL counters | `tools/e2e_test.sh <device-ip>` |
| Soak | ping + checksummed transfers over time | `tools/soak.sh <device-ip> <minutes>` |
| Hardware | the same end-to-end and soak tests on an ESP32-C6 | — |

`tools/nb_testenv.py` creates a matching test setup in a NetBird account through the REST API
(group, policies, reusable setup key) and removes it again.

## Security

- **Firewall on by default** (`CONFIG_NBL_ACL_ENFORCE`). Without it the device accepts anything
  from every peer in its network map, whatever the policy says. Only inbound traffic is filtered.
- **The WireGuard private key is stored in NVS in plain text.** For production devices enable
  flash encryption and NVS encryption.
- **Random numbers:** the key is generated on first start with `esp_fill_random()`. ESP-IDF only
  guarantees true randomness while Wi-Fi/Bluetooth runs or an entropy source is enabled. On
  Ethernet-only boards enable `CONFIG_NBL_KEYGEN_ENTROPY_SOURCE` (see Kconfig help) or provision
  the device on Wi-Fi.
- **Setup keys** compiled into firmware can be extracted from it. Use one-off keys bound to a
  group, or pass the key at run time. After a successful registration the key is no longer used.
  With [SSO login](#sso-login) the firmware holds no key at all; whoever confirms the code first
  owns the peer, so confirm only codes your own device shows.
- **Firmware updates** (`CONFIG_NBL_OTA`): use [signed images](#firmware-updates), keep the
  example's `CONFIG_EXAMPLE_OTA_TOKEN` in `sdkconfig.defaults.local`, and allow port 80 of the
  device only to the peers that should update it.
- TLS certificates are verified against the ESP-IDF certificate bundle (the example uses the
  *common CAs* subset; switch to the full bundle if your server's CA is missing). This needs a
  correct clock; SNTP is built in.
- The relay only sees WireGuard ciphertext, but its operator sees metadata (who talks to whom,
  how much).

Please report security issues privately through GitHub's *Report a vulnerability* button.

## How it works

```
 ESP32                                                     NetBird server(s)
 ┌──────────────────────────────────────────┐
 │ your app (sockets, HTTP server, MQTT ...) │
 ├──────────────────────────────────────────┤
 │ lwIP ── netif "nb" (NetBird IP) ── ACL    │
 │          │                                │
 │       WireGuard (wireguard-lwip)          │
 │          │ encrypted packets              │      ┌──────────┐
 │       relay task ── WebSocket/TLS ────────┼─────►│  relay   │◄── other peers
 │                                           │      └──────────┘
 │       control task ── gRPC/HTTP2/TLS ─────┼─────►┌──────────┐
 │         (login, sync, signal offers)      │      │management│
 └──────────────────────────────────────────┘      │ + signal │
                                                    └──────────┘
```

Two tasks: the control task owns the management and signal connections (they share one HTTP/2
connection when both use the same host), the relay task owns the relay connection. WireGuard runs
in the lwIP thread. The protocol details that are not documented upstream, and the traps we hit
while implementing them, are in [docs/PROTOCOL-NOTES.md](docs/PROTOCOL-NOTES.md). What has been tested
on hardware, and what is still to be tested, is in [docs/TESTING.md](docs/TESTING.md).

## Contributing

Issues and pull requests are welcome. Please run `tests/host/run.sh` before sending changes, keep
new parsers host-testable (no ESP-IDF headers) and add a fuzz target for anything that parses
data from the network. See [CONTRIBUTING.md](CONTRIBUTING.md).

## About the authors

<a href="https://www.insight-it.de">
  <img src=".assets/brand.png" alt="Insight-IT GmbH" height="60">
</a>

**[Insight-IT GmbH](https://www.insight-it.de)** is an IT service provider in Berlin, Germany.
For over 20 years serving companies, public clients, and government organizations: since 2002,
from Berlin, operated exclusively in Germany.

Built and maintained by **[Dominic Ballenthin](https://github.com/subbie5000)**.

[![Website](https://img.shields.io/badge/Website-insight--it.de-9DCD5A?style=flat-square&logo=firefoxbrowser&logoColor=white)](https://www.insight-it.de)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Insight--IT-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/company/insight-it-gmbh/)
[![GitHub](https://img.shields.io/badge/GitHub-insight--it--gmbh-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/insight-it-gmbh)

## License

Apache-2.0, see [LICENSE](LICENSE). If you distribute netbird-lite or a modified version of it, keep
the [NOTICE](NOTICE) file with it, as section 4 of the license requires. Releases up to 0.2.0 were
published under the MIT license. Third-party components and their licences are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

NetBird is developed by NetBird GmbH. WireGuard and the WireGuard logo are registered trademarks
of Jason A. Donenfeld. This project is not affiliated with either.

Copyright © 2026 Insight-IT GmbH, Berlin — Dominic Ballenthin.
