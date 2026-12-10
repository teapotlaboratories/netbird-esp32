# Protocol notes

*Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).*

How netbird-lite talks to NetBird, and the pitfalls we ran into while building it. Most of
this is not documented upstream; it was derived from the NetBird v0.80.0 sources
(`shared/management`, `shared/signal`, `shared/relay`, `client/internal/peer`) and from
debugging against a self-hosted NetBird server with the official Linux client as the
remote peer.

## Connection sequence

### 1. Clock

TLS certificate validation and WireGuard handshake timestamps both need a valid wall
clock, so the control task waits for SNTP before it connects.

### 2. Management (gRPC over HTTP/2, `https://host:443`, ALPN `h2`)

- `GetServerKey` returns the server's WireGuard public key (Base64).
- `Login`: `LoginRequest{setupKey, meta}` is sealed in a NaCl box (sender: our WireGuard
  key, recipient: the server key) and sent as `EncryptedMessage{wgPubKey=1, body=2}`.
  Send the setup key only until the first successful login; afterwards the WireGuard key
  alone identifies the peer.
- Login answers: gRPC status 7 (PermissionDenied) without a setup key means "peer not
  registered" (send the setup key); 5 (NotFound) with a setup key means the key is invalid,
  expired, revoked or used up. 3 (InvalidArgument) also comes back when the server cannot
  decrypt the request, for example after its key changed: retry, do not forget the
  registration. Status 7 with "peer login has expired" is an SSO peer whose session ran out: a
  setup key does not help, only a new SSO login (see SSO login below).
- `Sync` is a server stream. The first response carries `NetbirdConfig` (signal URI,
  relay URL and relay token) and the `NetworkMap` (own overlay address, remote peers,
  firewall rules). Later responses deliver every change as a complete new map with a
  higher `Serial`.
- Only a client that sends **no** `syncMessageVersion` gets the plain `NetworkMap` format;
  otherwise the server may answer with the component-based variant.

### 3. Signal (gRPC)

- If the signal URI has the same host and port as management, the existing HTTP/2
  connection is reused. Otherwise a separate connection is opened in a short-lived helper
  task, because the TLS handshake takes longer than the management server's keepalive
  allows (it pings after 5 s of silence and closes the connection 2 s later).
- `ConnectStream` with the request header `x-wiretrustee-peer-id: <own public key>` is
  **receive-only**: the server never reads from this stream. The response header
  `x-wiretrustee-peer-registered` confirms the registration.
- Messages are sent with **separate unary `Send` calls**:
  `EncryptedMessage{key=2, remoteKey=3, body=4}`.
- `body` is a NaCl box between the two peers containing
  `Body{type, payload, wgListenPort, netBirdVersion, relayServerAddress=8}`.
- Without ICE, `payload` is `":"` (empty `ufrag:pwd` credentials). The Go client
  recognises this and uses the relay only. With `CONFIG_NBL_DIRECT` it is `"ufrag:pwd"`, see
  [ICE](#ice-direct-connections) below.
- `relayServerAddress` must be the **instance URL from the relay's auth response**.
  Without it the remote peer never opens a relay path.
- **Relay selection** (`worker_relay.go`, `preferredRelayServer`): of two peers, the one whose
  public key (Base64 text) compares greater stays on its own relay (the *controller*), the other
  connects to the relay the controller announced, opening a second ("foreign") relay connection
  if it differs from its home relay. Instances are compared as strings. The same relay token
  works on every relay of the deployment. The home relay is the first of the URLs in
  `RelayConfig.urls` to connect (`ServerPicker`); netbird-lite races TCP connections. A foreign
  relay unused for a few seconds is closed (upstream checks every 60 s; netbird-lite after 30 s).
- The relay server allows one connection per peer ID: a second login with the same key closes
  the first. A client never connects twice to the same instance.
- Offers can arrive before our relay connection is up. Answer them later, as soon as the
  relay is connected.

### ICE (direct connections)

Compatible with NetBird's fork of pion/ice (`github.com/netbirdio/ice/v4`), as used by v0.8x.

- OFFER/ANSWER `payload` = `"ufrag:pwd"`, plus `Body.sessionId` (field 10, a few random bytes).
  A **new session ID** makes the remote peer recreate its ICE agent; a repeated offer with the same
  ID and credentials is ignored by it. The device starts a new session (new credentials and
  session ID, then an OFFER) only to retry after a failure.
- **Retry a lost direct path at once.** The Go client's guard (`peer/guard/guard.go`) sends
  new offers 0.8, 1.6 and 3.2 s after its ICE connection drops (three tries while the relay is
  up, then hourly). Mobile networks change a phone's NAT mapping often, which kills a working
  path; the device first waited 30 s and then backed off up to 600 s, so a phone stayed on the
  relay for minutes. It now retries 1, 2 and 4 s after losing a path, then backs off.
- **A peer may answer without ICE credentials.** A client with force-relay set (the mobile
  apps' "Force relay connection", an MDM policy or `NB_FORCE_RELAY`) sends an empty payload
  in its offer and answer: no direct path is attempted from either side.
- Candidates are separate `Body{type=CANDIDATE (2), payload}` messages, payload as pion's
  `Marshal()`: `<foundation> 1 udp <priority> <ip> <port> typ host|srflx|prflx|relay
  [raddr <ip> rport <port>] ufrag <ufrag> cid <candidate ID>`, with or without a `candidate:`
  prefix. `cid` is the candidate's ID (32 ice-chars, pion's `ID()` without `candidate:`); the
  device sends both extensions, with new IDs per ICE session.
- The Go client tries a server-reflexive candidate that has a `cid` and whose port differs from
  `rport` a second time on `rport` (`extraSrflxCandidate`, for a port forwarding to the WireGuard
  port). The device does the same for the peer's candidates.
- **Candidates that arrive before the remote agent exists are dropped** ("ICE Agent is not
  initialized yet"): the peer creates its agent asynchronously after our offer or answer. The
  device sends its candidates 0.3 s after the offer/answer and once more 3 s later.
- Every candidate is one unary `Send` (one HTTP/2 stream). A burst for many peers at start-up can
  use up the stream slots; offers and answers then fail. The device keeps slots free for them
  and retries.
- Roles: the peer whose public key (Base64 text) compares greater is **controlling**.
- Connectivity checks are STUN Binding requests on the WireGuard UDP port: `USERNAME =
  remoteUfrag:localUfrag`, `MESSAGE-INTEGRITY` keyed with the remote password, `PRIORITY`,
  `ICE-CONTROLLING`/`ICE-CONTROLLED`, `FINGERPRINT`. Responses carry `XOR-MAPPED-ADDRESS` and are
  keyed with the responder's own password.
- **pion appends `CANDIDATE-PAIR-ID` (0x8100) after `FINGERPRINT`**, outside both checks, to
  every check and response: `"<sender's cid>:<receiver's cid>"`. A strict RFC 5389 parser rejects
  every request from NetBird; ignore attributes after `FINGERPRINT`. pion names a peer-reflexive
  candidate after the source ID, and does not verify `FINGERPRINT` on incoming checks (its own
  messages would fail). The device sends the attribute the same way and names its own
  peer-reflexive candidates after it.
- pion checks every 200 ms and keeps the selected pair alive with Binding requests every 4 s.
  The controlled side selects a pair on `USE-CANDIDATE` only if its own check of that pair has
  succeeded; the controlling side nominates the best valid pair.
- On success the Go client points the WireGuard endpoint at the remote candidate and pauses its
  relay proxy. It also sends a 2-byte `"nb"` hole-punch datagram to port 51820, which can be
  ignored.
- STUN servers come from `NetbirdConfig.stuns` (field 1, `HostConfig{uri, protocol}`), for
  example `stun:host:3478`. TURN entries (field 2) are not used.

### 4. Relay (`rels://host:443` -> `wss://host:443/relay`, binary WebSocket messages)

- Auth: `[1][6][0x2112A442][peer ID, 36 bytes][token]`
  - `peer ID = "sha-" + SHA-256(the Base64 public key as text)`
  - `token = [1 = HMAC-SHA256][signature, 32 bytes][payload as text]`, taken from
    `RelayConfig{tokenPayload, tokenSignature}` in the management config.
- Auth response: `[1][7][instance URL]`.
- Data: `[1][3][peer ID][WireGuard packet]`. Outgoing messages carry the destination ID,
  incoming ones the sender's ID.
- The server sends a health check (`[1][5]`) every 25 s that must be answered, otherwise it
  closes the connection. Like the Go client, netbird-lite gives up on a connection that has
  been silent for 35 s (25 s + 10 s grace); without that check a relay host that vanishes
  without a TCP reset is only noticed after many minutes.
- On a graceful stop or reconfiguration the client sends the close message `[1][4]`.

### 5. WireGuard

One wireguard-lwip peer per remote peer. Each peer gets a tag (table index + 1) in place
of its UDP port; outgoing and incoming packets are routed by this tag to and from the
relay instead of through sockets.

### 6. Reported version and the server's feature gates

The management server and the official clients switch features on the peer's reported
NetBird version (hashicorp/go-version). netbird-lite reports
**`0.85.0+netbird-lite.<version>`**: build metadata keeps the string honest and is ignored
in comparisons. Newer features (IPv6 overlay, component network map, ML-KEM, source prefixes)
are opt-in `PeerCapability` flags rather than version gates; netbird-lite sends none.

| Gate (NetBird v0.85.0) | Needs | Effect for netbird-lite |
|---|---|---|
| No duplicate deprecated `remotePeers` list | >= 0.29.3 | not sent (saves memory) |
| Lazy connections with us | >= 0.45.0 | only if the account enables them (experimental, off by default). Both roles: see Lazy connections below |
| Port ranges in firewall rules | >= 0.48.0 | delivered and enforced |
| DNS forwarder port 22054 | **all** peers >= 0.59.0 | an older version on any peer keeps the whole account on 5353; this device no longer does |
| Native SSH companion rule (22022) | >= 0.60.0 | only for peers with the SSH server flag: never added |
| Remote jobs | >= 0.64.0 | the dashboard offers them; they fail (no job stream) |

A pre-release suffix such as `0.1.0-nbl` fails **every** `>=` constraint in go-version,
whatever the numbers. Strings starting with `development`, `dev-` or `ci-` pass every gate.

## Pitfalls

All of these actually happened.

### Signal

- **Do not send on `ConnectStream`.** Messages written to it disappear silently: the
  stream stays open and no error is reported.

### Relay and WebSocket

- **Wake the relay task when a packet is queued.** The relay task blocks in `select()` on
  the TLS socket. With a 50 ms timeout and no wake-up, every reply (ICMP echo, TCP ACK)
  waited for the timeout: 95 ms ping in QEMU and 168 ms on an ESP32-C6. An `eventfd` in the
  `select()` set brought this down to 39 ms and 48 ms. netbird-lite registers the eventfd
  VFS itself; an application that also uses eventfd must register it **before**
  `nbl_start()`.
- **Do not recurse per WebSocket frame.** A loop that calls itself for every PING, PONG or
  fragment overflows the task stack with a few hundred empty frames from a hostile server.
- Reset the WebSocket reassembly state for every new connection; a fragment left over from
  a dropped connection otherwise breaks every later handshake.
- **One relay connection carries every relayed peer.** As an exit node the device pushes its
  clients' traffic through the same relay connection as every other relayed peer. When that
  connection stops sending (the upstream path breaks), the send queue fills and everything is
  dropped, WireGuard handshakes included. Handshake messages (types 1-3) go to the front of the
  queue and may use slots that data may not, so sessions renew as soon as the path moves again.

### HTTP/2 and gRPC

- See [HTTP/2 client](#http2-client-nbl_h2p) below.

### Firewall

- **The inbound filter must be stateful.** NetBird delivers `OUT` rules to the side that
  opens a connection and expects connection tracking. A stateless filter drops the
  SYN-ACK of every connection the device opens itself (it arrives on an ephemeral port).
  netbird-lite tracks outbound TCP, UDP and ICMP echo flows in a small LRU table
  (`CONFIG_NBL_CT_ENTRIES`) and lets their replies through.
- Order of evaluation: destination must be our own NetBird address, then tracked replies,
  then `DROP` rules, then `ACCEPT` rules, else drop. Malformed rules are skipped, never
  widened to "any". Trailing IP fragments inherit the verdict of the first fragment.

### ESP-IDF, lwIP and wireguard-lwip

- **Never take the WireGuard netif's link down.** wireguard-lwip clears the link flag while
  no peer has a session. lwIP's `ip4_route()` skips netifs without link, so traffic for
  NetBird addresses then left **unencrypted through the default route** (before the first
  handshake and whenever the keys expired). The vendored copy keeps the link up; without a
  session wireguard-lwip drops the packet.
- **Never abandon a call queued to the TCP/IP thread.** A version that stopped waiting after
  3 s returned while the queued function still pointed at the caller's stack frame
  (use-after-free). Calls now block like lwIP's own netconn API (`tcpip_callback_wait()`).
- **ESP-IDF interprets `netif->state` as an `esp_netif_t`** when no client data slot is
  configured (`LWIP_ESP_NETIF_DATA=0`). Every lwIP address callback (`netif_set_addr`,
  `netif_set_ipaddr`, ...) then crashes on a netif that ESP-IDF does not own
  (LoadProhibited in the DHCP callback). Fix: create the interface with
  `netif_add_noaddr()` and write the address fields directly.
- **wireguard-lwip calls `ip_input()` directly** instead of `netif->input`, which bypasses
  an inbound filter installed on the netif. `vendor/wireguard-lwip/NBL-PATCH.diff` routes
  decrypted packets through `netif->input`, where the ACL runs.
- **`example_connect()` gives up.** ESP-IDF's example helper stops reconnecting Wi-Fi after
  `CONFIG_EXAMPLE_WIFI_CONN_MAX_RETRY` failures (default 6, about 15 s) and never retries; at
  boot it then makes `ESP_ERROR_CHECK(example_connect())` abort. The example sets the limit to
  `INT_MAX`.
- **The TCP/IP task's stack is the limit for a routing peer.** lwIP's task forwards and NATs
  every routed packet; as an exit node under load the default 4 KB stack had about 0.7 KB
  left (`stack_tcpip` in the example's `/status`). The S3 example uses 6 KB.
- **wireguard-lwip assumes IPv4-only lwIP.** With IPv6 enabled, `ip_addr_t` and
  `ip4_addr_t` are different types (see `NBL-PATCH.diff` and `ip_2_ip4()`).

### nanopb

- **One oversized field rejects the whole message.** With fixed `max_count`/`max_size`
  limits, a third relay URL, a routing peer with several networks in `allowedIps` or a
  long prefix string made nanopb discard the entire `SyncResponse`, so the device never got
  a network map. Every server-controlled string or list is now decoded through a callback
  that keeps what the client needs and skips the rest.

### Clock

- Without a valid time, TLS certificate validation fails on the ASN.1 validity dates.
  This is why the control task waits for SNTP.

### Device identity and setup keys

- **Two devices with the same key displace each other.** The management server closes the
  older `Sync` stream and the relay the older connection. This looks like a protocol
  error. It happens easily with two QEMU instances started from the same flash image,
  which is why `tools/qemu_run.sh` refuses to start a second instance.
- The QEMU flash image `flash_persist-*.bin` lives outside the build directory and keeps
  the NVS partition (and with it the identity) across rebuilds. This only holds while the
  partition table stays the same; after a layout change the device registers as a new
  peer, which is harmless with a reusable setup key.
- **One-off setup keys are consumed by the first login.** A device without a stored key
  (empty NVS) needs a new setup key, even if a peer with the same hostname already exists.
- When the peer is deleted on the server, the next login is answered with "not
  registered"; a device that still has its setup key registers again by itself.

## HTTP/2 client (nbl_h2p)

netbird-lite uses its own minimal HTTP/2 client by default; nghttp2 remains selectable as a
reference backend (`CONFIG_NBL_H2_NGHTTP2`).

- **Stream IDs grow without bound** (1, 3, 5, ...). An early version stored streams at
  `slot = (id / 2) % cap` and recomputed the ID from the slot. From the ninth stream on,
  responses became invisible: DATA was dropped silently, which only showed up on RPCs with
  a response body. Streams are now stored with open addressing and the explicit ID in the
  entry; `tests/host/test_h2p.c` has a regression test.
- **Queue frames atomically.** A frame header queued without its payload corrupts the
  connection for good. Frames are queued whole or not at all, DATA is moved from per-stream
  buffers into the send queue as flow control allows, and the input side applies
  back-pressure when the queue is full.
- **Streams end on the server's END_STREAM.** grpc-go happens to send `RST_STREAM` after the
  trailers, but relying on it left a signal stream silently dead when it did not arrive.
- **HPACK:** static table plus Huffman decoding. The dynamic table is disabled
  (`SETTINGS_HEADER_TABLE_SIZE = 0`), so the server cannot refer to dynamic table entries;
  literals flagged "with incremental indexing" are decoded and not stored. Header blocks are
  decoded field by field as CONTINUATION frames arrive; fields too large for the client
  (long cookies or policy headers added by a proxy) are skipped instead of failing.
- Requests use static table references and literals without indexing, never Huffman
  coding (allowed by RFC 7541).
- **Flow control:** we announce `INITIAL_WINDOW_SIZE` of about 1 MB and enlarge the
  connection window by the same amount at start-up. Received data is credited back with
  one `WINDOW_UPDATE` per input batch, including padding and DATA for streams that are
  already closed (otherwise the connection window shrinks until `Sync` stalls).
- The first frame from the server must be `SETTINGS`, and ALPN must have negotiated `h2`;
  otherwise the connection is refused with a clear log message.
- Unary calls have a deadline (`nbl_h2_set_deadline()`), so a server that never answers a
  signal `Send` cannot hold stream slots forever.

## NetBird REST API (test setup)

- **One rule per policy.** When a policy is created, NetBird (v0.80) gives every rule the
  policy's own ID, and the rule ID is the primary key, so a policy created with two rules
  keeps only one. `tools/nb_testenv.py` therefore creates one policy per protocol (ICMP,
  TCP 80).

## Routes (dashboard)

- **An exit node is applied automatically unless the route says otherwise.** A client selects
  an exit node by itself when management marks it for auto-apply (`skip_auto_apply` false; the
  REST API defaults to false when the field is missing). Every peer in the distribution group
  then sends all its internet traffic through the device. Turn auto-apply off, or limit the
  group, when testing.
- **Several routing peers for one network:** a client picks one, by metric first and then
  preferring peers it reaches directly. A device that peers only reach through the relay loses
  to any directly connected routing peer of the same network.
- `Route` (`NetworkMap.Routes`): `ID` 1, `Network` 2, `NetworkType` 3 (1 IPv4, 2 IPv6, 3
  domain), `Peer` 4 (the routing peer's key), `Metric` 5, `Masquerade` 6, `NetID` 7, `Domains` 8,
  `keepRoute` 9, `skipAutoApply` 10. The map carries one route per routing peer; routes with the
  same `NetID` and network are one network with several routing peers (the official client's
  `HAUniqueID`). A peer that serves one of them handles the whole group as a routing peer.
- Client side (official client, `client/internal/routemanager`): the routing peer of a group is
  chosen by connection status (connected, then idle; connecting peers are skipped), metric,
  direct before relayed, then latency, with hysteresis: 30 s (`NB_HA_RELAYED_SWITCH_DELAY`) for
  a switch that only gains a direct path, and a latency gain of at least max(20 ms, 20 %) after 30
  s on the current peer. netbird-lite has no latency samples and leaves out that step. Prefixes
  of /7 and shorter are refused (`vars.MinRangeBits`); exit nodes go through the route selector
  (one at most, the user's choice or management's auto-apply). Control traffic (management,
  signal, relay, STUN, WireGuard) is kept out of the tunnel by fwmark on Linux, otherwise by /32
  exclusion routes through the original gateway.
- netbird-lite: lwIP asks the IPv4 route hook (ESP-IDF's `ip4_route_src_hook`, a strong symbol,
  so the component links with `--wrap`) before anything else, even the directly connected
  networks, so the wrapper skips a destination on a network another interface is directly
  connected to (the LAN wins, as in `ip4_route()`; a hardware test with a route for 10.66.0.0/16
  sent LAN traffic into the tunnel before this check). It sends a destination in a chosen network
  to the NetBird interface when the packet would leave with the overlay address (no source, any,
  or the overlay address), never for sockets bound to the uplink address or for forwarded
  packets. wireguard-lwip maps the
  destination to the chosen peer (`nbl_wg_route_peer()`) and accepts replies from that network
  from that peer only (`nbl_wg_route_src_ok()`), instead of growing each peer's allowed IPs.
  Management, signal and relay TLS sockets are bound to the uplink netif (`SO_BINDTODEVICE`
  through `esp_tls_cfg_t.if_name`); the shared UDP port's sends set a bypass flag.
- Tested on the ESP32-S3 (2026-12-09) against the self-hosted test server (v0.85.0) with two
  official clients (0.85.0) in Docker as routing peers for their Docker network (masquerade):
  without the route the network was unreachable; with it, TCP to 172.18.0.1:80 worked (the bytes
  showed up in the routing peer's WireGuard counters). A route for 192.168.0.0/16, which covers
  the server, left management, signal and relay connected and recovered within 10 s after a
  server restart, while TCP to the server's port 80 went through the tunnel. With a second
  routing peer (metric 100 against 9999) the device used it, moved to the first one about 40 s
  after it was stopped, and back at once when it returned. Also tested: routes enabled, disabled
  and moved to a group without the device at runtime; a /24 inside the /16 through another peer
  (longest prefix wins); exit node, /4, loopback, overlay and domain routes refused and logged; a
  route for 10.66.0.0/16 around the device's LAN (LAN traffic stays on the LAN, the rest goes
  through the tunnel); the device as routing peer for its LAN and as exit node of an official
  client while using routes itself; its own LAN served by another peer too (not used). A third
  official client on the VM's host network gave a direct path at the same metric: the device
  moved to it 31 s after the route appeared, to the relayed peer 40 s after it was stopped, and
  back 35 s after it returned. Before the probe that test failed: the idle direct peer sent no
  keepalives (Linux WireGuard resets its keepalive timer on received packets, and ours came every
  25 s), so it counted as not connected for long stretches. With the option off the routes are
  logged as not used and the wrapper is not linked (3 KB less flash).

### Domain routes

- A domain route has `NetworkType` 3, the placeholder `Network` 192.0.2.0/32, `Domains` (field 8,
  punycode, `*.x` for subdomains) and `keepRoute` (9). The official client groups the routes of
  one network as `NetID|domain,domain,...` and picks the routing peer as for network routes.
- Two modes, chosen by `PeerConfig.RoutingPeerDnsResolutionEnabled` (field 5, an account
  setting, on by default): on, the client sends queries for the domains to the routing peer's
  DNS forwarder; off, it resolves the domains itself every minute (`dynamic/route.go`).
- The forwarder listens on the routing peer's overlay address, UDP and TCP, port
  `DNSConfig.ForwarderPort` (field 4): 22054 when every peer of the account is 0.59.0 or newer,
  otherwise 5353 (0 means 5353). It answers only the route's domains (others: REFUSED), with
  flat A/AAAA records under the queried name and TTL 60, and adds each address to a firewall set
  per route: the routing peer forwards traffic only to addresses its own forwarder handed out.
- Client side (`dnsinterceptor/handler.go`): the route's domains sit in the DNS handler chain at
  priority 100, below the management cache (the NetBird server names, 150) and above local
  zones (75) and nameserver groups (50). `*.example.com` matches subdomains only. The query goes
  over UDP to the current routing peer, 8 s timeout, no fallback: SERVFAIL. Every A record
  becomes a /32 route and allowed IP of that peer, keyed by the queried name; without
  `keepRoute` addresses missing from a new answer are removed. TTL is ignored. On a peer change
  the addresses move to the new peer without a new query (`AddAllowedIPs`).
- netbird-lite: the lwIP resolve hook asks the routing peer's forwarder (the query is sent again
  every 2 s within the 8 s), adds the answer's addresses to a table in the lwIP thread before
  `getaddrinfo()` returns (so the first packet already takes the route), and the route hook
  looks addresses up there before the networks. The names of the NetBird servers are excluded,
  like the official client's management cache. Legacy mode (setting off) is not implemented.
- Tested on the ESP32-S3 (2026-12-09) against the test server with official clients as routing
  peers: a route for 172-18-0-1.sslip.io made 172.18.0.1 reachable (unreachable before the
  lookup, through the routing peer after it); `*.sslip.io` covered other names but not sslip.io
  itself nor the test server's own 192-168-7-194.sslip.io; a second routing peer with a lower
  metric took over with the addresses; when it was stopped, lookups failed after 8 s and worked
  again through the first peer after 32 s, whose forwarder had to hand out an address before it
  forwarded traffic to it (as on the official client); the account setting turned off and on
  removed and restored the route. With `keep_route` on and off pool.ntp.org kept its 4
  addresses (the same set, in another order), so replacing addresses was not seen.
- Routing peer side: the route arrives with the peer's own key; its `RouteFirewallRule`s have
  `isDynamic` (6) and `domains` (7) instead of a usable destination. The official routing peer
  (`dnsfwd`, `firewall` sets) keeps one address set per route, named after its domains; the
  rules name that set as destination.
- netbird-lite as routing peer: one set per served route, identified by an order-independent
  hash of its normalised domains, which the rules' `domains` give too. The forwarder (its own
  task, UDP on the NetBird address and `ForwarderPort`) asks the device's DNS servers for A
  records, adds the addresses to the sets of every served route whose domains match (in the
  lwIP thread, before the answer goes out), and answers with TTL 60. NXDOMAIN is passed on,
  upstream failure is SERVFAIL, AAAA gets an empty answer. The forwarder port is open in the
  inbound filter for every peer, as the official routing peer adds a rule for it.
- Tested on the ESP32-S3 (2026-12-09) with an official client (0.85.0) as client of a route
  `*.nip.io` served by the device (masquerade): the client's lookup of 10-66-0-1.nip.io went to
  the device's forwarder, the client added 10.66.0.1 through the device, and ping (about 10 ms)
  and TCP to the lab AP worked. After a restart of the device the client still routed 10.66.0.1
  to it, the device dropped the traffic until the client resolved the name again (as the
  official routing peer would). The forwarder answered names outside the domains with REFUSED,
  the apex nip.io with its addresses, foo.invalid (a second domain of the route) with NXDOMAIN.
  With access control groups and no policy no route rule arrived and the traffic was dropped;
  a policy for TCP 53 let TCP 53 through and dropped ping.

## Lazy connections

- Official client (`client/internal/conn_mgr.go`, `lazyconn/`): whether a peer is lazy comes
  from a local override (`NB_LAZY_CONN`, MDM), else `RemotePeerConfig.lazyState` (6: 1 lazy, 2
  permanent), else the account's `PeerConfig.LazyConnectionEnabled` (6). Peers whose
  `agentVersion` (5) is below 0.45.0 (after a `v`/`a` prefix and before a `-`; `development`,
  `dev-`, `ci-` count as new; commit hashes as old) get a permanent connection.
- A lazy peer starts with an activity listener and no offer. Outgoing traffic, or any signal
  message from the peer other than `GO_IDLE`, opens the connection. netbird-lite differs here:
  only an `OFFER` or `ANSWER` with a relay address wakes an idle peer; a `CANDIDATE` for an
  idle peer is dropped (the remote sends its candidates again after the offer that follows). The inactivity manager
  checks once a minute (userspace WireGuard only) when the last transport packet with data
  arrived from the peer (keepalives are 32 bytes and do not count); after 15 minutes
  (`NB_LAZY_CONN_INACTIVITY_THRESHOLD`, at least 1 minute) it closes the connection and sends
  `GO_IDLE` (a signal message with only the body type). Routing peers of one HA route group are
  opened together, and one is not closed while another of the group is active.
- `GO_IDLE` received: a lazy peer is closed and its activity listener armed again. A permanent
  peer ignores it on the official client; netbird-lite closes the session anyway (otherwise its
  keepalives would wake the remote peer at once) and reconnects on traffic or an offer.
- netbird-lite: `CONFIG_NBL_LAZY` (account, always, never) and
  `CONFIG_NBL_LAZY_INACTIVITY_MIN`. Activity is recorded per WireGuard slot in the decrypt path
  (data packets that pass cryptokey routing), except the replies to our own routing peer probe.
  The wake on traffic is the existing one: the send fails without a session and flags the slot.
  HA groups are the client route groups (same NetID). A change of the policy in a new network
  map applies at once: a peer that becomes permanent is woken, one that becomes lazy gets the
  full threshold from then.
- Tested on the ESP32-S3 (2026-12-09) against the test server (lazy connections on, official
  clients 0.85.0, threshold 2 minutes): both peers were added idle, without offers; an offer from
  peer 1 connected it and also peer 2 (both route `*.sslip.io`); after 2.5 minutes without data
  the device sent `GO_IDLE` to both, which then showed the device as Idle; a TCP connection from
  the device to peer 1 woke both again within 100 ms; after the next close a ping from peer 1
  woke the device's side (4 of 4 answered, the first after 291 ms).

## SSO login (device authorization flow)

- Official client (`client/internal/auth/device_flow.go`, `auth.go`): `GetDeviceAuthorizationFlow`
  (an `EncryptedMessage` with an empty `DeviceAuthorizationFlowRequest`) answers
  `DeviceAuthorizationFlow{Provider=1, ProviderConfig=2}`; the config has `ClientID` (1),
  `Audience` (4), `DeviceAuthEndpoint` (5), `TokenEndpoint` (6), `Scope` (7) and `UseIDToken`
  (8). NotFound: the server offers no device flow. With the embedded IdP (Dex, self-hosted since
  the combined server) management sends client `netbird-cli`, audience `netbird-cli`, scopes
  `openid profile email groups` and the endpoints `/oauth2/device/code` and `/oauth2/token`.
- RFC 8628: POST `client_id`, `audience`, `scope` (form-encoded) to the device endpoint; the
  answer has `device_code`, `user_code`, `verification_uri(_complete)`, `expires_in` (Dex: 300
  s) and `interval` (5 s). Then POST `client_id`, `grant_type=urn:ietf:params:oauth:grant-type:
  device_code` and `device_code` to the token endpoint every interval: `authorization_pending`,
  `slow_down` (+5 s), `access_denied`, `expired_token`, or the tokens. Dex answers errors with
  HTTP 400 and a JSON body.
- `Login` with `jwtToken` (3) = the access token (the ID token with `UseIDToken`) and no setup
  key registers the peer as that user's (`user_id` set, `login_expiration_enabled` on). Later
  logins without a token work until `peer_login_expiration` (account setting, at least 1 h)
  after the last SSO login; then the server's expiry job closes the peer's sync stream and
  `Login` answers status 7 "peer login has expired, please log in once more". Peers added with a
  setup key never expire.
- netbird-lite (`CONFIG_NBL_SSO`): device flow on "not registered" without a setup key and on
  "login has expired"; the token is only kept in RAM, sent again only after a failed connection
  and wiped once management accepted it. The requests to the provider are HTTP/1.1 over TLS
  (`nbl_https_esp.c`, certificate bundle, over the uplink); the management
  connection is closed while the device waits. A new code replaces an expired one.
- Tested on the ESP32-S3 (2026-12-09) against the test server (embedded IdP): the device without
  setup key got "no peer auth method provided", showed a code 1 s later, and was registered as the
  admin's peer (new address) 10 s after the code was confirmed; traffic passed. A reboot logged in
  with the key alone. With the expiration at 1 h, the server closed the session about an hour
  after the SSO login, `Login` answered "peer login has expired", the device showed a new code
  and was back on the same peer and address 50 s after it was confirmed.

### Login deadline and renewal (v0.85.0)

- `LoginResponse.sessionExpiresAt` (4) and `SyncResponse.sessionExpiresAt` (7) are a
  `google.protobuf.Timestamp` with three states: absent = no news (keep the deadline), seconds =
  nanos = 0 = none (expiry off for the account or the peer, or not an SSO peer), otherwise the
  deadline `last_login + peer_login_expiration` in UTC (`Peer.SessionExpiresAt`,
  `encodeSessionExpiresAt` in `management/internals/shared/grpc/conversion.go`). Every network map
  carries it, so a changed account setting arrives without a reconnect.
- The official client (`client/internal/auth/sessionwatch`) drops a deadline before 1970, more
  than 30 days past or more than 10 years ahead, and warns 10 and 2 minutes before it; the UI or
  `netbird login --extend` then runs a login and calls `ExtendAuthSession` (body
  `ExtendAuthSessionRequest{jwtToken=1, meta=2}`, answer `ExtendAuthSessionResponse{
  sessionExpiresAt=1}`). Management validates the token as for `Login`, requires the same user as
  the peer's (else PERMISSION_DENIED, "mismatch"), FAILED_PRECONDITION when expiry is off for the
  account or the peer is not eligible, sets `last_login` to now and returns the new deadline. The
  tunnel and the sync stream stay as they are. Older management answers UNIMPLEMENTED.
- netbird-lite: the same range check; warnings `CONFIG_NBL_SSO_WARN_H` hours and
  `CONFIG_NBL_SSO_RENEW_MIN` minutes before (each at most half the time left when the deadline
  arrived); at the second one `GetDeviceAuthorizationFlow` and `ExtendAuthSession` run as calls
  beside the sync stream, the device flow itself in a task of its own (`nbl_sso_esp.c`), so the
  session goes on while a person confirms the code.
- Tested on the ESP32-S3 (2026-12-10) against the test server (0.85.0, expiration 1 h,
  `CONFIG_NBL_SSO_RENEW_MIN` 10): the deadline came with `Login` ("expires 04:44 UTC (in 1 h 0
  min)"); the first warning came at 30 min (the half cap), the last at 10 min with a new code 1 s
  later; 55 s after it was confirmed `ExtendAuthSession` moved the deadline to 05:35 and the
  server's `last_login` to the same minute, with no reconnect (one `Login` in the whole run). A
  renewal on request (`POST /sso/renew` from a peer) did the same; a second request meanwhile got
  409, one from the LAN 403.

## Peer metadata (PeerSystemMeta)

- Official client: `client/system/info*.go` and `network_addr.go`; management reads it in
  `extractPeerMeta` (`management/internals/shared/grpc/server.go`) on `Login`, `Sync` and
  `SyncMeta` and stores it when it differs (`diffMeta`). Fields sent by netbird-lite: 1-10 (name,
  OS, versions), `networkAddresses` (11, `NetworkAddress{netIP=1 "a.b.c.d/len", mac=2
  "aa:bb:.."}`), `sysSerialNumber` (12), `sysProductName` (13), `sysManufacturer` (14), `flags`
  (17). Not sent: `environment` (15, cloud detection), `files` (16, process checks),
  `capabilities` (18), `syncMessageVersion` (19: 0 = the classic network map), certificate
  proofs (20), `sysHardwareUUID` (21). Management ignores `core` (4).
- Upstream lists interfaces that are up and have a MAC address (so not wt0 or loopback), and
  skips loopback, link-local and multicast addresses. The netbird-lite equivalent: lwIP netifs
  that are up with a 6-byte MAC, IPv4 only, at most 4 (`NBL_META_ADDRS`).
- The flags are only shown (REST `local_flags`), except `serverSSHAllowed`, which goes to other
  peers, and `disableIPv6`, which together with the IPv6 overlay capability decides whether
  management sends the peer IPv6 addresses (`Peer.SupportsIPv6`). netbird-lite sends
  `disableIPv6` and no capabilities, so it never gets them; the other flags do not change what
  management sends. The REST API does not return
  product, manufacturer, `disableIPv6` or the environment; they are in the store
  (`peers.meta_*`).
- `SyncMeta` (`EncryptedMessage` with `SyncMetaRequest{meta=1}`, answer `Empty`): management
  stores the new metadata and recomputes the network maps, posture checks included. The official
  client calls it when its metadata changes during a session.
- Posture checks (`management/server/posture/`): network range matches `NetworkAddresses` plus
  the connection IP; the OS version check returns true for an unknown `goOS`; process checks
  return an error for one (the peer fails the check); NetBird version uses `netbirdVersion` up to
  the first `-` (`version.sanitizeVersion`); hashicorp/go-version ignores the `+` build metadata
  left in it, so `0.85.0+netbird-lite...` compares as 0.85.0.
- Tested on the ESP32-S3 (2026-12-09) against the test server: the store had the address, MAC,
  serial, product, manufacturer and flags; a policy with a network range check (Default policy
  off) gave the device its peer for allow 10.66.0.0/24 and none for allow 10.99.0.0/24 or deny
  10.66.0.0/24. A test build added a software netif (192.168.77.1/24) after 60 s and removed it
  60 s later: `SyncMeta` within 4 and 26 s, and with the range set to 192.168.77.0/24 the
  network map gained the peer 0.3 s after the first `SyncMeta` and lost it after the second.

## More peers than slots

- The official client has no peer limit; netbird-lite keeps `CONFIG_NBL_MAX_PEERS` peers in its
  table (WireGuard entries, signal state) and up to `CONFIG_NBL_MAP_PEERS` of the map's peers as
  candidates. Signal messages from a candidate are decrypted with a key computed for the moment;
  an OFFER gives it a slot (`nbl_slot_pick()`), anything else is dropped. An official client
  retries an unanswered offer with a growing backoff, so a peer whose offers went unanswered may
  take a while to try again; on the test server the waiting peer offered 34 s after the device
  started and got the slot.
- Outbound: the WireGuard netif's output records a NetBird address without a WireGuard peer
  (`ERR_RTE`), and the control task gives that candidate a slot within a second.
- wireguard-lwip numbers its peers with `u8_t` and 0xff as "none": at most 254 entries.
- Tested on the ESP32-S3 (2026-12-09): 102 peers in a 128-entry table (100 placeholders
  registered on the test server with a setup key through the same `Login`), and slot swaps
  with a one-entry table (see TESTING.md).

## Remote jobs (management.Job)

- `rpc Job(stream EncryptedMessage) returns (stream EncryptedMessage)`, both directions sealed
  like every management message. The client opens it after login and sends a `JobRequest` with
  only an `ID` (a UUID string) as handshake, without half-closing; management then registers the
  peer as reachable for jobs (`job.Manager.CreateJobChannel`). Without the stream the REST API
  answers "peer not connected"; for a peer older than 0.64.0 (its reported version) it refuses
  the job before that.
- Management sends `JobRequest{ID, bundle=BundleParameters}`; the client answers with
  `JobResponse{ID, status succeeded|failed, Reason, bundle=BundleResult{upload_key}}` on the same
  stream. One pending job per peer (REST: "peer already has pending job"); a job still pending
  when the stream ends is marked failed. Management shows the reason as
  `Client error: '<Reason>'`.
- `BundleParameters`: `bundle_for`/`bundle_for_time` (1-5 minutes in the API; the client caps at
  60) wait before the bundle is built, `log_file_count` (number of rotated log files: one ring
  here), `anonymize`, `anonymize_level` ("" or "default", anything else strict), `upload_url`
  (empty: the default service).
- Upload (`client/internal/debug/upload.go`): `GET <service>?id=<hex SHA-256 of the management
  URL>` with `x-nb-client: netbird` answers `{"URL": ..., "Key": ...}` (Go escapes `&` as
  `\u0026`), then `PUT` of the archive to `URL` (`Content-Type: application/octet-stream`),
  expecting 200; `Key` is the upload key. The default service is
  `https://upload.debug.netbird.io/upload-url` (presigned S3 URLs); the self-hosted
  `upload-server` signs its own `/upload/<id>/<uuid>?exp=...&sig=...` URLs (15 minutes) and stores
  in a directory or S3. Only https, also for the URL the service returns.
- An official client refuses jobs unless started with `--allow-remote-jobs`
  ("remote jobs are not enabled on this peer") and reports the setting as
  `Flags.remoteJobsAllowed`. An MDM setting may override the upload URL; here
  `CONFIG_NBL_JOB_UPLOAD_URL` does.
- Anonymizer (`client/anonymize`): public IPv4 addresses from 198.51.100.0 upwards, internal ones
  (RFC 1918, 100.64/10, 169.254/16) kept at the default level and from 198.18.0.0 at the strict
  level; loopback, unspecified, multicast and a few well-known resolvers kept. Domains: the last
  two labels become `anon-<5 random>.domain`; strict also replaces the labels in front
  (`host-N`), and names under netbird.cloud, netbird.selfhosted and netbird.stage (`peer-N`; never
  under netbird.io). MAC addresses become `02:00:00:xx:xx:xx` at both levels, full WireGuard keys
  random keys at the strict level. netbird-lite also replaces the 8-character key prefixes its log
  prints and its own name at the strict level, and keeps 255.x.x.x (netmasks).
- Tested on the ESP32-S3 against the test server (0.85.0, `netbirdio/upload:0.85.0` behind its
  traefik): bundles with and without anonymization at both levels, a 1-minute wait, an http and a
  404 upload URL (failed with the reason), refusal without the option, the stream back after a
  management restart. See TESTING.md.

## Events (official client: SystemEvent)

The official client keeps the last 10 events (`client/internal/peer/status.go`, eventQueueSize)
and streams them to its UI over the daemon's `SubscribeEvents`; nothing goes to management.
`PublishEvent(severity, category, message, userMessage, metadata)` callers whose features
netbird-lite has:

- `engine.go`: INFO SYSTEM "Network map updated" for every map.
- `routemanager/client/client.go`: WARNING NETWORK "Routing peer changed" (network, id,
  previous_peer, peer, reason) and "No routing peer available" (network, id, previous_peer)
  when no candidate is left; a peer counts as candidate unless it is connecting, so an idle lazy
  peer is one. Exit node events ("Default route added", "... disconnected ...") are not used.
- `dns/server.go`: WARNING DNS "Nameserver group unreachable" and INFO "Nameserver group
  recovered" with `upstreams`, from the upstream resolver's health of real queries.

Not ported: panic, session deadline, MDM, network selection, updater and posture certificate
events. netbird-lite adds connection events (connected, disconnected, login rejected, SSO
required, signal, relay, offline reboot) and remote job results under its own messages.

## Traffic events (flow logs)

Not implemented, because only NetBird Cloud uses them:

- Protocol (`flow/proto/flow.proto`): `FlowService.Events(stream FlowEvent) returns (stream
  FlowEventAck)`, gRPC to `FlowConfig.url` with `authorization: Bearer <signature>.<payload>`
  from `FlowConfig.tokenSignature`/`tokenPayload`. A `FlowEvent` carries an event ID, the
  sender's public key and `FlowFields` (flow ID, START/END/DROP, rule ID, direction, protocol,
  addresses, ports or ICMP type, packet and byte counters when `counters` is set); the receiver
  acks each event ID, the client resends unacked ones every `interval`.
- Client (`client/internal/netflow/`): a connection tracker feeds a store; the manager starts
  when `NetbirdConfig.flow.enabled` arrives and stops when it is gone.
- Management (`ToNetbirdConfig` in `management/internals/shared/grpc/conversion.go`) fills
  stuns, turns, signal, relay and metrics, never `flow`, and the account's traffic-log settings
  (`ExtraSettings.Flow*`) are `gorm:"-"`, not stored: the dashboard switch and the receiver are
  parts of NetBird Cloud that are not in the open-source server.

netbird-lite ignores `NetbirdConfig.flow` (field 5, not in `nbl_mgmt.proto`). Building it would
mean a gRPC client for a second server, connection tracking for outbound traffic too, and about
10-15 KB of flash, testable only against NetBird Cloud.

## DNS (NetworkMap.DNSConfig)

- `DNSConfig` (field 6 of `NetworkMap`): `ServiceEnable`, `NameServerGroups`, `CustomZones`. The
  official client treats a missing `DNSConfig` as an empty one and serves no names when
  `ServiceEnable` is false (DNS management disabled for the peer's groups).
- `CustomZone`: `Domain` (FQDN with the final dot), `Records`, `SearchDomainDisabled`,
  `NonAuthoritative`. The peer zone is authoritative; zones created in the dashboard are sent
  non-authoritative. With a single zone the client treats it as authoritative (old servers did
  not set field 4). netbird-lite ignores authority: names it does not find always go on to the
  normal DNS.
- `SimpleRecord`: `Name` (FQDN with the final dot), `Type` (1 A, 28 AAAA, 5 CNAME), `Class`
  ("IN"), `TTL`, `RData` (the address, or the CNAME target with a final dot).
- The zone's domain is a search domain unless `SearchDomainDisabled`; the official client adds it
  to the host's resolver configuration, so `cinnabar` resolves on the host.
- lwIP: `CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_CUSTOM` declares
  `lwip_hook_netconn_external_resolve()`, which `netconn_gethostbyname()` (getaddrinfo,
  gethostbyname) calls in the caller's task before its own DNS lookup. Return 1 to answer, 0 to
  go on. `dns_gethostbyname()` (raw API, SNTP) does not call it.
- Tested on the ESP32-S3 (2026-12-08): 47 names from 4 zones; `getaddrinfo()` on the device
  returned the same addresses as the official client on cinnabar, for short and full names, any
  case and with a final dot; unknown names and public names went on to the normal DNS.
- `NameServerGroup`: `NameServers` (`IP` as text, `NSType` 1 UDP, `Port`), `Primary`, `Domains`
  (match domains, no final dot), `SearchDomainsEnabled`. Disabled groups are not sent; a group
  is sent to a peer only if the peer is in one of its distribution groups. The official client
  ranks local zones first, then match domains (longest wins), then the primary group.
- netbird-lite asks a match-domain group's servers in order (2 s each, UDP from a random port,
  answer checked for ID, source address and question). An answer without an A record
  (NXDOMAIN, or NOERROR with no data) is final, as on the official client; no answer at all
  goes on to the normal DNS. IPv6 and TCP servers are dropped; groups left without servers,
  with a bad domain, or with neither domains nor primary are skipped and counted.
- Tested on the ESP32-S3 (2026-12-09) against the self-hosted test server (v0.85.0): a group
  with 1.1.1.1 for `example.org`, search domains on. `example.org` and `www.example.org` went
  to 1.1.1.1 (seen on the AP); `nosuch.example.org` (NOERROR, no data) failed without asking
  the normal DNS; the single label `www` became `www.example.org`; `example.com` went to the
  DHCP server. With the group disabled in the API, the next lookup went to the DHCP server.
- On boards with the USB-Serial-JTAG console (ESP32-S3, C3, C6), opening the serial port resets
  the chip, even with DTR and RTS held low. An uptime that restarts during a test can be the
  serial monitor, not a crash.

## Hardware tests (2026-12-08, ESP32-S3)

- Direct path through three NATs (an isolated test access point, the home router, a mobile
  carrier) to the NetBird app on a phone on mobile data: up 1.6 s after the answer.
- Routing peer for the access point's subnet behind NAT: ICMP, TCP and UDP from other peers.
- Exit node for the phone: over 300,000 packets forwarded, heap stable; recovered without a
  restart when the upstream public address changed (VPN switched on). ICMP through that VPN
  was dropped upstream, not by the device.
- Switching that VPN on made every TLS connection to the NetBird server fail for up to about
  4 minutes (read errors, deadline exceeded, select timeouts, also for the VPN host's own
  uploads). Other peers lost the device meanwhile; it recovered by itself once the path was
  stable. A capture showed full-size TCP segments passing without retransmission: no MTU
  problem, so the TCP segment size stays at lwIP's default.

## Debugging

- HTTP/2 frame trace (nghttp2 backend only): add `NBL_H2_TRACE=1` to
  `target_compile_definitions` in `components/netbird_lite/CMakeLists.txt`. Every sent and
  received frame is logged with type, stream and length.
- On the remote Linux peer, `netbird debug log level debug` shows `sending offer`,
  `received answer` and `buffered early transport message`. The last one means packets
  from the device reach the relay, but the path has not been negotiated yet.
- If `netbird status -d` shows the device as `Connecting` with a `Last connection update`
  but no handshake, signal messages do not arrive. Typical causes: sending on
  `ConnectStream` instead of `Send`, the wrong key, or an empty relay address in the answer.
- **First sync after a reboot ends immediately with a clean close.** When a peer restarts
  while the server still holds its old sync session, the server's `PeersUpdateManager`
  closes the peer's update channel twice (once for the new channel, once for the dead old
  connection) and can close the new sync stream right after the first network map, with
  gRPC status OK. The client reconnects two seconds later and stays up. The official Go
  client shows the same behaviour.

## Open items

1. More testing on real hardware: long-term runs, power saving, roaming. The list per feature is
   in [TESTING.md](TESTING.md).
2. Foreign relay connections and the fallback to the next home relay URL are untested on
   hardware (needs a second relay server).
3. Long-term run of an unattended device with `CONFIG_NBL_OFFLINE_REBOOT` (tested only with a
   1-minute period and a 2-minute Wi-Fi outage).
4. Many remote peers: done with slots on demand (see README, More peers than slots); open: a
   peer table that grows at run time instead of `CONFIG_NBL_MAX_PEERS` fixed at build time.
5. Optional: outbound filtering, IPv6 overlay.
6. DNS: CNAME records, a primary nameserver group by default (now opt-in with
   `CONFIG_NBL_DNS_PRIMARY`, untested on hardware), answering DNS queries from peers (only the
   domain route forwarder answers, for its domains).
7. Routes of other peers: exit nodes (needs the server bypass for every outgoing connection the
   application makes too, and a selection), domain routes without the routing peers' DNS
   resolution (legacy mode), latency in the choice of routing peer,
   and faster failover (the relay's notice that a peer left, ICE state) than the 40 s without a
   packet from the routing peer.
