# The layer `compat`

Branch `compat` is branch `utls` plus the fixes below: places where mihomo as a
client disagreed with an Xray-core 26.12.22 server or got something wrong. The
map of the layers, the versions and the move to a new upstream release are in
[FORK.md](FORK.md). Everything here is checked against a real Xray-core
binary, see [Tests](#tests).


## `testseed`: the Vision padding of Xray-core

```yaml
- name: vless-vision
  type: vless
  flow: xtls-rprx-vision
  testseed: [900, 500, 900, 256]
```

The same four numbers as `testseed` of the Xray VLESS outbound. With the key
set the XTLS Vision writer follows Xray-core:

- a block shorter than `testseed[0]` bytes that belongs to a TLS handshake is
  padded to `testseed[2]`..`testseed[2]+testseed[1]` bytes, any other block
  gets 0..`testseed[3]` bytes. Without the key a block of 900 bytes or more is
  sent with no padding at all, which leaves the length of a post-quantum inner
  ClientHello (about 1.2–1.8 KB) visible. `[900, 500, 900, 256]` are Xray's
  defaults; raise the first and the third value above the ClientHello size to
  hide it completely;
- the padding phase ends, and direct copy starts, on the boundary of a TLS
  record, wherever the writes cut the records; what follows the boundary in
  the same write goes out directly. Without the key the switch is on a record
  boundary too (MetaCubeX/mihomo#3578, below), but after the first whole
  application data record of a write, and only if no record of another type
  comes before it in that write.

Fewer than four values mean Xray's defaults. Without the key the padding is
the one of upstream.

## Options read the way Xray-core writes them

- XHTTP, client and listener: the defaults of the padding obfuscation keys and
  of the uplink data key are Xray's, the upload method is upper-cased, and
  `?query` in `path` goes into the query. An old mihomo and the fork no longer
  match when those keys are left empty with the data placed in headers or
  cookies.
- HTTPUpgrade: `?ed=N` in the path of `v2ray-http-upgrade` turns on fast open
  instead of a WebSocket header the server does not read.
- `reality-opts.client-version: 26.12.22` sets the client version sent to a
  REALITY server, which checks it with `minClientVer` and `maxClientVer`.
  Without the key the version is the one upstream sends.
- `grpc-opts.authority` sets `:authority` apart from the SNI.

## Smaller fixes

- VLESS `encryption` with 0-RTT keeps the expiry of its ticket on the wall
  clock, like Xray-core 26.12.22. The monotonic clock stands still while a
  device sleeps, so a phone went on using tickets the server had dropped and
  the first connection after a sleep failed.
- WebSocket and HTTPUpgrade over TLS with a Chrome fingerprint leave out ALPS:
  Chrome sends that extension only next to `h2`, and these offer `http/1.1`
  alone. The JA4 of such a connection changes with it.
- The `User-Agent` and `Sec-CH-UA` of XHTTP name a current Chrome, Edge or
  Firefox: the browsers release every two weeks since September 2026, and the
  old count was some ten versions behind by December. The `User-Agent` of Edge
  has the space it lacked.
- A connection with a `client-fingerprint` sends full-size TLS records from
  the start, as browsers do, REALITY included. The small records Go begins a
  connection with gave it away.
- Dependencies with known vulnerabilities on reachable code are raised:
  `golang.org/x/net` v0.64.0 (GO-2026-7051, GO-2026-6603, GO-2026-6610,
  GO-2026-6611, GO-2026-6612, GO-2026-6617), `github.com/gobwas/ws` v1.5.0
  (GO-2026-6940) and `github.com/andybalholm/brotli` v1.2.7 (GO-2026-6888).
  `golang.org/x/crypto` follows to v0.60.0.
- The SOCKS5 outbound fails a request the server rejected; the reply code used
  to be ignored and the client went on with a garbage address.
- VLESS `encryption` bounds a record by 16640 bytes like Xray-core, not by
  17000.
- `MIHOMO_XUDP_BASEKEY`, an environment variable with 32 random bytes in
  unpadded URL-safe base64, the format of Xray's `XRAY_XUDP_BASEKEY`. With it
  the XUDP GlobalID is a keyed BLAKE3 hash of the client address, as in Xray,
  and survives a restart for as long as the server keeps the flow. By default
  the ID is seeded per process. Use a different key on every installation.

## Fixes from open upstream pull requests

Picked with their authors, each commit names its pull request:

- MetaCubeX/mihomo#3212: a closed gRPC (`gun`) conn cancels its stream, also
  one still waiting for response headers (with a regression test).
- MetaCubeX/mihomo#3269: `url-test` rebinds its pick to the provider's current
  proxy after a provider refresh and fails over again.
- MetaCubeX/mihomo#3313: a reload with `store-fake-ip: true` no longer empties
  the cache file the running pool still uses.
- MetaCubeX/mihomo#3271: a reload or provider update closes the old WireGuard
  (and AmneziaWG) device when its replacement starts.
- MetaCubeX/mihomo#3344: idle TProxy UDP local conns are released, so their
  reader goroutines and descriptors no longer leak.
- MetaCubeX/mihomo#3453: the HTTP inbound no longer reads the body of a
  rejected request as the next request.
- MetaCubeX/mihomo#3588: a group's dial failure after the failure window
  expired starts a new window and counts as its first failure.
- MetaCubeX/mihomo#3585: a runtime `dialer-proxy` cycle fails instead of
  recursing.
- MetaCubeX/mihomo#3593: a group no longer holds its failure lock through a
  health check, and its failure counter has no data race.
- MetaCubeX/mihomo#3108: with `authentication` the SOCKS5 inbound relays UDP
  only for a client with a live UDP ASSOCIATE, applies `lan-allowed-ips` and
  `lan-disallowed-ips` to it, and `IN-USER` rules match its UDP. Here the
  association also belongs to one listener and is registered before the reply.
  Datagrams carry no user: of several users behind one address the last one to
  associate counts.
- MetaCubeX/mihomo#3087: UDP from one client socket to several tunnel
  listeners is kept apart, here also in the XUDP GlobalID.
- MetaCubeX/mihomo#2836: the check of `geosite.dat` and `geoip.dat` no longer
  loads the `cn` lists and leaves them in memory. Here it also decodes the
  entries, so a broken download does not replace a working database.
- MetaCubeX/mihomo#3578: without `testseed`, and in the VLESS listener, XTLS
  Vision no longer switches to direct copy in the middle of an inner TLS
  record. Here the padding is also zeroed: it could carry old data of the
  buffer pool to the server.
- MetaCubeX/mihomo#3687: a MASQUE (WARP) tunnel that reconnects no longer loses
  its first packet to the reader of the closed tunnel, which also stayed behind
  (with a regression test). Here the one reader also survives an error of the
  IP stack, and a packet taken by a closing tunnel goes to the next one.
- MetaCubeX/mihomo#3323: an invalid `filter` or `exclude-filter` of a group is
  a config error, not a panic. Here the health check also keeps the spaces of
  a filter: one that ends in an escaped space panicked there.
- MetaCubeX/mihomo#3239: the health check has no data race with the update of
  its provider.
- MetaCubeX/mihomo#3201: when the default interface changes, the TUN listener
  resets the sessions of Hysteria, Hysteria2 and TUIC instead of leaving them
  to a 30-second idle timeout. Here the resets run in the background and new
  TUIC dials do not wait for them (with a test on real sessions). An app that
  opens the TUN itself, as on Android, has no such monitor and has to call
  `tunnel.ResetOutboundSessions`.

## Tests

`xraytest/` runs the outbounds against a real Xray-core binary. Without
`XRAY_BIN` the tests are skipped.

```sh
docker create --name x ghcr.io/xtls/xray-core:26.12.22 && docker cp x:/usr/local/bin/xray /tmp/xraybin/xray && docker rm x
docker run --rm -v "$PWD":/src -v /tmp/xraybin:/xray:ro -e XRAY_BIN=/xray/xray \
  -w /src -e GOFLAGS=-buildvcs=false \
  golang:1.26 go test -tags with_gvisor -count=1 ./xraytest/ ./transport/...
```

Some of its cases are known gaps: what an Xray-core server offers and this
layer does not speak. They are expected to fail here and pass on `full`.
`.github/workflows/oviron-test.yml` runs the same on every push.
