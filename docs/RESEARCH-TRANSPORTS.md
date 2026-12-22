# Transport research: obfs4 vs WebTunnel vs Snowflake

Reference for why the transport stack looks the way it does.

## What we ship

```
libs/arm64-v8a/libtor.so   version string 0.4.9.18
assets/tor-aarch64         version string 0.4.9.18
```

`strings -a libs/arm64-v8a/libtor.so | grep -icE 'webtunnel|obfs4|lyrebird'` ->
**0**. Neither the JNI library nor the bundled `tor` binary contains an obfs4 or
WebTunnel implementation. This is the root reason for two things in the code:

1. `TorLibProcess.usableBridges()` silently drops `obfs4/meek/flashproxy/snowflake`
   lines ("no transports in this build").
2. `WebtunnelProxy` exists: a pure-Java client that does TLS -> `GET` +
   `Upgrade: websocket` -> 101 -> raw bidirectional pipe, and presents itself to
   tor as a plain bridge on `127.0.0.1:<localPort>`.

## How the transports differ

| transport | what a DPI sees | needs an extra binary in our tor build? | notes |
|---|---|---|---|
| WebTunnel | ordinary HTTPS to a real, often CDN-hosted domain | no (we implement it in Java) | HTTP/1.1 upgrade to WebSocket, then a raw byte pipe — no framing on the tunnel. Front path is a **case-sensitive secret**; fronts are nginx, so a lower-cased path 404s. Front port is usually 443 but not always. |
| obfs4 | random high-entropy bytes on a non-standard port | yes — `ClientTransportPlugin obfs4 exec .../obfs4proxy` | ntor handshake + Elligator mapping, designed to resist active probing. Weakness against TSPU-style policy: traffic that is *not* TLS on an unusual port is throttled regardless of entropy. |
| Snowflake | WebRTC/HTTPS-ish via a fronting service | built into 0.4.9 (`snowflake` string present) | self-healing pool through the web front; fronts get blocked often, but the pool rotates. Needs the PT framework wired in the build. |
| meek | HTTP/HTTPS to a central server | yes (meek-client) | largely obsolete; the central servers are blocked. |

Modern Tor Browser implements all of these in **lyrebird** (Rust), shipped in the
Tor Expert Bundle; `tor` itself only calls it through
`ClientTransportPlugin ... exec lyrebird`. A JNI-loaded libtor inside an Android
process cannot `exec` a helper binary, so for the library path obfs4 would have
to be compiled *into* libtor.

## Bridge freshness

`BridgeStore.fetchFresh()` tries
`https://bridges.torproject.org/bridges?transport=webtunnel&count=5` and then two
OnionHop mirrors. The official endpoint answers with HTML carrying the bridge
lines embedded in the body, e.g.:

```
webtunnel [2001:db8:135d:123e:527a:c63b:5eb0:b322]:443 6867...3105 url=https://vika7.space/83c1327ea
```

The regex in `fetchFresh()` scans the whole body, so HTML still yields lines — but
the front host is frequently given only as a bracketed IPv6, while the real front
is the URL host. `BridgeStore.frontHost()` prefers the URL host and probes the
URL's port, treating the bracketed address as a fallback only.

## Transport strategy under TSPU

1. **WebTunnel first.** It is the only transport whose traffic is
   indistinguishable from normal HTTPS to a real, allow-listed domain. Our
   implementation is hardened: status-line + `Upgrade: websocket` validation,
   bounded header read, socket release, per-front port, honest SNI in probes.
2. **obfs4 as a second line**, but only once we ship a Tor build that actually
   contains obfs4. The remaining way: rebuild libtor for arm64 with the
   pluggable-transport feature enabled (the JNI path cannot exec a PT binary;
   the external-binary path that could emit `ClientTransportPlugin obfs4 exec
   <path>` was removed - `Torrc.build()` still accepts
   `transportLines`).
3. **Snowflake** is worth keeping in the probe list for the case where every
   front domain is blocked, since its pool is self-healing; verify it works with
   our exact tor build before promising it in the UI.
4. **Probe before starting tor.** `BridgeStore.probe()` runs the real TLS +
   upgrade handshake for webtunnel lines (sharing `WebtunnelProxy.upgradeRequest()`,
   `readHeaders()` and `upgradeAccepted()` with the tunnel) and reports whether
   the front is reachable, instead of a yes/no port check.

## Open questions

- Which tor build flags produced the shipped `libtor.so`? (The repo does not
  contain the build recipe.) Rebuilding with `--enable-webtunnel`/PT support
  would remove the need for the Java proxy.
- No bridge seeds ship anymore (`assets/bridges.txt` was dropped on purpose —
  seed bridges age quickly, and a fresh install starts without bridges until the
  first fetch); a scheduled refresh is only useful if the phone can reach
  bridges.torproject.org, which is itself blocked in some regions — hence the
  mirrors.

## Sources

- Tor manual, pluggable transports: https://www.torproject.org/docs/pluggable-transports.html.en
- Tor Browser manual, circumvention (lyrebird): https://tb-manual.torproject.org/circumvention/
- obfs4 specification: https://obfs4.readthedocs.io/en/latest/specification.html
- WebTunnel bridge operation (nginx front, HTTP upgrade):
  https://forum.torproject.org/t/psa-webtunnel-bridge-on-debian-12-the-easy-way/16129
- Bridge running guide (obfs4 + WebTunnel): https://jmrp.io/blog/009-running-tor-bridge/
- Live bridge list endpoint: https://bridges.torproject.org/bridges?transport=webtunnel
- Bridge mirror used by the app:
  https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/master/bridge/webtunnel_tested.txt