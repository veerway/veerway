# Architecture map

The app is `io.github.veerway`, layered (47 source files, ~8,600 lines — 42 `.kt`
plus 5 `.java`: `FlowHandler`, `TunnelService`, `AutoPilot`, `TransitionNotifier`
and the vendored `org/torproject/jni/TorService`):

```
src/io/github/veerway/
  core/         Config, Rules, RulesBuiltin, Ip, DnsResolver, Log, RemoteSettings
  domain/       model (Transport), repository interfaces, RulesUseCase,
                AutopilotDecisions, NotificationDecisions
  data/         gateway implementations: HttpSettingsFetcher, BridgeRepositoryImpl,
                AutoPilotGateway, service/infra gateways
  presentation/ MainViewModel, UiState, StringProvider
  transport/    Bridges, BridgeStore, BuiltinClientHello, HealthCheck, SniParser,
                Socks5, TorControlClient, TorLibProcess, TorManager, TorProbe,
                Torrc, WebtunnelProxy
  tunnel/       FlowHandler (Conn and UdpFlow are nested inside it)
  service/      TunnelService, AutoPilot, TransitionNotifier, LastGoodTransport
  ui/           MainActivity + Compose screens (Material 3)
```

Two build paths compile the same inputs: the Gradle path (`scripts/gradle.sh` ->
AGP, the standard publishing build) and the Gradle-less fallback (`build.sh`:
`kotlinc` on the host -> `javac` inside `docker run amazoncorretto:17` -> `d8` ->
`aapt2` -> `jar` -> `zipalign` -> `apksigner`). Compile, link and `aapt2 -I` all
use `build-tools/android-37/android.jar` (official SDK platform-37.2_r02,
gitignored, from `dl.google.com`), matching `manifest.xml`'s `targetSdkVersion 37`
(`minSdkVersion 24`). `d8 --min-api 24` takes `build/classes/**/*.class`,
`build/classes-kotlin/**/*.class`, `build-tools/kotlin/kotlin-stdlib.jar` and the
compose/androidx closure; test sources compile to `build/test-classes` /
`build/test-kotlin-classes` and are never part of the dex. The SDK tools live in
`build-tools/android-14/` (revision 34.0.0 — the directory name is historical),
the Tor runtime in `libs/arm64-v8a/libtor.so` and `assets/tor-*`.

## Data flow

```
client (Android)  ── tun ──►  TunnelService (VpnService)
                                   │  IP packets
                                   ▼
                              FlowHandler.process
                                   │
             ┌─────────────┬────────┴─────────┬──────────────┐
             │ TCP         │ UDP (53)         │ UDP (other)  │
             ▼             ▼                  ▼
        Conn state    handleDns()        relayUdp()/blocked
             │             │
             │        stubs / fake-IP / cache / tor DNS
             ▼
        open(Conn)   ──► DIRECT | TOR(SOCKS 9050) | TPWS(SOCKS 9889)
                            RELAY_TOR(8444) | RELAY_TPWS(8446)
        TPWS(SOCKS 9889) --fail--> TOR(SOCKS 9050)  (one attempt, 30 s cooldown,
                   at most 8 live front tunnels - the 9th concurrent flow goes straight to TOR)
```

## Module responsibilities

| module | role | testable without Android? |
|---|---|---|
| `Config` | every host/port, defaults, `withCookie/withTorPort/relayPortFor`, `privateDomain` | yes |
| `Rules`, `RulesBuiltin` | domain-suffix or IPv4 CIDR -> route table (248 asset rows; `RulesBuiltin` carries the builtin fallback set) | yes |
| `Ip` | IPv4/IPv6 header math, checksum | yes |
| `DnsResolver` | DNS packet build/parse, stub table | yes |
| `domain/` | pure decision logic (autopilot, notifications), repository interfaces, use cases | yes |
| `presentation/` | `MainViewModel` + `UiState` over domain fakes; no Android types in the state | yes (UiTest) |
| `Socks5` | SOCKS5 CONNECT client (leak-free); offers `0x00+0x01`, adds `0x02` (RFC1929) only when `torUser`/`torPass` are set, so an auth-requiring tor front is named, not silently timed out | yes (loopback) |
| `BridgeStore`, `Bridges` | canonical bridge-line parser + probe + fetch | yes |
| `Torrc`, `TorProbe` | one torrc builder, one "is tor up" helper | yes |
| `TorLibProcess` | in-process JNI libtor - the only local-tor path (qva-0374) | no (Android) |
| `WebtunnelProxy` | local SOCKS -> TLS -> HTTP Upgrade -> raw pipe | partly |
| `HealthCheck` | transport probing (SNI-correct ClientHello) | partly |
| `AutoPilot` | 20 s route re-evaluation loop | no |
| `FlowHandler` | TCP state machine, DNS, UDP, connection maps | partly |
| `MainActivity`, `TunnelService` | UI + VPN lifecycle | no |

Layering rules that make the split meaningful, not cosmetic:

- `core/` and `domain/` import no `android.*` — everything there is unit-testable
  in the oracle; `data/`/`presentation/` sit behind the `domain/` interfaces;
- `transport/` mostly avoids Android, with two real exceptions: the
  `Context`/`SharedPreferences` in `BridgeStore`, and `TorManager`/`TorLibProcess`,
  which need `android.content.Context` and `org.torproject.jni.TorService` to
  start the bundled tor through the JNI wrapper;
- `tunnel/` talks to `transport/` only through interfaces (`Socks5`,
  `WebtunnelProxy`, `TorProbe`), never through concrete tor internals;
- `ui/` and `service/` are the only places that touch Android lifecycle APIs.

## Threading model

- one cached pool for TCP flows (`veerway-tcp`), one fixed pool for DNS (8),
  one fixed pool for UDP (4), one 2-thread timer for "open without SNI";
  all daemon threads, all shut down in `FlowHandler.closeAll()`;
- each `Conn` has two locks: `outLock` for the tun->socket queue (bounded at
  256 KiB) and `sLock` for the client-side retransmit window;
- the tun read loop never blocks on the network — writes go through the queue.

## Invariants the oracle protects

1. RST/FIN carry the real SEQ and ACK.
2. A webtunnel front is accepted only on `HTTP/1.x 101` + `Upgrade: websocket`,
   headers capped at 8 KiB, and every tunnel socket is released on `stop()`.
3. IPv4 header math: src 12..15, dst 16..19, data offset 5 (no options) / 7
   (MSS+SACK), checksum 0 after build.
4. AAAA/HTTPS/SVCB queries return an empty NOERROR, never a rewritten A.
5. Webtunnel paths are case-sensitive secrets; fingerprints are normalised.
6. Relay ports come from `Config`, not from literals.
7. Any socket opened is closed on every failure path.
8. `MainActivity` never rebinds its front `Config` outside `setBaseConfig()`,
   which also refreshes `AutoPilot`'s base — a bare `cfg = ...` leaves the 20 s
   tick dialing the previous front until the process restarts. `AutoPilot`'s
   bootstrap-percent thread snapshots its `Config` once when the thread starts,
   so after a rebind that thread keeps the old torBinary/creds until the pilot is
   toggled off/on; the 20 s tick and TunnelService are the paths that carry a
   rebind (documented, no behavior change).

Run `./scripts/check.sh` before every commit: it runs `./scripts/oracle.sh` (must
print `ALL PASS`, the measured `PASS` count is in the summary line) and
`./scripts/lint.sh` (must print `LINT CLEAN`), then the full build.