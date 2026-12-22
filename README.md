# Veerway for Android (`io.github.veerway`)

A hand-written Android `VpnService` that does **not** tunnel packets to a remote
gateway. It terminates the tunneled packets itself, classifies each connection by
**SNI / Host**, and re-sends it over the route chosen by that rule:

| Route | Transport |
|---|---|
| `DIRECT` | plain TCP to the original destination IP |
| `TOR` | SOCKS5 -> bundled `libtor` (127.0.0.1:9050); optional SOCKS5 login/password (`torUser`/`torPass`) |
| `TPWS` | SOCKS5 -> tpws (transport obfuscation against DPI); falls back to TOR once if the front is unreachable |
| `RELAY_TOR` | TCP -> SNI relay on the VPS (8443, 8444 for HTTP) |
| `RELAY_TPWS` | TCP -> tpws relay on the VPS (8445, 8446 for HTTP) |

Tor is reached through **webtunnel bridges** implemented in Java (HTTP `Upgrade`
-> `101 Switching Protocols` -> raw pipe). The bridge list is user state, not a
shipped file: an `assets/bridges.txt` seed asset is read *if present* but no
longer ships, so a fresh clone starts without bridges until the first fetch -
the owner's settings.json `"bridges"` key (append-only merge) or the in-app
fetch from the bridge mirrors. Why the transports look like this:
`docs/RESEARCH-TRANSPORTS.md`.

SOCKS5 auth is opt-in and only ever offered to the **tor front**: with empty
`torUser`/`torPass` the greeting offers methods `0x00 + 0x01`; only a non-empty pair
adds `0x02` (RFC1929 username/password). A front that answers `05 02` with an empty
pair gets an explicit "SOCKS login/password required" error, never a silent timeout.

State and lifecycle, as shipped:

- Persisted to disk: `rules_json`, `tg_cidrs_merged`, `tor_user`, `tor_pass`, the
  bridge list, and the net settings (relay/public host, ports, private domain).
  `relayHost`/`torHost` rebinds otherwise live only in memory.
- A service-initiated start (boot, restart after a kill, AutoPilot re-create)
  self-loads the persisted state — the tunnel comes up on the user's own rule table
  and SOCKS login; builtins apply only when nothing was ever saved.
- A plain stop (`stopVpn()`) does **not** wipe the pushed config; the wipe happens
  on service teardown (`onDestroy()` / `onRevoke()`). With AutoPilot ON its 20 s
  tick re-pushes the config, so a service recreate inside a live app keeps the
  chosen front.
- Embedded `libtor`'s `runMain()` is one-shot per process: switching to embedded
  Tor still needs a full app restart.
- New SOCKS credentials take effect on the next tunnel rebuild; the diagnostics
  panel probes the *running* tunnel's front (and the port libtor actually bound)
  rather than the just-saved config.

`manifest.xml` is the single source of truth for the version (currently v1.0,
versionCode 1), `minSdkVersion 24` / `targetSdkVersion 37`; every compile/link
step uses the API-37 platform jar staged by the bootstrap.

## Quickstart

```bash
./scripts/bootstrap.sh                # one-time: stage every external dependency (checksum-verified)
./scripts/gradle.sh assembleRelease   # standard build -> build/outputs/apk/release/veerway-release.apk
./scripts/oracle.sh                   # test gate -> must print ALL PASS
./scripts/lint.sh                     # lint gate -> must print LINT CLEAN
./scripts/check.sh                    # all three gates in order, prints CHECK: ALL PASS
```

The Gradle-free fallback (`./build.sh` -> `dist/veerway.apk`) works from the same
bootstrap outputs; see Build below.

## Configuration you must set (placeholders)

This repository ships with **neutral placeholders** instead of any operator's local
setup, so nothing points at a real operator host by default:

| Setting | Shipped value | Where |
|---|---|---|
| LAN relay address (`relayHost`, `torHost`) | `192.0.2.161` (RFC 5737) | app settings (Net fields), `Config.defaults()` |
| Public relay address (`publicHost`) | `198.51.100.1` (RFC 5737) | app settings, `Config.defaults()` |
| Private-domain routing rule | `.example.com` — placeholder; the user sets their own private domain in settings | `Config.privateDomain` (persisted + validated), AutoPilot |
| Local-service DNS stubs | `example.com`, `nextcloud.example.com` placeholders plus public Discord/DeepSeek IPs | `assets/stubs.json` |
| Device adb address (host-side scripts) | `192.0.2.x`, serial `DEVICE-SERIAL` | `scripts/device-battery.sh` (`PHONE_LAN` env var) |

Before using or forking this app, enter **your own** relay addresses in the app
settings (they persist via `withSavedNet()`), adjust the private domain and the
stub rows to your own services. Ports stay as shipped
(9050/9889/8443–8446/5353/9051).

## Layout

```
src/io/github/veerway/    application code in layers (47 files: 42 .kt + 5 .java)
  core/         Config, Rules, RulesBuiltin, Ip, DnsResolver, Log, RemoteSettings — no android.*
  domain/       model, repository interfaces, use cases, autopilot/notification decisions
  data/         gateway implementations (settings fetch, bridges, service gateways)
  presentation/ MainViewModel, UiState, StringProvider
  transport/    Socks5, WebtunnelProxy, tor process management, HealthCheck, SNI parsing
  tunnel/       FlowHandler — the TCP/UDP state machine
  service/      TunnelService, AutoPilot, TransitionNotifier
  ui/           MainActivity + Compose screens (Material 3, 4 tabs)
src/org/torproject/jni/   JNI stub for the tor-android AAR — vendored, stays Java
test/                     three runners (Test, UnitTest, UiTest) + live probes; never in classes.dex
assets/                   rules.json (248 rules: 238 domain suffixes + 10 Telegram IPv4 CIDR),
                          stubs.json (14 host->IP rows)
res/                      launcher icon + layout
manifest.xml              Android manifest (single source of truth for the version)
gradle/                   version catalog (gradle/libs.versions.toml) + wrapper
build.sh                  Gradle-free fallback build: javac -> d8 -> aapt2 -> zipalign -> apksigner
```

## Docs

- `docs/ARCHITECTURE.md` — module map, data flow, threading model, the invariants
  the oracle protects.
- `docs/RESEARCH-TRANSPORTS.md` — why the transport stack looks like this
  (no obfs4/webtunnel in the shipped tor builds), with sources.

## Build

Two build paths produce the same app from the same inputs; both start from the
same bootstrap. `manifest.xml` is parsed by both, so namespace, SDK levels and
version are never duplicated.

### Gradle path (standard publishing build)

```bash
./scripts/bootstrap.sh                        # one-time (shared with the script path)
./scripts/gradle.sh assembleRelease           # -> build/outputs/apk/release/veerway-release.apk
```

`scripts/gradle.sh` is the host-friendly entry point (no JDK/SDK env needed): it
resolves a working nix toolchain via `scripts/nix-gradle.sh`, assembles a minimal
SDK at `build-tools/gradle-sdk/` from the bootstrap outputs, and execs
`./gradlew`. AGP and the dependency versions are pinned in
`gradle/libs.versions.toml`; Gradle state lives in `./.gradle` (gitignored).

Signing for publishing comes from the environment (a gitignored keystore), never
from files in the repo:

| Env var | Meaning |
|---|---|
| `VEERWAY_KEYSTORE` | path to the release keystore (`.jks`) |
| `VEERWAY_STORE_PASSWORD` | keystore password — required when `VEERWAY_KEYSTORE` is set |
| `VEERWAY_KEY_ALIAS` | key alias (defaults to `veerway`) |
| `VEERWAY_KEY_PASSWORD` | key password — required when `VEERWAY_KEYSTORE` is set |

With `VEERWAY_KEYSTORE` set, both passwords must be explicit: both build paths
fail fast on a missing one instead of trying the well-known `veerway` dev
password (that default belongs to the throwaway dev keystore only).

Without those vars a throwaway debug key is auto-generated under `build/` (dev
builds only — regenerate before any public release).

Keeping the pinned versions fresh: `scripts/deps-refresh.py` bumps the catalog's
androidx / kotlin versions to the latest **stable** releases from Maven metadata
(`--apply` writes, no flag = dry-run). Every run - and `--check` standalone -
also verifies the catalog against the `scripts/compose-deps.sh` pins of the
Gradle-less path: the two pin sets must agree or the check fails. The tor JNI
library is pinned by `TOR_VER` in `scripts/bootstrap.sh`, not via the catalog;
`--latest` stages the newest release for a conscious upgrade.

### Script path (Gradle-less fallback)

No Gradle, no JDK on the host. Kotlin is compiled on the host with `nix-shell -p
kotlin`, everything else runs in Docker:

```bash
./scripts/bootstrap.sh         # one-time: SDK tools, android.jar, kotlin, compose jars, tor
./build.sh                     # -> dist/veerway.apk
```

Pipeline: `scripts/kotlinc.sh` (host `kotlinc`) -> `javac` in `amazoncorretto:17`
against `build-tools/android-37/android.jar` -> `d8` (production classes +
kotlin-stdlib + the compose/androidx closure) -> `aapt2 compile/link` (`--version-code/
--version-name` from `manifest.xml`) -> `jar` (inserts `classes.dex` and
`lib/arm64-v8a/libtor.so`) -> `zipalign -p 4` -> `apksigner sign`.

Requirements on the build machine: `bash`, `curl`, `python3`, `sha1sum`,
`sha256sum`, `tar`, `docker`, `nix-shell` — everything else is staged by
`scripts/bootstrap.sh`.

### Signing and verification

Publication builds are signed with the project's release key. In CI the key is
supplied through the repository secrets `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`
and `KEY_PASSWORD` (set on the GitHub repository — they are never committed).
Locally, set the `VEERWAY_KEYSTORE` environment variables from the table above.

If `KEYSTORE_BASE64` is empty (a fresh clone, or a secret accidentally removed),
CI does **not** create a GitHub Release on a `v*` tag push: the run fails loudly,
the artifact is renamed `veerway-<versionName>-<versionCode>-dev.apk`, and the
job summary flags it as a dev build. Locally, the Gradle path falls back to the
throwaway dev keystore under `build/` (same well-known dev credentials as
`build.sh`); the build prints a loud warning, and local dev builds are
intentionally dev-signed and never published.

Verify an APK before trusting it:

```bash
apksigner verify --print-certs veerway-<versionName>-<versionCode>.apk
```

Compare the printed certificate with the publication certificate:

- Publication certificate SHA-256 fingerprint: _placeholder — to be filled in by
  the repository owner_.

## Test oracle

The shipped tests must print **ALL PASS** (`./scripts/check.sh` prints the measured
`PASS` count, so this doc never carries a stale number):

```bash
./scripts/oracle.sh
```

It compiles `src/**/*.java` and `test/*.java` (globbed — a new test file is never
silently skipped) plus `test/*.kt` via `scripts/test-kotlinc.sh`, and runs three
runners: `Test` (SNI parsing, route lookups, `switchy.action` import, IPv4 header
math, webtunnel upgrade validation, bridge-line parsing, torrc generation, DNS
replies), `UnitTest` (domain/data seams) and `UiTest` (presentation seam driven
through pure domain fakes). Live probes (`TorTest`, `TpwsProbe`, `DnsProbe`) are
compiled but only run by `build.sh` step 3, which is opt-in via
`LIVE_DIAGNOSTICS=1`: the default release build skips it, because the probes need
a reachable tor/tpws on the build host and must not gate packaging. Every fix is
accompanied by a regression case.

**Log-window rule:** `Log` (`src/io/github/veerway/core/Log.kt`) is an undated ring
of the last **300** lines, so a check that reads `Log.dump()` sees a window, not the
whole run. Never assert that a string is **absent** from `Log.dump()` unless the
captured window is provably shorter than ~100 lines: eviction can make such a check
pass by accident. State the bound in a comment beside the absence assertion, or make
the assertion positive.

Lint gate (`javac -Xlint:all` over every source and test file, `kotlinc -Werror`
for every `.kt`; must print `LINT CLEAN`):

```bash
./scripts/lint.sh
```

All three gates in one command (`./scripts/check.sh` = oracle, then lint, then
`./build.sh`; stops at the first failing gate, prints `CHECK: ALL PASS` when all
three pass):

```bash
./scripts/check.sh
```

## External dependencies (fetched automatically, deliberately not in git)

`scripts/bootstrap.sh` obtains **everything** a fresh clone needs; every download is
checksum-verified and the script is idempotent (re-runs skip what is already staged,
and re-fetch only when a tracked upstream moved to a newer version):

```bash
./scripts/bootstrap.sh             # fetch/refresh everything
./scripts/bootstrap.sh --offline   # no network: only verify existing outputs are present
./scripts/bootstrap.sh --force     # re-download even if unchanged
./scripts/bootstrap.sh --latest     # stage the newest tor-android instead of the pinned TOR_VER
```

| Artifact | Size | Source | Version policy |
|---|---|---|---|
| `build-tools/android-14/{aapt2,d8,zipalign,apksigner}` | ~60 MB zip | SDK **build-tools 34.0.0** (`build-tools_r34-linux.zip`, `dl.google.com`) | **pinned**, SHA1 from Google's repository manifest; bump together with the platform below |
| `build-tools/android-37/android.jar` | 44 MB | SDK **platform-37.2_r02** — manifest targets API 37 | **pinned**, SHA1 as above |
| `build-tools/kotlin/` (kotlin-stdlib, compose compiler plugin) | ~2 MB | nix kotlin closure (`scripts/nix-kotlin.sh` resolves a working nixpkgs reference) | **latest-at-build** (follows the host's nixpkgs channel); the resolved kotlinc version and nixpkgs tree are recorded in `build-tools/.bootstrap-stamp` |
| `build-tools/compose/` (androidx/compose jars + res) | ~40 MB | `scripts/compose-deps.sh` — google-maven + Maven Central | **pinned** in `scripts/compose-deps.sh`; `scripts/deps-refresh.py` reports the latest stable and checks the two pin sets agree |

| `libs/arm64-v8a/libtor.so` | ~7.5 MB | `jni/arm64-v8a/libtor.so` inside the pinned `info.guardianproject:tor-android` **AAR from Maven Central** | **pinned** (`TOR_VER` in `scripts/bootstrap.sh`), SHA512 from Central's sidecar; `--latest` stages the newest release for a conscious upgrade |
| docker `amazoncorretto:17` | ~200 MB | Docker Hub (`javac`, `java`, `keytool`, `jar` run inside it) | floating `17` tag |
| `build/keystore.jks` | - | generated on first build by `build.sh` | throwaway debug key: regenerate before any public release |

Tor comes from one source: **libtor.so**, the JNI library the app loads in
process (Guardian Project publishes it; the track follows upstream tor stable
and is checksum-verified). The standalone-binary fallback was removed - local tor is the only path.

Tracked in git (part of the test corpus / assets, NOT bootstrapped):
`assets/clienthello.bin`, `assets/rules.json`, `assets/stubs.json`, and the
Gradle wrapper (`gradlew`, `gradle/wrapper/`) — the Gradle distribution itself
is downloaded by the wrapper on first run. No bridge seed ships on purpose
(bridge lines age quickly): the app fills its bridge store from the settings.json
`"bridges"` key and the in-app mirror fetch instead.

If `dl.google.com` is unreachable through the host egress proxy, `fetch` inside
`bootstrap.sh` retries automatically with the proxy bypassed.

## Known limitations

1. UDP is not carried over Tor/tpws/relay (no SOCKS5 UDP ASSOCIATE in tor):
   it is blocked with ICMP type 3 code 13 for routed hosts, NAT-relayed for DIRECT.
   The rules table decides raw-IP UDP too, so only a DIRECT verdict carries UDP.
2. IPv6 is intentionally blocked (`fd00::1/64` + `::/0`, ICMPv6 type 1 code 1).
3. MTU/MSS are hard-coded (1400/1360); PMTU and IP fragments are not handled.
4. The webtunnel handshake is hand-written (see `docs/RESEARCH-TRANSPORTS.md` for
   why, and what replacing it would take).
5. `libtor`'s `runMain()` is one-shot per process: after it returns once, local
   tor cannot be started again until the app process is restarted (the public
   SNI relay still works).
6. `libs/` ships `arm64-v8a` only — on 32-bit devices the local tor is unavailable.

## License

MIT — see [LICENSE](LICENSE).