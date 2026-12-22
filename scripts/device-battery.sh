#!/usr/bin/env bash
# Host-side runner for the on-device verification battery.
#
# All fixes whose host halves are closed, including the cancel-race fix, still need the reference phone to verify their device-visible
# effects. The phone is reached over adb; if wireless adb is not listening, the
# subcommands fail fast with a hint instead of hanging.
#
# Usage:
#   scripts/device-battery.sh check            # adb up + phone reachable (bounded, ~30 s)
#   scripts/device-battery.sh build            # rebuild dist/veerway.apk at current HEAD
#   scripts/device-battery.sh install          # adb install -r --no-incremental
#   scripts/device-battery.sh capture <secs>   # bounded logcat capture to /tmp/veerway-verify-logcat.log
#   scripts/device-battery.sh tombstones       # newest tombstone + FORTIFY/SIGABRT grep
#   scripts/device-battery.sh fds              # /proc/<pid>/fd census (needs the app running)
#   scripts/device-battery.sh checklist        # print the manual tap battery (run it in the
#                                              #   UI while `capture` is recording)
#
# Rules this script follows: never `adb kill-server`/`pkill`; every adb call is bounded
# by `timeout`; no long-running server is left behind (capture runs under `timeout`).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ADB="${ROOT}/emu/sdkroot/platform-tools/platform-tools/adb"
PHONE_LAN="${PHONE_LAN:-192.0.2.128:5555}"  # set to YOUR device's wireless-adb address:port
LOG="/tmp/veerway-verify-logcat.log"
TOMB="/tmp/veerway-verify-tombstones.txt"

need_adb() {
    [ -x "$ADB" ] || { echo "adb not found at $ADB"; exit 1; }
}

connected() {
    # Returns 0 when at least one device is 'device' (not offline/unauthorized).
    "$ADB" devices | awk 'NR>1 && $2=="device" {found=1} END {exit !found}'
}

reach() {
    need_adb
    "$ADB" start-server >/dev/null 2>&1 || true
    if connected; then echo "phone reachable: $($ADB devices | awk 'NR>1 && $2=="device"{print $1}')"; return 0; fi
    echo "no device yet; trying adb connect $PHONE_LAN ..."
    timeout 15 "$ADB" connect "$PHONE_LAN" >/dev/null 2>&1 || true
    if connected; then echo "phone reachable via $PHONE_LAN"; return 0; fi
    echo "FAIL: phone unreachable (adb TCP refused / not authorized)." >&2
    echo "Hint: on the reference device enable Developer options -> Wireless debugging, or plug USB" >&2
    echo "      and 'adb usb'; then re-run: scripts/device-battery.sh check" >&2
    return 1
}

cmd="${1:-help}"
case "$cmd" in
  check)
    reach
    ;;
  build)
    echo "HEAD: $(git -C "$ROOT" log --oneline -1)"
    echo "NOTE: dist/veerway.apk on disk is STALE until this step runs (the shipped"
    echo "      artifact was built at 4f25934 and does not contain 79bfaf6)."
    cd "$ROOT"
    # No VERSION_CODE/VERSION_NAME override: build.sh takes both from manifest.xml
    # (single source of truth). A hard-coded pair here made Android reject the
    # install as a downgrade once the manifest versionCode passed the hard-coded one.
    timeout 560 ./build.sh
    ls -l dist/veerway.apk
    sha1sum dist/veerway.apk
    ;;
  install)
    reach
    [ -f dist/veerway.apk ] || { echo "no dist/veerway.apk — run: scripts/device-battery.sh build"; exit 1; }
    # Rule: ALWAYS --no-incremental (incremental path produced half-written installs).
    timeout 300 "$ADB" install -r --no-incremental dist/veerway.apk
    ;;
  capture)
    reach
    secs="${2:-600}"
    echo "capturing logcat for ${secs}s into $LOG — perform the checklist taps NOW."
    echo "stop early with Ctrl-C; the capture is self-terminating."
    timeout "$secs" "$ADB" logcat -c || true
    timeout "$secs" "$ADB" logcat -v threadtime > "$LOG" || true
    echo "capture ended. Quick scan:"
    grep -nE "SIGABRT|FORTIFY|tunnel: built|VPN остановлен|post-stop:|bootstrap 100" "$LOG" | tail -40 || true
    ;;
  tombstones)
    reach
    {
      echo "== newest /data/tombstones =="
      timeout 20 "$ADB" shell 'ls -lt /data/tombstones 2>/dev/null | head -5' || true
      echo "== FORTIFY/SIGABRT in the capture =="
      grep -nE "SIGABRT|FORTIFY|tor_cond_wait|pthread_mutex_lock" "$LOG" 2>/dev/null | tail -20 || echo "(no $LOG or no hits)"
    } | tee "$TOMB"
    ;;
  fds)
    reach
    echo "sampling /proc/<pid>/fd every 10s x 12 (fd census):"
    for i in $(seq 1 12); do
      n=$(timeout 10 "$ADB" shell 'pidof io.github.veerway' | tr -d '\r' || true)
      if [ -n "$n" ]; then
        echo "t=${i} pid=$n fds=$(timeout 10 "$ADB" shell "ls /proc/$n/fd 2>/dev/null | wc -l" | tr -d '\r')"
      else
        echo "t=${i} app not running"
      fi
      sleep 10
    done
    ;;
  checklist)
    cat <<'CHK'
=== Manual battery (run taps in the app UI while `capture` records) ===

PRE: fresh install (install subcommand, --no-incremental), phone on cellular (Wi-Fi off,
     as on 2026-12-05), DIAG panel open.

1. Port half of the front — libtor up, NO tunnel:
   - Connect, let "local Tor is coming up" reach bootstrap 100%, then Disconnect the
     TUNNEL only if the UI distinguishes it; otherwise note the bound port from AutoPilot logs.
   - Tap "Check connection to Tor" and "Diag." - both must name the port libtor
     ACTUALLY bound (TorManager.localSocksPort()), NOT a hard 9050, whenever the bound
     port differs. Log grep: "tor 127.0.0.1:<port>".
2. ANR fix + post-stop observability:
   a. Tap Disconnect, then within ~2 s tap Connect again. Expected: "VPN stopped"
      must NOT land after «tunnel: built»; the tunnel must SURVIVE the
      superseding connect (libtor staying startable is the harder guarantee, accept the
      re-run on «tunnel up» alone).
   b. Read the «post-stop: 127.0.0.1:<port> released|STILL BOUND|UNKNOWN (probe timed
      out)» line in the capture (rootless ss -ltnp cannot read it on device).
   c. Auto-mode: the button label must flip in refresh() (not stay stale) during the
      worker's stop wait.
3. Front-holdover calibration (cellular):
   - Watch a real front flap: does SLOW_RETRY_MAX=12 + 5 s backoff give up at the right
     moment ("holding bridge: slow reconnect" -> capped give-up)?
   - Is 198.51.100.1:9050 reachable on cellular at all? (AutoPilot public-relay probe; if
     never, the fix is a different public front, not the probe.)
   - Does the 3 s holdover probe keep the Connect tap inside the input budget (no ANR)?
4. Watch item — manual stop AFTER a restart:
   - Stop the tunnel, start it again (second runMain), then manual Disconnect. Capture
     must stay free of "FORTIFY: pthread_mutex_lock called on a destroyed mutex" /
     SIGABRT. On any hit: run `tombstones` and `fds` subcommands, keep $LOG.
5. [original battery] Telegram latency, CIDR merge 248, runMain-once guard, probe states,
   UDP reality - spot-check each in the DIAG panel against the log lines.

POST: `capture` prints the scan; `tombstones` for crash evidence. Record findings as a
dated note in the verification ticket and, where a fix is proven good, reference it there.
CHK
    ;;
  *)
    sed -n '3,20p' "$0"
    exit 1
    ;;
esac