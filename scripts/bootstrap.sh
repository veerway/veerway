#!/usr/bin/env bash
# Bootstrap EVERY external build dependency of a fresh git clone, so that
#   git clone <repo> && cd <repo> && ./scripts/bootstrap.sh && ./build.sh
# works end-to-end with zero manual steps. Everything downloaded is checksum-verified.
#
# What is fetched (all outputs are gitignored, see .gitignore):
#   build-tools/android-14/   aapt2/d8/zipalign/apksigner - Android SDK build-tools 34.0.0
#   build-tools/android-37/   android.jar - SDK platform 37.2 r02 (manifest targets API 37)
#   build-tools/kotlin/       kotlin-stdlib.jar + compose-compiler-plugin.jar (nix closure)
#   build-tools/compose/      androidx/compose jar closure (scripts/compose-deps.sh)
#   libs/arm64-v8a/libtor.so  JNI tor library          - Guardian Project tor-android AAR
#                                                        from Maven Central (pinned TOR_VER)
#   docker: amazoncorretto:17 image (javac/jar/keytool/apksigner runs inside it)
#
# Version policy (documented in README, "External dependencies"):
#   - libtor.so (JNI): PINNED to TOR_VER below (info.guardianproject:tor-android), so two
#     builds on different days stage the same binary; checksum from Central's .sha512
#     sidecar. --latest resolves the newest release from the Central metadata for a
#     conscious upgrade - bump TOR_VER afterwards to keep the build reproducible.
#   - kotlin:          LATEST-AT-BUILD via the nixpkgs channel already on the host; the
#     resolved kotlinc version and nixpkgs tree are recorded in the stamp below, so a
#     build can be traced back to the toolchain that produced it.
#   - compose closure: pinned versions in scripts/compose-deps.sh (bump there).
#   - SDK build-tools 34.0.0 and platform 37.2: PINNED (the build scripts and the manifest
#     target level are written against this pair; SHA1s below are from Google's own
#     repository manifest https://dl.google.com/android/repository/repository2-3.xml).
#     Bump both together when the manifest target API changes.
#
# Usage: scripts/bootstrap.sh [--force] [--offline] [--gradle] [--latest]
#   --force    re-download/refresh even when outputs and versions are unchanged
#   --offline  no network; only verify that existing outputs are present
#   --gradle   stage only the dependencies the Gradle path consumes (section 5:
#              libtor.so). Skips the script-path-only sections 0-4
#              (docker image, SDK build-tools, nix kotlin, compose jars) and their
#              host requirements - used by CI (.github/workflows/build.yml).
#   --latest   stage the newest tor-android from the Maven Central metadata instead of
#              the pinned TOR_VER (section 5 only; the pin stays the default).
set -euo pipefail
cd "$(dirname "$0")/.."

CACHE=build-tools/.bootstrap-cache
STAMP=build-tools/.bootstrap-stamp
FORCE=0; OFFLINE=0; GDEPS=0; LATEST=0
# Toolchain identity for the stamp; section 3 fills them, so the --gradle/--offline
# paths that skip it leave them empty and the stamp simply omits the two lines.
KOTLIN_VER=""; NIXPKGS_ID=""
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --offline) OFFLINE=1 ;;
    --gradle) GDEPS=1 ;;
    --latest) LATEST=1 ;;
    *) echo "bootstrap: unknown argument: $arg" >&2; exit 2 ;;
  esac
done

log()  { echo "[bootstrap] $*"; }
die()  { echo "[bootstrap] ERROR: $*" >&2; exit 1; }

# pinned SDK artifacts: URL, sha1, size (from dl.google.com repository2-3.xml, 2026-12-11)
BT_URL="https://dl.google.com/android/repository/build-tools_r34-linux.zip"
BT_SHA1="d6d58e0c6925a9e4d9a541e84cd1f405c2f9d2a9"
PLAT_URL="https://dl.google.com/android/repository/platform-37.2_r02.zip"
PLAT_SHA1="d52b3062af96f7c4dfdca5a479cd1db33ae83762"
AAR_GROUP_PATH="info/guardianproject/tor-android" # Maven Central: libtor.so (JNI)
# pinned tor-android AAR (the version libtor.so is extracted from), Maven Central.
# Bump deliberately: ./scripts/bootstrap.sh --latest prints the newest release, then
# paste it here. The .sha512 sidecar check in section 5 still verifies the download.
TOR_VER="0.4.9.18.1"

mkdir -p "$CACHE"

# --gradle needs only the fetch/verify toolchain (section 5); docker/nix-shell
# are host requirements of the script-path sections 0-4 alone.
REQ_TOOLS="curl python3 sha256sum sha512sum"
[ "$GDEPS" = 1 ] || REQ_TOOLS="$REQ_TOOLS docker sha1sum nix-shell timeout"
for t in $REQ_TOOLS; do
  command -v "$t" >/dev/null 2>&1 || die "$t is required on PATH"
done

# fetch URL DEST: through the configured proxy first; on HTTP failure retry once
# bypassing it (dl.google.com 404s via some egress proxies while direct works).
fetch() {
  local url=$1 dest=$2
  [ -s "$dest" ] && return 0
  if curl -fsSL --retry 3 --connect-timeout 30 -o "$dest.tmp" "$url"; then
    mv "$dest.tmp" "$dest"; return 0
  fi
  rm -f "$dest.tmp"
  log "proxy fetch failed for $url - retrying direct"
  curl --noproxy '*' -fsSL --retry 3 --connect-timeout 30 -o "$dest.tmp" "$url" \
    || die "cannot download $url"
  mv "$dest.tmp" "$dest"
}

verify_sha1()   { echo "$1  $2" | sha1sum   -c --status || die "sha1 mismatch: $2"; }
verify_sha256() { echo "$1  $2" | sha256sum -c --status || die "sha256 mismatch: $2"; }
verify_sha512() { echo "$1  $2" | sha512sum -c --status || die "sha512 mismatch: $2"; }

if [ "$GDEPS" = 1 ]; then
  log "--gradle: skipping script-path sections 0-4 (docker image, SDK build-tools, kotlin nix, compose closure)"
else

# ---------- 0. docker image (javac/jar/keytool run inside it) ----------
log "docker image amazoncorretto:17"
if ! docker image inspect amazoncorretto:17 >/dev/null 2>&1; then
  [ "$OFFLINE" = 1 ] && die "amazoncorretto:17 image missing and --offline given"
  docker pull amazoncorretto:17 >/dev/null || die "docker pull amazoncorretto:17 failed"
fi

# ---------- 1. SDK build-tools 34.0.0 (aapt2/d8/zipalign/apksigner) ----------
log "SDK build-tools 34.0.0"
if [ ! -x build-tools/android-14/aapt2 ] || [ ! -x build-tools/android-14/d8 ] \
   || [ ! -x build-tools/android-14/zipalign ] || [ ! -x build-tools/android-14/apksigner ]; then
  [ "$OFFLINE" = 1 ] && die "build-tools/android-14 incomplete and --offline given"
  fetch "$BT_URL" "$CACHE/build-tools_r34-linux.zip"
  verify_sha1 "$BT_SHA1" "$CACHE/build-tools_r34-linux.zip"
  rm -rf build-tools/android-14
  python3 - "$CACHE/build-tools_r34-linux.zip" <<'PY'
import sys, zipfile, stat, os
z = zipfile.ZipFile(sys.argv[1])
z.extractall("build-tools")
# restore exec bits (python zipfile keeps them, but be explicit for the CLI tools)
root = "build-tools/android-14"
for name in os.listdir(root):
    p = os.path.join(root, name)
    if os.path.isfile(p):
        os.chmod(p, 0o755)
PY
else
  log "build-tools/android-14 present - skipped"
fi

# ---------- 2. SDK platform 37.2 android.jar ----------
log "SDK platform 37.2 (android.jar)"
if [ ! -s build-tools/android-37/android.jar ]; then
  [ "$OFFLINE" = 1 ] && die "build-tools/android-37/android.jar missing and --offline given"
  fetch "$PLAT_URL" "$CACHE/platform-37.2_r02.zip"
  verify_sha1 "$PLAT_SHA1" "$CACHE/platform-37.2_r02.zip"
  mkdir -p build-tools/android-37
  python3 - "$CACHE/platform-37.2_r02.zip" <<'PY'
import sys, zipfile, shutil
z = zipfile.ZipFile(sys.argv[1])
with z.open("android-37.2/android.jar") as src, open("build-tools/android-37/android.jar", "wb") as dst:
    shutil.copyfileobj(src, dst)
PY
else
  log "build-tools/android-37/android.jar present - skipped"
fi

# ---------- 3. kotlin toolchain (nix closure) ----------
log "kotlin (nix-shell -p kotlin)"
if [ "$OFFLINE" = 1 ]; then
  [ -s build-tools/kotlin/kotlin-stdlib.jar ] || die "build-tools/kotlin/kotlin-stdlib.jar missing and --offline given"
  [ -s build-tools/kotlin/compose-compiler-plugin.jar ] || die "build-tools/kotlin/compose-compiler-plugin.jar missing and --offline given"
else
  mkdir -p build-tools/kotlin
  # One nix-shell run answers both the jar dir and the compiler version: a second run
  # would pay the closure resolution again on a cold host.
  KOTLIN_INFO=$(bash scripts/nix-kotlin.sh --run 'echo "$(dirname "$(command -v kotlinc)")/../lib"; kotlinc -version 2>&1 | head -1 | sed "s/^info: //" || true')
  KLIB=$(printf '%s\n' "$KOTLIN_INFO" | sed -n 1p)
  KOTLIN_VER=$(printf '%s\n' "$KOTLIN_INFO" | sed -n 2p)
  cp -f "$KLIB/kotlin-stdlib.jar" build-tools/kotlin/kotlin-stdlib.jar
  cp -f "$KLIB/compose-compiler-plugin.jar" build-tools/kotlin/compose-compiler-plugin.jar
  # The host nixpkgs channel floats, so the stamp has to name the tree that actually
  # produced the compiler: the reference scripts/nix-kotlin.sh resolved (its cache in
  # build/), evaluated the same way it resolved it. Asking <nixpkgs> inside the shell
  # would answer from NIX_PATH and can name a different tree than the -I override the
  # wrapper fell back to.
  NIXPKGS_REF=$(cat build/.nix-kotlin-flags 2>/dev/null || true)
  NIXPKGS_ID=$(nix-instantiate ${NIXPKGS_REF:+-I "$NIXPKGS_REF"} --eval -E 'builtins.toString <nixpkgs>' 2>/dev/null | tr -d '"' || true)
  # name the revision too when the tree carries one (channel checkouts do, flake sources need not)
  if [ -n "$NIXPKGS_ID" ]; then
    NIXPKGS_REV=$(cat "$NIXPKGS_ID/.git-revision" 2>/dev/null || true)
    [ -n "$NIXPKGS_REV" ] && NIXPKGS_ID="$NIXPKGS_ID (rev $NIXPKGS_REV)"
  fi
  log "  ${KOTLIN_VER:-kotlin version unavailable}"
  [ -n "$NIXPKGS_ID" ] && log "  nixpkgs $NIXPKGS_ID"
fi

# ---------- 4. compose/androidx jar closure ----------
log "compose/androidx closure (scripts/compose-deps.sh)"
if [ "$OFFLINE" = 1 ]; then
  [ -s build-tools/compose/jars.list ] || die "build-tools/compose/jars.list missing and --offline given"
  [ -s build-tools/compose/res.list ] || die "build-tools/compose/res.list missing and --offline given"
else
  bash scripts/compose-deps.sh || die "compose-deps failed"
fi

fi # end of sections 0-4 guard ([ "$GDEPS" = 1 ] skips them)

# ---------- 5. libtor.so (JNI) from the pinned tor-android AAR on Maven Central ----------
log "libtor.so (Guardian Project tor-android AAR $TOR_VER, Maven Central)"
if [ "$OFFLINE" = 1 ]; then
  [ -s libs/arm64-v8a/libtor.so ] || die "libs/arm64-v8a/libtor.so missing and --offline given"
else
  if [ "$LATEST" = 1 ]; then
    # Conscious upgrade path: take the newest release from the Central metadata instead
    # of the pin. A cached metadata file must not answer for it (fetch() short-circuits
    # on an existing file), so drop it before resolving.
    rm -f "$CACHE/tor-android-metadata.xml"
    fetch "https://repo1.maven.org/maven2/$AAR_GROUP_PATH/maven-metadata.xml" "$CACHE/tor-android-metadata.xml"
    AAR_VER=$(python3 - "$CACHE/tor-android-metadata.xml" <<'PY'
import re, sys
txt = open(sys.argv[1]).read()
m = re.search(r"<latest>([^<]+)</latest>", txt)
if m:
    print(m.group(1).strip())
else:
    vers = re.findall(r"<version>([^<]+)</version>", txt)
    if not vers:
        sys.exit("bootstrap: no versions in tor-android metadata")
    print(vers[-1].strip())
PY
)
    [ -n "$AAR_VER" ] || die "could not resolve latest tor-android version"
    log "--latest: newest on Central is tor-android $AAR_VER (pin is $TOR_VER) - bump TOR_VER to keep the build reproducible"
  else
    AAR_VER="$TOR_VER"
  fi
  LIBTOR_MARK="$CACHE/libtor-version"
  if [ "$FORCE" = 1 ] || [ ! -f "$LIBTOR_MARK" ] \
     || [ "$(cat "$LIBTOR_MARK")" != "$AAR_VER" ] || [ ! -s libs/arm64-v8a/libtor.so ]; then
    AAR="$CACHE/tor-android-$AAR_VER.aar"
    # fetch() short-circuits on an existing file: drop the cache under --force or nothing re-downloads.
    [ "$FORCE" = 1 ] && rm -f "$AAR" "$AAR.sha512"
    fetch "https://repo1.maven.org/maven2/$AAR_GROUP_PATH/$AAR_VER/tor-android-$AAR_VER.aar" "$AAR"
    if fetch "https://repo1.maven.org/maven2/$AAR_GROUP_PATH/$AAR_VER/tor-android-$AAR_VER.aar.sha512" "$AAR.sha512"; then
      verify_sha512 "$(cat "$AAR.sha512" | tr -d '[:space:]')" "$AAR"
    else
      die "no .sha512 sidecar on Central for tor-android-$AAR_VER.aar"
    fi
    mkdir -p libs/arm64-v8a
    python3 - "$AAR" <<'PY'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
with z.open("jni/arm64-v8a/libtor.so") as src, open("libs/arm64-v8a/libtor.so", "wb") as dst:
    n = 0
    while True:
        b = src.read(1 << 20)
        if not b:
            break
        dst.write(b); n += len(b)
print(f"[bootstrap]   libs/arm64-v8a/libtor.so: {n} bytes")
PY
    echo "$AAR_VER" > "$LIBTOR_MARK"
    log "libtor.so staged from tor-android $AAR_VER"
  else
    log "libtor.so already staged from tor-android $(cat "$LIBTOR_MARK") - skipped"
  fi
fi

# ---------- 6. stamp ----------
{
  echo "build-tools=34.0.0 (sha1 $BT_SHA1)"
  echo "platform=37.2_r02 (sha1 $PLAT_SHA1)"
  # Resolved version when section 5 ran (--latest may differ from the pin), else the
  # version libtor.so was staged from.
  echo "tor-android=${AAR_VER:-$(cat "$CACHE/libtor-version" 2>/dev/null)} (pin $TOR_VER)"
  [ -n "$KOTLIN_VER" ] && echo "kotlin=$KOTLIN_VER"
  [ -n "$NIXPKGS_ID" ] && echo "nixpkgs=$NIXPKGS_ID"
  echo "date=$(date -u +%FT%TZ)"
} > "$STAMP"
log "done - stamp: $STAMP"
cat "$STAMP" | sed 's/^/[bootstrap]   /'