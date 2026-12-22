#!/usr/bin/env bash
# Stage the Compose (Material 3) + AndroidX jar closure for the Gradle-less build.
#
# Why this exists: the d8 build has no dependency manager. Compose UI code needs the
# androidx jars on kotlinc's -cp (and in d8's input) just like kotlin-stdlib does.
# dl.google.com is blocked by this host's egress proxy, so google artifacts come from
# the Aliyun mirror of google maven; pure-JVM artifacts (kotlinx) from Maven Central.
#
# Output (all cached under build-tools/compose/, never in git, like build-tools/kotlin):
#   jars/plugins/              (unused: the compose compiler plugin comes from the nix closure)
#   jars/androidx/*.jar        one classes.jar per AAR (+ plain jars as-is)
#   res/<artifact>/            any res/ inside an AAR (aapt2 input), if any
#   jars.list                  every jar path, one per line (kotlinc.sh/lint.sh/build.sh read it)
#   res.list                   every res dir, one per line
#
# Re-run is idempotent: cached files are never re-downloaded. Delete build-tools/compose
# to force a refresh (e.g. after a version bump below).
#
# Checksum verification + version-bump procedure:
#   Every staged file is checksum-verified before the build consumes it, cache hits
#   included. The SEED artifacts (the version variables below) are pinned in
#   scripts/compose-deps.sha256 - a mismatch is a hard fail. Transitive artifacts
#   are verified against the sha256 sidecars the repositories publish next to them
#   (canonical source preferred; a mirror-only checksum logs a warning; an old
#   artifact without a sha256 sidecar falls back to sha1). To bump a version:
#     1. change the version variables below;
#     2. delete the stale cache entries (or all of build-tools/compose);
#     3. run ./scripts/compose-deps.sh - it fails and prints a ready "<sha256>  <key>"
#        line for every seed artifact whose pin is missing or stale;
#     4. paste those lines into scripts/compose-deps.sha256 and re-run to green.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=build-tools/compose
mkdir -p "$OUT"

COMPOSE_VER=1.13.1        # compose runtime/ui/foundation family
M3_VER=1.5.0              # material3 paired with the compose family above
ACTIVITY_VER=1.13.0
LIFECYCLE_VER=2.11.1
COROUTINES_VER=1.11.0

# compose-deps: the compose compiler plugin is NOT staged here: the nix kotlin closure
# ships lib/compose-compiler-plugin.jar matching the exact kotlinc version (the Maven
# -embeddable shade needs kotlin-compiler-embeddable's shaded intellij, which plain kotlinc
# does not have). kotlinc.sh stages it next to kotlin-stdlib.jar instead.

python3 scripts/compose_deps.py \
  --out "$OUT" \
  --compose "$COMPOSE_VER" --m3 "$M3_VER" --activity "$ACTIVITY_VER" \
  --lifecycle "$LIFECYCLE_VER" --coroutines "$COROUTINES_VER"

echo "compose-deps: $(wc -l < "$OUT/jars.list") jars, $(wc -l < "$OUT/res.list" 2>/dev/null || echo 0) res dirs"