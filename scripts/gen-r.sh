#!/usr/bin/env bash
# Compile every resource dir (app res/ + the androidx AAR res dirs) and generate
# R.java into build/gen via `aapt2 link --java`. Needed BEFORE kotlinc.sh/javac/lint/oracle
# because MainActivity.kt and TunnelService.kt now reference R.string.*. One docker run
# for the whole job (37 androidx res dirs -> 37 separate docker starts would be slow).
# Output consumed by:
#   - build/gen/io/github/veerway/R.java  (kotlinc parses it for symbol resolution,
#     javac compiles it into build/classes -> classes.dex)
#   - build/res-zips.txt                    (space-separated res zip paths for build.sh link)
set -euo pipefail
cd "$(dirname "$0")/.."
BT=build-tools/android-14
PJAR=build-tools/android-37/android.jar
OUT=build
# compose res dirs must be staged before aapt2 can merge them (idempotent, offline after 1st run)
bash scripts/compose-deps.sh > /dev/null
docker run --rm -v "$PWD":/work -w /work amazoncorretto:17 bash -c "
  set -e
  # Cleanup runs INSIDE the container, not on the host: on a rootful CI docker
  # daemon aapt2 creates build/gen/... owned by root, and the CI user that
  # re-runs this gate (lint.sh calls gen-r.sh again) cannot rm root-owned dirs
  # it does not own - a host-side rm died with EPERM on CI runs #12/13. The
  # container uid (root on a rootful daemon, the invoking user on the host's
  # rootless docker, which maps container root to it and hides the problem)
  # owns what it creates and can always delete it.
  rm -rf $OUT/gen $OUT/res.zip $OUT/res-*.zip $OUT/gen.apk
  mkdir -p $OUT/gen
  $BT/aapt2 compile --dir res -o $OUT/res.zip
  ZIPS='$OUT/res.zip'
  if [ -s build-tools/compose/res.list ]; then
    while IFS= read -r rdir; do
      [ -z \"\$rdir\" ] && continue
      rz='$OUT/res-'\$(basename \"\$rdir\").zip
      $BT/aapt2 compile --dir \"\$rdir\" -o \"\$rz\"
      ZIPS=\"\$ZIPS \$rz\"
    done < build-tools/compose/res.list
  fi
  $BT/aapt2 link -o $OUT/gen.apk -I $PJAR --manifest manifest.xml -A assets --java $OUT/gen \$ZIPS
  echo \"\$ZIPS\" > $OUT/res-zips.txt
  # aapt2 creates the generated package dirs (build/gen/io/...) with mode 0750.
  # On a rootful CI docker daemon they are owned by root, so the CI user that
  # runs the gates cannot traverse them and the test below fails on a silent
  # permission error (the host's rootless docker maps container root to the
  # invoking user, which hides this - the gate was only ever green there).
  # The container root owns what it created, so the chmod must run IN here,
  # not on the host: a host-side chmod on root-owned dirs fails with EPERM for
  # the CI user. Files are already 0644; a+rX only opens up the directories.
  chmod -R a+rX $OUT/gen
"
test -f "$OUT/gen/io/github/veerway/R.java"
echo "gen-r: R.java + $(wc -w < $OUT/res-zips.txt) res zips ready"