#!/usr/bin/env bash
# qva-p7xn: compile every resource dir (app res/ + the androidx AAR res dirs) and generate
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
rm -rf "$OUT/gen" "$OUT/res.zip" "$OUT"/res-*.zip
mkdir -p "$OUT/gen"
docker run --rm -v "$PWD":/work -w /work amazoncorretto:17 bash -c "
  set -e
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
"
test -f "$OUT/gen/io/github/veerway/R.java"
echo "gen-r: R.java + $(wc -w < $OUT/res-zips.txt) res zips ready"