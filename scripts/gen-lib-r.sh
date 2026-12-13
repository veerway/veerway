#!/usr/bin/env bash
# qva-df9r: R classes of the androidx closure. The compiled androidx code references R classes
# of THEIR OWN packages (androidx.customview.poolingcontainer.R$id etc.) - in AGP they are generated
# by the builder for each library AAR; here gen-r.sh makes R only for the app package,
# and the library classes are absent from the dex: the app crashes at startup with NoClassDefFoundError
# (discovered on the first run of the compose build qva-k2md on the device).
#
# Solution: for every package that jar files of the closure reference, generate R.java
# with a stub link: the same set of res-zips (build/res-zips.txt from gen-r.sh) + a stub
# manifest with package=<P>. aapt2 assigns ids identically to the main link - all resources
# merge into one 0x7f table (checked against `aapt2 dump resources`: route_labels=0x7f010000,
# activityAction=0x7f020000 etc.), so the field values match the APK table.
# The package gets a COMBINED set of fields for all table resources (extra fields are harmless,
# and declare-styleable/aapt2 resolves them into int[] correctly).
#
# Output: build/gen/androidx/.../R.java - build.sh compiles them with the same ALL_SRC glob,
# as build/gen, and they end up in the dex together with the app classes.
# Run: after scripts/gen-r.sh (it needs the res-zips) and before javac.
set -euo pipefail
cd "$(dirname "$0")/.."
BT=build-tools/android-14
PJAR=build-tools/android-37/android.jar
OUT=build
test -s "$OUT/res-zips.txt" || { echo "gen-lib-r: run scripts/gen-r.sh first (no $OUT/res-zips.txt)" >&2; exit 1; }

# 1) packages that the closure jars reference as L<pkg>/R$<kind>; (the constant pool of class files;
#    in CONSTANT_Class the name is stored without the L/ wrapper - the Regex catches both forms)
PKGS=$(python3 - <<'EOF'
import re, zipfile
pat = re.compile(rb'(?:L)?(androidx/[A-Za-z0-9/_]+)/R\$[A-Za-z]+(?:;)?')
pkgs = set()
with open('build-tools/compose/jars.list') as lst:
    jars = [l.strip() for l in lst if l.strip()]
for jar in jars:
    z = zipfile.ZipFile(jar)
    for n in z.namelist():
        if n.endswith('.class'):
            for m in pat.findall(z.read(n)):
                pkgs.add(m.decode())
print('\n'.join(sorted(pkgs)))
EOF
)
if [ -z "$PKGS" ]; then
  echo "gen-lib-r: no references to androidx R classes found - nothing to generate"
  exit 0
fi

# 2) stub manifests (one per package)
rm -rf "$OUT/gen-lib-stub"
mkdir -p "$OUT/gen-lib-stub"
for P in $PKGS; do
  M=${P//\//.}    # androidx/core -> androidx.core
  printf '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="%s"><uses-sdk android:minSdkVersion="24"/></manifest>' "$M" \
    > "$OUT/gen-lib-stub/$M.xml"
done

# 3) one docker run for all links (starting docker once per package would be expensive)
RES_ZIPS=$(cat "$OUT/res-zips.txt")
docker run --rm -v "$PWD":/work -w /work amazoncorretto:17 bash -c "
  set -e
  for stubxml in $OUT/gen-lib-stub/*.xml; do
    M=\$(basename \"\$stubxml\" .xml)
    $BT/aapt2 link -o $OUT/gen-lib-stub/\$M.apk -I $PJAR --manifest \"\$stubxml\" --java $OUT/gen $RES_ZIPS
  done
"
rm -rf "$OUT/gen-lib-stub"

# 4) self-check: every found package must have its own R.java
for P in $PKGS; do
  test -f "$OUT/gen/$P/R.java" || { echo "gen-lib-r: R.java not generated for $P" >&2; exit 1; }
done
echo "gen-lib-r: R.java ready for $(echo "$PKGS" | wc -l) androidx packages"