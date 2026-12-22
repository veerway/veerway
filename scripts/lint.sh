#!/usr/bin/env bash
# Compile every source and test file and fail on any warning in our own code:
# javac -Xlint:all (docker) for the .java, kotlinc -Werror (host, nix-shell) for the .kt.
# The .java sources are handed to kotlinc too (it parses them for signatures, emits no
# .class), so a .kt may reference a Java class; javac then compiles the .java with
# build/classes-kotlin on -cp, so a Java caller may reference a Kotlin class.
# Two tolerated javac lines, both toolchain artifacts, not our code:
#   - android.jar references the androidx RequiresPermission annotation, which is not on
#     the classpath of a Gradle-less javac build;
#   - kotlinc's @Metadata annotation on build/classes-kotlin/*.class, because kotlin-stdlib
#     is not on javac's classpath (only the annotation is unresolvable; the runtime stdlib
#     is bundled into classes.dex by build.sh).
# The .kt pass gains the compose compiler plugin, -jvm-target 11 and the
# androidx/compose jar closure (scripts/compose-deps.sh), exactly like scripts/kotlinc.sh.
# Test/*.kt join the -Werror kotlinc pass (scripts/test-kotlinc.sh -Werror).
# The last test/*.java (Test.java) migrated to Kotlin, so the javac -Xlint:all
# pass now covers only the remaining .java sources - src/org/torproject/jni/TorService.java
# and the generated build/gen R.java - plus any future test/*.java; the guarded glob keeps
# compiling whatever is left and empties itself away when there is none.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=/tmp/veerway-lint.txt
: > "$OUT"
bash scripts/compose-deps.sh > /dev/null
bash scripts/gen-r.sh > /dev/null   # R.java for the -Werror kotlinc pass below
COMPOSE_CP=$(tr '\n' ':' < build-tools/compose/jars.list)
rm -rf build/classes-kotlin          # kotlinc.sh does the same; stale .class must not shadow
# tr: the nix-shell rc file is line-based, so a newline in the file list would run each
# source as a separate command.
mkdir -p build-tools/kotlin
cp -f "$(bash scripts/nix-kotlin.sh --run 'echo "$(dirname "$(command -v kotlinc)")/../lib/compose-compiler-plugin.jar"')" build-tools/kotlin/compose-compiler-plugin.jar
# Nix-kotlin.sh resolves a working nixpkgs reference (plain `nix-shell -p kotlin`
# fails on hosts without a `nixpkgs` channel).
bash scripts/nix-kotlin.sh --run "kotlinc -Werror -jvm-target 11 -Xplugin=build-tools/kotlin/compose-compiler-plugin.jar -cp build-tools/android-37/android.jar:$COMPOSE_CP -d build/classes-kotlin $(find src -name '*.kt' | tr '\n' ' ') $(find build/gen -name '*.java' | tr '\n' ' ') $(find src -name '*.java' | tr '\n' ' ')" > "$OUT" 2>&1 || echo "toolchain invocation failed" >> "$OUT"
# The test-side Kotlin pass (-Werror) compiles test/*.kt against the just-built
# production classes; no .kt -> the script prints a skip line and nothing enters the log.
# build/classes is rebuilt from scratch every run (rm -rf + javac, exactly like
# oracle.sh step 1 does): reusing a present-but-stale build/classes would let the
# test pass compile against production classes that no longer exist and stay green.
# Guard: find -print -quit, NOT `find | grep -q .` - under pipefail an early grep
# exit SIGPIPE-kills find (141) and the whole pass is skipped while lint prints CLEAN.
# The -Werror pass keeps test-kotlinc.sh's default output dir (build/test-kotlin-classes):
# the javac -Xlint pass below reads that same dir, so the two passes cannot diverge.
if [ -n "$(find test -name '*.kt' -print -quit)" ]; then
  docker run --rm -v "$PWD":/work -w /work amazoncorretto:17 bash -c \
    'shopt -s globstar; rm -rf build/classes && mkdir -p build/classes && javac -cp build-tools/android-37/android.jar:build/classes-kotlin -d build/classes src/**/*.java build/gen/**/*.java' >> "$OUT" 2>&1 || echo "toolchain invocation failed" >> "$OUT"
  bash scripts/test-kotlinc.sh -Werror >> "$OUT" 2>&1 || echo "toolchain invocation failed" >> "$OUT"
fi
# shortcut: `|| true` is only for grep -v exiting 1 when nothing survives the filter;
# a missing/failing toolchain writes a marker line that the filter lets through.
{ docker run --rm -v "$PWD":/work -w /work amazoncorretto:17 bash -c '
  shopt -s globstar nullglob
  alljava=(src/**/*.java build/gen/**/*.java test/*.java)
  if (( ${#alljava[@]} )); then
    javac -Xlint:all -cp build-tools/android-37/android.jar:build/classes-kotlin:build/test-kotlin-classes:build-tools/kotlin/kotlin-stdlib.jar:build-tools/compose/androidx-final/kotlinx-coroutines-core-jvm.jar -d /tmp/lint \
      "${alljava[@]}" 2>&1
  fi
' || echo "toolchain invocation failed"; } | grep -vE 'android.jar\(/android/graphics/drawable/Icon.class\)|classes-kotlin/.*Cannot find annotation method' >> "$OUT" || true
if grep -qE 'warning:|error:|failed|not found' "$OUT"; then
  echo "LINT NOT CLEAN"; cat "$OUT"; exit 1
fi
echo "LINT CLEAN"
