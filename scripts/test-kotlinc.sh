#!/usr/bin/env bash
# qva-7ndu: test-side kotlinc. test/*.kt compile into build/test-kotlin-classes (host,
# nix-shell kotlinc) - deliberately NOT through scripts/kotlinc.sh, because
# build/classes-kotlin is a d8 input in build.sh and a compiled test class must never
# reach the production classes.dex.
#
# Order dependency: build/classes (javac output of src/**/*.java) and
# build/classes-kotlin (kotlinc.sh output) must exist before this runs - the Kotlin
# tests call both the Kotlin and the Java production classes, and kotlinc reads
# compiled .class from -cp just fine.
#
# Extra kotlinc flags can be passed as arguments (lint.sh uses -Werror).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${TEST_KOTLINC_OUT:-build/test-kotlin-classes}
KT=$(find test -name '*.kt' | tr '\n' ' ')
if [ -z "$KT" ]; then echo "test-kotlinc: no .kt test sources - skipping"; exit 0; fi
rm -rf "$OUT"
mkdir -p "$OUT"
STDLIB=build-tools/kotlin/kotlin-stdlib.jar
COROUTINES=build-tools/compose/androidx-final/kotlinx-coroutines-core-jvm.jar
# qva-9207: MainViewModel is now an androidx.lifecycle.ViewModel; the test compile needs
# the vendor jar to resolve the superclass (UiTest drives ViewModelStore teardown on it).
VMDIST=build-tools/compose/androidx-final/lifecycle-viewmodel-android.jar
# shortcut: nix-shell --run writes the command to an rc file, so the file list must be
# single-line (a newline there starts a new command).
bash scripts/nix-kotlin.sh --run "kotlinc -jvm-target 11 $* -cp build-tools/android-37/android.jar:$STDLIB:$COROUTINES:$VMDIST:build/classes-kotlin:build/classes -d $OUT $KT"
echo "test-kotlinc: $(find test -name '*.kt' | wc -l) .kt -> $OUT"