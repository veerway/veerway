#!/usr/bin/env bash
# kotlinc without Gradle/AGP: every .kt in src/ is compiled into build/classes-kotlin.
# Scope: src/ only. test/*.kt must NOT go through here — build/classes-kotlin is a d8 input
# in build.sh, so a compiled test class would end up in the production classes.dex.
#
# Compile ORDER (proved with a two-file cross-reference probe, J.java <-> K.kt):
#   1. kotlinc is given the .java sources too. It parses them for signatures and emits
#      no .class for them, so a .kt can call a .java class -> build/classes-kotlin.
#   2. javac (docker, amazoncorretto:17) compiles the .java with build/classes-kotlin on
#      -cp, so a .java caller can call a Kotlin class (javac cannot read .kt at all).
#   3. d8 consumes both build/classes/**/*.class and build/classes-kotlin/**/*.class.
#
# Toolchain: `scripts/nix-kotlin.sh` (a `nix-shell -p kotlin` wrapper that finds a
# working nixpkgs reference; the kotlin version follows the host's nixpkgs channel).
# Nothing is installed system-wide; kotlinc is not on PATH outside nix-shell.
# qva-k2md: bytecode is Java 11 (major 55) since the Compose libs are built for JVM target
# 11 and their inline functions (remember/mutableStateOf) must be inlinable; d8 --min-api 24
# accepts major 55 (it desugars what needs it).
#
# Kotlin classes call kotlin.jvm.internal.Intrinsics / kotlin.Unit at RUNTIME, so the
# matching kotlin-stdlib.jar is staged from the same nix closure into build-tools/kotlin
# (kept on disk, never in git, like build-tools/android-14) and handed to d8 and java -cp.
# qva-k2md: the Compose UI additionally needs the androidx jar closure staged by
# scripts/compose-deps.sh (build-tools/compose/jars.list) and the compose compiler plugin,
# which ships inside the SAME nix closure (lib/compose-compiler-plugin.jar) and therefore
# matches kotlinc's version exactly. The Maven -embeddable shade is NOT usable here: it
# needs kotlin-compiler-embeddable's shaded intellij classes, which plain kotlinc lacks.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=build/classes-kotlin
STDLIB=build-tools/kotlin/kotlin-stdlib.jar
CCPLUGIN=build-tools/kotlin/compose-compiler-plugin.jar
# qva-p7xn: R.java (build/gen) must exist before kotlinc — MainActivity.kt references R.string.*.
bash scripts/gen-r.sh
KT=$(find src -name '*.kt' | tr '\n' ' ')
if [ -z "$KT" ]; then echo "kotlinc: no .kt sources - skipping"; exit 0; fi
rm -rf "$OUT"
# qva-k2md: androidx/compose jars for -cp (idempotent; network only on the first run)
bash scripts/compose-deps.sh > /dev/null
COMPOSE_CP=$(tr '\n' ':' < build-tools/compose/jars.list)
# always re-stage: a bumped nix kotlin would otherwise leave the older stdlib in the dex
# (runtime NoSuchMethodError, invisible to the oracle, which uses the same jar), and -f
# is true for a truncated 0-byte jar.
mkdir -p build-tools/kotlin
# qva-hadn: nix-kotlin.sh resolves a working nixpkgs reference (plain `nix-shell -p kotlin`
# fails on hosts without a `nixpkgs` channel) - see scripts/nix-kotlin.sh.
cp -f "$(bash scripts/nix-kotlin.sh --run 'echo "$(dirname "$(command -v kotlinc)")/../lib/kotlin-stdlib.jar"')" "$STDLIB"
cp -f "$(bash scripts/nix-kotlin.sh --run 'echo "$(dirname "$(command -v kotlinc)")/../lib/compose-compiler-plugin.jar"')" "$CCPLUGIN"
# shortcut: nix-shell --run writes the command to an rc file, so the file list must be
# single-line (a newline there starts a new command).
bash scripts/nix-kotlin.sh --run "kotlinc -jvm-target 11 -Xplugin=$CCPLUGIN -cp build-tools/android-37/android.jar:$COMPOSE_CP -d $OUT $KT $(find build/gen -name '*.java' | tr '\n' ' ') $(find src -name '*.java' | tr '\n' ' ')"
echo "kotlinc: $(find src -name '*.kt' | wc -l) .kt -> $OUT"
