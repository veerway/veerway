#!/usr/bin/env bash
# Oracle test used by every ticket: compile the shipped sources + the tests and run
# the ALL PASS oracle.
# qva-ut6c: the suite is TWO runners now - Test (the historic oracle) and UnitTest (the
# qva-mv4r domain/data seam coverage: AutopilotDecisions, RulesUseCase, the data gateways).
# qva-u9it: a THIRD runner, UiTest - the qva-mv4r presentation seam (MainViewModel/UiState)
# driven through pure domain fakes; Dispatchers.Main is answered by the ServiceLoader
# stub in test/resources (META-INF/services), and the JVM needs the coroutines jar +
# that resource dir on the -cp.
# qva-7ndu: the runners migrated to Kotlin one by one. test/*.java compiles with javac,
# test/*.kt with scripts/test-kotlinc.sh (host kotlinc, into build/test-kotlin-classes);
# both dirs ride on every runtime -cp. The gate only passes when ALL runners are green.
# qva-jve3: android.jar is on the RUNTIME classpath too - check 28c reflects the private
# @Volatile TorLibProcess.runMainDone (no libtor in the x86_64 container, so the flag is
# the only way to exercise the runMain-once guard) and field resolution needs
# android.content.Context to be loadable. Nothing android gets instantiated.
# qva-319u: keep this runtime -cp in sync with the oracle JVMs in build.sh (steps 2 and 3)
# - all of them need android.jar.
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/kotlinc.sh
# qva-u9it: coroutines jar only (NOT the whole compose closure): the kotlinx-coroutines-android
# jar is deliberately left off the UiTest runtime cp so its AndroidDispatcherFactory can never
# race the test/resources stub in the ServiceLoader scan.
COROUTINES=build-tools/compose/androidx-final/kotlinx-coroutines-core-jvm.jar
# qva-9207: UiTest drives the vendor ViewModel teardown (ViewModelStore.clear -> onCleared
# + viewModelScope cancel), so lifecycle-viewmodel-android.jar joins the UiTest runtime
# only - the Test/UnitTest JVMs never load the presentation seam. The runner string below
# is single-quoted for docker: jar paths must be literals there, not host vars (qva-319u).
docker run --rm -v "$PWD":/work -w /work amazoncorretto:17 bash -c \
  'shopt -s globstar; rm -rf build/classes build/test-classes && mkdir -p build/classes build/test-classes && javac -cp build-tools/android-37/android.jar:build/classes-kotlin -d build/classes \
     src/**/*.java build/gen/**/*.java'
# qva-7ndu: Kotlin tests after the production classes exist (they call both seams).
bash scripts/test-kotlinc.sh
# tic-1923: Test.java migrated to Kotlin (test/Test.kt), so there is no test/*.java javac step
# anymore - the io.github.veerway.Test entry point the runners below execute is compiled into
# build/test-kotlin-classes by scripts/test-kotlinc.sh. build/test-classes is still created
# (empty) by the step above and stays on the runtime -cp so the classpath string is unchanged.
CP=build/test-classes:build/test-kotlin-classes:build/classes:build/classes-kotlin:build-tools/kotlin/kotlin-stdlib.jar:build-tools/android-37/android.jar
# qva-7ndu: the runners execute INSIDE the same amazoncorretto:17 container - the host
# has no java on PATH (the nix-shell kotlin closure is for kotlinc only).
docker run --rm -v "$PWD":/work -w /work amazoncorretto:17 bash -c \
  'CP=build/test-classes:build/test-kotlin-classes:build/classes:build/classes-kotlin:build-tools/kotlin/kotlin-stdlib.jar:build-tools/android-37/android.jar; \
   java -cp "$CP" io.github.veerway.Test test/clienthello.bin test/switchy.action assets/rules.json && \
   java -cp "$CP" io.github.veerway.UnitTest && \
   java -cp "$CP:build-tools/compose/androidx-final/kotlinx-coroutines-core-jvm.jar:build-tools/compose/androidx-final/lifecycle-viewmodel-android.jar":test/resources io.github.veerway.UiTest'