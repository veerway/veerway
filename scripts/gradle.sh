#!/usr/bin/env bash
# Run the Gradle publication path (./gradlew ...) on hosts WITHOUT a system
# JDK: the command executes inside `nix-shell -p gradle` (scripts/nix-gradle.sh), and
# the AGP SDK layout is assembled from the bootstrap outputs (gitignored build-tools/).
#
#   scripts/gradle.sh assembleRelease
#   scripts/gradle.sh assembleRelease --offline
#
# On a host with a JDK, plain ./gradlew works too - set sdk.dir in local.properties
# (gitignored) or ANDROID_HOME to an SDK containing platforms/android-<targetSdk>.
#
# Gradle state (dists + caches) is kept in ./.gradle (gitignored) - nothing leaks
# into $HOME, and `rm -rf .gradle` resets the path completely.
set -euo pipefail
cd "$(dirname "$0")/.."

# manifest.xml is the single source of truth: the SDK level AGP needs must match
# android.compileSdk, which build.gradle.kts derives from targetSdkVersion.
SDK_LEVEL=$(grep -o 'targetSdkVersion="[0-9]*"' manifest.xml | head -1 | grep -o '[0-9]*')
[ -s build-tools/android-37/android.jar ] || {
  echo "gradle: build-tools/android-37/android.jar missing - run scripts/bootstrap.sh first" >&2
  exit 1
}

# AGP 9 resolves compileSdkMinor explicitly: it looks up platforms/android-<level>.<minor>
# (the real platform-37.2 package: dir android-37.2, ApiLevel 37.2), so the minor is
# derived from build.gradle.kts - the file AGP reads - instead of hardcoded as .0.
SDK_MINOR=$(grep -o 'compileSdkMinor = [0-9]*' build.gradle.kts | head -1 | grep -o '[0-9]*')
# Minimal AGP SDK layout: platform android.jar + accepted licenses; AGP may still
# auto-install an SDK build-tools package into ANDROID_HOME when it needs one.
SDK=build-tools/gradle-sdk/platforms/android-$SDK_LEVEL.$SDK_MINOR
mkdir -p "$SDK" build-tools/gradle-sdk/licenses
cp -f build-tools/android-37/android.jar "$SDK/android.jar"
cat > "$SDK/source.properties" <<EOF
Pkg.Desc=Android SDK Platform $SDK_LEVEL.$SDK_MINOR
Pkg.UserSrc=false
Pkg.Revision=$SDK_MINOR
Pkg.Path=platforms;android-$SDK_LEVEL.$SDK_MINOR
AndroidVersion.ApiLevel=$SDK_LEVEL.$SDK_MINOR
EOF
# Standard Google SDK license hashes (the public ones `sdkmanager --licenses` writes).
printf '8933bad161af4178b1185d1a37fbf41ea5269c55\nd56f5187479451eabf01fb78af6dfcb131a6481e\n24333f8a63b6825ea9c5514f83c2829b004d1fee\n' \
  > build-tools/gradle-sdk/licenses/android-sdk-license

export ANDROID_HOME="$PWD/build-tools/gradle-sdk"
export GRADLE_USER_HOME="$PWD/.gradle"
exec bash scripts/nix-gradle.sh --run "./gradlew --no-daemon $*"