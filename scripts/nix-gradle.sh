#!/usr/bin/env bash
# qva-fvxd: wrapper around `nix-shell -p gradle` with the same nixpkgs-resolution
# fallback logic as scripts/nix-kotlin.sh (hosts without a `nixpkgs` channel).
# Provides java + gradle + curl + unzip on PATH for ./gradlew on hosts that have no
# system JDK. The Gradle build itself then runs the committed wrapper (gradlew),
# so the toolchain version is pinned by gradle/wrapper/gradle-wrapper.properties.
#
# Usage: scripts/nix-gradle.sh --run "CMD"
set -euo pipefail
cd "$(dirname "$0")/.."
FLAGS_CACHE=build/.nix-gradle-flags
PROBE_TIMEOUT="${NIX_PROBE_TIMEOUT:-180}"

probe() { # $1: extra -I flag (may be empty)
  timeout "$PROBE_TIMEOUT" nix-shell ${1:+-I "$1"} -p gradle jdk curl unzip --run true >/dev/null 2>&1
}

resolve() {
  probe "" && { echo ""; return 0; }
  for cand in ${NIXPKGS:-} \
    "$HOME/.nix-defexpr/channels/nixpkgs" \
    "$HOME"/.nix-defexpr/channels_root/nixpkgs* \
    "$HOME/.nix-defexpr/channels_root/nixos-unstable" \
    "$HOME/.nix-defexpr/channels_root/nixos"; do
    [ -n "$cand" ] && [ -e "$cand" ] || continue
    probe "nixpkgs=$cand" && { echo "nixpkgs=$cand"; return 0; }
  done
  return 1
}

if [ "${NIXGRADLE_REPROBE:-0}" != 1 ] && [ -f "$FLAGS_CACHE" ]; then
  cached=$(cat "$FLAGS_CACHE")
  if [ -z "$cached" ] || [ -e "${cached#nixpkgs=}" ]; then
    probe "$cached" && exec nix-shell ${cached:+-I "$cached"} -p gradle jdk curl unzip "$@"
  fi
fi

flags=$(resolve) || {
  echo "nix-gradle: no working nixpkgs reference for 'nix-shell -p gradle'." >&2
  exit 1
}
mkdir -p build
echo "$flags" > "$FLAGS_CACHE"
exec nix-shell ${flags:+-I "$flags"} -p gradle jdk curl unzip "$@"