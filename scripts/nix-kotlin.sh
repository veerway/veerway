#!/usr/bin/env bash
# qva-hadn: wrapper around `nix-shell -p kotlin` that finds a nixpkgs reference that
# actually exists on this host. Plain `nix-shell -p kotlin` resolves the attribute set
# from NIX_PATH (~/.nix-defexpr/channels/nixpkgs by default); hosts without a `nixpkgs`
# channel (only e.g. `nixos-unstable` in channels_root) fail with
# "file 'nixpkgs' was not found in the Nix search path". We probe plain first, then
# -I nixpkgs=<candidate> fallbacks, cache the winning invocation in build/, and exec.
#
# Usage: scripts/nix-kotlin.sh --run "CMD"   (the `-p kotlin` is added by this wrapper)
#        NIXKOTLIN_REPROBE=1 forces a fresh resolution (stale cache).
set -euo pipefail
cd "$(dirname "$0")/.."
FLAGS_CACHE=build/.nix-kotlin-flags
PROBE_TIMEOUT="${NIX_PROBE_TIMEOUT:-180}"

probe() { # $1: extra -I flag (may be empty)
  timeout "$PROBE_TIMEOUT" nix-shell ${1:+-I "$1"} -p kotlin --run true >/dev/null 2>&1
}

resolve() {
  if probe ""; then echo ""; return 0; fi
  # candidate nixpkgs sources, most specific first
  for cand in ${NIXPKGS:-} \
    "$HOME/.nix-defexpr/channels/nixpkgs" \
    "$HOME"/.nix-defexpr/channels_root/nixpkgs* \
    "$HOME/.nix-defexpr/channels_root/nixos-unstable" \
    "$HOME/.nix-defexpr/channels_root/nixos"; do
    [ -n "$cand" ] && [ -e "$cand" ] || continue
    if probe "nixpkgs=$cand"; then echo "nixpkgs=$cand"; return 0; fi
  done
  return 1
}

if [ "${NIXKOTLIN_REPROBE:-0}" != 1 ] && [ -f "$FLAGS_CACHE" ]; then
  cached=$(cat "$FLAGS_CACHE")
  if [ -z "$cached" ] || [ -e "${cached#nixpkgs=}" ]; then
    if probe "$cached"; then exec nix-shell ${cached:+-I "$cached"} -p kotlin "$@"; fi
  fi
fi

flags=$(resolve) || {
  echo "nix-kotlin: no working nixpkgs reference for 'nix-shell -p kotlin'." >&2
  echo "nix-kotlin: set NIXPKGS=<nixpkgs source dir> or add a channel (nix-channel --add https://channels.nixos.org/nixpkgs-unstable nixpkgs && nix-channel --update)." >&2
  exit 1
}
mkdir -p build
echo "$flags" > "$FLAGS_CACHE"
exec nix-shell ${flags:+-I "$flags"} -p kotlin "$@"