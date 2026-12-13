#!/usr/bin/env bash
# One entry point for the whole quality gate (qva-zvoj): oracle -> lint -> build.
# The gates themselves live in their own scripts; this only sequences them, stops at the
# first failure and prints which gate failed. Each gate's output is echoed and kept in
# /tmp/veerway-<gate>.log so the summary can measure it.
set -euo pipefail
cd "$(dirname "$0")/.."

gate() {                         # gate <name> <command...>
  name=$1; shift
  echo "== $name =="
  "$@" | tee "/tmp/veerway-$name.log" || { echo "CHECK: FAILED at $name"; exit 1; }
}

gate oracle bash scripts/oracle.sh
gate lint bash scripts/lint.sh
gate build ./build.sh

# shortcut: PASS count is measured from the oracle log; upgrade if the oracle ever
# reports through stderr instead of stdout.
echo "CHECK: ALL PASS (oracle $(grep -c '^PASS ' /tmp/veerway-oracle.log) PASS, dist/veerway.apk $(stat -c %s dist/veerway.apk) bytes)"
