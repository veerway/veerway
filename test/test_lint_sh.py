#!/usr/bin/env python3
"""Gate test for scripts/lint.sh: the test-Kotlin -Werror pass must never be
silently skipped, must compile against freshly built production classes, and
must write the one output dir the javac -Xlint pass reads.

Part 1 (functional): the old guard form `find DIR -name '*.kt' | grep -q .`
under `set -o pipefail` reports failure while matches exist once find's output
overflows the pipe buffer - grep -q exits at the first match, find then dies of
SIGPIPE and pipefail reports 141 - so lint printed CLEAN without ever compiling
test/*.kt. The replacement form lint.sh uses
(`[ -n "$(find ... -print -quit)" ]`) must be true on the same overflowing tree
and false on a .kt-free one.

Part 2 (source pins on scripts/lint.sh + scripts/test-kotlinc.sh):
  - the guard is the -print -quit form, the racy find|grep -q pipe is gone;
  - build/classes is always rebuilt (rm -rf + javac), never reused when present;
  - no TEST_KOTLINC_OUT override: the test-Kotlin output is test-kotlinc.sh's
    default build/test-kotlin-classes, which lint.sh's javac -cp already uses.

Run standalone from the repo root:
    python3 test/test_lint_sh.py
"""
import fcntl
import os
import subprocess
import sys
import tempfile

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     os.pardir))
F_GETPIPE_SZ = 1032  # Linux fcntl op: current buffer size of the pipe

fails = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" - " + detail) if detail and not cond else ""))
    if not cond:
        fails.append(name)


def rc(cmd):
    return subprocess.run(["bash", "-c", cmd]).returncode


def main():
    r, w = os.pipe()
    pipe_sz = fcntl.fcntl(r, F_GETPIPE_SZ)
    os.close(r)
    os.close(w)

    with tempfile.TemporaryDirectory() as tmp:
        # Enough .kt files that find's output overflows the pipe buffer several
        # times over, so the SIGPIPE race in the old guard form cannot miss.
        # 24 bytes is a conservative per-entry length; the count is capped so a
        # host with an oversized pipe cannot run away (the overflow check below
        # then fails loudly instead of silently weakening the negative control).
        n = min(4 * pipe_sz // 24 + 64, 200000)
        for i in range(n):
            with open(os.path.join(tmp, f"f{i:06d}.kt"), "w"):
                pass
        out = subprocess.run(["find", tmp, "-name", "*.kt"],
                             capture_output=True).stdout
        check(f"synthetic tree overflows the {pipe_sz}-byte pipe buffer",
              len(out) > 2 * pipe_sz, f"find output {len(out)} bytes")

        # Negative control: the old form fails despite the matches -> the pass
        # would be skipped while lint still says CLEAN.
        old = rc(f'set -o pipefail; find "{tmp}" -name "*.kt" | grep -q .')
        check("old guard form 'find | grep -q .' under pipefail reports failure on an overflowing tree",
              old != 0, f"rc={old}")

        # The fixed form: true on the same tree, no pipeline to SIGPIPE.
        new = rc(f'[ -n "$(find "{tmp}" -name "*.kt" -print -quit)" ]')
        check("fixed guard form [ -n \"$(find ... -print -quit)\" ] is true when .kt files exist",
              new == 0, f"rc={new}")

    with tempfile.TemporaryDirectory() as empty:
        # Guard semantics preserved: no .kt -> false -> the pass is skipped.
        new_empty = rc(f'[ -n "$(find "{empty}" -name "*.kt" -print -quit)" ]')
        check("fixed guard form is false when no .kt files exist (skip semantics kept)",
              new_empty != 0, f"rc={new_empty}")

    with open(os.path.join(REPO, "scripts", "lint.sh"), encoding="utf-8") as f:
        lint = f.read()
    with open(os.path.join(REPO, "scripts", "test-kotlinc.sh"), encoding="utf-8") as f:
        tk = f.read()

    check("lint.sh guard is the -print -quit form; the racy find|grep -q pipe is gone",
          "-print -quit" in lint
          and "find test -name '*.kt' | grep -q ." not in lint)
    check("lint.sh always rebuilds build/classes (rm -rf + javac), never reuses a stale dir",
          "rm -rf build/classes &&" in lint
          and "[ ! -d build/classes ]" not in lint)
    check("lint.sh has no TEST_KOTLINC_OUT override; test-kotlinc's default dir is build/test-kotlin-classes, the dir lint's javac -cp reads",
          "TEST_KOTLINC_OUT" not in lint
          and "OUT=${TEST_KOTLINC_OUT:-build/test-kotlin-classes}" in tk
          and "build/test-kotlin-classes" in lint)

    print("TEST LINT_SH: " + ("ALL PASS" if not fails else f"{len(fails)} FAIL: {fails}"))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
