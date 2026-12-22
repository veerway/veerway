#!/usr/bin/env python3
"""Gate test for ticket qva-zveo (build hardening), three points:

1. scripts/bootstrap.sh --offline must verify ALL script-path outputs:
   both Kotlin jars (kotlin-stdlib.jar AND compose-compiler-plugin.jar) and
   both list files (jars.list AND res.list, non-empty). The old check only
   tested kotlin-stdlib.jar and jars.list, so an --offline run could pass with
   a missing compose plugin or res.list and die much later with a worse error.
   Part 1 (functional): the offline check lines are extracted verbatim from
   sections 3-4 of bootstrap.sh and executed in a temp workspace; every file
   must be individually missing/empty-fatal, and the checked set must be
   exactly the four required outputs.

2. scripts/device-battery.sh build must NOT hard-code VERSION_CODE/VERSION_NAME.
   build.sh already derives both from manifest.xml (single source of truth);
   the hard-coded 94/3.70 override made Android reject the install as a
   downgrade once the manifest versionCode passed 94. The subcommand
   interface (check/build/install/capture/tombstones/fds/checklist) must
   stay stable - the device battery task depends on it.
   Part 2 (functional): the build branch is extracted verbatim and executed
   against a stub build.sh + stub git repo; the build must run with NO
   VERSION_* override in its environment.

3. .github/workflows/build.yml: the decoded publication keystore
   ($RUNNER_TEMP/veerway-release.jks) must get chmod 600 immediately after
   the base64 decode and must be removed by an always() cleanup step.
   Part 3 (source pins + syntax): every run: block of the workflow is
   extracted and passes bash -n.

Run standalone from the repo root:
    python3 test/test_build_offline_ci_gates.py
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     os.pardir))
fails = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" - " + detail) if detail and not cond else ""))
    if not cond:
        fails.append(name)


def read_text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def bash_script(body, cwd=None):
    return subprocess.run(["bash", "-c", body], cwd=cwd, capture_output=True, text=True)


# ---------- Part 1: bootstrap.sh --offline checks ----------

REQUIRED_OFFLINE = {
    "build-tools/kotlin/kotlin-stdlib.jar",
    "build-tools/kotlin/compose-compiler-plugin.jar",
    "build-tools/compose/jars.list",
    "build-tools/compose/res.list",
}


def part1():
    text = read_text(os.path.join(REPO, "scripts", "bootstrap.sh"))
    lines = text.splitlines()

    def marker(sub):
        for i, ln in enumerate(lines):
            if ln.startswith(sub):
                return i
        return -1

    i3 = marker("# ---------- 3. kotlin toolchain")
    i4 = marker("# ---------- 4. compose/androidx jar closure")
    i5 = marker("fi # end of sections 0-4 guard")
    check("bootstrap.sh: section 3/4/end-of-guard markers found",
          i3 >= 0 and i4 > i3 and i5 > i4)
    if i3 < 0 or i4 < 0 or i5 < 0:
        return

    check_re = re.compile(r'^\s*(\[ -s (\S+) \] \|\| die "[^"]+")\s*$')
    extracted = []
    checked_paths = set()
    for ln in lines[i3:i5]:
        m = check_re.match(ln)
        if m:
            extracted.append(m.group(1))
            checked_paths.add(m.group(2))
    check("offline checks cover exactly the 4 required outputs",
          checked_paths == REQUIRED_OFFLINE,
          "checked=%s" % sorted(checked_paths))

    harness = "set -u\ndie() { echo \"DIE: $*\" >&2; exit 1; }\n" + "\n".join(extracted) + "\n"

    def setup(tmp, populate=True, skip=None, empty=None):
        for rel in REQUIRED_OFFLINE:
            if skip == rel:
                continue
            p = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write("" if empty == rel else "payload\n")

    # a) all present and non-empty -> the checks pass
    with tempfile.TemporaryDirectory() as tmp:
        setup(tmp)
        r = bash_script(harness, cwd=tmp)
        check("offline checks pass when all 4 outputs present", r.returncode == 0,
              "rc=%d stderr=%s" % (r.returncode, r.stderr.strip()))

    # b) each output missing -> fatal, naming the file
    # c) each output empty -> fatal (-s rejects size 0)
    for rel in sorted(REQUIRED_OFFLINE):
        with tempfile.TemporaryDirectory() as tmp:
            setup(tmp, skip=rel)
            r = bash_script(harness, cwd=tmp)
            check("offline checks fail when %s is missing" % rel,
                  r.returncode != 0 and rel in r.stderr,
                  "rc=%d stderr=%s" % (r.returncode, r.stderr.strip()))
        with tempfile.TemporaryDirectory() as tmp:
            setup(tmp, empty=rel)
            r = bash_script(harness, cwd=tmp)
            check("offline checks fail when %s is empty" % rel,
                  r.returncode != 0 and rel in r.stderr,
                  "rc=%d stderr=%s" % (r.returncode, r.stderr.strip()))

    r = subprocess.run(["bash", "-n", os.path.join(REPO, "scripts", "bootstrap.sh")],
                       capture_output=True, text=True)
    check("bootstrap.sh passes bash -n", r.returncode == 0, r.stderr.strip())


# ---------- Part 2: device-battery.sh build branch ----------

SUBCOMMANDS = ["check", "build", "install", "capture", "tombstones", "fds", "checklist"]


def part2():
    path = os.path.join(REPO, "scripts", "device-battery.sh")
    text = read_text(path)
    lines = text.splitlines()

    r = subprocess.run(["bash", "-n", path], capture_output=True, text=True)
    check("device-battery.sh passes bash -n", r.returncode == 0, r.stderr.strip())

    # subcommand interface stability (the device battery task depends on it)
    for sub in SUBCOMMANDS:
        check("subcommand %r still in the case statement" % sub,
              re.search(r'^  %s\)' % re.escape(sub), text, re.M) is not None)

    # extract the build) branch verbatim: from '  build)' to the terminating '  ;;'
    start = None
    for i, ln in enumerate(lines):
        if ln == "  build)":
            start = i
            break
    check("build) branch found", start is not None)
    if start is None:
        return
    end = None
    for j in range(start + 1, len(lines)):
        if re.match(r'^\s*;;\s*$', lines[j]):
            end = j
            break
    check("build) branch terminates at ';;'", end is not None)
    if end is None:
        return
    body = "\n".join(lines[start + 1:end])

    check("build branch carries no VERSION_CODE/VERSION_NAME override",
          not re.search(r'VERSION_(CODE|NAME)\s*=', body),
          body.strip())

    # functional: run the extracted branch against a stub build.sh in a stub repo
    tmp = tempfile.mkdtemp(prefix="zveo-battery-")
    try:
        subprocess.run(["git", "init", "-q", tmp], check=True, capture_output=True)
        subprocess.run(["git", "-C", tmp, "-c", "user.name=t", "-c", "user.email=t@t",
                        "commit", "-q", "--allow-empty", "-m", "x"],
                       check=True, capture_output=True)
        buildsh = os.path.join(tmp, "build.sh")
        with open(buildsh, "w") as f:
            f.write('#!/usr/bin/env bash\n'
                    'echo "VC=${VERSION_CODE:-unset} VN=${VERSION_NAME:-unset}" >> "$ROOT/verlog"\n'
                    'mkdir -p dist && echo apk > dist/veerway.apk\n')
        os.chmod(buildsh, 0o755)
        wrapper = ("set -euo pipefail\nROOT=\"%s\"\nexport ROOT\n%s\n" % (tmp, body))
        r = bash_script(wrapper)
        check("build branch runs green against the stub", r.returncode == 0,
              "rc=%d stderr=%s" % (r.returncode, r.stderr.strip()))
        verlog = os.path.join(tmp, "verlog")
        recorded = read_text(verlog).strip() if os.path.exists(verlog) else "<no verlog>"
        check("build branch invokes build.sh with NO version override in env",
              recorded == "VC=unset VN=unset",
              "build.sh env was: %s" % recorded)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------- Part 3: .github/workflows/build.yml keystore hygiene ----------


def part3():
    path = os.path.join(REPO, ".github", "workflows", "build.yml")
    text = read_text(path)
    lines = text.splitlines()

    # a) chmod 600 immediately after the base64 decode
    decode_idx = [i for i, ln in enumerate(lines)
                  if "base64 -d" in ln and "veerway-release.jks" in ln]
    check("workflow decodes the keystore exactly once", len(decode_idx) == 1,
          "hits=%d" % len(decode_idx))
    if decode_idx:
        i = decode_idx[0]
        window = "\n".join(lines[i:i + 4])
        check("chmod 600 on the keystore right after the decode",
              re.search(r'chmod 600 .*veerway-release\.jks', window) is not None,
              window.strip())

    # b) an always() cleanup step removes the keystore
    cleanup_ok = False
    for i, ln in enumerate(lines):
        if ln.strip() == "if: always()":
            window = "\n".join(lines[i:i + 8])
            if ("rm -f" in window and "veerway-release.jks" in window):
                cleanup_ok = True
                check("always() cleanup runs after the decode step", i > i0_decode(lines))
                break
    check("always() cleanup step removes $RUNNER_TEMP/veerway-release.jks", cleanup_ok)

    # c) syntax: every run: block must pass bash -n
    nblocks = 0
    bad = []
    i = 0
    while i < len(lines):
        ln = lines[i]
        m = re.match(r'^(\s*)run: \|\s*$', ln)
        if m:
            indent = len(m.group(1))
            block = []
            j = i + 1
            while j < len(lines):
                nxt = lines[j]
                if nxt.strip() == "" or (len(nxt) - len(nxt.lstrip()) > indent):
                    block.append(nxt)
                    j += 1
                else:
                    break
            nblocks += 1
            src = "\n".join(block)
            r = subprocess.run(["bash", "-n"], input=src, capture_output=True, text=True)
            if r.returncode != 0:
                bad.append("block@%d: %s" % (i + 1, r.stderr.strip()))
            i = j
            continue
        m = re.match(r'^\s*run: (?!\|)(.+)$', ln)
        if m:
            nblocks += 1
            r = subprocess.run(["bash", "-n"], input=m.group(1), capture_output=True, text=True)
            if r.returncode != 0:
                bad.append("inline@%d: %s" % (i + 1, r.stderr.strip()))
        i += 1
    check("workflow has run blocks to check", nblocks > 0, "blocks=%d" % nblocks)
    check("every run: block passes bash -n", not bad, "; ".join(bad))


def i0_decode(lines):
    for i, ln in enumerate(lines):
        if "base64 -d" in ln and "veerway-release.jks" in ln:
            return i
    return -1


def main():
    part1()
    part2()
    part3()
    if fails:
        print("\n%d FAIL(s): %s" % (len(fails), ", ".join(fails)))
        sys.exit(1)
    print("\nALL PASS")


if __name__ == "__main__":
    main()