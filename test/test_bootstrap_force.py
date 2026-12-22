#!/usr/bin/env python3
"""Regression test for scripts/bootstrap.sh section 5: --force must bypass the
download cache.

Defect: fetch() short-circuits on an existing file (`[ -s "$dest" ] && return 0`),
so a --force run re-entered the libtor staging block but the .aar (and its
.sha512 sidecar) fetch still returned the cached file - the flag silently did
not re-download anything. The fix drops the cached aar/sidecar under FORCE=1
before the fetch.

Part 1 (functional): fetch(), verify_sha512() and the section-5 block are
extracted verbatim from bootstrap.sh and executed in a temp workspace against
a fake Maven Central tree, with a stub curl on PATH that logs every download
(URL per line). Scenarios, asserting the download log, the staged libtor.so
bytes and the version mark:
  1. cold plain run    -> pinned aar + sidecar downloaded, libtor.so staged
  2. warm plain re-run -> nothing downloaded (skip path keeps the cache)
  3. --force run       -> pinned aar + sidecar downloaded AGAIN (cache bypassed)
  4. --latest run      -> a stale cached maven-metadata.xml is dropped and
                          re-fetched, the newer AAR is downloaded, the mark
                          moves to the newer version
  5. plain run after 4 -> the pinned AAR is a cache hit (nothing downloaded),
                          the mark reverts to the pin

Part 2: bash -n on bootstrap.sh.

dl.google.com is blocked on this host, so the real Maven Central path cannot
be exercised; the stub curl stands in for it.

Run standalone from the repo root:
    python3 test/test_bootstrap_force.py
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     os.pardir))
BOOTSTRAP = os.path.join(REPO, "scripts", "bootstrap.sh")
BASE = "https://repo1.maven.org/maven2"

fails = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" - " + detail) if detail and not cond else ""))
    if not cond:
        fails.append(name)


def read_text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def bump_version(ver):
    """0.4.9.18.1 -> 0.4.9.18.2 (last dot component + 1; fallback: append .1)."""
    parts = ver.split(".")
    try:
        parts[-1] = str(int(parts[-1]) + 1)
    except ValueError:
        parts.append("1")
    return ".".join(parts)


def build_aar(central, group_path, ver, marker):
    """Fake Central artifact: an AAR whose jni/arm64-v8a/libtor.so is `marker`,
    plus the hex-digest .sha512 sidecar Central publishes next to it."""
    d = os.path.join(central, group_path, ver)
    os.makedirs(d, exist_ok=True)
    lib = f"libtor-{marker}-{ver}".encode()
    aar = os.path.join(d, f"tor-android-{ver}.aar")
    with zipfile.ZipFile(aar, "w") as z:
        z.writestr("jni/arm64-v8a/libtor.so", lib)
    with open(aar, "rb") as f:
        digest = hashlib.sha512(f.read()).hexdigest()
    with open(aar + ".sha512", "w") as f:
        f.write(digest)
    return lib


def build_metadata(central, group_path, versions, latest):
    versions_xml = "".join(f"<version>{v}</version>" for v in versions)
    xml = (f"<metadata><versioning><latest>{latest}</latest>"
           f"<versions>{versions_xml}</versions></versioning></metadata>")
    with open(os.path.join(central, group_path, "maven-metadata.xml"), "w") as f:
        f.write(xml)


FAKE_CURL = r"""#!/usr/bin/env bash
# Stub for curl: only the shapes bootstrap.sh's fetch() uses. Downloads map
# URL -> file under $FAKE_CENTRAL; every download appends "DL <url>" to $DLLOG.
dest=""
url=""
while [ $# -gt 0 ]; do
  arg="$1"; shift
  case "$arg" in
    -o) dest="$1"; shift ;;
    --retry|--connect-timeout|--noproxy) shift ;;
    https://*) url="$arg" ;;
  esac
done
if [ -z "$dest" ] || [ -z "$url" ]; then
  echo "fake-curl: bad invocation" >&2; exit 2
fi
case "$url" in
  https://repo1.maven.org/maven2/*) rel="${url#https://repo1.maven.org/maven2/}" ;;
  *) echo "fake-curl: unexpected URL: $url" >&2; exit 2 ;;
esac
src="$FAKE_CENTRAL/$rel"
if [ -f "$src" ]; then
  cp "$src" "$dest"
  echo "DL $url" >> "$DLLOG"
else
  echo "fake-curl: 404 $url" >&2
  exit 22
fi
"""


def extract(pattern, what):
    m = re.search(pattern, read_text(BOOTSTRAP), re.S | re.M)
    check(f"bootstrap.sh: extracted {what}", m is not None)
    return m.group(0) if m else None


def main():
    src = read_text(BOOTSTRAP)

    # ---------- extraction (verbatim from the shipped script) ----------
    fetch_fn = extract(r"(?ms)^fetch\(\) \{.*?^\}", "fetch()")
    verify_sha512 = re.search(r"(?m)^verify_sha512\(\).*$", src)
    check("bootstrap.sh: extracted verify_sha512()", verify_sha512 is not None)
    section5 = extract(r"(?ms)^# -{5,} 5\..*?(?=^# -{5,} 6\.)", "the section-5 block")
    m_ver = re.search(r'(?m)^TOR_VER="([^"]+)"', src)
    m_grp = re.search(r'(?m)^AAR_GROUP_PATH="([^"]+)"', src)
    check("bootstrap.sh: extracted TOR_VER and AAR_GROUP_PATH",
          m_ver is not None and m_grp is not None)
    rc = subprocess.run(["bash", "-n", BOOTSTRAP]).returncode
    check("bash -n bootstrap.sh passes", rc == 0, f"rc={rc}")
    if not (fetch_fn and verify_sha512 and section5 and m_ver and m_grp):
        print("TEST BOOTSTRAP_FORCE: " + ("ALL PASS" if not fails else f"{len(fails)} FAIL: {fails}"))
        sys.exit(1 if fails else 0)

    tor_ver = m_ver.group(1)
    group_path = m_grp.group(1)
    new_ver = bump_version(tor_ver)

    # ---------- fake Central + workspace ----------
    ws = tempfile.mkdtemp(prefix="bootstrap-force-")
    try:
        central = os.path.join(ws, "central")
        pinned_lib = build_aar(central, group_path, tor_ver, "PINNED")
        latest_lib = build_aar(central, group_path, new_ver, "LATEST")
        build_metadata(central, group_path, [tor_ver, new_ver], new_ver)

        os.makedirs(os.path.join(ws, "bin"))
        curl = os.path.join(ws, "bin", "curl")
        with open(curl, "w") as f:
            f.write(FAKE_CURL)
        os.chmod(curl, 0o700)

        harness = os.path.join(ws, "harness.sh")
        with open(harness, "w") as f:
            f.write(
                "set -euo pipefail\n"
                'cd "$WS"\n'
                'export PATH="$WS/bin:$PATH"\n'
                'CACHE="$WS/build-tools/.bootstrap-cache"\n'
                'mkdir -p "$CACHE"\n'
                f'TOR_VER="{tor_ver}"\n'
                f'AAR_GROUP_PATH="{group_path}"\n'
                "FORCE=${FORCE:-0}\n"
                "LATEST=${LATEST:-0}\n"
                "OFFLINE=0\n"
                'log()  { echo "[bootstrap] $*"; }\n'
                'die()  { echo "[bootstrap] ERROR: $*" >&2; exit 1; }\n'
                + fetch_fn + "\n"
                + verify_sha512.group(0) + "\n"
                + section5 + "\n"
                'echo HARNESS_OK\n'
            )

        def run(env_extra):
            dl = os.path.join(ws, "dl.log")
            if os.path.exists(dl):
                os.remove(dl)
            env = dict(os.environ)
            env.update({"WS": ws, "FAKE_CENTRAL": central, "DLLOG": dl})
            env.update(env_extra)
            r = subprocess.run(["bash", harness], cwd=ws, env=env,
                               capture_output=True, text=True)
            lines = []
            if os.path.exists(dl):
                with open(dl) as f:
                    # each log line is "DL <url>"; keep the url
                    lines = [line.strip().split(" ", 1)[1]
                             for line in f if line.strip()]
            return r, lines

        def staged_lib():
            with open(os.path.join(ws, "libs", "arm64-v8a", "libtor.so"), "rb") as f:
                return f.read()

        def mark():
            with open(os.path.join(ws, "build-tools", ".bootstrap-cache", "libtor-version")) as f:
                return f.read().strip()

        aar_url = f"{BASE}/{group_path}/{tor_ver}/tor-android-{tor_ver}.aar"
        side_url = aar_url + ".sha512"
        new_aar_url = f"{BASE}/{group_path}/{new_ver}/tor-android-{new_ver}.aar"
        new_side_url = new_aar_url + ".sha512"
        meta_url = f"{BASE}/{group_path}/maven-metadata.xml"

        # 1. cold plain run: pinned aar + sidecar downloaded, nothing else.
        r, lines = run({})
        check("1 cold plain run exits 0", r.returncode == 0, r.stderr[-400:])
        check("1 cold plain run downloads aar + sidecar only",
              sorted(lines) == sorted([aar_url, side_url]), f"dl={lines}")
        check("1 cold plain run stages the pinned libtor", staged_lib() == pinned_lib)
        check("1 cold plain run marks the pin", mark() == tor_ver, mark())

        # 2. warm plain re-run: the skip path must not touch the network.
        r, lines = run({})
        check("2 warm plain run exits 0", r.returncode == 0, r.stderr[-400:])
        check("2 warm plain run downloads nothing (cache kept)", lines == [], f"dl={lines}")
        check("2 warm plain run keeps the staged libtor", staged_lib() == pinned_lib)

        # 3. --force: the cached aar/sidecar must be dropped and re-downloaded.
        r, lines = run({"FORCE": "1"})
        check("3 --force run exits 0", r.returncode == 0, r.stderr[-400:])
        check("3 --force run re-downloads aar + sidecar (cache bypassed)",
              sorted(lines) == sorted([aar_url, side_url]), f"dl={lines}")
        check("3 --force run re-stages the pinned libtor", staged_lib() == pinned_lib)
        check("3 --force run keeps the mark at the pin", mark() == tor_ver, mark())

        # 4. --latest: a stale cached metadata must be dropped and re-fetched.
        cache_meta = os.path.join(ws, "build-tools", ".bootstrap-cache",
                                  "tor-android-metadata.xml")
        with open(cache_meta, "w") as f:
            f.write("<metadata><versioning><latest>9.9.9</latest></versioning></metadata>")
        r, lines = run({"LATEST": "1"})
        check("4 --latest run exits 0", r.returncode == 0, r.stderr[-400:])
        check("4 --latest run re-fetches metadata despite the cache",
              meta_url in lines, f"dl={lines}")
        check("4 --latest run downloads the newest aar + sidecar",
              new_aar_url in lines and new_side_url in lines, f"dl={lines}")
        check("4 --latest run stages the newest libtor", staged_lib() == latest_lib)
        check("4 --latest run marks the newest version", mark() == new_ver, mark())

        # 5. plain run after --latest: mark != pin -> re-enter, but the pinned
        #    aar is already cached, so a plain run must not download anything.
        r, lines = run({})
        check("5 plain run after --latest exits 0", r.returncode == 0, r.stderr[-400:])
        check("5 plain run after --latest downloads nothing (cache hit)",
              lines == [], f"dl={lines}")
        check("5 plain run after --latest reverts to the pinned libtor",
              staged_lib() == pinned_lib)
        check("5 plain run after --latest reverts the mark to the pin",
              mark() == tor_ver, mark())
    finally:
        shutil.rmtree(ws, ignore_errors=True)

    print("TEST BOOTSTRAP_FORCE: " + ("ALL PASS" if not fails else f"{len(fails)} FAIL: {fails}"))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
