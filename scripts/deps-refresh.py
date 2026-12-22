#!/usr/bin/env python3
"""Refresh gradle/libs.versions.toml to the latest STABLE releases.

User requirement: "latest versions of external libraries must be pulled
automatically". The androidx/kotlin entries in the version catalog are pinned
for reproducible builds; THIS script is the automatic freshness mechanism -
run it before cutting a release (idempotent, no-op when already latest):

    scripts/deps-refresh.py          # report what would change
    scripts/deps-refresh.py --apply  # rewrite [versions] in the catalog
    scripts/deps-refresh.py --check  # compare the two pin sets only (no network)

Two pin sets over the same libraries: the Gradle path reads
gradle/libs.versions.toml (this script rewrites it), the Gradle-less build
path reads the COMPOSE_VER/M3_VER/ACTIVITY_VER/COROUTINES_VER variables of
scripts/compose-deps.sh (+ its scripts/compose-deps.sha256 pins). This
script refreshes only the catalog, so every run - and --check standalone -
also verifies the two sets agree: a divergence is a hard fail, never a
silent drift of one build path onto older jars.

libtor.so JNI is NOT handled here: scripts/bootstrap.sh stages it from a PINNED
info.guardianproject:tor-android version (TOR_VER), checksum-verified against
Central's .sha512 sidecar.

Stable = version string without alpha/beta/rc/dev/m1 suffixes.
"""
import re
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CATALOG = REPO / "gradle" / "libs.versions.toml"
COMPOSE_DEPS = REPO / "scripts" / "compose-deps.sh"

GOOGLE = "https://dl.google.com/dl/android/maven2"
CENTRAL = "https://repo1.maven.org/maven2"

# version key -> (repository, group, artifact)
COORDS = {
    "agp": (GOOGLE, "com.android.tools.build", "gradle"),
    "kotlin": (CENTRAL, "org.jetbrains.kotlin", "kotlin-gradle-plugin"),
    "compose": (GOOGLE, "androidx.compose.ui", "ui"),
    "material3": (GOOGLE, "androidx.compose.material3", "material3"),
    "activityCompose": (GOOGLE, "androidx.activity", "activity-compose"),
    "coroutines": (CENTRAL, "org.jetbrains.kotlinx", "kotlinx-coroutines-android"),
}

# Catalog version key -> scripts/compose-deps.sh variable pinning the same
# library for the Gradle-less path. LIFECYCLE_VER there has no catalog entry
# (lifecycle is not a direct Gradle-path dependency); agp/kotlin are not
# staged by compose-deps.sh at all.
PIN_VARS = {
    "compose": "COMPOSE_VER",
    "material3": "M3_VER",
    "activityCompose": "ACTIVITY_VER",
    "coroutines": "COROUTINES_VER",
}

UNSTABLE = re.compile(r"(alpha|beta|rc|dev|m\d)", re.IGNORECASE)


def version_key(v: str):
    return tuple(int(p) for p in re.findall(r"\d+", v))


def latest_stable(repo: str, group: str, artifact: str) -> str:
    url = f"{repo}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"
    # The metadata comes from fixed https repositories; audit the scheme so a
    # future repo constant can never turn this into a file:/custom-scheme open.
    if not url.startswith("https://"):
        sys.exit(f"deps-refresh: refusing non-https metadata URL: {url}")
    with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310
        text = resp.read().decode("utf-8", "replace")
    # Plain <version> tag scan, like bootstrap.sh's tor metadata parse: the
    # document is machine-generated maven metadata, and a regex keeps the
    # entity-expansion attack surface of a full XML parser out of this tool.
    versions = re.findall(r"<version>([^<]+)</version>", text)
    stable = [v.strip() for v in versions if not UNSTABLE.search(v)]
    if not stable:
        sys.exit(f"deps-refresh: no stable version for {group}:{artifact}")
    # maven-metadata.xml is not guaranteed to list versions ascending: take
    # the numeric maximum instead of trusting the document order (stable[-1]).
    return max(stable, key=version_key)


def pin_set_mismatches() -> list[str]:
    """Catalog [versions] vs the scripts/compose-deps.sh variables; [] = agree."""
    catalog = CATALOG.read_text()
    compose_deps = COMPOSE_DEPS.read_text()
    bad = []
    for key, var in PIN_VARS.items():
        cm = re.search(rf'^{re.escape(key)} = "([^"]+)"$', catalog, re.MULTILINE)
        if not cm:
            sys.exit(f"deps-refresh: version key '{key}' not in {CATALOG}")
        sm = re.search(rf'^{re.escape(var)}=(\S+)', compose_deps, re.MULTILINE)
        if not sm:
            sys.exit(f"deps-refresh: variable '{var}' not in {COMPOSE_DEPS}")
        if cm.group(1) != sm.group(1):
            bad.append(f"  {key}: catalog {cm.group(1)} != "
                       f"compose-deps.sh {var} {sm.group(1)}")
    return bad


def check_pin_sets() -> None:
    bad = pin_set_mismatches()
    if bad:
        print("deps-refresh: the two dependency pin sets DISAGREE - the Gradle "
              "catalog and the Gradle-less compose pins must be bumped together:",
              file=sys.stderr)
        print("\n".join(bad), file=sys.stderr)
        print("deps-refresh: fix - set the listed scripts/compose-deps.sh "
              "variables to the catalog values, then run scripts/compose-deps.sh: "
              "it fails and prints ready-to-paste sha256 lines for "
              "scripts/compose-deps.sha256 (bump procedure: that file's header); "
              "paste them and re-run until green.", file=sys.stderr)
        sys.exit(1)
    print("deps-refresh: the two pin sets agree (gradle/libs.versions.toml == "
          "scripts/compose-deps.sh versions)")


def main() -> None:
    args = sys.argv[1:]
    if "--check" in args:
        check_pin_sets()
        return

    apply = "--apply" in args
    text = CATALOG.read_text()
    changed = False
    for key, (repo, group, artifact) in COORDS.items():
        m = re.search(rf'^{re.escape(key)} = "([^"]+)"$', text, re.MULTILINE)
        if not m:
            sys.exit(f"deps-refresh: version key '{key}' not in {CATALOG}")
        current = m.group(1)
        latest = latest_stable(repo, group, artifact)
        if latest == current:
            print(f"  {key}: {current} (latest)")
        else:
            print(f"  {key}: {current} -> {latest}")
            if apply:
                text = text.replace(m.group(0), f'{key} = "{latest}"', 1)
                changed = True
    if apply and changed:
        CATALOG.write_text(text)
        print("deps-refresh: catalog updated - review the diff, then run "
              "scripts/gradle.sh assembleRelease to re-verify")
    elif apply:
        print("deps-refresh: catalog already at latest stable versions")
    else:
        print("deps-refresh: dry run (use --apply to write the catalog)")

    check_pin_sets()


if __name__ == "__main__":
    main()
