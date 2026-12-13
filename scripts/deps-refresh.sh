#!/usr/bin/env python3
"""qva-fvxd: refresh gradle/libs.versions.toml to the latest STABLE releases.

User requirement: "latest versions of external libraries must be pulled
automatically". The androidx/kotlin entries in the version catalog are pinned
for reproducible builds; THIS script is the automatic freshness mechanism -
run it before cutting a release (idempotent, no-op when already latest):

    scripts/deps-refresh.sh          # report what would change
    scripts/deps-refresh.sh --apply  # rewrite [versions] in the catalog

libtor.so JNI is NOT handled here: it is fetched LATEST-AT-BUILD with checksum
verification by scripts/bootstrap.sh on every run (Maven Central metadata,
see qva-hadn).

Stable = version string without alpha/beta/rc/dev/m1 suffixes.
"""
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CATALOG = REPO / "gradle" / "libs.versions.toml"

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

UNSTABLE = re.compile(r"(alpha|beta|rc|dev|m\d)", re.IGNORECASE)


def latest_stable(repo: str, group: str, artifact: str) -> str:
    url = f"{repo}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"
    with urllib.request.urlopen(url, timeout=30) as resp:
        root = ET.fromstring(resp.read())
    versions = [v.text.strip() for v in root.iter("version")]
    stable = [v for v in versions if not UNSTABLE.search(v)]
    if not stable:
        sys.exit(f"deps-refresh: no stable version for {group}:{artifact}")
    return stable[-1]  # maven-metadata.xml is in ascending order


def main() -> None:
    apply = "--apply" in sys.argv[1:]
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


if __name__ == "__main__":
    main()