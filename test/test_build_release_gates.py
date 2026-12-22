#!/usr/bin/env python3
"""Gate test for the release-build safety of build.sh + build.gradle.kts:

1. Live diagnostics are opt-in (build.sh step 3): the host-network Tor
   diagnostic runs only with LIVE_DIAGNOSTICS=1. A build machine without a
   reachable tor/tpws must not abort the release build (the step runs under
   set -e), and the diagnostic no longer mounts the host /nix/store - nothing
   in it needs the host nix store.

2. Publication signing fails closed (both paths): with VEERWAY_KEYSTORE set,
   the store/key passwords must be explicit - build.sh step 8 refuses to start
   and build.gradle.kts fails at configuration time - instead of trying the
   well-known 'veerway' dev password. The 'veerway' default stays on the
   dev-keystore branch only (VEERWAY_KEY_ALIAS keeps its documented default
   in both branches).

Part 1 (functional): the gate condition and the password guard are extracted
from build.sh and executed under env combinations - only the literal 1 takes
the diagnostic branch, and the guard fires on unset OR empty passwords.
Part 2 (source pins): build.sh + build.gradle.kts text.

Run standalone from the repo root:
    python3 test/test_build_release_gates.py
"""
import os
import re
import subprocess
import sys

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     os.pardir))

fails = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" - " + detail) if detail and not cond else ""))
    if not cond:
        fails.append(name)


def read_repo(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as f:
        return f.read()


def main():
    build = read_repo("build.sh")
    gradle = read_repo("build.gradle.kts")

    # ---------- Part 1: functional checks on build.sh's own text ----------

    # The step-3 gate condition, extracted verbatim from build.sh and executed:
    # only the literal 1 enables the live diagnostic.
    m = re.search(r'if (\[ "\$\{LIVE_DIAGNOSTICS:-\}" = "1" \]); then', build)
    check("build.sh gates step 3 on the exact LIVE_DIAGNOSTICS=1 condition", m is not None)
    if m:
        cond = m.group(1)
        for value, expect_taken in [(None, False), ("0", False), ("true", False),
                                    ("yes", False), ("1", True)]:
            env = dict(os.environ)
            env.pop("LIVE_DIAGNOSTICS", None)
            if value is not None:
                env["LIVE_DIAGNOSTICS"] = value
            rc = subprocess.run(["bash", "-c", cond], env=env).returncode
            label = "unset" if value is None else repr(value)
            check(f"gate condition with LIVE_DIAGNOSTICS={label} -> "
                  + ("taken" if expect_taken else "not taken"),
                  (rc == 0) == expect_taken, f"rc={rc}")

    # The publication-branch password guard, extracted verbatim (for-loop up
    # to its first `done`; the body has no nested loop) and executed: unset OR
    # empty passwords must abort, both set must pass through.
    m = re.search(r'(for secret in VEERWAY_STORE_PASSWORD VEERWAY_KEY_PASSWORD; do\n'
                  r'.*?\n\s*done)', build, re.S)
    check("build.sh has the publication password guard (for secret in ...; do ... done)",
          m is not None)
    if m:
        guard = m.group(1)
        cases = [
            ("both passwords set", {"VEERWAY_STORE_PASSWORD": "s3cret",
                                    "VEERWAY_KEY_PASSWORD": "k3y"}, True),
            ("store password unset", {"VEERWAY_KEY_PASSWORD": "k3y"}, False),
            ("key password unset", {"VEERWAY_STORE_PASSWORD": "s3cret"}, False),
            ("store password empty", {"VEERWAY_STORE_PASSWORD": "",
                                      "VEERWAY_KEY_PASSWORD": "k3y"}, False),
            ("key password empty", {"VEERWAY_STORE_PASSWORD": "s3cret",
                                    "VEERWAY_KEY_PASSWORD": ""}, False),
        ]
        for label, secrets, expect_pass in cases:
            env = dict(os.environ)
            for k in ("VEERWAY_STORE_PASSWORD", "VEERWAY_KEY_PASSWORD"):
                env.pop(k, None)
            env.update(secrets)
            rc = subprocess.run(["bash", "-c", guard + "\necho reached"],
                                env=env, capture_output=True, text=True).returncode
            passed = (rc == 0)
            check(f"password guard: {label} -> " + ("passes" if expect_pass else "aborts"),
                  passed == expect_pass, f"rc={rc}")

    # build.sh must stay syntactically valid.
    rc = subprocess.run(["bash", "-n", os.path.join(REPO, "build.sh")]).returncode
    check("bash -n build.sh passes", rc == 0, f"rc={rc}")

    # ---------- Part 2: source pins ----------

    # Step 3: gated, skip line present, no host nix-store mount, host network
    # used only by the diagnostic.
    gate_idx = build.find('[ "${LIVE_DIAGNOSTICS:-}" = "1" ]')
    tor_idx = build.find("io.github.veerway.TorTest")
    skip_idx = build.find("live path diagnostics: skipped")
    check("the TorTest docker diagnostic sits inside the LIVE_DIAGNOSTICS gate "
          "(gate < diagnostic < skip echo)",
          0 <= gate_idx < tor_idx < skip_idx,
          f"gate={gate_idx} tor={tor_idx} skip={skip_idx}")
    # The comment explains why the mount is gone, so pin the mount flag, not the path.
    check("build.sh has no host /nix/store mount (-v /nix/store)",
          "-v /nix/store" not in build)
    check("build.sh uses --network host exactly once (the gated diagnostic)",
          build.count("--network host") == 1)

    # Signing: the publication branch no longer falls back to the dev password;
    # the dev branch keeps its veerway credentials untouched.
    check("build.sh publication branch has no ${VEERWAY_STORE_PASSWORD:-veerway} fallback",
          "${VEERWAY_STORE_PASSWORD:-veerway}" not in build)
    check("build.sh publication branch has no ${VEERWAY_KEY_PASSWORD:-veerway} fallback",
          "${VEERWAY_KEY_PASSWORD:-veerway}" not in build)
    check("build.sh dev branch still signs with the veerway dev password",
          "--ks-pass pass:veerway" in build and "-storepass veerway" in build)
    check("build.sh alias default is kept (VEERWAY_KEY_ALIAS:-veerway)",
          "${VEERWAY_KEY_ALIAS:-veerway}" in build)

    # build.gradle.kts: signingConfigs must not read env with a dev-password
    # fallback any more; the publication branch requires explicit secrets and
    # treats empty as missing; the dev branch keeps its veerway defaults.
    m = re.search(r'signingConfigs \{(.*?)\n    \}', gradle, re.S)
    check("build.gradle.kts signingConfigs block found", m is not None)
    if m:
        block = m.group(1)
        check("signingConfigs reads the computed credential vals, no env fallback",
              "storePassword = signingStorePassword" in block
              and "keyPassword = signingKeyPassword" in block
              and "System.getenv" not in block)
    check("publication branch requires VEERWAY_STORE_PASSWORD via requireSigningSecret",
          'signingStorePassword = requireSigningSecret("VEERWAY_STORE_PASSWORD")' in gradle)
    check("publication branch requires VEERWAY_KEY_PASSWORD via requireSigningSecret",
          'signingKeyPassword = requireSigningSecret("VEERWAY_KEY_PASSWORD")' in gradle)
    check("requireSigningSecret treats an empty env value as missing",
          "takeIf { it.isNotEmpty() }" in gradle)
    check("dev branch keeps the veerway defaults (env ?: veerway)",
          'System.getenv("VEERWAY_STORE_PASSWORD") ?: "veerway"' in gradle
          and 'System.getenv("VEERWAY_KEY_PASSWORD") ?: "veerway"' in gradle)
    check("alias default veerway is kept for both branches",
          gradle.count('?: "veerway"') >= 2 and "VEERWAY_KEY_ALIAS" in gradle)

    print("TEST BUILD_RELEASE_GATES: " + ("ALL PASS" if not fails else f"{len(fails)} FAIL: {fails}"))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
