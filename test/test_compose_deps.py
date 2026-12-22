#!/usr/bin/env python3
"""Coverage for scripts/compose_deps.py: malicious-AAR res/ extraction (zip-slip)
plus the qva-xtb7 build-hardening items.

The module cannot be imported - it resolves the dependency graph over the network
at import time - so the functions under test are lifted out of the source with ast
and exec'd against a primed namespace (RES, errors, fake get_pom/fetch_verified).
Run standalone from the repo root:
    python3 test/test_compose_deps.py

Items covered (ticket qva-xtb7):
  1. res-only AAR (no classes.jar) must be treated as "no jar" AFTER its res/ is
     recorded - never appended to jar_files as a jar that was never written;
  2. dependencyManagement: the parent chain applies FIRST, the child's own entries
     overlay it (Maven semantics) - the parent must not overwrite the child;
  3. the depth cap must be surfaced as a warning naming the truncated coordinate,
     not truncate the graph silently;
  4. jar/res staging paths and res meta keys carry group AND version - two groups
     publishing the same artifactId must not collide.

Plus (ticket qva-cvwm): fetch_first() candidate-list probe - a NON-authoritative
"absent" (proxy-side 403) must not settle the artifact as absent while an
authoritative candidate ended in a connection-level failure (raise/inconclusive
wins), while an authoritative 404 still settles "absent"; the qva-55bw bounded
retry inside fetch() is pinned to stay.
"""
import ast
import io
import os
import re
import shutil
import sys
import tempfile
import types
import xml.etree.ElementTree as ET
import urllib.error
import zipfile
from typing import Any

SCRIPT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                       os.pardir, "scripts", "compose_deps.py"))

fails = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" - " + detail) if detail and not cond else ""))
    if not cond:
        fails.append(name)


def load_source():
    """Parse the resolver source once; return (tree, source)."""
    with open(SCRIPT, encoding="utf-8") as f:
        src = f.read()
    return ast.parse(src, SCRIPT), src


def load_funcs(tree, *names):
    """Exec the named top-level functions out of the script source (ast-lifting:
    the module's top level resolves the graph over the network, see module
    docstring). Returns the namespace the caller primes before each use."""
    fns = {}
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            fns[n.name] = n
    # Lenient on purpose: against a script version that lacks one of the functions
    # (e.g. before the qva-xtb7 fix there is no depth_ok()), the lifted module is
    # still exec'd and the individual checks fail with their own red evidence
    # instead of the harness aborting the whole run.
    ns: dict[str, Any] = {}
    exec(compile(ast.Module(body=[fns[n] for n in names if n in fns], type_ignores=[]),
                 SCRIPT, "exec"), ns)
    return ns


def load_consts(tree, *names):
    """Lift simple module-level constant assignments (NAME = <literal>)."""
    out = {}
    for n in tree.body:
        if (isinstance(n, ast.Assign) and len(n.targets) == 1
                and isinstance(n.targets[0], ast.Name) and n.targets[0].id in names
                and isinstance(n.value, ast.Constant)):
            out[n.targets[0].id] = n.value.value
    return out   # lenient: a missing constant falls back in the caller


# ---------------------------------------------------------------- pom builders

POM_NS = "{http://maven.apache.org/POM/4.0.0}"


def make_pom(packaging=None, parent=None, dm=None, deps=None):
    """Minimal POM document: packaging, <parent>, <dependencyManagement> entries
    [(g, a, v)], top-level <dependencies> [(g, a, v_or_None)]."""
    parts = ['<project xmlns="http://maven.apache.org/POM/4.0.0">']
    if parent:
        parts.append(f"<parent><groupId>{parent[0]}</groupId>"
                     f"<artifactId>{parent[1]}</artifactId><version>{parent[2]}</version></parent>")
    if packaging:
        parts.append(f"<packaging>{packaging}</packaging>")
    if dm:
        entries = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId>"
                          f"<version>{v}</version></dependency>" for g, a, v in dm)
        parts.append(f"<dependencyManagement><dependencies>{entries}</dependencies>"
                     f"</dependencyManagement>")
    if deps:
        entries = ""
        for g, a, v in deps:
            entries += (f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId>"
                        + (f"<version>{v}</version>" if v else "") + "</dependency>")
        parts.append(f"<dependencies>{entries}</dependencies>")
    parts.append("</project>")
    return "".join(parts)


def make_aar(entries):
    """In-memory AAR zip: {entry_name: bytes}."""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        for n, data in entries.items():
            z.writestr(n, data)
    return bio.getvalue()


# ------------------------------------------------------- resolver-level harness

def build_resolver(tmp, poms, artifacts):
    """Prime a namespace holding the REAL resolver functions (text/_or/dep_mgmt/
    deps_of/prio/family/vkey/wanted/variant_order/depth_ok/stage_aar_res/resolve/
    repo_candidates) against FAKE get_pom/fetch_verified registries.

    poms:      {(g, aid, v): pom_xml}
    artifacts: {"<g>.<aid>.<v>.<ext>": bytes}  (cache_key of fetch_verified)
    Returns (ns, state) where state carries the mutable globals + stderr buffer."""
    tree, _src = load_source()
    ns = load_funcs(tree, "text", "_or", "dep_mgmt", "deps_of", "prio", "family",
                    "vkey", "wanted", "variant_order", "depth_ok", "stage_aar_res",
                    "resolve", "repo_candidates")
    ns.update(load_consts(tree, "NS", "DEPTH_CAP", "GOOGLE", "GOOGLE_MIRROR", "CENTRAL"))
    ns["os"] = os
    ns["re"] = re
    ns["shutil"] = shutil
    ns["zipfile"] = zipfile

    def fake_get_pom(repo, group, artifact, version, seed=False):
        xml = poms.get((group, artifact, version))
        return ET.fromstring(xml) if xml is not None else None

    def fake_fetch_verified(candidates, dest, cache_key, repo, seed):
        data = artifacts[cache_key]
        with open(dest, "wb") as f:
            f.write(data)
        return True

    errbuf = io.StringIO()
    ns["sys"] = types.SimpleNamespace(stderr=errbuf)
    ns["get_pom"] = fake_get_pom
    ns["fetch_verified"] = fake_fetch_verified
    ns["POMS"] = os.path.join(tmp, "poms")
    ns["CACHE"] = os.path.join(tmp, "cache")
    ns["JARS"] = os.path.join(tmp, "androidx")
    ns["RES"] = os.path.join(tmp, "res")
    for d in ("POMS", "CACHE", "JARS", "RES"):
        os.makedirs(ns[d], exist_ok=True)

    state = {
        "errors": [], "resolved": {}, "versions": {}, "staged": {},
        "jar_files": [], "res_by_key": {}, "jar_meta": {},
        # Legacy artifactId-only keys: primed so an UNFIXED script (which writes
        # res_by_aid/res_meta) still runs to its real assertion failures instead
        # of dying on a harness NameError; the fixed script ignores them.
        "res_by_aid": {}, "res_meta": {},
    }
    ns.update(state)
    return ns, state, errbuf


# ------------------------------------------------------------------- the tests

def test_zip_slip(tmp):
    """The pre-existing malicious-AAR containment coverage (qva-zmc5), kept in
    step with the new RES/<group>.<artifact>.<version> layout."""
    tree, _src = load_source()
    ns = load_funcs(tree, "stage_aar_res")
    ns["os"] = os
    ns["shutil"] = shutil
    res = os.path.join(tmp, "res")
    ns["RES"] = res
    ns["errors"] = []
    aar = os.path.join(tmp, "malicious.aar")
    with zipfile.ZipFile(aar, "w") as z:
        z.writestr("res/values/values.xml", "<resources/>")
        z.writestr("res/../../escape.txt", "escaped")                       # -> tmp/escape.txt
        z.writestr("res/" + os.path.join(tmp, "escape-abs.txt"), "escaped")  # absolute after res/ strip
        z.writestr("res/.", "dot")                                           # normalizes to res_root
        z.writestr("classes.jar", b"not-a-real-jar")
    with zipfile.ZipFile(aar) as z:
        root = ns["stage_aar_res"](z, z.namelist(), "malicious", "com.example", "1.0")

    check("stage_aar_res returns the res root for an AAR that carries res/",
          root == os.path.join(res, "com.example.malicious.1.0"), repr(root))
    check("the legit res/ entry is staged under res_root",
          os.path.isfile(os.path.join(res, "com.example.malicious.1.0", "values", "values.xml")))
    check("'res/../../escape.txt' is not written outside res_root",
          not os.path.exists(os.path.join(tmp, "escape.txt")))
    check("the absolute-path entry is not not written outside res_root",
          not os.path.exists(os.path.join(tmp, "escape-abs.txt")))
    check("'res/.' does not overwrite res_root itself", os.path.isdir(res))
    check("every escaping entry is rejected into errors (3), the legit one is not",
          len(ns["errors"]) == 3 and all("escapes" in e and "rejected" in e for e in ns["errors"]),
          repr(ns["errors"]))

    # An AAR without res/ stages nothing and reports None.
    ns["errors"] = []
    bare = os.path.join(tmp, "bare.aar")
    with zipfile.ZipFile(bare, "w") as z:
        z.writestr("classes.jar", b"x")
        z.writestr("AndroidManifest.xml", "<manifest/>")
    with zipfile.ZipFile(bare) as z:
        root2 = ns["stage_aar_res"](z, z.namelist(), "bare", "com.example", "1.0")
    check("an AAR without res/ returns None and stages nothing",
          root2 is None and ns["errors"] == []
          and not os.path.exists(os.path.join(res, "com.example.bare.1.0")))


def test_res_only_aar(tmp):
    """Item 1: a res-only AAR (no classes.jar) is 'no jar' even after its res/ was
    recorded - jar_files must never receive a jar that was not written; the variant
    siblings still carry the code."""
    poms = {
        ("com.example", "reslib", "1.0"): make_pom(packaging="aar"),
        ("com.example", "reslib-android", "1.0"): make_pom(packaging="jar"),
    }
    artifacts = {
        "com.example.reslib.1.0.aar": make_aar({"res/values/values.xml": "<resources/>",
                                                "AndroidManifest.xml": "<m/>"}),
        "com.example.reslib-android.1.0.jar": b"variant-jar-bytes",
    }
    ns, st, errbuf = build_resolver(tmp, poms, artifacts)
    ns["resolve"]("central", "com.example", "reslib", "1.0")

    check("item1: the res-only AAR is recorded skip-empty, not staged as a jar",
          st["resolved"].get(("com.example", "reslib")) == "skip-empty",
          repr(st["resolved"]))
    check("item1: jar_files holds ONLY the written variant jar (no never-written jar)",
          len(st["jar_files"]) == 1
          and os.path.basename(st["jar_files"][0]) == "com.example.reslib-android.1.0.jar"
          and all(os.path.isfile(j) for j in st["jar_files"]),
          repr(st["jar_files"]))
    check("item1: the res/ of the res-only AAR IS recorded, under the group+version key",
          ("com.example", "reslib", "1.0") in st["res_by_key"]
          and os.path.isfile(os.path.join(st["res_by_key"][("com.example", "reslib", "1.0")],
                                          "values", "values.xml")),
          repr(st["res_by_key"]))


def test_dep_mgmt_order(tmp):
    """Item 2: parent dependencyManagement applies first, the child's entries
    overlay it - the child's version of a shared coordinate must win."""
    poms = {
        ("com.example", "parentpom", "2.0"): make_pom(
            dm=[("com.example", "sharedlib", "1.0"), ("com.example", "otherlib", "9.9")]),
        ("com.example", "childpom", "1.0"): make_pom(
            parent=("com.example", "parentpom", "2.0"),
            dm=[("com.example", "sharedlib", "2.0")],
            deps=[("com.example", "sharedlib", None)]),
    }
    tree, _src = load_source()
    ns = load_funcs(tree, "text", "_or", "dep_mgmt", "deps_of")
    ns["NS"] = load_consts(tree, "NS")["NS"]
    ns["get_pom"] = lambda repo, g, a, v, seed=False: (
        ET.fromstring(poms[(g, a, v)]) if (g, a, v) in poms else None)
    ns["errors"] = []

    child_root = ET.fromstring(poms[("com.example", "childpom", "1.0")])
    dm = ns["dep_mgmt"](child_root)
    check("item2: the child's own depMgmt entry overrides the parent's",
          dm.get(("com.example", "sharedlib")) == "2.0", repr(dm))
    check("item2: parent-only entries are still inherited",
          dm.get(("com.example", "otherlib")) == "9.9", repr(dm))
    deps = ns["deps_of"](child_root)
    check("item2: deps_of picks the child's version for the versionless dependency",
          deps == [("com.example", "sharedlib", "2.0")], repr(deps))


def test_depth_cap(tmp):
    """Item 3: hitting the depth cap is surfaced as a warning naming the truncated
    coordinate - not a silent graph truncation."""
    depth_cap = load_consts(load_source()[0], "DEPTH_CAP").get("DEPTH_CAP", 12)
    # chain c0 -> c1 -> ... -> c(depth_cap + 2): c0 resolves at depth 0, so the
    # coordinate resolved at depth == depth_cap is cn == depth_cap and is the one
    # whose dependencies the cap truncates.
    n = depth_cap + 3
    poms, artifacts = {}, {}
    for i in range(n):
        deps = [("androidx.chain", f"chain-c{i + 1}", "1.0")] if i < n - 1 else []
        poms[("androidx.chain", f"chain-c{i}", "1.0")] = make_pom(packaging="jar", deps=deps)
        artifacts[f"androidx.chain.chain-c{i}.1.0.jar"] = f"bytes-{i}".encode()
    ns, st, errbuf = build_resolver(tmp, poms, artifacts)
    ns["resolve"]("central", "androidx.chain", "chain-c0", "1.0")

    resolved_n = len(st["resolved"])
    check("item3: recursion stops at the depth cap (coordinates 0..cap resolved)",
          resolved_n == depth_cap + 1, f"resolved={resolved_n} cap={depth_cap}")
    check("item3: the truncation is surfaced as a warning naming the capped coordinate",
          "WARNING" in errbuf.getvalue()
          and f"androidx.chain:chain-c{depth_cap}:1.0" in errbuf.getvalue()
          and "depth cap" in errbuf.getvalue(),
          repr(errbuf.getvalue()))


def test_staging_collision(tmp):
    """Item 4: staged jar paths and res meta keys carry group AND version - two
    groups publishing the same artifactId must not clobber each other."""
    poms = {
        ("com.alpha", "shared", "1.0"): make_pom(packaging="jar"),
        ("com.beta", "shared", "1.0"): make_pom(packaging="jar"),
        ("com.gamma", "sharedres", "2.0"): make_pom(packaging="aar"),
        ("com.delta", "sharedres", "2.0"): make_pom(packaging="aar"),
    }
    artifacts = {
        "com.alpha.shared.1.0.jar": b"alpha-bytes",
        "com.beta.shared.1.0.jar": b"beta-bytes",
        "com.gamma.sharedres.2.0.aar": make_aar({"res/values/values.xml": "<g/>"}),
        "com.delta.sharedres.2.0.aar": make_aar({"res/values/values.xml": "<d/>"}),
    }
    ns, st, errbuf = build_resolver(tmp, poms, artifacts)
    ns["resolve"]("central", "com.alpha", "shared", "1.0")
    ns["resolve"]("central", "com.beta", "shared", "1.0")
    ns["resolve"]("central", "com.gamma", "sharedres", "2.0")
    ns["resolve"]("central", "com.delta", "sharedres", "2.0")

    jar_paths = st["jar_files"]
    check("item4: two groups, one artifactId -> two distinct staged jar paths",
          len(jar_paths) == 2 and len(set(jar_paths)) == 2, repr(jar_paths))
    contents = set()
    for jf in jar_paths:
        contents.add((os.path.basename(jf), open(jf, "rb").read()))
    check("item4: both jars keep their own content under a group-qualified name "
          "(no overwrite, no stale reuse)",
          contents == {("com.alpha.shared.1.0.jar", b"alpha-bytes"),
                       ("com.beta.shared.1.0.jar", b"beta-bytes")},
          repr(sorted(c[0] for c in contents)))
    res_keys = sorted(st["res_by_key"])
    check("item4: res meta keys carry group AND version (no artifactId collision)",
          res_keys == [("com.delta", "sharedres", "2.0"), ("com.gamma", "sharedres", "2.0")],
          repr(res_keys))
    res_contents = set()
    for k, root in st["res_by_key"].items():
        with open(os.path.join(root, "values", "values.xml"), "rb") as f:
            res_contents.add(f.read())
        check(f"item4: res dir of {k[0]} is group+version qualified",
              os.path.basename(root) == f"{k[0]}.{k[1]}.{k[2]}", root)
    check("item4: both AARs keep their own res content",
          res_contents == {b"<g/>", b"<d/>"}, repr(res_contents))


# -------------------------------------------------- fetch_first probe (qva-cvwm)

def fetch_first_ns(tmp):
    """Prime a namespace holding the REAL fetch_first + repo_candidates against a
    fake fetch injected per scenario. Returns (ns, errbuf)."""
    tree, _src = load_source()
    ns = load_funcs(tree, "fetch_first", "repo_candidates")
    ns.update(load_consts(tree, "GOOGLE", "GOOGLE_MIRROR", "CENTRAL"))
    errbuf = io.StringIO()
    ns["sys"] = types.SimpleNamespace(stderr=errbuf)
    ns["urllib"] = urllib
    ns["os"] = os
    return ns, errbuf


def test_fetch_first_authoritative(tmp):
    """qva-cvwm: only an AUTHORITATIVE candidate's False may settle "absent".
    Non-authoritative 403 + authoritative conn failure + Central conn failure
    must RAISE (inconclusive), never return "definitively absent"; an
    authoritative 404 must still settle absent; a staged file short-circuits."""
    ns, _err = fetch_first_ns(tmp)
    dest = os.path.join(tmp, "shared-1.0.aar")
    cands = ns["repo_candidates"]("google", "com.alpha", "shared", "1.0", "aar")
    check("qva-cvwm: candidate list carries the authoritative flag per source",
          cands[0][1] is False and cands[1][1] is True and cands[2][1] is False,
          repr(cands))

    def run(behavior):
        tried = []

        def fake_fetch(url, d, attempts=3):
            tried.append(url)
            b = behavior[url]
            if b is True:
                return True
            if b is False:
                return False
            raise b

        ns["fetch"] = fake_fetch
        raised = None
        res = "<unset>"
        try:
            res = ns["fetch_first"](cands, dest)
        except Exception as e:
            raised = e
        return res, raised, tried

    # 1. the qva-cvwm anchor scenario: non-authoritative 403 + authoritative
    #    conn failure + Central conn failure -> inconclusive (raise), NOT absent.
    conn = urllib.error.URLError("connection reset")
    res, raised, tried = run({cands[0][0]: False, cands[1][0]: conn, cands[2][0]: conn})
    check("qva-cvwm: non-authoritative 403 + authoritative conn_exc + Central conn_exc "
          "-> raise (inconclusive), not 'definitively absent'",
          isinstance(raised, urllib.error.URLError),
          f"returned {res!r}, raised {raised!r}")

    # 2. authoritative 404 still settles "absent" (decisive answer wins, no raise).
    res, raised, tried = run({cands[0][0]: False, cands[1][0]: False})
    check("qva-cvwm: authoritative 404 -> absent (False, no raise), later candidates not tried",
          res is False and raised is None and tried == [cands[0][0], cands[1][0]],
          f"returned {res!r}, raised {raised!r}, tried {tried}")

    # 3. a staged file short-circuits the walk.
    res, raised, tried = run({cands[0][0]: True})
    check("qva-cvwm: staged file -> True after the first candidate only",
          res is True and raised is None and tried == [cands[0][0]],
          f"returned {res!r}, raised {raised!r}, tried {tried}")


def test_fetch_bounded_retry_kept(tmp):
    """qva-55bw regression pin: fetch() must keep its bounded retry - a persistent
    connection-level failure is retried `attempts` times with the 2s/4s backoff
    and only then propagates; it must never be swallowed into 'absent'."""
    tree, _src = load_source()
    ns = load_funcs(tree, "fetch")
    opens = {"count": 0}
    sleeps = []

    class FakeOpener:
        def open(self, req, timeout):
            opens["count"] += 1
            raise urllib.error.URLError("proxy tunnel reset")

    ns["time"] = types.SimpleNamespace(sleep=sleeps.append)
    ns["os"] = os
    ns["shutil"] = shutil
    ns["sys"] = types.SimpleNamespace(stderr=io.StringIO())
    ns["urllib"] = types.SimpleNamespace(
        request=types.SimpleNamespace(
            build_opener=lambda *a: FakeOpener(),
            ProxyHandler=lambda *a: object(),
            Request=lambda *a, **k: None),
        error=urllib.error)
    dest = os.path.join(tmp, "never-written.aar")
    raised = None
    try:
        ns["fetch"]("http://example.invalid/a.aar", dest)
    except urllib.error.URLError as e:
        raised = e
    check("qva-55bw kept: fetch() retries a persistent connection failure with the "
          "bounded attempts (3) + 2s/4s backoff, then raises",
          isinstance(raised, urllib.error.URLError) and opens["count"] == 3
          and sleeps == [2, 4],
          f"raised {raised!r}, opens={opens['count']}, sleeps={sleeps}")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        for name, fn in (("zipslip", test_zip_slip), ("resonly", test_res_only_aar),
                         ("dep_mgmt", test_dep_mgmt_order), ("depthcap", test_depth_cap),
                         ("collision", test_staging_collision),
                         ("fetchfirst", test_fetch_first_authoritative),
                         ("fetchretry", test_fetch_bounded_retry_kept)):
            d = os.path.join(tmp, name)
            os.makedirs(d, exist_ok=True)
            try:
                fn(d)
            except SystemExit as e:
                check(f"{name}: runs against the current script", False, f"exit {e.code}")
            except Exception as e:   # e.g. NameError against an unfixed script
                check(f"{name}: runs against the current script", False,
                      f"{type(e).__name__}: {e}")

    print("TEST COMPOSE_DEPS: " + ("ALL PASS" if not fails else f"{len(fails)} FAIL: {fails}"))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()