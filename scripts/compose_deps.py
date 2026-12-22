#!/usr/bin/env python3
"""Resolve + stage the Compose/AndroidX jar closure for the Gradle-less d8 build.

Walks the POM dependency graph (parent chains + dependencyManagement + BOM imports),
picks -android/-jvm KMP variants, downloads AARs/jars from Google Maven (dl.google.com,
direct - the host egress proxy 404s it) and Maven Central, and extracts every classes.jar
(+ any res/) under build-tools/compose/.

Run via scripts/compose-deps.sh. Idempotent: everything cached, never re-downloaded.

Integrity: every staged file is checksum-verified before it is consumed - the seed
artifacts against sha256 pins committed in scripts/compose-deps.sha256 (hard gate),
everything else against the sha256 sidecars the repositories publish (see
fetch_verified()). Cache hits are verified too: the cache may have been filled by a
tampered mirror. Manifest-update procedure: scripts/compose-deps.sh header.
"""
import glob
import hashlib
import argparse
import os
import re
import shutil
import struct
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

GOOGLE = "https://dl.google.com/dl/android/maven2"   # canonical Google Maven; via the
# egress proxy this host gets 404s, so fetch() falls back to a DIRECT connection.
# dl.google.com is also UNREACHABLE in some build environments (no DNS for it
# at all while the rest of the internet resolves), so every google artifact goes through
# a candidate list: dl.google.com first, the Aliyun mirror of google maven second (it
# serves the same artifacts and answers through the proxy), Maven Central last for
# pure-JVM coordinates. Connection-level failures fall through to the next candidate.
GOOGLE_MIRROR = "https://maven.aliyun.com/repository/google"
CENTRAL = "https://repo1.maven.org/maven2"
NS = "{http://maven.apache.org/POM/4.0.0}"

ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--compose", required=True)
ap.add_argument("--m3", required=True)
ap.add_argument("--activity", required=True)
ap.add_argument("--lifecycle", required=True)
ap.add_argument("--coroutines", required=True)
a = ap.parse_args()

OUT = a.out
POMS = os.path.join(OUT, "poms")
CACHE = os.path.join(OUT, "cache")
JARS = os.path.join(OUT, "androidx")
RES = os.path.join(OUT, "res")
PLUGINS = os.path.join(OUT, "plugins")
for d in (POMS, CACHE, JARS, RES):
    os.makedirs(d, exist_ok=True)
# JARS/ and RES/ are per-run intermediates (rebuilt from CACHE/ + the POM walk on every
# run; the consumers read jars.list/res.list, never these dirs directly): wipe them so
# files from an older layout (JARS/<aid>.jar, RES/<aid>) cannot linger - stale entries
# from the artifactId-only staging era would otherwise accumulate and eat disk.
for stale in glob.glob(os.path.join(JARS, "*")):
    os.remove(stale)
for stale in glob.glob(os.path.join(RES, "*")):
    if os.path.isdir(stale):
        shutil.rmtree(stale)
    else:
        os.remove(stale)

SEEDS = [
    ("androidx.compose.runtime", "runtime-android", a.compose),
    ("androidx.compose.runtime", "runtime-saveable-android", a.compose),
    ("androidx.compose.ui", "ui-android", a.compose),
    ("androidx.compose.foundation", "foundation-android", a.compose),
    ("androidx.compose.material3", "material3-android", a.m3),
    ("androidx.compose.material", "material-ripple-android", a.compose),
    ("androidx.activity", "activity", a.activity),
    ("androidx.activity", "activity-compose", a.activity),
    ("androidx.lifecycle", "lifecycle-runtime-android", a.lifecycle),
    ("org.jetbrains.kotlinx", "kotlinx-coroutines-android", a.coroutines),
    ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", a.coroutines),
]


def fetch(url, dest, attempts=3):
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        return True
    tmp = dest + ".tmp"
    # Direct (proxy-less) opener for the fallback attempt: dl.google.com answers 404
    # through this host's egress proxy while direct connections work fine.
    direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "veerway-compose-deps"})
            opener = direct_opener if attempt >= 2 else urllib.request.build_opener()
            with opener.open(req, timeout=120) as r, open(tmp, "wb") as f:
                shutil.copyfileobj(r, f)
            os.replace(tmp, dest)
            return True
        except (urllib.error.HTTPError, urllib.error.URLError, OSError) as e:
            if os.path.exists(tmp):
                os.remove(tmp)
            if isinstance(e, urllib.error.HTTPError):
                # A 404 is only definitive when it came from the DIRECT connection:
                # this host's egress proxy answers 404 for dl.google.com artifacts
                # that do exist, so a proxy-side 404 must fall through to the
                # direct retry below (attempt >= 2) instead of aborting resolution.
                if e.code in (400, 403) or (e.code == 404 and attempt >= 2):
                    print(f"compose-deps: {e.code} for {url}", file=sys.stderr)
                    return False
                if attempt >= attempts:
                    raise
            # Network-level hiccup (proxy tunnel reset, DNS blip: privoxy once
            # answered "404 No such domain" mid-gate while the same fetches succeeded a
            # minute before and after). HTTP answers stay definitive (4xx = absent, as
            # now); connection-level failures get a bounded retry with backoff instead
            # of aborting the whole resolution - silently swallowing them would drop a
            # staged variant ( crash class), so the retry must exhaust
            # before the error propagates.
            if attempt < attempts:
                print(f"compose-deps: retry {attempt}/{attempts - 1} for {url} "
                      f"after {type(e).__name__}", file=sys.stderr)
                time.sleep(2 * attempt)
                continue
            raise


def repo_candidates(repo, group, artifact, version, ext):
    """(url, authoritative) pairs to try for one artifact, in order.
    A google coordinate gets dl.google.com, then the Aliyun mirror (authoritative:
    it mirrors google maven 1:1, so its 404 settles "absent" even while dl.google.com
    is unreachable), then Central. A central coordinate gets Central (authoritative),
    then the google pair. Mirrors the old get_pom two-repo walk."""
    path = f"{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.{ext}"
    if repo == "google":
        return [
            (f"{GOOGLE}/{path}", False),
            (f"{GOOGLE_MIRROR}/{path}", True),
            (f"{CENTRAL}/{path}", False),
        ]
    return [
        (f"{CENTRAL}/{path}", True),
        (f"{GOOGLE}/{path}", False),
        (f"{GOOGLE_MIRROR}/{path}", False),
    ]


def fetch_first(candidates, dest):
    """Stage one artifact by trying each (url, authoritative) candidate.
    True  -> the file is staged.
    False -> the ARTIFACT-IS-Absent answer from the authoritative source for that repo
             type (a mirror 404 for a google coordinate, Central's 404 for a central
             one) - definitive, the other candidates are not tried any more.
    raise -> at least one CONNECTION-level failure while the outcome would rest on a
             non-decisive answer: the result would be inconclusive, so it propagates
             (silently swallowing network errors could drop a staged variant).
             Only the AUTHORITATIVE candidate's False settles "absent" (qva-cvwm): a
             non-authoritative "absent" (a proxy-side 400/403 for a mirror candidate)
             merely means "try the next candidate", and a connection failure anywhere
             in the walk outranks it - the network state would be inconclusive. """
    conn_exc = None
    for url, authoritative in candidates:
        try:
            if fetch(url, dest):
                return True
            if authoritative:
                return False   # the source that knows this coordinate says: absent
            # qva-cvwm: a NON-authoritative "absent" is NOT decisive - it must not
            # settle the artifact while an authoritative candidate can still answer;
            # fall through to the next candidate instead.
        except urllib.error.HTTPError:
            continue   # a definitive HTTP answer on a non-authoritative source -> next
        except (urllib.error.URLError, OSError) as e:
            conn_exc = e
            print(f"compose-deps: {url} unreachable ({type(e).__name__}), "
                  f"trying the next candidate", file=sys.stderr)
            continue
    # qva-cvwm: connection-level failures have priority - with at least one
    # candidate unreachable the network state is inconclusive, so no "absent" is
    # returned; the exception propagates (per the docstring above).
    if conn_exc is not None:
        raise conn_exc
    return False


# ---- checksum verification (pins + repository sidecars) ---------------------
MANIFEST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "compose-deps.sha256")
MANIFEST = {}   # cache-file name -> pinned sha256 ("<hash>  <cache-key>" lines, sha256sum format)
if os.path.exists(MANIFEST_PATH):
    with open(MANIFEST_PATH) as _mf:
        for _line in _mf:
            _line = _line.strip()
            if not _line or _line.startswith("#"):
                continue
            _digest, _sep, _name = _line.partition("  ")
            MANIFEST[_name.strip()] = _digest.strip().lower()

SEED_PIN_MISSING = []   # seed cache keys without a manifest pin; reported with ready lines at the end


def file_digest(algo, path):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _http_get(url, timeout=60):
    """GET a small text file (a checksum sidecar) through the proxy, then direct;
    None when no route answers. Best-effort: fetching a sidecar must never abort
    the run on its own - the caller decides what an unverifiable file means."""
    for opener in (urllib.request.build_opener(),
                   urllib.request.build_opener(urllib.request.ProxyHandler({}))):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "veerway-compose-deps"})
            with opener.open(req, timeout=timeout) as r:
                return r.read().decode("ascii", "replace")
        except Exception:
            continue
    return None


def sidecar_digest(candidates, repo):
    """(algo, digest, canonical) published by the repositories next to one
    artifact. The candidate list is tried in order, which puts the canonical
    source first for both repo types (dl.google.com for google coordinates,
    repo1.maven.org for central ones); a mirror's sidecar is only used when the
    canonical one is unreachable, and the caller warns then. .sha256 is tried
    before .sha1; the sha1 fallback exists because a few older artifacts never
    got a sha256 sidecar published (androidx interpolator 1.0.0 et al). Returns
    (None, None, False) when no sidecar is reachable or well-formed."""
    for url, _authoritative in candidates:
        for algo, hexlen in (("sha256", 64), ("sha1", 40)):
            body = _http_get(url + "." + algo)
            if body is None:
                continue
            token = body.strip().split()
            digest = token[0].lower() if token else ""
            if re.fullmatch(r"[0-9a-f]{%d}" % hexlen, digest):
                canonical = url.startswith(GOOGLE) if repo == "google" else url.startswith(CENTRAL)
                return algo, digest, canonical
    return None, None, False


def fetch_verified(candidates, dest, cache_key, repo, seed=False):
    """Stage one file with its integrity verified BEFORE anything consumes it.

    Verification ladder (strongest feasible scheme that does not break the build
    behind a DPI/blocked network):
      1. the sha256 pinned in the repo (scripts/compose-deps.sha256) - a hard gate:
         a pinned file that disagrees aborts the run; seed artifacts must be pinned;
      2. otherwise the sha256 sidecar the repositories publish next to the
         artifact, canonical source preferred; a checksum only a mirror vouches
         for logs an explicit warning;
      3. no sidecar reachable anywhere: warn and accept (dropping the build over
         an unreachable sidecar would break DPI-blocked networks).
    Cached files go through the same ladder on a cache hit - the cache may have
    been filled by a tampered mirror; a cached file that disagrees is dropped and
    re-fetched (self-healing), while a FRESH download that disagrees is an error.
    Returns the fetch_first() contract: True staged, False definitively absent,
    raise on an inconclusive network state."""
    pin = MANIFEST.get(cache_key)
    if seed and pin is None:
        SEED_PIN_MISSING.append(cache_key)
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        if pin is not None:
            if file_digest("sha256", dest) == pin:
                return True
            print(f"compose-deps: CACHED {cache_key} does not match its pinned sha256 - "
                  f"dropping the poisoned cache entry and re-fetching", file=sys.stderr)
            os.remove(dest)
        else:
            algo, digest, canonical = sidecar_digest(candidates, repo)
            if digest is None:
                print(f"compose-deps: WARNING: no checksum sidecar reachable for cached "
                      f"{cache_key}; accepting it unverified", file=sys.stderr)
                return True
            if file_digest(algo, dest) == digest:
                if not canonical:
                    print(f"compose-deps: WARNING: cached {cache_key} verified against a "
                          f"MIRROR checksum - the canonical source was unreachable", file=sys.stderr)
                return True
            print(f"compose-deps: CACHED {cache_key} does not match the published checksum - "
                  f"dropping it and re-fetching", file=sys.stderr)
            os.remove(dest)
    if not fetch_first(candidates, dest):
        return False
    if pin is not None:
        got = file_digest("sha256", dest)
        if got != pin:
            if seed:
                print(f"  {got}  {cache_key}   # replaces the stale pin for {cache_key}",
                      file=sys.stderr)
            errors.append(f"sha256 mismatch for {cache_key}: pinned {pin}, downloaded {got}")
    else:
        algo, digest, canonical = sidecar_digest(candidates, repo)
        if digest is None:
            print(f"compose-deps: WARNING: no checksum sidecar reachable for {cache_key}; "
                  f"accepted unverified", file=sys.stderr)
        else:
            got = file_digest(algo, dest)
            if got != digest:
                errors.append(f"{algo} mismatch for {cache_key}: published {digest}, "
                              f"downloaded {got}")
            elif not canonical:
                print(f"compose-deps: WARNING: {cache_key} verified against a MIRROR checksum - "
                      f"the canonical source was unreachable", file=sys.stderr)
    return True


def get_pom(repo, group, artifact, version, seed=False):
    dest = os.path.join(POMS, f"{group}.{artifact}.{version}.pom")
    # A pom can live on either repo (and google behind a mirror); the candidate
    # walk covers all of them, so one fetch_verified decides (and checksums it).
    if not fetch_verified(repo_candidates(repo, group, artifact, version, "pom"), dest,
                          f"{group}.{artifact}.{version}.pom", repo, seed):
        return None
    return ET.parse(dest).getroot()


def text(el, tag):
    child = el.find(NS + tag)
    if child is None or not child.text:
        return None
    return child.text.strip().strip("[]")   # strict version ranges appear as [1.2.3]


def _or(a, b):
    return a if a is not None else b


def dep_mgmt(root):
    """dependencyManagement map {(g,a): v}, following <scope>import</scope> BOMs and
    parents. Maven semantics: the PARENT chain is applied FIRST and the child's own
    dependencyManagement (including the BOMs it imports) overlays it - a child entry
    overrides the parent's, never the other way round."""
    out = {}
    parent = root.find(NS + "parent")
    if parent is not None:
        pg, pa, pv = text(parent, "groupId"), text(parent, "artifactId"), text(parent, "version")
        if pg and pa and pv:
            proot = _or(get_pom("google", pg, pa, pv), get_pom("central", pg, pa, pv))
            if proot is not None:
                out = dep_mgmt(proot)
    dm = root.find(NS + "dependencyManagement")
    if dm is not None:
        for dep in dm.findall(f"{NS}dependencies/{NS}dependency"):
            g, aid = text(dep, "groupId"), text(dep, "artifactId")
            v, scope, typ = text(dep, "version"), text(dep, "scope"), text(dep, "type")
            if not (g and aid and v):
                continue
            if scope == "import" and typ == "pom":
                child = _or(get_pom("google", g, aid, v), get_pom("central", g, aid, v))
                if child is not None:
                    out.update(dep_mgmt(child))
                continue
            out[(g, aid)] = v
    return out


def deps_of(root):
    dm = dep_mgmt(root)
    out = []
    for dep in root.findall(f"{NS}dependencies/{NS}dependency"):
        g, aid = text(dep, "groupId"), text(dep, "artifactId")
        v = text(dep, "version") or dm.get((g, aid))
        scope, typ, optional = text(dep, "scope"), text(dep, "type"), text(dep, "optional")
        if not (g and aid):
            continue
        if optional == "true" or scope in ("test", "provided"):
            continue
        if typ == "pom":
            continue
        out.append((g, aid, v))
    return out


def wanted(g):
    return g.startswith("androidx.") or g.startswith("org.jetbrains.kotlinx.")


def variant_order(g, artifact):
    if artifact.endswith(("-android", "-jvm")):
        return [artifact]
    if g.startswith("org.jetbrains.kotlinx"):
        return [artifact + "-jvm", artifact + "-android", artifact]
    return [artifact + "-android", artifact + "-jvm", artifact]


resolved = {}   # (g,a) -> kind: 'jar' | 'aar' | 'skip'
versions = {}   # (g,a) -> version staged for that coordinate (upgrade path below)
staged = {}     # (g,a) -> staged jar path for that coordinate
jar_files, res_dirs = [], []
res_by_key = {}   # (group, artifact, version) -> res root: group AND version in the key,
                  # so two groups publishing the same artifactId cannot collide
jar_meta = {}   # jar path -> (artifact, priority, version, group)
errors = []

DEPTH_CAP = 12   # recursion guard against cyclic/pathological dependency graphs


def depth_ok(coord, depth):
    """True when the resolver may recurse further. A silent truncation at the depth
    cap drops dependencies - the staged closure would be incomplete and the app
    crashes at runtime (the navigationevent-compose NoClassDefFoundError class) -
    so hitting the cap is SURFACED as a warning naming the truncated coordinate
    instead of passing unnoticed."""
    if depth < DEPTH_CAP:
        return True
    print(f"compose-deps: WARNING: depth cap {DEPTH_CAP} hit at {coord} - its "
          f"dependencies are NOT expanded; the staged closure may be incomplete",
          file=sys.stderr)
    return False


def prio(artifact):
    """Family preference for the class-union dedup pass (d8 rejects duplicate classes).
    -android beats every JVM/common variant; within the rest the official KMP suffixes win
    over the legacy base jar, -java8 and -ktx are fallbacks only."""
    if artifact.endswith("-android"):
        return 0
    if artifact.endswith("-jvm"):
        return 2
    if artifact.endswith("-java8"):
        return 3
    if artifact.endswith("-ktx"):
        return 4
    return 1


def family(artifact):
    for suf in ("-android", "-jvm", "-java8"):
        if artifact.endswith(suf):
            return artifact[: -len(suf)]
    return artifact


def vkey(v):
    """Segment-wise version comparison for conflict resolution: numeric segments compare
    numerically (2.10.0 > 2.9.2), anything else lexically, so prerelease strings stay sane."""
    segs = []
    for part in v.split("."):
        m = re.match(r"^(\d+)(.*)$", part)
        segs.append((0, int(m.group(1)), m.group(2)) if m else (1, 0, part))
    return tuple(segs)


def strip_methodparams(data):
    """Remove MethodParameters attributes from a class file.

    d8 8.2.2-dev NPEs ("String.length() ... <parameter1> is null") on MethodParameters
    entries whose name_index is 0 - unnamed/synthetic parameters, which the JVM spec allows
    and javac -parameters emits for inner-class captures (androidx.collection 1.6.0 and
    androidx.emoji2 both ship such classes). The attribute is pure reflection metadata;
    ART never reads it, so dropping it is behaviour-neutral. Returns the input unchanged
    (same object) when the class carries no MethodParameters."""
    i = 8
    cpc = struct.unpack_from(">H", data, i)[0]; i += 2
    mp_name_idx = -1
    idx = 1
    while idx < cpc:
        t = data[i]; i += 1
        if t == 1:
            sl = struct.unpack_from(">H", data, i)[0]; i += 2
            if data[i:i + sl] == b"MethodParameters":
                mp_name_idx = idx
            i += sl
        elif t in (7, 8, 16, 19, 20): i += 2
        elif t in (3, 4, 9, 10, 11, 12, 17, 18): i += 4
        elif t in (5, 6): i += 8; idx += 1
        elif t == 15: i += 3
        else: raise ValueError("bad constant-pool tag %d" % t)
        idx += 1
    if mp_name_idx < 0:
        return data
    out = bytearray(data[:i])                     # header + constant pool
    i += 6                                        # access_flags, this_class, super_class
    out += data[i - 6:i]
    ic = struct.unpack_from(">H", data, i)[0]; i += 2
    out += data[i - 2:i]
    i += 2 * ic
    out += data[i - 2 * ic:i]                     # interfaces
    for _ in range(2):                            # fields, then methods
        mc = struct.unpack_from(">H", data, i)[0]; i += 2
        out += data[i - 2:i]
        for _ in range(mc):
            i += 6
            out += data[i - 6:i]                  # access_flags, name_index, descriptor_index
            ac = struct.unpack_from(">H", data, i)[0]; i += 2
            cnt_pos = len(out)
            out += struct.pack(">H", 0)           # patched attr count below
            kept = 0
            for _ in range(ac):
                nmi = struct.unpack_from(">H", data, i)[0]; i += 2
                ln = struct.unpack_from(">I", data, i)[0]; i += 4
                if nmi == mp_name_idx:
                    i += ln
                    continue
                kept += 1
                out += struct.pack(">HI", nmi, ln) + data[i:i + ln]
                i += ln
            out[cnt_pos:cnt_pos + 2] = struct.pack(">H", kept)
    ac = struct.unpack_from(">H", data, i)[0]; i += 2   # class-level attributes
    cnt_pos = len(out)
    out += struct.pack(">H", 0)
    kept = 0
    for _ in range(ac):
        nmi = struct.unpack_from(">H", data, i)[0]; i += 2
        ln = struct.unpack_from(">I", data, i)[0]; i += 4
        if nmi == mp_name_idx:
            i += ln
            continue
        kept += 1
        out += struct.pack(">HI", nmi, ln) + data[i:i + ln]
        i += ln
    out[cnt_pos:cnt_pos + 2] = struct.pack(">H", kept)
    return bytes(out)


def stage_aar_res(z, names, aid, g, v):
    """Stage an AAR's res/ entries under RES/<group>.<artifact>.<version>; return
    res_root, or None when the AAR carries no res/. The group and version are part
    of the dir name: two groups can publish the same artifactId and an aid-only
    path would let the second one's resources clobber the first one's.
    An entry whose normalized target escapes res_root
    ('res/../../x', an absolute path - zip-slip) is rejected, never written, and
    recorded in errors: such an artifact is tampered with."""
    res_root = os.path.join(RES, f"{g}.{aid}.{v}")
    if not any(n.startswith("res/") for n in names):
        return None
    os.makedirs(res_root, exist_ok=True)
    for n in names:
        if n.startswith("res/") and not n.endswith("/"):
            target = os.path.normpath(os.path.join(res_root, n[len("res/"):]))
            if not target.startswith(res_root + os.sep):
                errors.append(f"{g}:{aid}:{v}: aar entry {n!r} escapes {res_root} - rejected")
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(n) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
    return res_root


def resolve(repo, g, aid, v, depth=0, seed=False):
    if v is None:
        errors.append(f"no version for {g}:{aid} (dep of depth {depth})")
        return
    key = (g, aid)
    if key in resolved:
        if vkey(v) <= vkey(versions[key]):
            return
        # A HIGHER version of the same coordinate arrived (first-wins used to keep
        # the lower one, e.g. activity 1.7.0 against activity-compose 1.8.2's requirement).
        # Drop the staged lower jar and re-resolve at the higher version.
        old = staged.get(key)
        if old is not None and old in jar_files:
            jar_files.remove(old)
            jar_meta.pop(old, None)
    root = get_pom(repo, g, aid, v, seed=seed)
    if root is None:
        # the coordinate itself may be a KMP root whose children exist; try variants
        for cand in variant_order(g, aid):
            if cand == aid:
                break
            if get_pom(repo, g, cand, v, seed=seed) is not None:
                resolve(repo, g, cand, v, depth, seed=seed)
                return
        errors.append(f"pom not found: {g}:{aid}:{v}")
        return
    packaging = text(root, "packaging") or "jar"
    if packaging == "pom":
        resolved[key] = "skip"   # aggregator/bom: no binary of its own
        versions[key] = v
        for cand in variant_order(g, aid):
            if cand != aid and get_pom(repo, g, cand, v, seed=seed) is not None:
                resolve(repo, g, cand, v, depth + 1, seed=seed)
        return
    ext = "aar" if packaging == "aar" else "jar"
    dest = os.path.join(CACHE, f"{g}.{aid}.{v}.{ext}")
    if not fetch_verified(repo_candidates(repo, g, aid, v, ext), dest,
                          f"{g}.{aid}.{v}.{ext}", repo, seed):
        errors.append(f"artifact not found: {g}:{aid}:{v}.{ext}")
        return
    # The staged path carries group AND version: two different groups can publish the
    # same artifactId, and an aid-only path let the second group's classes.jar silently
    # overwrite the first one's in the staging dir.
    jar_name = f"{g}.{aid}.{v}.jar"
    jar_dest = os.path.join(JARS, jar_name)
    if ext == "jar":
        shutil.copyfile(dest, jar_dest)
    else:
        with zipfile.ZipFile(dest) as z:
            names = z.namelist()
            has_classes = "classes.jar" in names
            if has_classes:
                with z.open("classes.jar") as src, open(jar_dest, "wb") as dst:
                    shutil.copyfileobj(src, dst)
            res_root = stage_aar_res(z, names, aid, g, v)
            if res_root is not None:
                res_by_key[(g, aid, v)] = res_root
        if not has_classes:
            # No classes.jar means NO jar to stage - even when the AAR carried res/
            # (a res-only AAR). The old guard ("and aid not in res_by_aid") let a
            # res-only AAR fall through to jar_files.append() although jar_dest was
            # never written: the dedup pass then crashed on the missing file - or
            # worse, silently re-used a stale jar from a prior run.
            # legacy KMP-root aar (e.g. androidx.savedstate:savedstate:1.3.1) carries no
            # classes.jar and no res: nothing to stage, its variant siblings carry the code
            resolved[key] = "skip-empty"
            versions[key] = v
            # The packaging=pom branch above recurses into the -android/-jvm
            # variant siblings, but a KMP root published as an (empty) AAR fell through to
            # here and returned WITHOUT recursing - so androidx.navigationevent:
            # navigationevent-compose (root AAR, no classes.jar, required by activity-compose
            # for androidx.navigationevent.compose.LocalNavigationEventDispatcherOwner) never
            # pulled navigationevent-compose-android, and the app crashed at runtime with
            # NoClassDefFoundError as soon as RulesTab composed its ExposedDropdownMenuBox.
            # Recurse into the variants here too, exactly like the pom branch.
            if depth_ok(f"{g}:{aid}:{v}", depth):
                for cand in variant_order(g, aid):
                    if cand != aid and get_pom(repo, g, cand, v, seed=seed) is not None:
                        resolve(repo, g, cand, v, depth + 1, seed=seed)
            return
    jar_files.append(jar_dest)
    jar_meta[jar_dest] = (aid, prio(aid), v, g)
    versions[key] = v
    staged[key] = jar_dest
    resolved[key] = ext
    if depth_ok(f"{g}:{aid}:{v}", depth):
        for dg, da, dv in deps_of(root):
            if wanted(dg):
                resolve(repo, dg, da, dv, depth + 1)


for g, aid, v in SEEDS:
    resolve("google" if g.startswith("androidx.") else "central", g, aid, v, seed=True)

if SEED_PIN_MISSING:
    print("compose-deps: seed artifact(s) without a sha256 pin in scripts/compose-deps.sha256 - "
          "add these lines (bump procedure: scripts/compose-deps.sh header):", file=sys.stderr)
    for key in SEED_PIN_MISSING:
        # poms live in POMS/, binaries in CACHE/ - look in both.
        path = next((p for p in (os.path.join(POMS, key), os.path.join(CACHE, key))
                     if os.path.exists(p)), None)
        print(f"  {file_digest('sha256', path)}  {key}" if path
              else f"  <re-run after fetching>  {key}", file=sys.stderr)
    errors.append(f"{len(SEED_PIN_MISSING)} seed artifact(s) are not pinned in "
                  f"scripts/compose-deps.sha256")

if errors:
    print("compose-deps ERRORS:", file=sys.stderr)
    for e in errors:
        print("  " + e, file=sys.stderr)
    sys.exit(1)

# dedup pass: several family members can end up in the graph (base jar + -android + -jvm of the
# same KMP module). d8 fails on duplicate classes, so keep the class union with one owner per
# class, preferred jar first (family()/prio() above); ties break by resolution order.
# On top of that, per-module version conflict resolution - a module (group + family)
# whose jars carry different versions keeps ONLY the highest version's classes. Class-union
# dedup alone mixed e.g. androidx.collection 1.0.0 (base jar, pre-KMP) with 1.6.0 (-jvm):
# the old classes won the shared names by priority and the new top-level functions called
# into a stale API. Same-version siblings (base + -android + -jvm of one release) still
# union as before.
FINAL = os.path.join(OUT, "androidx-final")
os.makedirs(FINAL, exist_ok=True)
for stale in glob.glob(os.path.join(FINAL, "*.jar")):   # jars dropped by version
    os.remove(stale)                                     # conflict must not linger from a prior run
mod_top = {}   # (group, family) -> highest version seen for that module
final_claim = {}   # <aid>.jar output name -> (group, version) that claimed it
for jf in jar_files:
    aid, _p, v, g = jar_meta[jf]
    mk = (g, family(aid))
    if mk not in mod_top or vkey(v) > vkey(mod_top[mk]):
        mod_top[mk] = v
owner = {}
mk_seen = {}
mp_stripped = 0
for jf in sorted(jar_files, key=lambda p: (jar_meta[p][1], jar_files.index(p))):
    aid, _p, v, g = jar_meta[jf]
    mk = (g, family(aid))
    if vkey(v) < vkey(mod_top[mk]):
        print(f"compose-deps: {os.path.basename(jf)} {v} superseded by {mod_top[mk]} "
              f"of module {g}:{family(aid)}, dropped")
        continue
    with zipfile.ZipFile(jf) as z:
        # keep every .class plus the META-INF module indexes: a jar without its
        # *.kotlin_module file loses top-level-function resolution in kotlinc (proved with
        # runtime-android 1.13.1: remember/mutableStateOf unresolved until the module file
        # is put back). .version files are harmless bookkeeping.
        keep = [n for n in z.namelist()
                if (n.endswith(".class") and n not in owner)
                or (n.startswith("META-INF/") and (n.endswith(".kotlin_module") or n.endswith(".version")))]
        for n in keep:
            if n.endswith(".class"):
                owner[n] = jf
            elif n.endswith(".kotlin_module"):
                if n in mk_seen and mk_seen[n] != jf:
                    print(f"compose-deps: kotlin_module collision {n}: {os.path.basename(mk_seen[n])} vs {os.path.basename(jf)}", file=sys.stderr)
                mk_seen[n] = jf
        dropped = [n for n in z.namelist() if n.endswith(".class") and n in owner and owner[n] != jf]
        # The OUTPUT name stays <aid>.jar: oracle.sh/test-kotlinc.sh/lint.sh hardcode
        # kotlinx-coroutines-core-jvm.jar & lifecycle-viewmodel-android.jar by path.
        # The group-qualified name lives in the staging path (JARS/) only. Two groups
        # publishing the same artifactId would collide here - surface it as an error
        # instead of letting the second module's classes silently replace the first's.
        out_name = f"{aid}.jar"
        claim = final_claim.get(out_name)
        if claim is not None and claim[0] != g:
            errors.append(f"artifactId collision in the d8 output: {g}:{aid} and "
                          f"{claim[0]}:{aid} both stage {out_name} - one module's classes "
                          f"would be lost")
            print(f"compose-deps ERROR: {out_name} claimed by {claim[0]}:{aid}, "
                  f"collides with {g}:{aid}", file=sys.stderr)
            continue
        final_claim[out_name] = (g, v)
        out_jar = os.path.join(FINAL, out_name)
        with zipfile.ZipFile(out_jar, "w", zipfile.ZIP_DEFLATED) as zo:
            for n in keep:
                if n.endswith(".class"):
                    data = z.read(n)
                    fixed = strip_methodparams(data)
                    if fixed is not data:
                        mp_stripped += 1
                    zo.writestr(n, fixed)
                else:
                    zo.writestr(n, z.read(n))
        if dropped:
            print(f"compose-deps: {os.path.basename(jf)}: {len(dropped)} classes already owned by a preferred jar, dropped")
if mp_stripped:
    print(f"compose-deps: stripped MethodParameters from {mp_stripped} class entries "
          f"(d8 8.2.2-dev NPEs on unnamed parameters)")
if errors:   # collisions surfaced inside the dedup pass still hard-fail the run
    print("compose-deps ERRORS:", file=sys.stderr)
    for e in errors:
        print("  " + e, file=sys.stderr)
    sys.exit(1)

# res/ stays per-artifact: every AAR carries its own res/values/values.xml (different
# content, same path), so merging by path would clobber them. build.sh hands each dir to
# aapt2 compile separately and links all zips - aapt2 merges resources by name at link time.
# Res dirs get the same per-module version filter as the jars - an old-version
# AAR (e.g. compose ui 1.2.1 next to ui-android 1.13.1) would otherwise hand aapt2 a
# second copy of every string and fail the link with "conflicting value" errors.
res_top = {}   # (group, family) -> ((group, aid, version), res_root): highest version wins
for (g_res, aid_res, v_res) in res_by_key:
    mk = (g_res, family(aid_res))
    if mk not in res_top or vkey(v_res) > vkey(res_top[mk][0][2]):
        res_top[mk] = ((g_res, aid_res, v_res), res_by_key[(g_res, aid_res, v_res)])
res_dirs = sorted(root for (_k, root) in res_top.values())
for (g_res, aid_res, v_res) in sorted(res_by_key):
    top = res_top[(g_res, family(aid_res))]
    if top[0] != (g_res, aid_res, v_res):
        print(f"compose-deps: res/{g_res}.{aid_res} {v_res} superseded by {top[0][2]} "
              f"of module {g_res}:{family(aid_res)}, dropped")

with open(os.path.join(OUT, "jars.list"), "w") as f:
    f.write("\n".join(sorted(glob.glob(os.path.join(FINAL, "*.jar")))) + "\n")
with open(os.path.join(OUT, "res.list"), "w") as f:
    f.write("\n".join(sorted(res_dirs)) + ("\n" if res_dirs else ""))
print(f"compose-deps: {len(jar_files)} jars staged in {JARS}, {len(res_dirs)} res dirs")