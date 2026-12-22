#!/usr/bin/env python3
"""Helpers for the scan/publish jobs. Subcommands: expiry, digests, fscheck, buildcheck, upstream, osvgate."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import os
import re
import shlex
import sys
import tarfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "checker"))
import hlib  # noqa: E402
import ignorefiles  # noqa: E402
import lockscope  # noqa: E402
import yaml  # noqa: E402


def oci_manifest(tf: tarfile.TarFile) -> tuple[str, dict]:
    idx = json.load(tf.extractfile("index.json"))
    descs = idx["manifests"]
    if len(descs) != 1:
        raise SystemExit(f"archive index.json has {len(descs)} manifests; expected exactly 1")
    d = descs[0]
    if "index" in d["mediaType"]:
        inner = json.load(tf.extractfile("blobs/" + d["digest"].replace(":", "/")))
        if len(inner["manifests"]) != 1:
            raise SystemExit("nested index with !=1 manifest")
        d = inner["manifests"][0]
    mf = json.load(tf.extractfile("blobs/" + d["digest"].replace(":", "/")))
    return d["digest"], mf


def cmd_digests(a) -> int:
    h = hashlib.sha256()
    with open(a.archive, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    with tarfile.open(a.archive) as tf:
        digest, mf = oci_manifest(tf)
        cfg = json.load(tf.extractfile("blobs/" + mf["config"]["digest"].replace(":", "/")))
    out = {"manifest_digest": digest, "archive_sha256": h.hexdigest(), "architecture": cfg.get("architecture"), "os": cfg.get("os"), "user": (cfg.get("config") or {}).get("User", "")}
    print(json.dumps(out))
    return 0


def cmd_expiry(a) -> int:
    today = dt.datetime.now(dt.timezone.utc).date() if not a.today else dt.date.fromisoformat(a.today)
    findings = ignorefiles.check(Path(a.trivy), Path(a.grype), today)
    for f, rule, _, msg in findings:
        print(f"::error file={f}::ignore-file {rule}: {msg}")
    return 1 if findings else 0


FORBIDDEN = ["bin/sh", "usr/bin/sh", "bin/bash", "usr/bin/bash", "sbin/apk", "usr/bin/apk", "usr/bin/apt", "usr/bin/apt-get", "usr/bin/dpkg", "usr/bin/rpm", "bin/busybox"]


def cmd_fscheck(a) -> int:
    allowed = set()
    today = dt.date.fromisoformat(a.today) if a.today else dt.datetime.now(dt.timezone.utc).date()
    expired = []
    if a.hardening and Path(a.hardening).exists():
        h = yaml.safe_load(Path(a.hardening).read_text()) or {}
        for e in h.get("exceptions") or []:
            if str(e.get("rule", "")).startswith("fs:"):
                # Expiry is enforced here as well as by checker C07: the scheduled publish path never runs lint.
                d = ignorefiles._date(e.get("expires"))
                if d is None or d < today:
                    expired.append(f"hardening.yaml exception {e['rule']}: expires {e.get('expires')!r} is missing, invalid or before {today}; it is not honoured")
                else:
                    allowed.add(e["rule"][3:].lstrip("/"))
    files: dict[str, tarfile.TarInfo] = {}
    with tarfile.open(a.archive) as tf:
        _, mf = oci_manifest(tf)
        for layer in mf["layers"]:
            lf = tf.extractfile("blobs/" + layer["digest"].replace(":", "/"))
            with tarfile.open(fileobj=lf, mode="r|*") as lt:
                for m in lt:
                    p = m.name.lstrip("./").lstrip("/")
                    base = p.rsplit("/", 1)[-1]
                    if base.startswith(".wh."):
                        gone = (p.rsplit("/", 1)[0] + "/" if "/" in p else "") + base[4:]
                        for k in [k for k in files if k == gone or k.startswith(gone + "/")]:
                            del files[k]
                        continue
                    files[p] = m
    bad = list(expired)
    for p, m in sorted(files.items()):
        if (m.isfile() or m.islnk()) and m.mode & 0o6000:
            bad.append(f"{p}: setuid/setgid bit set (mode {oct(m.mode)})")
    for p in FORBIDDEN:
        if p in files and p not in allowed:
            bad.append(f"/{p}: shell or package manager present in final image")
    for b in bad:
        print(f"::error::fscheck: {b}")
    print(f"fscheck: {len(files)} paths inspected, {len(bad)} violations")
    return 1 if bad else 0


def _material_problems(mats: list, allowed_digests: set[str], http_adds: set[tuple[str, str]], git_adds: set[tuple[str, str]]) -> list[str]:
    bad = []
    for m in mats:
        uri = m.get("uri") if isinstance(m, dict) else None
        dg = m.get("digest") if isinstance(m, dict) else None
        if not isinstance(uri, str) or not isinstance(dg, dict) or not dg:
            bad.append(f"material {m!r} has no uri or no digest")
        elif uri.startswith("pkg:docker/"):
            if set(dg) != {"sha256"} or dg["sha256"] not in allowed_digests:
                bad.append(f"image material {uri} (digest {dg}) is not a base or the syntax frontend that resolve verified; an image BuildKit fetched was never gated (parser differential)")
        elif uri.startswith(("http://", "https://")) and set(dg) == {"sha256"}:
            if (uri, dg["sha256"]) not in http_adds:
                bad.append(f"http material {uri} sha256:{dg['sha256']} matches no checksum-pinned ADD in the Dockerfile")
        elif uri.startswith(("http://", "https://", "ssh://", "git://")) and set(dg) == {"sha1"}:
            # BuildKit v0.35.1 records the source as written, fragment included (`...git#<commit>[:subdir]`); sampled 2026-11-30.
            base, _, frag = uri.partition("#")
            if (base, dg["sha1"]) not in git_adds or (frag and frag.split(":", 1)[0] != dg["sha1"]):
                bad.append(f"git material {uri} commit {dg['sha1']} matches no commit-pinned ADD in the Dockerfile")
        else:
            bad.append(f"material {uri!r} with digest {dg} is not a recognised image, http or git source")
    return bad


def cmd_buildcheck(a) -> int:
    """Post-build ground truth: BuildKit's own record of what it fetched must be exactly what resolve declared and verify-bases gated."""
    bad: list[str] = []
    try:
        meta = json.loads(Path(a.metadata).read_text())
    except (OSError, ValueError) as e:
        print(f"::error::buildcheck: cannot read build metadata {a.metadata}: {e}")
        return 1
    prov = meta.get("buildx.build.provenance")
    mats = None
    if isinstance(prov, dict):
        mats = prov.get("materials")
        if mats is None and isinstance(prov.get("buildDefinition"), dict):
            mats = prov["buildDefinition"].get("resolvedDependencies")
    if not isinstance(mats, list):
        bad.append("metadata has no buildx.build.provenance materials list (was BUILDX_METADATA_PROVENANCE=max set?); cannot see what BuildKit fetched, failing closed")
        mats = []
    allowed = set()
    for b in json.loads(a.bases):
        allowed.add(b["ref"].rsplit("@sha256:", 1)[1])
    allowed.add(a.syntax.rsplit("@sha256:", 1)[1])
    adds = json.loads(a.remote_adds)
    http_adds = {(x["url"], x["sha256"]) for x in adds if x["kind"] == "http"}
    git_adds = {(x["url"], x["commit"]) for x in adds if x["kind"] == "git"}
    bad += _material_problems(mats, allowed, http_adds, git_adds)
    with tarfile.open(a.archive) as tf:
        idx = json.load(tf.extractfile("index.json"))
        top = idx["manifests"][0]["digest"]
        if meta.get("containerimage.digest") != top:
            bad.append(f"containerimage.digest {meta.get('containerimage.digest')} != archive index.json manifest {top}: the archive is not what this build produced")
        _, mf = oci_manifest(tf)
        cfg = json.load(tf.extractfile("blobs/" + mf["config"]["digest"].replace(":", "/")))
    want = json.loads(a.final_diff_ids).get(a.platform)
    have = (cfg.get("rootfs") or {}).get("diff_ids") or []
    if not want:
        bad.append(f"no verified diff_ids for {a.platform} from verify-bases")
    elif have[:len(want)] != want:
        bad.append(f"image rootfs.diff_ids do not start with the verified final base's {len(want)} layers for {a.platform}: the final stage is not built on the gated base")
    for b in bad:
        print(f"::error::buildcheck: {b}")
    print(f"buildcheck: {len(mats)} materials, {len(bad)} violations")
    return 1 if bad else 0


# ---------------------------------------------------------------- OSV-Scanner on lockfiles (STANDARD 6.2, 7)
_ANNOTATION = re.compile(r"# renovate: datasource=(\S+) depName=(\S+)")
_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9._-]{1,100}")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
HIGH = 7.0  # CVSS: HIGH is 7.0-8.9 and CRITICAL 9.0-10.0, the same cut as Trivy's HIGH,CRITICAL


def cmd_upstream(a) -> int:
    """Print `repo=<owner/repo>` and `commit=<40 hex>` of the Mode S upstream source from the Dockerfile's annotated ARG pair."""
    text = Path(a.dockerfile).read_text()
    raw = text.splitlines()
    df = hlib.parse_dockerfile(text)
    # Exactly one defaulted ARG of each name and no ENV that sets them: a later stage redeclaring APP_COMMIT would make the
    # build use a commit this scan never saw. Every ARG/ENV is tokenised into key[=value] pairs (multi-pair ARG, quotes,
    # legacy `ENV k v`); anything that cannot be modelled fails closed.
    defaults: dict[str, list] = {"APP_COMMIT": [], "APP_VERSION": []}
    # Anything hlib cannot read the way BuildKit does (this includes ONBUILD, whose wrapped ARG/ENV would run in a child build)
    problems: list[str] = [f"line {ln_}: {why}" for ln_, why in df.unsupported]
    for ins in df.instrs:
        if ins.op not in ("ARG", "ENV"):
            continue
        try:
            toks = shlex.split(ins.args, posix=True)
        except ValueError as e:
            problems.append(f"line {ins.line}: cannot tokenise `{ins.op} {ins.args}` ({e})")
            continue
        if ins.op == "ENV" and toks and "=" not in toks[0]:
            pairs = [(toks[0], " ".join(toks[1:]))]  # legacy `ENV key value`
        else:
            pairs = [(t.split("=", 1)[0], t.split("=", 1)[1] if "=" in t else None) for t in toks]
        for k, v in pairs:
            if not _IDENT.fullmatch(k):  # `$X`, `${X}` or quoted-expansion keys may be expanded by BuildKit into APP_COMMIT
                problems.append(f"line {ins.line}: {ins.op} key {k!r} is not a plain identifier")
                continue
            if k in defaults:
                if ins.op == "ENV":
                    problems.append(f"line {ins.line}: ENV sets {k}")
                elif v is not None:
                    defaults[k].append((ins, v))
    if problems:
        print("::error::upstream: " + "; ".join(problems) + "; the scanned commit may not be the built one")
        return 1
    annotations = [l for l in raw if _ANNOTATION.match(l.strip())]
    nc, nv = len(defaults["APP_COMMIT"]), len(defaults["APP_VERSION"])
    if nc != 1 or nv != 1 or len(annotations) != 1:
        print(f"::error::upstream: the Dockerfile must declare exactly one `ARG APP_COMMIT=` default (found {nc}), one `ARG APP_VERSION=` default (found {nv}) and one renovate annotation (found {len(annotations)}); otherwise the scanned commit may not be the built one")
        return 1
    commit = defaults["APP_COMMIT"][0][1]
    ln = defaults["APP_VERSION"][0][0].line
    prev = next((raw[j].strip() for j in range(ln - 2, -1, -1) if raw[j].strip()), "") if ln else ""
    m = _ANNOTATION.match(prev)
    if not m or m.group(1) != "github-tags" or not _REPO.fullmatch(m.group(2)):
        print(f"::error::upstream: the line above ARG APP_VERSION must be `# renovate: datasource=github-tags depName=<owner>/<repo>`, got {prev!r}; cannot locate the upstream source for the lockfile scan")
        return 1
    if not commit or not re.fullmatch(r"[0-9a-f]{40}", commit):
        print("::error::upstream: ARG APP_COMMIT must be 40 hex")
        return 1
    print(f"repo={m.group(2)}")
    print(f"commit={commit}")
    return 0


def _fixed_versions(vuln: dict, name: str) -> list[str]:
    out = []
    for aff in vuln.get("affected") or []:
        if (aff.get("package") or {}).get("name") not in (name, None):
            continue
        for rng in aff.get("ranges") or []:
            out += [str(e["fixed"]) for e in rng.get("events") or [] if isinstance(e, dict) and e.get("fixed")]
    return out


def ghsa_severity(ghsa_id: str) -> str:
    """GitHub's rating (LOW/MODERATE/HIGH/CRITICAL) of an advisory, from api.osv.dev `database_specific.severity` (sampled 2026-12-04)."""
    if not re.fullmatch(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}", ghsa_id):
        raise ValueError(f"not a GHSA id: {ghsa_id!r}")
    import urllib.request

    with urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{ghsa_id}", timeout=20) as r:  # noqa: S310 (fixed https host)
        sev = (json.load(r).get("database_specific") or {}).get("severity")
    if sev not in ("LOW", "MODERATE", "HIGH", "CRITICAL"):
        raise ValueError(f"{ghsa_id} has no database_specific.severity in LOW/MODERATE/HIGH/CRITICAL (got {sev!r})")
    return sev


def osv_gate(doc: dict, ignores: list[dict], lookup=ghsa_severity, *, classify=None, demoted: list | None = None) -> tuple[list[str], list[str], dict]:
    """The section 7 gate applied to `osv-scanner --format json`: a finding with CVSS >= 7.0 and a fixed version fails unless
    an unexpired ignore entry (`.trivyignore.yaml`, the one record of reason and expiry) names one of its ids.
    A fixable group OSV has no score for is rated through its GHSA alias (`lookup`, injectable); a failed lookup fails closed,
    and a group with no GHSA alias is warned. Returns (blocking, warnings, counts).
    `classify(source path, name, version)` may name a class ("dev_only", "not_installed"): such a fixable HIGH+ or unrated
    group is appended to `demoted` as (source path, class, rated, name@version, line) instead of blocking or being rated."""
    demoted = [] if demoted is None else demoted
    results = doc.get("results") if isinstance(doc, dict) else None
    if not isinstance(results, list):
        return ["osv-scanner output has no `results` list; cannot tell what was scanned, failing closed"], [], {}
    blocking: list[str] = []
    warnings: list[str] = []
    counts = {"vulnerable_packages": 0, "groups": 0, "gated": 0, "ignored": 0, "unfixed": 0, "unrated_fixable": 0, "dev_only": 0, "not_installed": 0}
    for res in results:
        src = (res.get("source") or {}).get("path", "?")
        for pkg in res.get("packages") or []:
            if not pkg.get("groups"):
                continue  # `--all-packages` also lists clean packages
            counts["vulnerable_packages"] += 1
            info = pkg.get("package") or {}
            name, ver = info.get("name", "?"), info.get("version", "?")
            purl = str(info.get("purl", "")).split("@", 1)[0]
            cls = classify(src, name, ver) if classify else None
            vulns = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            for g in pkg.get("groups") or []:
                counts["groups"] += 1
                ids = set(g.get("ids") or []) | set(g.get("aliases") or [])
                fixed = sorted({f for i in g.get("ids") or [] for f in _fixed_versions(vulns.get(i, {}), name)})
                ms = str(g.get("max_severity") or "").strip()
                label = f"{'/'.join(g.get('ids') or ['?'])} in {name}@{ver} ({src})"
                ignored = any(e.get("id") in ids and (not e.get("purls") or purl in e["purls"]) for e in ignores)
                ghsa_high = False
                if not ms:
                    if not fixed:
                        continue
                    counts["unrated_fixable"] += 1
                    if cls:
                        if ignored:
                            counts["ignored"] += 1
                        else:
                            demoted.append((src, cls, False, f"{name}@{ver}", f"{label}: no severity in OSV, fixed in {', '.join(fixed)}"))
                        continue
                    ghsa = sorted(i for i in ids if i.startswith("GHSA-"))
                    if not ghsa:
                        warnings.append(f"{label}: no severity in OSV and no GHSA alias to rate it, fixed in {', '.join(fixed)}; not gated")
                        continue
                    ratings, failed = [], []
                    for gid in ghsa:  # every alias: a lenient first alias must not hide a HIGH second one
                        try:
                            ratings.append(lookup(gid))
                        except Exception as e:  # network, HTTP or shape: a finding we cannot rate is not a pass
                            failed.append(f"{gid} ({type(e).__name__}: {e})")
                    if failed:
                        blocking.append(f"{label}: no severity in OSV and the severity lookup of {', '.join(failed)} failed; failing closed")
                        continue
                    rating = max(ratings, key=("LOW", "MODERATE", "HIGH", "CRITICAL").index)
                    if rating not in ("HIGH", "CRITICAL"):
                        warnings.append(f"{label}: no severity in OSV, {'/'.join(ghsa)} rated {rating}, fixed in {', '.join(fixed)}; not gated")
                        continue
                    ghsa_high, sev = True, 9.0 if rating == "CRITICAL" else HIGH
                    label += f" [rated {rating} via {'/'.join(ghsa)}]"
                else:
                    try:
                        sev = float(ms)
                    except ValueError:
                        blocking.append(f"{label}: unparseable max_severity {ms!r}, failing closed")
                        continue
                if sev < HIGH and not ghsa_high:
                    continue
                if not fixed:
                    counts["unfixed"] += 1
                    warnings.append(f"{label}: severity {sev}, no fixed version; reported, not gated")
                    continue
                if ignored:
                    counts["ignored"] += 1
                    continue
                if cls:
                    counts[cls] += 1
                    demoted.append((src, cls, True, f"{name}@{ver}", f"{label}: severity {sev}, fixed in {', '.join(fixed)}"))
                    continue
                counts["gated"] += 1
                blocking.append(f"{label}: severity {sev}, fixed in {', '.join(fixed)}; fix it or add a reviewed, expiring entry to .trivyignore.yaml (and .grype.yaml)")
    return blocking, warnings, counts


def classifier(doc: object, root: Path | None, not_installed: set[str]):
    """(classify function for osv_gate, one warning per lockfile that could not be classified)."""
    classes: dict[str, set | None] = {}  # source path -> dev-only (name, version), or None for the whole lockfile not installed
    fallbacks: list[str] = []
    results = doc.get("results") if isinstance(doc, dict) else None
    for res in results if isinstance(results, list) else []:
        src = (res.get("source") or {}).get("path", "?")
        packages = res.get("packages") or []
        if not any(p.get("groups") for p in packages):
            continue
        rel = src.removeprefix("/src/")
        if rel != src and rel in not_installed:
            classes[src] = None
            continue
        if root is None:
            continue
        try:
            found = lockscope.classify(root, rel)
            if found is None:
                continue
            prod, seen = found
            reported = {((p.get("package") or {}).get("name"), (p.get("package") or {}).get("version")) for p in packages}
            if reported - seen:
                raise lockscope.Unclassifiable("a reported package is not in the parsed lockfile")
            classes[src] = reported - prod
        except Exception as e:  # YAMLError, RecursionError, shape errors: all keep the findings blocking
            why = e.reason if isinstance(e, lockscope.Unclassifiable) else type(e).__name__  # never parser text
            fallbacks.append(f"{src}: cannot tell dev-only from production ({why}); every finding in it counts as production")

    def classify(src: str, name: str, ver: str) -> str | None:
        if src not in classes:
            return None
        if classes[src] is None:
            return "not_installed"
        return "dev_only" if (name, ver) in classes[src] else None

    return classify, fallbacks


def _cmd_text(s: str) -> str:
    """One log line: report and lockfile text cannot start a workflow command of its own. The runner reads `::` only at
    the start of a line, but the older `##[` form anywhere in it."""
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace("##[", "## [")


def _md_text(s: str) -> str:
    s = html.escape(" ".join(s.splitlines()), quote=False)
    for c in "`|@[]":
        s = s.replace(c, f"&#{ord(c)};")
    return s


def _summaries(demoted: list) -> list[str]:
    """One line per lockfile and class: how many, and which packages."""
    groups: dict[tuple[str, str], list] = {}
    for src, cls, rated, pkg, _ in demoted:
        groups.setdefault((src, cls), []).append((rated, pkg))
    out = []
    for (src, cls), found in groups.items():
        rated = sum(r for r, _ in found)
        pkgs = ", ".join(f"{p} x{n}" if n > 1 else p for p, n in sorted(Counter(p for _, p in found).items()))
        unrated = f" and {len(found) - rated} unrated" if len(found) > rated else ""
        out.append(f"{src}: {rated} {cls.replace('_', '-')} HIGH+ fixable{unrated} finding(s), not gated: {pkgs}")
    return out


def _scan_config(a) -> tuple[list[str], set[str]]:
    """(reasons the gate must fail, upstream lockfile paths declared not installed) from hardening.yaml `scan`."""
    if not a.hardening or not Path(a.hardening).exists():
        return [], set()
    try:
        h = yaml.safe_load(Path(a.hardening).read_text()) or {}
        if not isinstance(h, dict):
            raise ValueError("not a mapping")
    except Exception as e:
        return [f"hardening.yaml is unreadable or not a mapping ({type(e).__name__})"], set()
    problems = [f"hardening.yaml {p}" for p in hlib.scan_problems(h)]
    entries = [] if problems else (h.get("scan") or {}).get("not_installed") or []
    if a.scope != "upstream" or not entries:  # the image repo's own lockfiles are never "not installed"
        return problems, set()
    try:
        report = json.loads(Path(a.context_report).read_text()) if a.context_report else None
    except (OSError, ValueError):
        report = None
    backing = lockscope.declaration_problems(entries, Path(a.root or "."), Path(a.context) if a.context else None, report)
    return [f"hardening.yaml scan.not_installed: {p}" for p in backing], {e["path"] for e in entries}


def cmd_osvgate(a) -> int:
    today = dt.datetime.now(dt.timezone.utc).date() if not a.today else dt.date.fromisoformat(a.today)
    try:
        doc = json.loads(Path(a.report).read_text())
    except (OSError, ValueError) as e:
        print(f"::error::osvgate: cannot read the osv-scanner report {a.report}: {e}")
        return 1
    ignores: list[dict] = []
    ig = Path(a.trivy)
    if ig.exists():
        for e in (yaml.safe_load(ig.read_text()) or {}).get("vulnerabilities") or []:
            d = ignorefiles._date(e.get("expired_at"))
            if d is not None and d >= today and e.get("statement"):  # an expired or reasonless entry is not honoured
                ignores.append(e)
    problems, not_installed = _scan_config(a)
    classify, fallbacks = classifier(doc, Path(a.root) if a.root else None, not_installed)
    demoted: list = []
    blocking, warnings, counts = osv_gate(doc, ignores, classify=classify, demoted=demoted)
    for p in problems:
        print(_cmd_text(f"::error::osvgate: {p}"))
    # GitHub shows only about 10 warning annotations per step: fallbacks first, then one per lockfile and class.
    notable = fallbacks + _summaries(demoted)
    for w in notable + warnings:
        print(_cmd_text(f"::warning::osvgate: {w}"))
    for _, cls, _, _, line in demoted:
        print(_cmd_text(f"  not gated ({cls.replace('_', '-')}): {line}"))
    if notable and os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(f"### OSV gate, {a.scope} lockfiles\n\n" + "".join(f"- {_md_text(n)}\n" for n in notable) + "\n")
    for b in blocking:
        print(_cmd_text(f"::error::osvgate: {b}"))
    print(f"osvgate: {a.report}: {counts}, {len(blocking)} blocking")
    return 1 if blocking or problems else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("digests"); p.add_argument("archive"); p.set_defaults(fn=cmd_digests)
    p = sp.add_parser("expiry"); p.add_argument("--trivy", default=".trivyignore.yaml"); p.add_argument("--grype", default=".grype.yaml"); p.add_argument("--today"); p.set_defaults(fn=cmd_expiry)
    p = sp.add_parser("upstream"); p.add_argument("dockerfile"); p.set_defaults(fn=cmd_upstream)
    p = sp.add_parser("osvgate"); p.add_argument("report"); p.add_argument("--trivy", default=".trivyignore.yaml"); p.add_argument("--today")
    p.add_argument("--scope", choices=("upstream", "context"), default="context")
    for k in ("root", "hardening", "context", "context-report"):
        p.add_argument("--" + k)
    p.set_defaults(fn=cmd_osvgate)
    p = sp.add_parser("fscheck"); p.add_argument("archive"); p.add_argument("--hardening"); p.add_argument("--today"); p.set_defaults(fn=cmd_fscheck)
    p = sp.add_parser("buildcheck")
    for k in ("metadata", "archive", "platform", "bases", "syntax", "remote-adds", "final-diff-ids"):
        p.add_argument("--" + k, required=True)
    p.set_defaults(fn=cmd_buildcheck)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
