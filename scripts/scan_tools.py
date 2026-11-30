#!/usr/bin/env python3
"""Helpers for the scan/publish jobs. Subcommands: expiry, digests, fscheck, buildcheck."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "checker"))
import ignorefiles  # noqa: E402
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


def main() -> int:
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("digests"); p.add_argument("archive"); p.set_defaults(fn=cmd_digests)
    p = sp.add_parser("expiry"); p.add_argument("--trivy", default=".trivyignore.yaml"); p.add_argument("--grype", default=".grype.yaml"); p.add_argument("--today"); p.set_defaults(fn=cmd_expiry)
    p = sp.add_parser("fscheck"); p.add_argument("archive"); p.add_argument("--hardening"); p.add_argument("--today"); p.set_defaults(fn=cmd_fscheck)
    p = sp.add_parser("buildcheck")
    for k in ("metadata", "archive", "platform", "bases", "syntax", "remote-adds", "final-diff-ids"):
        p.add_argument("--" + k, required=True)
    p.set_defaults(fn=cmd_buildcheck)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
