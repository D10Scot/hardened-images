#!/usr/bin/env python3
"""Helpers for the scan/publish jobs. Subcommands: expiry, digests, fscheck."""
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


def main() -> int:
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("digests"); p.add_argument("archive"); p.set_defaults(fn=cmd_digests)
    p = sp.add_parser("expiry"); p.add_argument("--trivy", default=".trivyignore.yaml"); p.add_argument("--grype", default=".grype.yaml"); p.add_argument("--today"); p.set_defaults(fn=cmd_expiry)
    p = sp.add_parser("fscheck"); p.add_argument("archive"); p.add_argument("--hardening"); p.add_argument("--today"); p.set_defaults(fn=cmd_fscheck)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
