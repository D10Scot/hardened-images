#!/usr/bin/env python3
"""resolve: parse the caller's Dockerfile and hardening.yaml into workflow outputs.

Usage: python -I resolve.py --image NAME --context DIR --dockerfile FILE --platforms CSV --sha SHA
Writes key=value lines to $GITHUB_OUTPUT (or stdout). Reads caller files only; holds no secrets.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "checker"))
import fingerprint  # noqa: E402
import hlib  # noqa: E402
import yaml  # noqa: E402

RUNNERS = {"linux/amd64": "ubuntu-24.04", "linux/arm64": "ubuntu-24.04-arm"}
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
FULL_REF = re.compile(r"^[A-Za-z0-9._/:-]+@sha256:[0-9a-f]{64}$")


def die(msg: str) -> None:
    print(f"resolve: {msg}", file=sys.stderr)
    sys.exit(1)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--context", required=True)
    ap.add_argument("--dockerfile", required=True)
    ap.add_argument("--platforms", required=True)
    ap.add_argument("--sha", required=True)
    a = ap.parse_args()

    if not IMAGE_RE.match(a.image):
        die(f"invalid image name {a.image!r}")
    platforms = [p.strip() for p in a.platforms.split(",") if p.strip()]
    if not platforms or any(p not in RUNNERS for p in platforms) or len(set(platforms)) != len(platforms):
        die(f"platforms must be a subset of {sorted(RUNNERS)}: {a.platforms!r}")
    if not re.fullmatch(r"[0-9a-f]{40}", a.sha):
        die("sha must be 40 hex")
    for label, v in (("context", a.context), ("dockerfile", a.dockerfile)):
        parts = v.split("/")
        if v.startswith("/") or ".." in parts or not re.fullmatch(r"[A-Za-z0-9._/-]+", v):
            die(f"{label} must be a plain relative path inside the repository: {v!r}")

    df = hlib.parse_dockerfile(Path(a.dockerfile).read_text())
    for ln, why in df.unsupported:
        die(f"Dockerfile:{ln} unsupported construct (parser differential risk): {why}")
    if not df.stages:
        die("Dockerfile has no FROM")
    if not df.syntax or not hlib.SYNTAX_RE.fullmatch(df.syntax):
        die(f"Dockerfile:{df.syntax_line or 1} `# syntax=` must be docker/dockerfile:<tag>@sha256:<64hex>, got {df.syntax!r}")
    final = df.stages[-1].image
    if not FULL_REF.match(final) or hlib.registry_of(final) != "dhi.io" or hlib.stage_ref(df, final, len(df.stages) - 1, index_ok=False) is not None:
        die(f"Dockerfile:{df.stages[-1].line} the final stage must be FROM a tag@sha256 pinned dhi.io image, got {final!r}")
    bases, seen = [], set()
    refs = [(s.line, s.image, "final" if s is df.stages[-1] else "build") for _, s in hlib.from_image_stages(df)]
    refs += [(ln, r, "copy") for ln, r in hlib.copy_from_images(df)]
    refs += [(ln, r, "mount") for ln, r in hlib.mount_from_images(df)]
    for ln, src, why in hlib.add_remote_unpinned(df):
        die(f"Dockerfile:{ln} ADD {src}: {why}")
    for ln, ref, role in refs:
        if not FULL_REF.match(ref):
            die(f"Dockerfile:{ln} base is not tag@sha256 pinned: {ref!r}")
        if ref in seen:
            continue
        seen.add(ref)
        bases.append({"ref": ref, "registry": hlib.registry_of(ref), "role": role, "line": ln})

    version = hlib.arg_default(df, "APP_VERSION")
    if not version:
        die("Dockerfile has no ARG APP_VERSION=<default>")
    tagver = version[1:] if version.startswith("v") else version
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", tagver):
        die(f"APP_VERSION not usable as a tag: {version!r}")

    hpath = Path(a.context) / "hardening.yaml"
    h = yaml.safe_load(hpath.read_text()) or {}
    entries = (h.get("egress") or {}).get("build") or []
    hosts = [e.get("host") if isinstance(e, dict) else None for e in entries]
    for host in hosts:
        if not hlib.valid_egress_host(host):
            die(f"invalid egress.build host {host!r}: need a lower-case DNS name with at least one dot, no wildcard, scheme, port or IP literal")
    egress = sorted(set(hosts))
    mode = h.get("mode")
    if mode not in ("S", "R", "W"):
        die("hardening.yaml mode must be S, R or W")

    # Content fingerprint of the repo's inputs (STANDARD 4.1). Any failure yields an empty value, which `publish`
    # never treats as "unchanged": fail toward publishing.
    try:
        fp = fingerprint.fingerprint(fingerprint.tree_entries(Path(".")), a.context, df, a.dockerfile)
    except (subprocess.CalledProcessError, OSError, ValueError) as e:
        print(f"resolve: warning: no inputs fingerprint ({type(e).__name__}); publish will not be skipped", file=sys.stderr)
        fp = ""

    short = a.sha[:7]
    out = {
        "version": tagver,
        "tags": json.dumps([tagver, f"{tagver}-{short}", "latest"]),
        "short_tag": f"{tagver}-{short}",
        "dhi_bases": json.dumps([b["ref"] for b in bases if b["registry"] == "dhi.io"]),
        "non_dhi_bases": json.dumps([b for b in bases if b["registry"] != "dhi.io"]),
        "platforms": ",".join(platforms),
        "matrix": json.dumps([{"platform": p, "runner": RUNNERS[p], "arch": p.split("/")[1]} for p in platforms]),
        "build_egress": " ".join(f"{x}:443" for x in egress),
        "mode": mode,
        "bases": json.dumps(bases),
        "syntax": df.syntax,
        "final_base": final,
        "remote_adds": json.dumps(hlib.remote_adds(df)),
        "inputs_fingerprint": fp,
        "source_date_epoch": os.environ.get("SOURCE_DATE_EPOCH", "0"),
    }
    sink = os.environ.get("GITHUB_OUTPUT")
    lines = "".join(f"{k}={v}\n" for k, v in out.items())
    if sink:
        with open(sink, "a") as f:
            f.write(lines)
    print(lines, end="")


if __name__ == "__main__":
    main()
