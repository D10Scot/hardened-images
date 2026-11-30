#!/usr/bin/env python3
"""Render templates/ into an image repository directory.

  python -I scripts/render.py repo --out DIR --image NAME --upstream owner/repo --sha SHA --tag vX.Y.Z --mode-reason TEXT
  python -I scripts/render.py verify-block --image NAME
Existing files in --out that are not template outputs (Dockerfile, hardening.yaml, ...) are left alone.
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checker"))
import hlib  # noqa: E402


def run_example(h: dict, image: str) -> str:
    parts = ["docker run -d --name " + image, "  --read-only"]
    for w in h.get("writable") or []:
        if w["type"] == "tmpfs":
            parts.append(f"  --tmpfs {w['path']}:{w.get('options', 'size=64m')}")
        else:
            parts.append(f"  -v {image}-data:{w['path']}")
    parts.append("  --cap-drop ALL" + "".join(f" --cap-add {c['cap']}" for c in h.get("cap_add") or []))
    parts.append("  --security-opt no-new-privileges=true")
    parts.append(f"  --user {h['user']}")
    parts += [f"  -p 127.0.0.1:{p}:{p}" for p in h.get("ports") or []]
    parts.append(f"  ghcr.io/d10scot/{image}:latest")
    return " \\\n".join(parts)


def main() -> int:
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("repo")
    for k in ("out", "image", "upstream", "sha", "tag", "mode-reason"):
        r.add_argument("--" + k, required=True)
    r.add_argument("--repo-slug", help="source repo slug when it is not D10Scot/<image>-hardened (the central fixture)")
    r.add_argument("--slsa-claim", default=hlib.SLSA_CLAIM_DEFAULT)
    v = sp.add_parser("verify-block")
    v.add_argument("--image", required=True)
    v.add_argument("--repo-slug")
    a = ap.parse_args()
    if a.cmd == "verify-block":
        print(hlib.verify_block(a.image, a.repo_slug or f"D10Scot/{a.image}-hardened"))
        return 0
    out = Path(a.out)
    h = yaml.safe_load((out / "hardening.yaml").read_text())
    repo = a.repo_slug or f"D10Scot/{a.image}-hardened"
    subs = {
        "image": a.image, "app": a.image, "repo": repo, "sha": a.sha, "tag": a.tag, "upstream": a.upstream,
        "mode": f"{h['mode']} ({ {'S': 'source build', 'R': 'repackage verified binary', 'W': 'verify-and-wrap'}[h['mode']] })",
        "mode_reason": a.mode_reason, "slsa_claim": a.slsa_claim, "user": h["user"],
        "verify_block": hlib.verify_block(a.image, repo), "run_example": run_example(h, a.image),
    }
    tpl = ROOT / "templates"
    for src in sorted(p for p in tpl.rglob("*") if p.is_file()):
        rel = src.relative_to(tpl)
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        text = src.read_text()
        text = re.sub(r"\{\{(\w+)\}\}", lambda m: subs[m.group(1)], text)
        dst.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
