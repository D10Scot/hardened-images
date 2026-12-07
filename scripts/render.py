#!/usr/bin/env python3
"""Render templates/ into an image repository directory (STANDARD 12, PLAN D1).

  python -I scripts/render.py init --out DIR
  python -I scripts/render.py repo --out DIR --image NAME --upstream owner/repo --sha SHA --tag vX.Y.Z \
      --mode-reason TEXT --licence SPDX [--repo-slug O/N] [--slsa-claim TEXT] [--upstream-assurance TEXT] [--force-seeds]
  python -I scripts/render.py verify --image NAME [--repo-slug O/N]
  python -I scripts/render.py verify-block --image NAME [--repo-slug O/N]

Template classes (MANIFEST):
  canonical  always written; the checker (C04, C05, C10) enforces them byte for byte.
  seed       written only if absent (--force-seeds overwrites); the image repo owns them afterwards.
  init       written only by `init`, never over an existing file.
Every refusal exits 2 as `render: <file>:<line>: <reason>` before any file is written.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checker"))
import hlib  # noqa: E402

MANIFEST: dict[str, str] = {
    ".github/workflows/build.yml": "canonical",
    ".github/workflows/lint.yml": "canonical",
    ".github/workflows/rescan.yml": "canonical",
    "renovate.json": "canonical",
    "docs/VERIFY.md": "canonical",
    "README.md": "seed",
    "SECURITY.md": "seed",
    "docs/SLSA.md": "seed",
    "docs/known-defects.md": "seed",
    ".trivyignore.yaml": "seed",
    ".grype.yaml": "seed",
    "LICENSE": "seed",
    "hardening.yaml": "init",
}
# C05 compares the callers against the template at the pinned SHA, substituting only these three.
CALLER_TEMPLATES = (".github/workflows/build.yml", ".github/workflows/lint.yml", ".github/workflows/rescan.yml")
CALLER_PLACEHOLDERS = {"image", "sha", "tag"}
KNOWN = {"image", "app", "repo", "sha", "tag", "upstream", "mode", "mode_summary", "mode_reason", "slsa_claim", "user", "licence",
         "upstream_assurance", "verify_block", "run_example", "compose_example"}
PLACEHOLDER = re.compile(r"(?<!\$)\{\{([a-z_]+)\}\}")
MODES = {"S": "source build", "R": "repackage verified binary", "W": "verify-and-wrap"}
MODE_SUMMARY = {
    "S": "Hardened, rebuilt-from-source packaging of",
    "R": "Hardened repackaging of the verified release binaries of",
    "W": "Verified wrap of the Docker Hardened Image of",
}
UPSTREAM_ASSURANCE_S = """DHI base images are checked on every build against their SLSA Build L3
  provenance and verification summary (see the `verify-bases` job summary). The upstream project
  is pinned by commit; it makes no SLSA claim of its own."""


class Refusal(Exception):
    def __init__(self, where: str, line: int, reason: str):
        super().__init__(f"render: {where}:{line}: {reason}")


def vol_name(image: str, path: str) -> str:
    return f"{image}-{path.strip('/').replace('/', '-')}"


def run_example(h: dict, image: str) -> str:
    parts = ["docker run -d --name " + image]
    if h.get("read_only"):
        parts.append("  --read-only")
    for w in h.get("writable") or []:
        if w["type"] == "tmpfs":
            parts.append(f"  --tmpfs {w['path']}:{w.get('options', 'size=64m')}")
        else:
            parts.append(f"  -v {vol_name(image, w['path'])}:{w['path']}")
    parts.append("  --cap-drop ALL" + "".join(f" --cap-add {c['cap']}" for c in h.get("cap_add") or []))
    parts.append("  --security-opt no-new-privileges=true")
    parts.append(f"  --user {h['user']}")
    parts += [f"  -p 127.0.0.1:{p}:{p}" for p in h.get("ports") or []]
    parts.append(f"  ghcr.io/d10scot/{image}:latest")
    return " \\\n".join(parts)


def compose_example(h: dict, image: str) -> str:
    w = h.get("writable") or []
    tmpfs = [x for x in w if x["type"] == "tmpfs"]
    vols = [x for x in w if x["type"] == "volume"]
    L = ["services:", f"  {image}:", f"    image: ghcr.io/d10scot/{image}:latest"]
    if h.get("read_only"):
        L.append("    read_only: true")
    L += [f"    user: {json.dumps(str(h['user']))}", "    cap_drop: [ALL]"]
    caps = [c["cap"] for c in h.get("cap_add") or []]
    if caps:
        L.append("    cap_add: [" + ", ".join(json.dumps(c) for c in caps) + "]")
    L += ["    security_opt:", '      - "no-new-privileges:true"']
    if tmpfs:
        L.append("    tmpfs:")
        L += ["      - " + json.dumps(f"{x['path']}:{x.get('options', 'size=64m')}") for x in tmpfs]
    if vols:
        L.append("    volumes:")
        L += ["      - " + json.dumps(f"{vol_name(image, x['path'])}:{x['path']}") for x in vols]
    L.append("    ports:")
    L += [f'      - "127.0.0.1:{p}:{p}"' for p in h.get("ports") or []]
    if vols:
        L.append("volumes:")
        L += [f"  {json.dumps(vol_name(image, x['path']))}:" for x in vols]
    return "\n".join(L)


def read_template(rel: str) -> str:
    return (ROOT / "templates" / rel).read_text(encoding="utf-8")


def substitute(rel: str, text: str, subs: dict[str, str]) -> str:
    def one(m: re.Match) -> str:
        return subs[m.group(1)]
    return PLACEHOLDER.sub(one, text)


def check_templates(known: set[str]) -> None:
    tpl = ROOT / "templates"
    on_disk = {p.relative_to(tpl).as_posix() for p in tpl.rglob("*") if p.is_file()}
    for rel in sorted(on_disk - set(MANIFEST)):
        raise Refusal(f"templates/{rel}", 1, "not in the render manifest (scripts/render.py MANIFEST)")
    for rel in sorted(set(MANIFEST) - on_disk):
        raise Refusal(f"templates/{rel}", 0, "template missing")
    for rel in sorted(MANIFEST):
        allowed = CALLER_PLACEHOLDERS if rel in CALLER_TEMPLATES else known
        for n, line in enumerate(read_template(rel).split("\n"), 1):
            for name in PLACEHOLDER.findall(line):
                if name not in known:
                    raise Refusal(f"templates/{rel}", n, f"unknown placeholder {{{{{name}}}}}")
                if name not in allowed:
                    raise Refusal(f"templates/{rel}", n, f"caller templates may use only {{{{image}}}}, {{{{sha}}}}, {{{{tag}}}} (C05); found {{{{{name}}}}}")


def git(*args: str) -> str:
    r = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else ""


def check_pinned(sha: str, tag: str) -> None:
    if sha == "0" * 40:
        return
    why = f"render from a clean checkout of D10Scot/hardened-images at {sha} (tag {tag}); C05 in lint compares against the templates at the pinned SHA"
    if git("rev-parse", "HEAD") != sha or git("rev-parse", f"{tag}^{{commit}}") != sha or git("status", "--porcelain", "--", "templates", "checker", "scripts"):
        raise Refusal("--sha", 0, why)


def single_line(v: str) -> bool:
    return bool(v.strip()) and len(v.splitlines()) == 1 and not any(unicodedata.category(c) in ("Cc", "Zl", "Zp") for c in v)


def validate_slug(flag: str, slug: str | None) -> None:
    if slug is not None and not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", slug):
        raise Refusal(flag, 0, f"{slug!r} is not OWNER/NAME")


def validate_args(a: argparse.Namespace) -> None:
    for flag, val, pat in (("--image", a.image, r"[a-z0-9][a-z0-9-]*"), ("--sha", a.sha, r"[0-9a-f]{40}"), ("--tag", a.tag, r"v\d+\.\d+\.\d+"),
                           ("--upstream", a.upstream, r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"), ("--licence", a.licence, r"[A-Za-z0-9.+-]+")):
        if not re.fullmatch(pat, val):
            raise Refusal(flag, 0, f"{val!r} does not match {pat}")
    validate_slug("--repo-slug", a.repo_slug)
    for flag, val in (("--mode-reason", a.mode_reason), ("--slsa-claim", a.slsa_claim), ("--upstream-assurance", a.upstream_assurance)):
        if val is not None and not single_line(val):
            raise Refusal(flag, 0, "must be a non-empty single line")


def check_hardening(out: Path) -> dict:
    import check  # noqa: E402
    import yaml
    p = out / "hardening.yaml"
    if not p.is_file():
        raise Refusal("hardening.yaml", 0, "run render.py init first")
    for n, line in enumerate(p.read_text(encoding="utf-8").split("\n"), 1):
        if "<FILL:" in line:
            raise Refusal("hardening.yaml", n, f"unfilled <FILL: marker: {line.strip()}")
    c = check.Checker(out, None, dt.date.today())
    c.c07()
    if c.findings:
        raise Refusal("hardening.yaml", 1, "C07 findings: " + "; ".join(f["message"] for f in c.findings))
    return yaml.safe_load(p.read_text(encoding="utf-8"))


def verify_text(image: str, slug: str) -> str:
    return substitute("docs/VERIFY.md", read_template("docs/VERIFY.md"), {"verify_block": hlib.verify_block(image, slug), "repo": slug})


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def refuse_symlinks(out: Path, targets: list[Path]) -> None:
    for path in [out, *targets]:
        for q in [path, *path.parents]:
            if q.is_symlink():
                raise Refusal(str(q), 0, "is a symlink; refusing to write through it")
            if q == out:
                break


def cmd_init(a: argparse.Namespace) -> None:
    out = Path(a.out)
    if (out / "hardening.yaml").exists():
        raise Refusal("hardening.yaml", 0, "hardening.yaml exists; init writes it only once")
    refuse_symlinks(out, [out / "hardening.yaml"])
    write(out / "hardening.yaml", read_template("hardening.yaml"))


def cmd_repo(a: argparse.Namespace) -> None:
    validate_args(a)
    out = Path(a.out)
    check_templates(KNOWN)
    check_pinned(a.sha, a.tag)
    h = check_hardening(out)
    if h["mode"] != "S" and a.upstream_assurance is None:
        raise Refusal("hardening.yaml", 1, "Mode R/W needs --upstream-assurance")
    if not (out / "LICENSE").exists() and a.licence != "MIT":
        raise Refusal("LICENSE", 0, "templates/LICENSE is MIT; commit the repository's own LICENSE first")
    repo = a.repo_slug or f"D10Scot/{a.image}-hardened"
    subs = {
        "image": a.image, "app": a.image, "repo": repo, "sha": a.sha, "tag": a.tag, "upstream": a.upstream,
        "mode": f"{h['mode']} ({MODES[h['mode']]})", "mode_summary": MODE_SUMMARY[h["mode"]], "mode_reason": a.mode_reason,
        "slsa_claim": a.slsa_claim, "user": h["user"], "licence": a.licence,
        "upstream_assurance": a.upstream_assurance if a.upstream_assurance is not None else UPSTREAM_ASSURANCE_S,
        "verify_block": hlib.verify_block(a.image, repo), "run_example": run_example(h, a.image), "compose_example": compose_example(h, a.image),
    }
    assert set(subs) == KNOWN
    planned = []
    for rel in sorted(MANIFEST):
        cls = MANIFEST[rel]
        if cls == "init" or (cls == "seed" and (out / rel).exists() and not a.force_seeds):
            continue
        planned.append((out / rel, substitute(rel, read_template(rel), subs)))
    refuse_symlinks(out, [p for p, _ in planned])
    for path, text in planned:
        write(path, text)


def cmd_verify(a: argparse.Namespace) -> None:
    validate_slug_image(a)
    validate_slug("--repo-slug", a.repo_slug)
    sys.stdout.write(verify_text(a.image, a.repo_slug or f"D10Scot/{a.image}-hardened"))


def validate_slug_image(a: argparse.Namespace) -> None:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", a.image):
        raise Refusal("--image", 0, f"{a.image!r} does not match [a-z0-9][a-z0-9-]*")


def main() -> int:
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    i = sp.add_parser("init")
    i.add_argument("--out", required=True)
    r = sp.add_parser("repo")
    for k in ("out", "image", "upstream", "sha", "tag", "mode-reason", "licence"):
        r.add_argument("--" + k, required=True)
    r.add_argument("--repo-slug", help="source repo slug when it is not D10Scot/<image>-hardened (the central fixture)")
    r.add_argument("--slsa-claim", default=hlib.SLSA_CLAIM_DEFAULT)
    r.add_argument("--upstream-assurance")
    r.add_argument("--force-seeds", action="store_true")
    for name in ("verify", "verify-block"):
        v = sp.add_parser(name)
        v.add_argument("--image", required=True)
        v.add_argument("--repo-slug")
    a = ap.parse_args()
    try:
        if a.cmd == "init":
            cmd_init(a)
        elif a.cmd == "repo":
            cmd_repo(a)
        elif a.cmd == "verify":
            cmd_verify(a)
        else:
            validate_slug_image(a)
            validate_slug("--repo-slug", a.repo_slug)
            print(hlib.verify_block(a.image, a.repo_slug or f"D10Scot/{a.image}-hardened"))
    except Refusal as e:
        print(e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
