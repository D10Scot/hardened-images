"""Content fingerprint of an image repo's build inputs (STANDARD 4.1, KD-024).

`publish-image.yml` skips a push-triggered publish when this fingerprint equals the one annotated on the
currently published `latest`. The fingerprint is a sha256 over the sorted `<mode> <blob sha> <path>` lines of
`git ls-tree -r HEAD`, minus paths that cannot change the image (none at all when the tree holds a symlink). Every error path must lean toward a different
(or empty) fingerprint, i.e. toward publishing: a wrong skip withholds a rebuild, a wrong publish only costs a tag move.
"""
from __future__ import annotations

import fnmatch
import hashlib
import posixpath
import subprocess
from pathlib import Path

import hlib

ANNOTATION = "io.github.d10scot.inputs-fingerprint"

# Fixed central list (STANDARD 4.1 forbids a caller input for this). Only `**/*.md` matches at any depth; every other
# entry is anchored at the repo root, as listed. `.gitattributes` (changes checkout bytes) and workflow files are NOT here.
IGNORABLE_PATHS = frozenset({"CODEOWNERS", ".github/CODEOWNERS", ".gitignore", ".editorconfig", "renovate.json", ".github/renovate.json", ".github/renovate.json5"})


def is_ignorable(path: str) -> bool:
    """True when the path is on the central ignore list (before the build-consumption safety rule)."""
    if path.rsplit("/", 1)[-1] == ".gitattributes":
        return False  # it changes the checkout bytes of files the build copies, wherever it sits
    return (
        path.endswith(".md")
        or path.startswith("docs/")
        or path == "LICENSE" or path.startswith("LICENSE.") or path.startswith("COPYING")
        or path.startswith(".github/ISSUE_TEMPLATE/")
        or path.startswith(".github/PULL_REQUEST_TEMPLATE")
        or path in IGNORABLE_PATHS
    )


def _glob(sp: list[str], cp: list[str]) -> bool:
    """Match path segments cp against glob segments sp. `**` spans any number of segments; other segments use
    fnmatch semantics (`*` and `?` do not cross `/` because matching is per segment)."""
    if not sp:
        return not cp
    if sp[0] == "**":
        return any(_glob(sp[1:], cp[k:]) for k in range(len(cp) + 1))
    return bool(cp) and fnmatch.fnmatchcase(cp[0], sp[0]) and _glob(sp[1:], cp[1:])


def _src_covers(src: str, rel: str) -> bool:
    """Does a COPY/ADD source (relative to the build context) select `rel`, directly or through a parent directory?"""
    s = posixpath.normpath(src.lstrip("/") or ".")
    if s == ".":
        return True
    if s == ".." or s.startswith("../"):
        return False
    sp, parts = s.split("/"), rel.split("/")
    return any(_glob(sp, parts[:n]) for n in range(1, len(parts) + 1))


def consumed_by_build(df: hlib.Dockerfile, rel: str) -> bool:
    """Can the build read context-relative path `rel`? Unreadable constructs answer True (fail toward publishing)."""
    for ins in df.instrs:
        if ins.op in ("COPY", "ADD"):
            flags, srcs, err = hlib.parse_add(ins)
            if any(f.lower().startswith("--from") for f in flags):
                continue
            if err:
                return True
            for s in srcs:
                if hlib.ADD_REMOTE_RE.match(s):
                    continue
                if _src_covers(s, rel):
                    return True
        elif ins.op == "RUN":
            for spec in hlib.mount_specs(ins):
                if spec is None:
                    return True
                if spec.get("type", "bind").lower() == "bind" and not spec.get("from", "").strip("\"'"):
                    return True
    return False


def in_context(path: str, context: str) -> str | None:
    """Path relative to the build context, or None when `path` lies outside it."""
    ctx = posixpath.normpath(context)
    if ctx == ".":
        return path
    return path[len(ctx) + 1:] if path.startswith(ctx + "/") else None


# Context-relative files the central jobs read themselves (grep of build-image.yml: hardening.yaml, .trivyignore.yaml,
# .grype.yaml, tests/smoke.sh; BuildKit reads .dockerignore). They always count, whatever the ignore list says.
CONTEXT_READ = (".dockerignore", "hardening.yaml", ".trivyignore.yaml", ".grype.yaml", "tests/smoke.sh")


def protected_paths(context: str, dockerfile: str) -> set[str]:
    ctx = posixpath.normpath(context)
    pre = "" if ctx == "." else ctx + "/"
    return {posixpath.normpath(dockerfile), posixpath.normpath(dockerfile) + ".dockerignore", *(pre + n for n in CONTEXT_READ)}


def fingerprint(entries: list[tuple[str, str, str]], context: str, df: hlib.Dockerfile, dockerfile: str) -> str:
    """entries are (mode, blob sha, path) as printed by `git ls-tree -r`. Returns the hex sha256."""
    keep = protected_paths(context, dockerfile)
    # A tracked symlink ANYWHERE (the context directory, the Dockerfile, a file inside the context pointing out of it)
    # can make the build read a path this matcher never sees, so with any symlink in the tree nothing is ignored.
    symlinked = any(mode == "120000" for mode, _, _ in entries)
    lines = []
    for mode, sha, path in entries:
        if is_ignorable(path) and path not in keep and not symlinked:
            rel = in_context(path, context)
            if rel is None or not consumed_by_build(df, rel):
                continue
        lines.append(f"{mode} {sha} {path}")
    # NUL cannot occur in a git path, so no two different line sets hash alike.
    return hashlib.sha256(("\0".join(sorted(lines)) + "\0").encode("utf-8", "surrogateescape")).hexdigest()


def tree_entries(repo: Path) -> list[tuple[str, str, str]]:
    """`git ls-tree -r HEAD` of the repo as (mode, sha, path). Raises on any git failure."""
    out = subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "-z", "--full-tree", "HEAD"], check=True, capture_output=True).stdout
    rows = []
    for rec in out.split(b"\0"):
        if not rec:
            continue
        meta, _, path = rec.partition(b"\t")
        mode, _typ, sha = meta.decode().split(" ")
        rows.append((mode, sha, path.decode("utf-8", "surrogateescape")))
    return rows
