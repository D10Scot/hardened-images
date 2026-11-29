"""Shared parsing helpers for the checker and the workflow scripts (stdlib + PyYAML)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


@dataclass
class Instr:
    line: int
    op: str
    args: str


@dataclass
class Stage:
    line: int
    image: str
    name: str | None
    instrs: list[Instr] = field(default_factory=list)


@dataclass
class Dockerfile:
    syntax: str | None
    syntax_line: int
    stages: list[Stage]
    instrs: list[Instr]  # every instruction, including ARG before first FROM
    # Constructs this hand parser cannot read the way BuildKit does. Callers MUST fail closed on any entry:
    # a differential between this parser and BuildKit hides FROM/--from/--mount refs from every pin gate.
    unsupported: list[tuple[int, str]] = field(default_factory=list)


HEREDOC_RE = re.compile(r"<<-?\s*[\"']?[A-Za-z_]")


def parse_dockerfile(text: str) -> Dockerfile:
    syntax, syntax_line = None, 0
    instrs: list[Instr] = []
    stages: list[Stage] = []
    unsupported: list[tuple[int, str]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        lineno = i + 1
        stripped = raw.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("#"):
            if re.match(r"#\s*escape\s*=", stripped, re.I):
                unsupported.append((lineno, "`# escape=` parser directive changes the line-continuation character; this checker only models `\\`"))
            m = re.match(r"#\s*syntax\s*=\s*(\S+)", stripped)
            if m and syntax is None and not instrs:
                syntax, syntax_line = m.group(1), lineno
            i += 1
            continue
        buf = stripped
        while buf.endswith("\\") and i + 1 < len(lines):
            i += 1
            nxt = lines[i].strip()
            if nxt.startswith("#"):
                buf = buf[:-1].rstrip()
                continue
            buf = buf[:-1].rstrip() + " " + nxt
        op, _, args = buf.partition(" ")
        ins = Instr(lineno, op.upper(), args.strip())
        instrs.append(ins)
        if ins.op in ("RUN", "COPY", "ADD") and HEREDOC_RE.search(ins.args):
            unsupported.append((lineno, f"{ins.op} heredoc (`<<`) bodies are not modelled; use a script file copied from the context"))
        if ins.op == "FROM":
            toks = [t for t in ins.args.split() if not t.startswith("--")]
            name = toks[2] if len(toks) >= 3 and toks[1].upper() == "AS" else None
            stages.append(Stage(lineno, toks[0] if toks else "", name))
        elif stages:
            stages[-1].instrs.append(ins)
        i += 1
    return Dockerfile(syntax, syntax_line, stages, instrs, unsupported)


def registry_of(ref: str) -> str:
    first = ref.split("/", 1)[0]
    if "/" in ref and ("." in first or ":" in first or first == "localhost"):
        return first
    return "docker.io"


def copy_from_images(df: Dockerfile) -> list[tuple[int, str]]:
    """COPY --from=<x> where x is an image ref, not an earlier stage name or index."""
    names = {s.name for s in df.stages if s.name}
    out = []
    for ins in df.instrs:
        if ins.op != "COPY":
            continue
        m = re.search(r"--from=(\S+)", ins.args, re.I)
        if m and m.group(1) not in names and not m.group(1).isdigit():
            out.append((ins.line, m.group(1)))
    return out


def _is_image_ref(x: str, names: set[str]) -> bool:
    return bool(x) and x not in names and not x.isdigit() and x != "scratch"


def _flag_tokens(args: str) -> list[str]:
    """Leading `--flag...` tokens of an instruction, split on whitespace outside double quotes (as BuildKit does)."""
    toks, i, n = [], 0, len(args)
    while i < n:
        while i < n and args[i].isspace():
            i += 1
        if args[i:i + 2] != "--":
            break
        j, inq = i, False
        while j < n and (inq or not args[j].isspace()):
            if args[j] == '"':
                inq = not inq
            j += 1
        toks.append(args[i:j])
        i = j
    return toks


def mount_specs(ins: Instr) -> list[dict[str, str] | None]:
    """Parsed `--mount=` specs of a RUN as {lowercased key: value}. BuildKit CSV-parses the value and lowercases
    keys (commands_runmount.go); None marks a spec that does not CSV-parse, which callers must treat as a failure."""
    import csv

    out: list[dict[str, str] | None] = []
    for tok in _flag_tokens(ins.args):
        if not tok.lower().startswith("--mount="):
            continue
        try:
            fields = next(csv.reader([tok[len("--mount="):]], strict=True))
        except (csv.Error, StopIteration):
            out.append(None)
            continue
        spec = {}
        for f in fields:
            k, _, v = f.partition("=")
            spec[k.strip().lower()] = v.strip()
        out.append(spec)
    return out


def mount_from_images(df: Dockerfile) -> list[tuple[int, str]]:
    """RUN --mount=...,from=<x> where x is an image ref (flags are only read before the command).
    A mount spec that does not CSV-parse is reported as the ref `<unparseable --mount>` so it can never pass a pin check."""
    names = {s.name for s in df.stages if s.name}
    out = []
    for ins in df.instrs:
        if ins.op != "RUN":
            continue
        for spec in mount_specs(ins):
            if spec is None:
                out.append((ins.line, "<unparseable --mount>"))
            elif _is_image_ref(spec.get("from", "").strip("\"'"), names):
                out.append((ins.line, spec["from"].strip("\"'")))
    return out


ADD_REMOTE_RE = re.compile(r"^(https?://|git://|git@|ssh://|ftp://)", re.I)
CHECKSUM_RE = re.compile(r"^--checksum=sha256:[0-9a-f]{64}$")


def _add_tokens(args: str) -> list[str]:
    a = args.strip()
    if a.startswith("["):
        try:
            import json

            return [str(x) for x in json.loads(a)]
        except ValueError:
            pass
    return a.split()


def add_remote_unpinned(df: Dockerfile) -> list[tuple[int, str, str]]:
    """ADD of a remote URL without an integrity pin: (line, source, why).

    HTTP(S) archives need `--checksum=sha256:<64hex>`; git URLs need a `#<40hex>` commit fragment."""
    out = []
    for ins in df.instrs:
        if ins.op != "ADD":
            continue
        toks = _add_tokens(ins.args)
        flags = [t for t in toks if t.startswith("--")]
        srcs = [t for t in toks if not t.startswith("--")][:-1]
        for s in srcs:
            if not ADD_REMOTE_RE.match(s):
                continue
            base = s.split("#", 1)[0].split("?", 1)[0]
            if s.lower().startswith(("git://", "git@", "ssh://")) or base.lower().endswith(".git"):
                if not re.search(r"#[0-9a-f]{40}(:|$)", s):
                    out.append((ins.line, s, "git source is not pinned to a 40-hex commit (`#<sha>`)"))
            elif not any(CHECKSUM_RE.match(f) for f in flags):
                out.append((ins.line, s, "remote ADD has no `--checksum=sha256:<64hex>`"))
    return out


def arg_default(df: Dockerfile, name: str) -> str | None:
    for ins in df.instrs:
        if ins.op == "ARG":
            m = re.match(rf"{re.escape(name)}=(\S*)$", ins.args)
            if m:
                return m.group(1).strip("\"'")
    return None


CENTRAL = "D10Scot/hardened-images"
SLSA_CLAIM_DEFAULT = "**SLSA claim:** Designed for L3, not observed: no image has been published and verified yet."


def verify_block(image: str, repo: str) -> str:
    """The generated identity block for docs/VERIFY.md (STANDARD 8.3). Byte-for-byte checked by C10."""
    return f"""```bash
IMAGE=ghcr.io/d10scot/{image}
DIGEST=$(docker buildx imagetools inspect "$IMAGE:latest" --format '{{{{json .Manifest}}}}' | jq -r .digest)

# 1. Signature: signer = central reusable workflow, called from this repo's main branch
cosign verify "$IMAGE@$DIGEST" \\
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \\
  --certificate-identity-regexp '^https://github\\.com/D10Scot/hardened-images/\\.github/workflows/publish-image\\.yml@[0-9a-f]{{40}}$' \\
  --certificate-github-workflow-repository {repo} \\
  --certificate-github-workflow-ref refs/heads/main

# 2. SLSA provenance (L3 shape: signer workflow differs from source repo)
gh attestation verify "oci://$IMAGE@$DIGEST" \\
  --repo {repo} \\
  --signer-workflow {CENTRAL}/.github/workflows/publish-image.yml \\
  --source-ref refs/heads/main \\
  --deny-self-hosted-runners

# 3. SBOM (per platform digest)
P=$(docker buildx imagetools inspect "$IMAGE@$DIGEST" --format '{{{{json .Manifest}}}}' | jq -r '.manifests[]|select(.platform.architecture=="amd64").digest')
gh attestation verify "oci://$IMAGE@$P" --repo {repo} \\
  --signer-workflow {CENTRAL}/.github/workflows/publish-image.yml \\
  --predicate-type https://spdx.dev/Document/v2.3
```
(Identity strings are PROVISIONAL until sampled from a published digest; see the central STANDARD 8.2.)"""
