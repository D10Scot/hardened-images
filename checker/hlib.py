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


def parse_dockerfile(text: str) -> Dockerfile:
    syntax, syntax_line = None, 0
    instrs: list[Instr] = []
    stages: list[Stage] = []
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
        if ins.op == "FROM":
            toks = [t for t in ins.args.split() if not t.startswith("--")]
            name = toks[2] if len(toks) >= 3 and toks[1].upper() == "AS" else None
            stages.append(Stage(lineno, toks[0] if toks else "", name))
        elif stages:
            stages[-1].instrs.append(ins)
        i += 1
    return Dockerfile(syntax, syntax_line, stages, instrs)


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
        m = re.search(r"--from=(\S+)", ins.args)
        if m and m.group(1) not in names and not m.group(1).isdigit():
            out.append((ins.line, m.group(1)))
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
