"""Shared parsing helpers for the checker and the workflow scripts (stdlib + PyYAML).

The Dockerfile parser here is hand written, not BuildKit's. It is a pre-build, fail-closed gate: any construct it
cannot read the way BuildKit does is recorded in `Dockerfile.unsupported` and every caller must refuse the file.
The publish path does not rely on it alone: `scan_tools.py buildcheck` compares what BuildKit actually fetched
(its provenance materials) with what resolve declared (known-defects KD-014).
"""
from __future__ import annotations

import csv
import json
import posixpath
import re
from dataclasses import dataclass, field

# A declared build-egress host (hardening.yaml egress.build, STANDARD 7): lower-case DNS labels, at least one dot,
# an alphabetic TLD (so an IP literal never matches), no wildcard, scheme, port or path, at most 253 characters.
# Punycode TLDs (xn--...) are rejected because the TLD is letters only: an accepted false negative (KD-023).
EGRESS_HOST_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


def valid_egress_host(host: object) -> bool:
    return isinstance(host, str) and len(host) <= 253 and EGRESS_HOST_RE.fullmatch(host) is not None


def _lockfile_path(path: object) -> bool:
    return (isinstance(path, str) and path not in ("", ".") and path.isprintable() and not set(path) & set("*?[]{}\\")
            and not path.startswith("/") and posixpath.normpath(path) == path and ".." not in path.split("/"))


def scan_problems(h: dict) -> list[str]:
    """Schema of hardening.yaml `scan` (STANDARD 9.2), shared by checker C07 and the OSV gate."""
    if "scan" not in h:
        return []
    scan = h["scan"]
    if not isinstance(scan, dict) or set(scan) - {"not_installed"}:
        return ["scan must be a mapping whose only key is not_installed"]
    if "not_installed" not in scan:
        return []
    if h.get("mode") != "S":
        return ["scan.not_installed is only allowed in mode S"]
    if not isinstance(scan["not_installed"], list):
        return ["scan.not_installed must be a list"]
    out, seen = [], set()
    for e in scan["not_installed"]:
        if not (isinstance(e, dict) and {"path", "reason"} <= set(e) <= {"path", "reason", "replaced_by"}
                and isinstance(e["reason"], str) and e["reason"].strip()):
            out.append(f"scan.not_installed entry needs path and reason, optionally replaced_by, and nothing else: {e!r:.200}")
            continue
        paths = [e["path"]] + ([e["replaced_by"]] if "replaced_by" in e else [])
        if not all(_lockfile_path(p) for p in paths):
            out.append(f"scan.not_installed path and replaced_by must each be a normalised relative path without `..` or glob characters: {e!r:.200}")
        elif len({posixpath.basename(p) for p in paths}) != 1:
            out.append(f"scan.not_installed replaced_by must have the same file name as path: {e!r:.200}")
        elif e["path"] in seen:
            out.append(f"scan.not_installed lists {e['path']!r:.200} twice")
        else:
            seen.add(e["path"])
    return out


DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
SYNTAX_RE = re.compile(r"docker/dockerfile:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}")
# Dockerfile instruction keywords (BuildKit parser dispatch table). Anything else is unsupported.
INSTRUCTIONS = frozenset("FROM RUN CMD LABEL MAINTAINER EXPOSE ENV ADD COPY ENTRYPOINT VOLUME USER WORKDIR ARG ONBUILD STOPSIGNAL HEALTHCHECK SHELL".split())


@dataclass
class Instr:
    line: int
    op: str
    args: str
    stage: int = -1  # index of the stage the instruction belongs to (a FROM belongs to the stage it opens); -1 before the first FROM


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
DIRECTIVE_RE = re.compile(r"^(#|//)\s*([A-Za-z]+)\s*=")
SYNTAX_LINE_RE = re.compile(r"^# syntax=(\S+)$")
# BuildKit splits the keyword on [\t\v\f\r ]+ (parser.go reWhitespace), not on every Unicode space.
KEYWORD_SPLIT_RE = re.compile(r"[\t\v\f\r ]+")
ODD_CHAR_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f\x85  ]")


def parse_dockerfile(text: str) -> Dockerfile:
    instrs: list[Instr] = []
    stages: list[Stage] = []
    unsupported: list[tuple[int, str]] = []
    syntaxes: list[tuple[int, str]] = []
    # BuildKit splits lines on "\n" only (a trailing "\r" is dropped); str.splitlines() also splits on \r, \x0b, \x0c, \x1c-\x1e, \x85, U+2028/9.
    lines = [l[:-1] if l.endswith("\r") else l for l in text.split("\n")]
    for n, l in enumerate(lines, 1):
        s = l.strip()
        if s.endswith("\\\\"):
            unsupported.append((n, "line ends with two or more backslashes; BuildKit and this parser disagree on whether it continues"))
        if ODD_CHAR_RE.search(l):
            unsupported.append((n, "control or Unicode line-separator character; whitespace handling differs from BuildKit"))
    i = 0
    while i < len(lines):
        raw = lines[i]
        lineno = i + 1
        stripped = raw.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("#") and re.match(r"#\s*escape\s*=", stripped, re.I):
            unsupported.append((lineno, "`# escape=` parser directive changes the line-continuation character; this checker only models `\\`"))
        if stripped.startswith(("#", "//")) and not instrs:
            dm = DIRECTIVE_RE.match(stripped)
            if dm:
                key = dm.group(2)
                if dm.group(1) == "//":
                    unsupported.append((lineno, f"`//` parser directive `{key}=`; only `# syntax=` is modelled"))
                elif key == "syntax":
                    m = SYNTAX_LINE_RE.match(stripped)
                    if m:
                        syntaxes.append((lineno, m.group(1)))
                    else:
                        unsupported.append((lineno, "syntax directive must be written exactly `# syntax=<ref>`"))
                elif key.lower() != "escape":  # escape is reported above
                    unsupported.append((lineno, f"parser directive `{key}=` is not modelled (only lowercase `# syntax=` is allowed; BuildKit matches directive keys case-insensitively)"))
        if stripped.startswith("#"):
            i += 1
            continue
        buf = stripped
        while buf.endswith("\\") and i + 1 < len(lines):
            i += 1
            nxt = lines[i].strip()
            if not nxt or nxt.startswith("#"):
                continue  # BuildKit drops blank and comment lines inside a continuation; the instruction goes on
            buf = buf[:-1].rstrip() + " " + nxt
        if buf.endswith("\\"):
            buf = buf[:-1].rstrip()
        parts = KEYWORD_SPLIT_RE.split(buf, maxsplit=1)
        op = parts[0].upper()
        ins = Instr(lineno, op, parts[1].strip() if len(parts) > 1 else "")
        if op not in INSTRUCTIONS:
            unsupported.append((lineno, f"`{parts[0][:30]}` is not a Dockerfile instruction keyword"))
        if op == "ONBUILD":
            unsupported.append((lineno, "ONBUILD instructions are not modelled"))
        if op in ("RUN", "COPY", "ADD") and HEREDOC_RE.search(ins.args):
            unsupported.append((lineno, f"{ins.op} heredoc (`<<`) bodies are not modelled; use a script file copied from the context"))
        if op == "FROM":
            toks = [t for t in ins.args.split() if not t.startswith("--")]
            name = toks[2] if len(toks) >= 3 and toks[1].upper() == "AS" else None
            stages.append(Stage(lineno, toks[0] if toks else "", name))
            ins.stage = len(stages) - 1
            instrs.append(ins)
        else:
            ins.stage = len(stages) - 1
            instrs.append(ins)
            if stages:
                stages[-1].instrs.append(ins)
        i += 1
    for ln, extra in syntaxes[1:]:
        unsupported.append((ln, "more than one `# syntax=` directive"))
    df = Dockerfile(syntaxes[0][1] if syntaxes else None, syntaxes[0][0] if syntaxes else 0, stages, instrs, unsupported)
    for ins in instrs:
        if ins.op == "ADD":
            _, _, why = parse_add(ins)
            if why:
                unsupported.append((ins.line, why))
    return df


def registry_of(ref: str) -> str:
    first = ref.split("/", 1)[0]
    if "/" in ref and ("." in first or ":" in first or first == "localhost"):
        return first
    return "docker.io"


def stage_ref(df: Dockerfile, name: str, before_index: int, *, index_ok: bool = True) -> int | None:
    """Index of the stage `name` refers to when used inside stage `before_index`, else None (it is an image ref).

    Only a strictly earlier stage can be referenced: `FROM golang AS golang` names an image. Stage names compare
    lowercased (BuildKit lowercases them). A bare number is a stage index for COPY --from / mount from= only
    (index_ok), and only below the current stage. FROM bases pass index_ok=False."""
    if not name:
        return None
    if index_ok and re.fullmatch(r"[0-9]+", name):
        k = int(name)
        return k if k < before_index else None
    low = name.lower()
    for k, s in enumerate(df.stages[:max(before_index, 0)]):
        if s.name and s.name.lower() == low:
            return k
    return None


def from_image_stages(df: Dockerfile) -> list[tuple[int, Stage]]:
    """Stages whose FROM names an image (not an earlier stage)."""
    return [(k, s) for k, s in enumerate(df.stages) if stage_ref(df, s.image, k, index_ok=False) is None]


def copy_from_images(df: Dockerfile) -> list[tuple[int, str]]:
    """COPY --from=<x> where x is an image ref, not an earlier stage name or index."""
    out = []
    for ins in df.instrs:
        if ins.op != "COPY":
            continue
        for m in re.finditer(r"--from=(\S+)", ins.args, re.I):
            if stage_ref(df, m.group(1), ins.stage) is None:
                out.append((ins.line, m.group(1)))
    return out


def _flag_tokens(args: str) -> list[str]:
    return _split_flags(args)[0]


def _split_flags(args: str) -> tuple[list[str], str]:
    """Leading `--flag...` tokens of an instruction, split on whitespace outside double quotes (as BuildKit does),
    and the remainder of the line."""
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
    return toks, args[i:].strip()


def mount_specs(ins: Instr) -> list[dict[str, str] | None]:
    """Parsed `--mount=` specs of a RUN as {lowercased key: value}. BuildKit CSV-parses the value and lowercases
    keys (commands_runmount.go); None marks a spec that does not CSV-parse, which callers must treat as a failure."""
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
    out = []
    for ins in df.instrs:
        if ins.op != "RUN":
            continue
        for spec in mount_specs(ins):
            if spec is None:
                out.append((ins.line, "<unparseable --mount>"))
                continue
            ref = spec.get("from", "").strip("\"'")
            if ref and ref != "scratch" and stage_ref(df, ref, ins.stage) is None:
                out.append((ins.line, ref))
    return out


ADD_REMOTE_RE = re.compile(r"^(https?://|git://|git@|ssh://|ftp://)", re.I)
CHECKSUM_RE = re.compile(r"^--checksum=sha256:[0-9a-f]{64}$")
GIT_FRAGMENT_RE = re.compile(r"[0-9a-f]{40}(:[A-Za-z0-9._/-]*)?")


def parse_add(ins: Instr) -> tuple[list[str], list[str], str | None]:
    """(flags, source tokens, why-unsupported). Flags come first (as BuildKit reads them); sources are every
    token but the destination. Sources with `$`, quotes or `\\` would be rewritten by BuildKit's word expansion."""
    flags, rest = _split_flags(ins.args)
    if rest.startswith("["):
        try:
            v = json.loads(rest)
        except ValueError:
            return flags, [], "JSON-form ADD does not parse as JSON; BuildKit may read it as shell form"
        if not isinstance(v, list) or not v or not all(isinstance(x, str) for x in v):
            return flags, [], "JSON-form ADD is not a JSON list of strings"
        toks = v
    else:
        toks = rest.split()
    if len(toks) < 2:
        return flags, [], "ADD needs at least one source and a destination"
    srcs = toks[:-1]
    for s in srcs:
        if re.search(r"""[$"'\\]""", s):
            return flags, srcs, f"ADD source {s!r} contains `$`, a quote or a backslash, which BuildKit expands before fetching; use COPY for local files and a literal URL for remote ones"
        if ":" in s and not ADD_REMOTE_RE.match(s):
            return flags, srcs, f"ADD source {s!r} contains `:` but is not a recognised http(s)/git URL; BuildKit may treat it as remote"
    return flags, srcs, None


def _add_records(df: Dockerfile) -> list[dict]:
    """One record per remote ADD source: line, src, why (None when pinned) and the declared pin."""
    out = []
    for ins in df.instrs:
        if ins.op != "ADD":
            continue
        flags, srcs, err = parse_add(ins)
        if err:
            continue  # reported through Dockerfile.unsupported
        sums = [f for f in flags if f.lower().startswith("--checksum")]
        for s in srcs:
            if not ADD_REMOTE_RE.match(s):
                continue
            rec = {"line": ins.line, "src": s, "why": None}
            out.append(rec)
            low = s.lower()
            path_part = s.split("#", 1)[0].split("?", 1)[0].lower()
            if low.startswith("ftp://"):
                rec["why"] = "ftp:// ADD sources are not modelled"
            elif low.startswith(("git://", "git@", "ssh://")) or path_part.endswith(".git"):
                url, sep, frag = s.partition("#")
                if not sep or "?" in url or not GIT_FRAGMENT_RE.fullmatch(frag):
                    rec["why"] = "git source is not pinned to a 40-hex commit (`#<sha>` or `#<sha>:<subdir>`, no `?` query, a single `#`)"
                else:
                    rec.update(kind="git", url=url, commit=frag[:40])
            elif len(sums) == 1 and CHECKSUM_RE.match(sums[0]):
                rec.update(kind="http", url=s, sha256=sums[0].split(":", 1)[1])
            elif len(sums) > 1:
                rec["why"] = "remote ADD has more than one `--checksum` flag"
            else:
                rec["why"] = "remote ADD has no `--checksum=sha256:<64hex>`"
    return out


def add_remote_unpinned(df: Dockerfile) -> list[tuple[int, str, str]]:
    """ADD of a remote URL without an integrity pin: (line, source, why).

    HTTP(S) archives need `--checksum=sha256:<64hex>`; git URLs need a `#<40hex>` commit fragment."""
    return [(r["line"], r["src"], r["why"]) for r in _add_records(df) if r["why"]]


def remote_adds(df: Dockerfile) -> list[dict]:
    """Pinned remote ADDs as declared to the post-build gate: {"kind":"http","url","sha256"} / {"kind":"git","url","commit"}."""
    out: list[dict] = []
    for r in _add_records(df):
        if r["why"]:
            continue
        d = {"kind": r["kind"], "url": r["url"]}
        d.update(sha256=r["sha256"]) if r["kind"] == "http" else d.update(commit=r["commit"])
        if d not in out:
            out.append(d)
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
DIGEST=$(docker buildx imagetools inspect "${{IMAGE}}:latest" --format '{{{{json .Manifest}}}}' | jq -r .digest)

# 1. Signature - signer is the central reusable workflow, called from the main branch of this repo
cosign verify "${{IMAGE}}@$DIGEST" \\
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \\
  --certificate-identity-regexp '^https://github\\.com/D10Scot/hardened-images/\\.github/workflows/publish-image\\.yml@[0-9a-f]{{40}}$' \\
  --certificate-github-workflow-repository {repo} \\
  --certificate-github-workflow-ref refs/heads/main

# 2. SLSA provenance - L3 shape, the signer workflow differs from the source repo
gh attestation verify "oci://${{IMAGE}}@$DIGEST" \\
  --repo {repo} \\
  --signer-workflow {CENTRAL}/.github/workflows/publish-image.yml \\
  --source-ref refs/heads/main \\
  --deny-self-hosted-runners

# 3. SBOM, per platform digest
P=$(docker buildx imagetools inspect "${{IMAGE}}@$DIGEST" --format '{{{{json .Manifest}}}}' | jq -r '.manifests[]|select(.platform.architecture=="amd64").digest')
gh attestation verify "oci://${{IMAGE}}@$P" --repo {repo} \\
  --signer-workflow {CENTRAL}/.github/workflows/publish-image.yml \\
  --predicate-type https://spdx.dev/Document/v2.3
```
(Identity strings were sampled from a published image; see the central STANDARD 8.2.)"""
