#!/usr/bin/env python3
"""Conformance checker for D10Scot/<app>-hardened repositories (STANDARD 13).

  python -I checker/check.py --repo PATH [--online] [--slug OWNER/NAME] [--format text|json] [--fleet-central DIR]

--fleet-central (fleet.yml): DIR is a full-history checkout of the central repo. C05 compares the callers with templates/
at the central SHA the repo pins (not this checkout's), and a missing renovate.json or caller is a finding. C03, C04 and C05
follow no symlink in the target: one at or above a file they read is a finding. Other checks can still follow one (C09 reads
the ignore files through links); fleet.py drops their findings.

Exit 0: conformant. Exit 1: findings. Each finding is `<ID> <file>:<line> <message>`.
"""
from __future__ import annotations

import argparse
import datetime as dt
import difflib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hlib  # noqa: E402
import ignorefiles  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "templates"
DEFAULT_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")
PRESET_RE = re.compile(r"^github>D10Scot/hardened-images//renovate/image#v[0-9]+\.[0-9]+\.[0-9]+$")
CENTRAL_PIN_RE = re.compile(r"D10Scot/hardened-images/\.github/workflows/[^@\s]*@(\S+)", re.I)
MAIN_REF = "refs/remotes/origin/main"  # explicit: the checkout's HEAD can be a dispatched branch
SHA_COMMENT_RE = re.compile(r"^[^#]*uses:\s*(\S+)@([0-9a-f]{40})\s+#\s*v\d+(\.\d+)*\S*")
INTEGRATION_ACTIONS = 15368
REQUIRED_FILES = [
    "Dockerfile", "hardening.yaml", "renovate.json", ".github/workflows/build.yml", ".github/workflows/lint.yml",
    ".github/workflows/rescan.yml", ".trivyignore.yaml", ".grype.yaml", "docs/SLSA.md", "docs/VERIFY.md",
    "docs/known-defects.md", "SECURITY.md", "README.md", "LICENSE",
]
ALLOWED_FINAL_OPS = {"COPY", "ENV", "USER", "WORKDIR", "EXPOSE", "LABEL", "ENTRYPOINT", "CMD", "HEALTHCHECK", "VOLUME", "STOPSIGNAL", "ARG"}
# C04: what an image repo's renovate.json may set. Everything else is a finding; widening this needs a reviewed PR.
C04_TOP_KEYS = frozenset({"$schema", "extends", "packageRules"})
C04_MATCHERS = frozenset({"matchManagers", "matchDatasources", "matchPackageNames", "matchDepNames", "matchDepTypes", "matchUpdateTypes"})
C04_RULE_KEYS = C04_MATCHERS | {"description", "automerge", "addLabels"}
C04_STRING_LISTS = C04_MATCHERS | {"addLabels"}
# Renovate's other config file names, from config/app-strings.js in the pinned image (44.264.1); package.json is handled apart.
OTHER_RENOVATE_CONFIGS = (
    "renovate.jsonc", "renovate.json5",
    *(f"{d}/renovate.json{s}" for d in (".github", ".gitlab") for s in ("", "c", "5")),
    ".renovaterc", ".renovaterc.json", ".renovaterc.jsonc", ".renovaterc.json5",
)
DEFECT_HEADER = "| ID | Defect | Evidence (file:line or run URL) | Impact | Status | Since |"


def _q(value: object) -> str:
    """Text from an untrusted renovate.json, safe for logs and issue bodies: ASCII repr, truncated, and without
    what starts a workflow command (`::`), a code span, a mention or HTML."""
    try:
        s = ascii(value)
    except (ValueError, RecursionError):
        return "(unprintable)"
    s = s if len(s) <= 60 else s[:60] + "..."
    for ch in ":`@<":
        s = s.replace(ch, f"\\x{ord(ch):02x}")
    return s


class CentralError(Exception):
    """The central checkout cannot answer (our fault, not the target's): the run must crash, not report a verdict."""


class Central:
    """Read-only git plumbing on the central checkout. Reads blobs; never checks out, fetches or runs anything from them."""

    def __init__(self, root: Path):
        self.root = root
        if self._git("rev-parse", "--verify", "--quiet", f"{MAIN_REF}^{{commit}}").returncode != 0:
            raise CentralError(f"{root} has no {MAIN_REF}; fleet mode needs a full-history central checkout (fetch-depth: 0)")
        if self._git("rev-parse", "--is-shallow-repository").stdout.strip() != b"false":
            raise CentralError(f"{root} is a shallow clone; fleet mode needs a full-history central checkout (fetch-depth: 0)")

    def _git(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "--no-replace-objects", "-C", str(self.root), *args], capture_output=True)

    def on_main(self, sha: str) -> bool:
        """True only for a commit that central main contains. A clone holds unmerged branch commits too."""
        return (self._git("cat-file", "-t", sha).stdout.strip() == b"commit"
                and self._git("merge-base", "--is-ancestor", sha, MAIN_REF).returncode == 0)

    def blob(self, sha: str, path: str) -> str | None:
        r = self._git("cat-file", "blob", f"{sha}:{path}")
        return r.stdout.decode() if r.returncode == 0 else None


class Checker:
    def __init__(self, root: Path, slug: str | None, today: dt.date, fleet_central: Path | None = None):
        self.root, self.today = root, today
        self.fleet_central = fleet_central
        self.findings: list[dict] = []
        self.slug = slug
        self._h: dict | None = None
        self._df: hlib.Dockerfile | None = None

    def add(self, cid: str, file: str, line: int, msg: str, kind: str | None = None) -> None:
        f = {"id": cid, "file": file, "line": line, "message": msg}
        if kind:
            f["kind"] = kind  # only "unverifiable": the token cannot see the field, so this is not drift and not a pass
        self.findings.append(f)

    def unverifiable(self, cid: str, msg: str) -> None:
        self.add(cid, "-", 0, f"unverifiable: {msg}", kind="unverifiable")

    def linked(self, rel: str) -> str | None:
        """The first component of rel, below the repo root, that is a symlink."""
        p = self.root
        for part in Path(rel).parts:
            p = p / part
            if p.is_symlink():
                return p.relative_to(self.root).as_posix()
        return None

    def refuse_link(self, cid: str, rel: str) -> bool:
        """Fleet mode: the target is untrusted and a link can point anywhere on the runner. A finding, and nothing is read."""
        link = self.linked(rel) if self.fleet_central else None
        if link:
            self.add(cid, rel, 0, f"{link} is a symlink; not followed")
        return bool(link)

    def workflows(self) -> list[Path]:
        """The workflow files C03 may read; refused links are reported under C03."""
        d = ".github/workflows"
        if self.refuse_link("C03", d) or not (self.root / d).is_dir():
            return []
        return [p for p in sorted((self.root / d).glob("*.y*ml")) if not self.refuse_link("C03", f"{d}/{p.name}")]

    def read(self, rel: str) -> str | None:
        if self.fleet_central and self.linked(rel):
            return None
        p = self.root / rel
        return p.read_text() if p.is_file() else None

    @property
    def hardening(self) -> dict:
        if self._h is None:
            try:
                self._h = yaml.safe_load(self.read("hardening.yaml") or "") or {}
            except yaml.YAMLError:
                self._h = {}
        return self._h

    @property
    def dockerfile(self) -> hlib.Dockerfile | None:
        if self._df is None and self.read("Dockerfile") is not None:
            self._df = hlib.parse_dockerfile(self.read("Dockerfile"))
        return self._df

    def build_info(self) -> tuple[str | None, str | None, str | None]:
        """(image, sha, tag) read from the build.yml caller."""
        t = self.read(".github/workflows/build.yml") or ""
        img = re.search(r"image:\s*([a-z0-9][a-z0-9-]*)\s*\}", t)
        sha = re.search(r"@([0-9a-f]{40})\s+#\s*(v\S+)", t)
        return (img.group(1) if img else None, sha.group(1) if sha else None, sha.group(2) if sha else None)

    # ---- C01
    def c01(self) -> None:
        for f in REQUIRED_FILES:
            if not (self.root / f).is_file():
                self.add("C01", f, 0, f"required file missing: {f}")
        readme, slsa = self.read("README.md"), self.read("docs/SLSA.md")
        image = self.build_info()[0]
        if readme is None:
            return
        mode = self.hardening.get("mode")
        if mode and not re.search(rf"\*\*Mode:\*\*\s*{mode}\b", readme):
            self.add("C01", "README.md", 1, f"README does not state the mode (`**Mode:** {mode}`)")
        claim = next((l.strip().lstrip("- ") for l in (slsa or "").splitlines() if "SLSA claim:" in l), None)
        if claim is None:
            self.add("C01", "docs/SLSA.md", 0, "docs/SLSA.md has no `SLSA claim:` line")
        elif claim not in readme:
            self.add("C01", "README.md", 1, "README does not repeat the exact SLSA claim line from docs/SLSA.md")
        if image and f"ghcr.io/d10scot/{image}" not in readme:
            self.add("C01", "README.md", 1, f"README does not mention the image reference ghcr.io/d10scot/{image}")

    # ---- C02
    def c02(self) -> None:
        df = self.dockerfile
        if df is None:
            return
        if not (df.syntax and hlib.SYNTAX_RE.fullmatch(df.syntax)):
            self.add("C02", "Dockerfile", df.syntax_line or 1, f"# syntax= frontend not digest-pinned: {df.syntax or '(missing)'}")
        for ln, why in df.unsupported:
            self.add("C02", "Dockerfile", ln, f"unsupported Dockerfile construct (parser differential risk): {why}")
        for _, s in hlib.from_image_stages(df):
            if s.image == "scratch":
                continue
            if not hlib.DIGEST_RE.search(s.image):
                self.add("C02", "Dockerfile", s.line, f"FROM not digest-pinned: {s.image} (tag only)" if ":" in s.image else f"FROM not digest-pinned: {s.image}")
        for ln, ref in hlib.copy_from_images(df):
            if not hlib.DIGEST_RE.search(ref):
                self.add("C02", "Dockerfile", ln, f"COPY --from not digest-pinned: {ref}")
        for ln, ref in hlib.mount_from_images(df):
            if not hlib.DIGEST_RE.search(ref):
                self.add("C02", "Dockerfile", ln, f"RUN --mount from= not digest-pinned: {ref}")
        for ln, src, why in hlib.add_remote_unpinned(df):
            self.add("C02", "Dockerfile", ln, f"ADD {src}: {why}")
        if df.stages:
            fin = df.stages[-1]
            if not fin.image.startswith("dhi.io/"):
                self.add("C02", "Dockerfile", fin.line, f"final stage is not a dhi.io image: {fin.image}")
            elif re.search(r":[^@]*-dev(@|$)", fin.image):
                self.add("C02", "Dockerfile", fin.line, f"final stage uses a -dev variant: {fin.image}")

    # ---- C03 (offline)
    def c03(self) -> None:
        for p in self.workflows():
            for i, line in enumerate(p.read_text().splitlines(), 1):
                m = re.match(r"^\s*(?:-\s*)?uses:\s*(\S+)", line)
                if not m:
                    continue
                ref = m.group(1)
                if ref.startswith("./"):
                    continue
                if ref.startswith("docker://"):
                    if not hlib.DIGEST_RE.search(ref):
                        self.add("C03", f".github/workflows/{p.name}", i, f"docker:// ref not digest-pinned: {ref}")
                    continue
                if not SHA_COMMENT_RE.match(line):
                    self.add("C03", f".github/workflows/{p.name}", i, f"uses not pinned to a 40-hex SHA with a `# vX.Y.Z` comment: {ref}")

    def c03_online(self, token: str) -> None:
        reported = len(self.findings)
        files = self.workflows()
        del self.findings[reported:]  # c03 has already reported any refused link
        for p in files:
            for i, line in enumerate(p.read_text().splitlines(), 1):
                m = re.search(r"uses:\s*D10Scot/hardened-images/\.github/workflows/\S+@([0-9a-f]{40})", line)
                if not m or set(m.group(1)) == {"0"}:
                    continue
                st = api(f"repos/{hlib.CENTRAL}/compare/main...{m.group(1)}", token)
                if st.get("__error"):
                    self.add("C03", f".github/workflows/{p.name}", i, f"central SHA {m.group(1)[:12]} not found in {hlib.CENTRAL} ({st['__error']})")
                elif st.get("status") not in ("behind", "identical"):
                    self.add("C03", f".github/workflows/{p.name}", i, f"central SHA {m.group(1)[:12]} is not reachable from {hlib.CENTRAL} main (compare status {st.get('status')!r})")

    # ---- C04
    def c04(self) -> None:
        """Fail closed: an allowlist, because Renovate rewrites legacy aliases (automergeMajor, stabilityDays, packages, ...)
        before it reads them, so a list of forbidden keys can never be complete."""
        self._c04_other_config_files()
        if self.refuse_link("C04", "renovate.json"):
            return
        path = self.root / "renovate.json"
        if not path.is_file():
            if self.fleet_central:  # the fleet does not run C01, so nothing else would report it
                self.add("C04", "renovate.json", 0, "renovate.json is missing")
            return
        dups: list[str] = []

        def pairs(items):
            seen: set[str] = set()
            for k, _ in items:
                if k in seen:
                    dups.append(k)
                seen.add(k)
            return dict(items)

        try:
            r = json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=pairs)
        except (ValueError, RecursionError) as e:  # not UTF-8, not JSON, an over-long integer, or nested too deep
            self.add("C04", "renovate.json", 1, f"invalid JSON: {e}")
            return

        def bad(msg: str) -> None:
            self.add("C04", "renovate.json", 1, msg)

        for k in dups:
            bad(f"duplicate key {_q(k)}")
        if not isinstance(r, dict):
            bad("renovate.json must be a JSON object")
            return
        ext = r.get("extends")
        if not (isinstance(ext, list) and len(ext) == 1 and isinstance(ext[0], str) and PRESET_RE.fullmatch(ext[0])):
            bad(f"extends must be exactly the central preset pinned to a release tag (github>D10Scot/hardened-images//renovate/image#vX.Y.Z), got {_q(ext)}")
        rules = r.get("packageRules", [])
        if not (isinstance(rules, list) and all(isinstance(x, dict) for x in rules)):
            bad("packageRules must be a list of objects")
            rules = []
        for where, obj, allowed in [("renovate.json", r, C04_TOP_KEYS), *((f"renovate.json.packageRules[{n}]", x, C04_RULE_KEYS) for n, x in enumerate(rules))]:
            if allowed is C04_RULE_KEYS and not obj.keys() & C04_MATCHERS:
                bad(f"a packageRule with no match* key applies to every dependency ({where})")
            for k, v in obj.items():
                if k not in allowed:
                    bad(f"{_q(k)} is not an allowed key ({where}); only {', '.join(sorted(allowed))} may be set")
                if k == "automerge" and v is not False:
                    bad(f"automerge: true outside the preset's rules ({where})")
                elif k in C04_STRING_LISTS and k in allowed and not (isinstance(v, list) and all(isinstance(x, str) for x in v)):
                    bad(f"`{k}` must be a list of strings ({where})")
                elif k in ("$schema", "description") and k in allowed and not isinstance(v, str):
                    bad(f"`{k}` must be a string ({where})")

    def _c04_other_config_files(self) -> None:
        """Renovate reads the first config file it finds, so any second one takes over if renovate.json goes."""
        for rel in OTHER_RENOVATE_CONFIGS:
            if os.path.lexists(self.root / rel):
                self.add("C04", rel, 0, "a second Renovate config location; only renovate.json may configure Renovate")
        if not os.path.lexists(self.root / "package.json") or self.refuse_link("C04", "package.json"):
            return
        path = self.root / "package.json"
        if not path.is_file():
            return
        try:
            pkg = json.loads(path.read_bytes().decode("utf-8", errors="replace"))  # as Node reads it
        except json.JSONDecodeError:
            return  # Renovate ignores a package.json it cannot parse
        except (ValueError, RecursionError):  # Node may still parse what Python will not: fail closed
            self.add("C04", "package.json", 1, "package.json is too deeply nested or too large to judge for a `renovate` key")
            return
        if isinstance(pkg, dict) and "renovate" in pkg:
            self.add("C04", "package.json", 1, "a `renovate` key is a second Renovate config location; only renovate.json may configure Renovate")

    # ---- C05
    def c05(self) -> None:
        image, sha, tag = self.build_info()
        for name in ("build", "lint", "rescan"):
            rel = f".github/workflows/{name}.yml"
            actual = self.read(rel)
            if actual is None:
                continue
            if re.search(r"secrets:\s*inherit", actual):
                self.add("C05", rel, 0, "`secrets: inherit` is forbidden; pass DHI_USERNAME and DHI_TOKEN by name")
            if re.search(r"^\s+paths(-ignore)?:", actual, re.M) and name in ("build", "lint"):
                self.add("C05", rel, 0, f"`paths`/`paths-ignore` on a required workflow ({name}.yml) leaves the required check pending forever")
            if name == "build":
                shas = re.findall(r"@([0-9a-f]{40})\s+#", actual)
                if len(set(shas)) > 1:
                    self.add("C05", rel, 0, "the `pr` and `main` jobs pin different central SHAs")
        if self.fleet_central:
            self._c05_pinned(image, tag)
            return
        if not (image and sha and tag) or not TEMPLATES.is_dir():
            return
        for name in ("build", "lint", "rescan"):
            rel = f".github/workflows/{name}.yml"
            actual = self.read(rel)
            if actual is None:
                continue
            self._c05_compare(rel, actual, (TEMPLATES / rel).read_text(), image, sha, tag)

    def _c05_compare(self, rel: str, actual: str, want: str, image: str, sha: str, tag: str) -> None:
        for k, v in (("image", image), ("sha", sha), ("tag", tag)):
            want = want.replace("{{" + k + "}}", v)
        if actual.strip() != want.strip():
            d = [l for l in difflib.unified_diff(want.strip().splitlines(), actual.strip().splitlines(), "template", rel, n=0, lineterm="") if not l.startswith(("---", "+++", "@@"))]
            self.add("C05", rel, 0, f"caller differs from the canonical template: {d[0] if d else ''} ({len(d)} differing lines)")

    def _c05_pinned(self, image: str | None, tag: str | None) -> None:
        """Fleet mode: templates/ at the central SHA the target pins. The target is untrusted, so every doubt is a finding."""
        central = Central(self.fleet_central)
        callers, pins = {}, {}
        for name in ("build", "lint", "rescan"):
            rel = f".github/workflows/{name}.yml"
            if self.refuse_link("C05", rel):
                continue
            actual = self.read(rel)
            if actual is None:
                self.add("C05", rel, 0, f"caller workflow is missing: {rel}")
                continue
            callers[rel] = actual
            pins[rel] = CENTRAL_PIN_RE.findall(actual)
            if not pins[rel]:
                self.add("C05", rel, 0, "caller has no central SHA pin, so it cannot be compared with a template")
        refs = {r for found in pins.values() for r in found}
        bad = [rel.rsplit("/", 1)[1] for rel, found in pins.items() if any(not re.fullmatch(r"[0-9a-f]{40}", r) for r in found)]
        if bad:  # name the files only: the ref is raw target text and this message reaches a public issue
            self.add("C05", ".github/workflows", 0, f"central pin is not exactly 40 lowercase hex in {', '.join(bad)}; callers not compared")
            return
        if len(refs) > 1:
            where = "; ".join(f"{rel.rsplit('/', 1)[1]} {','.join(sorted({r[:12] for r in found}))}" for rel, found in pins.items() if found)
            self.add("C05", ".github/workflows", 0, f"callers pin different central SHAs ({where}); callers not compared")
            return
        if not refs:
            return  # every caller already has its own finding above
        sha = refs.pop()
        if not central.on_main(sha):
            self.add("C05", ".github/workflows", 0, f"pinned central SHA {sha[:12]} is not a commit reachable from central main; templates not read from it, callers not compared")
            return
        if not (image and tag):
            self.add("C05", ".github/workflows/build.yml", 0, "cannot read the image name and `# vX.Y.Z` tag from build.yml; callers not compared")
            return
        for rel, actual in callers.items():
            want = central.blob(sha, f"templates/{rel}")
            if want is None:
                self.add("C05", rel, 0, f"templates/{rel} cannot be read at the pinned central SHA {sha[:12]}")
                continue
            self._c05_compare(rel, actual, want, image, sha, tag)

    # ---- C06
    def c06(self) -> None:
        df = self.dockerfile
        if df is None or not df.stages:
            return
        fin = df.stages[-1]
        user = None
        for ins in fin.instrs:
            if ins.op == "RUN":
                self.add("C06", "Dockerfile", ins.line, f"RUN in the final stage: {ins.args[:60]}")
            elif ins.op not in ALLOWED_FINAL_OPS:
                self.add("C06", "Dockerfile", ins.line, f"{ins.op} is not allowed in the final stage")
            if ins.op == "USER":
                user = (ins.line, ins.args.strip())
            if ins.op == "EXPOSE":
                for tok in ins.args.split():
                    m = re.match(r"(\d+)", tok)
                    if m and int(m.group(1)) < 1024:
                        self.add("C06", "Dockerfile", ins.line, f"EXPOSE port {m.group(1)} is below 1024")
        if not self.hardening.get("notices_none_reason") and not any(
            i.op == "COPY" and any(t.startswith("/usr/share/doc/") for t in i.args.split()[-1:]) for i in fin.instrs
        ):
            self.add("C06", "Dockerfile", fin.line, "final stage ships no licence notices (no COPY into /usr/share/doc/); copy the notices of everything linked in, or give hardening.yaml `notices_none_reason`")
        if user is None:
            self.add("C06", "Dockerfile", fin.line, "final stage has no USER instruction")
        else:
            ln, u = user
            if not re.fullmatch(r"\d+:\d+", u):
                self.add("C06", "Dockerfile", ln, f"USER must be numeric UID:GID, got {u!r}")
            elif int(u.split(":")[0]) == 0:
                self.add("C06", "Dockerfile", ln, "USER is root (UID 0)")
            elif self.hardening.get("user") and u != str(self.hardening["user"]):
                self.add("C06", "Dockerfile", ln, f"USER {u} != hardening.yaml user {self.hardening['user']}")

    # ---- C07
    def c07(self) -> None:
        raw = self.read("hardening.yaml")
        if raw is None:
            return
        h = self.hardening
        f = "hardening.yaml"
        if not h:
            self.add("C07", f, 1, "hardening.yaml is empty or invalid YAML")
            return
        if h.get("mode") not in ("S", "R", "W"):
            self.add("C07", f, 1, f"mode must be S, R or W, got {h.get('mode')!r}")
        if not re.fullmatch(r"\d+:\d+", str(h.get("user", ""))):
            self.add("C07", f, 1, "user must be numeric UID:GID")
        elif int(str(h["user"]).split(":")[0]) == 0:
            self.add("C07", f, 1, f"user {h['user']} is root (UID 0)")
        if not isinstance(h.get("read_only"), bool):
            self.add("C07", f, 1, "read_only must be a boolean")
        elif h["read_only"] is False and not h.get("read_only_reason"):
            self.add("C07", f, 1, "read_only: false requires read_only_reason")
        for w in h.get("writable") or []:
            if w.get("type") not in ("tmpfs", "volume") or not w.get("path"):
                self.add("C07", f, 1, f"writable entry needs path and type tmpfs|volume: {w}")
            elif w["type"] == "volume" and not w.get("reason"):
                self.add("C07", f, 1, f"writable volume {w['path']} requires a reason")
        for c in h.get("cap_add") or []:
            if not (isinstance(c, dict) and c.get("cap") and c.get("reason")):
                self.add("C07", f, 1, f"cap_add entry needs cap and reason: {c}")
        ports = h.get("ports")
        if not isinstance(ports, list) or any(not isinstance(p, int) or p < 1024 for p in ports):
            self.add("C07", f, 1, "ports must be a list of integers >= 1024")
        sm = h.get("smoke") or {}
        ready = sm.get("ready") or {}
        if sum(k in ready for k in ("http", "tcp", "log")) != 1:
            self.add("C07", f, 1, "smoke.ready must have exactly one of http, tcp, log")
        if not isinstance(sm.get("timeout_seconds"), int):
            self.add("C07", f, 1, "smoke.timeout_seconds must be an integer")
        for e in (h.get("egress") or {}).get("build") or []:
            if not (isinstance(e, dict) and e.get("host") and e.get("reason")):
                self.add("C07", f, 1, f"egress.build entry needs host and reason: {e}")
            elif not hlib.valid_egress_host(e["host"]):
                self.add("C07", f, 1, f"egress.build host {e['host']!r} is not a lower-case DNS name with a dot (no wildcard, scheme, port or IP literal)")
        for b in h.get("build_bases") or []:
            if not (isinstance(b, dict) and b.get("image") and b.get("verify") in ("cosign-keyless", "gh-attestation", "none")):
                self.add("C07", f, 1, f"build_bases entry needs image and verify cosign-keyless|gh-attestation|none: {b}")
            elif b["verify"] == "none" and not b.get("reason"):
                self.add("C07", f, 1, f"build_bases {b['image']}: verify none requires a reason")
        for why in hlib.scan_problems(h):
            self.add("C07", f, 1, why)
        for e in h.get("exceptions") or []:
            if not (isinstance(e, dict) and e.get("rule") and e.get("reason") and e.get("expires")):
                self.add("C07", f, 1, f"exception needs rule, reason and expires: {e}")
                continue
            d = ignorefiles._date(e["expires"])
            if d is None or d < self.today:
                self.add("C07", f, 1, f"exception {e['rule']} expired on {e['expires']}")

    # ---- C08
    def c08(self) -> None:
        df = self.dockerfile
        raw = (self.read("Dockerfile") or "").splitlines()
        if df is None:
            return
        for ins in df.instrs:
            if ins.op == "ARG" and re.match(r"[A-Z0-9_]+_VERSION=", ins.args):
                prev = next((raw[j].strip() for j in range(ins.line - 2, -1, -1) if raw[j].strip()), "")
                if not prev.startswith("# renovate:"):
                    self.add("C08", "Dockerfile", ins.line, f"ARG {ins.args.split('=')[0]} has no `# renovate:` annotation on the line above")
        if self.hardening.get("mode") == "S":
            commit = hlib.arg_default(df, "APP_COMMIT")
            if commit is None or not re.fullmatch(r"[0-9a-f]{40}", commit):
                self.add("C08", "Dockerfile", 1, "Mode S requires ARG APP_COMMIT=<40 hex>")
            if hlib.arg_default(df, "APP_VERSION") is None:
                self.add("C08", "Dockerfile", 1, "Mode S requires ARG APP_VERSION=<default>")
        for ins in df.instrs:
            if ins.op == "RUN" and re.search(r"(curl|wget|git clone)[^\n]*v?\d+\.\d+\.\d+", ins.args):
                self.add("C08", "Dockerfile", ins.line, "version-like literal in a RUN download/clone; use an annotated ARG")

    # ---- C09
    def c09(self) -> None:
        t, g = self.root / ".trivyignore.yaml", self.root / ".grype.yaml"
        for f, rule, _, msg in ignorefiles.check(t, g, self.today):
            self.add("C09", f, 0, f"{rule}: {msg}")
        if t.is_file():
            try:
                ents = (yaml.safe_load(t.read_text()) or {}).get("vulnerabilities") or []
                r = subprocess.run(["git", "-C", str(self.root), "log", "-1", "--format=%cs", "--", ".trivyignore.yaml"], capture_output=True, text=True)
                changed = dt.date.fromisoformat(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else self.today
                for e in ents:
                    exp = ignorefiles._date(e.get("expired_at"))
                    if exp and (exp - changed).days > 90:
                        self.add("C09", ".trivyignore.yaml", 0, f"{e.get('id')}: expires {exp}, more than 90 days after the last change ({changed})")
            except Exception:  # noqa: BLE001
                pass

    # ---- C10
    def c10(self) -> None:
        image = self.build_info()[0]
        v, s = self.read("docs/VERIFY.md"), self.read("docs/SLSA.md")
        if v is not None and image:
            slug = self.slug or f"D10Scot/{image}-hardened"
            if hlib.verify_block(image, slug) not in v:
                self.add("C10", "docs/VERIFY.md", 1, f"generated identity block for {slug} not present byte for byte (run scripts/render-verify.sh {image})")
        if s is not None:
            if "Designed for L3, not observed:" in s:
                pass
            elif re.search(r"SLSA Build L3 \(observed\)", s) and re.search(r"sha256:[0-9a-f]{64}", s) and re.search(r"\d{4}-\d{2}-\d{2}", s):
                pass
            else:
                self.add("C10", "docs/SLSA.md", 1, "claim must be `Designed for L3, not observed: <reason>` or `SLSA Build L3 (observed)` with a digest and date")

    # ---- C11
    def c11(self) -> None:
        t = self.read("docs/known-defects.md")
        if t is None:
            return
        for sec in ("Upstream defects carried", "Deviations from STANDARD.md"):
            m = re.search(rf"^##\s+{re.escape(sec)}\s*\n+(.*?)(?=^##\s|\Z)", t, re.M | re.S)
            if not m or DEFECT_HEADER not in m.group(1):
                self.add("C11", "docs/known-defects.md", 1, f"section `{sec}` with the required table header is missing")
        m = re.search(r"^##\s+Deviations from STANDARD.md\s*\n+(.*?)(?=^##\s|\Z)", t, re.M | re.S)
        rows = set()
        for line in (m.group(1) if m else "").splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if line.startswith("|") and cells and cells[0] not in ("ID", "") and not set(cells[0]) <= {"-", " "}:
                rows.add(cells[0])
        exc = {str(e.get("rule")) for e in self.hardening.get("exceptions") or [] if isinstance(e, dict)}
        if rows != exc:
            self.add("C11", "docs/known-defects.md", 1, f"Deviations rows {sorted(rows)} do not match hardening.yaml exceptions {sorted(exc)}")

    # ---- C12 (online)
    def c12(self, token: str, required: set[str] | None = None) -> None:
        slug = self.slug
        if not slug:
            self.add("C12", "-", 0, "no repo slug for the online ruleset check (pass --slug)")
            return
        required = required or {"pr / result", "lint / result"}
        repo = api(f"repos/{slug}", token)
        if repo.get("__error"):
            self.add("C12", "-", 0, f"cannot read repo {slug}: {repo['__error']}")
            return
        # GitHub returns the merge settings only to a token with contents:write; a read-only token gets the keys absent.
        # Absent means "cannot see", never "off".
        if "allow_auto_merge" not in repo:
            self.unverifiable("C12", "auto-merge setting not visible to this token (the API returns it only with write access)")
        elif not repo["allow_auto_merge"]:
            self.add("C12", "-", 0, "repository auto-merge is off")
        if "allow_merge_commit" not in repo or "allow_rebase_merge" not in repo:
            self.unverifiable("C12", "merge-method settings (merge commit, rebase) not visible to this token (the API returns them only with write access)")
        if repo.get("allow_merge_commit") or repo.get("allow_rebase_merge"):
            self.add("C12", "-", 0, "merge commits or rebase merges are allowed; squash only is required")
        wp = api(f"repos/{slug}/actions/permissions/workflow", token)
        if wp.get("default_workflow_permissions") != "read":
            self.add("C12", "-", 0, f"default workflow permissions are {wp.get('default_workflow_permissions')!r}, not read")
        rs = api(f"repos/{slug}/rulesets", token)
        if isinstance(rs, dict) and rs.get("__error"):
            self.add("C12", "-", 0, f"cannot list rulesets: {rs['__error']}")
            return
        full = [api(f"repos/{slug}/rulesets/{r['id']}", token) for r in rs if r.get("target") == "branch"]
        full = [r for r in full if r.get("enforcement") == "active"]
        if not full:
            self.add("C12", "-", 0, "no active branch ruleset")
            return
        got, rules_seen, strict, bypass, bypass_hidden = {}, set(), False, False, False
        for r in full:
            bypass_hidden = bypass_hidden or "bypass_actors" not in r
            bypass = bypass or bool(r.get("bypass_actors"))
            for rule in r.get("rules", []):
                rules_seen.add(rule["type"])
                if rule["type"] == "required_status_checks":
                    p = rule["parameters"]
                    strict = strict or p.get("strict_required_status_checks_policy", False)
                    for c in p.get("required_status_checks", []):
                        got[c["context"]] = c.get("integration_id")
        if bypass:
            self.add("C12", "-", 0, "ruleset has bypass actors")
        elif bypass_hidden:
            self.unverifiable("C12", "ruleset bypass actors not visible to this token (the API returns them only with write access to the ruleset)")
        for need in sorted(required):
            if need not in got:
                self.add("C12", "-", 0, f"required status check {need!r} missing from the ruleset")
            elif got[need] != INTEGRATION_ACTIONS:
                self.add("C12", "-", 0, f"required check {need!r} is not bound to the GitHub Actions app (integration_id {got[need]})")
        if not strict:
            self.add("C12", "-", 0, "strict_required_status_checks_policy is off")
        for rt in ("pull_request", "non_fast_forward", "deletion", "required_linear_history"):
            if rt not in rules_seen:
                self.add("C12", "-", 0, f"ruleset lacks the {rt} rule")

    def run_offline(self) -> None:
        for fn in (self.c01, self.c02, self.c03, self.c04, self.c05, self.c06, self.c07, self.c08, self.c09, self.c10, self.c11):
            fn()


def drift(findings: list[dict]) -> int:
    return sum(1 for f in findings if f.get("kind") != "unverifiable")


def api(path: str, token: str) -> dict | list:
    req = urllib.request.Request(f"https://api.github.com/{path}", headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return {"__error": f"HTTP {e.code}"}


def git_slug(root: Path) -> str | None:
    r = subprocess.run(["git", "-C", str(root), "remote", "get-url", "origin"], capture_output=True, text=True)
    m = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", r.stdout.strip()) if r.returncode == 0 else None
    return m.group(1) if m else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--online", action="store_true", help="C03 reachability of central SHAs (needs GITHUB_TOKEN)")
    ap.add_argument("--rulesets", action="store_true", help="C12 ruleset/settings (needs a token that can read repo admin settings)")
    ap.add_argument("--slug")
    ap.add_argument("--required-checks", help="comma list overriding the C12 required checks (the central repo uses 'ci / result')")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--today")
    ap.add_argument("--fleet-central", help="full-history central checkout; judge C04/C05 as the fleet does (see the module docstring)")
    a = ap.parse_args()
    root = Path(a.repo).resolve()
    today = dt.date.fromisoformat(a.today) if a.today else dt.datetime.now(dt.timezone.utc).date()
    c = Checker(root, a.slug or git_slug(root), today, Path(a.fleet_central).resolve() if a.fleet_central else None)
    try:
        c.run_offline()
    except CentralError as e:
        print(f"::error::checker: {e}", file=sys.stderr)
        return 2
    if a.online or a.rulesets:
        tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if not tok:
            c.add("C03" if a.online else "C12", "-", 0, "online checks need GITHUB_TOKEN or GH_TOKEN")
        else:
            if a.online:
                c.c03_online(tok)
            if a.rulesets:
                c.c12(tok, set(a.required_checks.split(",")) if a.required_checks else None)
    if a.format == "json":
        print(json.dumps(c.findings, indent=2))
    else:
        for f in c.findings:
            print(f"{f['id']} {f['file']}:{f['line']} {f['message']}")
            if os.environ.get("GITHUB_ACTIONS"):
                print(f"::{'notice' if f.get('kind') else 'error'} file={f['file']}::{f['id']} {f['message']}")
        print(f"checker: {drift(c.findings)} finding(s), {len(c.findings) - drift(c.findings)} unverifiable")
    return 1 if drift(c.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
