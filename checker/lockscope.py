"""Which locked packages does a production install take? Parses lockfiles for the OSV gate (STANDARD 6.2).

The scanned trees are untrusted data: parsed only, never executed. A lockfile that cannot be classified raises,
and the gate then treats every finding in it as production.
"""
from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path

import yaml

_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_MAX_DEPTH = 64  # a pnpm lockfile nests about six deep; libyaml's composer crashes on very deep documents


class Unclassifiable(Exception):
    """`reason` is a fixed string: it never carries text from the parsed files."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def safe_file(root: Path, rel: str) -> Path:
    """root/rel if it is a regular file reached without any symlink and inside root."""
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise Unclassifiable("path is not a normalised relative path")
    p = root
    for part in parts:
        p = p / part
        if p.is_symlink():
            raise Unclassifiable("a symlink is not followed")
    if not p.is_file() or not p.resolve().is_relative_to(root.resolve()):
        raise Unclassifiable("not a regular file inside the tree")
    return p


def _name_at(key: str) -> tuple[str, str]:
    """`[@scope/]name@rest` -> (name, rest)."""
    i = key.index("@", 1)
    return key[:i], key[i + 1 :]


def _folder_name(path: str) -> str:
    """The name npm gives a folder: its last segment, with the scope directory above it if there is one."""
    parts = path.split("/")
    return "/".join(parts[-2:]) if len(parts) > 1 and parts[-2].startswith("@") else parts[-1]


def _npm(path: Path, root: Path, rel: str):
    d = json.loads(path.read_text())
    if d.get("lockfileVersion") not in (2, 3):
        raise Unclassifiable("unsupported npm lockfileVersion")
    prod, seen = set(), set()
    for key, e in d["packages"].items():
        if not key or e.get("link"):
            continue
        if "version" not in e:
            continue
        # npm writes `name` only when it differs from the folder: `node_modules/<name>`, or a `file:`/workspace directory
        pkg = (e.get("name") or (key.split("node_modules/")[-1] if "node_modules/" in key else _folder_name(key)), e["version"])
        seen.add(pkg)
        if e.get("dev") is not True:  # devOptional and optional are production
            prod.add(pkg)
    return prod, seen


def _yaml(text: str) -> object:
    depth = 0
    for ev in yaml.parse(text, Loader=_LOADER):
        if isinstance(ev, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            depth += 1
            if depth > _MAX_DEPTH:
                raise Unclassifiable("YAML nested too deeply")
        elif isinstance(ev, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            depth -= 1
    return yaml.load(text, Loader=_LOADER)  # noqa: S506 (a safe loader)


_PLAIN_VERSION = re.compile(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")


def _pnpm(path: Path, root: Path, rel: str):
    d = _yaml(path.read_text())
    if not str(d.get("lockfileVersion")).startswith("9."):
        raise Unclassifiable("unsupported pnpm lockfileVersion")
    importers, snapshots = d["importers"], d["snapshots"]
    packages = d.get("packages") or {}

    def identity(key: str) -> tuple[str, str]:
        base = key.split("(", 1)[0]  # peer suffix dropped
        name, version = _name_at(base)
        real = (packages.get(base) or {}).get("version")  # a URL or git key has its version only here
        if real is None:
            if not _PLAIN_VERSION.fullmatch(version):
                raise Unclassifiable("a package version cannot be determined")
            real = version
        return name, str(real)

    def lookup(name: str, version: str, base: str) -> str | None:
        if version.startswith(("link:", "workspace:")):
            if posixpath.normpath(posixpath.join(base, version.split(":", 1)[1])) in importers:
                return None  # every importer is a root already
            raise Unclassifiable("a link: target is not an importer")
        key = f"{name}@{version}"
        if key not in snapshots:
            key = version  # an alias: `version: other@1.2.3`
        if key not in snapshots:
            raise Unclassifiable("a dependency does not resolve")
        if _name_at(key)[1].startswith("file:"):
            raise Unclassifiable("a file: dependency")
        return key

    queue = [lookup(name, dep["version"], base) for base, imp in importers.items()
             for field in ("dependencies", "optionalDependencies") for name, dep in (imp.get(field) or {}).items()]
    reached: set[str] = set()
    while queue:
        key = queue.pop()
        if key is None or key in reached:
            continue
        reached.add(key)
        for field in ("dependencies", "optionalDependencies"):
            queue += [lookup(name, version, ".") for name, version in (snapshots[key].get(field) or {}).items()]
    return {identity(k) for k in reached}, {identity(k) for k in snapshots}


_YARN_KEY = re.compile(r'\s*("(?:[^"\\]|\\.)*"|[^",\s][^,]*?)\s*(?:,|$)')
_YARN_DEP = re.compile(r'    ("(?:[^"\\]|\\.)*"|[^"\s]+) ("(?:[^"\\]|\\.)*"|[^"\s]+)')


def _unquote(token: str) -> str:
    return json.loads(token) if token.startswith('"') else token


def _yarn_entries(text: str) -> dict[str, dict]:
    """key (`name@range`) -> {"version", "deps": [(name, range)]} of a yarn v1 lockfile; anything unexpected raises."""
    if "# yarn lockfile v1" not in text:
        raise Unclassifiable("not a yarn v1 lockfile")
    entries: dict[str, dict] = {}
    cur, in_deps = None, False
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line.startswith(" ") and line.endswith(":"):
            head, pos, cur, in_deps = line[:-1], 0, {"version": None, "deps": []}, False
            while pos < len(head):
                m = _YARN_KEY.match(head, pos)
                if not m or _unquote(m[1]) in entries:
                    raise Unclassifiable("unreadable or repeated yarn.lock key")
                entries[_unquote(m[1])] = cur
                pos = m.end()
        elif cur is not None and line in ("  dependencies:", "  optionalDependencies:"):
            in_deps = True
        elif cur is not None and re.fullmatch(r"  [A-Za-z]+ .+", line):
            in_deps = False
            if line.startswith("  version "):
                cur["version"] = _unquote(line[len("  version ") :])
        elif in_deps and (m := _YARN_DEP.fullmatch(line)):
            cur["deps"].append((_unquote(m[1]), _unquote(m[2])))
        else:
            raise Unclassifiable("unreadable yarn.lock line")
    if any(e["version"] is None for e in entries.values()):
        raise Unclassifiable("a yarn.lock entry has no version")
    return entries


def _resolutions(pkg: dict) -> dict[str, set[str]]:
    """name -> every version some `resolutions` entry forces for it (`**/name`, `parent/name`: the trailing name)."""
    out: dict[str, set[str]] = {}
    for key, target in (pkg.get("resolutions") or {}).items():
        name = _folder_name(key)
        if not name or "*" in name or "@" in name[1:] or not isinstance(target, str):
            raise Unclassifiable("unreadable resolutions entry")
        out.setdefault(name, set()).add(target)
    return out


def _yarn(path: Path, root: Path, rel: str):
    entries = _yarn_entries(path.read_text())
    pkg = json.loads(safe_file(root, posixpath.join(posixpath.dirname(rel), "package.json")).read_text())
    if not isinstance(pkg, dict) or "workspaces" in pkg:
        raise Unclassifiable("package.json is not an object, or declares workspaces")
    forced = _resolutions(pkg)

    def lookup(name: str, rng: str) -> list[str]:
        # A resolution may apply to this edge or not: follow both, which can only add to production.
        keys = [k for k in (f"{name}@{r}" for r in (rng, *forced.get(name, ()))) if k in entries]
        if not keys:
            raise Unclassifiable("a dependency does not resolve")
        return keys

    def request(key: str) -> tuple[str, str]:
        """(real package name, range) asked for by `name@range`, looking through an `npm:` alias."""
        name, rng = _name_at(key)
        if rng.startswith("npm:"):
            target = rng[4:]
            return _name_at(target) if "@" in target[1:] else (target, "")
        return name, rng

    def identity(key: str) -> tuple[str, str]:
        return request(key)[0], entries[key]["version"]

    queue = [k for field in ("dependencies", "optionalDependencies") for name, rng in (pkg.get(field) or {}).items() for k in lookup(name, rng)]
    reached: set[str] = set()
    while queue:
        key = queue.pop()
        if key in reached:
            continue
        reached.add(key)
        queue += [k for name, rng in entries[key]["deps"] for k in lookup(name, rng)]
    seen = {identity(k) for k in entries}
    # A URL, git or file range (a registry range has no `:` or `/`) records only the name it was asked for, not the
    # package's own: a production one may be any package of its version, so every such package counts as production.
    unnamed = {entries[k]["version"] for k in reached if set(":/") & set(request(k)[1])}
    return {identity(k) for k in reached} | {p for p in seen if p[1] in unnamed}, seen


_PARSERS = {"package-lock.json": _npm, "npm-shrinkwrap.json": _npm, "pnpm-lock.yaml": _pnpm, "yarn.lock": _yarn}


def classify(root: Path, rel: str) -> tuple[set, set] | None:
    """(production, all) sets of (name, version) of the lockfile root/rel; None for a format with no dev notion."""
    parser = _PARSERS.get(posixpath.basename(rel))
    return parser(safe_file(root, rel), root, rel) if parser else None


def declaration_problems(entries: list[dict], upstream: Path, context: Path | None, context_report: object) -> list[str]:
    """Is every `scan.not_installed` entry (already schema-valid) backed by the trees it talks about?"""

    def is_file(root: Path | None, rel: str) -> bool:
        try:
            return root is not None and bool(safe_file(root, rel))
        except (Unclassifiable, OSError):
            return False

    results = context_report.get("results") if isinstance(context_report, dict) else None
    scanned = {(r.get("source") or {}).get("path") for r in results or []}
    out = []
    for e in entries:
        path, repl = e["path"], e.get("replaced_by")
        if not is_file(upstream, path):
            out.append(f"{path} is not a regular file in the upstream source (stale entry?)")
        if repl is None:
            continue
        if not is_file(context, repl):
            out.append(f"replaced_by {repl} is not a regular file in the context")
        elif f"/src/{repl}" not in scanned:
            out.append(f"replaced_by {repl} was not scanned in the context (not in the context report)")
    return out
