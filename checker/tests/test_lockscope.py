"""Dev-only and not-installed classification of the OSV gate (STANDARD 6.2). All lockfiles here are synthetic."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "checker"))
sys.path.insert(0, str(ROOT / "scripts"))
import hlib  # noqa: E402
import lockscope  # noqa: E402
import scan_tools  # noqa: E402


def tree(d: str, files: dict) -> Path:
    for rel, content in files.items():
        p = Path(d) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content if isinstance(content, str) else json.dumps(content))
    return Path(d)


def classify(files: dict, rel: str):
    with tempfile.TemporaryDirectory() as d:
        return lockscope.classify(tree(d, files), rel)


def dev_only(files: dict, rel: str) -> set:
    prod, seen = classify(files, rel)
    return seen - prod


def npm_lock(packages: dict, version=3) -> dict:
    return {"name": "t", "lockfileVersion": version, "packages": {"": {"name": "t"}, **packages}}


class Npm(unittest.TestCase):
    def test_dev_true_is_dev_only_devoptional_and_optional_are_production(self):
        lock = npm_lock({
            "node_modules/a": {"version": "1.0.0", "dev": True},
            "node_modules/b": {"version": "1.0.0", "devOptional": True},
            "node_modules/c": {"version": "1.0.0", "optional": True},
            "node_modules/d": {"version": "1.0.0"},
            "node_modules/e": {"version": "1.0.0", "dev": True, "optional": True},
            "node_modules/linked": {"resolved": "pkgs/l", "link": True},
        })
        for name in ("package-lock.json", "npm-shrinkwrap.json"):
            self.assertEqual(dev_only({name: lock}, name), {("a", "1.0.0"), ("e", "1.0.0")})

    def test_a_package_reachable_both_ways_is_production_and_versions_are_separate(self):
        lock = npm_lock({
            "node_modules/a": {"version": "1.0.0"},
            "node_modules/x/node_modules/a": {"version": "1.0.0", "dev": True},
            "node_modules/y/node_modules/a": {"version": "2.0.0", "dev": True},
            "node_modules/@s/b": {"version": "1.0.0", "dev": True},
            "node_modules/alias": {"name": "real", "version": "3.0.0", "dev": True},
        }, version=2)
        self.assertEqual(dev_only({"package-lock.json": lock}, "package-lock.json"), {("a", "2.0.0"), ("@s/b", "1.0.0"), ("real", "3.0.0")})

    def test_a_folder_entry_without_a_name_is_named_after_its_folder(self):
        lock = npm_lock({
            "vendor/a": {"version": "1.0.0"}, "node_modules/a": {"version": "1.0.0", "dev": True},
            "../up/@s/b": {"version": "1.0.0"}, "node_modules/@s/b": {"version": "1.0.0", "dev": True},
        })
        self.assertEqual(dev_only({"package-lock.json": lock}, "package-lock.json"), set())

    def test_old_or_odd_lockfiles_are_unclassifiable(self):
        for lock in ({"lockfileVersion": 1, "dependencies": {}}, {"lockfileVersion": 3}, {"lockfileVersion": 3, "packages": []},
                     npm_lock({"node_modules/a": "x"}), npm_lock({}, version=4), npm_lock({}, version=1), [], "{not json"):
            with self.assertRaises(Exception, msg=repr(lock)):
                classify({"package-lock.json": lock}, "package-lock.json")


def pnpm_lock(importers: dict, snapshots: dict, version="9.0") -> str:
    return yaml.safe_dump({"lockfileVersion": version, "importers": importers, "snapshots": snapshots})


def v(version):
    return {"specifier": "*", "version": version}


class Pnpm(unittest.TestCase):
    def only(self, importers, snapshots):
        return dev_only({"pnpm-lock.yaml": pnpm_lock(importers, snapshots)}, "pnpm-lock.yaml")

    def test_reachability_from_production_dependencies_of_every_importer(self):
        importers = {
            ".": {"dependencies": {"app": v("1.0.0(peer@1.0.0)")}, "devDependencies": {"tool": v("1.0.0"), "peer": v("1.0.0"), "shared": v("1.0.0")}},
            "packages/w": {"optionalDependencies": {"opt": v("1.0.0")}},
        }
        snapshots = {
            "app@1.0.0(peer@1.0.0)": {"dependencies": {"shared": "1.0.0", "peer": "1.0.0"}, "optionalDependencies": {"sharedopt": "1.0.0"}},
            "opt@1.0.0": {"dependencies": {"deep": "1.0.0"}},
            "deep@1.0.0": {}, "peer@1.0.0": {}, "shared@1.0.0": {}, "sharedopt@1.0.0": {},
            "tool@1.0.0": {"dependencies": {"shared": "1.0.0", "toolonly": "1.0.0", "deep": "2.0.0"}},
            "toolonly@1.0.0": {}, "deep@2.0.0": {},
        }
        self.assertEqual(self.only(importers, snapshots), {("tool", "1.0.0"), ("toolonly", "1.0.0"), ("deep", "2.0.0")})

    def test_alias_scoped_peer_suffix_and_cycle(self):
        importers = {".": {"dependencies": {"alias": v("real@2.0.0"), "@s/a": v("1.0.0(x@1)(y@2)")}}}
        snapshots = {
            "real@2.0.0": {"dependencies": {"other": "@s/c@3.0.0"}},
            "@s/a@1.0.0(x@1)(y@2)": {"dependencies": {"b": "1.0.0"}},
            "b@1.0.0": {"dependencies": {"@s/a": "1.0.0(x@1)(y@2)"}},
            "@s/c@3.0.0": {}, "@s/a@1.0.0(x@9)": {}, "unused@1.0.0": {},
        }
        self.assertEqual(self.only(importers, snapshots), {("unused", "1.0.0")})

    def test_link_to_an_importer_is_followed_through_that_importer(self):
        importers = {".": {"dependencies": {"w": v("link:packages/w")}}, "packages/w": {"dependencies": {"a": v("1.0.0")}},
                     "packages/x": {"dependencies": {"w": v("workspace:../w")}}}
        self.assertEqual(self.only(importers, {"a@1.0.0": {}}), set())

    def test_a_url_or_git_key_takes_its_version_from_the_packages_section(self):
        tar = "https://codeload.github.com/o/a/tar.gz/" + "a" * 40
        git = "git+https://example.invalid/b.git#" + "b" * 40
        text = yaml.safe_dump({
            "lockfileVersion": "9.0",
            "importers": {".": {"dependencies": {"a": v(tar), "b": v(git + "(peer@1.0.0)")}, "devDependencies": {"tool": v("1.0.0")}}},
            "packages": {f"a@{tar}": {"version": "1.0.0"}, f"b@{git}": {"version": "2.0.0"}, "a@1.0.0": {}, "tool@1.0.0": {}},
            "snapshots": {f"a@{tar}": {}, f"b@{git}(peer@1.0.0)": {}, "a@1.0.0": {}, "b@2.0.0": {}, "tool@1.0.0": {"dependencies": {"a": "1.0.0", "b": "2.0.0"}}},
        })
        self.assertEqual(dev_only({"pnpm-lock.yaml": text}, "pnpm-lock.yaml"), {("tool", "1.0.0")})

    def test_what_cannot_be_followed_is_unclassifiable(self):
        one = lambda dep: {".": {"dependencies": {"a": v(dep)}}}
        bad = {
            "link to a non-importer": pnpm_lock(one("link:../outside"), {}),
            "file: dependency": pnpm_lock(one("file:local"), {"a@file:local": {}}),
            "link: edge inside a snapshot": pnpm_lock(one("1.0.0"), {"a@1.0.0": {"dependencies": {"b": "link:../outside"}}}),
            "file: edge inside a snapshot": pnpm_lock(one("1.0.0"), {"a@1.0.0": {"optionalDependencies": {"b": "file:local"}}, "b@file:local": {}}),
            "URL version with no packages entry": pnpm_lock(one("https://example.invalid/a.tgz"), {"a@https://example.invalid/a.tgz": {}}),
            "unresolved edge": pnpm_lock(one("1.0.0"), {}),
            "unresolved transitive edge": pnpm_lock(one("1.0.0"), {"a@1.0.0": {"dependencies": {"b": "1.0.0"}}}),
            "old lockfile version": pnpm_lock(one("1.0.0"), {"a@1.0.0": {}}, version="6.0"),
            "no snapshots": yaml.safe_dump({"lockfileVersion": "9.0", "importers": {}}),
            "odd importer": yaml.safe_dump({"lockfileVersion": "9.0", "importers": {".": []}, "snapshots": {}}),
            "not yaml": "a: [",
        }
        for label, text in bad.items():
            with self.assertRaises(Exception, msg=label):
                classify({"pnpm-lock.yaml": text}, "pnpm-lock.yaml")


HEAD = "# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n\n\n"


def yarn_lock(*entries) -> str:
    """(header, version, {dep: range}[, {optional: range}])"""
    out = HEAD
    for header, version, *deps in entries:
        out += f'{header}:\n  version "{version}"\n  resolved "https://example.invalid/x.tgz#0"\n  integrity sha512-x\n'
        for field, block in zip(("dependencies", "optionalDependencies"), deps):
            out += f"  {field}:\n" + "".join(f'    {k if k[0] != "@" else json.dumps(k)} "{r}"\n' for k, r in block.items())
        out += "\n"
    return out


class Yarn(unittest.TestCase):
    def only(self, pkg, lock):
        return dev_only({"yarn.lock": lock, "package.json": pkg}, "yarn.lock")

    def test_reachability_multi_range_quoted_scoped_alias_optional_and_cycle(self):
        lock = yarn_lock(
            ('"@s/a@^1.0.0"', "1.0.0", {"b": "^1.0.0 || >=2, <3", "@s/c": "1"}),
            ('"b@^1.0.0 || >=2, <3", b@^1.5.0', "1.5.0", {"@s/a": "^1.0.0"}),
            ('"@s/c@1"', "1.2.0"),
            ('"alias@npm:real@^2"', "2.0.0"),
            ("opt@1", "1.0.0", {}, {"deep": "1", "b": "^1.5.0"}),  # the second range of b's entry
            ("deep@1", "1.0.0"),
            ("deep@2", "2.0.0"),
            ("tool@1", "1.0.0", {"deep": "2", "b": "^1.5.0"}),
        )
        pkg = {"dependencies": {"@s/a": "^1.0.0", "alias": "npm:real@^2"}, "optionalDependencies": {"opt": "1"}, "devDependencies": {"tool": "1"}}
        self.assertEqual(self.only(pkg, lock), {("tool", "1.0.0"), ("deep", "2.0.0")})
        prod, _ = classify({"yarn.lock": lock, "package.json": pkg}, "yarn.lock")
        self.assertIn(("real", "2.0.0"), prod, "an npm: alias is reported under its real name")

    def test_resolutions_only_ever_add_to_production(self):
        lock = yarn_lock(
            ("app@1", "1.0.0", {"which": "^2.0.0", "gone": "^9"}),
            ('which@^2.0.0', "2.0.0"),
            ('which@1.3.1', "1.3.1"),
            ('"@s/g@3.0.0"', "3.0.0"),
            ("dev@1", "1.0.0"),
        )
        for key in ("**/which", "app/which", "**/app/**/which"):
            pkg = {"dependencies": {"app": "1"}, "devDependencies": {"dev": "1"}, "resolutions": {key: "1.3.1", "**/@s/g": "3.0.0", "gone": "3.0.0"}}
            with self.assertRaises(lockscope.Unclassifiable, msg="an edge that resolves neither way"):
                self.only(pkg, lock)
        ok = yarn_lock(("app@1", "1.0.0", {"which": "^2.0.0", "@s/g": "^1"}), ('which@^2.0.0', "2.0.0"), ('which@1.3.1', "1.3.1"), ('"@s/g@3.0.0"', "3.0.0"), ("dev@1", "1.0.0"))
        pkg = {"dependencies": {"app": "1"}, "devDependencies": {"dev": "1"}, "resolutions": {"app/which": "1.3.1", "**/@s/g": "3.0.0"}}
        self.assertEqual(self.only(pkg, ok), {("dev", "1.0.0")})

    def test_a_url_git_or_file_range_may_be_any_package_of_its_version(self):
        for rng in ("https://example.invalid/real-1.0.0.tgz", "git+ssh://git@example.invalid/o/real.git", "github:o/real#1.0.0",
                    "o/real", "file:./vendor/real", "./vendor/real.tgz", "npm:other@https://example.invalid/r.tgz"):
            lock = yarn_lock((f'"al@{rng}"', "1.0.0"), ("tool@1", "3.0.0", {"real": "1", "apart": "1"}), ("real@1", "1.0.0"), ("apart@1", "2.0.0"))
            files = {"dependencies": {"al": rng}, "devDependencies": {"tool": "1"}}
            self.assertEqual(self.only(files, lock), {("tool", "3.0.0"), ("apart", "2.0.0")}, rng)
        url = "https://example.invalid/real.tgz"
        lock = yarn_lock(("app@1", "4.0.0", {"al": "^1"}), (f'"al@{url}"', "1.0.0"), ("tool@1", "3.0.0", {"real": "1"}), ("real@1", "1.0.0"))
        pkg = {"dependencies": {"app": "1"}, "devDependencies": {"tool": "1"}, "resolutions": {"app/al": url}}
        self.assertEqual(self.only(pkg, lock), {("tool", "3.0.0")}, "a resolution to a URL, reached from a transitive edge")
        # only production edges do this: a dev dependency from a URL waives nothing extra and blocks nothing extra
        lock = yarn_lock((f'"al@{url}"', "1.0.0"), ("real@1", "1.0.0"), ('"x@npm:@s/x@^2"', "2.0.0"), ("y@latest", "1.0.0"))
        self.assertEqual(self.only({"dependencies": {"x": "npm:@s/x@^2"}, "devDependencies": {"al": url, "real": "1", "y": "latest"}}, lock),
                         {("al", "1.0.0"), ("real", "1.0.0"), ("y", "1.0.0")})

    def test_what_cannot_be_classified_fails_closed(self):
        lock = yarn_lock(("a@1", "1.0.0"))
        good = {"dependencies": {"a": "1"}}
        bad = {
            "no package.json": {"yarn.lock": lock},
            "package.json is a list": {"yarn.lock": lock, "package.json": []},
            "dependencies is a list": {"yarn.lock": lock, "package.json": {"dependencies": ["a"]}},
            "workspaces": {"yarn.lock": lock, "package.json": {**good, "workspaces": ["p/*"]}},
            "unresolved root edge": {"yarn.lock": lock, "package.json": {"dependencies": {"b": "1"}}},
            "unresolved transitive edge": {"yarn.lock": yarn_lock(("a@1", "1.0.0", {"b": "1"})), "package.json": good},
            "resolution key with a range": {"yarn.lock": lock, "package.json": {**good, "resolutions": {"a@^1": "1"}}},
            "berry": {"yarn.lock": '__metadata:\n  version: 8\n"a@npm:1":\n  version: 1.0.0\n', "package.json": good},
            "unknown syntax": {"yarn.lock": lock + "<<<<<<< HEAD\n", "package.json": good},
            "repeated key": {"yarn.lock": yarn_lock(("a@1", "1.0.0"), ("a@1", "2.0.0")), "package.json": good},
            "no v1 header": {"yarn.lock": lock.replace("# yarn lockfile v1", ""), "package.json": good},
            "entry without version": {"yarn.lock": HEAD + "a@1:\n  resolved \"x\"\n", "package.json": good},
        }
        for label, files in bad.items():
            with self.assertRaises(Exception, msg=label):
                classify(files, "yarn.lock")


class Paths(unittest.TestCase):
    def test_other_formats_have_no_dev_notion(self):
        for name in ("go.mod", "packages.lock.json", "X.csproj", "requirements.txt"):
            self.assertIsNone(classify({name: "x"}, name))

    def test_symlinks_and_paths_outside_the_tree_are_refused(self):
        lock = npm_lock({})
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as out:
            tree(out, {"package-lock.json": lock, "package.json": {}})
            r = tree(d, {"real/package-lock.json": lock, "y/yarn.lock": HEAD})
            os.symlink(Path(out) / "package-lock.json", r / "package-lock.json")
            os.symlink(Path(out) / "package.json", r / "y/package.json")
            os.symlink(r / "real", r / "linkdir")
            sibling = f"../{Path(out).name}/package-lock.json"  # exists, outside the tree
            for rel in ("package-lock.json", "y/yarn.lock", "linkdir/package-lock.json", sibling, "missing/package-lock.json"):
                with self.assertRaises(lockscope.Unclassifiable, msg=rel):
                    lockscope.classify(r, rel)
            self.assertIsNotNone(lockscope.classify(r, "real/package-lock.json"))


class ScanBlock(unittest.TestCase):
    def test_valid_blocks(self):
        for h in ({}, {"mode": "R"}, {"mode": "S", "scan": {"not_installed": []}},
                  {"mode": "S", "scan": {"not_installed": [{"path": "d/pnpm-lock.yaml", "reason": "r"}, {"path": "package-lock.json", "replaced_by": "lock/package-lock.json", "reason": "r"}]}}):
            self.assertEqual(hlib.scan_problems(h), [], h)

    def test_invalid_blocks(self):
        e = {"path": "a/pnpm-lock.yaml", "reason": "r"}
        bad = [None, [], {"other": 1}, {"not_installed": {}}, {"not_installed": ["x"]}, {"not_installed": [{"path": "a"}]},
               {"not_installed": [{"reason": "r"}]}, {"not_installed": [{**e, "reason": " "}]}, {"not_installed": [{**e, "extra": 1}]},
               {"not_installed": [e, dict(e)]}, {"not_installed": [{**e, "replaced_by": "lock/other.yaml"}]},
               {"not_installed": [{**e, "replaced_by": "../pnpm-lock.yaml"}]}, {"not_installed": [{**e, "replaced_by": None}]}]
        for p in ("/a", "../a", "a/../b", "./a", "a//b", "a/", ".", "", "a/*", "a/?", "a/[x]", "a/{x}", "a\\b", "a\nb", 3):
            bad.append({"not_installed": [{**e, "path": p}]})
        for scan in bad:
            self.assertTrue(hlib.scan_problems({"mode": "S", "scan": scan}), repr(scan))
        for mode in ("R", "W", None):
            self.assertTrue(hlib.scan_problems({"mode": mode, "scan": {"not_installed": [e]}}), mode)


# ---------------------------------------------------------------- the gate
def pkg(name, version="1.0.0", severity="9.1", fixed="2.0.0", ids=("GHSA-aaaa-bbbb-cccc",)):
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"package": {"name": name, "version": version, "ecosystem": "npm", "purl": f"pkg:npm/{name}@{version}"},
            "groups": [{"ids": list(ids), "aliases": list(ids), "max_severity": severity}],
            "vulnerabilities": [{"id": i, "affected": [{"package": {"name": name}, "ranges": [{"events": events}]}]} for i in ids]}


def report(**files) -> dict:
    return {"results": [{"source": {"path": f"/src/{path}"}, "packages": pkgs} for path, pkgs in files.items()]}


LOCK = npm_lock({"node_modules/prod": {"version": "1.0.0"}, "node_modules/dev": {"version": "1.0.0", "dev": True}})


class Gate(unittest.TestCase):
    def run_gate(self, doc, files=None, *, scope="upstream", decl=None, mode="S", context=None, context_report=None, hardening=None, trivy=None, summary=False):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            tree(str(d / "up"), files or {"package-lock.json": LOCK})
            tree(str(d / "ctx"), context or {})
            (d / "up").mkdir(exist_ok=True)
            (d / "ctx").mkdir(exist_ok=True)
            h = {"mode": mode}
            if decl is not None:
                h["scan"] = {"not_installed": decl}
            (d / "h.yaml").write_text(hardening if hardening is not None else yaml.safe_dump(h))
            (d / "r.json").write_text(json.dumps(doc))
            (d / "c.json").write_text(json.dumps(context_report if context_report is not None else {"results": []}))
            (d / "t.yaml").write_text(yaml.safe_dump({"vulnerabilities": trivy or []}))
            env = {"PATH": "/usr/bin:/bin", "HOME": str(d), "TMPDIR": str(d), "LANG": "C.UTF-8"}
            if summary:
                env["GITHUB_STEP_SUMMARY"] = str(d / "summary.md")
            r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/scan_tools.py"), "osvgate", str(d / "r.json"), "--trivy", str(d / "t.yaml"),
                                "--today", "2026-12-22", "--scope", scope, "--root", str(d / ("up" if scope == "upstream" else "ctx")),
                                "--hardening", str(d / "h.yaml"), "--context", str(d / "ctx"), "--context-report", str(d / "c.json")],
                               capture_output=True, text=True, env=env)
            self.assertEqual(r.stderr, "")
            r.summary = (d / "summary.md").read_text() if (d / "summary.md").exists() else ""
            return r

    def test_dev_only_is_warned_per_lockfile_and_line_and_production_blocks(self):
        clean = {"package": {"name": "prod", "version": "1.0.0"}}  # --all-packages lists these too
        r = self.run_gate(report(**{"package-lock.json": [pkg("prod"), pkg("dev"), clean]}))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("'vulnerable_packages': 2,", r.stdout)
        errors = [l for l in r.stdout.splitlines() if l.startswith("::error::")]
        self.assertEqual(len(errors), 1, r.stdout)
        self.assertIn("prod@1.0.0", errors[0])
        warn = [l for l in r.stdout.splitlines() if l.startswith("::warning::")]
        self.assertEqual(len(warn), 1, r.stdout)
        self.assertIn("/src/package-lock.json: 1 dev-only", warn[0])
        self.assertIn("dev@1.0.0", warn[0])
        self.assertTrue(any(not l.startswith("::") and "dev@1.0.0" in l and "fixed in 2.0.0" in l for l in r.stdout.splitlines()), r.stdout)
        self.assertIn("'dev_only': 1, 'not_installed': 0", r.stdout)
        self.assertEqual(self.run_gate(report(**{"package-lock.json": [pkg("dev")]})).returncode, 0)

    def test_without_a_root_nothing_is_dev_only(self):
        blocking, _, counts = scan_tools.osv_gate(report(**{"package-lock.json": [pkg("dev")]}), [], lambda g: "HIGH")
        self.assertEqual((len(blocking), counts["dev_only"], counts["not_installed"]), (1, 0, 0))

    def test_unrated_in_a_demoted_class_needs_no_lookup_and_ignored_stays_ignored(self):
        def lookup(gid):
            raise AssertionError("no lookup for a demoted finding")

        demoted = []
        doc = report(**{"package-lock.json": [pkg("dev", severity=""), pkg("dev", "3.0.0")]})
        blocking, warnings, counts = scan_tools.osv_gate(doc, [], lookup, classify=lambda s, n, v: "dev_only", demoted=demoted)
        self.assertEqual((blocking, warnings, len(demoted), counts["dev_only"], counts["unrated_fixable"]), ([], [], 2, 1, 1))
        e = {"id": "GHSA-aaaa-bbbb-cccc", "statement": "x", "expired_at": "2027-01-01"}
        demoted = []
        _, _, counts = scan_tools.osv_gate(doc, [e], lookup, classify=lambda s, n, v: "dev_only", demoted=demoted)
        self.assertEqual((demoted, counts["ignored"], counts["dev_only"]), ([], 2, 0))

    def test_unfixed_low_and_unparseable_keep_their_behaviour_in_a_demoted_class(self):
        doc = report(**{"package-lock.json": [pkg("dev", fixed=None), pkg("dev", severity="4.0"), pkg("dev", severity="high")]})
        demoted = []
        blocking, warnings, _ = scan_tools.osv_gate(doc, [], None, classify=lambda s, n, v: "dev_only", demoted=demoted)
        self.assertEqual((len(blocking), len(warnings), demoted), (1, 1, []))
        self.assertIn("unparseable", blocking[0])

    def test_not_installed_wins_over_dev_only_and_applies_to_upstream_only(self):
        files = {"package-lock.json": LOCK}
        ctx = {"lock/package-lock.json": LOCK}
        decl = [{"path": "package-lock.json", "replaced_by": "lock/package-lock.json", "reason": "overlay"}]
        creport = report(**{"lock/package-lock.json": []})
        doc = report(**{"package-lock.json": [pkg("prod"), pkg("dev")]})
        r = self.run_gate(doc, files, decl=decl, context=ctx, context_report=creport)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("'dev_only': 0, 'not_installed': 2", r.stdout)
        self.assertIn("/src/package-lock.json: 2 not-installed", r.stdout)
        # the same relative path in the image repo's own context is never waived
        r = self.run_gate(doc, decl=decl, scope="context", context={"package-lock.json": LOCK, **ctx}, context_report=creport)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("'dev_only': 1, 'not_installed': 0", r.stdout)

    def test_stale_or_unbacked_declarations_fail(self):
        clean = report()
        e = {"path": "docs/package-lock.json", "reason": "r"}
        self.assertEqual(self.run_gate(clean, {"docs/package-lock.json": LOCK}, decl=[e]).returncode, 0)
        r = self.run_gate(clean, decl=[e])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("::error::osvgate: hardening.yaml scan.not_installed: docs/package-lock.json is not a regular file in the upstream source", r.stdout)
        rb = {"path": "package-lock.json", "replaced_by": "lock/package-lock.json", "reason": "r"}
        listed = report(**{"lock/package-lock.json": []})
        for label, context, creport, text in (
            ("missing", {}, listed, "is not a regular file in the context"),
            ("not in the report", {"lock/package-lock.json": LOCK}, report(), "was not scanned in the context"),
            ("unreadable report", {"lock/package-lock.json": LOCK}, {"x": 1}, "was not scanned in the context"),
        ):
            r = self.run_gate(clean, decl=[rb], context=context, context_report=creport)
            self.assertEqual(r.returncode, 1, (label, r.stdout))
            self.assertIn(text, r.stdout, label)

    def test_a_symlinked_replaced_by_fails(self):
        with tempfile.TemporaryDirectory() as d:
            r = tree(d, {"real/package-lock.json": LOCK})
            os.symlink(r / "real/package-lock.json", r / "package-lock.json")
            problems = lockscope.declaration_problems([{"path": "package-lock.json", "replaced_by": "package-lock.json", "reason": "r"}],
                                                      r / "real", r, report(**{"package-lock.json": []}))
            self.assertEqual(len(problems), 1, problems)

    def test_an_invalid_block_or_hardening_yaml_fails_the_gate(self):
        for label, kw in (("mode R", {"mode": "R", "decl": []}), ("bad entry", {"decl": [{"path": "x"}]}), ("not yaml", {"hardening": "a: ["}),
                          ("not a mapping", {"hardening": "- a\n"})):
            for scope in ("upstream", "context"):
                r = self.run_gate(report(), scope=scope, **kw)
                self.assertEqual(r.returncode, 1, (label, scope, r.stdout))
                self.assertIn("::error::osvgate: hardening.yaml", r.stdout, label)
        # an invalid block waives nothing
        r = self.run_gate(report(**{"package-lock.json": [pkg("prod")]}), decl=[{"path": "package-lock.json"}])
        self.assertIn("'not_installed': 0", r.stdout)

    def test_fallback_keeps_everything_production_says_why_first_and_hides_parser_text(self):
        files = {"b/package-lock.json": "{SECRETTEXT", "package-lock.json": LOCK}
        doc = report(**{"package-lock.json": [pkg("dev"), pkg("dev", severity="9.0", fixed=None)], "b/package-lock.json": [pkg("dev")]})
        r = self.run_gate(doc, files, summary=True)
        self.assertEqual(r.returncode, 1, r.stdout)
        warn = [l for l in r.stdout.splitlines() if l.startswith("::warning::")]
        self.assertIn("/src/b/package-lock.json: cannot tell dev-only from production (JSONDecodeError)", warn[0])
        self.assertIn("1 dev-only", warn[1])
        self.assertIn("no fixed version", warn[2])
        self.assertNotIn("SECRETTEXT", r.stdout + r.summary)
        self.assertIn("b/package-lock.json", r.summary)
        self.assertIn("1 dev-only", r.summary)

    def test_a_reported_package_missing_from_the_lockfile_and_a_deep_yaml_fall_back(self):
        r = self.run_gate(report(**{"package-lock.json": [pkg("dev"), pkg("ghost")]}))
        self.assertIn("a reported package is not in the parsed lockfile", r.stdout)
        self.assertIn("'dev_only': 0", r.stdout)
        r = self.run_gate(report(**{"pnpm-lock.yaml": [pkg("dev")]}), {"pnpm-lock.yaml": "a: " + "[" * 100000 + "]" * 100000})
        self.assertIn("cannot tell dev-only from production (YAML nested too deeply)", r.stdout, r.returncode)
        self.assertIn("1 blocking", r.stdout)
        r = self.run_gate(report(**{"package-lock.json": [pkg("dev")]}), {"package-lock.json": "[" * 100000 + "]" * 100000})
        self.assertIn("cannot tell dev-only from production (RecursionError)", r.stdout)
        self.assertIn("1 blocking", r.stdout)

    def test_an_unclassifiable_lockfile_declared_not_installed_only_warns(self):
        r = self.run_gate(report(**{"d/package-lock.json": [pkg("x")]}), {"d/package-lock.json": "{"}, decl=[{"path": "d/package-lock.json", "reason": "r"}])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("cannot tell", r.stdout)

    def test_untrusted_text_cannot_forge_a_command_or_markdown(self):
        evil = "p\r\n::error::forged %0A `x` <b> @someone"
        lock = npm_lock({f"node_modules/{evil}": {"version": "1.0.0", "dev": True}})
        r = self.run_gate(report(**{"package-lock.json": [pkg(evil)]}), {"package-lock.json": lock}, summary=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertFalse([l for l in r.stdout.splitlines() if l.startswith("::error::")], r.stdout)
        self.assertNotIn("\r", r.stdout)
        self.assertIn("p%0D%0A::error::forged %250A", r.stdout)
        for bad in ("<b>", "`x`", "@someone", "\n::error::"):
            self.assertNotIn(bad, r.summary)

    def test_blocking_and_config_lines_are_escaped_too(self):
        evil = "p\r\n::error::forged ##[error]x ###[y] %0A"
        lock = npm_lock({f"node_modules/{evil}": {"version": "1.0.0"}})
        r = self.run_gate(report(**{"package-lock.json": [pkg(evil)]}), {"package-lock.json": lock})
        errors = [l for l in r.stdout.splitlines() if l.startswith("::error::")]
        self.assertEqual((r.returncode, len(errors)), (1, 1), r.stdout)
        self.assertIn("p%0D%0A::error::forged ## [error]x ### [y] %250A", errors[0])
        self.assertNotIn("##[", r.stdout)
        r = self.run_gate(report(), decl=[{"path": "##[error]%0A/package-lock.json", "reason": "r"}])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("{'path': '## [error]%250A/package-lock.json'", r.stdout)  # `[` makes the path invalid
        self.assertNotIn("##[", r.stdout)

    def test_fallback_summary_and_plain_lines_never_carry_a_legacy_command(self):
        lock = npm_lock({"node_modules/##[warning]d": {"version": "1.0.0", "dev": True}})
        r = self.run_gate(report(**{"package-lock.json": [pkg("##[warning]d")], "##[x]/package-lock.json": [pkg("a")]}), {"package-lock.json": lock})
        self.assertNotIn("##[", r.stdout)
        self.assertIn("## [warning]d@1.0.0", r.stdout)
        self.assertIn("## [x]/package-lock.json: cannot tell", r.stdout)


if __name__ == "__main__":
    unittest.main()
