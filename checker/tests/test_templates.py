"""Tests for templates/ and scripts/render.py (PLAN D1) and the ONBOARDING.md ruleset body (PLAN D2).
Offline, no token. Replaces Conformant.test_templates_render_to_the_committed_fixture."""
from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "checker"))
import check  # noqa: E402

spec = importlib.util.spec_from_file_location("render", ROOT / "scripts" / "render.py")
render = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render)

ZEROS = "0" * 40
REASON = "Upstream source is public and buildable; no higher mode exists. Fixture for the central pipeline."


def args(out, sha=ZEROS, licence="MIT", extra=(), tag="v0.0.0"):
    return ["repo", "--out", str(out), "--image", "hardened-fixture", "--upstream", "traefik/whoami", "--sha", sha, "--tag", tag,
            "--repo-slug", "D10Scot/hardened-images", "--licence", licence, "--mode-reason", REASON, *extra]


def run_render(a, root=ROOT):
    return subprocess.run([sys.executable, "-I", str(root / "scripts" / "render.py"), *a], capture_output=True, text=True)


def seeded(d: Path) -> Path:
    d.mkdir()
    shutil.copy(ROOT / "fixture" / "Dockerfile", d)
    shutil.copy(ROOT / "fixture" / "hardening.yaml", d)
    return d


def snapshot(d: Path) -> dict:
    return {p.relative_to(d).as_posix(): p.read_bytes() for p in sorted(d.rglob("*")) if p.is_file()}


def run_checker(repo: Path) -> list[dict]:
    c = check.Checker(repo, "D10Scot/hardened-images", check.dt.date(2026, 11, 29))
    c.run_offline()
    return c.findings


def private_root(d: Path) -> Path:
    r = d / "root"
    for sub in ("scripts", "checker", "templates"):
        shutil.copytree(ROOT / sub, r / sub, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    return r


class RenderFromScratch(unittest.TestCase):
    def test_fixture_inputs_render_to_a_clean_repo(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = seeded(Path(d) / "r")
            r = run_render(args(tmp))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(run_checker(tmp), [])
            cli = subprocess.run([sys.executable, "-I", str(ROOT / "checker/check.py"), "--repo", str(tmp), "--slug", "D10Scot/hardened-images"], capture_output=True, text=True)
            self.assertEqual(cli.returncode, 0, cli.stdout)
            self.assertTrue(cli.stdout.strip().endswith("checker: 0 finding(s), 0 unverifiable"), cli.stdout)
            diff = subprocess.run(["diff", "-r", str(ROOT / "fixture"), str(tmp)], capture_output=True, text=True)
            self.assertEqual(diff.returncode, 0, diff.stdout)

    def test_manifest_produces_every_required_file(self):
        want = set(check.REQUIRED_FILES) - {"Dockerfile"}
        self.assertEqual(want, set(render.MANIFEST), f"missing from MANIFEST: {sorted(want - set(render.MANIFEST))}; extra: {sorted(set(render.MANIFEST) - want)}")

    def test_render_is_deterministic(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = seeded(Path(d) / "a"), seeded(Path(d) / "b")
            self.assertEqual(run_render(args(a)).returncode, 0)
            self.assertEqual(run_render(args(b)).returncode, 0)
            self.assertEqual(snapshot(a), snapshot(b))

    def test_render_verify_matches_fixture(self):
        r = subprocess.run([str(ROOT / "scripts/render-verify.sh"), "hardened-fixture", "D10Scot/hardened-images"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, (ROOT / "fixture/docs/VERIFY.md").read_text())

    def test_verify_commands_brace_variables_before_a_colon(self):
        # zsh reads `$IMAGE:latest` as the `:l` modifier and yields `...<image>atest` (a broken reference).
        unbraced = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*:")
        standard = (ROOT / "STANDARD.md").read_text()
        section = standard[standard.index("### 8.3 "):standard.index("### 8.4 ")]
        commands = section[section.index("```bash"):section.index("\n```\n")]
        for name, text in (("checker/hlib.py verify_block", check.hlib.verify_block("app", "O/app-hardened")),
                           ("STANDARD.md 8.3 commands", commands),
                           ("fixture/docs/VERIFY.md", (ROOT / "fixture/docs/VERIFY.md").read_text())):
            with self.subTest(name):
                self.assertEqual(unbraced.findall(text), [], f"{name}: unbraced `$VAR:` is a zsh modifier; write `${{VAR}}:`")
                self.assertIn('"${IMAGE}:latest"', text)

    def test_verify_command_comments_are_inert_in_a_pasted_shell(self):
        # Interactive zsh has INTERACTIVE_COMMENTS off: a pasted `# ...` line runs as a command, so a quote in it
        # swallows the commands that follow. Comments may therefore hold only characters no shell acts on.
        inert = re.compile(r"# [A-Za-z0-9 .,:_/-]*")
        for name, text in self._verify_blocks():
            with self.subTest(name):
                comments = [line for line in text.splitlines() if line.lstrip().startswith("#")]
                self.assertTrue(comments, name)
                self.assertEqual([c for c in comments if not inert.fullmatch(c)], [],
                                 f"{name}: comment holds a shell-active character; pasted into zsh it can swallow a command")

    def test_every_pasted_verify_command_runs(self):
        # Feeds each block on stdin to a shell with stub tools only on PATH, and checks what actually ran.
        shells = {"bash": ["--norc", "--noprofile"], "zsh": ["-f", "-i"]}
        for shell, flags in shells.items():
            exe = shutil.which(shell)
            for name, text in self._verify_blocks():
                with self.subTest(shell=shell, block=name):
                    if exe is None:
                        self.skipTest(f"{shell} is not installed")
                    self._run_block(exe, flags, text)

    def _verify_blocks(self):
        standard = (ROOT / "STANDARD.md").read_text()
        section = standard[standard.index("### 8.3 "):standard.index("### 8.4 ")]
        fixture = (ROOT / "fixture/docs/VERIFY.md").read_text()
        for name, text in (("checker/hlib.py verify_block", check.hlib.verify_block("app", "O/app-hardened")),
                           ("STANDARD.md 8.3", section.replace("<app>", "app")),
                           ("fixture/docs/VERIFY.md", fixture)):
            yield name, text[text.index("```bash\n") + 8:text.index("\n```\n")] + "\n"

    def _run_block(self, exe, flags, block):
        with tempfile.TemporaryDirectory() as d:
            stubs, log = Path(d) / "bin", Path(d) / "log"
            stubs.mkdir()
            for tool, out in (("docker", "{}"), ("jq", "sha256:feed"), ("cosign", "ok"), ("gh", "ok")):
                (stubs / tool).write_text(f'#!/bin/sh\nprintf "%s\\n" "{tool} $*" >> "$STUBLOG"\necho "{out}"\n')
                (stubs / tool).chmod(0o755)
            env = {"PATH": str(stubs), "HOME": d, "TMPDIR": d, "LANG": "C", "STUBLOG": str(log)}
            found = subprocess.run([exe, *flags], input="command -v docker jq cosign gh\n", env=env, capture_output=True, text=True, timeout=30)
            for tool in ("docker", "jq", "cosign", "gh"):
                self.assertIn(str(stubs / tool), found.stdout, f"the {tool} stub does not resolve first")
            r = subprocess.run([exe, *flags], input=block, env=env, capture_output=True, text=True, timeout=30)
            calls = log.read_text().splitlines() if log.exists() else []
            ran = sorted(c.split()[0] + " " + c.split()[1] for c in calls)
            want = sorted(["cosign verify", "docker buildx", "docker buildx",
                           "gh attestation", "gh attestation", "jq -r", "jq -r"])
            self.assertEqual(ran, want, f"not every command ran:\n{r.stderr}")
            cosign = next(c for c in calls if c.startswith("cosign "))
            self.assertIn("@sha256:feed --certificate-oidc-issuer", cosign)
            self.assertTrue(cosign.endswith("--certificate-github-workflow-ref refs/heads/main"), cosign)
            self.assertTrue(any(":latest --format" in c for c in calls), calls)

    def test_render_verify_default_slug_is_the_image_repo(self):
        r = subprocess.run([str(ROOT / "scripts/render-verify.sh"), "sonarr"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("- Source repository: `D10Scot/sonarr-hardened`", r.stdout)


class Refusals(unittest.TestCase):
    def test_unknown_placeholder_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root = private_root(Path(d))
            with open(root / "templates/README.md", "a") as f:
                f.write("\n{{nope}}\n")
            tmp = seeded(Path(d) / "out")
            before = snapshot(tmp)
            r = run_render(args(tmp), root)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("templates/README.md:", r.stderr)
            self.assertIn("unknown placeholder {{nope}}", r.stderr)
            self.assertEqual(snapshot(tmp), before)

    def test_template_outside_manifest_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root = private_root(Path(d))
            (root / "templates/extra.md").write_text("x\n")
            tmp = seeded(Path(d) / "out")
            r = run_render(args(tmp), root)
            self.assertEqual(r.returncode, 2)
            self.assertIn("not in the render manifest", r.stderr)
            self.assertEqual(sorted(snapshot(tmp)), ["Dockerfile", "hardening.yaml"])

    def test_caller_template_with_a_non_c05_placeholder_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root = private_root(Path(d))
            with open(root / "templates/.github/workflows/lint.yml", "a") as f:
                f.write("# {{upstream}}\n")
            tmp = seeded(Path(d) / "out")
            r = run_render(args(tmp), root)
            self.assertEqual(r.returncode, 2)
            self.assertIn("caller templates may use only", r.stderr)

    def test_caller_templates_use_only_c05_placeholders(self):
        for rel in render.CALLER_TEMPLATES:
            found = set(render.PLACEHOLDER.findall((ROOT / "templates" / rel).read_text()))
            self.assertLessEqual(found, render.CALLER_PLACEHOLDERS, rel)

    def test_sha_must_match_checkout(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = seeded(Path(d) / "r")
            r = run_render(args(tmp, sha="1" * 40))
            self.assertEqual(r.returncode, 2)
            self.assertIn("render from a clean checkout", r.stderr)
            self.assertEqual(sorted(snapshot(tmp)), ["Dockerfile", "hardening.yaml"])

    def test_bad_inputs_refused_before_writing(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = seeded(Path(d) / "r")
            for flag, bad in (("--image", "Bad_Name"), ("--tag", "0.1.0"), ("--sha", "abc"), ("--upstream", "nolash"), ("--licence", "M IT")):
                a = args(tmp)
                a[a.index(flag) + 1] = bad
                r = run_render(a)
                self.assertEqual(r.returncode, 2, flag)
                self.assertIn(f"render: {flag}:", r.stderr)
            r = run_render(args(tmp)[:-1] + ["two\nlines"])
            self.assertEqual(r.returncode, 2)
            self.assertEqual(sorted(snapshot(tmp)), ["Dockerfile", "hardening.yaml"])

    def test_any_line_break_or_control_char_in_a_value_refused(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = seeded(Path(d) / "r")
            for bad in ("a\rb", "a\x0bb", "a\x0cb", "a\x85b", "a\u2028b", "a\u2029b", "   "):
                r = run_render(args(tmp)[:-1] + [bad])
                self.assertEqual(r.returncode, 2, repr(bad))
                self.assertIn("non-empty single line", r.stderr)
            self.assertEqual(sorted(snapshot(tmp)), ["Dockerfile", "hardening.yaml"])

    def test_repo_slug_validated_in_every_subcommand(self):
        for sub in ("verify", "verify-block"):
            r = run_render([sub, "--image", "app", "--repo-slug", "not a slug\n--x"])
            self.assertEqual(r.returncode, 2, sub)
            self.assertIn("render: --repo-slug:", r.stderr)
            self.assertEqual(r.stdout, "")
        r = run_render(["verify-block", "--image", "app", "--repo-slug", "O/n"])
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_mode_w_needs_upstream_assurance(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = seeded(Path(d) / "r")
            h = tmp / "hardening.yaml"
            h.write_text(h.read_text().replace("mode: S", "mode: W"))
            r = run_render(args(tmp))
            self.assertEqual(r.returncode, 2)
            self.assertIn("Mode R/W needs --upstream-assurance", r.stderr)
            self.assertEqual(sorted(snapshot(tmp)), ["Dockerfile", "hardening.yaml"])
            r = run_render(args(tmp, extra=["--upstream-assurance", "Wraps dhi.io/x; verified by verify-bases."]))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("**Upstream assurance:** Wraps dhi.io/x; verified by verify-bases.", (tmp / "docs/SLSA.md").read_text())
            self.assertIn("Verified wrap of the Docker Hardened Image of", (tmp / "README.md").read_text())

    def test_non_mit_without_licence_file_refused(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = seeded(Path(d) / "r")
            r = run_render(args(tmp, licence="GPL-3.0-only"))
            self.assertEqual(r.returncode, 2)
            self.assertIn("templates/LICENSE is MIT", r.stderr)
            self.assertFalse((tmp / "README.md").exists())

    def test_hardening_must_exist_and_pass_c07(self):
        with tempfile.TemporaryDirectory() as d:
            empty = Path(d) / "e"
            empty.mkdir()
            r = run_render(args(empty))
            self.assertEqual((r.returncode, "run render.py init first" in r.stderr), (2, True), r.stderr)
            tmp = seeded(Path(d) / "r")
            h = tmp / "hardening.yaml"
            h.write_text(h.read_text().replace('user: "65532:65532"', 'user: "0:0"'))
            r = run_render(args(tmp))
            self.assertEqual(r.returncode, 2)
            self.assertIn("C07", r.stderr)
            self.assertIn("is root", r.stderr)


def git_root(d: Path) -> tuple[Path, str, str]:
    """A private git checkout of scripts/ checker/ templates/ with v0.0.1 on commit 1 and v0.0.2 (annotated) on HEAD."""
    root = private_root(d)
    env = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"]

    def g(*a):
        return subprocess.run(["git", "-C", str(root), *env, *a], capture_output=True, text=True, check=True).stdout.strip()
    (root / ".gitignore").write_text("__pycache__/\n")
    g("init", "-q", "-b", "main")
    g("add", "-A")
    g("commit", "-q", "-m", "one")
    first = g("rev-parse", "HEAD")
    g("tag", "-a", "v0.0.1", "-m", "one")
    (root / "README.md").write_text("two\n")
    g("add", "-A")
    g("commit", "-q", "-m", "two")
    g("tag", "-a", "v0.0.2", "-m", "two")
    return root, first, g("rev-parse", "HEAD")


class PinnedCheckout(unittest.TestCase):
    def test_render_at_head_and_tag_succeeds(self):
        with tempfile.TemporaryDirectory() as d:
            root, _, head = git_root(Path(d))
            tmp = seeded(Path(d) / "out")
            r = run_render(args(tmp, sha=head, tag="v0.0.2"), root)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_tag_leg_wrong_tag_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root, _, head = git_root(Path(d))
            tmp = seeded(Path(d) / "out")
            r = run_render(args(tmp, sha=head, tag="v0.0.1"), root)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("render from a clean checkout", r.stderr)
            r = run_render(args(tmp, sha=head, tag="v9.9.9"), root)
            self.assertEqual(r.returncode, 2)
            self.assertEqual(sorted(snapshot(tmp)), ["Dockerfile", "hardening.yaml"])

    def test_head_leg_sha_that_is_not_head_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root, first, _ = git_root(Path(d))
            tmp = seeded(Path(d) / "out")
            r = run_render(args(tmp, sha=first, tag="v0.0.1"), root)
            self.assertEqual(r.returncode, 2)
            self.assertIn("render from a clean checkout", r.stderr)

    def test_clean_tree_leg_dirty_templates_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root, _, head = git_root(Path(d))
            with open(root / "templates/SECURITY.md", "a") as f:
                f.write("edited\n")
            tmp = seeded(Path(d) / "out")
            r = run_render(args(tmp, sha=head, tag="v0.0.2"), root)
            self.assertEqual(r.returncode, 2)
            self.assertIn("render from a clean checkout", r.stderr)
            self.assertEqual(sorted(snapshot(tmp)), ["Dockerfile", "hardening.yaml"])


class Symlinks(unittest.TestCase):
    def test_symlinked_target_refused_and_nothing_written(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = seeded(Path(d) / "out")
            victim = Path(d) / "victim.txt"
            victim.write_text("keep\n")
            (tmp / "renovate.json").symlink_to(victim)
            r = run_render(args(tmp))
            self.assertEqual(r.returncode, 2)
            self.assertIn("is a symlink", r.stderr)
            self.assertEqual(victim.read_text(), "keep\n")
            self.assertFalse((tmp / "SECURITY.md").exists())

    def test_symlinked_parent_dir_refused(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = seeded(Path(d) / "out")
            elsewhere = Path(d) / "elsewhere"
            elsewhere.mkdir()
            (tmp / "docs").symlink_to(elsewhere)
            r = run_render(args(tmp))
            self.assertEqual(r.returncode, 2)
            self.assertIn("is a symlink", r.stderr)
            self.assertEqual(list(elsewhere.iterdir()), [])

    def test_init_refuses_a_symlinked_hardening_yaml(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "out"
            out.mkdir()
            target = Path(d) / "t.yaml"
            (out / "hardening.yaml").symlink_to(target)
            r = run_render(["init", "--out", str(out)])
            self.assertEqual(r.returncode, 2)
            self.assertFalse(target.exists())


class Seeds(unittest.TestCase):
    def test_seeds_not_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = seeded(Path(d) / "r")
            (tmp / ".github/workflows").mkdir(parents=True)
            (tmp / ".github/workflows/build.yml").write_text("stale\n")
            (tmp / "LICENSE").write_text("GNU GENERAL PUBLIC LICENSE Version 3\n")
            (tmp / ".trivyignore.yaml").write_text("vulnerabilities:\n  - {id: CVE-2026-1, statement: x, expired_at: 2027-01-01}\n")
            (tmp / ".grype.yaml").write_text("ignore:\n  - {vulnerability: CVE-2026-1, reason: x}\n")
            seeds = {k: (tmp / k).read_text() for k in ("LICENSE", ".trivyignore.yaml", ".grype.yaml")}
            r = run_render(args(tmp, licence="GPL-3.0-only"))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual({k: (tmp / k).read_text() for k in seeds}, seeds)
            self.assertNotEqual((tmp / ".github/workflows/build.yml").read_text(), "stale\n")
            self.assertIn("is GPL-3.0-only licensed", (tmp / "README.md").read_text())
            r = run_render(args(tmp, licence="GPL-3.0-only", extra=["--force-seeds"]))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(all((tmp / k).read_text() != v for k, v in seeds.items()))

    def test_rerender_keeps_an_edited_readme_and_rewrites_canonical_files(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = seeded(Path(d) / "r")
            self.assertEqual(run_render(args(tmp)).returncode, 0)
            (tmp / "README.md").write_text("mine\n")
            (tmp / "docs/VERIFY.md").write_text("mine\n")
            self.assertEqual(run_render(args(tmp)).returncode, 0)
            self.assertEqual((tmp / "README.md").read_text(), "mine\n")
            self.assertNotEqual((tmp / "docs/VERIFY.md").read_text(), "mine\n")


class Init(unittest.TestCase):
    def test_init_skeleton_is_refused_until_filled(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "r"
            tmp.mkdir()
            self.assertEqual(run_render(["init", "--out", str(tmp)]).returncode, 0)
            again = run_render(["init", "--out", str(tmp)])
            self.assertEqual(again.returncode, 2)
            self.assertIn("hardening.yaml exists; init writes it only once", again.stderr)
            shutil.copy(ROOT / "fixture/Dockerfile", tmp)
            r = run_render(args(tmp))
            self.assertEqual(r.returncode, 2)
            self.assertRegex(r.stderr, r"hardening\.yaml:\d+: unfilled <FILL: ")
            self.assertFalse((tmp / "README.md").exists())
            self.assertTrue(any("ports must be a list of integers" in f["message"] for f in run_checker(tmp) if f["id"] == "C07"))

    def test_skeleton_has_the_standard_9_2_key_order_and_defaults(self):
        h = yaml.safe_load((ROOT / "templates/hardening.yaml").read_text().replace("<FILL: app port >= 1024>", "8080"))
        self.assertEqual(list(h), ["mode", "user", "read_only", "writable", "cap_add", "ports", "smoke", "egress", "build_bases", "exceptions"])
        self.assertEqual((h["mode"], h["user"], h["read_only"], h["cap_add"], h["build_bases"], h["exceptions"]), ("S", "65532:65532", True, [], [], []))
        self.assertEqual(h["writable"], [{"path": "/tmp", "type": "tmpfs", "options": "size=64m,mode=1777"}])

    def test_filled_skeleton_renders(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "r"
            tmp.mkdir()
            run_render(["init", "--out", str(tmp)])
            t = (tmp / "hardening.yaml").read_text()
            t = t.replace("<FILL: app port >= 1024>", "9000").replace("<FILL: readiness URL, or replace with tcp|log>", "http://127.0.0.1:9000/")
            t = t.replace("<FILL: dependency host>", "github.com").replace("<FILL: why>", "clone")
            (tmp / "hardening.yaml").write_text(t)
            r = run_render(args(tmp))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn('      - "/tmp:size=64m,mode=1777"', (tmp / "README.md").read_text())


class Examples(unittest.TestCase):
    H = {"user": "1000:1000", "read_only": False, "ports": [8080, 9090], "cap_add": [{"cap": "NET_BIND_SERVICE", "reason": "x"}],
         "writable": [{"path": "/tmp", "type": "tmpfs", "options": "size=8m"}, {"path": "/config", "type": "volume", "reason": "x"}, {"path": "/data/db", "type": "volume", "reason": "x"}]}

    def test_run_example_honours_read_only_false_and_names_volumes_apart(self):
        s = render.run_example(self.H, "app")
        self.assertNotIn("--read-only", s)
        self.assertIn("-v app-config:/config", s)
        self.assertIn("-v app-data-db:/data/db", s)
        self.assertIn("--cap-add NET_BIND_SERVICE", s)
        self.assertIn("--read-only", render.run_example({**self.H, "read_only": True}, "app"))

    def test_compose_example_is_valid_yaml_with_every_hardening_field(self):
        c = yaml.safe_load(render.compose_example({**self.H, "read_only": True}, "app"))
        svc = c["services"]["app"]
        self.assertEqual(svc["image"], "ghcr.io/d10scot/app:latest")
        self.assertEqual((svc["read_only"], svc["user"], svc["cap_drop"], svc["cap_add"]), (True, "1000:1000", ["ALL"], ["NET_BIND_SERVICE"]))
        self.assertEqual(svc["security_opt"], ["no-new-privileges:true"])
        self.assertEqual(svc["tmpfs"], ["/tmp:size=8m"])
        self.assertEqual(svc["volumes"], ["app-config:/config", "app-data-db:/data/db"])
        self.assertEqual(svc["ports"], ["127.0.0.1:8080:8080", "127.0.0.1:9090:9090"])
        self.assertEqual(sorted(c["volumes"]), ["app-config", "app-data-db"])

    def test_compose_example_scalars_are_json_quoted(self):
        h = {"user": "1:1", "read_only": True, "ports": [8080], "cap_add": [{"cap": "A: b", "reason": "x"}],
             "writable": [{"path": "/a b", "type": "tmpfs", "options": 'size=1m,x="y"'}, {"path": "/v # c", "type": "volume", "reason": "x"}]}
        svc = yaml.safe_load(render.compose_example(h, "app"))
        self.assertEqual(svc["services"]["app"]["cap_add"], ["A: b"])
        self.assertEqual(svc["services"]["app"]["tmpfs"], ['/a b:size=1m,x="y"'])
        self.assertEqual(svc["services"]["app"]["volumes"], ["app-v # c:/v # c"])

    def test_compose_example_omits_what_is_absent(self):
        svc = yaml.safe_load(render.compose_example({"user": "1:1", "read_only": False, "ports": [8080]}, "app"))
        self.assertEqual(sorted(svc["services"]["app"]), ["cap_drop", "image", "ports", "security_opt", "user"])
        self.assertNotIn("volumes", svc)


def dummies(text: str) -> str:
    return render.PLACEHOLDER.sub(lambda m: {"image": "app", "sha": "a" * 40, "tag": "v1.2.3"}.get(m.group(1), "x"), text)


def load_caller(rel: str) -> dict:
    d = yaml.safe_load(dummies((ROOT / "templates" / rel).read_text()))
    d["on"] = d.pop(True)  # YAML 1.1 reads the key `on` as boolean True
    return d


class TemplateCallersMatchStandard(unittest.TestCase):
    """C05 compares a caller with its own template, so a wrong template would pass C05; this pins the template to STANDARD 12.2."""

    def test_build_yml(self):
        b = load_caller(".github/workflows/build.yml")
        self.assertEqual(b["permissions"], {})
        on = b["on"]
        self.assertEqual(on["pull_request"], None)
        self.assertEqual(on["push"], {"branches": ["main"]})
        self.assertEqual(on["schedule"], [{"cron": "0 3 * * 1"}])
        self.assertIn("workflow_dispatch", on)
        pr, main = b["jobs"]["pr"], b["jobs"]["main"]
        self.assertEqual(pr["if"], "github.event_name == 'pull_request'")
        self.assertEqual(pr["permissions"], {"contents": "read", "security-events": "write"})
        self.assertEqual(pr["uses"].split("  #")[0], "D10Scot/hardened-images/.github/workflows/build-image.yml@" + "a" * 40)
        self.assertEqual(main["if"], "github.event_name != 'pull_request' && github.ref == 'refs/heads/main'")
        self.assertEqual(main["permissions"], {"contents": "read", "security-events": "write", "packages": "write", "id-token": "write", "attestations": "write", "artifact-metadata": "write"})
        self.assertEqual(main["uses"], "D10Scot/hardened-images/.github/workflows/publish-image.yml@" + "a" * 40)
        for j in (pr, main):
            self.assertEqual(set(j["secrets"]), {"DHI_USERNAME", "DHI_TOKEN"})
            self.assertEqual(j["with"], {"image": "app"})

    def test_lint_yml(self):
        d = load_caller(".github/workflows/lint.yml")
        self.assertEqual(d["permissions"], {})
        self.assertEqual((d["on"]["pull_request"], d["on"]["push"]), (None, {"branches": ["main"]}))
        j = d["jobs"]["lint"]
        self.assertEqual(j["permissions"], {"contents": "read"})
        self.assertEqual(j["uses"].split("  #")[0], "D10Scot/hardened-images/.github/workflows/lint-image.yml@" + "a" * 40)
        self.assertNotIn("with", j)
        self.assertNotIn("secrets", j)

    def test_rescan_yml(self):
        d = load_caller(".github/workflows/rescan.yml")
        self.assertEqual(d["permissions"], {})
        self.assertEqual(d["on"]["schedule"], [{"cron": "0 5 * * 1"}])
        self.assertIn("workflow_dispatch", d["on"])
        j = d["jobs"]["rescan"]
        self.assertEqual(j["permissions"], {"contents": "read", "packages": "read", "issues": "write"})
        self.assertEqual(j["uses"], "D10Scot/hardened-images/.github/workflows/rescan-image.yml@" + "a" * 40)
        self.assertEqual(j["with"], {"image": "app"})
        self.assertNotIn("secrets", j)


class OnboardingRuleset(unittest.TestCase):
    """The ruleset body in ONBOARDING.md must satisfy check.py c12, or an onboarded repo is born drifting."""

    @staticmethod
    def body() -> dict:
        t = (ROOT / "ONBOARDING.md").read_text()
        m = re.search(r"### Ruleset\n\n```bash\n.*?<<'JSON'\n(.*?)\nJSON\n```", t, re.S)
        assert m, "no <<'JSON' heredoc under '### Ruleset' in ONBOARDING.md"
        return json.loads(m.group(1))

    def c12(self, ruleset: dict) -> list[str]:
        repo = {"allow_auto_merge": True, "allow_merge_commit": False, "allow_rebase_merge": False}

        def fake(path, token):
            if path.endswith("/actions/permissions/workflow"):
                return {"default_workflow_permissions": "read"}
            if path.endswith("/rulesets"):
                return [{"id": 1, "target": "branch"}]
            if "/rulesets/" in path:
                return ruleset
            return repo
        orig, c = check.api, check.Checker(ROOT, "D10Scot/x-hardened", check.dt.date(2026, 12, 7))
        check.api = fake
        try:
            c.c12("t")
        finally:
            check.api = orig
        return [f["message"] for f in c.findings]

    def test_body_is_clean(self):
        self.assertEqual(self.c12(self.body()), [])

    def test_body_without_linear_history_is_caught(self):
        b = self.body()
        b["rules"] = [r for r in b["rules"] if r["type"] != "required_linear_history"]
        self.assertEqual(self.c12(b), ["ruleset lacks the required_linear_history rule"])


if __name__ == "__main__":
    unittest.main()
