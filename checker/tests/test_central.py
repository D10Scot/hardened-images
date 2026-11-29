"""Break-check tests for the central repo's own pipeline files (as opposed to caller-repo checks):
the central-checkout identity guard, mutable-tool actions, Renovate coverage and bump simulation,
generated-workflow sync, resolve.py's parsing of mounts and ADD, and smoke's inspect assertions.
Each test has a named wrong edit that must redden it; see the mutation tests below."""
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
WF = ROOT / ".github/workflows"
CENTRAL_REPO = "D10Scot/hardened-images"
GUARD_NAME = "Assert the central checkout identity (T7)"


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------- central checkout guard (B4)
def central_checkout_problems(wf_dir: Path, files=("build-image.yml", "lint-image.yml", "publish-image.yml")) -> tuple[int, list[str]]:
    probs, seen = [], 0
    for fn in files:
        doc = yaml.safe_load((wf_dir / fn).read_text())
        for jn, job in (doc.get("jobs") or {}).items():
            steps = job.get("steps") or []
            for i, st in enumerate(steps):
                if not str(st.get("uses", "")).startswith("actions/checkout@"):
                    continue
                w = st.get("with") or {}
                if w.get("path") not in ("central", ".central"):
                    continue
                seen += 1
                where = f"{fn}:{jn}:step{i}"
                if w.get("repository") != CENTRAL_REPO:
                    probs.append(f"{where}: repository is {w.get('repository')!r}, must be the literal {CENTRAL_REPO}")
                if w.get("ref") != "${{ job.workflow_sha }}":
                    probs.append(f"{where}: ref is {w.get('ref')!r}")
                prev = steps[i - 1] if i else {}
                run = str(prev.get("run", ""))
                env = prev.get("env") or {}
                if prev.get("name") != GUARD_NAME or CENTRAL_REPO not in run or "[0-9a-f]{40}" not in run or "job.workflow_repository" not in str(env.get("WF_REPO")) or "job.workflow_sha" not in str(env.get("WF_SHA")):
                    probs.append(f"{where}: the step before the central checkout is not the identity guard")
                if prev.get("if") != st.get("if"):
                    probs.append(f"{where}: guard `if` differs from the checkout's")
    return seen, probs


class CentralCheckoutGuard(unittest.TestCase):
    def test_every_central_checkout_is_guarded_and_hardcoded(self):
        seen, probs = central_checkout_problems(WF)
        self.assertEqual(probs, [])
        self.assertGreaterEqual(seen, 13, "scan found too few central checkouts; the scan itself may have gone hollow")

    def _mutate(self, fn, old, new):
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(WF, Path(d) / "w")
            p = Path(d) / "w" / fn
            t = p.read_text()
            self.assertIn(old, t)
            p.write_text(t.replace(old, new, 1))
            return central_checkout_problems(Path(d) / "w")[1]

    def test_mutation_repository_from_context_is_flagged(self):
        probs = self._mutate("build-image.yml", f"          repository: {CENTRAL_REPO}\n", "          repository: ${{ job.workflow_repository }}\n")
        self.assertTrue(any("must be the literal" in p for p in probs), probs)

    def test_mutation_guard_removed_is_flagged(self):
        probs = self._mutate("lint-image.yml", f"      - name: {GUARD_NAME}\n", "      - name: Something else\n")
        self.assertTrue(any("not the identity guard" in p for p in probs), probs)

    def test_mutation_publish_attest_guard_weakened_is_flagged(self):
        probs = self._mutate("publish-image.yml", '[[ "$WF_SHA" =~ ^[0-9a-f]{40}$ ]]', 'true')
        self.assertTrue(any("not the identity guard" in p for p in probs), probs)


# ---------------------------------------------------------------- mutable tools (B3)
IMG_RE = re.compile(r"^\s*([A-Z_]+_IMAGE):\s*(\S+)\s*$", re.M)
MUTABLE_ACTIONS = ("rhysd/actionlint", "zizmorcore/zizmor-action")


def mutable_tool_problems(files: list[Path]) -> list[str]:
    out = []
    for p in files:
        t = p.read_text()
        for m in re.finditer(r"^\s*(?:-\s*)?uses:\s*(\S+)", t, re.M):
            if m.group(1).startswith(MUTABLE_ACTIONS):
                out.append(f"{p.name}: {m.group(1)} fetches or builds its tool from a mutable tag at run time; run it as a digest-pinned container")
        for m in IMG_RE.finditer(t):
            if not re.fullmatch(r"[^\s@]+:[^\s@]+@sha256:[0-9a-f]{64}", m.group(2)):
                out.append(f"{p.name}: {m.group(1)} is not <image>:<tag>@sha256:<digest>: {m.group(2)}")
    return out


class MutableTools(unittest.TestCase):
    def files(self):
        return sorted(WF.glob("*.yml")) + sorted((ROOT / "workflows-src").glob("*.yml"))

    def test_no_mutable_tool_and_every_image_pin_has_a_digest(self):
        self.assertEqual(mutable_tool_problems(self.files()), [])

    def test_lint_tools_are_pinned_containers(self):
        for fn in ("ci.yml", "lint-image.yml"):
            t = (WF / fn).read_text()
            self.assertIn("ZIZMOR_IMAGE:", t, fn)
            self.assertIn("ACTIONLINT_IMAGE:", t, fn)

    def test_mutation_actionlint_action_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.yml"
            p.write_text("jobs:\n  a:\n    steps:\n      - uses: rhysd/actionlint@914e7df21a07ef503a81201c76d2b11c789d3fca  # v1.7.12\n")
            self.assertTrue(any("mutable tag" in x for x in mutable_tool_problems([p])))

    def test_mutation_tool_image_without_digest_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.yml"
            p.write_text("env:\n  ZIZMOR_IMAGE: ghcr.io/zizmorcore/zizmor:latest\n")
            self.assertTrue(any("not <image>:<tag>@sha256" in x for x in mutable_tool_problems([p])))


# ---------------------------------------------------------------- Renovate coverage and bump simulation (B5)
GH_DEFAULT = r"(^|/)(workflow-templates|\.(?:github|gitea|forgejo)/(?:workflows|actions))/.+\.ya?ml$"


def _rx(p: str) -> re.Pattern:
    assert p.startswith("/") and p.endswith("/"), p
    return re.compile(p[1:-1])


def _py(rx: str) -> str:
    return re.sub(r"\(\?<([A-Za-z]\w*)>", r"(?P<\1>", rx)


def _all_files(root: Path) -> list[str]:
    out = []
    for p in root.rglob("*"):
        if p.is_file() and ".git/" not in p.as_posix() + "/" and "__pycache__" not in p.parts:
            out.append(p.relative_to(root).as_posix())
    return sorted(out)


def renovate_sets(root: Path, cfg: dict):
    """(tool-image managed files, action managed files, custom managers) the way Renovate would select them."""
    ignore = [g[:-3] for g in cfg.get("ignorePaths", []) if g.endswith("/**")]
    files = [f for f in _all_files(root) if not any(f.startswith(i + "/") for i in ignore)]
    gh_pats = (cfg.get("github-actions") or {}).get("managerFilePatterns") or ["/" + GH_DEFAULT + "/"]
    gh = [f for f in files if any(_rx(p).search(f) for p in gh_pats)]
    cms = []
    for cm in cfg.get("customManagers", []):
        pats = [_rx(p) for p in cm["managerFilePatterns"]]
        cms.append(([f for f in files if any(p.search(f) for p in pats)], [re.compile(_py(s), re.M) for s in cm["matchStrings"]]))
    return gh, cms


def bump_everything(root: Path, cfg: dict) -> list[tuple[str, str, int]]:
    """Return (what, new, rc) for each simulated bump: applied only to the files Renovate manages."""
    gh, cms = renovate_sets(root, cfg)
    results = []
    actions = {}
    for f in gh:
        for m in re.finditer(r"uses:\s*([\w./-]+)@([0-9a-f]{40})", (root / f).read_text()):
            actions[(m.group(1), m.group(2))] = 1
    pins: dict[tuple[str, str], set[str]] = {}
    for files, regs in cms:
        for f in files:
            t = (root / f).read_text()
            for rg in regs:
                for m in rg.finditer(t):
                    gd = m.groupdict()
                    pins.setdefault((gd.get("depName") or "dep", gd.get("currentDigest") or gd["currentValue"]), set()).add(f)
    work = [("action " + a, old, "f" * 40, set(gh)) for (a, old) in actions]
    work += [("pin " + d, old, ("sha256:" + "e" * 64) if old.startswith("sha256:") else "v9.9.9", fs) for (d, old), fs in pins.items()]
    for what, old, new, managed in work:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for sub in (".github", "workflows-src", "scripts"):
                shutil.copytree(root / sub, tmp / sub, ignore=shutil.ignore_patterns("__pycache__"))
            # Renovate edits only the files its manager matched for that dependency.
            for f in managed:
                p = tmp / f
                if p.exists():
                    p.write_text(p.read_text().replace(old, new))
            r = subprocess.run([sys.executable, "-I", str(tmp / "scripts/gen-workflows.py"), "--check"], capture_output=True, text=True)
            results.append((what, new, r.returncode))
    return results


class RenovateCoverage(unittest.TestCase):
    cfg = json.loads((ROOT / "renovate.json").read_text())

    def test_every_pin_lives_in_a_file_its_manager_covers(self):
        gh, cms = renovate_sets(ROOT, self.cfg)
        covered = {f for fs, _ in cms for f in fs}
        for f in _all_files(ROOT):
            if f.startswith(("fixture/", "templates/")) or not f.endswith((".yml", ".yaml")):
                continue
            t = (ROOT / f).read_text()
            if f.startswith((".github/workflows/", "workflows-src/")):
                if IMG_RE.search(t):
                    self.assertIn(f, covered, f"{f} carries *_IMAGE pins that no Renovate custom manager covers")
                if re.search(r"cosign-release:\s*v", t):
                    self.assertIn(f, covered, f"{f} carries cosign-release that no Renovate manager covers")
                if re.search(r"uses:\s*[\w./-]+@[0-9a-f]{40}", t):
                    self.assertIn(f, gh, f"{f} has pinned actions the github-actions manager would not see")

    def test_a_bump_applied_to_managed_files_keeps_generated_workflow_in_sync(self):
        res = bump_everything(ROOT, self.cfg)
        self.assertGreater(len(res), 15, "simulation found too few pins to bump")
        bad = [(w, rc) for w, _, rc in res if rc != 0]
        self.assertEqual(bad, [], "gen-workflows.py --check goes red after these simulated Renovate bumps (patch PRs would fail ci / result)")

    def test_mutation_publish_image_untracked_is_red(self):
        cfg = json.loads(json.dumps(self.cfg))
        cfg["customManagers"][0]["managerFilePatterns"] = ["/^\\.github/workflows/(build|lint|rescan)-image\\.yml$/"]
        res = bump_everything(ROOT, cfg)
        self.assertTrue(any(rc != 0 for _, _, rc in res), "with publish-image.yml untracked the simulation must go red")

    def test_mutation_workflows_src_untracked_is_red(self):
        cfg = json.loads(json.dumps(self.cfg))
        cfg["github-actions"]["managerFilePatterns"] = ["/" + GH_DEFAULT + "/"]
        res = bump_everything(ROOT, cfg)
        self.assertTrue(any(rc != 0 and w.startswith("action ") for w, _, rc in res), "with workflows-src untracked an action bump must go red")


class GeneratedWorkflow(unittest.TestCase):
    def test_check_passes_on_committed_and_fails_on_drift(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/gen-workflows.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for sub in (".github", "workflows-src", "scripts"):
                shutil.copytree(ROOT / sub, tmp / sub, ignore=shutil.ignore_patterns("__pycache__"))
            p = tmp / ".github/workflows/publish-image.yml"
            p.write_text(p.read_text().replace("cosign-release: v", "cosign-release: x", 1))
            r = subprocess.run([sys.executable, "-I", str(tmp / "scripts/gen-workflows.py"), "--check"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("not the generated output", r.stdout)


# ---------------------------------------------------------------- resolve.py (B1)
def run_resolve(dockerfile_text: str, hardening: str | None = None) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as d:
        ctx = Path(d) / "c"
        shutil.copytree(ROOT / "fixture", ctx)
        (ctx / "Dockerfile").write_text(dockerfile_text)
        return subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts/resolve.py"), "--image", "x", "--context", "c", "--dockerfile", "c/Dockerfile", "--platforms", "linux/amd64", "--sha", "0" * 40],
            capture_output=True, text=True, cwd=d,
        )


FIX = (ROOT / "fixture/Dockerfile").read_text()
ALPINE = "alpine:3.22@sha256:" + "a" * 64


class Resolve(unittest.TestCase):
    def test_fixture_resolves(self):
        r = run_resolve(FIX)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_mount_source_is_listed_as_a_base_for_verification(self):
        r = run_resolve(FIX.replace("WORKDIR /src\n", f"WORKDIR /src\nRUN --mount=type=bind,from={ALPINE},target=/a cp /a/bin/busybox /tmp/bb\n"))
        self.assertEqual(r.returncode, 0, r.stderr)
        non_dhi = json.loads(re.search(r"^non_dhi_bases=(.*)$", r.stdout, re.M).group(1))
        self.assertEqual([b["ref"] for b in non_dhi], [ALPINE])
        self.assertEqual(non_dhi[0]["role"], "mount")

    def test_mutation_mount_source_tag_only_dies(self):
        r = run_resolve(FIX.replace("WORKDIR /src\n", "WORKDIR /src\nRUN --mount=type=bind,from=alpine:latest,target=/a cp /a/bin/busybox /tmp/bb\n"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("base is not tag@sha256 pinned: 'alpine:latest'", r.stderr)

    def test_mutation_add_url_without_checksum_dies(self):
        r = run_resolve(FIX.replace("WORKDIR /src\n", "WORKDIR /src\nADD https://example.com/tool.tar.gz /tmp/\n"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("remote ADD has no `--checksum=sha256:<64hex>`", r.stderr)

    def test_add_url_with_checksum_is_accepted(self):
        r = run_resolve(FIX.replace("WORKDIR /src\n", f"WORKDIR /src\nADD --checksum=sha256:{'b' * 64} https://example.com/tool.tar.gz /tmp/\n"))
        self.assertEqual(r.returncode, 0, r.stderr)


class HlibParsing(unittest.TestCase):
    def test_mount_flags_are_read_only_before_the_command(self):
        sys.path.insert(0, str(ROOT / "checker"))
        import hlib

        df = hlib.parse_dockerfile(f"FROM a@sha256:{'0' * 64} AS s\nRUN echo --mount=from=evil:1 x\nRUN --mount=type=cache,target=/c --mount=from=s,target=/d true\nRUN --mount=type=bind,from=0,target=/e true\n")
        self.assertEqual(hlib.mount_from_images(df), [])


# ---------------------------------------------------------------- smoke assertions (B2)
class SmokeAssert(unittest.TestCase):
    H = {"user": "65532:65532", "read_only": True, "cap_add": []}

    def info(self, user="65532:65532", ro=True):
        return {"Config": {"User": user}, "HostConfig": {"ReadonlyRootfs": ro, "CapDrop": ["ALL"], "CapAdd": None, "SecurityOpt": ["no-new-privileges=true"]}, "State": {"Pid": 0}}

    def test_conformant_info_passes(self):
        self.assertEqual(load_script("smoke").assert_info(self.H, self.info()), [])

    def test_mutation_root_with_leading_zeros_fails(self):
        errs = load_script("smoke").assert_info({**self.H, "user": "000:0"}, self.info(user="000:0"))
        self.assertTrue(any("is root or not numeric" in e for e in errs), errs)

    def test_mutation_named_user_fails(self):
        errs = load_script("smoke").assert_info({**self.H, "user": "nonroot"}, self.info(user="nonroot"))
        self.assertTrue(any("is root or not numeric" in e for e in errs), errs)

    def test_mutation_user_mismatch_fails(self):
        errs = load_script("smoke").assert_info(self.H, self.info(user="1000:1000"))
        self.assertTrue(any("!= declared" in e for e in errs), errs)

    def test_mutation_rootfs_writable_fails(self):
        errs = load_script("smoke").assert_info(self.H, self.info(ro=False))
        self.assertTrue(any("ReadonlyRootfs" in e for e in errs), errs)

    def test_mutation_caps_not_dropped_fails(self):
        i = self.info()
        i["HostConfig"]["CapDrop"] = []
        self.assertTrue(any("CapDrop" in e for e in load_script("smoke").assert_info(self.H, i)))

    def test_mutation_no_new_privileges_missing_fails(self):
        i = self.info()
        i["HostConfig"]["SecurityOpt"] = []
        self.assertTrue(any("no-new-privileges" in e for e in load_script("smoke").assert_info(self.H, i)))


if __name__ == "__main__":
    unittest.main()
