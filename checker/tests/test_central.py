"""Break-check tests for the central repo's own pipeline files (as opposed to caller-repo checks):
the central-checkout identity guard, mutable-tool actions, Renovate coverage and bump simulation,
generated-workflow sync, resolve.py's parsing of mounts and ADD, and smoke's inspect assertions.
Each test has a named wrong edit that must redden it; see the mutation tests below."""
from __future__ import annotations

import copy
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


# ---------------------------------------------------------------- regctl login flag
# regctl spells it --pass-stdin; docker's --password-stdin is "unknown flag" (run 46395406830, publish job).
REGCTL_LOGIN_RE = re.compile(r"regctl\w*\}?\"?\s+registry\s+login\b", re.I)  # the wrapper fn, "$REGCTL_IMAGE" or "${REGCTL_IMAGE}"


def regctl_login_problems(files) -> list[str]:
    out = []
    for p in files:
        for n, line in enumerate(Path(p).read_text().splitlines(), 1):
            if not REGCTL_LOGIN_RE.search(line):
                continue
            words = line.split()
            if "--password-stdin" in words:
                out.append(f"{Path(p).name}:{n}: regctl has no --password-stdin (docker's spelling); use --pass-stdin")
            elif "--pass-stdin" not in words:
                out.append(f"{Path(p).name}:{n}: regctl registry login must read the token with --pass-stdin")
    return out


def wf_files():
    return sorted(WF.glob("*.yml")) + sorted((ROOT / "workflows-src").glob("*.yml"))


class RegctlLogin(unittest.TestCase):
    def test_every_regctl_login_uses_pass_stdin(self):
        files = wf_files()
        self.assertTrue(any(REGCTL_LOGIN_RE.search(f.read_text()) for f in files), "no regctl login found: the check would be hollow")
        self.assertEqual(regctl_login_problems(files), [])

    def test_mutation_docker_spelling_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.yml"
            p.write_text('run: printf %s "$T" | regctl registry login ghcr.io -u "$U" --password-stdin\n')
            self.assertTrue(any("no --password-stdin" in x for x in regctl_login_problems([p])))

    def test_mutation_both_spellings_and_raw_image_form_are_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.yml"
            p.write_text('a: regctl registry login ghcr.io --pass-stdin --password-stdin\n'
                         'b: docker run "$REGCTL_IMAGE" registry login ghcr.io -u "$U" --password-stdin\n')
            self.assertEqual(len([x for x in regctl_login_problems([p]) if "no --password-stdin" in x]), 2)


# ---------------------------------------------------------------- non-root syft needs a writable /tmp and HOME
# As --user uid:gid, syft v1.57.2 fails "oci-archive: mkdir /tmp/stereoscope-…: permission denied" (reproduced locally).
def syft_problems(files) -> list[str]:
    out = []
    for p in files:
        # join `\` continuations so one docker run is one logical line
        text = re.sub(r"\\\n\s*", " ", Path(p).read_text())
        for n, line in enumerate(text.splitlines(), 1):
            if re.search(r"\$\{?SYFT_IMAGE\b", line) and "--user" in line:
                # a writable mount AT /tmp: not :/tmp:ro, not :/tmp/sub
                if not re.search(r"-v \S+:/tmp\"?(\s|$)", line):
                    out.append(f"{Path(p).name}: non-root syft run mounts no writable /tmp (stereoscope unpacks there)")
                if "-e HOME=" not in line:
                    out.append(f"{Path(p).name}: non-root syft run sets no writable HOME (cache dir)")
    return out


class SyftNonRoot(unittest.TestCase):
    def test_every_non_root_syft_run_has_writable_tmp_and_home(self):
        files = wf_files()
        self.assertTrue(any("$SYFT_IMAGE" in f.read_text() and "--user" in f.read_text() for f in files), "no non-root syft run: check would be hollow")
        self.assertEqual(syft_problems(files), [])

    def test_mutation_missing_tmp_mount_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.yml"
            p.write_text('run: docker run --rm --user "$(id -u)" -v "$PWD/sbom:/sbom" -e HOME=/h \\\n  "$SYFT_IMAGE" scan x\n')
            self.assertTrue(any("writable /tmp" in x for x in syft_problems([p])))

    def test_mutation_read_only_or_sub_path_tmp_and_braced_image_are_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.yml"
            p.write_text('a: docker run --user "$(id -u)" -v "$T:/tmp:ro" -e HOME=/h "$SYFT_IMAGE" scan x\n'
                         'b: docker run --user "$(id -u)" -v "$T:/tmp/x" -e HOME=/h "${SYFT_IMAGE}" scan x\n')
            self.assertEqual(len([x for x in syft_problems([p]) if "writable /tmp" in x]), 2)


# ---------------------------------------------------------------- verify-fixture reads a private GHCR package
class VerifyFixtureAuth(unittest.TestCase):
    @staticmethod
    def problems(doc) -> list[str]:
        job = doc["jobs"]["verify-fixture"]
        out = []
        if (job.get("permissions") or {}).get("attestations") != "read":
            out.append("verify-fixture lacks attestations: read for gh attestation verify")
        steps = job.get("steps") or []
        login = [i for i, s in enumerate(steps) if "docker login ghcr.io" in str(s.get("run", ""))]
        verify = [i for i, s in enumerate(steps) if "cosign verify" in str(s.get("run", ""))]
        if not login or not verify or login[0] > verify[0]:
            out.append("verify-fixture does not log in to ghcr.io before cosign/gh verify (first-push packages are private)")
        return out

    def test_verify_fixture_logs_in_and_can_read_attestations(self):
        self.assertEqual(self.problems(yaml.safe_load((WF / "ci.yml").read_text())), [])

    def test_mutation_login_removed_is_flagged(self):
        doc = yaml.safe_load((WF / "ci.yml").read_text())
        doc["jobs"]["verify-fixture"]["steps"] = [s for s in doc["jobs"]["verify-fixture"]["steps"] if "docker login" not in str(s.get("run", ""))]
        self.assertTrue(any("log in to ghcr.io" in x for x in self.problems(doc)))

    def test_mutation_attestations_read_removed_is_flagged(self):
        doc = yaml.safe_load((WF / "ci.yml").read_text())
        doc["jobs"]["verify-fixture"]["permissions"].pop("attestations")
        self.assertTrue(any("attestations: read" in x for x in self.problems(doc)))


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

    # ---- review 3: parser differentials and the declared outputs of the post-build gate
    def test_outputs_declare_syntax_final_base_bases_and_remote_adds(self):
        sha, commit = "b" * 64, "c" * 40
        r = run_resolve(FIX.replace("WORKDIR /src\n", f"WORKDIR /src\nADD --checksum=sha256:{sha} https://example.com/t.tgz /tmp/\nADD https://github.com/traefik/whoami.git#{commit} /w\n"))
        self.assertEqual(r.returncode, 0, r.stderr)
        out = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
        self.assertEqual(out["syntax"], "docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183")
        self.assertEqual(out["final_base"], "dhi.io/static:20250419@sha256:a8b4393a4c9022a9cd165ccb713bb5bb9cd6c847e5e93015c9b37c82cd6ef83c")
        self.assertEqual(json.loads(out["remote_adds"]), [{"kind": "http", "url": "https://example.com/t.tgz", "sha256": sha}, {"kind": "git", "url": "https://github.com/traefik/whoami.git", "commit": commit}], "remote_adds output must list every pinned remote ADD (url + sha256/commit) for buildcheck")
        self.assertEqual({b["role"] for b in json.loads(out["bases"])}, {"build", "final"})

    def test_mutation_syntax_directive_missing_dies(self):
        r = run_resolve(FIX.split("\n", 1)[1])
        self.assertEqual(r.returncode, 1, f"{self._testMethodName}: resolve accepted a Dockerfile it must refuse (parser differential left open); stdout: {r.stdout[-200:]}")
        self.assertIn("`# syntax=` must be docker/dockerfile:<tag>@sha256:<64hex>", r.stderr)

    def test_mutation_syntax_directive_unpinned_dies(self):
        r = run_resolve(FIX.replace("docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183", "docker/dockerfile:1", 1))
        self.assertEqual(r.returncode, 1, f"{self._testMethodName}: resolve accepted a Dockerfile it must refuse (parser differential left open); stdout: {r.stdout[-200:]}")
        self.assertIn("`# syntax=` must be", r.stderr)

    def test_mutation_final_stage_not_dhi_dies(self):
        r = run_resolve(FIX.replace("FROM dhi.io/static:20250419@", f"FROM {ALPINE.split('@')[0]}@", 1).replace("a8b4393a4c9022a9cd165ccb713bb5bb9cd6c847e5e93015c9b37c82cd6ef83c", "a" * 64))
        self.assertEqual(r.returncode, 1, f"{self._testMethodName}: resolve accepted a Dockerfile it must refuse (parser differential left open); stdout: {r.stdout[-200:]}")
        self.assertIn("the final stage must be FROM a tag@sha256 pinned dhi.io image", r.stderr)

    def test_r3_double_backslash_then_from_is_unsupported(self):
        r = run_resolve(FIX.replace("WORKDIR /src\n", "WORKDIR /src\nENV X=a\\\\\nFROM busybox:latest\n"))
        self.assertEqual(r.returncode, 1, f"{self._testMethodName}: resolve accepted a Dockerfile it must refuse (parser differential left open); stdout: {r.stdout[-200:]}")
        self.assertIn("two or more backslashes", r.stderr)

    def test_r3_tab_after_from_is_read_as_a_stage_and_must_be_pinned(self):
        r = run_resolve(FIX.replace("\nFROM dhi.io/static:", "\nFROM\tbusybox:latest\nRUN true\n\nFROM dhi.io/static:").replace("USER 65532", "COPY --from=1 /etc/alpine-release /x\nUSER 65532", 1))
        self.assertEqual(r.returncode, 1, f"{self._testMethodName}: resolve accepted a Dockerfile it must refuse (parser differential left open); stdout: {r.stdout[-200:]}")
        self.assertIn("base is not tag@sha256 pinned: 'busybox:latest'", r.stderr)

    def test_r3_stage_named_like_its_base_image_is_an_unpinned_image(self):
        r = run_resolve(FIX.replace("\nFROM dhi.io/static:", "\nFROM golang AS golang\nCOPY --from=golang /x /y\n\nFROM dhi.io/static:"))
        self.assertEqual(r.returncode, 1, f"{self._testMethodName}: resolve accepted a Dockerfile it must refuse (parser differential left open); stdout: {r.stdout[-200:]}")
        self.assertIn("base is not tag@sha256 pinned: 'golang'", r.stderr)

    def test_r3_stage_named_like_its_base_image_without_any_copy_is_an_unpinned_image(self):
        r = run_resolve(FIX.replace("\nFROM dhi.io/static:", "\nFROM golang AS golang\nRUN true\n\nFROM dhi.io/static:"))
        self.assertEqual(r.returncode, 1, f"{self._testMethodName}: resolve accepted a Dockerfile it must refuse (parser differential left open); stdout: {r.stdout[-200:]}")
        self.assertIn("base is not tag@sha256 pinned: 'golang'", r.stderr)

    def test_r3_uppercase_syntax_directive_is_unsupported(self):
        r = run_resolve("# SYNTAX=evil/frontend\n" + FIX)
        self.assertEqual(r.returncode, 1, f"{self._testMethodName}: resolve accepted a Dockerfile it must refuse (parser differential left open); stdout: {r.stdout[-200:]}")
        self.assertIn("parser directive `SYNTAX=` is not modelled", r.stderr)

    def test_r3_blank_line_in_continuation_folds_the_next_from_so_final_base_is_what_buildkit_builds(self):
        """BuildKit folds `COPY l /l \\`, blank, `FROM x` into one COPY, so the last stage is the golang -dev stage, not static."""
        GO = "dhi.io/golang:1.26-dev@sha256:1b67e5ba98ad99ef3822ff47ee24e01ce5a15c00985006730361eab247dd8a27"
        ST = "dhi.io/static:20250419@sha256:a8b4393a4c9022a9cd165ccb713bb5bb9cd6c847e5e93015c9b37c82cd6ef83c"
        head = FIX.split("\n", 1)[0] + "\nARG APP_VERSION=v1.0.0\n"
        r = run_resolve(head + f"FROM {GO} AS build\nCOPY l /l \\\n\nFROM {ST}\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
        self.assertTrue(out["final_base"].startswith("dhi.io/golang:1.26-dev@"), f"final_base must be the stage BuildKit builds last (the blank line folds the FROM into the COPY), got {out['final_base']}")

    def test_r3_slash_slash_syntax_directive_is_unsupported(self):
        r = run_resolve("// syntax=evil\n" + FIX)
        self.assertEqual(r.returncode, 1, f"{self._testMethodName}: resolve accepted a Dockerfile it must refuse (parser differential left open); stdout: {r.stdout[-200:]}")
        self.assertIn("`//` parser directive", r.stderr)

    def test_r3_add_url_built_from_an_arg_or_quoted_is_unsupported(self):
        for add in ("ARG S=https\nADD ${S}://example.com/a.tar /a\n", 'ADD "https://example.com/a.tar" /a\n'):
            r = run_resolve(FIX.replace("WORKDIR /src\n", "WORKDIR /src\n" + add))
            self.assertEqual(r.returncode, 1, f"resolve accepted ADD source construct {add!r}, which BuildKit expands before fetching")
            self.assertIn("contains `$`, a quote or a backslash", r.stderr)

    def test_r3_add_git_with_two_fragments_is_unpinned(self):
        r = run_resolve(FIX.replace("WORKDIR /src\n", "WORKDIR /src\nADD https://github.com/traefik/whoami.git#main:" + "a" * 40 + "#" + "a" * 40 + " /s\n"))
        self.assertEqual(r.returncode, 1, f"{self._testMethodName}: resolve accepted a Dockerfile it must refuse (parser differential left open); stdout: {r.stdout[-200:]}")
        self.assertIn("git source is not pinned to a 40-hex commit", r.stderr)


class HlibParsing(unittest.TestCase):
    def test_mount_flags_are_read_only_before_the_command(self):
        sys.path.insert(0, str(ROOT / "checker"))
        import hlib

        df = hlib.parse_dockerfile(f"FROM a@sha256:{'0' * 64} AS s\nFROM a@sha256:{'0' * 64} AS t\nRUN echo --mount=from=evil:1 x\nRUN --mount=type=cache,target=/c --mount=from=s,target=/d true\nRUN --mount=type=bind,from=0,target=/e true\n")
        self.assertEqual(hlib.mount_from_images(df), [])

    def parse(self, text):
        sys.path.insert(0, str(ROOT / "checker"))
        import hlib

        return hlib, hlib.parse_dockerfile(text)

    PIN = "a@sha256:" + "0" * 64

    def test_r3_continuation_skips_blank_and_comment_lines_like_buildkit(self):
        hlib, df = self.parse(f"FROM {self.PIN}\nCOPY l /l \\\n\n# c\nFROM {self.PIN}\n")
        self.assertEqual(len(df.stages), 1, "blank and comment lines inside a continuation must be skipped: BuildKit folds the next FROM into the COPY")
        self.assertEqual(df.stages[0].instrs[0].args, f"l /l FROM {self.PIN}", "the folded instruction must contain the next line")
        self.assertEqual(df.unsupported, [])

    def test_r3_comment_inside_continuation_does_not_end_it(self):
        hlib, df = self.parse(f"FROM {self.PIN}\nRUN true \\\n# c\n&& echo ok\n")
        self.assertEqual([i.op for i in df.instrs], ["FROM", "RUN"], "a comment line inside a continuation must not end the instruction (BuildKit continues across it)")
        self.assertEqual(df.unsupported, [])

    def test_r3_stage_ref_rules(self):
        hlib, df = self.parse(f"FROM {self.PIN} AS One\nFROM {self.PIN} AS two\nCOPY --from=one /a /b\nCOPY --from=0 /a /b\nCOPY --from=1 /a /b\nCOPY --from=two /a /b\nCOPY --from=2 /a /b\n")
        self.assertEqual(hlib.stage_ref(df, "one", 1), 0, "stage names compare lowercased: `one` must find `AS One` (BuildKit lowercases stage names)")
        self.assertEqual(hlib.stage_ref(df, "ONE", 1), 0, "stage names must compare lowercased (BuildKit lowercases them)")
        self.assertIsNone(hlib.stage_ref(df, "one", 0), "a stage cannot reference itself by name: strictly earlier stages only")
        self.assertIsNone(hlib.stage_ref(df, "1", 1), "a numeric --from must be an index strictly below the current stage")
        self.assertEqual(hlib.stage_ref(df, "0", 1), 0, "a numeric --from below the current stage is a stage index")
        self.assertIsNone(hlib.stage_ref(df, "0", 1, index_ok=False), "a FROM base is never a numeric stage index")
        self.assertEqual([r for _, r in hlib.copy_from_images(df)], ["1", "two", "2"], "COPY --from naming itself, a later stage or an out-of-range index is an image ref and must be pinned")

    def test_r3_unknown_keyword_and_ws_split(self):
        hlib, df = self.parse("FROM\tx\nFROM\x0by\n")
        self.assertEqual([s.image for s in df.stages], ["x", "y"])
        hlib, df = self.parse("FROM a\nFROMX b\n")
        self.assertTrue(any("not a Dockerfile instruction keyword" in w for _, w in df.unsupported))

    def test_r3_text_is_split_on_newline_only(self):
        hlib, df = self.parse("FROM a\nLABEL x=1\x0cFROM evil\n")
        self.assertEqual(len(df.stages), 1, "lines must be split on \\n only (str.splitlines would see a second FROM that BuildKit does not)")
        self.assertTrue(df.unsupported, "the control character itself must be recorded as unsupported")

    def test_r3_syntax_directive_value_and_leading_block_only(self):
        hlib, df = self.parse("# syntax=docker/dockerfile:1@sha256:" + "0" * 64 + "\nFROM a\n# syntax=late\n")
        self.assertEqual(df.syntax, "docker/dockerfile:1@sha256:" + "0" * 64)
        self.assertEqual(df.unsupported, [])

    def test_r3_add_parsing(self):
        hlib, df = self.parse('FROM a\nADD --chown=1:1 ./local.tar /x\nADD ["./a b.tar", "/x"]\n')
        self.assertEqual(df.unsupported, [])
        _, srcs, _ = hlib.parse_add(df.instrs[1])
        self.assertEqual(srcs, ["./local.tar"])
        _, srcs, _ = hlib.parse_add(df.instrs[2])
        self.assertEqual(srcs, ["./a b.tar"])
        for bad in ("ADD foo:bar /x", "ADD a\\ b /x", "ADD onlyone"):
            self.assertTrue(self.parse("FROM a\n" + bad + "\n")[1].unsupported, f"{bad!r} must be unsupported (colon source, backslash, or a source-less ADD)")

    def test_r3_remote_adds_declared(self):
        c = "d" * 40
        hlib, df = self.parse(f"FROM a\nADD --checksum=sha256:{'e' * 64} https://x.example/t.tgz /t\nADD https://h.example/r.git#{c}:sub /g\nADD ssh://h.example/r.git#{c} /g2\n")
        self.assertEqual(hlib.add_remote_unpinned(df), [])
        self.assertEqual(hlib.remote_adds(df), [{"kind": "http", "url": "https://x.example/t.tgz", "sha256": "e" * 64}, {"kind": "git", "url": "https://h.example/r.git", "commit": c}, {"kind": "git", "url": "ssh://h.example/r.git", "commit": c}])


# ---------------------------------------------------------------- build wiring (review 3)
class BuildWiring(unittest.TestCase):
    """The build job feeds BuildKit's own record to buildcheck; none of it may be wired through `${{ }}` inside `run:`."""

    def build_job(self, fn):
        return yaml.safe_load((WF / fn).read_text())["jobs"]["build"]

    def test_build_job_wiring_in_both_workflows(self):
        for fn in ("build-image.yml", "publish-image.yml"):
            steps = self.build_job(fn)["steps"]
            names = [s.get("name", s.get("uses", "")) for s in steps]
            bx = next(s for s in steps if str(s.get("uses", "")).startswith("docker/setup-buildx-action@"))
            self.assertEqual(bx["with"]["driver-opts"], "image=${{ env.BUILDKIT_IMAGE }}", fn)
            b = next((s for s in steps if str(s.get("name", "")).startswith("Build to an OCI archive")), None)
            self.assertIsNotNone(b, f"{fn}: build step missing")
            self.assertEqual(b["env"]["BUILDX_METADATA_PROVENANCE"], "max", fn)
            self.assertIn('--build-arg "BUILDKIT_SYNTAX=$SYNTAX"', b["run"], fn)
            self.assertIn("--metadata-file out/build-meta.json", b["run"], fn)
            self.assertIn("--provenance=false", b["run"], fn)
            c = next((s for s in steps if str(s.get("name", "")).startswith("Post-build gate")), None)
            self.assertIsNotNone(c, f"{fn}: the post-build buildcheck step is missing from the build job")
            self.assertLess(steps.index(b), steps.index(c), fn)
            self.assertLess(steps.index(c), next(i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/upload-artifact@")), f"{fn}: buildcheck must run before upload")
            for step in (b, c):
                self.assertNotIn("${{", step["run"], f"{fn}: expressions go through env:, never into run:")
            for k, want in (("BASES", "outputs.bases"), ("SYNTAX", "outputs.syntax"), ("REMOTE_ADDS", "outputs.remote_adds"), ("FINAL_DIFF_IDS", "needs.verify-bases.outputs.final_diff_ids")):
                self.assertIn(want, c["env"][k], f"{fn}: {k}")
            for flag in ("--metadata", "--archive", "--platform", "--bases", "--syntax", "--remote-adds", "--final-diff-ids"):
                self.assertIn(flag, c["run"], fn)

    def test_buildkit_is_pinned_by_digest_and_visible_to_the_pin_scan(self):
        t = (WF / "build-image.yml").read_text()
        m = re.search(r"^  BUILDKIT_IMAGE: (moby/buildkit:v[0-9.]+@sha256:[0-9a-f]{64})$", t, re.M)
        self.assertTrue(m, "BUILDKIT_IMAGE must be image:tag@sha256")
        self.assertIn(m.group(1), (WF / "publish-image.yml").read_text())
        self.assertEqual(mutable_tool_problems([WF / "build-image.yml"]), [])
        self.assertTrue(any(f == ".github/workflows/build-image.yml" for f in renovate_sets(ROOT, json.loads((ROOT / "renovate.json").read_text()))[1][0][0]))

    def test_mutation_unpinned_buildkit_image_is_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.yml"
            p.write_text("env:\n  BUILDKIT_IMAGE: moby/buildkit:v0.35.1\n")
            self.assertTrue(any("not <image>:<tag>@sha256" in x for x in mutable_tool_problems([p])))

    def test_verify_bases_exports_the_final_diff_ids(self):
        job = yaml.safe_load((WF / "build-image.yml").read_text())["jobs"]["verify-bases"]
        self.assertEqual(job["outputs"]["final_diff_ids"], "${{ steps.diffids.outputs.final_diff_ids }}")
        gate = next(s for s in job["steps"] if s.get("name") == "DHI attestation gate")
        self.assertIn('--final-base "$FINAL_BASE" --diff-ids-out', gate["run"])
        self.assertIn("needs.resolve.outputs.final_base", gate["env"]["FINAL_BASE"])

    def test_resolve_job_exports_what_buildcheck_needs(self):
        outs = yaml.safe_load((WF / "build-image.yml").read_text())["jobs"]["resolve"]["outputs"]
        for k in ("bases", "syntax", "final_base", "remote_adds"):
            self.assertEqual(outs.get(k), "${{ steps.r.outputs." + k + " }}", f"resolve job output {k} is missing or mis-wired; build/buildcheck would read an empty value")


class RescanWithoutSecrets(unittest.TestCase):
    def test_rescan_declares_and_passes_no_dhi_secret(self):
        for p in (WF / "rescan-image.yml", ROOT / "templates/.github/workflows/rescan.yml", ROOT / "fixture/.github/workflows/rescan.yml"):
            self.assertNotIn("DHI_", p.read_text(), p.name)
            self.assertNotIn("secrets:", p.read_text().replace("secrets.GITHUB_TOKEN", ""), p.name)


# ---------------------------------------------------------------- KD-004: rescan identity forms and the fixture caller
RESCAN_SAN = "https://github.com/D10Scot/hardened-images/.github/workflows/publish-image.yml@"
SHA40 = "a" * 40


def rescan_identity(text: str) -> tuple[str, str, str]:
    """(central-repo form, other-repo form, regexp template) as written in rescan-image.yml's verify step."""
    m = re.search(r"""if \[ "\$REPOSITORY" = (\S+) \]; then sig='([^']*)'; else sig='([^']*)'; fi""", text)
    r = re.search(r'--certificate-identity-regexp "(\^[^"]*)"', text)
    if not m or not r:
        raise AssertionError("rescan-image.yml verify step no longer has the repository-derived identity form")
    if m.group(1) != "D10Scot/hardened-images":
        raise AssertionError(f"same-repo form is selected by {m.group(1)}, not the central repository")
    return m.group(2), m.group(3), r.group(1)


def rescan_regexp(text: str, repo: str) -> re.Pattern:
    same, cross, tmpl = rescan_identity(text)
    sig = same if repo == "D10Scot/hardened-images" else cross
    # Go's RE2 `$` (no multiline flag) is end of text; Python's also matches before a trailing newline, so use \\Z.
    return re.compile(tmpl.replace("${sig}", sig).replace("\\$", "\\Z"))


class RescanIdentity(unittest.TestCase):
    text = (WF / "rescan-image.yml").read_text()

    def test_central_repo_accepts_exactly_refs_heads_main(self):
        rx = rescan_regexp(self.text, "D10Scot/hardened-images")
        self.assertTrue(rx.search(RESCAN_SAN + "refs/heads/main"))
        for bad in (RESCAN_SAN + SHA40, RESCAN_SAN + "refs/heads/main2", RESCAN_SAN + "refs/heads/evil", RESCAN_SAN + "refs/tags/v1",
                    RESCAN_SAN + "refs/heads/main\n", "https://github.com/evil/hardened-images/.github/workflows/publish-image.yml@refs/heads/main"):
            self.assertIsNone(rx.search(bad), bad)

    def test_other_repos_accept_exactly_a_40_hex_sha(self):
        rx = rescan_regexp(self.text, "D10Scot/foo-hardened")
        self.assertTrue(rx.search(RESCAN_SAN + SHA40))
        for bad in (RESCAN_SAN + "refs/heads/main", RESCAN_SAN + SHA40[:39], RESCAN_SAN + SHA40 + "0", RESCAN_SAN + "G" * 40):
            self.assertIsNone(rx.search(bad), bad)

    def test_cosign_still_pins_the_workflow_repository_and_ref(self):
        self.assertIn('--certificate-github-workflow-repository "$REPOSITORY"', self.text)
        self.assertIn("--certificate-github-workflow-ref refs/heads/main", self.text)

    def test_context_guard_rejects_absolute_dotdot_and_empty(self):
        m = re.search(r'case "\$CONTEXT" in ([^)]*)\) echo "::error::[^"]*"; exit 1;; esac', self.text)
        self.assertIsNotNone(m, 'the case "$CONTEXT" guard is missing or changed')
        self.assertEqual(m.group(1), '/*|*..*|""')

    def test_selector_is_not_a_caller_input(self):
        doc = yaml.safe_load(self.text)
        self.assertEqual(list(doc[True]["workflow_call"]["inputs"]), ["image", "context"])

    def test_mutation_loosened_forms_are_red(self):
        for old, new in (("sig='refs/heads/main'", "sig='.*'"), ("sig='[0-9a-f]{40}'", "sig='.*'"), ("sig='[0-9a-f]{40}'", "sig='[0-9a-f]+'"),
                         ("sig='refs/heads/main'", "sig='refs/heads/.*'")):
            self.assertIn(old, self.text)
            mut = self.text.replace(old, new)
            with self.assertRaises(AssertionError, msg=f"{old} -> {new} must redden the identity tests"):
                same = rescan_regexp(mut, "D10Scot/hardened-images")
                cross = rescan_regexp(mut, "D10Scot/foo-hardened")
                self.assertTrue(same.search(RESCAN_SAN + "refs/heads/main"))
                self.assertIsNone(same.search(RESCAN_SAN + "refs/heads/evil"))
                self.assertIsNone(same.search(RESCAN_SAN + SHA40))
                self.assertTrue(cross.search(RESCAN_SAN + SHA40))
                self.assertIsNone(cross.search(RESCAN_SAN + "refs/heads/main"))
                self.assertIsNone(cross.search(RESCAN_SAN + SHA40 + "0"))


class RescanFixtureCaller(unittest.TestCase):
    doc = yaml.safe_load((WF / "rescan-fixture.yml").read_text())

    @staticmethod
    def problems(caller: dict, called: dict, ci: dict) -> list[str]:
        out = []
        on = caller[True]
        if set(on) != {"schedule", "workflow_dispatch"}:
            out.append(f"triggers are {sorted(on)}")
        if caller.get("permissions") != {}:
            out.append("top-level permissions must be {}")
        job = caller["jobs"]["rescan"]
        need: dict[str, str] = {}
        for j in called["jobs"].values():
            for k, v in (j.get("permissions") or {}).items():
                if v != "none":
                    need[k] = "write" if "write" in (v, need.get(k)) else v
        if job.get("permissions") != need:
            out.append(f"caller grants {job.get('permissions')}, the called jobs need exactly {need}")
        if job.get("uses") != "./.github/workflows/rescan-image.yml" or job.get("with") != {"image": "hardened-fixture", "context": "fixture"}:
            out.append("must call ./.github/workflows/rescan-image.yml with image: hardened-fixture, context: fixture")
        if "secrets" in job:
            out.append("passes secrets")
        if "rescan" in json.dumps(ci["jobs"]):
            out.append("rescan is wired into ci.yml")
        return out

    def load(self):
        return copy.deepcopy(self.doc), yaml.safe_load((WF / "rescan-image.yml").read_text()), yaml.safe_load((WF / "ci.yml").read_text())

    def test_caller_is_weekly_manual_and_grants_the_union_of_called_permissions(self):
        self.assertEqual(self.problems(*self.load()), [])
        self.assertEqual(self.doc[True]["schedule"], [{"cron": "0 5 * * 1"}], "STANDARD 11: weekly, Mon 05:00 UTC")

    def test_mutation_missing_permission_is_flagged(self):
        c, r, ci = self.load()
        del c["jobs"]["rescan"]["permissions"]["issues"]
        self.assertTrue(any("need exactly" in x for x in self.problems(c, r, ci)))

    def test_mutation_extra_permission_is_flagged(self):
        c, r, ci = self.load()
        c["jobs"]["rescan"]["permissions"]["id-token"] = "write"
        self.assertTrue(any("need exactly" in x for x in self.problems(c, r, ci)))

    def test_mutation_wired_into_ci_is_flagged(self):
        c, r, ci = self.load()
        ci["jobs"]["rescan"] = {"uses": "./.github/workflows/rescan-fixture.yml"}
        self.assertTrue(any("ci.yml" in x for x in self.problems(c, r, ci)))


class RescanConfigContext(unittest.TestCase):
    def test_ignore_files_come_from_the_context_dir_and_a_missing_file_fails_before_docker_makes_a_directory(self):
        t = (WF / "rescan-image.yml").read_text()
        self.assertNotIn("src/.trivyignore.yaml", t)
        self.assertNotIn("src/.grype.yaml", t)
        self.assertIn("src/$CONTEXT/.trivyignore.yaml:/cfg", t)
        self.assertIn("src/$CONTEXT/.grype.yaml:/cfg", t)
        self.assertIn('[ -f "src/$CONTEXT/.trivyignore.yaml" ] && [ -f "src/$CONTEXT/.grype.yaml" ]', t)


class RenovatePresetDhiAge(unittest.TestCase):
    """OD-1 / KD-009: dhi.io has no release-age wait; everything else keeps 7 days, timestamp-required."""
    cfg = json.loads((ROOT / "renovate/image.json").read_text())

    @staticmethod
    def problems(cfg: dict) -> list[str]:
        out = []
        if cfg.get("minimumReleaseAge") != "7 days" or cfg.get("minimumReleaseAgeBehaviour") != "timestamp-required":
            out.append("global age policy must stay 7 days / timestamp-required")
        rules = [r for r in cfg["packageRules"] if "minimumReleaseAge" in r or "minimumReleaseAgeBehaviour" in r]
        dhi = [r for r in rules if r.get("matchPackageNames") == ["dhi.io/**"] and "minimumReleaseAge" in r and r["minimumReleaseAge"] in (None, "0 days")]
        if len(dhi) != 1:
            out.append("no single dhi.io/** rule with minimumReleaseAge null")
        if len(rules) != len(dhi):
            out.append("another packageRule touches minimumReleaseAge, so something other than dhi.io is exempt or changed")
        return out

    def test_only_dhi_io_is_exempt_from_the_age_wait(self):
        # Exact strings, not fnmatch semantics (fnmatch's `*` crosses `/`, minimatch's `**` is what Renovate uses).
        # Evidence that the match target is right: a real Renovate run (`--platform=local --dry-run=extract`, reviewer of PR #12)
        # extracted a dhi.io base with depName/packageName `dhi.io/static`, which `dhi.io/**` matches.
        self.assertEqual(self.problems(self.cfg), [])
        rules = [r for r in self.cfg["packageRules"] if "minimumReleaseAge" in r]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["matchPackageNames"], ["dhi.io/**"])
        self.assertIsNone(rules[0]["minimumReleaseAge"])
        self.assertIn("minimumReleaseAge", rules[0])

    def test_mutation_rule_removed_is_flagged(self):
        cfg = json.loads(json.dumps(self.cfg))
        cfg["packageRules"] = [r for r in cfg["packageRules"] if "minimumReleaseAge" not in r]
        self.assertTrue(any("no single dhi.io/** rule" in x for x in self.problems(cfg)))

    def test_mutation_rule_widened_to_everything_is_flagged(self):
        cfg = json.loads(json.dumps(self.cfg))
        for r in cfg["packageRules"]:
            if "minimumReleaseAge" in r:
                r["matchPackageNames"] = ["*"]
        self.assertTrue(any("no single dhi.io/** rule" in x for x in self.problems(cfg)))

    def test_mutation_global_age_dropped_is_flagged(self):
        cfg = json.loads(json.dumps(self.cfg))
        cfg["minimumReleaseAge"] = None
        self.assertTrue(any("global age policy" in x for x in self.problems(cfg)))


class CiVerifyFixtureIdentity(unittest.TestCase):
    def test_same_repo_call_asserts_refs_heads_main_after_printing_the_identity(self):
        t = (WF / "ci.yml").read_text()
        loose = "publish-image\\.yml@.*$'"
        exact = "publish-image\\.yml@refs/heads/main$'"
        self.assertIn(loose, t)
        self.assertIn(exact, t)
        self.assertLess(t.index(loose), t.index(exact), "print the identity first, then assert it")
        self.assertNotIn("publish-image\\.yml@[0-9a-f]{40}$", t, "ci verify-fixture is a same-repo call; the SHA form is the consumer's (hlib.verify_block)")
        sys.path.insert(0, str(ROOT / "checker"))
        import hlib

        self.assertIn("publish-image\\.yml@[0-9a-f]{{40}}$".replace("{{", "{").replace("}}", "}"), hlib.verify_block("x", "o/r"))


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
