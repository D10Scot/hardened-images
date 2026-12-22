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
        if hardening is not None:
            (ctx / "hardening.yaml").write_text(hardening)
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


# ---------------------------------------------------------------- OSV-Scanner on lockfiles (KD-006)
def osv_doc(max_severity="9.1", fixed="0.31.0", ids=("GO-2024-3321", "GHSA-v778-237x-gjrc"), name="golang.org/x/crypto"):
    """Trimmed from a real `osv-scanner scan source --format json` report (v2.7.1, sampled 2026-12-03)."""
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [{"last_affected": "9.9.9"}])
    return {"results": [{"source": {"path": "/src/go.mod", "type": "lockfile"}, "packages": [{
        "package": {"name": name, "version": "0.1.0", "ecosystem": "Go", "purl": f"pkg:golang/{name}@0.1.0"},
        "groups": [{"ids": list(ids), "aliases": list(ids), "max_severity": max_severity}],
        "vulnerabilities": [{"id": i, "affected": [{"package": {"ecosystem": "Go", "name": name}, "ranges": [{"type": "SEMVER", "events": events}]}]} for i in ids],
    }]}]}


class OsvGate(unittest.TestCase):
    st = load_script("scan_tools")

    @staticmethod
    def no_network(gid):
        raise AssertionError(f"unexpected severity lookup of {gid}")

    def gate(self, doc, ignores=()):
        return self.st.osv_gate(doc, list(ignores), self.no_network)

    def test_fixable_critical_fails_and_the_message_names_id_package_and_fix(self):
        blocking, _, counts = self.gate(osv_doc())
        self.assertEqual(len(blocking), 1, blocking)
        for want in ("GO-2024-3321", "golang.org/x/crypto@0.1.0", "severity 9.1", "fixed in 0.31.0", ".trivyignore.yaml"):
            self.assertIn(want, blocking[0])
        self.assertEqual(counts["gated"], 1)

    def test_high_boundary_7_0_fails_and_6_9_does_not(self):
        self.assertEqual(len(self.gate(osv_doc("7.0"))[0]), 1)
        self.assertEqual(self.gate(osv_doc("6.9"))[0], [])

    def test_unfixed_high_is_reported_not_gated(self):
        blocking, warnings, counts = self.gate(osv_doc("9.8", fixed=None))
        self.assertEqual(blocking, [])
        self.assertTrue(any("no fixed version" in w for w in warnings), warnings)
        self.assertEqual(counts["unfixed"], 1)

    def test_unrated_fixable_is_rated_through_its_ghsa_alias(self):
        blocking, warnings, counts = self.st.osv_gate(osv_doc(""), [], lambda gid: "MODERATE")
        self.assertEqual(blocking, [])
        self.assertTrue(any("rated MODERATE" in w and "0.31.0" in w for w in warnings), warnings)
        self.assertEqual(counts["unrated_fixable"], 1)

    def test_ignore_entry_by_alias_waives_and_purl_scope_is_honoured(self):
        e = {"id": "GHSA-v778-237x-gjrc", "statement": "x", "expired_at": "2027-01-01"}
        blocking, _, counts = self.gate(osv_doc(), [e])
        self.assertEqual((blocking, counts["ignored"]), ([], 1))
        self.assertEqual(len(self.gate(osv_doc(), [{**e, "purls": ["pkg:golang/example.com/other"]}])[0]), 1)
        self.assertEqual(self.gate(osv_doc(), [{**e, "purls": ["pkg:golang/golang.org/x/crypto"]}])[0], [])
        self.assertEqual(len(self.gate(osv_doc(), [{**e, "id": "CVE-2099-0001"}])[0]), 1, "an entry for another id must not waive this finding")

    def test_report_without_results_or_with_garbage_severity_fails_closed(self):
        self.assertEqual(len(self.gate({})[0]), 1)
        self.assertEqual(len(self.gate({"results": None})[0]), 1)
        self.assertTrue(any("unparseable" in b for b in self.gate(osv_doc("high"))[0]))

    def run_cmd(self, doc, trivy_entries, today="2026-12-03"):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "r.json").write_text(json.dumps(doc))
            (Path(d) / "t.yaml").write_text(yaml.safe_dump({"vulnerabilities": trivy_entries}))
            return subprocess.run([sys.executable, "-I", str(ROOT / "scripts/scan_tools.py"), "osvgate", str(Path(d) / "r.json"), "--trivy", str(Path(d) / "t.yaml"), "--today", today], capture_output=True, text=True)

    def test_command_exit_codes_with_unexpired_expired_and_reasonless_entries(self):
        live = {"id": "GO-2024-3321", "statement": "not reachable", "expired_at": "2027-01-01"}
        r = self.run_cmd(osv_doc(), [])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("::error::osvgate: GO-2024-3321", r.stdout)
        self.assertEqual(self.run_cmd(osv_doc(), [live]).returncode, 0)
        r = self.run_cmd(osv_doc(), [{**live, "expired_at": "2026-12-02"}])
        self.assertEqual(r.returncode, 1, "an expired entry must not be honoured: " + r.stdout)
        self.assertEqual(self.run_cmd(osv_doc(), [{**live, "statement": ""}]).returncode, 1, "an entry without a reason must not be honoured")

    def test_unreadable_report_fails(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/scan_tools.py"), "osvgate", "/nonexistent/r.json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("cannot read", r.stdout)

    def upstream(self, dockerfile_text):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text(dockerfile_text)
            return subprocess.run([sys.executable, "-I", str(ROOT / "scripts/scan_tools.py"), "upstream", str(Path(d) / "Dockerfile")], capture_output=True, text=True)

    def test_upstream_reads_repo_and_commit_from_the_fixture(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/scan_tools.py"), "upstream", str(ROOT / "fixture/Dockerfile")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.split(), ["repo=traefik/whoami", "commit=7e57190724ca7c0a74aa7f878b6cefe13b11994f"])

    def test_mutation_upstream_without_annotation_or_with_other_datasource_fails(self):
        c = "7" * 40
        body = f"ARG APP_VERSION=v1\nARG APP_COMMIT={c}\nFROM x\n"
        self.assertEqual(self.upstream(body).returncode, 1)
        self.assertEqual(self.upstream(f"# renovate: datasource=gitlab-tags depName=a/b\n{body}").returncode, 1)
        self.assertEqual(self.upstream("# renovate: datasource=github-tags depName=a/b\nARG APP_VERSION=v1\nARG APP_COMMIT=abc\nFROM x\n").returncode, 1)
        self.assertEqual(self.upstream(f"# renovate: datasource=github-tags depName=a/b\n{body}").returncode, 0)

    def run_upstream_step(self, fn, dockerfile_text):
        """The workflow step's own shell, as the runner runs it (`bash -e`), with the real scan_tools.py and a fake git."""
        step = next(s for s in self.scan_job(fn)["steps"] if s.get("name", "").startswith("Upstream source at the pinned commit"))
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "central").mkdir()
            for sub in ("scripts", "checker"):  # scan_tools imports from checker/, as in the central checkout
                shutil.copytree(ROOT / sub, d / "central" / sub, ignore=shutil.ignore_patterns("__pycache__", "tests"))
            (d / "src").mkdir()
            (d / "src/Dockerfile").write_text(dockerfile_text)
            bin_ = d / "bin"
            bin_.mkdir()
            (bin_ / "python").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
            (bin_ / "git").write_text('#!/bin/sh\necho "$*" >> "$HOME/git.log"\ncase "$*" in *rev-parse*) echo "$FAKE_HEAD";; esac\n')
            for f in bin_.iterdir():
                f.chmod(0o755)
            env = {"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(d), "TMPDIR": str(d), "LANG": "C", "DOCKERFILE": "Dockerfile", "FAKE_HEAD": "7" * 40}
            self.assertEqual(shutil.which("git", path=env["PATH"]), str(bin_ / "git"), "the fake git must be the one that resolves")
            r = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=d, env=env, capture_output=True, text=True)
            log = d / "git.log"
            return r, log.read_text() if log.exists() else ""

    def test_a_failing_upstream_step_shows_the_reason_in_the_log(self):
        one = f"# renovate: datasource=github-tags depName=a/b\nARG APP_VERSION=v1\nARG APP_COMMIT={'7' * 40}\nFROM x\n"
        two = one + "# renovate: datasource=github-tags depName=c/d\nARG WEB_VERSION=v2\n"
        for fn in ("build-image.yml", "publish-image.yml"):
            r, git = self.run_upstream_step(fn, two)
            self.assertEqual(r.returncode, 1, (fn, r.stdout, r.stderr))
            self.assertIn("::error::upstream: the Dockerfile must declare exactly one", r.stdout + r.stderr, f"{fn}: the step swallows the script's reason")
            self.assertEqual(git, "", f"{fn}: nothing is fetched after a refusal")

    def test_a_passing_upstream_step_still_fetches_the_pinned_commit(self):
        one = f"# renovate: datasource=github-tags depName=a/b\nARG APP_VERSION=v1\nARG APP_COMMIT={'7' * 40}\nFROM x\n"
        for fn in ("build-image.yml", "publish-image.yml"):
            r, git = self.run_upstream_step(fn, one)
            self.assertEqual(r.returncode, 0, (fn, r.stdout, r.stderr))
            self.assertIn(f"fetch -q --depth 1 https://github.com/a/b.git {'7' * 40}", git, fn)

    def scan_job(self, fn):
        return yaml.safe_load((WF / fn).read_text())["jobs"]["scan"]

    def test_scan_job_wiring_in_both_workflows(self):
        for fn in ("build-image.yml", "publish-image.yml"):
            steps = self.scan_job(fn)["steps"]
            names = [s.get("name", "") for s in steps]
            up = next((s for s in steps if s.get("name", "").startswith("Upstream source at the pinned commit")), None)
            g = next((s for s in steps if s.get("name", "").startswith("OSV-Scanner gate")), None)
            self.assertIsNotNone(up, f"{fn}: upstream source step missing")
            self.assertIsNotNone(g, f"{fn}: OSV-Scanner gate step missing")
            self.assertEqual(up["if"], "needs.resolve.outputs.mode == 'S'", fn)
            self.assertNotIn("continue-on-error", g, fn)
            self.assertNotIn("if", g, fn)
            self.assertLess(names.index(up["name"]), names.index(g["name"]), fn)
            self.assertLess(next(i for i, n in enumerate(names) if n.startswith("Grype gate")), names.index(g["name"]), fn)
            for s in (up, g):
                self.assertNotIn("${{", s["run"], f"{fn}: expressions go through env:")
            self.assertIn('"$OSV_SCANNER_IMAGE"', g["run"], fn)
            upstream_part = g["run"].split("osv-context.json")[0]
            self.assertNotIn("--allow-no-lockfiles", upstream_part.split("osv upstream")[1], f"{fn}: the upstream scan must fail when no lockfile is found")
            self.assertEqual(g["run"].count("scan_tools.py osvgate"), 2, fn)
            self.assertIn('exit "$fail"', g["run"], fn)

    def test_osv_scanner_image_is_digest_pinned_from_google(self):
        for fn in ("build-image.yml", "publish-image.yml"):
            m = re.search(r"^  OSV_SCANNER_IMAGE: (ghcr\.io/google/osv-scanner:v[0-9.]+@sha256:[0-9a-f]{64})$", (WF / fn).read_text(), re.M)
            self.assertTrue(m, f"{fn}: OSV_SCANNER_IMAGE must be ghcr.io/google/osv-scanner:<tag>@sha256:<digest>")

    # ---- GHSA rating of OSV-unrated findings (owner decision 2026-12-04)
    def lookup_stub(self, table):
        calls = []

        def f(gid):
            calls.append(gid)
            v = table[gid]
            if isinstance(v, Exception):
                raise v
            return v

        f.calls = calls
        return f

    def unrated(self, **kw):
        return osv_doc("", ids=("GO-2026-0001", "GHSA-aaaa-bbbb-cccc"), **kw)

    def test_unrated_with_ghsa_high_or_critical_blocks_and_names_the_rating(self):
        for rating in ("HIGH", "CRITICAL"):
            stub = self.lookup_stub({"GHSA-aaaa-bbbb-cccc": rating})
            blocking, _, _ = self.st.osv_gate(self.unrated(), [], stub)
            self.assertEqual(len(blocking), 1, (rating, blocking))
            self.assertIn(f"rated {rating} via GHSA-aaaa-bbbb-cccc", blocking[0])
            self.assertEqual(stub.calls, ["GHSA-aaaa-bbbb-cccc"])

    def test_unrated_with_ghsa_moderate_or_low_only_warns(self):
        for rating in ("MODERATE", "LOW"):
            blocking, warnings, _ = self.st.osv_gate(self.unrated(), [], self.lookup_stub({"GHSA-aaaa-bbbb-cccc": rating}))
            self.assertEqual(blocking, [])
            self.assertTrue(any(f"rated {rating}" in w for w in warnings), warnings)

    def test_unrated_without_ghsa_alias_warns_and_does_not_look_up(self):
        stub = self.lookup_stub({})
        blocking, warnings, _ = self.st.osv_gate(osv_doc("", ids=("GO-2026-0001",)), [], stub)
        self.assertEqual(blocking, [])
        self.assertTrue(any("no GHSA alias" in w for w in warnings), warnings)
        self.assertEqual(stub.calls, [])

    def test_lookup_error_on_a_fixable_unrated_finding_fails_closed_and_names_it(self):
        blocking, _, _ = self.st.osv_gate(self.unrated(), [], self.lookup_stub({"GHSA-aaaa-bbbb-cccc": OSError("HTTP 503")}))
        self.assertEqual(len(blocking), 1)
        for want in ("GO-2026-0001", "lookup of GHSA-aaaa-bbbb-cccc (OSError: HTTP 503) failed", "failing closed"):
            self.assertIn(want, blocking[0])

    def test_unfixed_unrated_is_not_looked_up(self):
        stub = self.lookup_stub({})
        self.assertEqual(self.st.osv_gate(self.unrated(fixed=None), [], stub)[0], [])
        self.assertEqual(stub.calls, [])

    def test_ghsa_high_is_waived_by_an_unexpired_entry(self):
        e = {"id": "GHSA-aaaa-bbbb-cccc", "statement": "x", "expired_at": "2027-01-01"}
        blocking, _, counts = self.st.osv_gate(self.unrated(), [e], self.lookup_stub({"GHSA-aaaa-bbbb-cccc": "HIGH"}))
        self.assertEqual((blocking, counts["ignored"]), ([], 1))

    def test_ghsa_severity_rejects_a_malformed_id_before_any_request(self):
        with self.assertRaises(ValueError):
            self.st.ghsa_severity("GHSA-../../x")

    def test_fixed_versions_ignore_other_packages_ranges(self):
        v = {"affected": [{"package": {"name": "other/pkg"}, "ranges": [{"events": [{"fixed": "9.9.9"}]}]}]}
        self.assertEqual(self.st._fixed_versions(v, "golang.org/x/crypto"), [])
        v["affected"].append({"package": {"name": "golang.org/x/crypto"}, "ranges": [{"events": [{"fixed": "1.2.3"}]}]})
        self.assertEqual(self.st._fixed_versions(v, "golang.org/x/crypto"), ["1.2.3"])

    def test_osv_doc_whose_only_fix_is_for_another_package_is_unfixed(self):
        doc = osv_doc("9.8")
        doc["results"][0]["packages"][0]["vulnerabilities"][0]["affected"][0]["package"]["name"] = "other/pkg"
        doc["results"][0]["packages"][0]["vulnerabilities"][1]["affected"][0]["package"]["name"] = "other/pkg"
        blocking, warnings, counts = self.gate(doc)
        self.assertEqual((blocking, counts["unfixed"]), ([], 1))

    # ---- upstream: exactly one APP_COMMIT
    def test_upstream_rejects_a_second_app_commit_or_annotation(self):
        c1, c2 = "1" * 40, "2" * 40
        ann = "# renovate: datasource=github-tags depName=a/b\n"
        ok = f"{ann}ARG APP_VERSION=v1\nARG APP_COMMIT={c1}\nFROM x\n"
        self.assertEqual(self.upstream(ok).returncode, 0)
        r = self.upstream(ok + f"FROM y\nARG APP_COMMIT={c2}\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("exactly one `ARG APP_COMMIT=`", r.stdout)
        self.assertEqual(self.upstream(ok + f"{ann}ARG APP_VERSION=v2\n").returncode, 1)
        # a marked component is not a second app annotation (STANDARD 10.2); an unmarked one still is
        component = f"FROM y\n# renovate: component datasource=github-tags depName=c/d\nARG WEB_VERSION=v2\nARG WEB_COMMIT={c2}\n"
        self.assertEqual(self.upstream(ok + component).returncode, 0)
        self.assertEqual(self.upstream(ok + component.replace("component ", "")).returncode, 1)

    def two_ghsa(self):
        return osv_doc("", ids=("GO-2026-0001", "GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"))

    def test_every_ghsa_alias_is_looked_up_and_the_highest_rating_wins(self):
        for first, second in (("MODERATE", "HIGH"), ("HIGH", "MODERATE")):
            stub = self.lookup_stub({"GHSA-aaaa-bbbb-cccc": first, "GHSA-dddd-eeee-ffff": second})
            blocking, _, _ = self.st.osv_gate(self.two_ghsa(), [], stub)
            self.assertEqual(len(blocking), 1, (first, second, blocking))
            self.assertEqual(sorted(stub.calls), ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"])
        blocking, warnings, _ = self.st.osv_gate(self.two_ghsa(), [], self.lookup_stub({"GHSA-aaaa-bbbb-cccc": "LOW", "GHSA-dddd-eeee-ffff": "MODERATE"}))
        self.assertEqual(blocking, [])
        self.assertTrue(any("rated MODERATE" in w for w in warnings), warnings)

    def test_a_failed_lookup_of_any_alias_fails_closed_even_if_another_is_low(self):
        stub = self.lookup_stub({"GHSA-aaaa-bbbb-cccc": "LOW", "GHSA-dddd-eeee-ffff": OSError("HTTP 503")})
        blocking, _, _ = self.st.osv_gate(self.two_ghsa(), [], stub)
        self.assertEqual(len(blocking), 1)
        self.assertIn("GHSA-dddd-eeee-ffff (OSError: HTTP 503)", blocking[0])

    def test_upstream_fails_closed_on_every_way_to_set_or_hide_app_commit(self):
        c = "1" * 40
        ann = "# renovate: datasource=github-tags depName=a/b\n"
        ok = f"{ann}ARG APP_VERSION=v1\nARG APP_COMMIT={c}\nFROM x\nARG APP_COMMIT\n"
        self.assertEqual(self.upstream(ok).returncode, 0, "a stage re-declaring ARG APP_COMMIT without a default is the normal pattern")
        bad = {
            "multi-pair ARG": ok + f"ARG FOO=1 APP_COMMIT={'2' * 40}\n",
            "quoted second default": ok + f"ARG \"APP_COMMIT={'2' * 40}\"\n",
            "ENV k=v": ok + f"ENV APP_COMMIT={'2' * 40}\n",
            "ENV among pairs": ok + f"ENV FOO=1 APP_COMMIT={'2' * 40}\n",
            "legacy ENV k v": ok + f"ENV APP_COMMIT {'2' * 40}\n",
            "ENV APP_VERSION": ok + "ENV APP_VERSION=v9\n",
            "unterminated quote": ok + "ARG FOO=\"bar\n",
            "second APP_VERSION pair": ok + "ARG X=1 APP_VERSION=v2\n",
        }
        for label, text in bad.items():
            self.assertEqual(self.upstream(text).returncode, 1, label)
        multi_first = f"{ann}ARG FOO=1 APP_VERSION=v1\nARG APP_COMMIT={c}\nFROM x\n"
        self.assertEqual(self.upstream(multi_first).returncode, 0, "a defaulted pair inside a multi-pair ARG is still found")
        quoted = f"{ann}ARG APP_VERSION=v1\nARG APP_COMMIT=\"{c}\"\nFROM x\n"
        self.assertEqual(self.upstream(quoted).stdout.split()[1], f"commit={c}")

    def test_upstream_fails_closed_on_expanded_keys_onbuild_and_unsupported_constructs(self):
        c = "1" * 40
        ann = "# renovate: datasource=github-tags depName=a/b\n"
        ok = f"{ann}ARG APP_VERSION=v1\nARG APP_COMMIT={c}\nFROM x\n"
        self.assertEqual(self.upstream(ok).returncode, 0)
        bad = {
            "ARG key is a variable": ok + "ARG ${K}=1\n",
            "ARG key starts with $": ok + "ARG $APP=1\n",
            "ENV key is a variable": ok + "ENV ${K}=1\n",
            "ARG key with a dash": ok + "ARG a-b=1\n",
            "ONBUILD ARG": ok + f"ONBUILD ARG APP_COMMIT={'2' * 40}\n",
            "ONBUILD ENV": ok + f"ONBUILD ENV APP_COMMIT={'2' * 40}\n",
            "escape directive": "# escape=`\n" + ok,
            "RUN heredoc": ok + "RUN <<EOT\necho x\nEOT\n",
        }
        for label, text in bad.items():
            r = self.upstream(text)
            self.assertEqual(r.returncode, 1, label)
            self.assertIn("::error::upstream:", r.stdout, label)

    # ---- the run block, executed under the runner's `bash -e` with a stub docker
    def run_gate_block(self, docker_script: str, mode="S", ignore_in_tree=False, hardening=None):
        job = yaml.safe_load((WF / "build-image.yml").read_text())["jobs"]["scan"]
        step = next(s for s in job["steps"] if s.get("name", "").startswith("OSV-Scanner gate"))
        env_image = yaml.safe_load((WF / "build-image.yml").read_text())["env"]["OSV_SCANNER_IMAGE"]
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "bin").mkdir()
            (d / "bin/python").write_text(f'#!/bin/bash\nexec "{sys.executable}" "$@"\n')  # a wrapper, not a symlink: the venv must keep its site-packages
            (d / "bin/python").chmod(0o755)
            (d / "bin/docker").write_text("#!/bin/bash\n" + docker_script)
            (d / "bin/docker").chmod(0o755)
            (d / "central").symlink_to(ROOT)
            (d / "src").mkdir()
            (d / "src/.trivyignore.yaml").write_text("vulnerabilities: []\n")
            if hardening:
                (d / "src/hardening.yaml").write_text(hardening)
            (d / "upstream").mkdir()
            (d / "tmp").mkdir()
            (d / "run.sh").write_text(step["run"])
            # allowlisted environment (AGENTS.md): constructed PATH holding only the stubs; bash by absolute path
            env = {"PATH": str(d / "bin"), "HOME": str(d), "TMPDIR": str(d / "tmp"), "LANG": "C.UTF-8", "RUNNER_TEMP": str(d / "tmp"), "MODE": mode, "CONTEXT": ".", "OSV_SCANNER_IMAGE": env_image, "DOCKER_LOG": str(d / "docker.log")}
            probe = subprocess.run(["/bin/bash", "-c", "command -v docker; command -v python"], env=env, capture_output=True, text=True, cwd=d)
            self.assertEqual(probe.stdout.split(), [str(d / "bin/docker"), str(d / "bin/python")], "the stubs must be what resolves, never the real tools")
            r = subprocess.run(["/bin/bash", "-e", str(d / "run.sh")], env=env, capture_output=True, text=True, cwd=d)
            log = (d / "docker.log").read_text() if (d / "docker.log").exists() else ""
            return r, log

    STUB_FINDINGS_EXIT1 = 'echo "$@" >> "$DOCKER_LOG"\necho \'' + json.dumps(osv_doc()) + '\'\nexit 1\n'
    STUB_CLEAN_EXIT0 = 'echo "$@" >> "$DOCKER_LOG"\necho \'{"results": []}\'\nexit 0\n'

    def test_run_block_under_bash_e_runs_the_gate_when_osv_scanner_exits_1(self):
        r, log = self.run_gate_block(self.STUB_FINDINGS_EXIT1)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("::error::osvgate: GO-2024-3321", r.stdout, "osv-scanner's normal exit 1 must reach osvgate, not abort the step under -e")
        self.assertEqual(r.stdout.count("osvgate: osv-"), 2, "both the upstream and the context report must be gated")
        self.assertEqual(len(log.strip().splitlines()), 2)

    def test_run_block_passes_on_clean_reports_and_fails_on_exit_128_for_upstream(self):
        r, _ = self.run_gate_block(self.STUB_CLEAN_EXIT0)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r, _ = self.run_gate_block('echo "$@" >> "$DOCKER_LOG"\nexit 128\n')
        self.assertEqual(r.returncode, 1)
        self.assertIn("exited 128 on the upstream source", r.stdout)

    def test_run_block_always_pins_an_external_empty_config_and_no_ignore(self):
        r, log = self.run_gate_block(self.STUB_CLEAN_EXIT0)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for line in log.strip().splitlines():
            self.assertIn("--config /osv-empty.toml", line)
            self.assertIn("--no-ignore", line)
            m = re.search(r"-v (\S+/osv-empty\.toml):/osv-empty\.toml:ro", line)
            self.assertTrue(m, line)
            self.assertNotIn("/upstream", m.group(1))
            self.assertNotIn("/src", m.group(1), "the config must come from outside the scanned trees")
        self.assertEqual(len(log.strip().splitlines()), 2)

    def test_run_block_gives_the_gate_its_trees_scope_and_context_report(self):
        recorder = 'echo "$@" >> "$DOCKER_LOG"\nfor a in "$@"; do case $a in *:/src:ro) d=${a%:/src:ro};; esac; done\necho \'{"results": []}\'\n'
        r, log = self.run_gate_block(recorder)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        up, ctx = log.strip().splitlines()
        self.assertNotIn("--all-packages", up)
        self.assertIn("--all-packages", ctx, "without it a clean replacement lockfile is absent from the context report")
        for fn in ("build-image.yml", "publish-image.yml"):
            run = next(s for s in self.scan_job(fn)["steps"] if s.get("name", "").startswith("OSV-Scanner gate"))["run"]
            lines = [l for l in run.splitlines() if "scan_tools.py osvgate" in l]
            self.assertLess(run.index('osv "src/$CONTEXT" osv-context.json'), run.index("scan_tools.py osvgate"), f"{fn}: the upstream gate reads the context report")
            for l, args in zip(lines, ('--scope upstream --root upstream', '--scope context --root "src/$CONTEXT"')):
                self.assertIn(args, l, fn)
                self.assertIn('"${gate[@]}"', l, fn)
            self.assertIn('gate=(--trivy "src/$CONTEXT/.trivyignore.yaml" --hardening "src/$CONTEXT/hardening.yaml" --context "src/$CONTEXT" --context-report osv-context.json)', run, fn)

    def test_run_block_fails_on_a_stale_declaration_and_on_a_context_scan_error(self):
        r, _ = self.run_gate_block(self.STUB_CLEAN_EXIT0, hardening="mode: S\nscan:\n  not_installed:\n    - {path: gone/pnpm-lock.yaml, reason: x}\n")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("gone/pnpm-lock.yaml is not a regular file", r.stdout)
        r, _ = self.run_gate_block(self.STUB_CLEAN_EXIT0.replace("exit 0", 'case "$*" in *--all-packages*) exit 2;; esac'))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("exited 2 on the image repo's own lockfiles", r.stdout)


# ---------------------------------------------------------------- declared build egress (KD-023)
def hardening_with_hosts(hosts: list) -> str:
    h = yaml.safe_load((ROOT / "fixture/hardening.yaml").read_text())
    h["egress"] = {"build": [{"host": x, "reason": "test"} for x in hosts]}
    return yaml.safe_dump(h)


def build_egress_of(r: subprocess.CompletedProcess) -> str:
    m = re.search(r"^build_egress=(.*)$", r.stdout, re.M)
    assert m, r.stdout
    return m.group(1)


class ResolveBuildEgress(unittest.TestCase):
    def resolve(self, hosts):
        return run_resolve(FIX, hardening_with_hosts(hosts))

    def test_fixture_declares_the_two_hosts_the_build_needs(self):
        r = run_resolve(FIX)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(build_egress_of(r), "github.com:443 proxy.golang.org:443")

    def test_good_hosts_are_sorted_deduplicated_and_get_port_443(self):
        r = self.resolve(["registry.npmjs.org", "a-b.example.co.uk", "registry.npmjs.org", "x1.io"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(build_egress_of(r), "a-b.example.co.uk:443 registry.npmjs.org:443 x1.io:443")

    def test_empty_list_gives_an_empty_value(self):
        r = self.resolve([])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(build_egress_of(r), "")

    def test_bad_hosts_fail_the_run(self):
        long_label = "a" * 64 + ".com"
        long_name = ".".join(["a" * 60] * 5) + ".com"
        for bad in ("*.golang.org", "*", "proxy.golang.org:443", "https://proxy.golang.org", "proxy.golang.org/x", "10.0.0.1",
                    "1.2.3.4.5", "Proxy.Golang.org", "localhost", "a..b.com", ".a.com", "a.com.", "-a.example.com", "a-.example.com",
                    "a b.com", "a.com b.com", "a.c", "a.c0m", "ex_ample.com", "", " ", "a.com\nb.com", long_label, long_name):
            r = self.resolve([bad])
            self.assertEqual(r.returncode, 1, f"{bad!r}: resolve accepted it; stdout: {r.stdout[-200:]}")
            self.assertIn("invalid egress.build host", r.stderr, repr(bad))

    def test_non_string_and_malformed_entries_fail_the_run(self):
        for entry in (None, 5, ["a.com"], {"reason": "no host"}, {"host": 5}):
            h = yaml.safe_load((ROOT / "fixture/hardening.yaml").read_text())
            h["egress"] = {"build": [entry]}
            r = run_resolve(FIX, yaml.safe_dump(h))
            self.assertEqual(r.returncode, 1, f"{entry!r}: resolve accepted it; stdout: {r.stdout[-200:]}")
            self.assertIn("invalid egress.build host", r.stderr, repr(entry))


# ---------------------------------------------------------------- harden-runner egress (PLAN C6, KD-005)
EGRESS_JOBS = ("verify-bases", "build", "scan", "publish")
ALLOWED_WILDCARDS = ("productionresultssa*.blob.core.windows.net:443",)
REDIRECTING_REGISTRIES = ("dhi.io:443", "registry-1.docker.io:443")  # both answer blob GETs with a CloudFront or S3 redirect
BUILD_EGRESS_EXPR = "${{ needs.resolve.outputs.build_egress }}"
APP_SPECIFIC_HOSTS = ("proxy.golang.org", "sum.golang.org", "registry.npmjs.org", "crates.io", "static.crates.io", "index.crates.io")
DHI_REDIRECT_HOSTS = ("production.cloudfront.docker.com:443", "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com:443")


def egress_problems(wf: dict) -> list[str]:
    """Problems with the harden-runner step of the four C6 jobs of one parsed workflow."""
    out = []
    for name in EGRESS_JOBS:
        job = wf["jobs"].get(name)
        if job is None:
            continue
        hr = [s for s in job["steps"] if str(s.get("uses", "")).startswith("step-security/harden-runner@")]
        if len(hr) != 1:
            out.append(f"{name}: expected exactly one harden-runner step, found {len(hr)}")
            continue
        w = hr[0].get("with") or {}
        raw = str(w.get("allowed-endpoints", ""))
        if name == "build":
            # KD-023: the build list is the central baseline plus the declared hosts, spliced in by one expression.
            if raw.count(BUILD_EGRESS_EXPR) != 1:
                out.append(f"build: allowed-endpoints must contain {BUILD_EGRESS_EXPR} exactly once (KD-023)")
            raw = raw.replace(BUILD_EGRESS_EXPR, "")
        elif "${{" in raw:
            out.append(f"{name}: allowed-endpoints must not use an expression")
        eps = raw.split()
        if w.get("egress-policy") != "block":
            out.append(f"{name}: egress-policy is {w.get('egress-policy')!r}, expected block")
        if not eps:
            out.append(f"{name}: block without a non-empty allowed-endpoints")
        if any(not re.fullmatch(r"[*a-z0-9.-]+:\d+", e) for e in eps):
            out.append(f"{name}: allowed-endpoints entries must be host:port")
        for e in eps:
            if "*" in e and e not in ALLOWED_WILDCARDS:
                out.append(f"{name}: wildcard entry {e!r} is not on the allowed list {ALLOWED_WILDCARDS}")
        if any(r in eps for r in REDIRECTING_REGISTRIES):
            for h in DHI_REDIRECT_HOSTS:
                if h not in eps:
                    out.append(f"{name}: pulls from dhi.io or Docker Hub but does not allow the redirect target {h} (KD-021)")
        if name == "build":
            for e in eps:
                if e.split(":")[0] in APP_SPECIFIC_HOSTS:
                    out.append(f"build: baseline lists {e}, an app-specific host; declare it in hardening.yaml egress.build (KD-023)")
        if name == "publish" and "ghcr.io:443" not in eps:
            out.append("publish: ghcr.io:443 is not allowed")
        if name == "publish" and "pkg-containers.githubusercontent.com:443" not in eps:
            out.append("publish: pkg-containers.githubusercontent.com:443 is not allowed")
        for h in ("tuf-repo-cdn.sigstore.dev:443", "release-assets.githubusercontent.com:443"):  # cosign skip gate (KD-024)
            if name == "publish" and h not in eps:
                out.append(f"publish: {h} is not allowed")
    return out


class HardenRunnerEgress(unittest.TestCase):
    FILES = ("build-image.yml", "publish-image.yml")

    def load(self, fn):
        return yaml.safe_load((WF / fn).read_text())

    def test_four_jobs_block_with_allowlists(self):
        for fn in self.FILES:
            wf = self.load(fn)
            want = set(EGRESS_JOBS) - ({"publish"} if fn == "build-image.yml" else set())
            self.assertEqual(set(EGRESS_JOBS) & set(wf["jobs"]), want, fn)
            self.assertEqual(egress_problems(wf), [], fn)

    def test_dhi_pullers_are_seen_by_the_check(self):
        # The redirect-host rule only fires for jobs that list dhi.io; make sure build and verify-bases do.
        for fn in self.FILES:
            jobs = self.load(fn)["jobs"]
            for name in ("verify-bases", "build"):
                hr = next(s for s in jobs[name]["steps"] if str(s.get("uses", "")).startswith("step-security/harden-runner@"))
                self.assertIn("dhi.io:443", hr["with"]["allowed-endpoints"].split(), f"{fn}:{name}")

    def test_other_jobs_stay_audit(self):
        for fn in self.FILES:
            for name, job in self.load(fn)["jobs"].items():
                if name in EGRESS_JOBS:
                    continue
                for s in job.get("steps", []):
                    if str(s.get("uses", "")).startswith("step-security/harden-runner@"):
                        self.assertEqual(s["with"]["egress-policy"], "audit", f"{fn}:{name} is out of C6 scope (KD-005)")

    def mutate(self, job, edit):
        wf = copy.deepcopy(self.load("publish-image.yml"))
        hr = next(s for s in wf["jobs"][job]["steps"] if str(s.get("uses", "")).startswith("step-security/harden-runner@"))
        edit(hr["with"])
        return egress_problems(wf)

    def test_mutation_audit_is_flagged(self):
        for job in EGRESS_JOBS:
            p = self.mutate(job, lambda w: w.update({"egress-policy": "audit"}))
            self.assertTrue(any("expected block" in x for x in p), (job, p))

    def test_mutation_empty_allowlist_is_flagged(self):
        p = self.mutate("scan", lambda w: w.update({"allowed-endpoints": ""}))
        self.assertTrue(any("non-empty allowed-endpoints" in x for x in p), p)

    def test_mutation_missing_redirect_host_is_flagged(self):
        for job in ("verify-bases", "build", "scan"):
            for h in DHI_REDIRECT_HOSTS:
                p = self.mutate(job, lambda w: w.update({"allowed-endpoints": w["allowed-endpoints"].replace(h, "")}))
                self.assertTrue(any(h in x and "KD-021" in x for x in p), (job, h, p))

    def test_mutation_publish_without_ghcr_is_flagged(self):
        p = self.mutate("publish", lambda w: w.update({"allowed-endpoints": w["allowed-endpoints"].replace("ghcr.io:443", "")}))
        self.assertTrue(any("ghcr.io:443 is not allowed" in x for x in p), p)

    def test_mutation_broad_wildcards_are_flagged(self):
        for bad in ("*:443", "*.com:443", "*.blob.core.windows.net:443", "*.docker.io:443"):
            p = self.mutate("build", lambda w: w.update({"allowed-endpoints": w["allowed-endpoints"] + " " + bad}))
            self.assertTrue(any("wildcard entry" in x and bad in x for x in p), (bad, p))

    def test_mutation_publish_without_pkg_containers_is_flagged(self):
        p = self.mutate("publish", lambda w: w.update({"allowed-endpoints": w["allowed-endpoints"].replace("pkg-containers.githubusercontent.com:443", "")}))
        self.assertTrue(any("pkg-containers.githubusercontent.com:443 is not allowed" in x for x in p), p)

    def test_mutation_publish_without_the_cosign_hosts_is_flagged(self):
        for h in ("tuf-repo-cdn.sigstore.dev:443", "release-assets.githubusercontent.com:443"):
            p = self.mutate("publish", lambda w: w.update({"allowed-endpoints": w["allowed-endpoints"].replace(h, "")}))
            self.assertTrue(any(f"{h} is not allowed" in x for x in p), (h, p))

    def test_scan_pulls_from_docker_hub_so_the_redirect_rule_applies(self):
        # Pin that the rule reaches scan: it lists registry-1.docker.io and therefore must list both redirect hosts.
        for fn in self.FILES:
            hr = next(s for s in self.load(fn)["jobs"]["scan"]["steps"] if str(s.get("uses", "")).startswith("step-security/harden-runner@"))
            self.assertIn("registry-1.docker.io:443", hr["with"]["allowed-endpoints"].split(), fn)

    def test_build_baseline_is_central_and_declared_hosts_are_spliced_in(self):
        for fn in self.FILES:
            jobs = self.load(fn)["jobs"]
            hr = next(s for s in jobs["build"]["steps"] if str(s.get("uses", "")).startswith("step-security/harden-runner@"))
            raw = hr["with"]["allowed-endpoints"]
            self.assertEqual(raw.count(BUILD_EGRESS_EXPR), 1, fn)
            for h in APP_SPECIFIC_HOSTS:
                self.assertNotIn(h, raw, f"{fn}: {h} must come from hardening.yaml, not the baseline")
            self.assertIn("build_egress", jobs["resolve"]["outputs"], fn)

    def test_the_expression_appears_once_in_the_whole_file_inside_the_build_harden_runner_input(self):
        for fn in self.FILES:
            text = (WF / fn).read_text()
            self.assertEqual(text.count("needs.resolve.outputs.build_egress"), 1, f"{fn}: the declared hosts may be referenced only once")
            jobs = self.load(fn)["jobs"]
            hr = next(s for s in jobs["build"]["steps"] if str(s.get("uses", "")).startswith("step-security/harden-runner@"))
            self.assertIn("needs.resolve.outputs.build_egress", hr["with"]["allowed-endpoints"], fn)

    def test_the_expression_never_reaches_a_run_script(self):
        # Template injection: the declared hosts are caller-controlled, so they may only feed a `with:` input.
        for fn in self.FILES:
            for name, job in self.load(fn)["jobs"].items():
                for s in job.get("steps", []):
                    self.assertNotIn("build_egress", str(s.get("run", "")), f"{fn}:{name}")
                    self.assertNotIn("build_egress", str(s.get("env", "")), f"{fn}:{name}")
                self.assertNotIn("build_egress", str(job.get("env", "")), f"{fn}:{name} job-level env")

    def test_mutation_dropping_the_expression_is_flagged(self):
        p = self.mutate("build", lambda w: w.update({"allowed-endpoints": w["allowed-endpoints"].replace(BUILD_EGRESS_EXPR, "")}))
        self.assertTrue(any("build_egress" in x and "exactly once" in x for x in p), p)

    def test_mutation_language_host_back_in_the_baseline_is_flagged(self):
        for h in ("proxy.golang.org", "registry.npmjs.org"):
            p = self.mutate("build", lambda w: w.update({"allowed-endpoints": w["allowed-endpoints"] + f" {h}:443"}))
            self.assertTrue(any(h in x and "app-specific" in x for x in p), (h, p))

    def test_mutation_expression_on_another_job_is_flagged(self):
        p = self.mutate("scan", lambda w: w.update({"allowed-endpoints": w["allowed-endpoints"] + " " + BUILD_EGRESS_EXPR}))
        self.assertTrue(any("must not use an expression" in x for x in p), p)

    def test_mutation_bare_host_is_flagged(self):
        p = self.mutate("build", lambda w: w.update({"allowed-endpoints": w["allowed-endpoints"] + " example.com"}))
        self.assertTrue(any("host:port" in x for x in p), p)


# ---------------------------------------------------------------- skip publish on unchanged inputs (KD-024)
sys.path.insert(0, str(ROOT / "checker"))
import fingerprint as fp_mod  # noqa: E402
import hlib as hlib_mod  # noqa: E402

BASE = "FROM dhi.io/static:1@sha256:" + "a" * 64
DF_COPY_FROM = BASE + " AS build\n" + BASE + "\nCOPY --from=build /x /x\n"


def fp_entries(extra: dict[str, str] | None = None, mode: dict[str, str] | None = None) -> list[tuple[str, str, str]]:
    files = {"Dockerfile": "d1", "hardening.yaml": "h1", "README.md": "r1", "docs/a.md": "a1", "docs/b.txt": "b1", "LICENSE": "l1",
             ".github/workflows/ci.yml": "w1", ".trivyignore.yaml": "t1", "src/main.go": "m1", "src/NOTES.md": "n1", "renovate.json": "rj1"}
    files.update(extra or {})
    return [((mode or {}).get(path, "100644"), sha, path) for path, sha in files.items()]


def fp_of(entries, df_text=DF_COPY_FROM, context=".", dockerfile=None):
    return fp_mod.fingerprint(entries, context, hlib_mod.parse_dockerfile(df_text), dockerfile or (f"{context}/Dockerfile" if context != "." else "Dockerfile"))


class InputsFingerprint(unittest.TestCase):
    def test_docs_only_change_keeps_the_fingerprint(self):
        base = fp_of(fp_entries())
        self.assertEqual(base, fp_of(fp_entries({"README.md": "r2", "docs/a.md": "a2", "docs/b.txt": "b2", "LICENSE": "l2", "src/NOTES.md": "n2", "renovate.json": "rj2"})))
        self.assertEqual(base, fp_of(fp_entries({".github/ISSUE_TEMPLATE/bug.yml": "i1", ".github/PULL_REQUEST_TEMPLATE.md": "p1", "CODEOWNERS": "c1", ".github/CODEOWNERS": "c2", ".gitignore": "g1", ".editorconfig": "e1", "LICENSE.txt": "l3", "COPYING": "c3", ".github/renovate.json5": "r5"})))

    def test_new_or_removed_ignorable_file_keeps_the_fingerprint(self):
        self.assertEqual(fp_of(fp_entries()), fp_of([e for e in fp_entries() if e[2] != "docs/a.md"]))

    def test_input_changes_alter_the_fingerprint(self):
        base = fp_of(fp_entries())
        for path in ("Dockerfile", "hardening.yaml", ".github/workflows/ci.yml", ".trivyignore.yaml", "src/main.go"):
            self.assertNotEqual(base, fp_of(fp_entries({path: "changed"})), path)
        self.assertNotEqual(base, fp_of(fp_entries({".gitattributes": "x"})), ".gitattributes affects checkout bytes and is never ignorable")
        self.assertNotEqual(base, fp_of(fp_entries({"new/file.go": "x"})))

    def test_mode_change_alters_the_fingerprint(self):
        self.assertNotEqual(fp_of(fp_entries()), fp_of(fp_entries(mode={"src/main.go": "100755"})))

    def test_path_rename_alters_the_fingerprint(self):
        a = fp_entries()
        b = [(m, s, "src/other.go" if p == "src/main.go" else p) for m, s, p in a]
        self.assertNotEqual(fp_of(a), fp_of(b))

    def test_order_does_not_matter(self):
        self.assertEqual(fp_of(fp_entries()), fp_of(list(reversed(fp_entries()))))

    def test_copy_dot_includes_markdown_in_context(self):
        for src in ("./", ".", "./."):
            df = BASE + f"\nCOPY {src} /app/\n"
            self.assertNotEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"README.md": "r2"}), df), src)

    def test_copy_of_a_directory_containing_the_doc_includes_it(self):
        df = BASE + "\nCOPY src /app\n"
        self.assertNotEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"src/NOTES.md": "n2"}), df))
        self.assertEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"README.md": "r2"}), df), "a doc outside the copied directory stays ignorable")

    def test_copy_of_the_doc_itself_includes_it(self):
        df = BASE + "\nCOPY docs/a.md /a.md\n"
        self.assertNotEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"docs/a.md": "a2"}), df))
        self.assertEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"docs/b.txt": "b2"}), df), "only the named file is consumed")

    def test_glob_copy_matching_a_doc_includes_it(self):
        for glob in ("*.md", "docs/*.md", "docs/a.*", "d?cs/a.md", "**/*.md", "docs/[a]*"):
            df = BASE + f"\nCOPY {glob} /d/\n"
            self.assertNotEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"docs/a.md": "a2", "README.md": "r2"}), df), glob)

    def test_glob_that_does_not_match_leaves_the_doc_ignorable(self):
        df = BASE + "\nCOPY src/*.go /d/\n"
        self.assertEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"docs/a.md": "a2", "README.md": "r2", "src/NOTES.md": "n2"}), df))

    def test_star_does_not_cross_a_directory(self):
        df = BASE + "\nCOPY *.md /d/\n"
        self.assertEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"docs/a.md": "a2"}), df))
        self.assertNotEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"README.md": "r2"}), df))

    def test_bind_mount_without_from_includes_every_context_doc(self):
        for mount in ("type=bind,target=/m", "target=/m", "type=bind,source=docs,target=/m"):
            df = BASE + f"\nRUN --mount={mount} true\n"
            self.assertNotEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"README.md": "r2"}), df), mount)

    def test_bind_mount_with_from_and_other_mount_types_do_not(self):
        for mount in ("type=bind,from=b,target=/m", "type=cache,target=/c", "type=tmpfs,target=/t"):
            df = BASE + f" AS b\n{BASE}\nRUN --mount={mount} true\n"
            self.assertEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"README.md": "r2"}), df), mount)

    def test_unparseable_mount_or_copy_fails_toward_publishing(self):
        for line in ('RUN --mount="type=bind,target=/m true', "COPY $SRC /d/"):
            df = BASE + f"\n{line}\n"
            self.assertNotEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"README.md": "r2"}), df), line)

    def test_doc_outside_the_context_is_ignorable_even_with_copy_dot(self):
        df = BASE + "\nCOPY . /app\n"
        a = fp_entries({"app/Dockerfile": "d", "app/x.go": "x", "other/README.md": "r"})
        b = fp_entries({"app/Dockerfile": "d", "app/x.go": "x", "other/README.md": "r2"})
        self.assertEqual(fp_of(a, df, context="app"), fp_of(b, df, context="app"))
        c = fp_entries({"app/README.md": "r"})
        d = fp_entries({"app/README.md": "r2"})
        self.assertNotEqual(fp_of(c, df, context="app"), fp_of(d, df, context="app"), "a doc inside the context is copied by COPY .")

    def test_context_prefix_is_a_path_boundary(self):
        df = BASE + "\nCOPY . /app\n"
        a = fp_entries({"app/x": "1", "app2/README.md": "r"})
        b = fp_entries({"app/x": "1", "app2/README.md": "r2"})
        self.assertEqual(fp_of(a, df, context="app"), fp_of(b, df, context="app"))

    def test_copy_from_a_stage_or_image_is_not_the_context(self):
        df = BASE + " AS build\n" + BASE + "\nCOPY --from=build --chown=1:1 /src/LICENSE /l\n"
        self.assertEqual(fp_of(fp_entries(), df), fp_of(fp_entries({"LICENSE": "l2", "README.md": "r2"}), df))

    def test_fixture_docs_are_ignorable_against_the_real_fixture_dockerfile(self):
        text = (ROOT / "fixture/Dockerfile").read_text()
        ent = [("100644", "aa", f"fixture/{n}") for n in ("Dockerfile", "hardening.yaml", "LICENSE", "README.md", "SECURITY.md", "docs/SLSA.md", "renovate.json")]

        def with_changed(name):
            return [(m, "bb" if p == f"fixture/{name}" else s, p) for m, s, p in ent]

        for name in ("README.md", "SECURITY.md", "docs/SLSA.md"):
            self.assertEqual(fp_of(ent, text, context="fixture"), fp_of(with_changed(name), text, context="fixture"), name)
        # Only `**/*.md` is ignorable at depth; root-anchored entries such as LICENSE and renovate.json are not, below the root.
        for name in ("LICENSE", "renovate.json", "hardening.yaml"):
            self.assertNotEqual(fp_of(ent, text, context="fixture"), fp_of(with_changed(name), text, context="fixture"), name)

    def test_files_the_central_jobs_read_are_never_ignorable_even_when_the_context_is_docs(self):
        # With context=docs/ every file under it matches the `docs/**` ignore entry; the tool-read ones must still count.
        base = [("100644", "x", p) for p in ("docs/Dockerfile", "docs/hardening.yaml", "docs/.trivyignore.yaml", "docs/.grype.yaml", "docs/.dockerignore", "docs/tests/smoke.sh", "docs/note.txt")]
        ref = fp_of(base, context="docs")
        for name in ("hardening.yaml", ".trivyignore.yaml", ".grype.yaml", ".dockerignore", "tests/smoke.sh", "Dockerfile"):
            ch = [(m, "y" if p == f"docs/{name}" else s, p) for m, s, p in base]
            self.assertNotEqual(ref, fp_of(ch, context="docs"), name)
        ch = [(m, "y" if p == "docs/note.txt" else s, p) for m, s, p in base]
        self.assertEqual(ref, fp_of(ch, context="docs"), "an unread file under docs/ stays ignorable")

    def test_dockerfile_named_md_or_under_docs_and_its_dockerignore_are_included(self):
        df = BASE + "\nUSER 1\n"
        for dockerfile in ("docs/Dockerfile", "BUILD.md", "sub/Dockerfile.md"):
            a = [("100644", "x", dockerfile), ("100644", "x", dockerfile + ".dockerignore")]
            self.assertNotEqual(fp_of(a, df, dockerfile=dockerfile), fp_of([("100644", "y", dockerfile), a[1]], df, dockerfile=dockerfile), dockerfile)
            self.assertNotEqual(fp_of(a, df, dockerfile=dockerfile), fp_of([a[0], ("100644", "y", dockerfile + ".dockerignore")], df, dockerfile=dockerfile), dockerfile + ".dockerignore")

    def test_symlink_in_context_makes_every_context_file_count(self):
        df = BASE + "\nCOPY src/ /app\n"
        ent = fp_entries({"src/link": "l"}, mode={"src/link": "120000"})
        ent2 = fp_entries({"src/link": "l", "docs/a.md": "a2", "README.md": "r2"}, mode={"src/link": "120000"})
        self.assertNotEqual(fp_of(ent, df), fp_of(ent2, df), "a symlink may point at any in-context file")
        # a symlink anywhere in the tree turns the ignore list off (it can point into or out of the context)
        out = fp_entries({"other/link": "l"}, mode={"other/link": "120000"})
        out2 = fp_entries({"other/link": "l", "docs/a.md": "a2"}, mode={"other/link": "120000"})
        self.assertNotEqual(fp_of(out, df, context="src"), fp_of(out2, df, context="src"))

    def test_context_directory_symlinked_into_docs_hides_nothing(self):
        df = BASE + "\nCOPY . /app\n"
        mk = lambda sha: [("120000", "s", "img"), ("100644", "d", "docs/image/Dockerfile"), ("100644", sha, "docs/image/app.go"), ("100644", "h", "docs/image/hardening.yaml")]
        self.assertNotEqual(fp_of(mk("1"), df, context="img", dockerfile="img/Dockerfile"), fp_of(mk("2"), df, context="img", dockerfile="img/Dockerfile"))

    def test_dockerfile_symlinked_into_docs_hides_nothing(self):
        mk = lambda sha: [("120000", "s", "Dockerfile"), ("100644", sha, "docs/Dockerfile")]
        self.assertNotEqual(fp_of(mk("1")), fp_of(mk("2")))

    def test_in_context_symlink_to_an_ignorable_file_outside_the_context_hides_nothing(self):
        df = BASE + "\nCOPY . /app\n"
        mk = lambda sha: [("100644", "d", "app/Dockerfile"), ("120000", "l", "app/notes"), ("100644", sha, "README.md")]
        self.assertNotEqual(fp_of(mk("1"), df, context="app"), fp_of(mk("2"), df, context="app"))

    def test_gitattributes_is_never_ignorable_even_under_docs(self):
        for path in (".gitattributes", "docs/.gitattributes", "sub/docs/.gitattributes", "x/.gitattributes"):
            self.assertNotEqual(fp_of(fp_entries({path: "a"})), fp_of(fp_entries({path: "b"})), path)

    def test_markdown_extension_match_is_case_sensitive_so_upper_case_counts(self):
        self.assertNotEqual(fp_of(fp_entries({"README.MD": "a"})), fp_of(fp_entries({"README.MD": "b"})))

    def test_hash_input_is_nul_separated_so_a_newline_in_a_path_cannot_forge_two_lines(self):
        one = [("100644", "a", "x\n100644 b y")]
        two = [("100644", "a", "x"), ("100644", "b", "y")]
        self.assertNotEqual(fp_of(one), fp_of(two))

    def test_root_anchored_entries_do_not_match_in_subdirectories(self):
        base = fp_of(fp_entries())
        for path in ("sub/LICENSE", "sub/CODEOWNERS", "sub/.gitignore", "sub/.editorconfig", "sub/renovate.json", "sub/docs/a.txt", "x/.github/CODEOWNERS", "sub/COPYING"):
            self.assertNotEqual(base, fp_of(fp_entries({path: "x"})), path)
        self.assertEqual(base, fp_of(fp_entries({"sub/deep/note.md": "x"})), "**/*.md is any depth")

    def test_tree_entries_reads_git_ls_tree(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "-C", d, "init", "-q"], check=True)
            (Path(d) / "a b.txt").write_text("x")
            (Path(d) / "run.sh").write_text("#!/bin/sh\n")
            (Path(d) / "run.sh").chmod(0o755)
            subprocess.run(["git", "-C", d, "add", "."], check=True)
            subprocess.run(["git", "-C", d, "-c", "user.email=a@b", "-c", "user.name=n", "commit", "-q", "-m", "m"], check=True)
            rows = fp_mod.tree_entries(Path(d))
        self.assertEqual({(m, p) for m, _, p in rows}, {("100644", "a b.txt"), ("100755", "run.sh")})

    def test_resolve_emits_the_fingerprint_from_the_committed_tree(self):
        def git(d, *a):
            subprocess.run(["git", "-C", d, "-c", "user.email=a@b", "-c", "user.name=n", *a], check=True, capture_output=True)

        def resolve(d):
            r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/resolve.py"), "--image", "x", "--context", "c", "--dockerfile", "c/Dockerfile", "--platforms", "linux/amd64", "--sha", "0" * 40], capture_output=True, text=True, cwd=d)
            self.assertEqual(r.returncode, 0, r.stderr)
            return dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)["inputs_fingerprint"]

        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(ROOT / "fixture", Path(d) / "c")
            git(d, "init", "-q")
            git(d, "add", ".")
            git(d, "commit", "-q", "-m", "1")
            first = resolve(d)
            self.assertRegex(first, r"^[0-9a-f]{64}$")
            (Path(d) / "c/README.md").write_text("docs only\n")
            git(d, "commit", "-qam", "docs")
            self.assertEqual(resolve(d), first)
            h = Path(d) / "c/hardening.yaml"
            h.write_text(h.read_text() + "\n# x\n")
            git(d, "commit", "-qam", "input")
            self.assertNotEqual(resolve(d), first)

    def test_resolve_outside_a_git_repo_gives_an_empty_fingerprint_not_a_failure(self):
        r = run_resolve(FIX)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("inputs_fingerprint=\n", r.stdout)
        self.assertIn("no inputs fingerprint", r.stderr)


# ---------------------------------------------------------------- skip-publish wiring: publish / attest / result / verify-fixture
def _step(doc, job, name_part):
    return next(s for s in doc["jobs"][job]["steps"] if name_part in s.get("name", ""))


def _tool_env(tmp: Path, stubs: dict[str, str], real=("bash", "jq", "id", "mkdir", "cut", "cat", "sort", "tr", "timeout")) -> dict[str, str]:
    """Allowlisted environment: PATH holds only the stubs and the named real tools (never the ambient PATH)."""
    bindir = tmp / "bin"
    bindir.mkdir()
    for name, body in stubs.items():
        (bindir / name).write_text("#!/usr/bin/env bash\n" + body)
        (bindir / name).chmod(0o755)
    for name in real:
        src = shutil.which(name)
        assert src, name
        (bindir / name).symlink_to(src)
    return {"PATH": str(bindir), "HOME": str(tmp), "TMPDIR": str(tmp), "LANG": "C"}


DOCKER_STUB = r"""
# fake `docker login` and fake regctl behind `docker run ... "$REGCTL_IMAGE" <regctl args>`
if [ "$1" = login ]; then cat > /dev/null; echo "docker $*" >> "$STUB_LOG"; [ -z "${FAKE_LOGIN_FAIL:-}" ] || exit 1; exit 0; fi
args=("$@"); i=0
for a in "${args[@]}"; do i=$((i+1)); [ "$a" = "$REGCTL_IMAGE" ] && break; done
rargs=("${args[@]:$i}")
echo "${rargs[*]}" >> "$STUB_LOG"
case "${rargs[0]} ${rargs[1]}" in
  "manifest get")
    [ -z "${FAKE_NO_LATEST:-}" ] || exit 1
    case "$*" in
      *inputs-fingerprint*) printf '%s' "${FAKE_FP:-}";;
      *revision*) printf '%s' "${FAKE_REV:-}";;
      *Manifests*) echo "sha256:plat1 linux/amd64"; [ -z "${FAKE_EXTRA_PLATFORM:-}" ] || echo "sha256:plat2 linux/arm64";;
    esac;;
  "image digest") case "${rargs[2]}" in
    *:latest) [ -z "${FAKE_NO_LATEST:-}" ] || exit 1; echo sha256:cur;;
    *:1.0) echo "${FAKE_VER_DIGEST:-sha256:cur}";;
    *) echo sha256:newindex;; esac;;
  "artifact list")
    S=https://sigstore.dev/cosign/sign/v1; P=https://slsa.dev/provenance/v1; D=https://spdx.dev/Document/v2.3; C=https://cyclonedx.org/bom
    case "${rargs[2]}" in *@sha256:cur) set -- $S $P;; *) set -- $S $P $D $C;; esac
    for t in "$@"; do case " ${FAKE_MISSING:-} " in *" $t "*) ;; *) echo "$t";; esac; done;;
esac
exit 0
"""
COSIGN_STUB = r"""
echo "cosign $*" >> "$STUB_LOG"
[ -z "${COSIGN_HANG:-}" ] || exec "$(command -v sleep || echo /bin/sleep)" 30
case "$*" in *"${COSIGN_FAIL_ON:-NEVERMATCH}"*) exit 1;; esac
exit 0
"""
PUSH_STEP = "Push the exact scanned archives"
BASH = shutil.which("bash")


class SkipPublishWiring(unittest.TestCase):
    PUBLISH = yaml.safe_load((WF / "publish-image.yml").read_text())

    REV = "a" * 40

    def run_publish(self, *, event="push", fp="F1", have_fp="F1", rev=REV, no_latest=False, script=None, matrix="[]", **extra_env):
        script = script or _step(self.PUBLISH, "publish", PUSH_STEP)["run"]
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            env = _tool_env(tmp, {"docker": DOCKER_STUB, "cosign": COSIGN_STUB})
            for tool in ("docker", "cosign"):
                self.assertEqual(shutil.which(tool, path=env["PATH"]), str(tmp / "bin" / tool), f"the fake {tool} must be the one that resolves")
            out, summ, log = tmp / "out", tmp / "sum", tmp / "log"
            for f in (out, summ, log):
                f.write_text("")
            env.update(GITHUB_OUTPUT=str(out), GITHUB_STEP_SUMMARY=str(summ), STUB_LOG=str(log), RUNNER_TEMP=str(tmp), GITHUB_ACTOR="a", GITHUB_SHA="c" * 40,
                       GITHUB_RUN_ID="1", GITHUB_RUN_ATTEMPT="1", REGCTL_IMAGE="fake:regctl", GH_TOKEN="t", IMAGE="img", MATRIX=matrix,
                       TAGS='["1.0","1.0-abc1234","latest"]', VERSION="1.0", SHORT_TAG="1.0-abc1234", WANT_DIGESTS="{}", WANT_SHA="{}",
                       FINGERPRINT=fp, EVENT=event, FAKE_FP=have_fp, FAKE_REV=rev, GITHUB_REPOSITORY="D10Scot/hardened-images")
            env.update(extra_env)
            if no_latest:
                env["FAKE_NO_LATEST"] = "1"
            r = subprocess.run([BASH, "-c", script], env=env, capture_output=True, text=True, cwd=d)
            outs = dict(l.split("=", 1) for l in out.read_text().splitlines() if "=" in l)
            return r, outs, log.read_text(), summ.read_text()

    # One platform row whose archive does not exist: reaching the import loop would fail the step (sha256sum of a missing file).
    ROW = '[{"platform":"linux/amd64","runner":"r","arch":"amd64"}]'

    def test_push_with_unchanged_fingerprint_publishes_nothing(self):
        r, outs, log, summ = self.run_publish(matrix=self.ROW)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(outs["published"], "false")
        self.assertEqual(outs["skipped_reason"], f"inputs unchanged since {self.REV}")
        self.assertEqual(outs["index_digest"], "")
        self.assertEqual(outs["subjects"], "[]")
        self.assertIn(f"::notice::publish skipped: inputs unchanged since {self.REV}", r.stdout)
        for d in ("sha256:cur", "sha256:plat1"):
            self.assertIn(f"cosign verify ghcr.io/d10scot/img@{d}", log, "the skip gate verifies the index and every platform digest")
        self.assertIn("--certificate-github-workflow-repository D10Scot/hardened-images", log)
        self.assertIn("--certificate-github-workflow-ref refs/heads/main --certificate-github-workflow-trigger push", log)
        for d, types in (("sha256:cur", ("https://slsa.dev/provenance/v1",)), ("sha256:plat1", ("https://slsa.dev/provenance/v1", "https://spdx.dev/Document/v2.3", "https://cyclonedx.org/bom"))):
            for ty in types:
                self.assertIn(f"cosign verify-attestation ghcr.io/d10scot/img@{d} --type {ty}", log, "each required attestation is verified cryptographically")
        self.assertEqual(log.count(":latest"), 1, "latest is resolved once; every later read is by digest")
        for line in log.splitlines():
            if line.startswith(("manifest get", "artifact list")):
                self.assertIn("@sha256:", line.split()[2], f"read by tag after the digest was resolved: {line}")
        self.assertIn("--certificate-oidc-issuer https://token.actions.githubusercontent.com", log)
        self.assertIn("publish-image\\.yml@(refs/heads/main|[0-9a-f]{40})$", log)
        self.assertEqual(summ.count("F1"), 2, "step summary names both fingerprints")
        for forbidden in ("index create", "image copy", "image import"):
            self.assertNotIn(forbidden, log, f"skip path wrote to the registry: {forbidden}")

    def assert_not_skipped(self, name, log, r, outs, no_cosign=False, cosign_for=None, no_cosign_for=None):
        self.assertNotEqual(outs.get("published"), "false", f"{name}: skipped although the gate must refuse")
        self.assertNotIn("::notice::publish skipped", r.stdout, name)
        if no_cosign:
            self.assertNotIn("cosign", log, name)
        if cosign_for:
            self.assertIn(f"cosign verify ghcr.io/d10scot/img@{cosign_for}", log, name)
        if no_cosign_for:
            self.assertNotIn(f"cosign verify ghcr.io/d10scot/img@{no_cosign_for}", log, name)

    def test_skip_gate_refuses_every_unverified_latest(self):
        cases = {
            "cosign fails on the index": (dict(COSIGN_FAIL_ON="@sha256:cur"), dict(cosign_for="sha256:cur", no_cosign_for="sha256:plat1")),
            "signature (not attestation) fails on the index": (dict(COSIGN_FAIL_ON="verify ghcr.io/d10scot/img@sha256:cur"), dict(cosign_for="sha256:cur")),
            "signature (not attestation) fails on a platform": (dict(COSIGN_FAIL_ON="verify ghcr.io/d10scot/img@sha256:plat1"), dict(cosign_for="sha256:plat1")),
            "cosign fails on a platform digest": (dict(COSIGN_FAIL_ON="@sha256:plat1"), dict(cosign_for="sha256:plat1")),
            "no provenance referrer on the index": (dict(FAKE_MISSING="https://slsa.dev/provenance/v1"), dict()),
            "attestation does not verify on the index": (dict(COSIGN_FAIL_ON="verify-attestation ghcr.io/d10scot/img@sha256:cur"), dict(cosign_for="sha256:cur")),
            "attestation does not verify on a platform": (dict(COSIGN_FAIL_ON="verify-attestation ghcr.io/d10scot/img@sha256:plat1 --type https://cyclonedx.org/bom"), dict(cosign_for="sha256:plat1")),
            "no SBOM on a platform digest": (dict(FAKE_MISSING="https://cyclonedx.org/bom"), dict(cosign_for="sha256:plat1")),
            "signed only under a trigger that may not publish": (dict(COSIGN_FAIL_ON="--certificate-github-workflow-ref refs/heads/main"), dict(cosign_for="sha256:cur")),
            "latest and the version tag differ": (dict(FAKE_VER_DIGEST="sha256:other"), dict(no_cosign=True)),
            "latest carries a platform this run does not build": (dict(FAKE_EXTRA_PLATFORM="1"), dict(no_cosign=True)),
            "registry login for cosign fails": (dict(FAKE_LOGIN_FAIL="1"), dict(no_cosign=True)),
            "revision annotation missing": (dict(rev=""), dict(no_cosign=True)),
            "revision annotation short": (dict(rev="abc1234"), dict(no_cosign=True)),
            "revision annotation not hex": (dict(rev="g" * 40), dict(no_cosign=True)),
            "revision annotation with a newline injection": (dict(rev="a" * 40 + "\npublished=true"), dict(no_cosign=True)),
        }
        for name, (env, expect) in cases.items():
            r, outs, log, _ = self.run_publish(matrix=self.ROW, **env)
            self.assert_not_skipped(name, log, r, outs, **expect)
            # A refusal must lead to a normal publish, never to a failed job: with no platform to import the publish completes.
            r, outs, log, _ = self.run_publish(matrix="[]", **env)
            self.assertEqual(r.returncode, 0, f"{name}: a refused gate must publish, got rc {r.returncode}: {r.stderr[-200:]}")
            self.assertEqual(outs.get("published"), "true", f"{name}: a refused gate must publish, not skip")
            self.assertIn("index create", log, f"{name}: a refused gate must reach the registry write")

    def test_a_hanging_cosign_counts_as_a_failed_verification_and_publishes(self):
        r, outs, log, _ = self.run_publish(matrix=self.ROW, COSIGN_HANG="1", COSIGN_TIMEOUT="1")
        self.assertNotEqual(outs.get("published"), "false", "a hung cosign must not skip")
        self.assertIn("cosign verify", log)
        r, outs, log, _ = self.run_publish(matrix="[]", COSIGN_HANG="1", COSIGN_TIMEOUT="1")
        self.assertEqual(r.returncode, 0, r.stderr[-200:])
        self.assertEqual(outs.get("published"), "true")

    def test_gate_bounds_every_cosign_call_with_a_timeout(self):
        s = _step(self.PUBLISH, "publish", PUSH_STEP)["run"]
        self.assertIn('timeout "${COSIGN_TIMEOUT:-60}" cosign', s)
        self.assertEqual(s.count("cosign \"$sub\""), 1, "the only cosign invocation is the bounded one")

    def test_changed_fingerprint_publishes_even_when_latest_is_fully_verifiable(self):
        r, outs, log, _ = self.run_publish(matrix=self.ROW, fp="F2", have_fp="F1")
        self.assert_not_skipped("changed fingerprint", log, r, outs, no_cosign=True)

    def test_a_scheduled_or_dispatched_signature_is_accepted_after_push_fails(self):
        r, outs, log, _ = self.run_publish(matrix=self.ROW, COSIGN_FAIL_ON="workflow-trigger push")
        self.assertEqual(outs.get("published"), "false", r.stderr)
        self.assertIn("--certificate-github-workflow-trigger schedule", log)

    def test_cosign_gate_is_only_installed_and_used_on_push(self):
        step = next(s for s in self.PUBLISH["jobs"]["publish"]["steps"] if str(s.get("uses", "")).startswith("sigstore/cosign-installer@"))
        self.assertEqual(step["if"], "${{ github.event_name == 'push' }}")
        self.assertEqual(step["with"]["cosign-release"], "v3.1.4")
        self.assertIs(step.get("continue-on-error"), True, "a failed cosign install must lead to publishing, not to a failed job")
        r, outs, log, _ = self.run_publish(event="schedule", fp="F1", have_fp="F1")
        self.assertNotIn("cosign", log)
        self.assertEqual(outs.get("published"), "true")

    def test_mutation_skip_check_after_the_import_loop_is_caught(self):
        s = _step(self.PUBLISH, "publish", PUSH_STEP)["run"]
        a, b = s.index("# Skip a push whose inputs"), s.index("refs=(); subjects='[]'")
        late = s[:a] + s[b:]
        late = late.replace('prev=$(regctl image digest "$REPO:latest"', s[a:b] + 'prev=$(regctl image digest "$REPO:latest"', 1)
        r, _, _, _ = self.run_publish(matrix=self.ROW, script=late)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("sha256sum", r.stderr, "mutation sanity: a skip check placed after the import loop reaches the loop's first command (the archive hash), which precedes the tmp-* import")

    def test_push_with_changed_fingerprint_publishes_with_both_annotations(self):
        r, outs, log, _ = self.run_publish(fp="F2", have_fp="F1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(outs["published"], "true")
        self.assertEqual(outs["skipped_reason"], "")
        create = next(l for l in log.splitlines() if l.startswith("index create"))
        self.assertIn("--annotation io.github.d10scot.inputs-fingerprint=F2", create)
        self.assertIn(f"--annotation org.opencontainers.image.revision={'c' * 40}", create)
        self.assertIn("image copy", log)

    def test_every_uncertainty_publishes(self):
        cases = {
            "schedule": dict(event="schedule"),
            "workflow_dispatch": dict(event="workflow_dispatch"),
            "no annotation on latest": dict(have_fp=""),
            "no latest tag": dict(no_latest=True),
            "no fingerprint computed": dict(fp=""),
        }
        for name, kw in cases.items():
            r, outs, log, _ = self.run_publish(**kw)
            self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")
            self.assertEqual(outs.get("published"), "true", f"{name}: must publish, not skip")
            self.assertIn("index create", log, name)

    def test_event_is_the_callers_real_event_name(self):
        step = _step(self.PUBLISH, "publish", PUSH_STEP)
        self.assertEqual(step["env"]["EVENT"], "${{ github.event_name }}")
        self.assertIn('[ "$EVENT" = push ] && [ -n "$FINGERPRINT" ]', step["run"])

    def test_mutation_skip_without_event_check_is_caught(self):
        s = _step(self.PUBLISH, "publish", PUSH_STEP)["run"].replace('[ "$EVENT" = push ] && ', "")
        _, outs, _, _ = self.run_publish(event="schedule", script=s, matrix=self.ROW)
        self.assertEqual(outs.get("published"), "false", "mutation sanity: without the event check a schedule run would skip")

    def test_mutation_missing_annotation_flag_is_caught(self):
        s = _step(self.PUBLISH, "publish", PUSH_STEP)["run"].replace('annots=(--annotation "org.opencontainers.image.revision=$GITHUB_SHA")', "annots=()")
        _, _, log, _ = self.run_publish(fp="F2", have_fp="F1", script=s)
        self.assertNotIn("image.revision", next(l for l in log.splitlines() if l.startswith("index create")), "mutation sanity")

    def test_attest_is_gated_on_published_and_the_matrix_survives_a_skip(self):
        att = self.PUBLISH["jobs"]["attest"]
        self.assertEqual(att.get("if"), "${{ needs.publish.outputs.published == 'true' }}")
        inc = att["strategy"]["matrix"]["include"]
        self.assertIn("needs.publish.outputs.published == 'true' && needs.publish.outputs.subjects", inc)
        self.assertIn("'[{\"kind\":\"none\"}]'", inc)
        self.assertEqual(self.PUBLISH["jobs"]["publish"]["outputs"]["skipped_reason"], "${{ steps.push.outputs.skipped_reason }}")

    def run_result(self, needs: dict, should_publish="true", script=None):
        script = script or _step(self.PUBLISH, "result", "Every job succeeded")["run"]
        with tempfile.TemporaryDirectory() as d:
            env = _tool_env(Path(d), {})
            env.update(NEEDS=json.dumps(needs), SHOULD_PUBLISH=should_publish)
            return subprocess.run([BASH, "-c", script], env=env, capture_output=True, text=True, cwd=d)

    @staticmethod
    def needs(**over):
        n = {k: {"result": "success", "outputs": {}} for k in ("resolve", "verify-bases", "build", "scan", "smoke", "publish", "attest")}
        n["publish"]["outputs"] = {"published": "true", "skipped_reason": ""}
        for k, v in over.items():
            n[k.replace("_", "-")] = v
        return n

    SKIPPED_PUB = {"result": "success", "outputs": {"published": "false", "skipped_reason": "inputs unchanged since abc"}}
    SKIPPED = {"result": "skipped", "outputs": {}}

    def test_result_accepts_attest_skipped_only_for_a_reported_skip(self):
        r = self.run_result(self.needs(publish=self.SKIPPED_PUB, attest=self.SKIPPED))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.run_result(self.needs()).returncode, 0)

    def test_result_still_fails_on_every_real_failure(self):
        no_reason = {"result": "success", "outputs": {"published": "false", "skipped_reason": ""}}
        cases = {
            "attest skipped although publish published": (self.needs(attest=self.SKIPPED), "attest"),
            "attest skipped, published=false but no reason": (self.needs(publish=no_reason, attest=self.SKIPPED), "attest"),
            "attest skipped, publish failed": (self.needs(publish={"result": "failure", "outputs": {}}, attest=self.SKIPPED), "publish,attest"),
            "attest failed after a skip": (self.needs(publish=self.SKIPPED_PUB, attest={"result": "failure", "outputs": {}}), "attest"),
            "build failed on a skipped publish": (self.needs(publish=self.SKIPPED_PUB, attest=self.SKIPPED, build={"result": "failure", "outputs": {}}), "build"),
            "publish skipped by condition when it should run": (self.needs(publish=self.SKIPPED, attest=self.SKIPPED), "publish,attest"),
        }
        for name, (needs, bad) in cases.items():
            r = self.run_result(needs)
            self.assertEqual(r.returncode, 1, name)
            self.assertIn(f"not successful: {bad}", r.stdout + r.stderr, name)

    def test_result_still_allows_publish_and_attest_skipped_off_main(self):
        self.assertEqual(self.run_result(self.needs(publish=self.SKIPPED, attest=self.SKIPPED), should_publish="false").returncode, 0)

    def test_mutation_result_that_ignores_the_reason_is_caught(self):
        script = _step(self.PUBLISH, "result", "Every job succeeded")["run"].replace(' and ((.publish.outputs.skipped_reason // "") != "")', "")
        self.assertNotIn("skipped_reason", script, "mutation sanity")
        no_reason = {"result": "success", "outputs": {"published": "false", "skipped_reason": ""}}
        r = self.run_result(self.needs(publish=no_reason, attest=self.SKIPPED), script=script)
        self.assertEqual(r.returncode, 0, "the mutant accepts a reasonless skip, which the real script rejects")

    def test_published_output_documents_the_skip(self):
        out = self.PUBLISH[True]["workflow_call"]["outputs"]  # PyYAML reads the key `on` as True
        self.assertIn("skipped", out["published"]["description"])
        self.assertIn("skipped", out["index-digest"]["description"])


class VerifyFixtureOnSkip(unittest.TestCase):
    CI = yaml.safe_load((WF / "ci.yml").read_text())

    def run_verify(self, published: str, digest: str):
        step = _step(self.CI, "verify-fixture", "Verify the published digest")
        self.assertEqual(step["env"]["PUBLISHED"], "${{ needs.fixture-publish.outputs.published }}")
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            env = _tool_env(tmp, {
                "docker": 'echo "docker $*" >> "$STUB_LOG"; echo sha256:currentlatest',
                "cosign": 'echo "cosign $*" >> "$STUB_LOG"',
                "gh": 'echo "gh $*" >> "$STUB_LOG"; echo "[{\\"verificationResult\\":{\\"signature\\":{\\"certificate\\":{}}}}]"',
            })
            for tool in ("docker", "cosign", "gh"):
                self.assertEqual(shutil.which(tool, path=env["PATH"]), str(tmp / "bin" / tool), f"the fake {tool} must be the one that resolves")
            log = tmp / "log"
            log.write_text("")
            env.update(STUB_LOG=str(log), GH_TOKEN="t", IMAGE="ghcr.io/d10scot/hardened-fixture", DIGEST=digest, PUBLISHED=published)
            r = subprocess.run([BASH, "-c", step["run"]], env=env, capture_output=True, text=True, cwd=d)
            return r, log.read_text()

    def test_skipped_publish_verifies_the_current_latest_with_the_same_checks(self):
        r, log = self.run_verify("false", "")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("imagetools inspect ghcr.io/d10scot/hardened-fixture:latest", log)
        self.assertEqual(log.count("ghcr.io/d10scot/hardened-fixture@sha256:currentlatest"), 3, "both cosign verifies and gh attestation verify use the digest read from latest")
        self.assertIn("gh attestation verify oci://ghcr.io/d10scot/hardened-fixture@sha256:currentlatest", log)

    def test_published_run_verifies_the_new_digest_and_never_reads_latest(self):
        r, log = self.run_verify("true", "sha256:fresh")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("imagetools", log)
        self.assertIn("hardened-fixture@sha256:fresh", log)

    def test_no_digest_and_not_a_reported_skip_still_fails(self):
        for published in ("", "true"):
            r, _ = self.run_verify(published, "")
            self.assertEqual(r.returncode, 1, published)
            self.assertIn("no published digest", r.stdout + r.stderr)

    def test_least_privilege_is_unchanged(self):
        self.assertEqual(self.CI["jobs"]["verify-fixture"]["permissions"], {"contents": "read", "packages": "read", "attestations": "read"})


# ---------------------------------------------------------------- automerge is on only where this list says
# Deliberately not an emulation of Renovate's matching (that misses depTypes, update types, datasources and patterns):
# the two central configs may turn automerge on only in these exact top-level packageRules, and nowhere else at any depth.
# Legacy aliases (automergeMajor, ...) have no `automerge` key to find; `renovate-config-validator --strict` in ci.yml
# rejects a central config that needs migrating.
KNOWN_EXTENDS = {
    "renovate.json": ["config:recommended", "helpers:pinGitHubActionDigestsToSemver", "docker:pinDigests"],
    "renovate/image.json": ["config:recommended", "docker:pinDigests", "helpers:pinGitHubActionDigestsToSemver", ":dependencyDashboard"],
}
ALLOWED_AUTOMERGE_RULES = {
    "renovate.json": [],
    "renovate/image.json": [
        {"description": "Base image digest bumps automerge after green required checks (and after the 7-day age wait, except dhi.io)",
         "matchDatasources": ["docker"], "matchUpdateTypes": ["digest", "pinDigest"], "automerge": True},
        {"description": "App patch bumps automerge", "matchDepTypes": ["app"], "matchUpdateTypes": ["patch"], "automerge": True},
    ],
}


CENTRAL_CUSTOM_MANAGERS = [
    {'customType': 'regex', 'description': 'Tool images pinned as `image:tag@sha256:...` in workflow env blocks (every workflow that carries one, the generated publish-image.yml included, so a bump lands in one branch and gen-workflows --check stays green)', 'managerFilePatterns': ['/^\\.github/workflows/(ci|build-image|lint-image|rescan-image|publish-image|renovate)\\.yml$/'], 'matchStrings': ['[A-Z_]+_IMAGE: (?<depName>[^:\\s]+):(?<currentValue>[^@\\s]+)@(?<currentDigest>sha256:[0-9a-f]{64})'], 'datasourceTemplate': 'docker'},
    {'customType': 'regex', 'description': 'cosign release passed to sigstore/cosign-installer (same file set as the tool images plus workflows-src)', 'managerFilePatterns': ['/^\\.github/workflows/(ci|build-image|rescan-image|publish-image)\\.yml$/', '/^workflows-src/.+\\.yml$/'], 'matchStrings': ['cosign-release: (?<currentValue>v[0-9][^\\s]*)'], 'depNameTemplate': 'sigstore/cosign', 'datasourceTemplate': 'github-releases'},
]


def _dicts(o, path=()):
    """Every dict in the config with the keys that lead to it."""
    if isinstance(o, dict):
        yield path, o
        for k, v in o.items():
            yield from _dicts(v, (*path, k))
    elif isinstance(o, list):
        for v in o:
            yield from _dicts(v, path)


def _on(d: dict) -> bool:
    return d.get("automerge", False) is not False


def _exact(rules) -> str:
    return json.dumps(rules, sort_keys=True)  # as text: in Python 1 == True


def _never_automerges_actions(rule: dict) -> bool:
    core = {k: v for k, v in rule.items() if k not in ("description", "addLabels", "minimumReleaseAge")}
    return _exact(core) == _exact({"matchManagers": ["github-actions"], "automerge": False})


# What decides what those rules match, which files are read at all, and how a green PR gets merged. All of it is exact.
def _regex_manager(description: str, match: str, dep_type: str) -> dict:
    return {"customType": "regex", "description": description, "managerFilePatterns": ["/(^|/)Dockerfile$/"],
            "matchStrings": [match], "depTypeTemplate": dep_type}


_FIELDS = r"datasource=(?<datasource>\S+) depName=(?<depName>\S+)( versioning=(?<versioning>\S+))?( extractVersion=(?<extractVersion>\S+))?\s+"
APP_MATCH = "# renovate: " + _FIELDS + r"ARG APP_VERSION=(?<currentValue>\S+)(\s+ARG APP_COMMIT=(?<currentDigest>[0-9a-f]{40}))?"
COMPONENT_MATCH = ("# renovate: component " + _FIELDS
                   + r"ARG [A-Z0-9_]+_VERSION=(?<currentValue>\S+)(\s+ARG [A-Z0-9_]+_COMMIT=(?<currentDigest>[0-9a-f]{40}))?")
PRESET_CUSTOM_MANAGERS = [
    _regex_manager("Annotated upstream version + commit pair in the Dockerfile (STANDARD 6.2)", APP_MATCH, "app"),
    _regex_manager("Annotated extra source component pinned next to the app: version, optionally with its commit (STANDARD 10.2)",
                   COMPONENT_MATCH, "component"),
]
COMPONENT_RULE = {"description": "Extra source components never automerge", "matchDepTypes": ["component"], "automerge": False,
                  "addLabels": ["needs-review"]}
PRESET_TAG_RULE = {"description": "The preset tag in renovate.json is reviewed, in the same PR as the central SHA",
                   "matchManagers": ["renovate-config"], "automerge": False, "addLabels": ["needs-review"]}
MONDAY_UTC = {"schedule": ["* * * * 1"], "timezone": "UTC"}
# Top-level values the two central configs must have; a key in the second set and not listed here must be absent.
PINNED_TOP = {
    "renovate/image.json": {**MONDAY_UTC, "automergeType": "pr", "platformAutomerge": True,
                            "enabledManagers": ["dockerfile", "github-actions", "renovate-config", "custom.regex"]},
    "renovate.json": MONDAY_UTC,
}
PINNED_KEYS = frozenset({"schedule", "timezone", "automergeType", "platformAutomerge", "ignoreTests", "enabledManagers"})
OVERRIDE_KEYS = frozenset({"depType", "overrideDatasource", "overrideDepName", "overridePackageName"})


def matching_problems(name: str, cfg: dict) -> list[str]:
    out = []
    if name == "renovate/image.json":
        if _exact(cfg.get("customManagers")) != _exact(PRESET_CUSTOM_MANAGERS):
            out.append(f"{name}: customManagers are not exactly the allowed ones (they decide which dependencies are `app`)")
        rules = cfg.get("packageRules", [])
        last_on = max((n for n, r in enumerate(rules) if _on(r)), default=-1)
        if [n > last_on for n, r in enumerate(rules) if _exact(r) == _exact(COMPONENT_RULE)] != [True]:
            out.append(f"{name}: no single component never-automerge rule after the last rule that turns automerge on")
        if "renovate-config" not in cfg.get("enabledManagers", ["renovate-config"]):
            out.append(f"{name}: enabledManagers lacks renovate-config, so the preset tag (image#vX.Y.Z) in each image repo's "
                       "renovate.json is never bumped while the central workflow SHA moves on")
        if [r for r in rules if r.get("matchManagers") == ["renovate-config"]] != [PRESET_TAG_RULE]:
            out.append(f"{name}: the preset tag bump must be one rule with automerge false and needs-review")
    elif _exact(cfg.get("customManagers")) != _exact(CENTRAL_CUSTOM_MANAGERS):
        out.append(f"{name}: customManagers are not exactly the allowed ones (they decide which dependencies are `app`)")
    want = PINNED_TOP[name]
    for k in sorted(PINNED_KEYS):
        if _exact(cfg.get(k)) != _exact(want.get(k)):
            out.append(f"{name}: top-level {k} must be {_exact(want.get(k))}")
    for path, d in _dicts(cfg):
        for k in sorted(d.keys() & OVERRIDE_KEYS):
            out.append(f"{name}: `{k}` rewrites what the automerge rules match, at {'.'.join(path) or 'top level'}")
        if path:
            for k in sorted(d.keys() & PINNED_KEYS):
                out.append(f"{name}: `{k}` set below the top level, at {'.'.join(path)}")
    return out


def automerge_problems(name: str, cfg: dict) -> list[str]:
    out = []
    if cfg.get("extends") != KNOWN_EXTENDS[name]:
        out.append(f"{name}: top-level extends changed; a preset can turn automerge on where this test cannot see it")
    if any("extends" in d for path, d in _dicts(cfg) if path):
        out.append(f"{name}: nested extends can pull in :automergeAll")
    rules = cfg.get("packageRules", [])
    if _exact([r for r in rules if _on(r)]) != _exact(ALLOWED_AUTOMERGE_RULES[name]):
        out.append(f"{name}: the packageRules that turn automerge on are not exactly the allowed ones")
    elsewhere = [".".join(path) or "top level" for path, d in _dicts(cfg) if _on(d) and path != ("packageRules",)]
    if elsewhere:
        out.append(f"{name}: automerge turned on outside the allowed rules: {elsewhere}")
    # The docker digest rule also matches `docker://` actions and workflow container images; a later rule must take that back.
    last_on = max((n for n, r in enumerate(rules) if _on(r)), default=None)
    if last_on is not None and not any(_never_automerges_actions(r) for r in rules[last_on + 1:]):
        out.append(f"{name}: no github-actions never-automerge rule after the last rule that turns automerge on")
    return out + matching_problems(name, cfg)


class CentralAutomergeIsAnExactList(unittest.TestCase):
    cfgs = {n: json.loads((ROOT / n).read_text()) for n in KNOWN_EXTENDS}

    def assert_flagged(self, edit, needle, names=tuple(KNOWN_EXTENDS)):
        for name in names:
            cfg = copy.deepcopy(self.cfgs[name])
            edit(cfg)
            self.assertNotEqual(_exact(cfg), _exact(self.cfgs[name]), "the mutation changed nothing")
            probs = automerge_problems(name, cfg)
            self.assertTrue(any(needle in p for p in probs), f"{name}: no problem mentioning {needle!r} in {probs}")

    def test_central_configs_are_clean(self):
        for name, cfg in self.cfgs.items():
            self.assertEqual(automerge_problems(name, cfg), [])

    def test_mutation_any_added_rule_that_automerges(self):
        # depType `workflow` is what Renovate gives the central reusable-workflow SHA; the rest are dependencies and
        # update types that an emulation of rule matching has to know about one by one.
        for match in ({"matchDepTypes": ["workflow"]}, {"matchDepTypes": ["docker", "container", "service", "github-runner", "uses-with"]},
                      {"matchUpdateTypes": ["rollback", "bump", "lockfileUpdate"]}, {"matchDepNames": ["sigstore/cosign"], "matchDatasources": ["github-releases"]},
                      {"matchPackageNames": ["hadolint/hadolint"]}, {"matchPackageNames": ["!dhi.io/**"]}, {"matchManagers": ["custom.regex"]}, {}):
            self.assert_flagged(lambda c: c.setdefault("packageRules", []).append({**match, "automerge": True}), "not exactly the allowed")

    def test_mutation_truthy_values_count_as_on(self):
        for value in ("any", "patch", 1, 0, None):
            self.assert_flagged(lambda c: c["packageRules"].append({"matchManagers": ["github-actions"], "automerge": value}), "not exactly the allowed")

    def test_mutation_allowed_rule_widened_or_repeated_after_the_actions_rule(self):
        def widen(c):
            next(r for r in c["packageRules"] if r.get("automerge") is True).pop("matchUpdateTypes")

        def repeat(c):
            c["packageRules"].append(copy.deepcopy(next(r for r in c["packageRules"] if r.get("automerge") is True)))
        self.assert_flagged(widen, "not exactly the allowed", names=("renovate/image.json",))
        self.assert_flagged(repeat, "not exactly the allowed", names=("renovate/image.json",))

    def test_mutation_actions_rule_removed_narrowed_or_moved_first(self):
        def rule(c):
            return next(r for r in c["packageRules"] if r.get("matchManagers") == ["github-actions"] and r.get("automerge") is False)

        def move(c):
            r = rule(c)
            c["packageRules"].remove(r)
            c["packageRules"].insert(0, r)
        for edit in (lambda c: c["packageRules"].remove(rule(c)), lambda c: rule(c).update(matchDepTypes=["action"]), move):
            self.assert_flagged(edit, "never-automerge rule after", names=("renovate/image.json",))

    def test_mutation_automerge_anywhere_else(self):
        for edit in ({"automerge": True}, {"vulnerabilityAlerts": {"automerge": True}}, {"force": {"automerge": True}},
                     {"github-actions": {"automerge": True}}, {"patch": {"automerge": True}},
                     {"github-actions": {"packageRules": [{"automerge": True}]}}):
            self.assert_flagged(lambda c: c.update(edit), "outside the allowed rules")
        self.assert_flagged(lambda c: c["packageRules"].append({"matchManagers": ["github-actions"], "digest": {"automerge": True}}), "outside the allowed rules")

    def test_mutation_nested_extends(self):
        for edit in (lambda c: c.update(vulnerabilityAlerts={"extends": [":automergeAll"]}),
                     lambda c: c.update(force={"extends": [":automergeAll"]}),
                     lambda c: c["packageRules"].append({"matchManagers": ["github-actions"], "extends": [":automergeAll"]})):
            self.assert_flagged(edit, "nested extends")

    def test_mutation_top_level_preset_added(self):
        self.assert_flagged(lambda c: c["extends"].append(":automergeAll"), "top-level extends changed")

    def test_mutation_custom_managers_changed(self):
        def second_app(c):
            c["customManagers"].append({**c["customManagers"][0], "matchStrings": ["ARG X_VERSION=(?<currentValue>\\S+)"], "depTypeTemplate": "app"})
        edits = [second_app,
                 lambda c: c["customManagers"][-1].update(depTypeTemplate="app"),
                 lambda c: c["customManagers"][0].update(matchStrings=["ARG [A-Z]+_VERSION=(?<currentValue>\\S+)"]),
                 lambda c: c["customManagers"][0].update(managerFilePatterns=["/.*/"]),
                 lambda c: c["customManagers"][0].update(datasourceTemplate="npm"),
                 lambda c: c.pop("customManagers")]
        for edit in edits:
            self.assert_flagged(edit, "customManagers are not exactly")

    def test_mutation_component_marker_dropped(self):
        self.assert_flagged(lambda c: c["customManagers"][1].update(matchStrings=[c["customManagers"][1]["matchStrings"][0].replace("component ", "")]),
                            "customManagers are not exactly", names=("renovate/image.json",))

    def test_mutation_component_rule_removed_weakened_or_moved_first(self):
        def rule(c):
            return next(r for r in c["packageRules"] if r.get("matchDepTypes") == ["component"])

        def move(c):
            r = rule(c)
            c["packageRules"].remove(r)
            c["packageRules"].insert(0, r)
        for edit in (lambda c: c["packageRules"].remove(rule(c)), lambda c: rule(c).pop("addLabels"), lambda c: rule(c).pop("automerge"),
                     lambda c: rule(c).update(matchUpdateTypes=["major"]), move):
            self.assert_flagged(edit, "component never-automerge rule", names=("renovate/image.json",))

    def test_mutation_match_override_keys(self):
        for key in sorted(OVERRIDE_KEYS):
            self.assert_flagged(lambda c: c.setdefault("packageRules", []).append({"matchDepNames": ["a/b"], key: "app"}), f"`{key}` rewrites")
            self.assert_flagged(lambda c: c.update({key: "app"}), f"`{key}` rewrites")

    def test_mutation_how_automerge_happens(self):
        for key, value in (("ignoreTests", True), ("ignoreTests", False), ("automergeType", "branch"), ("platformAutomerge", False)):
            self.assert_flagged(lambda c: c.update({key: value}), f"top-level {key} must be")
            for edit in (lambda c: c.setdefault("packageRules", []).append({"matchDepTypes": ["app"], key: value}),
                         lambda c: c.update(vulnerabilityAlerts={key: value})):
                self.assert_flagged(edit, f"`{key}` set below the top level")
        for key in ("automergeType", "platformAutomerge"):
            self.assert_flagged(lambda c: c.pop(key), f"top-level {key} must be", names=("renovate/image.json",))

    def test_mutation_managers_widened_or_unrestricted(self):
        for edit in (lambda c: c.pop("enabledManagers"), lambda c: c["enabledManagers"].append("npm"), lambda c: c.update(enabledManagers=["npm"])):
            self.assert_flagged(edit, "top-level enabledManagers must be", names=("renovate/image.json",))
        self.assert_flagged(lambda c: c.update(enabledManagers=["github-actions"]), "top-level enabledManagers must be", names=("renovate.json",))

    def test_mutation_preset_tag_no_longer_bumped_or_reviewed(self):
        self.assert_flagged(lambda c: c["enabledManagers"].remove("renovate-config"), "the preset tag (image#vX.Y.Z)", names=("renovate/image.json",))

        def rule(c):
            return next(r for r in c["packageRules"] if r.get("matchManagers") == ["renovate-config"])
        for edit in (lambda c: c["packageRules"].remove(rule(c)), lambda c: rule(c).pop("addLabels"), lambda c: rule(c).update(automerge=True)):
            self.assert_flagged(edit, "the preset tag bump must be", names=("renovate/image.json",))

    def test_mutation_window_narrowed(self):
        for edit in ({"schedule": ["before 6am on monday"]}, {"schedule": ["* 0-5 * * 1"]}, {"schedule": ["at any time"]}, {"timezone": "Europe/London"}):
            self.assert_flagged(lambda c: c.update(edit), f"top-level {next(iter(edit))} must be")


# ---------------------------------------------------------------- app and component annotations (STANDARD 10.2)
# Python's `re` accepts patterns RE2 rejects, so this only pins which annotation each pattern takes; the patterns were run
# in the pinned image's own extraction.
class ComponentAnnotation(unittest.TestCase):
    managers = json.loads((ROOT / "renovate/image.json").read_text())["customManagers"]
    c1, c2 = "a" * 40, "b" * 40

    def deps(self, dockerfile: str) -> list[tuple[str, str, str, str | None]]:
        out = []
        for cm in self.managers:
            for m in re.finditer(_py(cm["matchStrings"][0]), dockerfile):
                out.append((cm["depTypeTemplate"], m["depName"], m["currentValue"], m["currentDigest"]))
        return out

    def test_the_app_is_extracted_once_and_each_marked_component_as_component(self):
        df = ("# renovate: datasource=github-tags depName=a/app versioning=loose\n"
              f"ARG APP_VERSION=v1\nARG APP_COMMIT={self.c1}\n"
              "# renovate: component datasource=github-tags depName=a/web versioning=loose\n"
              f"ARG WEB_VERSION=v2\nARG WEB_COMMIT={self.c2}\n"
              "# renovate: component datasource=github-tags depName=F/F extractVersion=^n(?<version>.*)$\n"
              "ARG FFMPEG_VERSION=9.1\n")
        self.assertEqual(self.deps(df), [("app", "a/app", "v1", self.c1), ("component", "a/web", "v2", self.c2), ("component", "F/F", "9.1", None)])

    def test_an_unmarked_component_is_not_tracked_and_never_becomes_the_app(self):
        df = f"# renovate: datasource=github-tags depName=a/web\nARG WEB_VERSION=v2\nARG WEB_COMMIT={self.c2}\n"
        self.assertEqual(self.deps(df), [])

    def test_a_commit_line_directly_below_is_taken_whatever_its_name(self):
        # A limit, not a feature (STANDARD 10.2): RE2 has no backreference to tie X_COMMIT to X_VERSION.
        df = f"# renovate: component datasource=github-tags depName=a/web\nARG WEB_VERSION=v2\nARG OTHER_COMMIT={self.c2}\n"
        self.assertEqual(self.deps(df), [("component", "a/web", "v2", self.c2)])

    def test_the_marker_above_the_app_arg_fails_safe_as_a_component(self):
        df = "# renovate: component datasource=github-tags depName=a/app\nARG APP_VERSION=v1\n"
        self.assertEqual(self.deps(df), [("component", "a/app", "v1", None)])


if __name__ == "__main__":
    unittest.main()
