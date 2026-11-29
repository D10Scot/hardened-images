"""Break-check tests: the conformant fixture passes, and each mutation fails with its check ID and
mechanism text (STANDARD 13). A check whose mutation passes is hollow and blocks merge."""
from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixture"
sys.path.insert(0, str(ROOT / "checker"))
import check  # noqa: E402


def run_checker(repo: Path, today: str = "2026-11-29") -> list[dict]:
    c = check.Checker(repo, "D10Scot/hardened-images", check.dt.date.fromisoformat(today))
    c.run_offline()
    return c.findings


def sub(path: Path, old: str, new: str, count: int = 1) -> None:
    t = path.read_text()
    assert old in t, f"mutation anchor {old!r} not found in {path.name}"
    path.write_text(t.replace(old, new, count))


def _ignore_pair(r: Path, expires: str) -> None:
    (r / ".trivyignore.yaml").write_text(f"vulnerabilities:\n  - {{id: CVE-2026-1, statement: x, expired_at: {expires}}}\n")
    (r / ".grype.yaml").write_text("ignore:\n  - {vulnerability: CVE-2026-1, reason: x}\n")


# name -> (check id, expected message fragment, mutation(repo_path))
MUTATIONS = {
    "C01_readme_missing": ("C01", "required file missing: README.md", lambda r: (r / "README.md").unlink()),
    "C01_readme_without_slsa_claim": ("C01", "SLSA claim line", lambda r: sub(r / "README.md", "- **SLSA claim:**", "- SLSA:")),
    "C02_from_tag_only": ("C02", "FROM not digest-pinned", lambda r: sub(r / "Dockerfile", "dhi.io/static:20250419@sha256:a8b4393a4c9022a9cd165ccb713bb5bb9cd6c847e5e93015c9b37c82cd6ef83c", "dhi.io/static:20250419")),
    "C02_syntax_frontend_unpinned": ("C02", "syntax= frontend not digest-pinned", lambda r: sub(r / "Dockerfile", "docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183", "docker/dockerfile:1")),
    "C02_final_stage_non_dhi": ("C02", "final stage is not a dhi.io image", lambda r: sub(r / "Dockerfile", "FROM dhi.io/static:20250419@", "FROM docker.io/library/busybox:1@")),
    "C02_mount_from_tag_only": ("C02", "RUN --mount from= not digest-pinned", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nRUN --mount=type=bind,from=alpine:latest,target=/a cp /a/bin/busybox /tmp/bb\n")),
    "C02_add_url_without_checksum": ("C02", "remote ADD has no `--checksum=sha256:<64hex>`", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nADD https://example.com/tool.tar.gz /tmp/\n")),
    "C02_add_git_unpinned": ("C02", "git source is not pinned to a 40-hex commit", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nADD https://github.com/traefik/whoami.git#v1.11.0 /tmp/w\n")),
    "C02_final_stage_dev_variant": ("C02", "final stage uses a -dev variant", lambda r: sub(r / "Dockerfile", "FROM dhi.io/static:20250419@", "FROM dhi.io/static:20250419-dev@")),
    "C03_action_unpinned": ("C03", "not pinned to a 40-hex SHA", lambda r: sub(r / ".github/workflows/lint.yml", "@" + "0" * 40 + "  # v0.0.0", "@main")),
    "C03_action_sha_without_version_comment": ("C03", "not pinned to a 40-hex SHA with a `# vX.Y.Z` comment", lambda r: sub(r / ".github/workflows/lint.yml", "  # v0.0.0", "")),
    "C04_renovate_automerge_true": ("C04", "automerge: true outside the preset", lambda r: (r / "renovate.json").write_text(json.dumps({"extends": ["github>D10Scot/hardened-images//renovate/image#v0.0.0"], "packageRules": [{"matchManagers": ["github-actions"], "automerge": True}]}))),
    "C04_renovate_release_age_one_day": ("C04", "below 7 days", lambda r: (r / "renovate.json").write_text(json.dumps({"extends": ["github>D10Scot/hardened-images//renovate/image#v0.0.0"], "minimumReleaseAge": "1 day"}))),
    "C04_renovate_preset_untagged": ("C04", "extends must be exactly the central preset pinned to a release tag", lambda r: sub(r / "renovate.json", "#v0.0.0", "")),
    "C05_secrets_inherit": ("C05", "secrets: inherit", lambda r: sub(r / ".github/workflows/build.yml", "    secrets:\n      DHI_USERNAME: ${{ secrets.DHI_USERNAME }}\n      DHI_TOKEN: ${{ secrets.DHI_TOKEN }}\n  main:", "    secrets: inherit\n  main:")),
    "C05_pr_and_main_pin_different_shas": ("C05", "pin different central SHAs", lambda r: sub(r / ".github/workflows/build.yml", "publish-image.yml@" + "0" * 40, "publish-image.yml@" + "1" * 40)),
    "C05_paths_filter_on_required_workflow": ("C05", "leaves the required check pending", lambda r: sub(r / ".github/workflows/build.yml", "  pull_request:", "  pull_request:\n    paths: ['src/**']")),
    "C05_main_job_gains_extra_permission": ("C05", "differs from the canonical template", lambda r: sub(r / ".github/workflows/build.yml", "      artifact-metadata: write", "      artifact-metadata: write\n      issues: write")),
    "C06_run_in_final_stage": ("C06", "RUN in the final stage", lambda r: sub(r / "Dockerfile", "USER 65532:65532", "RUN true\nUSER 65532:65532")),
    "C06_user_root": ("C06", "USER is root", lambda r: sub(r / "Dockerfile", "USER 65532:65532", "USER 0:0")),
    "C06_user_root_leading_zeros": ("C06", "USER is root", lambda r: sub(r / "Dockerfile", "USER 65532:65532", "USER 000:0")),
    "C06_user_by_name": ("C06", "USER must be numeric", lambda r: sub(r / "Dockerfile", "USER 65532:65532", "USER nonroot")),
    "C06_privileged_port": ("C06", "below 1024", lambda r: sub(r / "Dockerfile", "EXPOSE 8080", "EXPOSE 80")),
    "C07_user_root_leading_zeros": ("C07", "is root (UID 0)", lambda r: sub(r / "hardening.yaml", 'user: "65532:65532"', 'user: "000:0"')),
    "C07_cap_add_without_reason": ("C07", "cap_add entry needs cap and reason", lambda r: sub(r / "hardening.yaml", "cap_add: []", "cap_add:\n  - {cap: NET_ADMIN}")),
    "C07_read_only_false_without_reason": ("C07", "read_only: false requires read_only_reason", lambda r: sub(r / "hardening.yaml", "read_only: true", "read_only: false")),
    "C07_exception_expired": ("C07", "expired on 2026-01-01", lambda r: sub(r / "hardening.yaml", "exceptions: []", "exceptions:\n  - {rule: 'fs:/bin/sh', reason: x, expires: 2026-01-01}")),
    "C07_egress_host_without_reason": ("C07", "egress.build entry needs host and reason", lambda r: sub(r / "hardening.yaml", "    - {host: sum.golang.org, reason: \"Go checksum database\"}", "    - {host: sum.golang.org}")),
    "C08_version_arg_without_annotation": ("C08", "no `# renovate:` annotation", lambda r: sub(r / "Dockerfile", "# renovate: datasource=github-tags depName=traefik/whoami\n", "")),
    "C08_app_commit_not_40_hex": ("C08", "APP_COMMIT=<40 hex>", lambda r: sub(r / "Dockerfile", "ARG APP_COMMIT=7e57190724ca7c0a74aa7f878b6cefe13b11994f\n", "ARG APP_COMMIT=v1\n")),
    "C08_hardcoded_version_in_run": ("C08", "version-like literal", lambda r: sub(r / "Dockerfile", "RUN git clone", "RUN curl -fsSL https://example.com/tool-1.2.3.tgz -o /tmp/t && git clone")),
    "C09_trivy_entry_expired": ("C09", "exception expired on 2026-01-01", lambda r: ((r / ".trivyignore.yaml").write_text("vulnerabilities:\n  - {id: CVE-2026-1, statement: x, expired_at: 2026-01-01}\n"), (r / ".grype.yaml").write_text("ignore:\n  - {vulnerability: CVE-2026-1, reason: x}\n"))),
    "C09_trivy_entry_without_expiry": ("C09", "missing or invalid `expired_at`", lambda r: ((r / ".trivyignore.yaml").write_text("vulnerabilities:\n  - {id: CVE-2026-1, statement: x}\n"), (r / ".grype.yaml").write_text("ignore:\n  - {vulnerability: CVE-2026-1, reason: x}\n"))),
    "C09_grype_id_not_in_trivy": ("C09", "Grype ids and Trivy ids differ", lambda r: (r / ".grype.yaml").write_text("ignore:\n  - {vulnerability: CVE-2026-9, reason: x}\n")),
    "C09_trivy_expiry_beyond_90_days": ("C09", "more than 90 days after the last change", lambda r: _ignore_pair(r, "2027-02-28")),
    "C10_verify_block_wrong_repo": ("C10", "generated identity block", lambda r: sub(r / "docs/VERIFY.md", "--certificate-github-workflow-repository D10Scot/hardened-images", "--certificate-github-workflow-repository D10Scot/other")),
    "C10_slsa_claim_unqualified": ("C10", "claim must be", lambda r: sub(r / "docs/SLSA.md", "Designed for L3, not observed:", "SLSA Build L3 reached:")),
    "C11_deviation_without_exception": ("C11", "do not match hardening.yaml exceptions", lambda r: sub(r / "docs/known-defects.md", "## Deviations from STANDARD.md\n\n" + "| ID | Defect | Evidence (file:line or run URL) | Impact | Status | Since |\n| --- | --- | --- | --- | --- | --- |\n", "## Deviations from STANDARD.md\n\n| ID | Defect | Evidence (file:line or run URL) | Impact | Status | Since |\n| --- | --- | --- | --- | --- | --- |\n| fs:/bin/sh | x | y | z | open | 2026-11-29 |\n")),
    "C11_table_header_missing": ("C11", "required table header is missing", lambda r: sub(r / "docs/known-defects.md", "## Upstream defects carried", "## Upstream defects carried\n\n(no table)\n\n## Other", 1) or sub(r / "docs/known-defects.md", "| ID | Defect | Evidence (file:line or run URL) | Impact | Status | Since |", "| ID | Defect |", 1)),
}


class Conformant(unittest.TestCase):
    def test_fixture_is_clean(self):
        self.assertEqual(run_checker(FIXTURE), [])

    def test_templates_render_to_the_committed_fixture(self):
        """Drift guard (PLAN D1): rendering templates/ over the fixture reproduces it exactly."""
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "f"
            shutil.copytree(FIXTURE, tmp)
            subprocess.run([sys.executable, "-I", str(ROOT / "scripts/render.py"), "repo", "--out", str(tmp), "--image", "hardened-fixture", "--upstream", "traefik/whoami", "--sha", "0" * 40, "--tag", "v0.0.0", "--repo-slug", "D10Scot/hardened-images", "--mode-reason", "Upstream source is public and buildable; no higher mode exists. Fixture for the central pipeline."], check=True)
            r = subprocess.run(["diff", "-r", str(FIXTURE), str(tmp)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)


def _make(name):
    cid, frag, mut = MUTATIONS[name]

    def t(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "f"
            shutil.copytree(FIXTURE, tmp)
            mut(tmp)
            f = run_checker(tmp)
            hits = [x for x in f if x["id"] == cid and frag in x["message"]]
            self.assertTrue(hits, f"{name}: expected {cid} containing {frag!r}; got {[(x['id'], x['message']) for x in f]}")

    return t


class Mutations(unittest.TestCase):
    pass


for _n in MUTATIONS:
    setattr(Mutations, f"test_{_n}", _make(_n))


class Boundaries(unittest.TestCase):
    def test_ninety_days_is_allowed_ninety_one_is_not(self):
        """Pins the cap itself: neutralising `> 90` (to > 9000 or removing it) reddens the 91-day case,
        and tightening it reddens the 90-day case."""
        for expires, want in (("2027-02-27", False), ("2027-02-28", True)):
            with tempfile.TemporaryDirectory() as d:
                tmp = Path(d) / "f"
                shutil.copytree(FIXTURE, tmp)
                _ignore_pair(tmp, expires)
                hits = [x for x in run_checker(tmp) if x["id"] == "C09" and "90 days" in x["message"]]
                self.assertEqual(bool(hits), want, f"{expires}: {[x['message'] for x in run_checker(tmp)]}")

    def test_dev_final_stage_only_flagged_for_dev(self):
        self.assertEqual([x for x in run_checker(FIXTURE) if "-dev" in x["message"]], [])


class Coverage(unittest.TestCase):
    def test_every_offline_check_has_a_mutation(self):
        ids = {v[0] for v in MUTATIONS.values()}
        self.assertEqual(ids, {f"C{n:02d}" for n in range(1, 12)}, "every implemented check needs a mutation")


def oci_archive(files: dict[str, tuple[bytes, int]]) -> bytes:
    """Minimal single-layer OCI archive for scan_tools tests."""
    import hashlib

    def blob(b):
        return "sha256:" + hashlib.sha256(b).hexdigest()

    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as lt:
        for name, (data, mode) in files.items():
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode = len(data), mode
            lt.addfile(ti, io.BytesIO(data))
    layer = layer_buf.getvalue()
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"User": "65532:65532"}}).encode()
    mf = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": blob(cfg), "size": len(cfg)}, "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": blob(layer), "size": len(layer)}]}).encode()
    idx = json.dumps({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": blob(mf), "size": len(mf)}]}).encode()
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for n, b in (("index.json", idx), ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("blobs/sha256/" + blob(mf)[7:], mf), ("blobs/sha256/" + blob(cfg)[7:], cfg), ("blobs/sha256/" + blob(layer)[7:], layer)):
            ti = tarfile.TarInfo(n)
            ti.size = len(b)
            t.addfile(ti, io.BytesIO(b))
    return out.getvalue()


def scan_tools(*args):
    return subprocess.run([sys.executable, "-I", str(ROOT / "scripts/scan_tools.py"), *args], capture_output=True, text=True)


class ScanTools(unittest.TestCase):
    def test_fscheck_clean_and_setuid_and_shell(self):
        with tempfile.TemporaryDirectory() as d:
            ok = Path(d) / "ok.tar"
            ok.write_bytes(oci_archive({"usr/local/bin/app": (b"x", 0o555)}))
            self.assertEqual(scan_tools("fscheck", str(ok)).returncode, 0)
            bad = Path(d) / "bad.tar"
            bad.write_bytes(oci_archive({"usr/local/bin/app": (b"x", 0o4755), "bin/sh": (b"x", 0o755)}))
            r = scan_tools("fscheck", str(bad))
            self.assertEqual(r.returncode, 1)
            self.assertIn("usr/local/bin/app: setuid/setgid bit set", r.stdout)
            self.assertIn("/bin/sh: shell or package manager present", r.stdout)

    def test_digests_reports_manifest_digest(self):
        with tempfile.TemporaryDirectory() as d:
            a = Path(d) / "a.tar"
            a.write_bytes(oci_archive({"x": (b"y", 0o444)}))
            out = json.loads(scan_tools("digests", str(a)).stdout)
            self.assertRegex(out["manifest_digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(out["architecture"], "amd64")

    def test_expiry_names_cve_and_date(self):
        with tempfile.TemporaryDirectory() as d:
            t, g = Path(d) / "t.yaml", Path(d) / "g.yaml"
            t.write_text("vulnerabilities:\n  - {id: CVE-2026-777, statement: s, expired_at: 2026-01-01}\n")
            g.write_text("ignore:\n  - {vulnerability: CVE-2026-777, reason: r}\n")
            r = scan_tools("expiry", "--trivy", str(t), "--grype", str(g), "--today", "2026-11-29")
            self.assertEqual(r.returncode, 1)
            self.assertIn("CVE-2026-777", r.stdout)
            self.assertIn("2026-01-01", r.stdout)
            self.assertEqual(scan_tools("expiry", "--trivy", str(t), "--grype", str(g), "--today", "2025-12-31").returncode, 0)


if __name__ == "__main__":
    unittest.main()
