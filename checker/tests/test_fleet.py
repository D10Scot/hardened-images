"""Tests for the scheduled fleet job: scripts/fleet.py decision logic and the shape of .github/workflows/fleet.yml.
Each wrong edit named `test_mutation_*` must redden the structural check it targets."""
from __future__ import annotations

import contextlib
import copy
import io
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("fleet", ROOT / "scripts" / "fleet.py")
fleet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fleet)

sys.path.insert(0, str(ROOT / "checker"))
import check  # noqa: E402

IMAGES = ["audiobookshelf", "sonarr", "radarr", "traefik"]


def repo(name, org="D10Scot", archived=False):
    return {"name": name, "full_name": f"{org}/{name}", "archived": archived}


# Shape sampled from GET /repos/D10Scot/hardened-images/issues on 2026-12-03: the list includes pull requests
# (key `pull_request` present), labels are objects with `name`, and the body can be null.
def issue(number, title, body="", labels=("fleet",), pr=False):
    d = {"number": number, "title": title, "body": body, "state": "open", "labels": [{"name": n} for n in labels]}
    if pr:
        d["pull_request"] = {"url": "x"}
    return d


def result(name, findings, ids=("C03", "C12")):
    return {"repo": name, "slug": f"D10Scot/{name}", "ids": list(ids), "findings": findings}


F12 = {"id": "C12", "file": "-", "line": 0, "message": "repository auto-merge is off"}
F03 = {"id": "C03", "file": ".github/workflows/build.yml", "line": 12, "message": "central SHA abc not found"}


class SelectTargets(unittest.TestCase):
    repos = [repo("audiobookshelf-hardened"), repo("sonarr-hardened"), repo("hardened-images"), repo("homelab"),
             repo("old-hardened", archived=True), repo("evil-hardened", org="Other"), repo("radarr-hardened")]

    def test_central_first_and_only_onboarded_image_repos_follow(self):
        s = fleet.select_targets(self.repos, {"D10Scot/sonarr-hardened", "D10Scot/audiobookshelf-hardened"})
        self.assertEqual([m["repo"] for m in s["include"]], ["hardened-images", "audiobookshelf-hardened", "sonarr-hardened"])
        self.assertEqual(s["not_onboarded"], ["radarr-hardened"])

    def test_central_is_judged_on_c12_only_with_its_required_check_and_images_on_c03_c04_c05_c12_online(self):
        m = fleet.select_targets(self.repos, {"D10Scot/sonarr-hardened"})["include"]
        self.assertEqual((m[0]["ids"], m[0]["online"], m[0]["required_checks"]), ("C12", "false", "ci / result"))
        self.assertEqual((m[1]["ids"], m[1]["online"], m[1]["required_checks"]), ("C03,C04,C05,C12", "true", ""))

    def test_foreign_owner_archived_and_non_suffix_repos_are_never_targets(self):
        s = fleet.select_targets(self.repos, {"D10Scot/evil-hardened", "Other/evil-hardened", "D10Scot/old-hardened", "D10Scot/homelab"})
        self.assertEqual([m["repo"] for m in s["include"]], ["hardened-images"])

    def test_nothing_onboarded_still_checks_central_and_lists_everyone_else(self):
        s = fleet.select_targets(self.repos, set())
        self.assertEqual(len(s["include"]), 1)
        self.assertEqual(s["not_onboarded"], ["audiobookshelf-hardened", "radarr-hardened", "sonarr-hardened"])


GOOD_REPO = {"allow_auto_merge": True, "allow_merge_commit": False, "allow_rebase_merge": False}
GOOD_RULESET = {"enforcement": "active", "target": "branch", "bypass_actors": [], "rules": [
    {"type": "required_status_checks", "parameters": {"strict_required_status_checks_policy": True, "required_status_checks": [{"context": "ci / result", "integration_id": 15368}]}},
    {"type": "pull_request"}, {"type": "non_fast_forward"}, {"type": "deletion"}, {"type": "required_linear_history"}]}


def run_c12(repo, ruleset, fake_only=False):
    rulesets = ruleset if isinstance(ruleset, list) else [ruleset]

    def fake(path, token):
        if path.endswith("/actions/permissions/workflow"):
            return {"default_workflow_permissions": "read"}
        if path.endswith("/rulesets"):
            return [{"id": i, "target": "branch"} for i in range(1, len(rulesets) + 1)]
        if "/rulesets/" in path:
            return rulesets[int(path.rsplit("/", 1)[1]) - 1]
        return repo
    if fake_only:
        return fake
    orig, c = check.api, check.Checker(ROOT, "D10Scot/x", check.dt.date(2026, 12, 4))
    check.api = fake
    try:
        c.c12("t", {"ci / result"})
    finally:
        check.api = orig
    return c.findings


def without(d, *keys):
    return {k: v for k, v in d.items() if k not in keys}


class C12Visibility(unittest.TestCase):
    """A read-only App token gets the merge settings and bypass_actors keys ABSENT: that is not drift and not a pass."""

    def test_full_visibility_and_good_settings_is_clean(self):
        self.assertEqual(run_c12(GOOD_REPO, GOOD_RULESET), [])

    def test_absent_keys_are_unverifiable_never_drift(self):
        f = run_c12(without(GOOD_REPO, "allow_auto_merge", "allow_merge_commit", "allow_rebase_merge"), without(GOOD_RULESET, "bypass_actors"))
        self.assertEqual(len(f), 3, f)
        self.assertTrue(all(x.get("kind") == "unverifiable" and x["message"].startswith("unverifiable:") for x in f), f)
        self.assertEqual(check.drift(f), 0)

    def test_present_and_bad_values_are_still_drift(self):
        bad = {"allow_auto_merge": False, "allow_merge_commit": True, "allow_rebase_merge": False}
        f = run_c12(bad, {**GOOD_RULESET, "bypass_actors": [{"actor_id": 5}]})
        self.assertEqual({x["message"] for x in f}, {"repository auto-merge is off", "merge commits or rebase merges are allowed; squash only is required", "ruleset has bypass actors"})
        self.assertTrue(all("kind" not in x for x in f))

    def test_one_hidden_and_one_bad_field_reports_both_kinds(self):
        f = run_c12({"allow_auto_merge": False}, without(GOOD_RULESET, "bypass_actors"))
        self.assertEqual(check.drift(f), 1)
        self.assertEqual(len(f) - check.drift(f), 2)


    def test_visible_bypass_is_never_masked_by_another_rulesets_hidden_field(self):
        for order in ([without(GOOD_RULESET, "bypass_actors"), {**GOOD_RULESET, "bypass_actors": [{"actor_id": 5}]}],
                      [{**GOOD_RULESET, "bypass_actors": [{"actor_id": 5}]}, without(GOOD_RULESET, "bypass_actors")]):
            f = run_c12(GOOD_REPO, order)
            self.assertEqual([x["message"] for x in f], ["ruleset has bypass actors"], f)

    def test_exit_code_is_1_for_drift_and_0_for_unverifiable_only(self):
        import os
        for repo, want in ((GOOD_REPO, 0), (without(GOOD_REPO, "allow_auto_merge"), 0), ({**GOOD_REPO, "allow_auto_merge": False}, 1)):
            orig, argv, env = check.api, sys.argv, dict(os.environ)
            check.api = run_c12(repo, without(GOOD_RULESET, "bypass_actors"), fake_only=True)
            sys.argv = ["check.py", "--repo", str(ROOT / "fixture"), "--slug", "D10Scot/hardened-images", "--rulesets", "--required-checks", "ci / result", "--format", "json"]
            os.environ["GH_TOKEN"] = "t"
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = check.main()
            finally:
                check.api, sys.argv = orig, argv
                os.environ.clear()
                os.environ.update(env)
            self.assertEqual(rc, want, repo)


class SplitFindings(unittest.TestCase):
    def test_unverifiable_is_split_from_drift_and_alone_opens_no_issue(self):
        raw = [F12, {"id": "C12", "file": "-", "line": 0, "message": "unverifiable: x", "kind": "unverifiable"}]
        drift, unver = fleet.split_findings(raw, {"C12"})
        self.assertEqual((len(drift), len(unver)), (1, 1))
        only = fleet.plan([{**result("sonarr-hardened", []), "unverifiable": unver}], ["sonarr-hardened"], [])
        self.assertEqual(only["actions"], [])

    def test_unverifiable_listed_in_body_and_summary_but_not_in_the_table(self):
        u = [{"id": "C12", "file": "-", "line": 0, "message": "unverifiable: bypass hidden", "kind": "unverifiable"}]
        b = fleet.issue_body("D10Scot/x", ["C12"], [F12], u)
        self.assertIn("Not verifiable", b)
        self.assertEqual(b.count("| C12 |"), 1)
        self.assertIn("bypass hidden", fleet.summary_text([{**result("x", []), "unverifiable": u}]))


class HasMarker(unittest.TestCase):
    def check(self, status, body):
        orig = fleet._get
        fleet._get = lambda path, token: (status, body)
        try:
            return fleet.has_marker("D10Scot/x-hardened", "t")
        finally:
            fleet._get = orig

    def test_file_is_onboarded_missing_and_directory_are_not(self):
        self.assertTrue(self.check(200, {"type": "file"}))
        self.assertFalse(self.check(404, None))
        self.assertFalse(self.check(200, [{"type": "file"}]))

    def test_an_api_refusal_is_an_error_not_a_quiet_not_onboarded(self):
        for st in (401, 403, 500):
            with self.assertRaises(fleet.FleetError):
                self.check(st, None)


class Filter(unittest.TestCase):
    def test_keeps_only_requested_ids_and_is_ordered(self):
        raw = [{"id": "C01", "file": "README.md", "line": 1, "message": "m"}, F12, F03]
        self.assertEqual([f["id"] for f in fleet.filter_findings(raw, {"C03", "C12"})], ["C03", "C12"])
        self.assertEqual([f["id"] for f in fleet.filter_findings(raw, {"C12"})], ["C12"])


class Plan(unittest.TestCase):
    def test_drift_with_no_issue_creates_one_titled_and_bodied_per_repo(self):
        p = fleet.plan([result("sonarr-hardened", [F12])], ["sonarr-hardened"], [])
        self.assertEqual(len(p["actions"]), 1)
        a = p["actions"][0]
        self.assertEqual((a["op"], a["title"]), ("create", "[fleet] sonarr-hardened"))
        self.assertIn("repository auto-merge is off", a["body"])
        self.assertIn("D10Scot/sonarr-hardened", a["body"])

    def test_drift_with_unchanged_issue_is_a_noop_and_changed_body_updates(self):
        body = fleet.issue_body("D10Scot/sonarr-hardened", ["C03", "C12"], [F12])
        same = [issue(7, "[fleet] sonarr-hardened", body.replace("\n", "\r\n"))]
        self.assertEqual(fleet.plan([result("sonarr-hardened", [F12])], ["sonarr-hardened"], same)["actions"], [])
        old = [issue(7, "[fleet] sonarr-hardened", "stale")]
        a = fleet.plan([result("sonarr-hardened", [F12, F03])], ["sonarr-hardened"], old)["actions"]
        self.assertEqual([(x["op"], x["number"]) for x in a], [("update", 7)])

    def test_clean_closes_the_existing_issue_with_a_comment_and_does_nothing_without_one(self):
        a = fleet.plan([result("sonarr-hardened", [])], ["sonarr-hardened"], [issue(7, "[fleet] sonarr-hardened")])["actions"]
        self.assertEqual([(x["op"], x["number"]) for x in a], [("close", 7)])
        self.assertIn("Clean", a[0]["comment"])
        self.assertEqual(fleet.plan([result("sonarr-hardened", [])], ["sonarr-hardened"], [])["actions"], [])

    def test_pull_requests_and_unlabelled_issues_with_the_same_title_are_not_ours(self):
        other = [issue(3, "[fleet] sonarr-hardened", pr=True), issue(4, "[fleet] sonarr-hardened", labels=())]
        a = fleet.plan([result("sonarr-hardened", [F12])], ["sonarr-hardened"], other)["actions"]
        self.assertEqual([x["op"] for x in a], ["create"])
        self.assertEqual(fleet.plan([result("sonarr-hardened", [])], ["sonarr-hardened"], other)["actions"], [])

    def test_issue_of_one_repo_is_never_touched_by_another_repos_result(self):
        a = fleet.plan([result("radarr-hardened", [])], ["radarr-hardened"], [issue(7, "[fleet] sonarr-hardened")])["actions"]
        self.assertEqual(a, [])

    def test_no_result_for_a_target_means_missing_and_the_issue_is_left_alone(self):
        p = fleet.plan([], ["sonarr-hardened"], [issue(7, "[fleet] sonarr-hardened")])
        self.assertEqual((p["actions"], p["missing"]), ([], ["sonarr-hardened"]))

    def test_duplicate_open_issues_keep_the_oldest_and_close_the_rest(self):
        body = fleet.issue_body("D10Scot/sonarr-hardened", ["C03", "C12"], [F12])
        dup = [issue(9, "[fleet] sonarr-hardened", body), issue(5, "[fleet] sonarr-hardened", body)]
        a = fleet.plan([result("sonarr-hardened", [F12])], ["sonarr-hardened"], dup)["actions"]
        self.assertEqual([(x["op"], x["number"]) for x in a], [("close", 9)])

    def test_body_escapes_table_breaking_characters(self):
        b = fleet.issue_body("D10Scot/x", ["C12"], [{"id": "C12", "file": "-", "line": 0, "message": "a | b\nc"}])
        self.assertIn("a \\| b c", b)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-I", str(ROOT / "scripts/fleet.py"), *args], capture_output=True, text=True)

    def test_filter_writes_the_result_file_and_rejects_non_json_checker_output(self):
        with tempfile.TemporaryDirectory() as d:
            raw, out = Path(d) / "raw.json", Path(d) / "r" / "x.json"
            raw.write_text(json.dumps([F12, {"id": "C01", "file": "README.md", "line": 1, "message": "m"}]))
            r = self.run_cli("filter", "--repo", "x", "--slug", "D10Scot/x", "--ids", "C12", "--input", str(raw), "--output", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual([f["id"] for f in json.loads(out.read_text())["findings"]], ["C12"])
            raw.write_text("checker: 3 finding(s)\n")
            r = self.run_cli("filter", "--repo", "x", "--slug", "D10Scot/x", "--ids", "C12", "--input", str(raw), "--output", str(out))
            self.assertEqual(r.returncode, 2)
            self.assertIn("is not JSON", r.stdout)

    def test_plan_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "res").mkdir()
            (d / "res" / "a.json").write_text(json.dumps(result("sonarr-hardened", [F12])))
            (d / "issues.json").write_text("[]")
            r = self.run_cli("plan", "--results", str(d / "res"), "--issues", str(d / "issues.json"), "--targets", "sonarr-hardened,radarr-hardened", "--output", str(d / "plan.json"))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            p = json.loads((d / "plan.json").read_text())
            self.assertEqual(([a["op"] for a in p["actions"]], p["missing"]), (["create"], ["radarr-hardened"]))


# ---------------------------------------------------------------- C04 and C05 on image repos (issue #27)
CALLERS = [f".github/workflows/{n}.yml" for n in ("build", "lint", "rescan")]
# git that cannot read this machine's or the runner's configuration (no identity, no signing, no hooks)
GIT_ENV = {"PATH": os.environ["PATH"], "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def git(d, *args) -> str:
    return subprocess.run(["git", "-C", str(d), *args], check=True, capture_output=True, text=True, env=GIT_ENV).stdout.strip()


class PinnedTemplates(unittest.TestCase):
    """A synthetic central repo: `old` (on main), `new` (main tip, lint template changed), `side` (never merged)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        c = cls.central = Path(cls.tmp.name) / "central"
        shutil.copytree(ROOT / "templates", c / "templates")
        git(c, "init", "-q", "-b", "main")
        cls.old = cls.commit("old")
        lint = c / "templates" / ".github/workflows/lint.yml"
        lint.write_text(lint.read_text() + "# changed on main\n")
        cls.new = cls.commit("new")
        git(c, "switch", "-q", "-c", "side", cls.old)
        lint.write_text(lint.read_text() + "# attacker template\n")
        cls.side = cls.commit("side")
        git(c, "switch", "-q", "main")
        git(c, "update-ref", "refs/remotes/origin/main", cls.new)
        shutil.rmtree(c / "templates")  # a second guard: nothing may come from the working tree

    @classmethod
    def commit(cls, msg):
        git(cls.central, "add", "-A")
        git(cls.central, "commit", "-q", "-m", msg)
        return git(cls.central, "rev-parse", "HEAD")

    def target(self, sha=None, at=None, **pins):
        """An image repo whose callers are rendered from the templates at `at` (default `sha`) and pin `sha`; pins={"lint": x} overrides one."""
        sha = sha or self.old
        d = Path(tempfile.mkdtemp(dir=self.tmp.name))
        shutil.copytree(ROOT / "fixture", d, dirs_exist_ok=True)
        for rel in CALLERS:
            body = git(self.central, "cat-file", "blob", f"{at or sha}:templates/{rel}") + "\n"
            pin = pins.get(Path(rel).stem, sha)
            (d / rel).write_text(body.replace("{{image}}", "whoami").replace("{{sha}}", pin).replace("{{tag}}", "v0.1.0"))
        return d

    def judged(self, d, central=None):
        """What the fleet would report: the real checker CLI, then the real filter with the image ids."""
        r = subprocess.run([sys.executable, "-I", str(ROOT / "checker/check.py"), "--repo", str(d), "--slug", "D10Scot/whoami-hardened",
                            "--format", "json", "--fleet-central", str(central or self.central)], capture_output=True, text=True, env=GIT_ENV)
        self.assertIn(r.returncode, (0, 1), r.stdout + r.stderr)
        return fleet.split_findings(json.loads(r.stdout), set(fleet.IMAGE_IDS))[0]

    def assertOne(self, found, cid, fragment):
        self.assertTrue(any(f["id"] == cid and fragment in f["message"] for f in found), f"expected {cid} {fragment!r}, got {found}")

    def test_faithful_callers_at_an_older_sha_are_clean_after_main_changed_a_template(self):
        self.assertEqual(self.judged(self.target(self.old)), [])
        self.assertEqual(self.judged(self.target(self.new)), [])

    def test_callers_are_compared_with_the_pinned_templates_not_newer_ones(self):
        self.assertOne(self.judged(self.target(self.old, at=self.new)), "C05", "differs from the canonical template")

    def test_drifted_caller_is_a_finding(self):
        d = self.target()
        p = d / CALLERS[2]
        p.write_text(p.read_text().replace("issues: write", "issues: write\n      actions: write"))
        found = self.judged(d)
        self.assertEqual([(f["id"], f["file"]) for f in found], [("C05", CALLERS[2])], found)

    def test_loosened_renovate_json_is_a_c04_finding(self):
        d = self.target()
        (d / "renovate.json").write_text(json.dumps({"extends": ["github>D10Scot/hardened-images//renovate/image#v0.1.0"], "automerge": True}))
        self.assertOne(self.judged(d), "C04", "automerge: true")

    def test_missing_renovate_json_or_caller_is_a_finding(self):
        for rel, cid, frag in (("renovate.json", "C04", "renovate.json is missing"), *((c, "C05", "caller workflow is missing") for c in CALLERS)):
            d = self.target()
            (d / rel).unlink()
            self.assertOne(self.judged(d), cid, frag)

    def test_sha_on_an_unmerged_branch_is_refused_even_though_its_templates_match(self):
        found = self.judged(self.target(self.side))
        self.assertOne(found, "C05", "not a commit reachable from central main")
        self.assertEqual(len(found), 1, found)

    def test_absent_sha_and_non_commit_object_are_refused(self):
        tree = git(self.central, "rev-parse", f"{self.old}^{{tree}}")
        git(self.central, "tag", "-f", "-a", "-m", "t", "annotated", self.old)
        for sha in ("1" * 40, tree, git(self.central, "rev-parse", "annotated")):
            found = self.judged(self.target(sha, at=self.old))
            self.assertOne(found, "C05", "not a commit reachable from central main")
            self.assertEqual(len(found), 1, found)

    def test_callers_pinning_different_shas_are_a_finding(self):
        for caller in ("lint", "rescan"):
            self.assertOne(self.judged(self.target(**{caller: self.new})), "C05", "callers pin different central SHAs")

    def test_malformed_pins_are_refused_before_git_sees_them(self):
        for ref in (self.old.upper(), self.old[:39], self.old + "0", self.old[:12], "main", "v0.1.0", self.old + "^", f'{self.old}"'):
            found = self.judged(self.target(lint=ref))
            self.assertOne(found, "C05", "not exactly 40 lowercase hex in lint.yml")

    def test_a_bad_pin_is_never_echoed(self):
        found = self.judged(self.target(lint="SECRET-TEXT"))
        self.assertOne(found, "C05", "not exactly 40 lowercase hex in lint.yml")
        self.assertNotIn("SECRET-TEXT", json.dumps([f for f in found if f["id"] == "C05"]))

    def test_central_head_on_a_side_branch_does_not_make_its_commits_reachable(self):
        git(self.central, "symbolic-ref", "HEAD", "refs/heads/side")  # as a dispatched branch run; the worktree is not touched
        self.addCleanup(git, self.central, "symbolic-ref", "HEAD", "refs/heads/main")
        self.assertOne(self.judged(self.target(self.side)), "C05", "not a commit reachable from central main")

    def link(self, d, rel, to=None):
        """Replace rel by a relative symlink; to=None moves the original aside, so the link resolves to faithful content."""
        p = d / rel
        if to is None:
            to = d / "moved" / rel
            to.parent.mkdir(parents=True, exist_ok=True)
            p.rename(to)
        else:
            p.unlink(missing_ok=True)
        p.symlink_to(os.path.relpath(to, p.parent))

    def test_a_symlinked_caller_is_a_finding_even_when_it_points_at_faithful_text(self):
        for rel in CALLERS:
            d = self.target()
            self.link(d, rel)
            found = self.judged(d)
            for cid in ("C03", "C05"):
                self.assertOne(found, cid, f"{rel} is a symlink")

    def test_a_symlinked_parent_directory_is_a_finding(self):
        for parent in (".github", ".github/workflows"):
            d = self.target()
            self.link(d, parent)
            found = self.judged(d)
            for cid in ("C03", "C05"):
                self.assertOne(found, cid, f"{parent} is a symlink")
            self.assertEqual(sum(f["id"] == "C05" and "is a symlink" in f["message"] for f in found), 3, found)

    def test_a_workflows_directory_linked_to_nothing_is_still_a_c03_finding(self):
        d = self.target()
        shutil.rmtree(d / ".github/workflows")
        (d / ".github/workflows").symlink_to("nowhere")
        self.assertOne(self.judged(d), "C03", ".github/workflows is a symlink")

    def test_a_symlinked_renovate_json_is_a_finding(self):
        d = self.target()
        self.link(d, "renovate.json")
        found = self.judged(d)
        self.assertOne(found, "C04", "renovate.json is a symlink")
        self.assertEqual(len(found), 1, found)

    def test_a_link_target_is_never_read(self):
        d = self.target()
        secret = d / "secret"  # stands in for /proc/self/environ
        secret.write_text("  uses: D10Scot/hardened-images/.github/workflows/x.yml@SECRET-TEXT\n  uses: evil/SECRET-TEXT@v1\n  uses: D10Scot/hardened-images/.github/workflows/x.yml@" + "c" * 40 + "\n")
        for rel in (CALLERS[1], ".github/workflows/extra.yml", "renovate.json"):
            self.link(d, rel, secret)
        orig, seen = check.api, []
        check.api = lambda path, token: seen.append(path) or {"status": "identical"}
        try:
            c = check.Checker(d, "D10Scot/whoami-hardened", check.dt.date(2026, 12, 4), self.central)
            c.c03(), c.c03_online("t"), c.c04(), c.c05()
        finally:
            check.api = orig
        self.assertNotIn("SECRET", json.dumps(c.findings), c.findings)
        links = sorted((f["id"], f["file"]) for f in c.findings if "is a symlink" in f["message"])
        self.assertEqual(links, [("C03", ".github/workflows/extra.yml"), ("C03", CALLERS[1]), ("C04", "renovate.json"), ("C05", CALLERS[1])], c.findings)
        self.assertFalse([p for p in seen if "c" * 40 in p], f"c03_online read a pin through a link: {seen}")
        self.assertEqual(len(seen), 3, seen)  # c03_online saw build.yml (two pins) and rescan.yml, neither link

    def test_oversized_target_text_cannot_make_an_issue_body_github_refuses(self):
        d = self.target()
        p = d / CALLERS[2]
        p.write_text(p.read_text() + "# " + "x" * 70_000 + "\n  uses: a/" + "y" * 70_000 + "@v1\n")
        found = self.judged(d)
        self.assertGreater(max(len(f["message"]) for f in found), 65536)  # the checker quotes it whole
        body = fleet.issue_body("D10Scot/whoami-hardened", list(fleet.IMAGE_IDS), found)
        self.assertLess(len(body), 2000, len(body))
        self.assertIn("(truncated)", body)

    def test_very_many_findings_are_cut_off_with_a_count(self):
        many = [{"id": "C03", "file": "f" * 400, "line": n, "message": "|" * 400} for n in range(500)]
        body = fleet.issue_body("D10Scot/x", ["C03"], many, [{"message": "unverifiable: kept"}])
        self.assertLess(len(body), 65536, len(body))
        self.assertRegex(body, r"\d+ more finding\(s\) omitted")
        self.assertIn("unverifiable: kept", body)

    def test_caller_without_a_central_pin_is_a_finding(self):
        d = self.target()
        (d / CALLERS[1]).write_text("name: lint\non: push\njobs: {}\n")
        self.assertOne(self.judged(d), "C05", "no central SHA pin")
        for rel in CALLERS:
            (d / rel).write_text("name: x\non: push\njobs: {}\n")
        self.assertEqual(sum("no central SHA pin" in f["message"] for f in self.judged(d)), 3)

    def test_unreadable_image_name_or_tag_is_a_finding_not_a_silent_pass(self):
        for a, b in (("with: { image: whoami }", "with: {}"), ("  # v0.1.0", "")):
            d = self.target()
            p = d / CALLERS[0]
            p.write_text(p.read_text().replace(a, b))
            self.assertOne(self.judged(d), "C05", "cannot read the image name")

    def test_template_absent_at_the_pinned_sha_is_a_finding(self):
        c = Path(tempfile.mkdtemp(dir=self.tmp.name))
        git(c, "init", "-q", "-b", "main")
        git(c, "commit", "-q", "--allow-empty", "-m", "no templates")
        sha = git(c, "rev-parse", "HEAD")
        git(c, "update-ref", "refs/remotes/origin/main", sha)
        d = self.target()
        for rel in CALLERS:
            (d / rel).write_text((d / rel).read_text().replace(self.old, sha))
        found = self.judged(d, central=c)
        self.assertEqual(sum("cannot be read at the pinned central SHA" in f["message"] for f in found), 3, f"expected 3 'cannot be read at the pinned central SHA' findings, got {found}")

    def test_an_unusable_central_checkout_crashes_with_exit_2_and_gives_no_verdict(self):
        shallow = Path(tempfile.mkdtemp(dir=self.tmp.name)) / "s"
        git(self.tmp.name, "clone", "-q", "--depth", "1", self.central.as_uri(), str(shallow))
        no_main = Path(tempfile.mkdtemp(dir=self.tmp.name))
        git(no_main, "init", "-q", "-b", "main")
        git(no_main, "commit", "-q", "--allow-empty", "-m", "x")
        for central, why in ((shallow, "shallow"), (no_main, "no refs/remotes/origin/main")):
            r = subprocess.run([sys.executable, "-I", str(ROOT / "checker/check.py"), "--repo", str(self.target()), "--format", "json",
                                "--fleet-central", str(central)], capture_output=True, text=True, env=GIT_ENV)
            self.assertEqual((r.returncode, r.stdout), (2, ""), r.stdout + r.stderr)
            self.assertIn(why, r.stderr)

    def test_without_the_flag_the_checker_behaves_as_before(self):
        d = self.target()
        (d / "renovate.json").unlink()
        (d / CALLERS[1]).unlink()
        c = check.Checker(d, "D10Scot/whoami-hardened", check.dt.date(2026, 12, 4))
        c.c04()
        c.c05()
        self.assertEqual([f for f in c.findings if "missing" in f["message"]], [])


# ---------------------------------------------------------------- workflow shape
APP_ACTION = "actions/create-github-app-token@"
APP_PERMS = {"permission-administration": "read", "permission-contents": "read", "permission-metadata": "read"}


def fleet_problems(doc: dict, text: str) -> list[str]:
    out = []
    on = doc.get(True) or doc.get("on") or {}  # PyYAML reads the key `on` as True
    if "schedule" not in on or "workflow_dispatch" not in on:
        out.append("triggers must be schedule and workflow_dispatch")
    if doc.get("permissions") != {}:
        out.append("top-level permissions must be {}")
    jobs = doc["jobs"]
    for jn, job in jobs.items():
        perms = job.get("permissions")
        if perms is None:
            out.append(f"{jn}: no job-level permissions")
            continue
        if any(v == "write" and k != "issues" for k, v in perms.items()):
            out.append(f"{jn}: grants a write scope other than issues: {perms}")
        if perms.get("issues") == "write" and jn != "report":
            out.append(f"{jn}: issues: write is only for the report job")
        if jn == "report" and perms.get("issues") != "write":
            out.append("report: needs issues: write")
        for st in job.get("steps") or []:
            u = str(st.get("uses", ""))
            if u and not re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u):
                out.append(f"{jn}: `{u}` is not pinned to a 40-hex SHA")
            if u.startswith("actions/checkout@") and (st.get("with") or {}).get("persist-credentials") is not False:
                out.append(f"{jn}: checkout without persist-credentials: false")
            if u.startswith(APP_ACTION):
                w = st.get("with") or {}
                if jn != "check":
                    out.append(f"{jn}: only the check job may mint an App token (discovery uses the public org listing, report holds issues: write)")
                if w.get("owner") != "D10Scot":
                    out.append(f"{jn}: App token must name owner D10Scot")
                if not str(w.get("client-id", "")).startswith("${{ secrets.FLEET_APP_CLIENT_ID"):
                    out.append(f"{jn}: client-id must come from secrets.FLEET_APP_CLIENT_ID")
                if "FLEET_APP_PRIVATE_KEY" not in str(w.get("private-key", "")):
                    out.append(f"{jn}: private-key must come from secrets.FLEET_APP_PRIVATE_KEY")
                perm = {k: v for k, v in w.items() if k.startswith("permission-")}
                if perm != APP_PERMS:
                    out.append(f"{jn}: App token permissions {perm} != {APP_PERMS}")
                if jn == "check" and w.get("repositories") != "${{ matrix.repo }}":
                    out.append("check: App token must be scoped to the matrix repo")
    steps = jobs["discover"]["steps"]
    pre = [i for i, s in enumerate(steps) if "FLEET_APP_PRIVATE_KEY" in str((s.get("env") or {}).values()) and "run" in s]
    if not pre:
        out.append("discover: the secrets preflight is missing (the run must fail loudly, before any matrix job, when the App secrets are absent)")
    elif "exit 1" not in steps[pre[0]]["run"] or "::error::" not in steps[pre[0]]["run"] or "FLEET_APP_CLIENT_ID" not in steps[pre[0]]["run"]:
        out.append("discover: the preflight must fail with a named ::error::")
    check_steps = jobs["check"].get("steps") or []
    central = [s.get("with") or {} for s in check_steps if str(s.get("uses", "")).startswith("actions/checkout@") and (s.get("with") or {}).get("path") == "central"]
    if len(central) != 1 or central[0].get("fetch-depth") != 0:
        out.append("check: the central checkout needs fetch-depth: 0 (C05 reads templates at older pinned SHAs)")
    if not any("--fleet-central central" in s.get("run", "") for s in check_steps):
        out.append("check: the checker must run with --fleet-central central, or C05 judges against main's templates")
    if "${{" in "\n".join(s.get("run", "") for j in jobs.values() for s in j.get("steps") or []):
        out.append("a run: block interpolates ${{ }} directly; pass it through env")
    return out


class FleetWorkflow(unittest.TestCase):
    path = ROOT / ".github/workflows/fleet.yml"
    text = path.read_text()
    doc = yaml.safe_load(text)

    def mutated(self, fn):
        d = copy.deepcopy(self.doc)
        fn(d)
        return fleet_problems(d, self.text)

    def test_result_gate_needs_every_job(self):
        self.assertEqual(set(self.doc["jobs"]["result"]["needs"]), {"discover", "check", "report"})

    def test_workflow_is_clean(self):
        self.assertEqual(fleet_problems(self.doc, self.text), [])

    def test_job_graph_and_issue_label(self):
        self.assertEqual(set(self.doc["jobs"]), {"discover", "check", "report", "result"})
        self.assertIn("labels: ['fleet']", self.text)
        self.assertIn("cancelled()", self.doc["jobs"]["report"]["if"])

    def test_mutation_top_level_permissions_removed(self):
        self.assertTrue(any("top-level" in p for p in self.mutated(lambda d: d.pop("permissions"))))

    def test_mutation_issues_write_on_check_job(self):
        self.assertTrue(any("only for the report job" in p for p in self.mutated(lambda d: d["jobs"]["check"]["permissions"].update(issues="write"))))

    def test_mutation_contents_write_on_discover(self):
        self.assertTrue(any("write scope other than issues" in p for p in self.mutated(lambda d: d["jobs"]["discover"]["permissions"].update(contents="write"))))

    def test_mutation_app_token_unscoped_in_check(self):
        def m(d):
            for s in d["jobs"]["check"]["steps"]:
                if str(s.get("uses", "")).startswith(APP_ACTION):
                    s["with"].pop("repositories")
        self.assertTrue(any("scoped to the matrix repo" in p for p in self.mutated(m)))

    def test_mutation_app_gets_write_permission(self):
        def m(d):
            for s in d["jobs"]["check"]["steps"]:
                if str(s.get("uses", "")).startswith(APP_ACTION):
                    s["with"]["permission-administration"] = "write"
        self.assertTrue(any("permissions" in p and "!=" in p for p in self.mutated(m)))

    def test_mutation_discover_mints_an_app_token(self):
        def m(d):
            d["jobs"]["discover"]["steps"].append(copy.deepcopy(d["jobs"]["check"]["steps"][2]))
        self.assertTrue(any("discover: only the check job" in p for p in self.mutated(m)))

    def test_mutation_action_pinned_to_tag(self):
        def m(d):
            d["jobs"]["check"]["steps"][2]["uses"] = "actions/create-github-app-token@v3"
        self.assertTrue(any("not pinned" in p for p in self.mutated(m)))

    def test_mutation_checkout_persists_credentials(self):
        def m(d):
            d["jobs"]["check"]["steps"][3]["with"]["persist-credentials"] = True
        self.assertTrue(any("persist-credentials" in p for p in self.mutated(m)))

    def test_mutation_preflight_removed_or_made_silent(self):
        def gone(d):
            d["jobs"]["discover"]["steps"] = [s for s in d["jobs"]["discover"]["steps"] if "FLEET_APP_PRIVATE_KEY" not in str((s.get("env") or {}).values()) or "uses" in s]
        self.assertTrue(any("preflight" in p for p in self.mutated(gone)))

        def silent(d):
            for s in d["jobs"]["discover"]["steps"]:
                if "run" in s and "FLEET_APP_PRIVATE_KEY" in str((s.get("env") or {}).values()):
                    s["run"] = s["run"].replace("exit 1", "exit 0")
        self.assertTrue(any("named ::error::" in p for p in self.mutated(silent)))

    def test_mutation_report_mints_an_app_token(self):
        def m(d):
            d["jobs"]["report"]["steps"].append(copy.deepcopy(d["jobs"]["check"]["steps"][2]))
        self.assertTrue(any("report: only the check job" in p for p in self.mutated(m)))

    def test_mutation_central_checkout_shallow(self):
        def m(d):
            for s in d["jobs"]["check"]["steps"]:
                if (s.get("with") or {}).get("path") == "central":
                    s["with"].pop("fetch-depth")
        self.assertTrue(any("fetch-depth: 0" in p for p in self.mutated(m)))

    def test_mutation_fleet_central_flag_dropped(self):
        def m(d):
            for s in d["jobs"]["check"]["steps"]:
                if "run" in s:
                    s["run"] = s["run"].replace(" --fleet-central central", "")
        self.assertTrue(any("--fleet-central central, or C05" in p for p in self.mutated(m)))

    def test_mutation_expression_in_run_is_flagged(self):
        def m(d):
            d["jobs"]["check"]["steps"][-2]["run"] = 'echo "${{ matrix.slug }}"'
        self.assertTrue(any("interpolates" in p for p in self.mutated(m)))


if __name__ == "__main__":
    unittest.main()
