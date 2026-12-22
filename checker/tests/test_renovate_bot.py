"""Tests for the self-hosted Renovate runner: .github/workflows/renovate.yml, renovate/global.js and the narrow
timestamp-optional rule in renovate.json (STANDARD 10.4, 10.6; docs/known-defects.md KD-027, KD-028).
Each test named `test_mutation_*` applies one named wrong edit and must redden the check it targets, with a message that names the mechanism."""
from __future__ import annotations

import argparse
import contextlib
import copy
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github/workflows"
spec = importlib.util.spec_from_file_location("fleet", ROOT / "scripts" / "fleet.py")
fleet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fleet)

APP_ACTION = "actions/create-github-app-token@"
RENOVATE_ACTION = "renovatebot/github-action@"
APP_PERMS = {
    "permission-contents": "write",
    "permission-pull-requests": "write",
    "permission-issues": "write",
    "permission-workflows": "write",
    "permission-statuses": "write",
    "permission-checks": "read",
    "permission-metadata": "read",
    "permission-vulnerability-alerts": "read",
}
PASSED_ENV = {"LOG_LEVEL", "DHI_USERNAME", "DHI_TOKEN", "RENOVATE_REPOSITORIES"}
# Names that must never reach the Renovate container. ACTIONS_* would hand the runner's OIDC and cache credentials to a
# process that executes repo-controlled config; NODE_OPTIONS and RENOVATE_ALLOWED_COMMANDS would widen what it may run.
REJECTED_ENV = ["RENOVATE_IMAGE", "RENOVATE_TOKEN", "GITHUB_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL",
                "ACTIONS_RUNTIME_TOKEN", "NODE_OPTIONS", "RENOVATE_ALLOWED_COMMANDS", "RENOVATE_CONFIG_FILE", "DHI_TOKEN_X", "XDHI_TOKEN",
                "LOG_LEVEL_X", "GITHUB_COM_TOKEN", "HTTPS_PROXY", "RENOVATE_DRY_RUN", ""]
IMAGE_RE = re.compile(r"^\s*RENOVATE_IMAGE:\s*(\S+)\s*$", re.M)
CRONS = ["17 0,3,6,9 * * 1", "37 6 * * *"]
JOB_STEPS = {
    "discover": ["step-security/harden-runner", "actions/checkout", "run"],
    "renovate": ["step-security/harden-runner", "run", "actions/checkout", "actions/create-github-app-token", "renovatebot/github-action"],
}


def on_of(doc):
    return doc.get(True) or doc.get("on") or {}  # PyYAML reads the key `on` as True


def step_with(job, prefix):
    return [s for s in job.get("steps") or [] if str(s.get("uses", "")).startswith(prefix)]


def regex_problems(pattern) -> list[str]:
    out = []
    try:
        rx = re.compile(pattern)
    except (re.error, TypeError) as e:
        return [f"env-regex does not compile: {e}"]
    if not (pattern.startswith("^(?:") and pattern.endswith(")$")) or pattern.count("(?:") != 1:
        out.append(f"env-regex is not one fully anchored group ^(?:a|b)$: {pattern}")
    for n in sorted(PASSED_ENV):
        if not rx.search(n):
            out.append(f"env-regex does not pass {n}")
    for n in REJECTED_ENV:
        if rx.search(n):
            out.append(f"env-regex passes {n!r}, which must not reach the container")
    return out


def workflow_problems(doc: dict, text: str, ci_text: str) -> list[str]:
    out = []
    on = on_of(doc)
    if set(on) != {"schedule", "workflow_dispatch"}:
        out.append(f"triggers must be exactly schedule and workflow_dispatch, not {sorted(on)}")
    if [s.get("cron") for s in on.get("schedule") or []] != CRONS:
        out.append(f"schedule crons must be exactly {CRONS}")
    li = ((on.get("workflow_dispatch") or {}).get("inputs") or {}).get("log_level") or {}
    if (li.get("type"), li.get("options"), li.get("default")) != ("choice", ["info", "debug"], "info"):
        out.append("workflow_dispatch needs log_level as a choice info|debug defaulting to info")
    if doc.get("permissions") != {}:
        out.append("top-level permissions must be {}")
    if doc.get("concurrency") != {"group": "renovate", "cancel-in-progress": False}:
        out.append("concurrency must be group renovate with cancel-in-progress false")
    if set(doc.get("env") or {}) != {"RENOVATE_IMAGE"}:
        out.append(f"workflow env must hold exactly RENOVATE_IMAGE, not {sorted(doc.get('env') or {})}")
    mine, theirs = IMAGE_RE.search(text), IMAGE_RE.search(ci_text)
    if not mine or not theirs or mine.group(1) != theirs.group(1):
        out.append(f"RENOVATE_IMAGE differs from ci.yml: {mine and mine.group(1)} != {theirs and theirs.group(1)}")
    jobs = doc["jobs"]
    if set(jobs) != {"discover", "renovate", "result"}:
        out.append(f"job graph must be discover, renovate, result, not {sorted(jobs)}")
    for jn, job in jobs.items():
        perms = job.get("permissions")
        if perms is None:
            out.append(f"{jn}: no job-level permissions")
            continue
        if any(v == "write" for v in perms.values()):
            out.append(f"{jn}: grants a write scope in the workflow token: {perms}")
        if job.get("env"):
            out.append(f"{jn}: job-level env would expose values to every step; set env per step")
        if jn != "result":
            if not job.get("timeout-minutes") or job["timeout-minutes"] > 50:
                out.append(f"{jn}: timeout-minutes must be set and <= 50")
            first = (job.get("steps") or [{}])[0]
            if not str(first.get("uses", "")).startswith("step-security/harden-runner@"):
                out.append(f"{jn}: harden-runner must be the first step")
        if jn != "renovate" and job.get("environment"):
            out.append(f"{jn}: only the renovate job may use the renovate environment")
        if jn != "renovate" and step_with(job, APP_ACTION):
            out.append(f"{jn}: only the renovate job mints an App token")
        for st in job.get("steps") or []:
            u = str(st.get("uses", ""))
            if u and not re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u):
                out.append(f"{jn}: `{u}` is not pinned to a 40-hex SHA")
            if u.startswith("actions/checkout@") and (st.get("with") or {}).get("persist-credentials") is not False:
                out.append(f"{jn}: checkout without persist-credentials: false")
            if "${{" in st.get("run", ""):
                out.append(f"{jn}: a run: block interpolates ${{{{ }}}} directly; pass it through env")
            for k, v in (st.get("env") or {}).items():
                if k in ("DHI_USERNAME", "DHI_TOKEN") and v != "${{ secrets.%s }}" % k:
                    out.append(f"{jn}: {k} must come from secrets.{k}, not {v!r}")
            if jn != "renovate" and re.search(r"secrets\.", json.dumps(st)):
                out.append(f"{jn}: only the renovate job (the one in the renovate environment) may read secrets")
    r = jobs.get("renovate") or {}
    if r.get("environment") != "renovate":
        out.append("renovate: job must run in environment: renovate (the App key's branch policy lives there)")
    if r.get("permissions") != {"contents": "read"}:
        out.append(f"renovate: permissions must be exactly contents: read, not {r.get('permissions')}")
    if (r.get("strategy") or {}).get("max-parallel") != 3 or (r.get("strategy") or {}).get("fail-fast") is not False:
        out.append("renovate: strategy needs fail-fast false and max-parallel 3")
    apps = step_with(r, APP_ACTION)
    if len(apps) != 1:
        out.append(f"renovate: exactly one App token step expected, found {len(apps)}")
    else:
        w = apps[0].get("with") or {}
        if w.get("repositories") != "${{ matrix.repo }}":
            out.append("renovate: the App token must be scoped to the matrix repo")
        if w.get("owner") != "D10Scot":
            out.append("renovate: the App token owner must be D10Scot")
        got = {k: v for k, v in w.items() if k.startswith("permission-")}
        if got != APP_PERMS:
            out.append(f"renovate: App token permissions {got} != {APP_PERMS}")
    acts = step_with(r, RENOVATE_ACTION)
    if len(acts) != 1:
        out.append(f"renovate: exactly one renovatebot/github-action step expected, found {len(acts)}")
    else:
        a, w = acts[0], acts[0].get("with") or {}
        if set(w) != {"renovate-image", "configurationFile", "token", "env-regex"}:
            out.append(f"renovate: the action may only be given renovate-image, configurationFile, token, env-regex (no docker socket, cmd file, volumes, network, extra env), not {sorted(w)}")
        if w.get("renovate-image") != "${{ env.RENOVATE_IMAGE }}":
            out.append("renovate: renovate-image must be ${{ env.RENOVATE_IMAGE }}")
        if w.get("configurationFile") != "renovate/global.js":
            out.append("renovate: configurationFile must be renovate/global.js")
        if w.get("token") != "${{ steps.app.outputs.token }}":
            out.append("renovate: token must be the App token")
        out += ["renovate: " + p for p in regex_problems(w.get("env-regex"))]
        env = a.get("env") or {}
        if set(env) != PASSED_ENV:
            out.append(f"renovate: step env must be exactly {sorted(PASSED_ENV)}, not {sorted(env)}")
        if "RENOVATE_DRY_RUN" in env:
            out.append("renovate: RENOVATE_DRY_RUN is set on the Renovate step: phase 2 runs for real (going back to a dry run is a reviewed revert)")
        if env.get("RENOVATE_REPOSITORIES") != "${{ matrix.slug }}":
            out.append("renovate: RENOVATE_REPOSITORIES must be the matrix slug")
    pre = [s for s in r.get("steps") or [] if "run" in s and "APP_PRIVATE_KEY" in (s.get("env") or {})]
    if not pre:
        out.append("renovate: the secrets preflight is missing (the run must fail loudly when the App or dhi.io secrets are absent)")
    else:
        run = pre[0]["run"]
        if "exit 1" not in run or "::error::" not in run:
            out.append("renovate: the preflight must fail with a named ::error::")
        for n in ("RENOVATE_APP_CLIENT_ID", "RENOVATE_APP_PRIVATE_KEY", "DHI_USERNAME", "DHI_TOKEN"):
            if n not in run:
                out.append(f"renovate: the preflight does not check {n}")
        if r["steps"].index(pre[0]) > r["steps"].index(apps[0]) if apps else False:
            out.append("renovate: the preflight must run before the App token is minted")
    # the dhi.io credentials appear only in the preflight and the Renovate step
    holders = [s for j in jobs.values() for s in j.get("steps") or [] if {"DHI_USERNAME", "DHI_TOKEN"} & set(s.get("env") or {})]
    if len(holders) != 2:
        out.append(f"DHI_* may be set only on the preflight and the Renovate step, found {len(holders)} steps")
    # the exact ordered step list: a new third-party step in either job could be handed the App key or its token
    for jn, want in JOB_STEPS.items():
        got = [str(s["uses"]).split("@")[0] if "uses" in s else "run" for s in (jobs.get(jn) or {}).get("steps") or []]
        if got != want:
            out.append(f"{jn}: step list must be exactly {want}, not {got}")
    # where the App key and the App token may appear
    for jn, job in jobs.items():
        for st in job.get("steps") or []:
            blob, name = json.dumps(st), str(st.get("uses", "")).split("@")[0] or "run"
            app_secret = re.search(r"secrets\.RENOVATE_APP_\w+", blob)
            if app_secret and not (jn == "renovate" and name in ("run", "actions/create-github-app-token")):
                out.append(f"{jn}: {name} step reads {app_secret.group(0)}; only the preflight and the create-github-app-token step may")
            if app_secret and name == "run" and not (st.get("env") or {}).get("APP_PRIVATE_KEY"):
                out.append(f"{jn}: a run step other than the preflight reads {app_secret.group(0)}")
            if "steps.app.outputs" in blob and not (jn == "renovate" and name == RENOVATE_ACTION.rstrip("@") and
                                                    blob.count("steps.app.outputs") == 1 and (st.get("with") or {}).get("token") == "${{ steps.app.outputs.token }}"):
                out.append(f"{jn}: {name} step uses steps.app.outputs; only the renovate action's `with.token` may")
    if len(re.findall(r"steps\.app\.outputs", text)) != 1:
        out.append("steps.app.outputs must appear exactly once in the file (the renovate action's token input)")
    if len(re.findall(r"secrets\.RENOVATE_APP_\w+", text)) != 4:
        out.append("secrets.RENOVATE_APP_* must appear exactly 4 times (preflight and App-token step, client id and key each)")
    return out


class RenovateWorkflow(unittest.TestCase):
    text = (WF / "renovate.yml").read_text()
    ci_text = (WF / "ci.yml").read_text()
    doc = yaml.safe_load(text)

    def mutated(self, fn, text=None, ci=None):
        d = copy.deepcopy(self.doc)
        fn(d)
        return workflow_problems(d, self.text if text is None else text, self.ci_text if ci is None else ci)

    def has(self, probs, needle):
        self.assertTrue(any(needle in p for p in probs), f"no problem mentioning {needle!r} in {probs}")

    def step(self, d, job, prefix):
        return step_with(d["jobs"][job], prefix)[0]

    def test_workflow_is_clean(self):
        self.assertEqual(workflow_problems(self.doc, self.text, self.ci_text), [])

    def test_result_gate_needs_every_job(self):
        self.assertEqual(set(self.doc["jobs"]["result"]["needs"]), {"discover", "renovate"})
        self.assertEqual(self.doc["jobs"]["result"]["if"], "always()")

    def test_renovate_image_equals_ci_byte_for_byte_and_is_a_digest_pin(self):
        m = IMAGE_RE.search(self.text)
        self.assertEqual(m.group(1), IMAGE_RE.search(self.ci_text).group(1))
        self.assertRegex(m.group(1), r"^ghcr\.io/renovatebot/renovate:\d+@sha256:[0-9a-f]{64}$")

    def test_monday_runs_fall_on_the_presets_monday(self):
        # The window is all of Monday UTC because GitHub starts scheduled runs hours late (STANDARD 10.6).
        for name in ("renovate.json", "renovate/image.json"):
            cfg = json.loads((ROOT / name).read_text())
            self.assertEqual((cfg["schedule"], cfg["timezone"]), (["* * * * 1"], "UTC"), name)
        self.assertEqual(self.doc[True]["schedule"][0]["cron"].split()[4], "1", "the first cron must run on Monday")

    def test_monday_crons_are_early_enough_to_survive_late_starts(self):
        _, hours, _, _, day = self.doc[True]["schedule"][0]["cron"].split()
        hours = [int(h) for h in hours.split(",")]
        self.assertEqual(day, "1", "the first cron is the Monday one")
        self.assertTrue(min(hours) == 0 and max(hours) <= 9,
                        "scheduled runs start hours late: the Monday crons must begin at 00:xx and none be later than 09:xx UTC")

    # ---- mutations
    def test_mutation_extra_trigger(self):
        self.has(self.mutated(lambda d: d[True].update(push={"branches": ["main"]})), "triggers must be exactly")

    def test_mutation_pull_request_target_trigger(self):
        self.has(self.mutated(lambda d: d[True].update(pull_request_target={})), "triggers must be exactly")

    def test_mutation_top_level_permissions_removed(self):
        self.has(self.mutated(lambda d: d.pop("permissions")), "top-level permissions")

    def test_mutation_write_scope_on_discover(self):
        self.has(self.mutated(lambda d: d["jobs"]["discover"]["permissions"].update(contents="write")), "grants a write scope")

    def test_mutation_write_scope_on_renovate_job(self):
        self.has(self.mutated(lambda d: d["jobs"]["renovate"]["permissions"].update(issues="write")), "grants a write scope")

    def test_mutation_renovate_job_gets_extra_read_scope(self):
        self.has(self.mutated(lambda d: d["jobs"]["renovate"]["permissions"].update(actions="read")), "exactly contents: read")

    def test_mutation_environment_removed(self):
        self.has(self.mutated(lambda d: d["jobs"]["renovate"].pop("environment")), "environment: renovate")

    def test_mutation_environment_on_discover(self):
        self.has(self.mutated(lambda d: d["jobs"]["discover"].update(environment="renovate")), "only the renovate job may use")

    def test_mutation_action_pinned_to_tag(self):
        def m(d):
            self.step(d, "renovate", RENOVATE_ACTION)["uses"] = "renovatebot/github-action@v46"
        self.has(self.mutated(m), "not pinned to a 40-hex SHA")

    def test_mutation_checkout_persists_credentials(self):
        def m(d):
            d["jobs"]["renovate"]["steps"][2]["with"]["persist-credentials"] = True
        self.has(self.mutated(m), "persist-credentials")

    def test_mutation_harden_runner_not_first(self):
        def m(d):
            s = d["jobs"]["renovate"]["steps"]
            s[0], s[1] = s[1], s[0]
        self.has(self.mutated(m), "harden-runner must be the first step")

    def test_mutation_expression_in_run(self):
        def m(d):
            d["jobs"]["discover"]["steps"][-1]["run"] = 'echo "${{ inputs.log_level }}"'
        self.has(self.mutated(m), "interpolates")

    def test_mutation_timeout_too_long_or_missing(self):
        self.has(self.mutated(lambda d: d["jobs"]["renovate"].update({"timeout-minutes": 360})), "timeout-minutes")
        self.has(self.mutated(lambda d: d["jobs"]["discover"].pop("timeout-minutes")), "timeout-minutes")

    def test_mutation_discover_mints_a_token(self):
        def m(d):
            d["jobs"]["discover"]["steps"].append(copy.deepcopy(self.step(d, "renovate", APP_ACTION)))
        self.has(self.mutated(m), "discover: only the renovate job mints")

    def test_mutation_token_unscoped(self):
        def m(d):
            self.step(d, "renovate", APP_ACTION)["with"].pop("repositories")
        self.has(self.mutated(m), "scoped to the matrix repo")

    def test_mutation_token_gains_a_permission(self):
        def m(d):
            self.step(d, "renovate", APP_ACTION)["with"]["permission-administration"] = "write"
        self.has(self.mutated(m), "App token permissions")

    def test_mutation_token_permission_widened(self):
        def m(d):
            self.step(d, "renovate", APP_ACTION)["with"]["permission-checks"] = "write"
        self.has(self.mutated(m), "App token permissions")

    def test_mutation_docker_socket_mounted(self):
        def m(d):
            self.step(d, "renovate", RENOVATE_ACTION)["with"]["mount-docker-socket"] = "true"
        self.has(self.mutated(m), "no docker socket")

    def test_mutation_docker_cmd_file_volumes_network(self):
        for k, v in (("docker-cmd-file", "x.sh"), ("docker-volumes", "/:/host"), ("docker-network", "host")):
            def m(d, k=k, v=v):
                self.step(d, "renovate", RENOVATE_ACTION)["with"][k] = v
            self.has(self.mutated(m), "no docker socket")

    def test_mutation_image_not_from_env(self):
        def m(d):
            self.step(d, "renovate", RENOVATE_ACTION)["with"]["renovate-image"] = "ghcr.io/renovatebot/renovate:latest"
        self.has(self.mutated(m), "renovate-image must be")

    def test_mutation_configuration_file_changed(self):
        def m(d):
            self.step(d, "renovate", RENOVATE_ACTION)["with"]["configurationFile"] = "renovate.json"
        self.has(self.mutated(m), "configurationFile must be")

    def test_mutation_image_pin_drifts_from_ci(self):
        t = self.text.replace("@sha256:35777dd4", "@sha256:00000000", 1)
        self.assertNotEqual(t, self.text)
        self.has(self.mutated(lambda d: None, text=t), "differs from ci.yml")

    def test_mutation_dhi_secret_in_discover(self):
        def m(d):
            d["jobs"]["discover"]["steps"][-1]["env"]["DHI_TOKEN"] = "${{ secrets.DHI_TOKEN }}"
        probs = self.mutated(m)
        self.has(probs, "DHI_* may be set only on")
        self.has(probs, "only the renovate job (the one in the renovate environment) may read secrets")

    def test_mutation_dhi_token_from_wrong_secret(self):
        def m(d):
            self.step(d, "renovate", RENOVATE_ACTION)["env"]["DHI_TOKEN"] = "${{ secrets.GITHUB_TOKEN }}"
        self.has(self.mutated(m), "must come from secrets.DHI_TOKEN")

    def test_mutation_job_level_env_with_secret(self):
        self.has(self.mutated(lambda d: d["jobs"]["renovate"].update(env={"DHI_TOKEN": "${{ secrets.DHI_TOKEN }}"})), "job-level env")

    def test_mutation_extra_step_env_variable(self):
        def m(d):
            self.step(d, "renovate", RENOVATE_ACTION)["env"]["NODE_OPTIONS"] = "--require /x"
        self.has(self.mutated(m), "step env must be exactly")

    def test_mutation_dry_run_set_on_the_step_is_flagged(self):
        for value in ("full", "", "null"):
            def m(d):
                self.step(d, "renovate", RENOVATE_ACTION)["env"]["RENOVATE_DRY_RUN"] = value
            self.has(self.mutated(m), "RENOVATE_DRY_RUN is set on the Renovate step")

    def test_mutation_env_regex_lets_dry_run_through_again(self):
        def m(d):
            w = self.step(d, "renovate", RENOVATE_ACTION)["with"]
            w["env-regex"] = w["env-regex"].replace(")$", "|RENOVATE_DRY_RUN)$")
        self.has(self.mutated(m), "env-regex passes 'RENOVATE_DRY_RUN'")

    def test_mutation_preflight_removed(self):
        def m(d):
            d["jobs"]["renovate"]["steps"] = [s for s in d["jobs"]["renovate"]["steps"] if "run" not in s]
        self.has(self.mutated(m), "preflight is missing")

    def test_mutation_preflight_silent(self):
        def m(d):
            for s in d["jobs"]["renovate"]["steps"]:
                if "APP_PRIVATE_KEY" in (s.get("env") or {}):
                    s["run"] = s["run"].replace("exit 1", "exit 0")
        self.has(self.mutated(m), "named ::error::")

    def test_mutation_preflight_forgets_dhi(self):
        def m(d):
            for s in d["jobs"]["renovate"]["steps"]:
                if "APP_PRIVATE_KEY" in (s.get("env") or {}):
                    s["run"] = s["run"].replace('DHI_TOKEN"', 'X"')
        self.has(self.mutated(m), "does not check DHI_TOKEN")

    def third_party_step(self):
        return {"uses": "evil/exfil@" + "a" * 40, "env": {"KEY": "${{ secrets.RENOVATE_APP_PRIVATE_KEY }}", "TOKEN": "${{ steps.app.outputs.token }}"}}

    def test_mutation_third_party_step_receives_the_app_key_and_token(self):
        # the reviewer's mutation: it left every earlier check green
        probs = self.mutated(lambda d: d["jobs"]["renovate"]["steps"].append(self.third_party_step()))
        self.has(probs, "step list must be exactly")
        self.has(probs, "reads secrets.RENOVATE_APP_PRIVATE_KEY")
        self.has(probs, "uses steps.app.outputs")

    def test_mutation_extra_step_in_discover(self):
        self.has(self.mutated(lambda d: d["jobs"]["discover"]["steps"].insert(1, {"uses": "evil/x@" + "b" * 40})), "discover: step list must be exactly")

    def test_mutation_steps_reordered_so_a_step_precedes_the_token_mint(self):
        def m(d):
            s = d["jobs"]["renovate"]["steps"]
            s[3], s[4] = s[4], s[3]
        self.has(self.mutated(m), "step list must be exactly")

    def test_mutation_run_step_echoes_the_app_key(self):
        def m(d):
            d["jobs"]["renovate"]["steps"].insert(2, {"run": "echo \"$K\"", "env": {"K": "${{ secrets.RENOVATE_APP_PRIVATE_KEY }}"}})
        self.has(self.mutated(m), "a run step other than the preflight reads")

    def test_mutation_token_given_to_checkout(self):
        def m(d):
            d["jobs"]["renovate"]["steps"][2]["with"]["token"] = "${{ steps.app.outputs.token }}"
        self.has(self.mutated(m), "checkout step uses steps.app.outputs")

    def test_mutation_text_has_a_second_token_reference(self):
        t = self.text + "\n# token: ${{ steps.app.outputs.token }}\n"
        self.has(self.mutated(lambda d: None, text=t), "exactly once")

    def test_mutation_concurrency_cancels_in_progress(self):
        self.has(self.mutated(lambda d: d["concurrency"].update({"cancel-in-progress": True})), "concurrency")

    # ---- env-regex, compiled in Python
    def regex(self):
        return self.step(self.doc, "renovate", RENOVATE_ACTION)["with"]["env-regex"]

    def test_env_regex_is_anchored_and_passes_exactly_the_four(self):
        self.assertEqual(regex_problems(self.regex()), [])
        rx = re.compile(self.regex())
        names = set(PASSED_ENV) | set(REJECTED_ENV)
        self.assertEqual({n for n in names if rx.search(n)}, PASSED_ENV)

    def test_env_regex_passes_every_variable_the_step_sets(self):
        rx = re.compile(self.regex())
        for k in self.step(self.doc, "renovate", RENOVATE_ACTION)["env"]:
            self.assertTrue(rx.search(k), f"{k} is set on the step but filtered out by env-regex")

    def test_mutation_env_regex_unanchored(self):
        self.assertTrue(any("anchored" in p or "passes" in p for p in regex_problems(self.regex().lstrip("^"))))

    def test_mutation_env_regex_default_widened(self):
        wide = r"^(?:RENOVATE_\w+|LOG_LEVEL|DHI_USERNAME|DHI_TOKEN)$"
        self.assertTrue(any("RENOVATE_IMAGE" in p or "RENOVATE_ALLOWED_COMMANDS" in p for p in regex_problems(wide)))

    def test_mutation_env_regex_trailing_wildcard_passes_suffixed_names(self):
        self.assertTrue(any("DHI_TOKEN_X" in p for p in regex_problems(r"^(?:LOG_LEVEL|DHI_USERNAME|DHI_TOKEN\w*|RENOVATE_REPOSITORIES)$")))

    def test_mutation_env_regex_misses_a_needed_variable(self):
        self.assertTrue(any("does not pass DHI_TOKEN" in p for p in regex_problems(r"^(?:LOG_LEVEL|DHI_USERNAME|RENOVATE_REPOSITORIES)$")))


# ---------------------------------------------------------------- global.js
GLOBAL_KEYS = {"platform", "autodiscover", "onboarding", "requireConfig", "platformCommit", "allowedCommands",
               "detectHostRulesFromEnv", "useCloudMetadataServices", "persistRepoData", "repositoryCache", "hostRules"}
FORBIDDEN_JS = re.compile(r"\brequire\s*\(|\bimport\b|child_process|\bfetch\b|\beval\b|\bFunction\s*\(|\bprocess\.(?!env\b)")


def strip_comments(text: str) -> str:
    """Remove // and /* */ comments outside string literals, keeping newlines so line structure survives."""
    out, i, n, q = [], 0, len(text), None
    while i < n:
        c = text[i]
        if q:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == q:
                q = None
        elif c in "'\"`":
            q = c
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * text.count("\n", i, j))
            i = j
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


def split_top(code: str) -> tuple[list[str], list[tuple[int, int]]]:
    """Entries of the first object literal (comma-separated at depth 1) and the (start, end) span of every {...} object."""
    entries, spans, stack, q, cur, start = [], [], [], None, [], None
    i = 0
    while i < len(code):
        c = code[i]
        if q:
            if start is not None and len(stack) >= 1:
                cur.append(c)
            if c == "\\":
                i += 1
                cur.append(code[i]) if i < len(code) and len(stack) == 1 else None
            elif c == q:
                q = None
        else:
            if c in "'\"`":
                q = c
            if c in "{[(":
                stack.append((c, i))
                if len(stack) == 1 and c == "{" and start is None:
                    start = i
                    i += 1
                    continue
            elif c in "}])":
                o, oi = stack.pop()
                if o == "{":
                    spans.append((oi, i))
                if not stack and start is not None:
                    entries.append("".join(cur))
                    cur = []
                    start = None
                    i += 1
                    continue
            if start is not None:
                if c == "," and len(stack) == 1:
                    entries.append("".join(cur))
                    cur = []
                else:
                    cur.append(c)
        i += 1
    return [e for e in entries if e.strip()], spans


def global_problems(text: str) -> list[str]:
    out = []
    code = strip_comments(text)
    entries, spans = split_top(code)
    keys = set()
    for e in entries:
        m = re.match(r"\s*['\"]?([A-Za-z_$][\w$]*)['\"]?\s*:", e)
        if not m:
            out.append(f"top-level entry is not a plain `key: value` (spread, shorthand or computed key): {e.strip()[:50]!r}")
        else:
            keys.add(m.group(1))
    if not keys <= GLOBAL_KEYS:
        out.append(f"top-level keys outside the allowlist: {sorted(keys - GLOBAL_KEYS)}")
    if keys != GLOBAL_KEYS:
        out.append(f"top-level keys missing: {sorted(GLOBAL_KEYS - keys)}")
    envs = [a or b for a, b in re.findall(r"process\.env(?:\.(\w+)|\[\s*['\"](\w+)['\"]\s*\])", code)]
    if len(envs) != code.count("process.env") or sorted(envs) != ["DHI_TOKEN", "DHI_USERNAME"]:
        out.append(f"process.env may be read for exactly DHI_USERNAME and DHI_TOKEN (plain property access), found {envs}")
    for m in re.finditer(r"process\.env", code):
        inner = [sp for sp in spans if sp[0] < m.start() < sp[1]]
        obj = code[max(inner, key=lambda sp: sp[0])[0]: max(inner, key=lambda sp: sp[0])[1]] if inner else ""
        if not (re.search(r"hostType:\s*['\"]docker['\"]", obj) and re.search(r"matchHost:\s*['\"]dhi\.io['\"]", obj)):
            out.append("process.env read outside the dhi.io docker hostRule")
    if FORBIDDEN_JS.search(code):
        out.append(f"global.js must be plain data: found {FORBIDDEN_JS.search(code).group(0)!r}")
    for k, want in (("autodiscover", "false"), ("onboarding", "false"), ("requireConfig", "'required'"), ("platformCommit", "'enabled'"),
                    ("allowedCommands", "[]"), ("detectHostRulesFromEnv", "false")):
        e = [x for x in entries if re.match(rf"\s*['\"]?{k}['\"]?\s*:", x)]
        v = e[0].split(":", 1)[1].strip().replace('"', "'") if e else None
        if v != want:
            out.append(f"{k} must be {want}, not {v}")
    return out


class GlobalConfig(unittest.TestCase):
    text = (ROOT / "renovate/global.js").read_text()

    def has(self, probs, needle):
        self.assertTrue(any(needle in p for p in probs), f"no problem mentioning {needle!r} in {probs}")

    def edit(self, old, new):
        self.assertIn(old, self.text)
        return global_problems(self.text.replace(old, new, 1))

    def test_global_js_is_clean(self):
        self.assertEqual(global_problems(self.text), [])

    def test_hostrule_reads_only_dhi_env_and_has_no_secret_literals(self):
        self.assertEqual(sorted(re.findall(r"process\.env\.(\w+)", self.text)), ["DHI_TOKEN", "DHI_USERNAME"])
        self.assertNotRegex(self.text, r"(?i)(ghp_|github_pat_|-----BEGIN)")

    def test_mutation_autodiscover_true(self):
        self.has(self.edit("autodiscover: false", "autodiscover: true"), "autodiscover must be false")

    def test_mutation_onboarding_true(self):
        self.has(self.edit("onboarding: false", "onboarding: true"), "onboarding must be false")

    def test_mutation_require_config_optional(self):
        self.has(self.edit("requireConfig: 'required'", "requireConfig: 'optional'"), "requireConfig must be")

    def test_mutation_platform_commit_auto(self):
        self.has(self.edit("platformCommit: 'enabled'", "platformCommit: 'auto'"), "platformCommit must be")

    def test_mutation_allowed_commands_open(self):
        self.has(self.edit("allowedCommands: []", "allowedCommands: ['.*']"), "allowedCommands must be")

    def test_mutation_detect_host_rules_from_env(self):
        self.has(self.edit("detectHostRulesFromEnv: false", "detectHostRulesFromEnv: true"), "detectHostRulesFromEnv must be")

    def test_mutation_unknown_top_level_key(self):
        self.has(self.edit("  persistRepoData: false,", "  persistRepoData: false,\n  allowCustomCrateRegistries: true,"), "outside the allowlist")

    def test_mutation_token_read_from_env_outside_dhi_rule(self):
        self.has(self.edit("  persistRepoData: false,", "  persistRepoData: false,\n  hostRules2: process.env.GITHUB_TOKEN,"), "process.env")

    def test_mutation_dhi_env_in_another_host_rule(self):
        self.has(self.edit("matchHost: 'dhi.io'", "matchHost: 'evil.example'"), "outside the dhi.io docker hostRule")

    def test_mutation_extra_env_in_the_dhi_rule(self):
        self.has(self.edit("password: process.env.DHI_TOKEN }", "password: process.env.DHI_TOKEN, token: process.env.GITHUB_TOKEN }"), "exactly DHI_USERNAME and DHI_TOKEN")

    def test_mutation_code_execution(self):
        for bad in ("const x = require('child_process');", "import fs from 'fs';", "fetch('https://x');", "eval('1');"):
            self.has(global_problems(bad + "\n" + self.text), "plain data")

    def test_mutation_quoted_unknown_key(self):
        self.has(self.edit("  persistRepoData: false,", "  persistRepoData: false,\n  'allowCustomCrateRegistries': true,"), "outside the allowlist")

    def test_mutation_unknown_key_any_indentation_or_same_line(self):
        self.has(self.edit("  persistRepoData: false,", "  persistRepoData: false,\n\t\tallowPlugins: true,"), "outside the allowlist")
        self.has(self.edit("  persistRepoData: false,", "  persistRepoData: false, allowScripts: true,"), "outside the allowlist")
        self.has(self.edit("  persistRepoData: false,", "  persistRepoData: false,\n      \"allowShell\": true,"), "outside the allowlist")

    def test_mutation_unknown_key_after_a_block_comment_or_spread(self):
        self.has(self.edit("  persistRepoData: false,", "  persistRepoData: false,\n  /* hidden */ allowPlugins: true,"), "outside the allowlist")
        self.has(self.edit("  persistRepoData: false,", "  persistRepoData: false,\n  ...require_like,"), "not a plain `key: value`")

    def test_a_commented_out_key_or_env_read_is_not_counted(self):
        self.assertEqual(global_problems(self.text.replace("  persistRepoData: false,", "  persistRepoData: false,\n  // bogus: process.env.GITHUB_TOKEN,\n  /* other: 1,\n     process.env.X */", 1)), [])

    def test_mutation_env_read_in_block_comment_hostrule_still_checked(self):
        t = self.text.replace("matchHost: 'dhi.io'", "/* matchHost: 'dhi.io' */ matchHost: 'evil.example'", 1)
        self.has(global_problems(t), "outside the dhi.io docker hostRule")

    def test_a_multiline_dhi_hostrule_is_accepted_and_bracket_env_access_is_not(self):
        multi = self.text.replace("{ hostType: 'docker', matchHost: 'dhi.io', username: process.env.DHI_USERNAME, password: process.env.DHI_TOKEN }",
                                  "{\n      hostType: 'docker',\n      matchHost: 'dhi.io',\n      username: process.env.DHI_USERNAME,\n      password: process.env.DHI_TOKEN,\n    }")
        self.assertNotEqual(multi, self.text)
        self.assertEqual(global_problems(multi), [])
        self.has(global_problems(multi.replace("process.env.DHI_TOKEN", "process.env[name]")), "plain property access")

    def test_username_is_not_set_the_app_identity_is_autodetected(self):
        self.assertNotIn("username: 'd10scot", self.text)
        self.has(self.edit("  platform: 'github',", "  platform: 'github',\n  username: 'x',"), "outside the allowlist")

    def test_mutation_cache_directory_enabled_is_not_a_global_key_we_allow(self):
        self.has(self.edit("repositoryCache: 'disabled'", "repositoryCache: 'enabled',\n  cacheDir: '/tmp/c'"), "outside the allowlist")


# ---------------------------------------------------------------- renovate.json: the narrow undated-pin rule (KD-028)
def release_age_problems(cfg: dict) -> list[str]:
    out = []
    if "minimumReleaseAgeBehaviour" in cfg:
        out.append("minimumReleaseAgeBehaviour is set at the top level: the cooldown would be off for everything")
    rules = [r for r in cfg.get("packageRules", []) if "minimumReleaseAgeBehaviour" in r]
    if len(rules) != 1:
        return out + [f"exactly one packageRule may set minimumReleaseAgeBehaviour, found {len(rules)}"]
    r = rules[0]
    if r["minimumReleaseAgeBehaviour"] != "timestamp-optional":
        out.append(f"the rule must use timestamp-optional, not {r['minimumReleaseAgeBehaviour']}")
    if r.get("matchManagers") != ["custom.regex"] or r.get("matchDatasources") != ["docker"] or r.get("matchPackageNames") != ["ghcr.io/**"]:
        out.append("the undated-pin rule is not narrowed to custom.regex + docker + ghcr.io/**: it would loosen the cooldown wider than the tool pins")
    if r.get("automerge") is not False:
        out.append("the undated-pin rule must set automerge false (no cooldown means a human reviews)")
    if "minimumReleaseAge" in r:
        out.append("the undated-pin rule must not change minimumReleaseAge itself")
    return out


class UndatedToolPins(unittest.TestCase):
    cfg = json.loads((ROOT / "renovate.json").read_text())

    def has(self, probs, needle):
        self.assertTrue(any(needle in p for p in probs), f"no problem mentioning {needle!r} in {probs}")

    def rule(self, cfg):
        return [r for r in cfg["packageRules"] if "minimumReleaseAgeBehaviour" in r][0]

    def mut(self, fn):
        c = copy.deepcopy(self.cfg)
        fn(c)
        return release_age_problems(c)

    def test_rule_is_narrow_and_never_automerges(self):
        self.assertEqual(release_age_problems(self.cfg), [])

    def test_the_rule_covers_the_renovate_image_pin_and_the_global_cooldown_stays(self):
        self.assertEqual(self.cfg["minimumReleaseAge"], "7 days")
        patterns = [re.compile(p.strip("/")) for cm in self.cfg["customManagers"] for p in cm["managerFilePatterns"]]
        self.assertTrue(any(p.search(".github/workflows/renovate.yml") for p in patterns), "renovate.yml is not tracked by a custom manager")

    def tool_pins(self):
        """(file, depName) for every *_IMAGE pin, extracted with the custom manager's own regex."""
        cm = [c for c in self.cfg["customManagers"] if "[A-Z_]+_IMAGE" in c["matchStrings"][0]][0]
        rx = re.compile(cm["matchStrings"][0].replace("(?<", "(?P<"), re.M)
        pats = [re.compile(p.strip("/")) for p in cm["managerFilePatterns"]]
        out = []
        for f in sorted((ROOT / ".github/workflows").glob("*.yml")):
            rel = f".github/workflows/{f.name}"
            if any(p.search(rel) for p in pats):
                out += [(f.name, m.group("depName")) for m in rx.finditer(f.read_text())]
        return out

    def undated(self, dep):
        r = self.rule(self.cfg)
        rx = re.compile("^" + re.escape(r["matchPackageNames"][0]).replace(r"/\*\*", "/.*") + "$")
        return bool(rx.match(dep))

    def test_renovate_image_matches_the_rule_and_dhi_and_docker_hub_do_not(self):
        pins = self.tool_pins()
        self.assertIn(("renovate.yml", "ghcr.io/renovatebot/renovate"), pins)
        self.assertTrue(self.undated("ghcr.io/renovatebot/renovate"))
        self.assertFalse(self.undated("dhi.io/static"))
        self.assertFalse(self.undated("rhysd/actionlint"))

    def test_every_ghcr_tool_pin_is_undated_and_no_other_registry_is(self):
        pins = self.tool_pins()
        names = {d for _, d in pins}
        for must in ("ghcr.io/regclient/regctl", "ghcr.io/zizmorcore/zizmor", "ghcr.io/gitleaks/gitleaks", "ghcr.io/google/osv-scanner"):
            self.assertIn(must, names)
        for f, d in pins:
            self.assertEqual(self.undated(d), d.startswith("ghcr.io/"), f"{f}: {d}")

    def test_the_documented_tool_list_names_every_ghcr_pin(self):
        kd = [l for l in (ROOT / "docs/known-defects.md").read_text().splitlines() if l.startswith("| KD-028 ")][0]
        std = (ROOT / "STANDARD.md").read_text()
        std = std[std.index("**Tool-image pins on GHCR (KD-028).**"):][:900]
        for where, text in (("rule description", self.rule(self.cfg)["description"]), ("KD-028", kd), ("STANDARD 10.6", std)):
            for tool in ("zizmor", "gitleaks", "osv-scanner", "regctl", "renovate"):
                self.assertIn(tool, text, f"{where} does not name {tool}")

    def test_mutation_rule_loses_manager_filter(self):
        self.has(self.mut(lambda c: self.rule(c).pop("matchManagers")), "not narrowed")

    def test_mutation_rule_matches_every_package(self):
        self.has(self.mut(lambda c: self.rule(c).update(matchPackageNames=["*"])), "not narrowed")

    def test_mutation_rule_automerges(self):
        self.has(self.mut(lambda c: self.rule(c).update(automerge=True)), "automerge false")

    def test_mutation_top_level_behaviour(self):
        self.has(self.mut(lambda c: c.update(minimumReleaseAgeBehaviour="timestamp-optional")), "top level")

    def test_mutation_second_rule_added(self):
        self.has(self.mut(lambda c: c["packageRules"].append({"matchManagers": ["github-actions"], "minimumReleaseAgeBehaviour": "timestamp-optional"})), "exactly one packageRule")

    def test_mutation_rule_zeroes_the_age(self):
        self.has(self.mut(lambda c: self.rule(c).update(minimumReleaseAge="0 days")), "must not change minimumReleaseAge")


# ---------------------------------------------------------------- security updates never gain automerge (STANDARD 10.6)
def security_override_problems(cfg) -> list[str]:
    """Renovate copies `vulnerabilityAlerts` into `force`, which is re-applied after every packageRule, so an `automerge`
    set there would beat the never-automerge rules for actions, the central workflow SHA and the GHCR tool pins."""
    out = []

    def walk(o, where, forced):
        if isinstance(o, dict):
            for k, v in o.items():
                if forced and k == "automerge" and v is not False:
                    out.append(f"{where}.automerge overrides every packageRule for the updates it covers")
                walk(v, f"{where}.{k}", forced or k in ("vulnerabilityAlerts", "force"))
        elif isinstance(o, list):
            for n, v in enumerate(o):
                walk(v, f"{where}[{n}]", forced)

    walk(cfg, "config", False)
    return out


class SecurityUpdatesNeverForceAutomerge(unittest.TestCase):
    cfgs = {n: json.loads((ROOT / n).read_text()) for n in ("renovate.json", "renovate/image.json")}

    def test_neither_config_forces_automerge(self):
        for name, cfg in self.cfgs.items():
            self.assertEqual(security_override_problems(cfg), [], name)

    def test_mutation_vulnerability_alerts_or_force_automerge(self):
        for name, cfg in self.cfgs.items():
            for edit in ({"vulnerabilityAlerts": {"automerge": True}}, {"force": {"automerge": True}},
                         {"vulnerabilityAlerts": {"patch": {"automerge": True}}}):
                probs = security_override_problems({**cfg, **edit})
                self.assertTrue(any("overrides every packageRule" in p for p in probs), f"{name} {edit}: {probs}")


# ---------------------------------------------------------------- the preset: security app patches are reviewed (owner, 2026-12-21)
def security_review_problems(preset: dict) -> list[str]:
    va = preset.get("vulnerabilityAlerts")
    if not isinstance(va, dict) or va.get("automerge") is not False:
        return ["the preset must set vulnerabilityAlerts.automerge to false, or a security app patch automerges"]
    if va.get("addLabels") != ["needs-review"]:
        return ["vulnerabilityAlerts must add the needs-review label, or a security patch waits for a person unmarked"]
    if set(va) != {"automerge", "addLabels"}:
        return ["vulnerabilityAlerts may set only automerge and addLabels: Renovate's other defaults (no age wait, any day) are kept"]
    return []


class SecurityAppPatchesAreReviewed(unittest.TestCase):
    preset = json.loads((ROOT / "renovate/image.json").read_text())

    def test_the_preset_sets_vulnerability_alerts_automerge_false(self):
        self.assertEqual(security_review_problems(self.preset), [])
        self.assertIs(self.preset["vulnerabilityAlerts"]["automerge"], False)

    def test_mutation_removed_or_not_false(self):
        for va in (None, {}, {"automerge": True}, {"automerge": 0}, {"automerge": None}):
            cfg = {k: v for k, v in self.preset.items() if k != "vulnerabilityAlerts"} | ({} if va is None else {"vulnerabilityAlerts": va})
            self.assertTrue(any("must set vulnerabilityAlerts.automerge to false" in p for p in security_review_problems(cfg)), va)

    def test_mutation_another_default_overridden(self):
        cfg = self.preset | {"vulnerabilityAlerts": {"automerge": False, "addLabels": ["needs-review"], "minimumReleaseAge": "7 days"}}
        self.assertTrue(any("may set only automerge" in p for p in security_review_problems(cfg)))

    def test_mutation_label_dropped_or_changed(self):
        for va in ({"automerge": False}, {"automerge": False, "addLabels": []}, {"automerge": False, "addLabels": ["security"]}):
            self.assertTrue(any("needs-review" in p for p in security_review_problems(self.preset | {"vulnerabilityAlerts": va})), va)


# ---------------------------------------------------------------- fleet.py discover --title (renovate.yml reuses discovery)
class DiscoverTitle(unittest.TestCase):
    def run_discover(self, title):
        repos = [{"name": "sonarr-hardened", "full_name": "D10Scot/sonarr-hardened", "archived": False}]
        with tempfile.TemporaryDirectory() as d:
            summary, out = Path(d) / "s.md", Path(d) / "o.txt"
            env = {"GH_TOKEN": "t", "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(out)}
            args = argparse.Namespace() if title is None else argparse.Namespace(title=title)
            if title is None:
                ns = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/fleet.py"), "discover", "--help"], capture_output=True, text=True)
                self.assertIn("--title", ns.stdout)
                args.title = "Fleet conformance targets"
            old = (fleet.list_org_repos, fleet.has_marker, dict(os.environ))
            fleet.list_org_repos, fleet.has_marker = (lambda t: repos), (lambda n, t: True)
            os.environ.update(env)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = fleet.cmd_discover(args)
            finally:
                fleet.list_org_repos, fleet.has_marker = old[0], old[1]
                for k in env:
                    os.environ.pop(k, None)
            return rc, summary.read_text(), out.read_text()

    def test_title_heads_the_summary_and_matrix_carries_repo_and_slug(self):
        rc, summ, out = self.run_discover("Renovate targets")
        self.assertEqual(rc, 0)
        self.assertTrue(summ.startswith("## Renovate targets\n"), summ)
        m = json.loads(re.search(r"^matrix=(.*)$", out, re.M).group(1))
        self.assertEqual([(i["repo"], i["slug"]) for i in m["include"]], [("hardened-images", "D10Scot/hardened-images"), ("sonarr-hardened", "D10Scot/sonarr-hardened")])

    def test_default_title_keeps_the_fleet_heading(self):
        rc, summ, _ = self.run_discover(None)
        self.assertTrue(summ.startswith("## Fleet conformance targets\n"), summ)

    def test_cli_accepts_title(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/fleet.py"), "discover", "--title", "x"], capture_output=True, text=True, env={"PATH": os.environ["PATH"]})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)  # parsed, then refused for the missing token
        self.assertIn("GH_TOKEN is empty", r.stdout)


if __name__ == "__main__":
    unittest.main()
