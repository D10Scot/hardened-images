#!/usr/bin/env python3
"""Decision logic for the scheduled fleet conformance job (PLAN D3, .github/workflows/fleet.yml).

Subcommands (the workflow calls these; the pure functions are unit-tested in checker/tests/test_fleet.py):
  discover  list public org repos named *-hardened, split into onboarded / not onboarded, emit the matrix
            (--title sets the step-summary heading; .github/workflows/renovate.yml reuses this for its matrix)
  filter    keep only the finding ids this target is judged on, write one result file
  plan      compare results with open `fleet` issues and say what to open, update or close
Reads GH_TOKEN from the environment (never printed).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

OWNER = "D10Scot"
CENTRAL = "D10Scot/hardened-images"
SUFFIX = "-hardened"
MARKER = "hardening.yaml"
LABEL = "fleet"
CENTRAL_REQUIRED_CHECKS = "ci / result"
CELL_LIMIT = 300                 # characters of one finding field; a target controls what some messages quote
BODY_LIMIT = 60_000              # GitHub refuses an issue body over 65536 characters
CENTRAL_IDS = ("C12",)          # the central repo is not an image repo: C01..C11 do not apply
IMAGE_IDS = ("C03", "C04", "C05", "C12")  # pins (online), renovate.json, callers against the pinned templates, settings and ruleset


class FleetError(Exception):
    pass


# ---------------------------------------------------------------- target selection
def is_candidate(r: dict) -> bool:
    return (r["name"].endswith(SUFFIX) and r["full_name"] != CENTRAL
            and r["full_name"].split("/")[0] == OWNER and not r.get("archived"))


def select_targets(repos: list[dict], onboarded: set[str]) -> dict:
    """repos: GitHub repository objects of the org (public ones). onboarded: full names that carry hardening.yaml."""
    cand = sorted((r for r in repos if is_candidate(r)), key=lambda r: r["full_name"])
    image = [r for r in cand if r["full_name"] in onboarded]
    matrix = [{"repo": CENTRAL.split("/")[1], "slug": CENTRAL, "ids": ",".join(CENTRAL_IDS), "online": "false", "required_checks": CENTRAL_REQUIRED_CHECKS}]
    matrix += [{"repo": r["name"], "slug": r["full_name"], "ids": ",".join(IMAGE_IDS), "online": "true", "required_checks": ""} for r in image]
    return {"include": matrix, "not_onboarded": [r["name"] for r in cand if r["full_name"] not in onboarded]}


def split_findings(findings: list[dict], ids: set[str]) -> tuple[list[dict], list[dict]]:
    """(drift, unverifiable). An unverifiable item is a field the token cannot see (checker kind "unverifiable"): informational, never drift."""
    mine = [f for f in findings if f.get("id") in ids]
    return filter_findings([f for f in mine if f.get("kind") != "unverifiable"], ids), filter_findings([f for f in mine if f.get("kind") == "unverifiable"], ids)


def filter_findings(findings: list[dict], ids: set[str]) -> list[dict]:
    return sorted((f for f in findings if f.get("id") in ids), key=lambda f: (f["id"], str(f.get("file")), int(f.get("line") or 0), f.get("message", "")))


# ---------------------------------------------------------------- issues
def issue_title(repo: str) -> str:
    return f"[fleet] {repo}"


def _cell(s) -> str:
    s = str(s)
    if len(s) > CELL_LIMIT:
        s = s[:CELL_LIMIT] + "... (truncated)"
    return s.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def issue_body(slug: str, ids: list[str], findings: list[dict], unverifiable: list[dict] | None = None) -> str:
    head = (f"Conformance drift in `{slug}` (checks {', '.join(ids)}), found by the scheduled fleet job. "
            f"Fix the repository; this issue closes itself on the first clean run.\n\n| id | where | finding |\n| --- | --- | --- |\n")
    tail = ("\nNot verifiable with the read-only App token (informational, not drift):\n\n" + "\n".join(f"- {_cell(f['message'])}" for f in unverifiable) + "\n") if unverifiable else ""
    rows, used = [], len(head) + len(tail)
    for n, f in enumerate(findings):
        row = f"| {_cell(f['id'])} | `{_cell(f.get('file'))}:{_cell(f.get('line'))}` | {_cell(f['message'])} |\n"
        used += len(row)
        if used > BODY_LIMIT:
            rows.append(f"\n{len(findings) - n} more finding(s) omitted; run the checker on the repository to see them.\n")
            break
        rows.append(row)
    return head + "".join(rows) + tail


def _is_fleet_issue(i: dict) -> bool:
    # The issues list also returns pull requests; a PR that happens to carry the label is not ours.
    return "pull_request" not in i and any((l if isinstance(l, str) else l.get("name")) == LABEL for l in i.get("labels") or [])


def summary_text(results: list[dict]) -> str:
    lines = ["## Fleet results", ""]
    for r in sorted(results, key=lambda r: r["repo"]):
        lines.append(f"- `{r['slug']}`: {len(r['findings'])} drift, {len(r.get('unverifiable') or [])} not verifiable")
        lines += [f"  - not verifiable: {_cell(u['message'])}" for u in r.get("unverifiable") or []]
    return "\n".join(lines) + "\n"


def plan(results: list[dict], targets: list[str], open_issues: list[dict]) -> dict:
    """results: one {repo, slug, ids, findings} per target that produced a result. targets: every repo the run meant to judge.
    open_issues: open issues of the central repo as the API returns them."""
    mine = [i for i in open_issues if _is_fleet_issue(i)]
    by_repo = {r["repo"]: r for r in results}
    actions, missing = [], []
    for repo in targets:
        r = by_repo.get(repo)
        if r is None:
            missing.append(repo)          # no verdict: touch nothing, and the run must fail
            continue
        title = issue_title(repo)
        same = sorted((i for i in mine if i["title"] == title), key=lambda i: i["number"])
        if r["findings"]:
            body = issue_body(r["slug"], r["ids"], r["findings"], r.get("unverifiable"))
            if not same:
                actions.append({"op": "create", "title": title, "body": body})
            else:
                if (same[0].get("body") or "").replace("\r\n", "\n") != body:
                    actions.append({"op": "update", "number": same[0]["number"], "body": body})
                for d in same[1:]:
                    actions.append({"op": "close", "number": d["number"], "comment": f"Duplicate of #{same[0]['number']}."})
        else:
            for i in same:
                actions.append({"op": "close", "number": i["number"], "comment": f"Clean on the latest fleet run: no findings for {r['slug']}."})
    return {"actions": actions, "missing": missing}


# ---------------------------------------------------------------- GitHub I/O
def _get(path: str, token: str):
    req = urllib.request.Request(f"https://api.github.com/{path}", headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, None


def list_org_repos(token: str) -> list[dict]:
    """Public repos of the org. Needs no App; private repos are not listed (documented limit, KD-008)."""
    out, page = [], 1
    while True:
        st, d = _get(f"orgs/{OWNER}/repos?type=public&per_page=100&page={page}", token)
        if st != 200 or not isinstance(d, list):
            raise FleetError(f"GET /orgs/{OWNER}/repos page {page} returned HTTP {st}")
        out += d
        if len(d) < 100:
            return out
        page += 1


def has_marker(full_name: str, token: str) -> bool:
    st, d = _get(f"repos/{full_name}/contents/{MARKER}", token)
    if st == 404:
        return False
    if st != 200:
        raise FleetError(f"cannot tell whether {full_name} has {MARKER}: HTTP {st} (not treated as 'not onboarded')")
    return isinstance(d, dict) and d.get("type") == "file"


# ---------------------------------------------------------------- CLI
def cmd_discover(a) -> int:
    token = os.environ.get("GH_TOKEN") or ""
    if not token:
        raise FleetError("GH_TOKEN is empty")
    repos = list_org_repos(token)
    onboarded = {r["full_name"] for r in repos if is_candidate(r) and has_marker(r["full_name"], token)}
    sel = select_targets(repos, onboarded)
    lines = [f"## {a.title}", "", f"Checked: {', '.join(m['slug'] for m in sel['include'])}", "",
             f"Not onboarded (no `{MARKER}` at the default branch root; reported, not a failure): {', '.join(sel['not_onboarded']) or 'none'}", ""]
    print("\n".join(lines))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write("\n".join(lines) + "\n")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"matrix={json.dumps({'include': sel['include']}, separators=(',', ':'))}\n")
            f.write(f"targets={','.join(m['repo'] for m in sel['include'])}\n")
    else:
        print(json.dumps(sel, indent=2))
    return 0


def cmd_filter(a) -> int:
    try:
        raw = json.loads(Path(a.input).read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise FleetError(f"checker output {a.input} is not JSON ({e}); the checker crashed or printed text") from e
    if not isinstance(raw, list):
        raise FleetError(f"checker output {a.input} is not a list of findings")
    ids = [i for i in a.ids.split(",") if i]
    drift, unver = split_findings(raw, set(ids))
    res = {"repo": a.repo, "slug": a.slug, "ids": ids, "findings": drift, "unverifiable": unver}
    Path(a.output).parent.mkdir(parents=True, exist_ok=True)
    Path(a.output).write_text(json.dumps(res, indent=2) + "\n")
    print(f"{a.slug}: {len(raw)} finding(s) from the checker, {len(drift)} drift and {len(unver)} unverifiable in {ids}")
    return 0


def cmd_plan(a) -> int:
    results = [json.loads(p.read_text()) for p in sorted(Path(a.results).glob("*.json"))]
    issues = json.loads(Path(a.issues).read_text())
    p = plan(results, [t for t in a.targets.split(",") if t], issues)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(summary_text(results))
    Path(a.output).write_text(json.dumps(p, indent=2) + "\n")
    print(json.dumps(p, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("discover")
    d.add_argument("--title", default="Fleet conformance targets")
    d.set_defaults(fn=cmd_discover)
    f = sub.add_parser("filter")
    for k in ("repo", "slug", "ids", "input", "output"):
        f.add_argument(f"--{k}", required=True)
    f.set_defaults(fn=cmd_filter)
    p = sub.add_parser("plan")
    for k in ("results", "issues", "targets", "output"):
        p.add_argument(f"--{k}", required=True)
    p.set_defaults(fn=cmd_plan)
    a = ap.parse_args()
    try:
        return a.fn(a)
    except FleetError as e:
        print(f"::error::fleet: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
