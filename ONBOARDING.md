# Onboarding an image repository

The per-image checklist (PLAN D2). One image, one repository `D10Scot/<app>-hardened`, one pass through
steps 1 to 8. Normative rules are in [STANDARD.md](STANDARD.md); this file is the order of operations and the
exact commands with their expected output.

Rules for every step:

- Builds run in GitHub Actions only. Nothing here builds an image locally.
- Every command is anchored to a workspace variable. Set it once per shell: `W=<your workspace dir>`.
  Set `A=<app>` per block (for example `A=traefik`).
- Every `gh` call carries `--repo` (or a full API path), so a fork can never resolve to the wrong tracker.
- **Owner** is a human with organisation admin. **Agent** is the session working in the image repository.
- For the ten existing stub repositories steps 2 and 3 are verify-only (done 2026-11-30): run the readbacks,
  change nothing.

## Step 1 Choose the mode (agent proposes, owner approves)

- **S** (source build) is the default.
- **W** (verify-and-wrap) only if `dhi.io/<app>` exists and a rebuild adds nothing.
- **R** (repackage a verified binary) only if the source cannot be built.

The written reason becomes `--mode-reason` and `docs/SLSA.md`. Check whether a Docker Hardened Image exists
(needs `docker login dhi.io`):

```bash
A=<app>
docker buildx imagetools inspect dhi.io/${A}:latest
```

Exists: a manifest list is printed. Absent: `not found` or `unauthorized`.

Build egress: every host the build fetches from (a package registry such as npm or NuGet) is declared in
`hardening.yaml` `egress.build` with a reason (KD-023). The build runs under `block` with the central baseline plus those
hosts, so an undeclared host fails the build with `domain not allowed: <host>` in the harden-runner log; add it to
`egress.build` and rerun. `github.com` (central baseline), `codeload.github.com` and `*.actions.githubusercontent.com` (agent hardcoded list) are
always reachable; `*.github.com` and `ghcr.io` are reachable when the agent's GitHub meta fetch succeeds (KD-005). Declare
every host the build uses anyway (declaring `github.com` for the upstream clone is hygiene). Build-stage bases from other registries
(quay.io, mcr.microsoft.com, gcr.io and their CDN redirect hosts) and remote `ADD https://...` URLs (and their redirect
targets, for example GitHub release assets on `objects.githubusercontent.com` or `release-assets.githubusercontent.com`) must
be declared too. Current limitation: a non-DHI base also needs `verify-bases`' own allowlist to name its registry, which is
central and fixed, so such a base fails there until the central list is extended. Ready now: forward-auth, unpackerr, and traefik if Mode S.

Go modules (STANDARD 9.2): set `GOPROXY="https://proxy.golang.org|direct"` in the build stage (a **pipe**, not a comma),
and do not declare `storage.googleapis.com`. A redirected module then comes from its source; on a vanity host such as
`google.golang.org` that host must be declared too. Keep the network for the dependency downloads only, and run every
later step that runs third-party code with `RUN --network=none`. Keep the default `GOSUMDB`: when a complete `go.sum`
covers every download, the checksum database is not contacted (do not declare `sum.golang.org`), and a missing entry with
the database unreachable fails the build. A step that downloads modules **without** a `go.sum` covering them (for
example `go mod download <module>@<version>` for licence notices, as `traefik-hardened` does) does need
`sum.golang.org` declared, so the download is verified.

## Step 2 Repository, settings, secrets (owner)

Readback (agent), expected output after each command:

```bash
A=<app>
gh api repos/D10Scot/${A}-hardened --jq '{allow_auto_merge,allow_squash_merge,allow_merge_commit,allow_rebase_merge,delete_branch_on_merge,ss:.security_and_analysis.secret_scanning.status,pp:.security_and_analysis.secret_scanning_push_protection.status}'
```

```
{"allow_auto_merge":true,"allow_merge_commit":false,"allow_rebase_merge":false,"allow_squash_merge":true,"delete_branch_on_merge":true,"pp":"enabled","ss":"enabled"}
```

```bash
A=<app>
gh api repos/D10Scot/${A}-hardened/actions/permissions/workflow
# {"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}
gh api repos/D10Scot/${A}-hardened/private-vulnerability-reporting
# {"enabled":true}
gh secret list --repo D10Scot/${A}-hardened
# DHI_TOKEN and DHI_USERNAME listed
```

New repositories only (owner):

```bash
A=<app>
gh repo create D10Scot/${A}-hardened --public
gh api -X PATCH repos/D10Scot/${A}-hardened -F allow_auto_merge=true -F allow_squash_merge=true -F allow_merge_commit=false -F allow_rebase_merge=false -F delete_branch_on_merge=true -f 'security_and_analysis[secret_scanning][status]=enabled' -f 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
gh api -X PUT repos/D10Scot/${A}-hardened/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false
gh api -X PUT repos/D10Scot/${A}-hardened/private-vulnerability-reporting
gh secret set DHI_USERNAME --repo D10Scot/${A}-hardened
gh secret set DHI_TOKEN --repo D10Scot/${A}-hardened
```

Each `gh secret set` prompts for the value; expected `✓ Set Actions secret DHI_TOKEN for D10Scot/<app>-hardened`.

Fleet App: installed on all ten existing repositories (KD-008). For a new repository (owner, UI): organisation
settings, GitHub Apps, `d10scot-fleet-conformance`, Configure, Repository access, add the repository.

Renovate App: nothing to add. The `d10scot-renovate` installation covers all `D10Scot` repositories (step 8, KD-027).
The central `renovate.yml` finds the repo on its own once `hardening.yaml` is on the default branch.

GHCR name collision (owner; needs `gh auth refresh -s read:packages`):

```bash
A=<app>
gh api orgs/D10Scot/packages/container/${A}
```

Expected: HTTP 404 (name free), or `.repository.full_name == "D10Scot/<app>-hardened"`. Anything else: stop,
the first push would fail with 403.

## Step 3 Ruleset (owner; verify only for the ten)

Readback:

```bash
A=<app>
gh api repos/D10Scot/${A}-hardened/rulesets --jq '.[].id' | xargs -I{} gh api repos/D10Scot/${A}-hardened/rulesets/{} --jq '{name,enforcement,bypass_actors,checks:[.rules[]|select(.type=="required_status_checks").parameters.required_status_checks[]|"\(.context)@\(.integration_id)"],types:[.rules[].type]}'
```

```
{"bypass_actors":[],"checks":["pr / result@15368","lint / result@15368"],"enforcement":"active","name":"main-protection","types":["deletion","non_fast_forward","required_linear_history","pull_request","required_status_checks"]}
```

Create (new repositories). The body matches the live ruleset of an existing stub (read 2026-12-07, including `required_reviewers` and `require_extra_approval_for_unattributed_changes`):

### Ruleset

```bash
A=<app>
gh api -X POST repos/D10Scot/${A}-hardened/rulesets --input - <<'JSON'
{"name":"main-protection","target":"branch","enforcement":"active","bypass_actors":[],
 "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
 "rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_linear_history"},
  {"type":"pull_request","parameters":{"required_approving_review_count":0,"dismiss_stale_reviews_on_push":true,"required_reviewers":[],"require_code_owner_review":false,"require_last_push_approval":false,"required_review_thread_resolution":true,"require_extra_approval_for_unattributed_changes":true,"allowed_merge_methods":["squash"]}},
  {"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"do_not_enforce_on_create":false,"required_status_checks":[{"context":"pr / result","integration_id":15368},{"context":"lint / result","integration_id":15368}]}}]}
JSON
```

The check names follow STANDARD 16 (`<caller job> / <called job>`) and were read from real pull requests (`forward-auth-hardened`, app id 15368); step 5 confirms them for each new repository.

## Step 4 Fill the templates (agent)

The tag is the pin every caller carries. Use the **newest release**, resolved by the commands below, never a tag typed
from memory. **Onboarding MUST NOT use a tag older than the first one that contains central PR #39** (merge commit
`c21a6a6950e171b5355f66f1fd0fc7088f372820`): older presets do not track extra components and read every package manager. If the
block prints `STOP`, wait for the owner to cut a newer release (on 2026-12-22 the newest, `v0.2.0`, is too old).

```bash
W=<your workspace dir>
A=<app>
T=$(gh release view --repo D10Scot/hardened-images --json tagName --jq .tagName)
if git clone --quiet https://github.com/D10Scot/hardened-images "$W/_central-$A" \
  && git -C "$W/_central-$A" -c advice.detachedHead=false checkout --quiet "$T"; then
  case $(gh api repos/D10Scot/hardened-images/compare/c21a6a6950e171b5355f66f1fd0fc7088f372820...$(git -C "$W/_central-$A" rev-parse HEAD) --jq .status) in
    ahead|identical) echo "OK: $T" ;;
    *) echo "STOP: $T does not contain PR #39" ;;
  esac
else
  echo "STOP: clone or checkout failed, nothing was checked. If $W/_central-$A exists from an earlier run, remove it and rerun."
fi
```

Expected: `OK: <tag>`. Then, in the same workspace:

```bash
W=<your workspace dir>
A=<app>
python3 -m venv "$W/_central-$A/.venv"
"$W/_central-$A/.venv/bin/pip" install --quiet --require-hashes -r "$W/_central-$A/checker/requirements.txt"
git clone https://github.com/D10Scot/${A}-hardened "$W/${A}-hardened"
"$W/_central-$A/.venv/bin/python" -I "$W/_central-$A/scripts/render.py" init --out "$W/${A}-hardened"
```

1. Fill `hardening.yaml` (STANDARD 9.2): replace every `<FILL: ...>` marker.
   In mode S, the scan blocks on fixable HIGH+ findings in the production dependencies of every upstream lockfile
   (STANDARD 6.2). If upstream has lockfiles that no Dockerfile stage installs from (a documentation site, a developer
   tool), declare each under `scan.not_installed` with a reason; if the image replaces one with its own lockfile, add
   `replaced_by`. Do not declare a lockfile that a build stage installs, even if only a bundle of it is shipped.
2. Write the `Dockerfile` following `fixture/Dockerfile` (STANDARD 6 and 9.1, licence notices, the exact annotation
   and `ARG` form). Base pins come from `scripts/pin.sh image dhi.io/<name>:<tag>`. `APP_COMMIT` comes from
   `git ls-remote https://github.com/<o>/<r> "refs/tags/<V>^{}" "refs/tags/<V>"` (use the peeled `^{}` line if present).
3. Render (refuses on an unpinned or dirty central checkout, an unfilled marker, a C07 finding, or an unknown
   placeholder; a refused render writes nothing):

```bash
A=<app>
W=<your workspace dir>
T=$(git -C "$W/_central-$A" describe --tags --exact-match)
SHA=$(git -C "$W/_central-$A" rev-parse HEAD)
"$W/_central-$A/.venv/bin/python" -I "$W/_central-$A/scripts/render.py" repo --out "$W/${A}-hardened" --image ${A} --upstream <o>/<r> --sha $SHA --tag $T --licence <SPDX of the stub LICENSE> --mode-reason "<step 1 text>"
```

Modes R and W also need `--upstream-assurance "<single line>"`. Existing files classed `seed` (README, SECURITY,
SLSA, known-defects, ignore files, LICENSE) are never overwritten unless `--force-seeds`; the `canonical` files
(callers, `renovate.json`, `docs/VERIFY.md`) are rewritten every time.

4. Check:

```bash
A=<app>
W=<your workspace dir>
GH_TOKEN=$(gh auth token) "$W/_central-$A/.venv/bin/python" -I "$W/_central-$A/checker/check.py" --repo "$W/${A}-hardened" --online
```

Expected last line: `checker: 0 finding(s), 0 unverifiable`.

## Step 5 First PR green (agent opens, owner merges)

```bash
W=<your workspace dir>
A=<app>
git -C "$W/${A}-hardened" switch -c onboard/initial
git -C "$W/${A}-hardened" add -A
```

Write the commit message to a file, then commit in a separate call:

```bash
A=<app>
W=<your workspace dir>
git -C "$W/${A}-hardened" commit -F "$W/${A}-commit-msg.txt"
git -C "$W/${A}-hardened" push -u origin onboard/initial
gh pr create --repo D10Scot/${A}-hardened --base main --fill
gh api repos/D10Scot/${A}-hardened/commits/<head sha>/check-runs --jq '.check_runs[]|"\(.name) \(.app.id) \(.conclusion)"'
```

Expected: `pr / result 15368 success` and `lint / result 15368 success`. If the names differ, stop: the owner edits the
ruleset and a central PR changes STANDARD 12.2 and the `check.py` C12 default. For the first repository only,
record the names (C1 sample) in the central repository through a docs PR. Owner merges:

```bash
A=<app>
gh pr merge <n> --repo D10Scot/${A}-hardened --squash --auto
```

## Step 6 First publish and observed-L3 verify (agent and owner for GHCR)

This is the first cross-repository observation of KD-007, KD-003 and the KD-004 rescan form. On an identity
failure stop and escalate; never work around it.

```bash
A=<app>
gh run list --repo D10Scot/${A}-hardened --workflow build.yml --branch main --limit 1
gh run watch <id> --repo D10Scot/${A}-hardened
```

Expected: `main / result` success, and the step "Assert the central checkout identity (T7)" passes.

Owner: make the package public at `https://github.com/orgs/D10Scot/packages/container/<app>/settings`. Readback:

```bash
A=<app>
gh api orgs/D10Scot/packages/container/${A} --jq '{visibility,repo:.repository.full_name}'
# {"visibility":"public","repo":"D10Scot/<app>-hardened"}
docker logout ghcr.io
docker buildx imagetools inspect ghcr.io/d10scot/${A}:latest
# an index with amd64 and arm64
```

Run the three commands in `docs/VERIFY.md` verbatim: `cosign verify` exits 0 printing
`Verification for ghcr.io/d10scot/<app>@sha256:...`; both `gh attestation verify` calls print
`✓ Verification succeeded!`.

Negatives, each must fail: `cosign verify` with `--certificate-github-workflow-repository D10Scot/wrong`, and
`gh attestation verify` with `--signer-workflow D10Scot/wrong/.github/workflows/x.yml`.

First repository only (C1 capture): `gh attestation verify ... --format json --jq '.[0].verificationResult.signature.certificate|keys'`,
then record the SAN, issuer, source repository and ref, and runner environment. Do not use `cosign -o json .optional`
(KD-020).

Rescan and fleet:

```bash
A=<app>
gh label create cve --repo D10Scot/${A}-hardened --color B60205 --description "Fixable HIGH/CRITICAL from the weekly rescan"
gh workflow run rescan.yml --repo D10Scot/${A}-hardened
gh workflow run fleet.yml --repo D10Scot/hardened-images
```

Expected: the rescan run succeeds; the fleet summary judges `<app>-hardened` with 0 findings and the 3 KD-022
unverifiable items, and opens no `[fleet]` issue.

## Step 7 Update docs/SLSA.md (agent; pending owner decision: the observed-claim wording)

Change the claim line in both `docs/SLSA.md` and `README.md` to identical text (C01):

```
- **SLSA claim:** SLSA Build L3 (observed): `ghcr.io/d10scot/<app>@sha256:<64hex>` verified <YYYY-MM-DD> with `cosign verify` and `gh attestation verify --signer-workflow D10Scot/hardened-images/.github/workflows/publish-image.yml` (see docs/VERIFY.md).
```

C10 needs `SLSA Build L3 (observed)`, a digest and a date. Add the DHI VSA level per base from the `verify-bases` job
summary. Docs-only pull request.

## Step 8 Renovate (owner; self-hosted, STANDARD 10.6)

Renovate runs from the central `renovate.yml` as the org-owned GitHub App `d10scot-renovate`. Nothing is installed per
repository: the installation covers all `D10Scot` repositories (the owner's choice, KD-027). The repository needs its
`renovate.json` from the template (step 4), and the `DHI_USERNAME` / `DHI_TOKEN` secrets are read from the central repo.
Renovate writes (PLAN D4 phase 2): a new repository gets a `Dependency Dashboard` issue on the next run, and ordinary pull
requests only when a run processes them inside the `schedule` window of the tag it extends (all of Monday UTC on `main`,
`before 6am on monday` at `v0.2.0`); security updates can come on any day (STANDARD 10.6).

One-time owner setup (once for the whole fleet, not per image). Expected outputs marked `unsampled` have not been
observed; if one differs, stop and report it.

1. Create the App (UI: organisation settings, Developer settings, GitHub Apps, New). Name `d10scot-renovate`, only on this
   account, webhook off. Permissions: Metadata read; Contents write; Pull requests write; Issues write; Workflows write;
   Commit statuses write; Checks read; Dependabot alerts read; everything else none. Install it on all repositories of the
   organisation (the owner's choice, KD-027). Generate a private key and note the client id. Readback:

```bash
gh api 'users/d10scot-renovate[bot]' --jq '{login,type}'
# {"login":"d10scot-renovate[bot]","type":"Bot"}
gh api orgs/D10Scot/installations --jq '.installations[]|select(.app_slug=="d10scot-renovate")|{repository_selection,permissions}'
# repository_selection "all"; permissions: checks read, contents write, issues write, metadata read, pull_requests write,
# statuses write, workflows write, vulnerability_alerts read (read back 2026-12-21)
```

2. Create the environment, limited to `main`:

```bash
gh api -X PUT repos/D10Scot/hardened-images/environments/renovate -F can_admins_bypass=false -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true' --jq .name
# renovate   (unsampled)
gh api -X POST repos/D10Scot/hardened-images/environments/renovate/deployment-branch-policies -f name=main -f type=branch --jq '{name,type}'
# {"name":"main","type":"branch"}   (unsampled)
gh api repos/D10Scot/hardened-images/environments/renovate --jq '{can_admins_bypass,deployment_branch_policy}'
# {"can_admins_bypass":false,"deployment_branch_policy":{"custom_branch_policies":true,"protected_branches":false}}
# (read back 2026-12-21: admins cannot bypass, custom branch policy, only `main`)
```

3. Store the App secrets in the environment (each command prompts or reads the key; `W` is your workspace directory,
   `<downloaded-key>` the file GitHub gave you), then delete the key file:

```bash
gh secret set RENOVATE_APP_CLIENT_ID --env renovate --repo D10Scot/hardened-images
# prompts for the value; expected: ✓ Set Actions secret RENOVATE_APP_CLIENT_ID for environment renovate on D10Scot/hardened-images   (unsampled)
W=<your workspace dir>
gh secret set RENOVATE_APP_PRIVATE_KEY --env renovate --repo D10Scot/hardened-images < "$W/<downloaded-key>.pem"
# expected: ✓ Set Actions secret RENOVATE_APP_PRIVATE_KEY for environment renovate on D10Scot/hardened-images   (unsampled)
rm "$W/<downloaded-key>.pem"
```

4. Readbacks:

```bash
gh secret list --env renovate --repo D10Scot/hardened-images
# RENOVATE_APP_CLIENT_ID and RENOVATE_APP_PRIVATE_KEY listed   (unsampled)
gh secret list --repo D10Scot/hardened-images
# DHI_TOKEN and DHI_USERNAME listed (repository level, read by the renovate job)
gh workflow run renovate.yml --repo D10Scot/hardened-images -f log_level=debug
```

Expected after the dispatch run (unobserved for a real run): `renovate / result` success; no
`Action Required: Fix Renovate Configuration`, no 403; no ordinary pull request unless the run is inside the window.
A 403 names the missing App scope: add it only through a reviewed pull request. Observed in dry runs only: 50898535976
(`dhi.io` digests resolved; 403 on vulnerability alerts, before that permission was granted or requested) and
50918364788 (no configuration error; alerts of `hardened-images` readable).

Dependabot alerts cover dependencies GitHub finds in a repository's own manifests, not container base images, and only
where alerts are enabled on that repository (STANDARD 10.6).

```bash
A=<app>
gh issue list --repo D10Scot/${A}-hardened --search "Dependency Dashboard in:title"
```

Expected after the next run (unobserved): one issue, and no `Action Required: Fix Renovate Configuration` issue.

When Renovate bumps the central SHA, re-render the callers from the new SHA if the templates changed (C05), and
re-render `docs/VERIFY.md` if the generated identity block changed: C10 compares it byte for byte at the pinned SHA, so
the bump fails `lint` until then. In the step 4 checkout, at the release the pull request bumps to:

```bash
A=<app>
W=<your workspace dir>
NEW=<the new release tag>
git -C "$W/_central-$A" fetch --quiet --tags && git -C "$W/_central-$A" checkout --quiet "$NEW"
"$W/_central-$A/.venv/bin/python" -I "$W/_central-$A/scripts/render.py" verify --image "$A" > "$W/${A}-hardened/docs/VERIFY.md"
```

This replaces the whole file, so keep repository-specific instructions in another file. That is a
human-reviewed pull request (`needs-review`).
