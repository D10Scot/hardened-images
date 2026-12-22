# Central repo implementation plan: D10Scot/hardened-images

Date: 2026-11-29. Implements `STANDARD.md` v0.1. Ordered so that each task produces
something verifiable before the next one depends on it.

Every task has acceptance criteria. A gate is not done until its break-check is
recorded in the PR body. The break-check names the wrong edit, quotes the red output
showing the mechanism, and confirms the revert.

Execution model (from AGENTS.md):

- Implementers run on a cheaper model. A separate reviewer on a strong model checks
  each PR, pinned to its head SHA. The orchestrator neither implements nor reviews.
- Every command is anchored with an absolute path under `/Users/dion/git/hardened`.
- Builds run in GitHub Actions, not on the Mac.
- `gh` always gets `--repo`.
- Commits use the author email `github@dionm.ac`, with staging and the commit in
  separate calls and the message passed with `-F`.
- The token is never echoed.

Merging to `main` of the new repo happens only where a task says **merge allowed**.
Never force-push `main`.

---

## Phase A: repo bootstrap

**A1. Create the repo and its settings.** Needs the orchestrator's go-ahead. This
planning step does not create repos.

- `gh repo create D10Scot/hardened-images --public` from the local skeleton at
  `/Users/dion/git/hardened/hardened-images`, with `STANDARD.md`, `PLAN.md`, `README.md`,
  `SECURITY.md`, `LICENSE` (MIT, matching docker-ansible) and
  `docs/known-defects.md` (empty table).
- Settings from STANDARD 12.3, applied with `gh api`: squash only, auto-merge on, delete
  branch on merge, default workflow permissions read, Actions cannot approve PRs, secret
  scanning and push protection, private vulnerability reporting.
- **Look before you gate:** do one `gh api repos/D10Scot/hardened-images/rulesets` GET
  (empty) and one GET of a docker-ansible ruleset if one exists. Record the field names
  in `_notes/` before writing the ruleset JSON.
- The ruleset is created **without** required checks for now. The check names do not
  exist yet. They are added in A4.
- Repo secrets `DHI_USERNAME` and `DHI_TOKEN` are set with the per-command keychain
  pattern from the task ground rules. The central fixture build needs them.
- Acceptance: `gh api` reads back every setting as expected, and the readback is saved
  to `_notes/A1-settings.json` with no secrets in it.

**A2. Pin resolution tooling.** Write `scripts/pin.sh` for maintainers. It resolves an
action tag to its SHA with `gh api repos/<o>/<r>/commits/<tag>` after confirming the
owner is the real publisher, and resolves an image tag to its digest with `docker
buildx imagetools inspect`. Resolve and record, in `_notes/A2-pins.md` with publisher
confirmation, these pins:

- Actions: checkout, setup-buildx, login, upload/download-artifact, cosign-installer,
  attest-build-provenance, attest, codeql upload-sarif, harden-runner, zizmor-action,
  actionlint.
- Images: trivy, grype, syft, osv-scanner, hadolint, gitleaks, regctl (or crane),
  `dhi.io/python` runtime for the checker, `dhi.io/static`, and `dhi.io/golang:*-dev`
  for the fixture.

Prefer versions newer than those in docker-ansible and Dispatcharr, applying the
7-day age rule.

**A3. Commit `keys/dhi.pub`.** Fetch it once from
`https://registry.scout.docker.com/keyring/dhi/latest.pub`, cross-check it against
`github.com/docker-hardened-images/keyring`, and confirm its SHA-256 is
`1d02bbcc…8a5f`, the value from the research sample. Commit both the key and the hash
constant.

**A4. Central `ci.yml` skeleton.** `ci.yml` runs `lint` (actionlint, zizmor online,
gitleaks), which is enough to make the `ci / result` check exist. Then add `ci /
result` to the ruleset as a required check bound to integration 15368.

- Break-check: push a branch with an unpinned `uses: actions/checkout@v4`. zizmor
  `unpinned-uses` reddens it, so revert.
- **Merge allowed** once review passes.

---

## Phase B: conformance checker (before any workflow depends on it)

**B1. Scaffold the checker.** Create `checker/check.py`, `checker/requirements.txt`
(PyYAML, hash-locked with `uv pip compile --generate-hashes`), a runner wrapper that
uses a digest-pinned DHI python image, and a JSON output mode.

**B2. Offline checks C01, C02 and C04–C11, one PR per two or three checks.** Each check
lands with:

- its conformant fixture under `checker/tests/fixtures/conformant/`;
- a mutation fixture named after the wrong edit, for example `C06_run_in_final_stage`;
- a test asserting the check fires with its ID and mechanism text.

Fixture content is a faithful miniature image repo (Mode S, static Go hello).

- Break-check per check: delete or neutralise the check's core condition, and confirm
  its mutation test reddens with a message naming that check. Then revert.
- **Merge allowed** per PR once review passes.

**B3. Offline part of C03 (SHA plus comment format).** Same fixture and break-check
pattern as B2.

---

## Phase C: reusable workflows

**C1. Identity and check-name sample.** This is the PROVISIONAL gate in STANDARD 8.2
and 12.2.

- Write minimal spike versions of `build-image.yml` and `publish-image.yml`. The
  build side resolves and builds one platform to an OCI archive. The publish side nests
  build via `uses: ./.github/workflows/build-image.yml`, then pushes, runs
  `cosign sign` and `attest-build-provenance`. No scans yet. The spike lives on a branch
  and is **not merged**.
- First sample a same-repo run on central: publish the fixture from a dispatch. Check
  that a PR caller granting read-only permissions can call `build-image.yml` without a
  permissions validation error. Also check that the same read-only caller calling
  `publish-image.yml` **is** rejected, which confirms the reason for the split.
- Sample where the nested `./` reference resolves when it is called cross-repo: the
  central repo at the same SHA, or the caller's repo. If it resolves to the caller's
  repo, switch to the generated-workflows fallback in STANDARD section 4.
- Call it by SHA from the first image repo's spike branch (OD-3 default) using a
  `workflow_dispatch` on main. The orchestrator must arrange this, because publishing
  needs `refs/heads/main`. Alternative: publish to a throwaway tag in a spike GHCR
  package, `ghcr.io/d10scot/<app>-spike`, which is deleted afterwards.
- Capture the following, field names and identities only, in
  `_notes/C1-identity-sample.md`:
  - `cosign verify … -o json`, giving the SAN, issuer, and the github-workflow
    repository, ref, trigger and sha extensions;
  - `gh attestation verify --format json`, giving `signerWorkflow`, `sourceRepository`
    and `runnerEnvironment`;
  - the exact required-check names from the PR checks UI or API;
  - the `job_workflow_ref` format under SHA pinning, which should name
    `publish-image.yml` even when the signing job runs after a nested call.
- Update STANDARD 8.2, 8.3 and 12.2 from the sample, and drop PROVISIONAL.
- Negative sample: `cosign verify` with `--certificate-github-workflow-repository
  D10Scot/wrong` must fail, and `gh attestation verify` with a wrong
  `--signer-workflow` must fail. Record both outputs.

**C2. `build-image.yml` and `publish-image.yml`, full job graph** (STANDARD 4.3).
**Look before you gate:** first sample, in one throwaway Actions run, that `docker
load`, Trivy (`--input`) and Grype (`oci-archive:`) all accept the buildx
`type=oci,dest=` archive, and that regctl or crane can push it with the manifest digest
unchanged. Covers resolve,
verify-bases, the native per-arch build to OCI archives, the archive SHA-256 outputs,
the exact-archive publish via regctl or crane, the index, the tags, and `result`.

- Acceptance: on the central fixture, run `build-image.yml` from a PR, then
  `publish-image.yml` from a dispatch on a spike branch. The spike branch is refused by
  the publish condition. Show the job summary. The `publish` job asserts that each
  pushed platform digest equals the `build` job's digest output.
- Break-checks:
  - (a) tamper with an archive between build and publish (a test-only input flag is not
    allowed, so do it on a branch with a deliberate `echo x >> archive.tar` step). Publish
    must fail with a hash-mismatch message.
  - (b) run `publish-image.yml` from a non-main ref. Publish must be skipped with a
    notice, and no push may appear in the GHCR package versions.
  - (c) push a platform manifest re-serialised by a different tool, on a spike
    branch. The digest-equality assertion reddens.

**C3. DHI attestation gate (`verify-bases`)** (STANDARD 6.3), implemented as a pinned
script in the central repo and run inside the job. Base it on the referrers sample in
`_notes/01-research-evidence.md`. Re-sample one current DHI digest first, because
shapes can drift.

- Break-checks:
  - (a) change `keys/dhi.pub` by one byte. The key-hash check reddens.
  - (b) point at a non-DHI image digest, for example a docker.io library image. The
    gate fails with "no SLSA provenance referrer".
  - (c) flip the expected builder prefix. The gate fails with a builder-id message.
  - (d) require the level `SLSA_BUILD_LEVEL_4`. The VSA level check fails.

**C4. Scan gate** (STANDARD 7). Use the upstream vulnerability DBs (OD-4 default). Trivy and Grype on the archives, the HIGH/CRITICAL
fixed gate, SARIF upload, the expiry check, the setuid and shell or package-manager
filesystem check, and OSV-Scanner on lockfiles.

- Break-checks:
  - (a) fixture build stage pinned to a known-vulnerable package version. Both scanners
    redden.
  - (b) add an expired `.trivyignore.yaml` entry. The expiry step reddens, naming the
    CVE and the date.
  - (c) a Grype id missing from Trivy. The set-mismatch error appears.
  - (d) `COPY --chmod=4755` of a file in the final stage. The setuid check reddens,
    naming the file.

**C5. Smoke under hardened flags** (STANDARD 9.3), with the run line generated from
`hardening.yaml` and the `docker inspect` assertions.

- Break-checks:
  - (a) remove the `/tmp` tmpfs from the fixture's `hardening.yaml` while the fixture
    writes to `/tmp`. Smoke fails because the rootfs is read-only.
  - (b) make the fixture exit immediately. "container not running".
  - (c) wrap the run line in a test-only mutation that drops `--read-only`. The inspect
    assertion `ReadonlyRootfs` fails.

**C6. harden-runner egress.** Run every job in `audit` mode for at least two runs,
then collect the endpoints from the StepSecurity insights. Switch `build`, `scan`,
`publish` and `verify-bases` to `block` with explicit allowlists. Sample arm64 support
(assumption A-2).

- Break-check: remove `ghcr.io` from the publish allowlist. The push fails with a
  blocked-egress error. Revert.

**C7. `lint-image.yml` and `rescan-image.yml`** (STANDARD 5).

- For rescan, sample the GitHub issues API search response shape before writing
  the dedupe logic.
- Break-checks:
  - (a) rescan against a fixture digest with a known fixable HIGH. An issue opens with
    the label `cve`.
  - (b) re-run. The same issue is updated, not duplicated.
  - (c) clean digest. The issue is closed with a comment.
  - Lint: an unpinned action in the fixture makes zizmor redden.

**C8. Renovate preset and the `dhi.io` timestamp sample** (STANDARD 10).

- Write `renovate/image.json`.
- Confirm with a local dry run that the custom manager's `currentDigest` capture with
  `github-tags` updates both `APP_VERSION` and `APP_COMMIT`. This is PROVISIONAL in
  STANDARD 10.2.
- Validate it with `renovate-config-validator`, run as a digest-pinned container in
  `ci.yml`.
- Sample how Renovate's docker datasource treats `dhi.io`. Run a local
  `renovate --platform=local --dry-run=full` against the fixture, in a digest-pinned
  container, with `RENOVATE_HOST_RULES` fed from the keychain inside the command and a
  throwaway config dir. Record whether `releaseTimestamp` is present for
  `dhi.io/static` and `dhi.io/golang`. Report the result as input to OD-1. Do **not**
  change `minimumReleaseAgeBehaviour` without the user's decision.
- Break-check: a fixture `renovate.json` that sets `automerge: true` for
  github-actions. C04 fires. Also a preset edit with `minimumReleaseAge: "1 day"`.
  The validator passes but C04 fires.

**C9. Online checks C03 (reachability) and C12 (ruleset).** First take one real sample
of the compare API response (`status`, `ahead_by`, `behind_by`) for a reachable SHA and
for a SHA from a fork. Then take one of the rulesets API response. Then write the code.

- Break-checks:
  - (a) a fixture caller pinned to a fork SHA. C03 fires.
  - (b) a scratch ruleset with no required checks. C12 fires. Revert.

**C10. Central fixture end to end.** On PRs, `ci.yml` builds the fixture through
`build-image.yml` at the same commit, and `ci / result` depends on it. On pushes to
central `main`, `ci.yml` runs `publish-image.yml` for `ghcr.io/d10scot/hardened-fixture`
and then the STANDARD 8.3 verification commands against the published digest,
with `--repo D10Scot/hardened-images`. Record the successful verification output
(identities only) in `_notes/C10-fixture-verify.md`. This is the first point where
publish, sign and attest are observed, and it happens before v1.0.0.

**C11. Release v1.0.0.** Tag from `main`. The release notes list the input, output and
secret contract.

- Update STANDARD 8.3 and `templates/docs/VERIFY.md` with the verified strings.
- **Merge allowed** for the PRs in this phase once review passes. The tag is cut only
  after C1–C10 are merged.

---

## Phase D: templates and onboarding kit

**D1. Write `templates/`.** It holds the canonical `build.yml`, `lint.yml` and
`rescan.yml` callers, plus skeletons for `docs/SLSA.md`, `docs/VERIFY.md` (generated per
app by `scripts/render-verify.sh <app>`), `docs/known-defects.md`, `SECURITY.md`,
`README.md`, `hardening.yaml`, `.trivyignore.yaml`, `.grype.yaml` and `renovate.json`.
Rendering the templates for the fixture must give a C01–C11 clean result.
`templates/hardening.yaml` is an init skeleton written once by `render.py init`.

**D2. Write `ONBOARDING.md`**, the per-image checklist:

1. Choose the mode, with written justification.
2. Create the repo and set its secrets.
3. Apply the ruleset, using the required check names captured in C1.
4. Fill in the templates.
5. Make the first PR green.
6. Make the first publish and run the observed-L3 verify.
7. Update `docs/SLSA.md`.
8. Renovate: the `d10scot-renovate` App is installed on the repo and the repo is in discovery.

The image-repo workflow (separate agent sessions per image) consumes this checklist.

**D3. Scheduled fleet conformance.** Add a `fleet.yml` scheduled job in the central repo
that runs C03 and C12 online across all `D10Scot/*-hardened` repos. It opens an issue
for any drift. Its permissions are `contents: read` and `issues: write`, and reading other
repos' rulesets may need a token. Sample whether `GITHUB_TOKEN` can read other public
repos' rulesets. If it cannot, record this as a known defect and a user decision. Do
not add a PAT silently.

**D4. Self-hosted Renovate** (STANDARD 10.4, 10.6; KD-027, KD-028). Three phases, one reviewed PR each.

- Phase 1 (dry-run): `renovate.yml`, `renovate/global.js`, the config validator in `ci.yml` and the checker tests. `RENOVATE_DRY_RUN: full`. Owner then creates the App and the `renovate` environment (ONBOARDING step 8) and dispatches a run with `log_level: debug`. Expect `DRY-RUN` lines, no config-validation errors, no 403s; a `Would create branch` line appears only for an update that is inside the schedule window and past its release-age wait. If a single-repo token cannot fetch the public central preset, add `hardened-images` to the token's `repositories`.
  Done: dry run 50898535976 succeeded (403 on vulnerability alerts, since requested by the token step, unobserved; no `Would create branch` lines, all updates not-scheduled or pending).
- Phase 2 (real): remove `RENOVATE_DRY_RUN` from the step and from `env-regex`, and invert the test that pinned it, so the variable cannot return or pass through. Prerequisites: fleet C04/C05 observed on `main` (run 50907188002, #27); the C04 allowlist and central automerge guard (#33); dry runs 50898535976 and 50918364788. Expected, unobserved: STANDARD 10.6 (first real run, limits, stopping it). "Dashboard only" and "no security update" are expected only for the two repos in the dry runs; a repo onboarded later can differ: `audiobookshelf-hardened`, while it extends `v0.2.0`, can get security pull requests for its npm lock on any day (not from a tag with `enabledManagers`). The all-Monday window is on `main`; a repo on `v0.2.0` keeps `before 6am on monday`. Scheduled runs start hours late, so no date for the first ordinary branch is promised.
- Phase 3 (block): switch harden-runner to `block` with an allowlist from the sampled egress.

---

## Dependencies on the user (also returned as user_actions)

- **OD-1:** DECIDED 2026-12-03: no release-age wait for `dhi.io` (STANDARD 10.5).
- **OD-2:** SUPERSEDED 2026-12-08: Renovate is self-hosted in GitHub Actions and reads the `DHI_*` repo secrets (D4, STANDARD 10.6). No Mend app or portal.
- **OD-4:** vulnerability DB source: upstream (the default) or docker-ansible's private
  `ghcr.io/d10scot/trivy-db` mirror, made public or shared.
- **OD-3:** confirm the identity sample (C1) runs on the first image repo rather than on
  a dedicated canary repo.
- Record a new homelab decision superseding D14 in `homelab-supply-chain`. That is the
  user's repo and is not edited by this workflow.
