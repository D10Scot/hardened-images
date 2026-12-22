# Hardened images standard

Status: draft v0.2, 2026-11-29 (v0.2 records what the first central CI runs sampled; see section 16). This document is the specification that every
`D10Scot/<app>-hardened` repository and the central `D10Scot/hardened-images` repository
must meet. The conformance checker (section 13) enforces it mechanically wherever it can.
Where this file and an image repo disagree, this file wins until it is amended by a PR
to `D10Scot/hardened-images`.

Keywords: **MUST**, **MUST NOT**, **SHOULD** and **MAY** carry their RFC 2119 meanings.
Anything marked **PROVISIONAL** rests on a fact that has not yet been sampled live. It
must be confirmed, or corrected, by the PLAN task named beside it before an image repo
depends on it.

Sources: the global `AGENTS.md` "Supply chain" section (the parent rule set), the
reference pipelines in `D10Scot/docker-ansible` and `D10Scot/Dispatcharr`, the homelab
threat model (`Dionmm/homelab-supply-chain/docs`), and the primary-source research and
live samples recorded in `/Users/dion/git/hardened/_notes/01-research-evidence.md`.

---

## 1. Goals and threat model

Each image's goal is the highest assurance that can be reached for that application:

- the strongest provenance available, which is SLSA Build L3 where the build path allows it;
- every input pinned, verified and reproducible;
- the smallest runtime surface, running non-root on a read-only root filesystem;
- one patch path that works the same way for every image.

The threats, and the controls this standard applies to each, follow the homelab
threat model (D2) and extend it:

| # | Threat | Control in this standard |
| --- | --- | --- |
| T1 | Upstream tag re-pointed | Every base image, source ref, binary and action is pinned by digest or commit. Bumps arrive as Renovate PRs after a 7-day minimum release age (except `dhi.io` digests, 10.5, and security updates, 10.6, which do not wait). |
| T2 | Compromised maintainer or upstream build | Mode S rebuilds from source at a pinned commit with locked dependencies. Mode R verifies upstream signatures against a pinned identity. Mode W accepts only vendor L3 provenance that we verify ourselves. |
| T3 | Unpatched CVEs | Trivy and Grype gate every build. A weekly rescan opens an issue. Base digests and app patches automerge once green; security patches to apps are reviewed by a human (10.6). |
| T4 | Blast radius after compromise | DHI runtime bases with no shell and no package manager, UID 65532, read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, and no setuid binaries. |
| T5 | Compromised GitHub Action | Every action is pinned to a SHA, bumps get a human review, permissions are least-privilege, harden-runner audits egress, and zizmor lints every workflow. |
| T6 | A forged "our" image | Keyless cosign signatures and GitHub attestations whose signer is the central reusable workflow, bound to the caller repo and `refs/heads/main`. |
| T7 | Image repo tampers with its own provenance | All signing happens inside the central reusable workflow (SLSA L3 isolation). The caller can influence the build only through declared inputs and cannot touch signing. |

Out of scope: runtime admission on hosts, which belongs to the home-ansible and k8s
phases and is not part of this task; mirroring images to Docker Hub; and private images.

---

## 2. Assurance modes

Each image repo declares exactly one mode in `hardening.yaml` (`mode:`) and justifies
the choice in `docs/SLSA.md`. **Choose the mode that maximises assurance for that
app. Never pick a lower mode for convenience.** A lower mode is allowed only when every
higher mode is impossible, and the reason must be written down (for example, "no source
is published", or "a DHI image of this app already gives L3 and rebuilding adds
nothing").

| Mode | Name | Use when | What the pipeline must verify | Strongest claim allowed |
| --- | --- | --- | --- | --- |
| **S** | Source build | Source is public and buildable. This is the default. | Upstream git tag resolves to the pinned commit (`APP_COMMIT`). Upstream's signature on the tag or commit is verified if upstream signs. Dependencies install frozen from committed or upstream lockfiles with hashes. Build stages use verified DHI `-dev` images. | **SLSA Build L3** for our build of the source, once observed (section 8). Upstream source integrity is "pinned commit", which is not an upstream SLSA claim. |
| **R** | Repackage verified binary | Upstream ships only binaries, or a source build is infeasible (for example, a proprietary vendor binary). | The upstream artifact's signature or attestation is checked against a pinned identity or key (cosign verify-blob, `gh attestation verify`, minisign or GPG with a committed key fingerprint). Where none exists, a committed SHA-256 pinned per arch. | **SLSA Build L3 for the repackaging step only.** The docs must state the upstream artifact's own level, or "none, unsigned". |
| **W** | Verify-and-wrap | A DHI image of the app exists (for example, `dhi.io/traefik`) and its own provenance is L3. | The DHI attestation gate (section 6.3) on every platform digest. The wrapper adds only metadata or config and **no executable content**. | **Upstream (DHI) SLSA Build L3**, verified through the DHI VSA. Our own re-sign is Build L3 for the wrap step. |

Mode R with an unsigned upstream is the weakest permitted shape. For such an image,
app-version automerge is disabled (section 10.3), and the README states it on the
first screen.

---

## 3. Architecture

```
D10Scot/hardened-images            (central, public)
  .github/workflows/build-image.yml     reusable: verify bases -> build -> scan -> smoke  (no write scopes; PR entry point)
  .github/workflows/publish-image.yml   reusable: nests build-image.yml, then publish/sign/attest (main entry point; the signer)
  .github/workflows/lint-image.yml      reusable: hadolint, actionlint, zizmor, gitleaks, conformance
  .github/workflows/rescan-image.yml    reusable: weekly rescan of published digests -> issues
  .github/workflows/ci.yml              central repo's own CI (lint, checker tests, fixture image)
  checker/                              conformance checker + fixtures + break-check tests
  keys/dhi.pub                          DHI public key, committed, hash pinned in the workflow
  renovate/image.json                   shared Renovate preset
  templates/                            canonical caller workflows and docs skeletons
  STANDARD.md  PLAN.md  ONBOARDING.md  docs/known-defects.md  SECURITY.md  README.md

D10Scot/<app>-hardened              (one per image, public)
  Dockerfile  hardening.yaml  renovate.json  .trivyignore.yaml  .grype.yaml
  .github/workflows/{build,lint,rescan}.yml   thin callers, pinned to a central SHA
  tests/smoke.sh (optional extra probes)  docs/{SLSA,VERIFY,known-defects}.md  SECURITY.md  README.md
```

The central repo **supersedes homelab decision D14**. Record this as a new decision in
`Dionmm/homelab-supply-chain/docs/decisions.md` when the user next works in that repo.
This task does not edit that file.

### 3.1 Versioning of the central workflows

- Callers **MUST** reference central reusable workflows by full 40-character commit SHA,
  with the release tag as a trailing comment: `uses: D10Scot/hardened-images/.github/workflows/build-image.yml@<sha>  # v1.2.0`.
- The central repo tags releases `vMAJOR.MINOR.PATCH`. A breaking change to inputs or
  outputs is a MAJOR bump.
- That SHA **MUST** be reachable from `D10Scot/hardened-images` `main` (this is the
  impostor-commit guard, checker C03).
- Renovate's `github-actions` manager bumps these refs. They are never automerged (section 10).

---

## 4. Reusable workflow contract: `build-image.yml` and `publish-image.yml`

There are two entry points because GitHub validates a called workflow's requested
permissions against the caller job's grant when the run starts, even for jobs that
an `if:` later skips. A single workflow with a `publish` job would make every PR run
fail validation under a read-only PR caller.

- **`build-image.yml`** contains `resolve`, `verify-bases`, `build`, `scan`, `smoke` and
  `result`. Its highest scope is `security-events: write`. PRs call it.
- **`publish-image.yml`** takes the same inputs and secrets. It first calls
  `build-image.yml` as a nested reusable workflow (job `build`), then runs `publish`
  and its own `result`. It is the **only** workflow that signs, so its
  `job_workflow_ref` is the signer identity (section 8.2). Pushes to `main`, the
  schedule and dispatch on `main` call it.
- **PROVISIONAL (PLAN C1):** whether a nested `uses: ./.github/workflows/build-image.yml`
  resolves to the central repo at the same commit or to the caller's repo. If it
  resolves to the caller, both files are instead generated from one source by
  `scripts/gen-workflows.py`, and central CI fails if the committed files differ from
  the generated ones. Either way, the job graph in 4.3 is identical in both.

### 4.1 Inputs (`on.workflow_call.inputs`)

| Input | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `image` | string | yes | — | Image name without registry, for example `sonarr`. Published as `ghcr.io/d10scot/<image>`. |
| `dockerfile` | string | no | `Dockerfile` | Path relative to repo root. |
| `context` | string | no | `.` | Build context. |
| `platforms` | string | no | `linux/amd64,linux/arm64` | Each platform builds natively: amd64 on `ubuntu-24.04`, arm64 on `ubuntu-24.04-arm`. QEMU is **forbidden**. |

`publish-image.yml` publishes only when `github.event_name` is `push`, `schedule` or
`workflow_dispatch` **and** `github.ref == 'refs/heads/main'`. Otherwise its `publish`
job is skipped with a notice. This publish condition is evaluated inside the central
workflow, and the caller cannot forge either value.

A `push` additionally publishes only when the image repo's inputs changed (KD-024).
`resolve` computes `inputs_fingerprint`, a sha256 over the sorted `<mode> <blob sha> <path>`
lines of `git ls-tree -r HEAD`, leaving out files that cannot change the image: `**/*.md`,
`docs/**`, `LICENSE`, `LICENSE.*`, `COPYING*`, `.github/ISSUE_TEMPLATE/**`,
`.github/PULL_REQUEST_TEMPLATE*`, `CODEOWNERS`, `.github/CODEOWNERS`, `.gitignore`,
`.editorconfig`, `renovate.json`, `.github/renovate.json` and `.github/renovate.json5`
(the list is fixed centrally, not an input; only `**/*.md` matches at any depth, the rest are repo-root paths).
`.gitattributes` and workflow files are never ignored. An ignorable path inside the build
context that the build can read is **not** ignored: a `COPY` or `ADD` without `--from`
whose source is `.`, a directory holding it, the path or a glob matching it, or any
`RUN --mount=type=bind` without `from=`, brings every ignorable context file it can reach
back into the fingerprint. A construct the parser cannot read counts as consuming, and so does any tracked
symlink anywhere in the tree (with one present nothing is ignored, because a link can point into or out of the
context). `.gitattributes` is never ignored (it changes checkout bytes). The Dockerfile, its `.dockerignore`, and the context's `.dockerignore`,
`hardening.yaml`, `.trivyignore.yaml`, `.grype.yaml` and `tests/smoke.sh` are always included, whatever the list says.
On a `push`, `publish` compares the fingerprint with the annotation
`io.github.d10scot.inputs-fingerprint` on the index currently tagged `latest`. When they
are equal, and `latest` and the `<version>` tag are one digest, and the index and every platform digest of
`latest` carry a cosign signature that verifies against this workflow's identity (`publish-image.yml` on
`refs/heads/main` or a commit, certificate repository equal to the caller) plus verified provenance (and SPDX and CycloneDX
attestations on the platforms), all read by the one digest `latest` had when checked, it pushes nothing, reports `published=false` with a `skipped_reason`, and the
`attest` job is skipped. The annotation alone is only a claim: any workflow in the image repo with package write
can set it, and a failed `attest` leaves an unsigned `latest`; the verification closes both. It does not stop a
package writer from retagging `latest` and `<version>` to an older, genuinely signed index with the same inputs
fingerprint (same inputs, older OS packages): pushes then keep skipping until the weekly rebuild. A missing fingerprint, tag or annotation, a read error, or any
other event (`schedule`, `workflow_dispatch`) publishes as before, so the weekly rebuild
of section 11 is unaffected. A publish writes the annotations
`io.github.d10scot.inputs-fingerprint` and `org.opencontainers.image.revision` (the
caller commit) on the index.

The app version is **not** an input. `resolve` reads it from the Dockerfile's
`ARG APP_VERSION` default (the single source Renovate updates), so it cannot drift.

No other inputs exist. In particular, the workflow takes **no shell commands, no
extra build-args and no free-form scanner flags**. Caller influence is limited to the
table above (the SLSA L3 "parameters are declared" requirement). Smoke behaviour comes
from `hardening.yaml` and the optional `tests/smoke.sh`, which run only in jobs that
hold no `id-token` and no write scope (section 4.3).

### 4.2 Secrets (`on.workflow_call.secrets`)

| Secret | Required | Use |
| --- | --- | --- |
| `DHI_USERNAME` | yes | Read-only pull from `dhi.io` (base images, attestation referrers). |
| `DHI_TOKEN` | yes | As above. |

Callers **MUST** pass these by name. `secrets: inherit` is **forbidden** (checker C05).
`GITHUB_TOKEN` is the only other credential. The workflow uses it for GHCR push and
attestation, in the publish job only.

### 4.3 Jobs and permissions

The caller's job permissions are the ceiling for every job in the called workflow.
Each reusable job then narrows them. Job order:

| Job | Runner | Permissions (job level) | Does | Must not |
| --- | --- | --- | --- | --- |
| `resolve` | ubuntu-24.04 | `contents: read` | Parses the Dockerfile `FROM` lines, `ARG APP_VERSION` and `hardening.yaml` (including `egress.build`). Emits the base digest list, the tags and the build egress allowlist. | Hold secrets. |
| `verify-bases` | ubuntu-24.04 | `contents: read` | Runs the DHI attestation gate (section 6.3) on every `dhi.io` `FROM` digest × platform. Runs the publisher-signature check (6.1) on every declared non-DHI build base, and the Mode R upstream signature check. | Build. |
| `build` (matrix: platform) | native per arch | `contents: read` | `docker buildx build` to an **OCI archive**. Records the per-platform manifest digest and the archive SHA-256 as job outputs (NOT YET: they travel in the artifact's `meta.json`; known defect KD-015). Uploads the archive with `actions/upload-artifact` (retention 7 days). Uses DHI creds for base pulls only. | Push, or hold `id-token` or `packages: write`. |
| `scan` (matrix: platform) | ubuntu-24.04 | `contents: read`, `security-events: write` | Trivy + Grype on the archive (section 7), SARIF upload, the expiry check on the ignore files, and the setuid/setgid scan of the image filesystem. | Push or sign. |
| `smoke` (matrix: platform) | native per arch | `contents: read` | Loads the archive and runs it under the hardening contract (section 9.3), then runs `tests/smoke.sh` if present. | Hold secrets. |
| `publish` (in `publish-image.yml` only) | ubuntu-24.04 | `contents: read`, `packages: write` | Only when the publish condition in 4.1 holds. Downloads the archives and checks each SHA-256 against the `scan` outputs. Pushes the **exact scanned archives** with a pinned `regctl` container, asserts each pushed platform manifest digest equals the scanned digest, creates the index and applies tags. | Run `docker build`, run any caller-supplied file, check out caller code, or hold `id-token`. |
| `attest` (matrix: index and each platform; `publish-image.yml` only) | ubuntu-24.04 | `contents: read`, `packages: write`, `id-token: write`, `attestations: write`, `artifact-metadata: write` | Cosign signs each digest, attests provenance, and for each platform generates SPDX and CycloneDX SBOMs with syft from the published archive and attests them (section 8). Holds the signing scope but does not push images or run caller code. | Check out caller code. |
| `result` | ubuntu-24.04 | none | `if: always()`. In `build-image.yml` it fails unless every job is `success`. In `publish-image.yml` it fails unless the nested build passed and `publish` is `success`, where `publish` may be `skipped` only when the publish condition is false. The PR-side `result` is the required status check. | — |

Workflow-level `permissions: {}`. Every job starts with
`step-security/harden-runner` (pinned). Egress policy per job:

- `verify-bases`, `scan` and `publish` use `egress-policy: block` with fixed allowlists
  owned by the central repo.
- `build` uses `block` with the central baseline **plus** the hosts that the image repo
  declares in `hardening.yaml` `egress.build`, for example `registry.npmjs.org` or
  `proxy.golang.org`. The baseline is fixed in the central workflow and holds only what
  the central steps need for any app: Docker Hub and dhi.io with their redirect hosts,
  PyPI for the hash-locked checker venv, and the Actions artifact and results hosts. It
  names no language host; an upstream `git clone` or module download is the image repo's to
  declare. It lists `github.com` only as insurance for the two checkout steps, because the
  agent's hardcoded implicit list lacks it (KD-005 caveat 3). `resolve` validates every declared host (lower-case DNS
  name with at least one dot, no wildcard, scheme, port or IP literal, at most 253
  characters; anything else fails the run), de-duplicates and sorts them, and emits them as
  the `build_egress` output (`host:443`, space separated). `build` splices that output into
  `allowed-endpoints` and uses it nowhere else, so a declared value never reaches a shell.
  A declared list can only add named hosts on port 443. C07 requires a reason for each host
  and applies the same hostname rule, so lint catches a bad host before CI does.
- `smoke` uses `egress-policy: audit`, because the app may phone home.

Each block list is sampled in audit mode first (PLAN task C6). `verify-bases`, `build`, `scan` and `publish` run in `block` with explicit allowlists; every other job still runs in `audit` (KD-005). Each `actions/checkout` sets
`persist-credentials: false`.

The design rule: **the bytes that were scanned and smoke-tested are the bytes that are
published.** docker-ansible rebuilds in its publish job and Dispatcharr re-resolves
`:latest` before signing. Neither is allowed here. Digests flow only through job
outputs.

### 4.4 Outputs (`on.workflow_call.outputs`)

| Output | Value |
| --- | --- |
| `index-digest` | `sha256:…` of the published multi-arch index, or empty when not published, including a push skipped for unchanged inputs (4.1). |
| `platform-digests` | JSON object `{"linux/amd64":"sha256:…","linux/arm64":"sha256:…"}`, always set. On a PR these are the build digests. |
| `published` | `"true"` or `"false"`. `"false"` also for a push skipped because its inputs fingerprint equals the one on `latest` (4.1); callers that need a digest then read the one at `latest`. |
| `image-ref` | `ghcr.io/d10scot/<image>@<index-digest>` when published. |

### 4.5 Tags

The registry is `ghcr.io/d10scot/<image>`, and the package is public and linked to the
image repo. Tags pushed on publish (a push with unchanged inputs moves none of them, 4.1):

- `<version>`: rolling for that upstream version (`APP_VERSION` without a leading `v`), moved by rebuilds.
- `<version>-<shortsha>`: one per commit of the image repo. It is pushed only if absent, so a weekly rebuild of the same commit never moves it.
- `latest`.

Consumers **SHOULD** pin by digest. Tags are conveniences.

### 4.6 Reproducibility

Builds set `SOURCE_DATE_EPOCH` to the image repo commit time and use buildx
`rewrite-timestamp=true`. The weekly rebuild (section 11) compares its per-platform
digests with the current published ones and records a match or mismatch in the job
summary. Reproducibility is a measurement here, not a gate, until three consecutive
weekly runs match. After that it **MAY** be promoted to a gate by amending this
standard.

---

## 5. Reusable workflows: `lint-image.yml` and `rescan-image.yml`

`lint-image.yml` takes no inputs and needs no secrets. Permissions: `contents: read`.
It runs hadolint (with the central `.hadolint.yaml`), actionlint, zizmor (online audits
on, with a plain output format so findings fail the job), gitleaks over full history,
and the conformance checker (section 13). Each tool runs as a digest-pinned container
(never a tool fetched or built at run time from a mutable tag, so `zizmor-action` and `rhysd/actionlint` are not used). It has a `result` aggregate job.

`rescan-image.yml` takes the input `image`, an optional input `context` (default `.`, the directory holding `.trivyignore.yaml` and `.grype.yaml`; image repos use the template, which does not pass it, enforced by C05) and no secrets (it pulls only our own published image with `GITHUB_TOKEN`). Its jobs are:

- `scan`, with `contents: read` and `packages: read`. It resolves the current digest of
  every published rolling tag and first verifies our own signature on it (as a
  consumer would). It then runs Trivy + Grype with the repo's ignore files and today's
  DB.
- `report`, with `issues: write` only. It opens or updates one issue per image per
  affected digest, titled `[cve] <image>@<digest12>`, labelled `cve`. The body lists
  the fixable HIGH/CRITICAL findings. When a later rescan is clean, it comments and
  closes the issue.

Neither workflow ever holds `id-token` or `packages: write`.

---

## 6. Inputs: bases, sources, dependencies

### 6.1 Base images

- Every runtime (final) stage is `FROM dhi.io/<name>:<tag>@sha256:<index digest>` and
  uses a **runtime (non `-dev`) variant**. The live sample showed runtime variants
  run as `User 65532` and `-dev` variants as `User 0` with a toolchain.
- Build stages **SHOULD** use `dhi.io/<name>:<tag>-dev@sha256:…`. A non-DHI build
  stage (for example, a toolchain that DHI does not ship) is allowed only when all of
  the following hold. It is digest-pinned. It is declared in `hardening.yaml`
  `build_bases:` with its verification: `{image, verify: cosign-keyless, identity,
  issuer}`, `{…, verify: gh-attestation, repo}`, or `{…, verify: none, reason}`.
  `verify-bases` runs the declared check, and `verify: none` is recorded as a deviation
  in `docs/SLSA.md` and `docs/known-defects.md`. Its outputs **MUST NOT** carry a package manager into
  the runtime stage.
- `COPY --from=<image>` follows the same pinning rule.

### 6.2 Source (Mode S)

- The Dockerfile declares, in this exact form:
  ```dockerfile
  # renovate: datasource=github-tags depName=<owner>/<repo>
  ARG APP_VERSION=v1.2.3
  ARG APP_COMMIT=<40-hex>
  ```
  Renovate's custom manager (section 10.2) updates both together: it captures
  `currentDigest` from the github-tags datasource.
- The build stage clones `--depth 1 --branch "${APP_VERSION}"` and **MUST** fail
  unless `git rev-parse HEAD` equals `APP_COMMIT`. If upstream signs its tags, the
  stage also verifies the signature against a committed key or allowed-signers file.
- Dependencies install from lockfiles in frozen mode: `npm ci`, `pnpm install
  --frozen-lockfile`, `go mod download` with `GOFLAGS=-mod=readonly` and the
  default GOSUMDB, `dotnet restore --locked-mode`, `pip install --require-hashes`,
  `cargo build --locked`. If upstream has no lockfile, the image repo commits one,
  generated by a script in `scripts/` with a 7-day `--exclude-newer`-style cutoff
  where the tool supports it.
- OSV-Scanner runs on those lockfiles in `scan` (pinned container) with the same
  gate as section 7. The lockfiles live inside the build stage, so `scan` fetches the
  upstream repository at `APP_COMMIT` and scans that tree, plus the image repo's own
  context directory for any lockfile committed under this section. The Dockerfile
  **MUST** declare exactly one `ARG APP_COMMIT=` default and one renovate annotation
  (the scan reads them and fails closed otherwise). The scan ignores any
  `osv-scanner.toml` in the scanned trees (an empty config from outside them is
  forced) and `.gitignore` files, so only `.trivyignore.yaml` (7.1) can waive a
  finding. A CVSS >= 7.0 finding with a fixed version is a failure. A fixable finding
  OSV has no score for is rated by its GHSA alias (GitHub's severity, read from
  `api.osv.dev`): HIGH or CRITICAL fails, lower ratings and findings with no GHSA
  alias are warned, and a failed lookup fails the job. A Mode S upstream with no
  lockfile found fails the job.
- **Only what the image installs blocks** (decided 2026-12-22). Two classes of a
  fixable HIGH+ (or unrated) finding are warned instead: one annotation per
  lockfile and class with the package list, one log line per finding, and the job
  summary. No advisory is looked up for them. Two things come first: an
  unparseable severity still blocks, even in these classes, and a finding named by
  an unexpired ignore entry (7.1) is counted as ignored, not as either class.
  - **dev-only:** every occurrence of that name and version in the lockfile is a
    development dependency. The gate computes this from the lockfile, never from
    the scanner's `dependency_groups`:
    - `package-lock.json` / `npm-shrinkwrap.json` v2 or v3: the entry has
      `dev: true` (`devOptional` and `optional` are production).
    - `pnpm-lock.yaml` 9.x: not reachable from any importer's `dependencies` or
      `optionalDependencies`.
    - `yarn.lock` v1: not reachable from the `dependencies` and
      `optionalDependencies` of the `package.json` beside it. A production URL, git
      or `file:` dependency is recorded under the name it was asked for, so every
      package of its version counts as production.
    - Every other format has no dev notion: all production.
  - **not installed:** the lockfile is declared in `hardening.yaml`
    `scan.not_installed` (9.2) because no Dockerfile stage installs from it. A
    lockfile that a build stage installs and ships only as a bundle is installed.
    This applies to the upstream scan only, never to the image repo's own
    lockfiles. It takes precedence over dev-only.
- A lockfile the gate cannot classify (parse error, unsupported version, a
  dependency that does not resolve, a reported package that is not in it, a
  symlink, yarn workspaces, a pnpm `file:` or outside `link:` dependency) counts
  wholly as production, and a warning says why.

### 6.3 DHI attestation gate (`verify-bases`)

This gate applies to every `FROM` and `COPY --from` whose registry is `dhi.io`. Non-DHI
build bases are covered by 6.1. It is built on the live sample in
`_notes/01-research-evidence.md`. That sample
showed DHI signs with a **key**, not keylessly. Its attestations are OCI 1.1 referrers on
`dhi.io` attached to each **platform** manifest digest, and `cosign verify-attestation`
on the image does **not** find them. For each `FROM` index digest and each built
platform, the gate does the following:

1. It fetches the pinned index and requires `sha256(bytes) == index digest` (the registry is not trusted to honour a digest), then resolves the platform manifest digest `P` from it. Each attestation manifest `A` is hash-checked against its digest in the same way, and each statement blob against its layer digest.
2. It fetches `GET https://dhi.io/v2/<repo>/referrers/<P>` (bearer token from
   `https://dhi.io/token`, `service=registry.docker.io`, scope pull).
3. It selects the referrers with `artifactType == application/vnd.in-toto+json` and
   `in-toto.io/predicate-type` equal to `https://slsa.dev/provenance/v1` and to
   `https://slsa.dev/verification_summary/v1`. Each **MUST** be present.
4. For each selected attestation manifest `A`, it runs
   `cosign verify dhi.io/<repo>@<A> --key keys/dhi.pub`, **with** transparency-log
   verification. `--insecure-ignore-tlog` is **forbidden** unless a recorded sample
   shows it is required for that image, which then becomes a known defect with an
   expiry.
5. It checks that the attestation manifest's `subject.digest == P`, and that the
   in-toto statement layer's `subject[].digest.sha256` contains `P`.
6. It checks the provenance predicate's `runDetails.builder.id` starts with
   `https://github.com/docker-hardened-images/`, and that the VSA has
   `verificationResult == "PASSED"` and contains `"SLSA_BUILD_LEVEL_3"` in
   `verifiedLevels`.
7. `keys/dhi.pub` is committed in the central repo. The workflow checks its SHA-256
   against the constant `1d02bbccf149283ae6288d96264dcad3fb23ee1911d90324a48eab28e4cb8a5f`
   before use. A key rotation is a reviewed PR that changes both.

Any failure stops the pipeline before `build`. The job summary lists each base, each
`P`, each `A`, the builder id and the VSA level.

---

## 7. Vulnerability gate

- **Scanners:** Trivy and Grype, both as digest-pinned containers (not marketplace
  actions with mutable internals). Each uses its upstream DB with the scanner's own
  integrity check: Trivy verifies the DB artifact, and Grype verifies its listing
  checksum. The existing mirror `ghcr.io/d10scot/trivy-db:2` is **private** (checked
  2026-11-29 with `gh api`), so using it would need cross-repo package access for every
  image repo. See OD-4.
- **Gate:** severity **HIGH or CRITICAL with a fix available** fails the job. That is
  Trivy `--severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --ignorefile
  .trivyignore.yaml` and Grype `--fail-on high --only-fixed --config .grype.yaml`.
  Unfixed findings are reported, not gated. This is stricter than docker-ansible,
  which gates CRITICAL only, and matches AGENTS.md.
- **Reporting:** a second, non-gating pass of each scanner uploads all severities as
  SARIF to code scanning.
- **Report-only window:** none. The DHI runtime bases make the gate achievable from day
  one. If an image cannot meet it, the fix is an exception entry (below) or a mode or
  base change, never a weaker gate.

### 7.1 Exception files

`.trivyignore.yaml` is the record of reason and expiry:

```yaml
vulnerabilities:
  - id: CVE-2026-12345
    purls: ["pkg:golang/example.com/mod"]   # SHOULD scope to the package
    statement: "Not reachable: <why>. Upstream fix tracked in <link>. Approved <who> <date>."
    expired_at: 2027-01-31                   # REQUIRED, at most 90 days after the entry's commit date
```

`.grype.yaml` mirrors it:

```yaml
ignore:
  - vulnerability: CVE-2026-12345
    package: { name: example.com/mod }
    reason: "See .trivyignore.yaml entry CVE-2026-12345 (expires 2027-01-31)."
```

The rules for these files:

- Every Trivy entry **MUST** have `statement` and `expired_at`. Trivy silently stops
  honouring an expired entry, and Grype has no expiry field, so the `scan` job and the
  checker (C09) **fail on any entry whose `expired_at` is before today (UTC)**. The
  message names the CVE and the date.
- The set of Grype `vulnerability` ids **MUST** equal the set of Trivy `id`s, and every
  Grype rule **MUST** have a `reason`.
- An empty file is `vulnerabilities: []` or `ignore: []`. Both files are always present.

---

## 8. Signing, attestation and SLSA claims

### 8.1 What is produced (publish job, inside the reusable workflow)

| Artifact | Subject | Tool |
| --- | --- | --- |
| cosign signature | index digest, plus each platform digest (`cosign sign --recursive`) | cosign (pinned via `sigstore/cosign-installer`), keyless via GitHub OIDC |
| SLSA provenance v1 | index digest, **and** a second attestation per platform digest | `actions/attest-build-provenance`, `push-to-registry: true` |
| SBOM, SPDX JSON | **each platform digest** (per-arch contents differ) | syft (digest-pinned container) on the pushed platform digest → `actions/attest` with `sbom-path`, `push-to-registry: true`, `create-storage-record: false` (a Dispatcharr finding) |
| SBOM, CycloneDX JSON | each platform digest | same as SPDX. This is what DHI also publishes, and it feeds consumer scanners. |

BuildKit's own in-image provenance and SBOM are disabled (`provenance: false`,
`sbom: false`) so that the index digest is exactly the set of scanned manifests. The
signed GitHub attestations replace them.

### 8.2 Signer identity

The Fulcio GitHub principal puts the **reusable
workflow's** `job_workflow_ref` in the certificate SAN. For the signing job that is
`publish-image.yml`. Sampled from a SHA-pinned cross-repo call on 2026-12-21
(`D10Scot/forward-auth-hardened` publish run 50908384283: SAN ending `@<40-hex>`, issuer,
source repository and `refs/heads/main` as below). Expected values for image repo `D10Scot/<app>-hardened`:

- SAN: `https://github.com/D10Scot/hardened-images/.github/workflows/publish-image.yml@<40-hex sha>`
- Issuer: `https://token.actions.githubusercontent.com`
- Source repository (cosign `--certificate-github-workflow-repository`): `D10Scot/<app>-hardened`
- Source ref (`--certificate-github-workflow-ref`): `refs/heads/main`

Because the SAN carries a commit SHA, an identity regexp alone would accept any commit
in the central repo's network. Verification therefore always pins the source repo and
ref as well, and the checker (C03) guarantees that callers only use SHAs reachable from
central `main`.

### 8.3 Verification commands (template for `docs/VERIFY.md`)

```bash
IMAGE=ghcr.io/d10scot/<app>
DIGEST=$(docker buildx imagetools inspect "${IMAGE}:latest" --format '{{json .Manifest}}' | jq -r .digest)

# 1. Signature - signer is the central reusable workflow, called from the main branch of this repo
cosign verify "${IMAGE}@$DIGEST" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/D10Scot/hardened-images/\.github/workflows/publish-image\.yml@[0-9a-f]{40}$' \
  --certificate-github-workflow-repository D10Scot/<app>-hardened \
  --certificate-github-workflow-ref refs/heads/main

# 2. SLSA provenance - L3 shape, the signer workflow differs from the source repo
gh attestation verify "oci://${IMAGE}@$DIGEST" \
  --repo D10Scot/<app>-hardened \
  --signer-workflow D10Scot/hardened-images/.github/workflows/publish-image.yml \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners

# 3. SBOM, per platform digest
P=$(docker buildx imagetools inspect "${IMAGE}@$DIGEST" --format '{{json .Manifest}}' | jq -r '.manifests[]|select(.platform.architecture=="amd64").digest')
gh attestation verify "oci://${IMAGE}@$P" --repo D10Scot/<app>-hardened \
  --signer-workflow D10Scot/hardened-images/.github/workflows/publish-image.yml \
  --predicate-type https://spdx.dev/Document/v2.3
```

The exact strings (the regexp and the SPDX predicate type) were sampled with these commands
against the published `forward-auth` digest on 2026-12-21; verification with the wrong
workflow repository or the wrong signer workflow was rejected. Variables are braced
(`${IMAGE}:latest`) because zsh reads `$IMAGE:latest` as a modifier and mangles the reference.
The checker (C10) pins `docs/VERIFY.md` to the generated template.

### 8.4 SLSA claims

An image repo's `docs/SLSA.md` **MUST** contain the following:

- The mode (S, R or W) and the reason no higher mode applies.
- The build level claimed. The claim is **"SLSA Build L3 (observed)"** only after a
  `gh attestation verify` with `--signer-workflow` and `cosign verify` (8.3) have
  **succeeded against a published digest**. The digest, the date and the command
  output summary go in the file. Until then the file says **"Designed for L3, not
  observed: <reason>"**.
- The upstream's own assurance (DHI VSA level for each base, the upstream signature
  status, or "unsigned").
- A list of deviations (non-DHI build stages, exceptions to the hardening contract).

The L3 argument, which matches GitHub's documented path: the build runs on
GitHub-hosted ephemeral runners. Provenance is generated by and signed inside a
reusable workflow in a different repository, which the caller can influence only
through the inputs in 4.1. Signing keys are short-lived OIDC-bound certificates,
available only to the `publish` job, which runs no caller-controlled code.

---

## 9. Runtime hardening contract

### 9.1 Image requirements (checked by the checker and `scan`)

- The final stage is a DHI runtime variant, and it **MUST NOT** contain `RUN`. Only
  `COPY`, `ENV`, `USER`, `WORKDIR`, `EXPOSE`, `LABEL`, `ENTRYPOINT`, `CMD`,
  `HEALTHCHECK`, `VOLUME`, `STOPSIGNAL` and `ARG` are allowed (C06). Ownership is set
  with `COPY --chown=65532:65532` and `--chmod`.
- `USER` is numeric `UID:GID`, defaulting to `65532:65532`. A different UID is allowed
  only when the app requires it (for example, to match a host file-ownership
  convention such as Unraid's `99:100`), and must be stated with a reason in
  `hardening.yaml`. UID 0 is **forbidden**.
- The image filesystem has no setuid or setgid files. The `scan` job checks the layer
  tars and fails, naming each file it finds.
- There is no shell or package manager in the final image. The DHI runtime provides
  this. The `scan` job fails if `/bin/sh`, `apk`, `apt`, `dpkg` or `rpm` exist in the
  final filesystem, unless `hardening.yaml` lists the path with a reason.
- `EXPOSE` uses ports ≥ 1024.
- **Dependency notices.** An image that redistributes compiled-in or bundled third-party
  code (statically linked Go modules, vendored Node packages, the Go toolchain's runtime)
  carries each component's licence and NOTICE file under `/usr/share/doc/<app>/`
  (BSD, MIT and Apache-2.0 require the notice in binary redistributions; an SBOM names
  the licence but does not reproduce it). The build stage collects them (for Go,
  `go list -deps` and each module's `LICENSE*`/`COPYING*`/`NOTICE*`) and the final stage
  copies them in. C06 requires a `COPY` into `/usr/share/doc/` in the final stage; an
  image that ships none gives `notices_none_reason` in `hardening.yaml`. C06 checks that
  notices are shipped, not that they are complete; the fixture's smoke and review confirm
  completeness for its own dependencies.
- A `HEALTHCHECK` **SHOULD** exist and must use the app binary itself (there is no
  shell, so no `curl` or `wget`).
- OCI labels: `org.opencontainers.image.{source,revision,version,licenses,title}`.
  `source` is the image repo.

### 9.2 `hardening.yaml` (required, schema enforced by C07)

```yaml
mode: S                      # S | R | W  (section 2)
user: "65532:65532"          # must equal Dockerfile USER
read_only: true              # false only with read_only_reason
writable:                    # every path the app writes; nothing else is writable
  - path: /tmp
    type: tmpfs
    options: "size=64m,mode=1777"
  - path: /config
    type: volume
    reason: "app database and settings"
cap_add: []                  # each entry: {cap: NET_BIND_SERVICE, reason: "..."}
ports:
  - 8989
smoke:
  ready:                     # one of http | tcp | log
    http: "http://127.0.0.1:8989/ping"
    expect_status: 200
  timeout_seconds: 90
  env:                       # non-secret env needed to start
    TZ: Etc/UTC
egress:
  build:                     # extra hosts the build stage may reach (dependency registries)
    - {host: proxy.golang.org, reason: "go module download (go.sum verified)"}
build_bases: []              # non-DHI build stages only (6.1)
exceptions: []               # {rule: <checker id or 9.1 item>, reason: "...", expires: YYYY-MM-DD}
scan:                        # optional; mode S only
  not_installed:             # upstream lockfiles no Dockerfile stage installs from (6.2)
    - {path: docs-site/pnpm-lock.yaml, reason: "documentation site, never built into the image"}
    - {path: package-lock.json, replaced_by: lock/package-lock.json, reason: "overlay, KD-001"}
```

`scan.not_installed`: `path` and `reason` are required; `replaced_by` is optional and no other key is
allowed. `path` is relative to the upstream source root; `replaced_by` is the lockfile the image repo
installs instead, relative to its context, with the same file name. Both are normalised relative paths
without `..` or glob characters, and no `path` repeats. The scan gate fails on an invalid block, on a
`path` that is not a file upstream (a stale entry), and on a `replaced_by` that is not a file in the
context or was not scanned there. The claim itself is reviewed, not proven by the pipeline.

**Go modules under egress `block`** (issue #38; documentation, no checker rule). `proxy.golang.org`
redirects some module downloads to `storage.googleapis.com`. Do not declare that host: anyone can
put a bucket there, and a declared host is open to every `RUN` of the job that has the network
(`--network=none` steps are exempt). `github.com`, in the baseline, is also a host where anyone can
publish; the gain is not adding a second one. `go.sum` verifies the content whichever route is used.

- Set `GOPROXY="https://proxy.golang.org|direct"` in the build stage. The separator is a **pipe**:
  with a comma Go falls back only on 404 or 410, with a pipe on any error, a refused redirect
  included. Go then fetches that module from its source.
- **Limit.** `direct` needs every host on the way to be reachable. A redirected module on a vanity
  host such as `google.golang.org` needs that host declared in `egress.build` (and the VCS host it
  points to, if the baseline does not have it). `github.com` is in the baseline.
- **Download with the network, run third-party code without it.** Only the dependency downloads
  (`go mod download`, `npm ci --ignore-scripts`) keep the network. Every later step that runs
  third-party code uses `RUN --network=none`.
- **`go.sum`.** Keep the default `GOSUMDB`. When a complete `go.sum` covers every download, the
  checksum database is not contacted, so `sum.golang.org` need not be declared. With a missing
  entry and the database unreachable, the build fails. **Exception:** a step that downloads modules
  without a `go.sum` covering them (`go mod download <module>@<version>`, as `traefik-hardened`
  does for its licence notices) is verified only by the database: declare `sum.golang.org`.

Observed in `unpackerr-hardened` PR #1: run 50935100309 built both architectures with
`storage.googleapis.com` refused (that run's `scan` failed for unrelated findings); run
50934396425, the break-check, added a network call inside a `--network=none` step and failed with
`Could not resolve host`. The vanity-host limit was seen in the traefik onboarding run 50934359726
(`google.golang.org/api`, issue #38).

### 9.3 Smoke test under hardened flags (required, every PR and every publish)

The `smoke` job builds this run line **from `hardening.yaml` only**:

```
docker run -d --name smoke \
  --read-only \
  --tmpfs <path>:<options>               # for each writable tmpfs
  -v smoke-<n>:<path>                    # for each writable volume (fresh named volume)
  --cap-drop ALL [--cap-add <cap> ...] \
  --security-opt no-new-privileges=true \
  --user <user> \
  --pids-limit 512 --memory 1g \
  -p 127.0.0.1:<port>:<port> ... \
  <archive-loaded image id>
```

The test passes only when all of the following hold:

1. The readiness probe succeeds within `timeout_seconds`.
2. The container is still running after the probe.
3. `docker inspect` confirms the effective `User`, `ReadonlyRootfs=true`,
   `CapDrop=[ALL]` and `SecurityOpt` contain the declared values. This proves the flags
   applied, not just that they were passed.
4. `tests/smoke.sh`, if present, exits 0. It runs as a plain script with
   `IMAGE`, `CONTAINER` and `PORTS` in its environment, in this job only, without
   secrets.

The job summary prints the exact run line. **Hardening that has not been smoke-tested
is not a claim.** A writable path or capability missing from `hardening.yaml` makes the
app fail here, and that failure is intended.

Volume ownership: each image declares its volume mount points in the Dockerfile with
`COPY --chown=<uid>:<gid>` of an empty directory, so that a fresh named volume inherits
the right ownership.

---

## 10. Patch automation (Renovate)

### 10.1 Shared preset

The preset lives at `D10Scot/hardened-images:renovate/image.json`. Image repos use
`renovate.json`:

```json
{ "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": ["github>D10Scot/hardened-images//renovate/image#<tag>"] }
```

Image repos pin the preset to a central release tag. The preset contains:

- `config:recommended`, `docker:pinDigests`, `helpers:pinGitHubActionDigestsToSemver`,
  `:dependencyDashboard`.
- `enabledManagers: ["dockerfile", "github-actions", "renovate-config", "custom.regex"]`:
  Dockerfile bases, workflow actions (the central SHA included), the preset tag in `renovate.json`
  (`image#vX.Y.Z`) and the two annotated managers of 10.2. Nothing else is read for updates.
  Without `renovate-config` the SHA would move on while the preset stayed on its old tag, and later
  policy fixes would never arrive. The two bumps share one branch. Lockfiles and manifests that an image repo commits for its own frozen build (for
  example `lock/package-lock.json`) are regenerated by that repo's own script and get no Renovate
  PR, security updates included. They are covered by the OSV-Scanner gate on the repo's lockfiles
  (6.2; fixable HIGH and CRITICAL fail) on every PR and publish, the Monday 03:00 rebuild
  included. So an advisory for something bundled that an image scanner cannot see shows up within
  a week, as a failed scheduled build. The weekly rescan reads the published image only and opens no
  `cve` issue for it (KD-029).
- `timezone: "UTC"`, `schedule: ["* * * * 1"]`: new branches any time on a Monday (UTC). The
  window is the whole day because GitHub starts scheduled runs hours late (10.6).
- `minimumReleaseAge: "7 days"`, `minimumReleaseAgeBehaviour: "timestamp-required"`,
  `internalChecksFilter: "strict"`. With these, no branch is created until the age has
  passed. That matters because platform automerge enqueues GitHub auto-merge at PR
  creation, so the age must be satisfied before the PR exists.
  The exceptions are `dhi.io/**`, which has no age wait (10.5), and security updates, which
  skip both the age wait and the Monday schedule (10.6).
- `automergeType: "pr"`, `platformAutomerge: true`, `automergeStrategy: "squash"`, and
  `rebaseWhen: "behind-base-branch"`, which is needed with strict required checks.
- `osvVulnerabilityAlerts: true`.
- `vulnerabilityAlerts: {"automerge": false, "addLabels": ["needs-review"]}` (owner decision
  2026-12-21, 10.6): a security
  update never automerges, a security patch to an app included.
- `packageRules`, in this order (later rules override earlier ones):
  1. Everything: `automerge: false`.
  2. `matchDatasources: ["docker"]`, `matchUpdateTypes: ["digest", "pinDigest"]` →
     `automerge: true`. This covers base-image digest bumps.
  3. `matchDepTypes: ["app"]` (via the custom manager's `depTypeTemplate: "app"`),
     `matchUpdateTypes: ["patch"]` → `automerge: true`.
  4. `matchDepTypes: ["app"]`, `matchUpdateTypes: ["minor", "major"]` →
     `automerge: false`, label `needs-review`.
  5. `matchDepTypes: ["component"]` → `automerge: false`, label `needs-review`, for every
     update type. It comes after the rules that turn automerge on, so a component from the
     `docker` datasource does not automerge through rule 2.
  6. `matchManagers: ["renovate-config"]` → `automerge: false`, label `needs-review`: the preset
     tag, in the same PR as the central SHA.
  7. `matchManagers: ["github-actions"]` → `automerge: false`, label
     `needs-review`. This includes the central reusable-workflow SHA bumps.
  8. A Mode R dependency marked `depType: "app-unsigned"` → `automerge: false`.
  9. `matchManagers: ["dockerfile"]`, `matchUpdateTypes: ["major", "minor"]` on bases →
     `automerge: false`. Base tag changes such as `python:3.13` → `3.14` are reviewed.
  10. `pinDigest` on GitHub Actions is disabled. Renovate must never silently re-point
     an action SHA within the same tag (carried over from docker-ansible).

Preset reference syntax `github>owner/repo//path/name#tag` was verified against
Renovate's `config-presets.md` on 2026-11-29.

### 10.2 Custom managers (two, shared by every image)

Both are regex managers in the preset, and an image repo cannot add or change one (C04).
The central tests pin both exactly, with the keys that could change what the automerge rules
match (`depType`, `overrideDatasource`, `overrideDepName`, `overridePackageName`), and
`ignoreTests`, `automergeType` and `platformAutomerge`.

**The app** (`depType: app`), exactly one per Dockerfile:

```
# renovate: datasource=<ds> depName=<name> [versioning=<v>] [extractVersion=<re>]
ARG APP_VERSION=<version>
ARG APP_COMMIT=<40 hex>
```

**Any other pinned source next to the app** (`depType: component`, never automerged, labelled
`needs-review`): the same, with the word `component` in the annotation.

```
# renovate: component datasource=<ds> depName=<name> [versioning=<v>] [extractVersion=<re>]
ARG <NAME>_VERSION=<version>
ARG <NAME>_COMMIT=<40 hex>
```

- The fields keep that order, contain no spaces, and the annotation sits immediately above the
  `ARG`. The `_COMMIT` line is optional, immediately below, for a source whose build checks a
  signature instead (FFmpeg). With it, Renovate writes the version and the commit together.
- The `_COMMIT` name is not matched against the `_VERSION` name (RE2 has no backreference): the
  line directly below a version-only component **MUST NOT** be another source's `ARG X_COMMIT`,
  or it is taken as this component's commit.
- `github-tags` supplies the peeled commit for an annotated tag (read in the pinned image's
  `tags-query-adapter`; not observed in a run).
- The word `component` is what separates the two: an unmarked `<NAME>_VERSION` is **not
  tracked**, and `scripts/scan_tools.py upstream` (6.2) still finds exactly one app
  annotation. Renovate's regex engine (RE2) has no lookahead, so "any name but `APP`" is not
  relied on.
- A version ceiling belongs in `versioning=regex:...` (for example `^(?<major>9)\.…`), because
  an image repo may not set `allowedVersions`.
- **Two repos' specifics.** audiobookshelf holds nunicode at 1.11 (its KD-011: existing database
  indexes assume those collations), so its annotation caps the line with
  `versioning=regex:^(?<major>1)\.(?<minor>11)(\.(?<patch>\d+))?$`. pihole's FTL (`app`) and web
  (`component`) arrive as **separate PRs**, and C04 does not let the repo set `groupName`: the
  reviewer of either **MUST** check that the FTL and web versions on the branch are ones upstream
  released to run together (their numbers differ), merging both if need be.
- **No checksum form.** A `<NAME>_SHA256` (or a literal `ADD --checksum=`) beside a version
  **MUST NOT** be annotated: Renovate would raise the version and leave the hash, and the PR
  could not build. The git datasources supply commits, not file hashes. Such a pin is bumped by
  hand and listed in the repo's defects register.

The app manager:

```json
{ "customType": "regex",
  "managerFilePatterns": ["/(^|/)Dockerfile$/"],
  "matchStrings": [
    "# renovate: datasource=(?<datasource>\\S+) depName=(?<depName>\\S+)( versioning=(?<versioning>\\S+))?( extractVersion=(?<extractVersion>\\S+))?\\s+ARG APP_VERSION=(?<currentValue>\\S+)(\\s+ARG APP_COMMIT=(?<currentDigest>[0-9a-f]{40}))?"
  ],
  "depTypeTemplate": "app" }
```

Observed in the pinned image (44.264.1) on copies of the image repos' Dockerfiles: the app is
extracted exactly once from each, marked components as `component`; its lookup, `packageRules`
and auto-replace wrote version and commit together, with `github-tags` releases supplied from
`git ls-remote` and `bitbucket-tags` queried live. **PROVISIONAL (PLAN C8):** no update PR
from a real run has been observed yet.

### 10.3 Consistency rules

- Every app or component version **MUST** be an annotated `ARG` that Renovate can
  update, except a pin with a checksum (10.2), which a person updates. Hard-coded versions in
  `RUN` lines are forbidden (C08).
- Mode R with a pinned SHA-256 per arch, where upstream is unsigned, cannot be bumped
  by Renovate alone. Such deps use `depType: app-unsigned` (no automerge), and the PR
  needs a human to update the checksums with `scripts/update-checksums.sh`. Mode R
  with a **signed** upstream checksum file needs no committed hash: the build verifies
  the signature, then the hash. Those deps are type `app` and follow the normal policy.

### 10.4 Credentials for `dhi.io`

Renovate needs `hostRules` for `dhi.io` with a read-only token. Renovate runs in
GitHub Actions (section 10.6), so the token is the existing repository secret pair
`DHI_USERNAME` / `DHI_TOKEN`, read in the `renovate` job only. `renovate/global.js`
is the self-hosted global config: it sets one `hostRules` entry (`hostType: docker`,
`matchHost: dhi.io`) from `process.env.DHI_USERNAME` and `process.env.DHI_TOKEN`, and
reads nothing else from the environment. The workflow's `env-regex` lets exactly those
two variables, `LOG_LEVEL` and `RENOVATE_REPOSITORIES` into the
Renovate container, and `detectHostRulesFromEnv` is `false`. There is no Mend app, no
Mend portal and no secret in any config file. OD-2 is superseded (section 15).

### 10.5 Decided (2026-12-03): no release-age wait for `dhi.io`

Renovate ages a digest bump against the timestamp of the matched version. Docker Hub
supplies one (`tag_last_pushed`). Registries that do not, such as GHCR, Quay and ECR,
"cannot be aged", and under `timestamp-required` "these digest updates are held
indefinitely" (Renovate docs, minimum-release-age.md). Whether `dhi.io` supplies a
timestamp was never sampled (PLAN task C8), and the owner decided on 2026-12-03 that it
does not matter: **`dhi.io` packages have no release-age wait.**

The preset sets a `packageRules` entry with `matchPackageNames: ["dhi.io/**"]` and
`minimumReleaseAge: null`. Renovate documents `0 days` as treated the same as `null`
(configuration-options, `minimumReleaseAge`). `matchPackageNames` is used rather than
`matchRegistryUrls` because a Docker dependency's package name carries its registry
host, so the match does not depend on how the manager fills `registryUrls`. Every other
ordinary update keeps the 7-day `timestamp-required` policy; security updates do not wait
(10.6).

Rationale: DHI digest bumps are mostly vendor CVE fixes, where a 7-day hold is itself a
risk, and every new DHI digest must pass the section 6.3 gate (signed L3 provenance and
a PASSED VSA), then our full scan and smoke gate, before it merges. Automerge is kept.
Configured but unobserved: no run has merged a `dhi.io` bump (KD-009).

### 10.6 Runner: self-hosted Renovate (decided 2026-12-08)

`.github/workflows/renovate.yml` in this repo runs Renovate for this repo and for every
public onboarded `D10Scot/*-hardened` repo (the discovery `fleet.yml` uses,
`scripts/fleet.py discover`), one matrix job per repo, `max-parallel: 3`.

- **App.** The org-owned GitHub App `d10scot-renovate` (only this account, webhook off)
  is installed on **all** `D10Scot` repositories (`repository_selection: all`, the owner's
  choice, KD-027). Permissions, as read back on 2026-12-21: Metadata read; Contents write;
  Pull requests write; Issues write; Workflows write; Commit statuses write; Checks read;
  Dependabot alerts read (`vulnerability_alerts`). Nothing else, so no Administration,
  Merge queues or org Members. A scope is added only by a reviewed PR that names the 403
  it fixes; dry run 50898535976 got 403 on the alerts before that permission was granted
  or requested by the token step. `platformCommit: enabled` makes the commits
  GitHub-signed API commits, and `gitAuthor` is unset.
- **Security updates.** The alert read covers dependencies GitHub finds in a repository's
  own manifests (here the workflow actions and `checker/requirements.txt`), **not**
  container base images. It also needs Dependabot alerts enabled on the repository: read
  on 2026-12-21, they are on for `hardened-images` and off for `forward-auth-hardened`.
  The preset's `osvVulnerabilityAlerts: true` is a second source that needs no App
  permission. In both, Renovate's `vulnerabilityAlerts` defaults drop the release-age wait
  (`minimumReleaseAge: null`, so also the 14-day wait for actions) and the Monday
  `schedule`. They do not set `automerge`, so the `packageRules` still decide it: actions,
  the central workflow SHA and the GHCR tool pins stay un-automerged. **Security patches
  to apps need human review** (owner decision 2026-12-21): the preset sets
  `vulnerabilityAlerts: {"automerge": false, "addLabels": ["needs-review"]}` and nothing
  else there, so security updates still skip the age wait and can be raised on any day,
  and each is labelled `needs-review`. Renovate applies that label list over the rules', so
  an image repo's own `addLabels` do not reach a security update. It holds for both
  sources, GitHub alerts and OSV. Ordinary app patches and `dhi.io` digests automerge as
  before. Image repos get this only when they extend a central tag that contains it:
  `v0.2.0` does, and `forward-auth-hardened` extends it (read 2026-12-21). At `v0.1.0` a
  security patch of an `app` dependency would still automerge. In the two central configs `automerge` may be on only in
  the exact rules a test lists (the preset's base-image digest and app patch rules), at any
  depth. The `vulnerabilityAlerts` key belongs to the preset, not to an image repo's
  `renovate.json`; what C04 rejects there is in section 13. Checked in the pinned image's
  own code (44.264.1: both alert sources through to the resolved update); no security
  update has been observed.
- **Key and environment.** The App's client id and private key are secrets of the GitHub
  environment `renovate`, whose deployment branch policy allows only `main`, with no
  required reviewers and `can_admins_bypass: false`. The workflow triggers are
  `schedule` and `workflow_dispatch` only, so a pull request can never reach the key.
  Each matrix job mints an installation token with `actions/create-github-app-token`,
  scoped to the one repo it works on, with explicit `permission-*` inputs, valid under
  60 minutes. The `renovate` job's own `GITHUB_TOKEN` is `contents: read`.
- **Risk (KD-027, accepted).** `Workflows: write` is needed to bump action SHAs and the
  central workflow SHA in workflow files. With 0-approval rulesets, the key is
  effectively "merge to `main`" across the image repos, and it reaches every other
  `D10Scot` repository too, because the installation covers them all. Mitigations: the key lives
  only in the `main`-only environment; tokens are per repo and short-lived; PRs that
  touch workflows or actions are never automerged; the weekly fleet job checks the
  central SHA (C03), `renovate.json` (C04), the canonical callers against `templates/` at
  the pinned central SHA (C05) and the repo settings (C12) of every onboarded image repo.
  It detects after the fact, does not prevent, and does not look at other workflow files
  (KD-027).
- **The Renovate process.** `renovatebot/github-action`, pinned by commit SHA, runs the
  digest-pinned `RENOVATE_IMAGE` (the same pin as `ci.yml`; a test asserts byte equality)
  with `configurationFile: renovate/global.js`. The action is given no Docker socket,
  command file or network and no extra volumes (its default `/tmp:/tmp` mount stays), and
  the runner's OIDC and cache variables never reach the container.
- **Tool-image pins on GHCR (KD-028).** GHCR gives Renovate no release timestamps, so
  under `timestamp-required` the `*_IMAGE` pins of `ghcr.io` tools (zizmor, gitleaks,
  osv-scanner, regctl, Renovate itself) would be held forever. Decided 2026-12-08: a narrow
  `packageRules` entry in this repo's `renovate.json` (`matchManagers: ["custom.regex"]`,
  `matchDatasources: ["docker"]`, `matchPackageNames: ["ghcr.io/**"]`) sets
  `minimumReleaseAgeBehaviour: "timestamp-optional"` and `automerge: false`. The cooldown
  is **not enforced** for these pins, so a human reviews every bump instead. Everything
  else keeps `timestamp-required`, and the image repos' preset is unchanged.
- **Window.** `* * * * 1` with `timezone: UTC`, in the preset and in this repo's
  `renovate.json`: all of Monday. It was `before 6am on monday`, and GitHub started the
  00:37-02:37 crons at 14:49 on 2026-12-14 and at 06:09 and 16:07 on 2026-12-21, so no
  ordinary update could be raised. A run that GitHub delays past Monday still raises none.
  The `schedule` decides, not the cron. An image repo gets this window only from a central
  tag that contains it: the newest tag, `v0.2.0` (read 2026-12-22), still has
  `before 6am on monday` and no `timezone` (the container runs on UTC).
- **Cadence.** `17 0,3,6,9 * * 1` (Mondays) and `37 6 * * *` (daily rebases and dashboard refresh: `updateNotScheduled` defaults to
  `true`, so existing PRs are updated outside the window while new ordinary branches wait for
  it; security updates do not wait).
  Runs are serialised (`concurrency: renovate`, no cancel).
- **Scheduled runs are late (observed).** `renovate.yml`'s scheduled runs have started
  hours after their cron time and fewer have run than were scheduled: on Monday 2026-12-14
  one, at 14:49 UTC (then 02:36 on Tuesday), and on Monday 2026-12-21 two, at 06:09 and
  16:07, against three Monday crons and one daily each time. Daily starts ranged from 6 to
  about 20 hours after 06:37, taking each run as the latest cron before it (the run list
  does not say which cron started it). The Monday crons are early so that a late start
  still falls on Monday. That they will is not observed, and no number of crons guarantees
  a run inside a window.
- **Phases.** Phase 1 set `RENOVATE_DRY_RUN: full`: Renovate logged what it would do and
  changed nothing. Phase 2 (real) removes that variable from the step and from `env-regex`,
  and a test rejects its return, so Renovate writes. Phase 3 moves harden-runner from
  `audit` to `block` after its egress is sampled. Observed, dry runs only: 50898535976
  succeeded and resolved `dhi.io` digests (403 on the alerts); 50918364788 succeeded with no
  configuration error and read the alerts of `hardened-images` (none found), while
  `forward-auth-hardened` has alerts off. No write has been observed.
- **First real run (expected from the pinned image and the dry-run logs, unobserved).**
  For `hardened-images` and `forward-auth-hardened`, the two repos in the dry runs: a run
  outside a repo's window raises its `Dependency Dashboard` issue, no ordinary branch, and a
  pull request only for a security update (the dry run found none).
  `hardened-images` has the all-Monday window from `main`: a run that reaches it on a Monday
  (UTC) can open ordinary pull requests, up to the limit below; 2026-12-28 is the first
  Monday after 2026-12-22. `forward-auth-hardened` extends `v0.2.0`, so it gets an ordinary
  branch only when processed Monday 00:00-05:59 UTC, which none of the scheduled Monday runs
  above met. The bump of its preset tag to a newer one is an ordinary update too, so it
  waits for that same old window unless a person edits the tag. A dashboard checkbox
  bypasses a window. This does not carry over to another repo: the unmerged onboarding
  branch of `audiobookshelf-hardened` extends `v0.2.0` and commits an npm lock whose
  `package.json` names six packages with OSV advisories (`express`, `semver` and four
  `overrides`; osv-scanner, 2026-12-21). `v0.2.0` reads every manager, so if it is onboarded
  on that tag, security pull requests are expected on any day. A tag with `enabledManagers`
  (10.1) raises none for that lock (KD-029). Limits, unchanged: `prHourlyLimit` 0 (none),
  `prConcurrentLimit` 10 per repo (`branchConcurrentLimit` unset, so also 10); security
  updates have their own `prConcurrentLimit` 0 (none).
- **Automerge and bot pull requests (unobserved).** Any update the preset marks
  `automerge` can merge with no human, in every onboarded image repo: base-image digest and
  `pinDigest` bumps and app patch bumps, security updates excepted. Each such merge
  publishes an image from `main`. The central repo automerges nothing. In the dry run the
  only candidate was a `dhi.io` digest bump on `forward-auth-hardened`. The App's pull
  requests are expected to start workflows and receive repository Actions secrets (GitHub
  withholds them from forks and Dependabot). The rulesets also carry
  `require_extra_approval_for_unattributed_changes: true`: GitHub's API schema describes
  that field as covering a pull request Copilot opens without a human collaborator,
  requiring one more approval only "if a non-zero approval count is required". Whether it
  ever holds an App's pull request here is not known.
- **Stopping it**, fastest first:
  1. `gh workflow disable renovate.yml --repo D10Scot/hardened-images`, then cancel a run in
     progress (`gh run cancel <id> --repo D10Scot/hardened-images`).
  2. Suspend the `d10scot-renovate` installation (organisation settings, GitHub Apps).
  3. To go back to a dry run, revert the phase 2 pull request (workflow line, `env-regex`
     and tests together), then `gh workflow enable renovate.yml --repo D10Scot/hardened-images`
     if step 1 disabled it.

  None of these cancels automerge already enabled on an open pull request. Per repo, list
  them with `gh pr list --repo D10Scot/<repo> --json number,author,autoMergeRequest` and
  run `gh pr merge <number> --disable-auto --repo D10Scot/<repo>`. Prefer that to closing a
  Renovate pull request: a closed one makes Renovate skip that update. Stopping Renovate
  does not undo a merge that already published; that needs a revert pull request in the
  image repo.

---

## 11. Schedules

| What | Caller | When | Effect |
| --- | --- | --- | --- |
| Rebuild | `build.yml` `schedule` | weekly, Mon 03:00 UTC | Runs the full pipeline from `main`, then publishes and records the reproducibility comparison (4.6). |
| Rescan | `rescan.yml` `schedule` | weekly, Mon 05:00 UTC, plus `workflow_dispatch` | Runs section 5 and opens or closes `cve` issues. |
| Fleet conformance | `fleet.yml` in this repo, `schedule` | weekly, Mon 04:00 UTC, plus `workflow_dispatch` | Runs C12 on this repo and C03 online, C04, C05 and C12 on every onboarded public `D10Scot/*-hardened` repo (`hardening.yaml` at the default branch root), using a read-only GitHub App token minted per target. C05 reads `templates/` at the central SHA that repo pins, from a full-history central checkout, only after the pin is 40 lowercase hex, the same in all three callers and reachable from central `main`; otherwise, or if a caller or `renovate.json` is missing, it is a finding. C03, C04 and C05 follow no symlink in the target: one at or above a file they read is a finding. Other checks can still follow one (C09 reads the ignore files through links); the fleet drops their findings. Issue bodies are truncated to stay within GitHub's limit. Opens, updates or closes one `[fleet] <repo>` issue per repo. Missing App secrets fail the run. |
| Renovate | `renovate.yml` in this repo, `schedule` | Mon 00:17, 03:17, 06:17 and 09:17 UTC, often hours late (10.6; the `schedule` window, not the cron, gates new ordinary branches), daily 06:37 UTC for rebases and security updates, plus `workflow_dispatch` | Opens bump PRs in this repo and every onboarded image repo, as the `d10scot-renovate` App (10.6). |

---

## 12. Required files in each image repo, and repo settings

### 12.1 Files

| File | Requirement |
| --- | --- |
| `Dockerfile` | Sections 6 and 9.1. The first line is `# syntax=docker/dockerfile:1` with a digest-pinned frontend: `# syntax=docker/dockerfile:1@sha256:…`. |
| `hardening.yaml` | Section 9.2. |
| `renovate.json` | Exactly section 10.1. Extra `packageRules` may only **tighten** the policy (C04). |
| `.github/workflows/build.yml` | Canonical template (12.2). |
| `.github/workflows/lint.yml` | Canonical: `on: pull_request` + `push: main`, `permissions: {}`, a single job calling `lint-image.yml@<sha>` with `permissions: contents: read`. |
| `.github/workflows/rescan.yml` | Canonical: `schedule` + `workflow_dispatch`, `permissions: {}`. The job grants `contents: read`, `packages: read`, `issues: write` and passes no secrets. |
| `.trivyignore.yaml`, `.grype.yaml` | Section 7.1. Always present. |
| `docs/SLSA.md` | Section 8.4. |
| `docs/VERIFY.md` | The section 8.3 commands with `<app>` substituted, the expected signer identity stated in words, and the DHI base verification command for consumers who want to go one level down. Rendered by `scripts/render-verify.sh <app>`. |
| `docs/known-defects.md` | A table of verified defects with columns `ID`, `Defect`, `Evidence (file:line or run URL)`, `Impact`, `Status`, `Since`. It starts with an "Upstream defects carried" section and a "Deviations from STANDARD.md" section (these deviations must match `hardening.yaml` `exceptions`). |
| `SECURITY.md` | Private reporting through GitHub security advisories (as in docker-ansible), supported tags, the rebuild cadence, and a pointer to `docs/VERIFY.md`. |
| `README.md` | Must contain all of the following. The first screen shows the mode, the SLSA claim exactly as in `docs/SLSA.md`, and the image reference. It includes a compose and `docker run` example generated from `hardening.yaml` (read-only, tmpfs, cap_drop, `no-new-privileges`, user). It has a section on how patches arrive (section 10) and a link to the upstream project and licence. |
| `LICENSE` | The licence of the packaging repo. The upstream licence is preserved inside the image under `/usr/share/doc/<app>/`. |
| `tests/smoke.sh` | Optional (9.3). |
| `scripts/` | Optional helpers, for example lockfile generation or checksum update. |

### 12.2 Canonical `build.yml` caller

```yaml
name: build
on:
  pull_request:            # no paths filter: this check is required
  push:
    branches: [main]
  schedule:
    - cron: "0 3 * * 1"
  workflow_dispatch:
permissions: {}
concurrency:
  group: build-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  pr:
    if: github.event_name == 'pull_request'
    permissions:
      contents: read
      security-events: write
    uses: D10Scot/hardened-images/.github/workflows/build-image.yml@<sha>  # vX.Y.Z
    with: { image: <app> }
    secrets:
      DHI_USERNAME: ${{ secrets.DHI_USERNAME }}
      DHI_TOKEN: ${{ secrets.DHI_TOKEN }}
  main:
    if: github.event_name != 'pull_request' && github.ref == 'refs/heads/main'
    permissions:
      contents: read
      security-events: write
      packages: write
      id-token: write
      attestations: write
      artifact-metadata: write
    uses: D10Scot/hardened-images/.github/workflows/publish-image.yml@<sha>  # vX.Y.Z  (same sha as above)
    with: { image: <app> }
    secrets:
      DHI_USERNAME: ${{ secrets.DHI_USERNAME }}
      DHI_TOKEN: ${{ secrets.DHI_TOKEN }}
```

PR runs can never receive write or `id-token` scope from the `pr` job. A PR that edits
`build.yml` so that it calls `publish-image.yml` still has its `publish` job skipped,
because the condition inside the central workflow checks `github.event_name` and
`github.ref`, which the caller cannot forge. The `pr` and `main` jobs **MUST** pin the
same central SHA (C05).
Required check names (as GitHub renders them): `pr / result` from `build.yml` and
`lint / result` from `lint.yml`. Both names were read from real pull request check runs
(`D10Scot/forward-auth-hardened`, app id 15368).

### 12.3 Repository ruleset and settings (needed for automerge)

Ruleset `main-protection`, target the default branch, enforcement **active**, with
**no bypass actors**:

- `pull_request`: required approvals **0**. Human review of minor/major and Action
  bumps rests on Renovate's `automerge: false`, not on approvals. Required approvals
  would block automerge, and a sole maintainer cannot approve their own PRs.
  `dismiss_stale_reviews_on_push: true`, `required_review_thread_resolution: true`.
- `required_status_checks`: `pr / result` and `lint / result`, each bound to the
  GitHub Actions app (`integration_id: 15368`) so that a status posted by another
  actor cannot satisfy it. `strict_required_status_checks_policy: true`.
- `non_fast_forward` (blocks force-push), `deletion`, `required_linear_history`.

Repository settings: allow auto-merge **on**, squash merge only, delete head branches
**on**. Actions default `GITHUB_TOKEN` permissions **read**, and "Allow GitHub Actions to
create and approve pull requests" **off**. Allowed actions are limited to the pinned set
the org uses, and the "require actions to be pinned to a full-length commit SHA" policy
is on where available. Secret scanning and push protection are on. Private
vulnerability reporting is on. GHCR package visibility is public and linked to the repo.

Required checks must come from workflows with **no `paths:` filter** on
`pull_request`. A filtered workflow that does not run leaves the required check
pending forever, and the PR hangs (the Dispatcharr lesson).

---

## 13. Conformance checker

**Location:** `D10Scot/hardened-images/checker/`. It is Python 3, standard library
plus PyYAML installed from a hash-locked `checker/requirements.txt`, and runs in a
digest-pinned DHI Python image. `lint-image.yml` runs it against the image repo, on the runner's Python with hash-locked PyYAML (deviation KD-002: dhi.io refuses anonymous pulls and lint takes no secrets). The
central `ci.yml` runs it against fixtures.

**Interface:** `python -I checker/check.py --repo <path> [--online] [--format text|json]`.
The exit code is 0 for conformant and 1 for findings. Each finding prints
`<ID> <file>:<line> <message>`, and the message names the mechanism, for example
`C02 Dockerfile:14 FROM not digest-pinned: dhi.io/python:3.13 (tag only)`. `--online`
enables the checks that call the GitHub API using the job's read token. Each online
check's response shape is sampled before the code is written (PLAN task C9).

| ID | Check | Offline/online |
| --- | --- | --- |
| C01 | Every required file in 12.1 exists, and the README contains the mode, the SLSA claim line and the image reference. | off |
| C02 | Every `FROM`, `COPY --from=<image>` and `RUN --mount=...from=<image>` has `@sha256:<64hex>`, and every remote `ADD` has `--checksum=sha256:<64hex>` (git URLs: `#<40hex>`). The final stage is `dhi.io/` and not `-dev`. The `# syntax=` frontend is digest-pinned. The Dockerfile uses no construct this checker cannot read as BuildKit does: a `# escape=` directive or a `RUN`/`COPY`/`ADD` heredoc fails closed. `--mount` specs are CSV-parsed with lowercased keys, as BuildKit does. | off |
| C03 | Every `uses:` is a 40-hex SHA with a `# vX.Y.Z` comment. Central reusable-workflow SHAs are reachable from `D10Scot/hardened-images` `main` (compare API: `status` is `behind` or `identical`). | off / **on** |
| C04 | `renovate.json` extends the preset at a tag and does not loosen it. It is an allowlist, so anything not named here is a finding. Top level: `$schema`, `extends` (exactly the preset at a release tag), `packageRules`. Inside a rule: `description`, `matchManagers`, `matchDatasources`, `matchPackageNames`, `matchDepNames`, `matchDepTypes`, `matchUpdateTypes`, `addLabels`, `automerge` (only `false`). `minimumReleaseAge` is not allowed: the preset already sets the waits, and Renovate's strict validator accepts values (`null`, or one it cannot parse) that it then applies as no wait. Every rule needs at least one `match*` key, and match and label values are lists of strings. A file that is not UTF-8 JSON with an object at its root is a finding. Duplicate keys, and any other Renovate config location (`renovate.jsonc`, `renovate.json5`, `.github/` or `.gitlab/renovate.json{,c,5}`, `.renovaterc{,.json,.jsonc,.json5}`, a `renovate` key in `package.json`), are findings. The fleet also reports a missing `renovate.json`. | off (also `fleet.yml`, weekly) |
| C05 | The callers match the canonical templates (12.2): `permissions: {}` at top level, exact per-job permission sets, no `secrets: inherit`, no `paths`/`paths-ignore` on required workflows, `pr` and `main` guarded exactly as in the template, `pr` calling `build-image.yml` and `main` calling `publish-image.yml` at the **same** SHA. Lint compares with the templates of the central checkout it runs from; `fleet.yml` compares with `templates/` at the SHA the repo pins, which must be reachable from central `main`. | off (also `fleet.yml`, weekly) |
| C06 | The final stage has no `RUN`, has a numeric `USER` equal to `hardening.yaml.user` whose UID is not 0 (compared as an integer, so `000:0` is root), its `EXPOSE` ports are ≥ 1024, and it copies licence notices into `/usr/share/doc/` (or `hardening.yaml` gives `notices_none_reason`). | off |
| C07 | `hardening.yaml` matches the schema. Every `cap_add` and exception has a `reason`. `read_only: false` has a reason. Every `egress.build` host and every `build_bases` entry with `verify: none` has a reason. Exceptions have an unexpired `expires`. A `scan` block follows 9.2 (the scan gate runs the same validator). | off |
| C08 | Every `ARG *_VERSION` has a `# renovate:` annotation on the line above. In Mode S, `APP_COMMIT` is present and 40 hex. There are no version-like literals in `RUN` `curl`/`git clone` URLs. | off |
| C09 | Ignore files: every Trivy entry has `statement` and `expired_at`, is not expired, and expires at most 90 days after its last change (via `git log`). The Grype id set equals the Trivy id set, and every Grype rule has a `reason`. | off |
| C10 | `docs/VERIFY.md` contains the generated identity block for this repo byte for byte. `docs/SLSA.md` says either "observed" with a digest and date, or "Designed for L3, not observed:". | off |
| C11 | `docs/known-defects.md` has the required table header. Its "Deviations" rows match `hardening.yaml.exceptions`. | off |
| C12 | The ruleset matches 12.3: active, no bypass, required checks bound to integration 15368. Auto-merge is on. Default workflow permissions are read. | **on** (`fleet.yml`, weekly, across this repo and every onboarded `*-hardened` repo) |

**Break-checks (required):** for each check ID, `checker/tests/` holds a conformant
fixture repo and one mutation per check, named after the wrong edit it makes, for
example `C02_from_tag_only`. The test asserts that the conformant fixture passes and
that each mutation fails **with that check's ID and mechanism text**. Every new check
lands with its mutation. The central CI runs these tests. A check whose mutation passes
is a hollow check and blocks merge.

---

## 14. Central repo's own controls

The central repo is held to the same standard as the image repos, adapted to it.

- `permissions: {}` at workflow level. Every action is SHA-pinned. zizmor and
  actionlint run in CI, and harden-runner is on every job.
- Its ruleset matches 12.3, with required checks `ci / result`.
- `ci.yml` runs the checker tests and builds a **fixture image** (a minimal Mode S
  static Go binary on `dhi.io/static`) through `build-image.yml` from the same commit
  on every PR. On pushes to central `main`, `ci.yml` also runs `publish-image.yml` for
  the fixture (`ghcr.io/d10scot/hardened-fixture`), then runs the section 8.3
  verification commands against the published digest, with the central repo as source
  repo. So publish, sign and attest are exercised and verified before any release tag.
- `renovate.yml` is the one workflow that holds an App key able to write (10.6, KD-027).
  Its `renovate` job is the only job in the `renovate` environment, and the checker tests
  pin its permissions, token scope, action inputs and `env-regex`. `renovate/global.js`
  is validated in CI by the pinned Renovate image's `renovate-config-validator`.
- Tags are cut only from `main`, and the release notes list input or output changes.
- `docs/known-defects.md` exists here too.

---

## 15. Open decisions and assumptions

| ID | Item | Default until decided |
| --- | --- | --- |
| OD-1 | `dhi.io` digest release age (10.5) | DECIDED 2026-12-03: no release-age wait for `dhi.io`; all other ordinary updates 7 days (security updates do not wait, 10.6). |
| OD-2 | The Mend-hosted Renovate app needs the DHI token in the Mend portal's org secrets (10.4). | SUPERSEDED 2026-12-08: Renovate is self-hosted in GitHub Actions (10.6) and reads the `DHI_*` repo secrets. No Mend app or portal. |
| OD-3 | A permanent canary caller repo is needed to sample identities across repos (PLAN C1). The proposed name, `D10Scot/canary-hardened`, does not follow the `<app>-hardened` naming rule. Alternative: use the first real image repo as the sample. | Use the first real image repo. No extra repo. |
| OD-4 | Vulnerability DB source. Option 1: upstream DBs, which scanners verify themselves. Option 2: make `ghcr.io/d10scot/trivy-db` and `trivy-java-db` public, or grant every `*-hardened` repo read access, to reuse docker-ansible's mirror. | Option 1, upstream DBs. |
| A-1 | The SAN and check-name shapes in 8.2 and 12.2 were sampled cross-repo on 2026-12-21 (`forward-auth-hardened`). The nested `./` resolution in section 4 is still PROVISIONAL (unsampled; no workflow relies on it). | `./`: unsampled. |
| A-2 | harden-runner `block` mode works on `ubuntu-24.04-arm` (not stated by upstream). | Use audit mode on arm64 until sampled (PLAN C6). |

---

## 16. Sampled facts recorded by the first central CI runs (2026-11-29)

These replace assumptions above where they conflict.

- **Check names.** A job in a reusable-workflow call reports as `<caller job> / <called job>` (observed `fixture / result`,
  `fixture / scan`). A plain job reports under its `name:`. The central required check is `ci / result` (job `name:`),
  GitHub Actions app id 15368. Image repos' `pr / result` and `lint / result` follow the same rule but are not yet observed.
- **Central checkout inside a reusable workflow.** `job.workflow_repository` and `job.workflow_sha` exist in the job context
  of reusable-workflow jobs (same-repo call observed). The workflows check out the central scripts from the hard-coded repository
  `D10Scot/hardened-images` at `job.workflow_sha`, after a step that fails unless both values are as expected (so a caller
  shipping its own `scripts/` can never be run in the signing job). The cross-repo case is unobserved (KD-007), which is why `publish-image.yml` is generated with the build
  jobs copied in (section 4 fallback) rather than nesting `./` calls.
- **DHI attestations.** Statements are bare in-toto v0.1 JSON (no DSSE envelope); `subject[].digest` is `{sha256: <hex>}`.
  The attestation signatures verify with `keys/dhi.pub` but usually have no Rekor entry (KD-001). `dhi.io/golang:1.25-dev`
  at sha256:e9446ede... has a VSA with `verificationResult: FAILED`; the gate rejects it.
- **Archives.** buildx `type=oci` archives keep each base layer's compression (zstd for DHI layers). The build forces gzip
  (`compression=gzip,force-compression=true`). Trivy `--input` and Grype need an unpacked OCI layout directory, not the tar.
  `docker load` cannot read the archive on hosted runners, so smoke imports it into a throwaway local registry with regctl
  (digest preserved, asserted) and pulls it by digest. `regctl image import`, `index create` and `image copy` preserve digests
  (sampled against a local registry).
- **Fixture.** `traefik/whoami` v1.12.0 was rejected by the scan gate (fixable HIGH in x/net, x/text, grpc), so the fixture
  pins v1.11.0.
- **Deviation from the round-2 recommendation (BuildKit parser replacement), review 3.** Review 2 recommended replacing the
  hand-written Dockerfile parser with BuildKit's own. We kept the hand parser (`checker/hlib.py`) as a pre-build, fail-closed
  gate: it records `unsupported` for every construct it cannot read as BuildKit does (continuations ending `\\`, non-keyword
  lines, ONBUILD, extra or non-`# syntax=` directives, quoted or expanded ADD sources, malformed git refs) and callers refuse the
  file. It is no longer the publish-path boundary. That boundary is BuildKit's own record: the build runs with
  `BUILDKIT_SYNTAX=<resolved pinned ref>` and `BUILDX_METADATA_PROVENANCE=max`, and `scan_tools.py buildcheck` then requires every
  provenance material to be a gated base, the pinned frontend, or a declared checksum/commit-pinned ADD, the archive to be the
  build's `containerimage.digest`, and the image's `rootfs.diff_ids` to start with the verified final base's. Why not the BuildKit
  parser: it is a Go library with no stable CLI to call from the checker, and a post-build ground-truth check also covers
  differentials in BuildKit itself. Cost: code in an unverified image named through a parser differential can run inside the
  BuildKit sandbox (no secrets, no push scope) before `buildcheck` fails the job (KD-014).
- **BuildKit materials (sampled on v0.35.1, 2026-11-30).** The metadata file's `buildx.build.provenance.materials` lists
  `pkg:docker/...` image sources with `digest.sha256` (unpinned images included, with the resolved index digest), http(s) ADD
  sources with the content sha256, and git ADD sources with `digest.sha1`. A git material's `uri` keeps the fragment exactly as
  written in the Dockerfile (`...git#<commit>`), it is not stripped. The in-file `# SYNTAX=` directive is ignored when
  `BUILDKIT_SYNTAX` is set, but a second `# syntax=` directive or a `//` line still fails the build.
