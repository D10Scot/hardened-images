# Known defects

Verified defects and unobserved claims in this repository. Do not "fix" surrounding code without reading this.

| ID | Defect | Evidence (file:line or run URL) | Impact | Status | Since |
| --- | --- | --- | --- | --- | --- |
| KD-001 | DHI attestation signatures verify with the DHI key but have no Rekor entry, so `cosign verify` needs `--insecure-ignore-tlog`. The gate falls back to key-only only on that exact error. | `scripts/verify_bases.py` `cosign_verify`; sample `dhi.io/static:20250419` and `dhi.io/golang:1.26-dev`, 2026-11-29 | Attestation signatures are not transparency-logged; key compromise is not detectable via Rekor. | open, expires 2027-02-27 | 2026-11-29 |
| KD-002 | `lint-image.yml` runs the checker on the runner's Python with hash-locked PyYAML, not in a DHI Python image (STANDARD 13), because dhi.io rejects anonymous pulls (HTTP 401 sampled) and lint takes no secrets. | `.github/workflows/lint-image.yml` | Checker runs on a non-DHI interpreter. It reads files only and holds no token. | open | 2026-11-29 |
| KD-003 | Publish, sign and attest cannot run from a PR. SLSA Build L3 is "designed, not observed" until the first push to main runs `fixture-publish` and `verify-fixture` in `ci.yml`. | `.github/workflows/ci.yml` | No SLSA level is claimed. SAN, check-name and `job_workflow_ref` strings in STANDARD 8.2/8.3/12.2 stay PROVISIONAL. | open | 2026-11-29 |
| KD-004 | `rescan-image.yml` has never run against a published image; its issue dedupe logic is unexercised. | `.github/workflows/rescan-image.yml` | Weekly CVE issues are unverified. | open | 2026-11-29 |
| KD-005 | harden-runner runs in `audit` mode on every job; the `block` allowlists (PLAN C6) are not sampled yet. arm64 support is unsampled. | all workflows | Egress is observed, not restricted. | open | 2026-11-29 |
| KD-006 | OSV-Scanner on upstream lockfiles (STANDARD 6.2) is not implemented; Trivy and Grype scan the final image only. | `.github/workflows/build-image.yml` scan job | Dependencies absent from the image are not scanned. | open | 2026-11-29 |
| KD-007 | Whether `uses: ./.github/workflows/...` resolves to the central or the caller repo when called cross-repo is unsampled, so `publish-image.yml` is generated with the build jobs copied in. `job.workflow_sha` and `job.workflow_repository` are sampled only for a same-repo call. | `scripts/gen-workflows.py`; run 46316844216 | If cross-repo they resolve to the caller, scripts are checked out from the wrong repo (fails closed: missing files). | open | 2026-11-29 |
| KD-008 | Checker C12 (ruleset) and C03 online need a token; C12 is not run in lint (needs admin read) and the scheduled fleet job (PLAN D3) is not written. | `checker/check.py` | Ruleset drift in image repos is not detected automatically. | open | 2026-11-29 |
| KD-009 | `dhi.io` release-age handling in Renovate (OD-1) is unsampled; the preset keeps `timestamp-required`, so DHI digest bumps may stall. | `renovate/image.json` | Base patches may not arrive. | open, needs user decision | 2026-11-29 |
| KD-010 | Platform tags `tmp-<run>-<attempt>-<arch>` are left in GHCR after publish. | `workflows-src/publish-tail.yml` | Package clutter. | open | 2026-11-29 |
| KD-011 | Fixture `dhi.io/static:20250419` is the only tag the registry listed; it is 7 months old. | sample 2026-11-29 | Scan gate may flag it. | open | 2026-11-29 |
