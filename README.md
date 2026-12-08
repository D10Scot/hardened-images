# hardened-images

Central supply-chain repository for the `D10Scot/<app>-hardened` container images.

Status: draft v0.2. **No SLSA level is claimed yet.** The pipeline is designed for SLSA Build L3 but publish, sign and
attest only run from `main` and have been observed once, same-repo (see [docs/known-defects.md](docs/known-defects.md) KD-003).

| Path | What |
| --- | --- |
| [STANDARD.md](STANDARD.md), [PLAN.md](PLAN.md) | The specification and the implementation plan. |
| `.github/workflows/build-image.yml` | Reusable: verify DHI bases, build natively per arch to OCI archives, scan (Trivy + Grype), smoke under hardened flags. No write scopes. PR entry point. |
| `.github/workflows/publish-image.yml` | Reusable, **generated** from `build-image.yml` by `scripts/gen-workflows.py`; adds publish, cosign, provenance and SBOM attestations. The signer identity. |
| `.github/workflows/lint-image.yml`, `rescan-image.yml` | Reusable lint and weekly rescan for image repos. |
| `checker/` | Conformance checker C01 to C12 with a mutation test per check (`python -I -m unittest discover -s checker/tests`). |
| `renovate/image.json` | Shared Renovate preset. |
| `renovate/global.js` | Self-hosted Renovate global config (the `dhi.io` hostRule from env, no secrets in the file). |
| `.github/workflows/renovate.yml` | Self-hosted Renovate as the `d10scot-renovate` GitHub App for this repo and every onboarded image repo (STANDARD 10.6). Phase 1: dry-run. |
| `templates/` | Canonical caller workflows (class `canonical`, rewritten on every render) and doc skeletons (class `seed`, written once). `scripts/render.py init\|repo\|verify` renders them; `scripts/render-verify.sh <app>` prints `docs/VERIFY.md`. |
| [ONBOARDING.md](ONBOARDING.md) | The per-image checklist, steps 1 to 8, with exact commands and expected output. |
| `fixture/` | A conformant Mode S image repo (traefik/whoami) built by this repo's own CI. |
| `keys/dhi.pub` | DHI public key, hash-pinned in the workflows. |

Maintainer helpers: `scripts/pin.sh` resolves action and image pins with tools. Report vulnerabilities as described in
[SECURITY.md](SECURITY.md).
