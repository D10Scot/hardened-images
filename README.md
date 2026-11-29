# hardened-images

Central supply-chain repository for the `D10Scot/<app>-hardened` container images.

It holds the single specification ([STANDARD.md](STANDARD.md)), the implementation plan
([PLAN.md](PLAN.md)), the reusable GitHub Actions workflows that build, scan, sign and
attest every image, the shared Renovate preset, the conformance checker and the templates
for new image repositories.

Status: draft v0.1. Nothing here has published a signed image yet, so no SLSA level is
claimed. See [docs/known-defects.md](docs/known-defects.md) for what is not yet observed.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
