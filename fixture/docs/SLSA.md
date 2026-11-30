# SLSA statement

- **Mode:** S (source build). Upstream source is public and buildable; no higher mode exists. Fixture for the central pipeline.
- **SLSA claim:** Designed for L3, not observed: no image has been published and verified yet.
- **Upstream assurance:** DHI base images are checked on every build against their SLSA Build L3
  provenance and verification summary (see the `verify-bases` job summary). The upstream project
  is pinned by commit; it makes no SLSA claim of its own.
- **Deviations:** see [known-defects.md](known-defects.md).

Signing and attestation happen only inside `D10Scot/hardened-images/.github/workflows/publish-image.yml`,
on GitHub-hosted runners, keyless via GitHub OIDC. This repository can influence the build only
through the declared inputs of that workflow.
