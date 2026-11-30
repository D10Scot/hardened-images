# SLSA statement

- **Mode:** {{mode}}. {{mode_reason}}
- {{slsa_claim}}
- **Upstream assurance:** DHI base images are checked on every build against their SLSA Build L3
  provenance and verification summary (see the `verify-bases` job summary). The upstream project
  is pinned by commit; it makes no SLSA claim of its own.
- **Deviations:** see [known-defects.md](known-defects.md).

Signing and attestation happen only inside `D10Scot/hardened-images/.github/workflows/publish-image.yml`,
on GitHub-hosted runners, keyless via GitHub OIDC. This repository can influence the build only
through the declared inputs of that workflow.
