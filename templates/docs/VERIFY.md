# Verifying this image

The signer is the central reusable workflow, called from this repository's `main` branch.

Expected identity (what the commands below check):

- Certificate SAN: `https://github.com/D10Scot/hardened-images/.github/workflows/publish-image.yml@<40-hex commit>`, the central commit pinned in `.github/workflows/build.yml` when the digest was built.
- Issuer: `https://token.actions.githubusercontent.com`
- Source repository: `{{repo}}`
- Source ref: `refs/heads/main`
- Runner: GitHub-hosted (`--deny-self-hosted-runners`)

{{verify_block}}

To verify a DHI base one level down, see the `verify-bases` job summary of any build, or run
`cosign verify dhi.io/<repo>@<attestation digest> --key keys/dhi.pub` using the key committed in
`D10Scot/hardened-images`.
