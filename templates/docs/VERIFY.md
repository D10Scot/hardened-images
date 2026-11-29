# Verifying this image

The signer is the central reusable workflow, called from this repository's `main` branch.

{{verify_block}}

To verify a DHI base one level down, see the `verify-bases` job summary of any build, or run
`cosign verify dhi.io/<repo>@<attestation digest> --key keys/dhi.pub` using the key committed in
`D10Scot/hardened-images`.
