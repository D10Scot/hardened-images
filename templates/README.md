# {{image}}-hardened

- **Mode:** {{mode}}
- {{slsa_claim}}
- **Image:** `ghcr.io/d10scot/{{image}}`

{{mode_summary}} [{{upstream}}](https://github.com/{{upstream}}), built by the
central pipeline in [D10Scot/hardened-images](https://github.com/D10Scot/hardened-images).
Runs as `{{user}}` on a read-only root filesystem with all capabilities dropped.

## Run

```bash
{{run_example}}
```

Verify before running: [docs/VERIFY.md](docs/VERIFY.md).

## Compose

```yaml
{{compose_example}}
```

## How patches arrive

Renovate (shared preset `renovate/image.json`) opens pull requests for base digests, the upstream
version and GitHub Actions after a 7-day minimum release age (Docker Hardened Image digests have
none: they are gated by attestation checks, scan and smoke instead). Base digest and patch bumps
automerge once the required checks are green; minor, major and Action bumps wait for review. A
weekly rebuild and rescan covers the gaps between bumps.

## Licence

The packaging in this repository is {{licence}} licensed. The upstream licence is preserved in the image
under `/usr/share/doc/<app>/`; see the upstream project for its terms.
