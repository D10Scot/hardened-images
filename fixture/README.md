# hardened-fixture-hardened

- **Mode:** S (source build)
- **SLSA claim:** Designed for L3, not observed: no image has been published and verified yet.
- **Image:** `ghcr.io/d10scot/hardened-fixture`

Hardened, rebuilt-from-source packaging of [traefik/whoami](https://github.com/traefik/whoami), built by the
central pipeline in [D10Scot/hardened-images](https://github.com/D10Scot/hardened-images).
Runs as `65532:65532` on a read-only root filesystem with all capabilities dropped.

## Run

```bash
docker run -d --name hardened-fixture \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges=true \
  --user 65532:65532 \
  -p 127.0.0.1:8080:8080 \
  ghcr.io/d10scot/hardened-fixture:latest
```

Verify before running: [docs/VERIFY.md](docs/VERIFY.md).

## Compose

```yaml
services:
  hardened-fixture:
    image: ghcr.io/d10scot/hardened-fixture:latest
    read_only: true
    user: "65532:65532"
    cap_drop: [ALL]
    security_opt:
      - "no-new-privileges:true"
    ports:
      - "127.0.0.1:8080:8080"
```

## How patches arrive

Renovate (shared preset `renovate/image.json`) opens pull requests for base digests, the upstream
version and GitHub Actions after a 7-day minimum release age (Docker Hardened Image digests have
none: they are gated by attestation checks, scan and smoke instead). Base digest and patch bumps
automerge once the required checks are green; minor, major and Action bumps wait for review. A
weekly rebuild and rescan covers the gaps between bumps.

## Licence

The packaging in this repository is MIT licensed. The upstream licence is preserved in the image
under `/usr/share/doc/<app>/`; see the upstream project for its terms.
