# Security Policy

## Reporting a vulnerability

Do not open a public issue. Use GitHub private vulnerability reporting:
<https://github.com/D10Scot/hardened-images/security/advisories/new>

This repository holds build tooling, not a runtime image. The images built with it live in
`D10Scot/<app>-hardened` repositories, each with its own `SECURITY.md`.

## Supported versions

The latest `vMAJOR.MINOR.PATCH` release tag. Image repositories pin the reusable workflows
by commit SHA and receive bumps as Renovate pull requests.
