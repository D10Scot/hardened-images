#!/usr/bin/env bash
# Usage: scripts/render-verify.sh <app> [<repo-slug>]   prints docs/VERIFY.md for D10Scot/<app>-hardened (or <repo-slug>)
set -euo pipefail
exec python3 -I "$(dirname "$0")/render.py" verify --image "${1:?app name}" ${2:+--repo-slug "$2"}
