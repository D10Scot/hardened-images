#!/usr/bin/env bash
# Usage: scripts/render-verify.sh <app>   prints the docs/VERIFY.md identity block for D10Scot/<app>-hardened
set -euo pipefail
exec python3 -I "$(dirname "$0")/render.py" verify-block --image "${1:?app name}"
