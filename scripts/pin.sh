#!/usr/bin/env bash
# Maintainer helper: resolve pins with tools, never by hand.
#   scripts/pin.sh action <owner/repo> [tag]   -> prints "<sha>  # <tag>" (latest release >= 7 days old when no tag)
#   scripts/pin.sh image  <ref>                -> prints "<ref>@sha256:<index digest>"
# Confirm the publisher (owner) is the real one before using the output.
set -euo pipefail
cmd=${1:?usage: pin.sh action|image ...}
case "$cmd" in
  action)
    repo=${2:?owner/repo}
    tag=${3:-}
    if [ -z "$tag" ]; then
      cutoff=$(date -u -v-7d +%s 2>/dev/null || date -u -d '7 days ago' +%s)
      tag=$(gh api "repos/$repo/releases?per_page=30" --jq '[.[]|select(.prerelease==false and .draft==false)]|.[]|"\(.tag_name) \(.published_at)"' |
        while read -r t p; do
          e=$(date -u -j -f '%Y-%m-%dT%H:%M:%SZ' "$p" +%s 2>/dev/null || date -u -d "$p" +%s)
          if [ "$e" -le "$cutoff" ]; then echo "$t"; break; fi
        done)
    fi
    [ -n "$tag" ] || { echo "no release >= 7 days old for $repo" >&2; exit 1; }
    sha=$(gh api "repos/$repo/commits/$tag" --jq .sha)
    echo "$repo  $sha  # $tag"
    ;;
  image)
    ref=${2:?image ref}
    d=$(docker buildx imagetools inspect "$ref" --format '{{json .Manifest}}' | jq -r .digest)
    echo "${ref%@*}@$d"
    ;;
  *) echo "unknown command" >&2; exit 2;;
esac
