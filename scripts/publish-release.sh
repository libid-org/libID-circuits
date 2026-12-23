#!/usr/bin/env bash
# Publish <dir>'s files as the GitHub release of <tag>, all of them attached
# before it is published. A failure on the way leaves a draft.
#
# Usage:
#   scripts/publish-release.sh <tag> <dir>
#
# A draft already made for the tag keeps its title and notes, and loses the
# files it held. Without one, the title is the tag and GitHub writes the notes.
# A tag that has a published release is refused.
#
# Requires gh, with GH_TOKEN and GH_REPO set.
set -euo pipefail

TAG="${1:?usage: $0 <tag> <dir>}"
DIR="${2:?usage: $0 <tag> <dir>}"
export TAG

drafts="$(gh release list --limit 1000 --json tagName,isDraft --jq '.[] | select(.tagName == env.TAG) | .isDraft')"
case "$drafts" in
  "")
    prerelease=false
    [[ "$TAG" != *-* ]] || prerelease=true
    gh release create "$TAG" --draft --verify-tag --title "$TAG" --generate-notes --prerelease="$prerelease"
    ;;
  true)
    held="$(gh release view "$TAG" --json assets --jq '.assets[].name')"
    while IFS= read -r name; do
      [[ -z "$name" ]] || gh release delete-asset "$TAG" "$name" --yes
    done <<<"$held"
    ;;
  false)
    echo "error: $TAG is published already; a new release takes a new version." >&2
    exit 1
    ;;
  *)
    echo "error: $TAG has more than one release; delete the drafts that are not meant." >&2
    exit 1
    ;;
esac

gh release upload "$TAG" "$DIR"/*
gh release edit "$TAG" --draft=false
