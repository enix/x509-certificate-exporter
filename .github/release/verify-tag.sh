#!/usr/bin/env bash
# Works both on the tagged commit (builds) and on main (notifications).
set -euo pipefail

if [[ ! "$GITHUB_REF" =~ ^refs/tags/v[1-9][0-9]*\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$ ]]; then
  echo "::error::Expected a version tag (vX.Y.Z or vX.Y.Z-rc.N)"
  exit 1
fi

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'rm -rf -- "$GNUPGHOME"' EXIT
gpg --batch --import <<< "$RELEASE_GPG_PUBLIC_KEY"
"$(dirname "$0")/verify-signature.sh" tag "$GITHUB_REF"
head=$(git rev-parse "$GITHUB_REF^{commit}")
if [[ $(git rev-parse "$GITHUB_SHA^{commit}") != "$head" ]] ||
   ! git merge-base --is-ancestor "$head" refs/remotes/origin/main; then
  echo "::error::The signed tag must match the event and point to a commit on main"
  exit 1
fi
