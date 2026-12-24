#!/usr/bin/env bash
set -euo pipefail
umask 077

tag=${1:?expected release tag}
target=${2:?expected commit SHA}
key=${RELEASE_GPG_FINGERPRINT:?missing release signing fingerprint}
private_key=${RELEASE_GPG_PRIVATE_KEY:?missing release signing key}
passphrase=${RELEASE_GPG_PASSPHRASE-}
unset RELEASE_GPG_PRIVATE_KEY RELEASE_GPG_PASSPHRASE
: "${GIT_COMMITTER_NAME:?}" "${GIT_COMMITTER_EMAIL:?}" "${GIT_AUTHOR_NAME:?}" "${GIT_AUTHOR_EMAIL:?}"

version='v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
if [[ $GITHUB_REF == refs/heads/main && $tag =~ ^$version-rc\.[1-9][0-9]*$ ]]; then
  channel='"main"'
elif [[ $GITHUB_REF == refs/heads/release && $tag =~ ^$version$ ]]; then
  channel=null
else
  echo "Unexpected release tag $tag for $GITHUB_REF" >&2
  exit 1
fi

tag_ref="refs/tags/$tag"
note_ref="refs/notes/semantic-release-$tag"
remote=$(git ls-remote --refs origin "$GITHUB_REF" "$tag_ref" "$note_ref")
if [[ $(git rev-parse HEAD) != "$target" || $remote != "$target"$'\t'"$GITHUB_REF" ]]; then
  echo "The target branch moved or a remote ref already exists for $tag" >&2
  exit 1
fi

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
cleanup() {
  gpgconf --kill gpg-agent || true
  rm -rf -- "$GNUPGHOME"
}
trap cleanup EXIT
printf '%s\n' "$private_key" | gpg --quiet --batch --import
unset private_key

# Git sends the data to sign on stdin. Pass the passphrase on a separate fd.
cat >"$GNUPGHOME/sign" <<'GPG'
#!/usr/bin/env bash
exec gpg --batch --pinentry-mode loopback --passphrase-fd 3 "$@" 3<<<"$RELEASE_GPG_PASSPHRASE"
GPG
chmod 700 "$GNUPGHOME/sign"
sign() {
  RELEASE_GPG_PASSPHRASE=$passphrase git -c gpg.format=openpgp -c gpg.program="$GNUPGHOME/sign" "$@"
}
sign tag -s -u "$key" -m "Release $tag" "$tag" "$target"

# git notes add doesn't sign its commit. Build the per-tag notes tree directly.
blob=$(printf '{"channels":[%s]}\n' "$channel" | git hash-object -w --stdin)
tree=$(printf '100644 blob %s\t%s\n' "$blob" "$target" | git mktree)
commit=$(sign commit-tree -S"$key" "$tree" -m "Record release channel for $tag")
unset passphrase
git update-ref "$note_ref" "$commit" ""

verify="$(dirname "$0")/verify-signature.sh"
"$verify" tag "$tag_ref"
"$verify" commit "$note_ref"
if [[ $(git rev-parse "$tag_ref^{}") != "$target" ]]; then
  echo "Signed tag $tag points to the wrong commit" >&2
  exit 1
fi
git push --atomic --no-follow-tags origin "$tag_ref:$tag_ref" "$note_ref:$note_ref"
