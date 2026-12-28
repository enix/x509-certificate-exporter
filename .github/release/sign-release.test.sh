#!/usr/bin/env bash
# Integration test using a disposable signing subkey and a file-only remote.
set -euo pipefail
umask 077
scripts=$(cd "$(dirname "$0")" && pwd)
root=$(mktemp -d)
export HOME="$root" GNUPGHOME="$root/keys"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ALLOW_PROTOCOL=file
export GIT_AUTHOR_NAME='Release Test' GIT_COMMITTER_NAME='Release Test'
export GIT_AUTHOR_EMAIL='ci@example.invalid' GIT_COMMITTER_EMAIL='ci@example.invalid'
mkdir "$GNUPGHOME"
cd "$root"
cleanup() {
  gpgconf --kill gpg-agent || true
  rm -rf -- "$root"
}
trap cleanup EXIT

keygen() {
  gpg --batch --pinentry-mode loopback --passphrase-fd 3 "$@" 3<<<"$RELEASE_GPG_PASSPHRASE"
}
export RELEASE_GPG_PASSPHRASE='test passphrase'
keygen --quick-generate-key 'Release Test <ci@example.invalid>' ed25519 cert 1d
primary=$(gpg --list-keys --with-colons | awk -F: '$1=="fpr" {print $10}')
export RELEASE_GPG_FINGERPRINT=$primary
old_public=$(gpg --armor --export "$primary")
keygen --quick-add-key "$primary" ed25519 sign 1d
private_key=$(keygen --armor --export-secret-subkeys "$primary")
RELEASE_GPG_PUBLIC_KEY=$(gpg --armor --export "$primary")
export RELEASE_GPG_PUBLIC_KEY RELEASE_REFS

sign() {
  RELEASE_GPG_PRIVATE_KEY=$private_key "$scripts/sign-release.sh" "$@"
}
reject() {
  if "$@" >"$root/err" 2>&1; then
    echo "Unexpected success: $*" >&2
    exit 1
  fi
}

git init -q --bare --initial-branch main origin.git
git init -q --initial-branch main work
cd work
git remote add origin "file://$root/origin.git"
git commit -qm 'fix: release candidate' --allow-empty
head=$(git rev-parse HEAD)
git branch release
git push -q origin main release
git tag -a -m 'Local only' local-only
git config push.followTags true

export GITHUB_REF=refs/heads/main
RELEASE_REFS=$("$scripts/release-refs.sh" .)
reject sign v4.3.0 "$head"
reject sign v4.3.0-rc.1 0000000000000000000000000000000000000000
RELEASE_GPG_PUBLIC_KEY='' reject sign v4.3.0-rc.1 "$head"
RELEASE_GPG_PASSPHRASE=wrong reject sign v4.3.0-rc.1 "$head"
RELEASE_GPG_PUBLIC_KEY=$old_public reject sign v4.3.0-rc.1 "$head"
[[ -z $(git ls-remote --refs origin 'refs/tags/*' 'refs/notes/*') ]]
# A failed signing attempt leaves only local refs on the disposable runner.
git update-ref -d refs/tags/v4.3.0-rc.1
git update-ref -d refs/notes/semantic-release-v4.3.0-rc.1
sign v4.3.0-rc.1 "$head"
export GITHUB_REF=refs/heads/release
reject sign v4.3.0-rc.2 "$head"
# A job retry must not use a plan made before a new candidate appeared.
reject sign v4.3.0 "$head"
grep -q 'Release refs changed' "$root/err"
RELEASE_REFS=$("$scripts/release-refs.sh" .)
sign v4.3.0 "$head"

git clone -q "file://$root/origin.git" "$root/reader"
cd "$root/reader"
git fetch -q origin 'refs/notes/*:refs/notes/*'
for tag in v4.3.0-rc.1 v4.3.0; do
  note="refs/notes/semantic-release-$tag"
  GITHUB_REF="refs/tags/$tag" GITHUB_SHA=$head "$scripts/verify-tag.sh"
  "$scripts/verify-signature.sh" commit "$note"
  [[ $(git rev-parse "$tag^{}") == "$head" ]]
  expected='{"channels":[null]}'
  if [[ $tag == *-rc.* ]]; then expected='{"channels":["main"]}'; fi
  [[ $(git notes --ref="$note" show "$head") == "$expected" ]]
done
[[ $(git rev-list --branches --remotes --tags --count) == 1 ]]
(
  export GITHUB_REF=refs/tags/v4.3.0 GITHUB_SHA=$head
  # A newer checkout of main may announce an older release.
  git commit --allow-empty -qm 'fix: next change'
  git update-ref refs/remotes/origin/main HEAD
  "$scripts/verify-tag.sh"
  GITHUB_SHA=$(git rev-parse HEAD) reject "$scripts/verify-tag.sh"
  GITHUB_REF=refs/heads/main reject "$scripts/verify-tag.sh"
  RELEASE_GPG_FINGERPRINT=0000000000000000000000000000000000000000 reject "$scripts/verify-tag.sh"
  git update-ref refs/remotes/origin/main "$(git commit-tree 'HEAD^{tree}' -m unrelated)"
  reject "$scripts/verify-tag.sh"
  git update-ref refs/remotes/origin/main "$head"
  git checkout -q --detach "$head"
)
RELEASE_GPG_FINGERPRINT=0000000000000000000000000000000000000000 reject "$scripts/verify-signature.sh" tag refs/tags/v4.3.0
reject "$scripts/verify-signature.sh" commit HEAD
git update-ref refs/tags/v4.3.1 refs/tags/v4.3.0
reject "$scripts/verify-signature.sh" tag refs/tags/v4.3.1

# A remote channel collision or a server rejecting the note must leave no tag.
git push -q origin HEAD:refs/notes/semantic-release-v4.3.2
RELEASE_REFS=$("$scripts/release-refs.sh" origin)
reject sign v4.3.2 "$head"
cat >"$root/origin.git/hooks/update" <<'HOOK'
#!/usr/bin/env bash
[[ $1 != refs/notes/* ]]
HOOK
chmod +x "$root/origin.git/hooks/update"
reject sign v4.3.3 "$head"
grep -q 'hook declined' "$root/err"
[[ $(git ls-remote --refs --tags origin | wc -l) == 2 ]]
