#!/usr/bin/env bash
set -euo pipefail

kind=${1:?expected tag or commit}
ref=${2:?expected Git reference}
primary=${RELEASE_GPG_FINGERPRINT:?missing release signing fingerprint}
if [[ ! $primary =~ ^[[:xdigit:]]{40}([[:xdigit:]]{24})?$ ]]; then
  echo "Expected a full OpenPGP fingerprint" >&2
  exit 1
fi

case $kind in
  tag)
    # A tag signature covers the embedded name, not the ref pointing to it.
    if [[ $(git for-each-ref --format='%(tag):%(type)' "$ref") != "${ref#refs/tags/}:commit" ]]; then
      echo "$ref must be an annotated tag of the same name pointing to a commit" >&2
      exit 1
    fi
    ;;
  commit) ;;
  *) exit 1 ;;
esac

# VALIDSIG reports the signing key first and its primary key last. A signing
# subkey is valid only when it belongs to the expected primary key.
if ! git "verify-$kind" --raw "$ref" 2>&1 | awk -v primary="${primary^^}" '
  $1 == "[GNUPG:]" && $2 == "VALIDSIG" {
    valid = ($12 ? $12 : $3) == primary
    signatures++
  }
  $1 == "[GNUPG:]" && $2 ~ /^(EXPKEYSIG|EXPSIG|REVKEYSIG|BADSIG|ERRSIG)$/ { invalid = 1 }
  END { exit !(signatures == 1 && valid && !invalid) }
'; then
  echo "$ref does not have a valid signature from $primary" >&2
  exit 1
fi
