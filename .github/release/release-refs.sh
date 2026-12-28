#!/usr/bin/env bash
set -euo pipefail

# Compare the refs used by the planner with the remote at signing time.
git ls-remote --refs "${1:?expected repository}" 'refs/tags/v*' 'refs/notes/semantic-release-*' |
  LC_ALL=C sort | git hash-object --stdin
