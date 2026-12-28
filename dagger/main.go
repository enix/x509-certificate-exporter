// X509Ce exposes the repository's QA and CI pipelines as the main
// module in dagger.toml. For example, run `dagger api call lint-go`
// or its Taskfile wrapper `task lint:go` from the repository root.
package main

import (
	"dagger/x-509-ce/internal/dagger"
)

// X509Ce holds the source directory shared across all functions. It is
// supplied once via `--source=.` (CLI) or via the New constructor's
// default and reused by every call.
type X509Ce struct {
	// +private
	Source *dagger.Directory
}

// New mounts the workspace root without build outputs, VCS data or
// the Dagger module itself so they do not invalidate cached checks.
func New(
	// +defaultPath="/"
	// +ignore=["dist/", ".git/", "kubeconfig.yaml", "renovate-debug.log", "node_modules/", ".github/release/node_modules/", "dagger/"]
	source *dagger.Directory,
) *X509Ce {
	return &X509Ce{Source: source}
}
