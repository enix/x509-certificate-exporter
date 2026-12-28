# Working on x509-certificate-exporter

Use [CONTRIBUTING.md](CONTRIBUTING.md) for setup, the dev cluster,
troubleshooting and [commit conventions](CONTRIBUTING.md#commit-messages).
Run `task --list` at the repository root for current commands. Edit this
file directly. `CLAUDE.md` is a symlink.

## Releases and dependency updates

For **every request to prepare, tag or publish a release**, including an RC,
start with the [release-deps skill](.claude/skills/release-deps/SKILL.md).
Read it directly if the client does not discover skills. Use it for a
standalone dependency sweep as well.

- A plan or simulation stops at the inventory. For a release, group compatible
  changes in one reviewable PR. Ask the maintainer about exceptions, with
  their impact. Respect any narrower instructions and existing approvals.
- Before tagging, verify coverage, checks and decisions for the exact commit.
  A successful Renovate job alone does not establish that the sweep is complete.
- Follow the [release flow](CONTRIBUTING.md#release-flow). Promote the exact
  tested RC commit. If updates change it, build a new candidate first.
  For retries of an existing tag, check the original evidence and resume the
  failed stage. Never move a published tag to incorporate new dependencies.
- Mark incompatible changes with `!` and a `BREAKING CHANGE:` migration
  footer. The default bump is minor. Major releases need a maintainer decision.
  Leave `version` and `appVersion` in `chart/Chart.yaml` at `0.0.0`.

## Go and metrics

- The CLI lives in `cmd/x509-certificate-exporter/`. Keep configuration,
  server and process wiring in `internal/`. Expose new APIs in `pkg/` only
  for a concrete consumer. Preserve the module's major import path and
  minimum Go version. Build metadata comes from linker flags in
  [GoReleaser](.goreleaser.yaml) via `internal/product`.
- Check `pkg/cert/` for parsers, `pkg/fileglob/` for path matching,
  `pkg/source/` for collection and `pkg/registry/` for exported series.
  When changing labels or metric semantics, review alert rules, dashboards,
  examples and end-to-end assertions that use them.
- Add a regression test next to the code. Prefer table-driven cases for
  parsers and registries. Register new fuzz targets in `task test:fuzz`
  and preserve failing inputs under `testdata/fuzz/` with the fix.

## Helm chart

For changes affecting rendered resources, follow the
[chart checks](CONTRIBUTING.md#working-on-the-helm-chart).

1. Update the value comments and schema annotations in `chart/values.yaml`.
   Constrain chart-owned options and preserve Kubernetes pass-through fields.
2. Run `task doc:helm`. Commit any generated changes to `chart/README.md`
   and `chart/values.schema.json`. Edit the template or values to fix drift.
3. Cover constraints with valid and invalid `test/schema/` fixtures.
   Anchor failures on the value path. Explain any intentional relaxation
   before weakening an existing expectation. Cover rendered behavior in
   `test/render/` and check documented examples.
4. Run `task lint:helm`, `task test:helm-examples`, `task test:helm-fixtures`
   and `task test:helm-render`.

## Development and CI

- Start with focused tests. `task check` runs lint, tests including E2E,
  and security scans. Run `task test:scripts` for developer scripts.
  [Release tooling tests](CONTRIBUTING.md#release-tooling-tests) run separately.
- Use `task dev:up` and `task dev:down` for the persistent k3d environment.
  Use its explicit kubeconfig for manual commands. Keep fixture creation on
  test clusters. Extend `dev/scenarios/` for shared seed and E2E data.
  `task test:e2e` owns its own cluster and temporary directory.
- GoReleaser builds exporter binaries and images. The snapshot tasks and
  the development Tilt build clear `dist/`. Keep unrelated outputs elsewhere.
- Dagger's [default source](dagger/main.go) excludes `dagger/`. The
  [Gitleaks scan](dagger/security.go) includes it and runs the CLI so
  fork PRs can run without a license or write token.
- The dev shell and CI read `engineVersion` from `dagger-module.toml`.
  The Go SDK is pinned in `dagger.toml`. Run `task dagger:generate` and
  commit the bindings and `dagger.lock` with module changes. Preserve SDK
  requirements in `dagger/go.mod` and check for CI updates to the PR head.
- For tools pinned in several files, check Renovate's package names and
  group the updates with `matchPackageNames`. Verify changes to
  `renovate.json5` with `task lint:renovate` and `task renovate:plan`.
