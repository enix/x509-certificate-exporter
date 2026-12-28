# Contributing

This guide covers building, testing and releasing x509-certificate-exporter.
For deployment, see the [README](README.md) and [Helm chart](chart/README.md).
For a first change, start with a focused test, then check the
[pull request guidelines](#pull-requests).

## Quickstart

A Go change can be tested without Kubernetes, Docker or Nix. With Git,
Go and a C compiler for the race detector, try a parser test from the
repository root.

```sh
git clone https://github.com/enix/x509-certificate-exporter.git
cd x509-certificate-exporter
go test -race -v -run '^TestParseMulti$' ./pkg/cert/pem/
```

For the full development environment, use Linux or macOS with
[Nix](https://nixos.org/download) and flakes enabled. You also need a
running Docker-compatible daemon, the Docker CLI and Buildx for images.
Check that `docker ps` and `docker buildx version` work. Windows development
via WSL2 is untested.

```sh
nix develop
task --list
task test:unit
```

To see the exporter running in Kubernetes, follow the
[live dev loop](#live-dev-loop). To change chart behavior, start with the
[chart checks](#working-on-the-helm-chart).

## Toolchain

[Task](https://taskfile.dev/) wraps the commands in [Taskfile.yml](Taskfile.yml).
Use Go Task v3. The [Nix shell](flake.nix) supplies Go, Task, Python,
GoReleaser, Tilt, k3d, kubectl, Helm and analysis tools. On first use,
[the Dagger installer](scripts/dagger-cli.sh) downloads the matching CLI
with `curl`, verifies its checksum and caches it. Review [.envrc](.envrc)
before using `direnv allow` for automatic activation. It also sets
`KUBECONFIG` to the checkout's `kubeconfig.yaml`.

Without Nix, install the tools for your change. Check [flake.nix](flake.nix)
for the GoReleaser version and [dagger-module.toml](dagger-module.toml)
for the Dagger CLI version. The developer scripts use Bash and Python 3.10 or later.
The local Renovate plan also uses `jq` and `column`. Release tooling
has [separate requirements](#release-tooling-tests).

### Go and Dagger

In [go.mod](go.mod), `go` sets the minimum version for consumers and
`toolchain` selects the preferred toolchain for development. The flake
supplies a bootstrap Go. With `GOTOOLCHAIN=auto`, Go can download a newer
toolchain when needed. For patch updates, keep `toolchain` and the Go images
in `dagger/base.go` and `build/Dockerfile.seed-hostpath` aligned. Raising
the minimum is a separate compatibility decision.

The [Dagger module](dagger/) implements linting, unit tests, chart
generation and security scans. For example, `task lint:go` invokes
`dagger api call lint-go`. The [workspace](dagger.toml) pins the Go SDK.
The CLI and engine follow `engineVersion` in [dagger-module.toml](dagger-module.toml).

After changing the module, SDK or engine, run these tasks from the root
with the matching CLI.

```sh
task dagger:generate
task test:dagger
```

Commit changes to `dagger.lock`, `dagger/dagger.gen.go`,
`dagger/internal/dagger/`, `dagger/go.mod` and `dagger/go.sum` together.
The [Dagger workflow](.github/workflows/dagger-module.yaml) checks the
lock and bindings. If a Renovate PR changes either, run the same tasks
and commit the result on its branch. CI can update only `go.mod` and
`go.sum` on internal PRs. Check the latest commit before merging.

### Local builds

[GoReleaser](.goreleaser.yaml) builds the exporter. All three snapshot
tasks clean `dist/` first. Save anything you need from it before building.

| Command | Output |
| --- | --- |
| `task build:binary:host` | Host binary at `dist/x509-certificate-exporter` via a relative symlink |
| `task build:image:host` | Linux scratch and BusyBox images for the host architecture |
| `task build:image:all` | Multi-platform snapshots of both image variants, without signing or publishing |
| `task analysis:size` | Fresh host build opened in go-size-analyzer |
| `task analysis:graph` | Package graph in `dist/graph.svg` |

## Repository layout

| Area | Where to start |
| --- | --- |
| CLI and process lifecycle | [cmd/x509-certificate-exporter/](cmd/x509-certificate-exporter/) and [internal/](internal/) |
| Certificate and CRL parsing | [pkg/cert/](pkg/cert/) including PEM, DER, PKCS#12 and Java keystores |
| File discovery and collection | [pkg/fileglob/](pkg/fileglob/) and [pkg/source/](pkg/source/) for files, kubeconfigs, Kubernetes Secrets, ConfigMaps and CA bundles |
| Prometheus metrics and labels | [pkg/registry/](pkg/registry/) |
| Helm chart and examples | [chart/](chart/), [docs/examples/](docs/examples/), [test/schema/](test/schema/) and [test/render/](test/render/) |
| Development and integration fixtures | [dev/scenarios/](dev/scenarios/), [dev/seed/](dev/seed/), [dev/seed-hostpath/](dev/seed-hostpath/) and [test/e2e/](test/e2e/) |
| Automation | [dagger/](dagger/), [scripts/](scripts/), [release tooling](.github/release/) and [workflows](.github/workflows/) |

## Daily development workflows

### Live dev loop

Run the following from the repository root. The explicit kubeconfig
keeps commands in this shell on the development cluster even if you
normally work with another Kubernetes context.

```sh
export KUBECONFIG="$PWD/kubeconfig.yaml"
task dev:up
```

Task creates or reuses the `x509ce-dev` k3d cluster and a local registry
on port 5000. [Tilt](Tiltfile) deploys kube-prometheus-stack and the
exporter into `monitoring`, then seeds test data. The seed includes
cluster-scoped resources. Only run it on a dedicated test cluster.

| Local address | What to check |
| --- | --- |
| <http://localhost:10350> | Tilt resource status and build logs |
| <http://localhost:9793/metrics> | Exported series. The same port serves `/healthz` and `/readyz`. |
| <http://localhost:9090> | Prometheus targets, queries and alert rules |

Tilt rebuilds the host-architecture BusyBox image with GoReleaser when
`cmd/`, `pkg/`, `internal/`, `go.mod`, `go.sum`, `build/Dockerfile.busybox`
or `.goreleaser.yaml` changes. This build also cleans `dist/`. Tilt
pushes to the local registry and redeploys the chart with [dev values](dev/values.yaml).

Press Ctrl-C to stop Tilt and keep the cluster. Run `task dev:down`
to remove the deployment, registry, cluster, network and local kubeconfig.
Use `task dev:cluster:up` and `task dev:cluster:down` for the cluster
and registry alone.

### Choosing checks

Run `task check` for lint, tests including E2E, and security scans.
For faster iteration, choose the relevant tasks below. The
[test workflow](.github/workflows/test.yaml) selects jobs by changed path.

| Command | Scope |
| --- | --- |
| `task test:unit` | Root module via Dagger and gotestsum with race detection and coverage |
| `task test:dagger` | Go tests for the Dagger module, including the Helm render validator |
| `task test:scripts` | Offline Python tests under `scripts/tests/` |
| `task test:fuzz` | Five seconds per registered fuzz target |
| `task test:e2e` | Isolated k3d cluster and live metrics checks |
| `task test` | All of the above and the [Helm suites](#working-on-the-helm-chart) |
| `task lint` | Go, Helm, Renovate and Markdown |
| `task security` | Gitleaks, govulncheck and Trivy |

For local coverage or a longer fuzz session, run Go directly. Add new
fuzz targets to `test:fuzz` in the Taskfile and commit regression inputs
under the package's `testdata/fuzz/` with the fix.

```sh
go test -race -coverprofile=coverage.out ./pkg/cert/...
go test -run='^$' -fuzz=FuzzParse -fuzztime=10m ./pkg/cert/pem/
```

### Running E2E tests

`task test:e2e` creates a private directory, a dedicated cluster named
`x509ce-e2e-<hex>` and a matching registry. [The E2E Tiltfile](test/e2e/Tiltfile)
keeps the kubeconfig and build outputs in that directory. It builds the
exporter with GoReleaser and the host-path seeder with Docker, installs
the chart with [dev](dev/values.yaml) and [E2E](test/e2e/values.yaml)
values, seeds the scenarios and runs the Go tests with the `e2e` build tag.
The registry and four forwarded endpoints use dynamically allocated
loopback ports, so the development cluster can stay up.

Add fixtures in [dev/scenarios/](dev/scenarios/) so the seeds and
assertions share their inputs. Use `scenarios.go` for Secrets and
ConfigMaps, `hostpath.go` for host files and `cabundles.go` for CA bundles.
For `TestSecauth`, the suite deploys a separate HTTPS endpoint and passes
the generated client bundle through `E2E_SECAUTH_BUNDLE_PATH`. The bundle
contains private credentials. Keep it in the private run directory.
Reseeding replaces the credentials.

### Linting and security

- `task lint:go` builds golangci-lint with the project's Go toolchain.
  See [.golangci.yml](.golangci.yml) for enabled checks.
- `task lint:helm`, `task lint:renovate` and `task lint:markdown` check
  the chart, Renovate rules and [handwritten Markdown](.markdownlint-cli2.jsonc).
- `task security:gitleaks` scans the working tree for secrets.
  `task security:govulncheck` checks for reachable vulnerable Go symbols.
- `task security:vuln-deps` scans dependencies and lockfiles with Trivy.
  `task security:chart-misconfig` checks the chart for misconfigurations.
- [CodeQL](.github/workflows/codeql.yaml) runs on pushes and PRs to
  `main` and weekly in GitHub Actions.

### Dependency updates (Renovate)

The [Renovate workflow](./.github/workflows/renovate.yaml) runs daily at
08:00 UTC and on pushes to `main` that change the workflow or
[`renovate.json5`](./renovate.json5). Routine updates are scheduled for
Mondays (Europe/Paris). Vulnerability alerts can run any day. To process
routine updates outside that window, select `ignoreSchedule` when running
the workflow manually.

To preview or apply updates locally without opening PRs, run one of
these tasks.

```sh
task renovate:plan      # list planned updates
task renovate:patch     # run a fresh plan and apply eligible updates
```

Both tasks run Renovate in local mode. After a successful run,
`renovate:patch` takes the first proposed update for each dependency.
It matches versions and digests against the original file and preserves
the surrounding text. Ambiguous edits and version changes missing a
replacement digest for a pinned dependency are skipped with a diagnostic.
Review the diff before committing.

For a release, follow the [dependency sweep checklist](./.claude/skills/release-deps/SKILL.md).
Anyone can use the checklist and the local plan. With the GitHub CLI,
maintainers can run a full simulation on `main` without updating bot
branches or PRs. Record the expected SHA before dispatch.

```sh
TARGET_SHA=$(gh api repos/enix/x509-certificate-exporter/commits/main --jq .sha)
gh workflow run renovate.yaml -R enix/x509-certificate-exporter --ref main \
  -f dryRun=full -f ignoreSchedule=true -f logLevel=debug
```

Once it finishes, set `RUN_ID` to the number in the run URL.
The read-only helper needs access to Actions logs and Dependabot
alerts. It collects evidence for review. A successful run can still leave
blocked updates or unresolved alerts.

```sh
python3 scripts/release-deps.py "$RUN_ID" --sha "$TARGET_SHA"
```

For Go dependencies, `task go:upgrade` runs `go get -u ./...` and tidy
in the root module only. `task go:tidy` runs tidy in both modules.
Respect the Dagger SDK's pinned versions. Check indirect
requirements separately and review any change to the minimum Go version.
For Nix, `task nix:update` refreshes all flake inputs. It does not update
the per-platform archive checksums in `flake.nix`.

## Working on the Helm chart

Edit [chart/values.yaml](chart/values.yaml) and [chart/templates/](chart/templates/)
for behavior. Use `# --` comments to describe values and `# @schema`
annotations for constraints. [chart/README.md.gotmpl](chart/README.md.gotmpl)
provides the rest of the chart reference. Run the following checks after
changing values or templates.

```sh
task doc:helm
task lint:helm
task test:helm-examples
task test:helm-fixtures
task test:helm-render
```

Commit any generated changes to `chart/README.md` and
`chart/values.schema.json` with the source edits. The
[chart docs workflow](.github/workflows/chart-readme.yaml) checks both
files for drift on PRs. Fix the source and regenerate if it fails.

### Schema and render fixtures

Be strict about chart-defined settings such as port ranges, replica counts,
enums and mutually exclusive options. Allow Kubernetes pass-through fields
such as `affinity` and `resources` to accept their native structures.
See the [helm-schema annotations](https://github.com/dadav/helm-schema)
and the existing values for examples.

| Test input | Expected result |
| --- | --- |
| `docs/examples/**/*.values.yaml` | Each documented example passes `helm lint`. |
| `test/schema/valid/<name>.yaml` | `helm lint` accepts this configuration. |
| `test/schema/invalid/<name>.yaml` | `helm template` fails with the substrings in `<name>.expect.txt`. |
| `test/render/<name>.yaml` with `<name>.expect-pass.txt` | Render succeeds and includes the expected substrings. |
| `test/render/<name>.yaml` with `<name>.expect.txt` | Render fails with the expected substrings. |

Put each expectation on its own line next to the values file. Anchor schema
errors on a value path such as `/secretsExporter/replicas` to avoid coupling
the test to Helm's wording. Use both valid and invalid cases for changed
constraints. If a change deliberately relaxes a constraint, explain why
the previous rejection is no longer appropriate.

To inspect the manifests without touching a cluster, render the dev
values with a local override.

```sh
helm template x509-certificate-exporter ./chart --namespace monitoring \
  -f dev/values.yaml --set secretsExporter.replicas=2
```

For a live experiment, add the override to the existing exporter's
`flags` in [Tiltfile](Tiltfile). Keep its image and resource dependencies.

### Previewing the release chart

[The packaging script](scripts/package-chart.py) stages a temporary copy
of the chart, updates the image repository and derives the version and
prerelease status from the tag. The chart and image names can differ.
The chart name must be a Kubernetes DNS label because it also names the
containers. This example creates a local archive without publishing it.

```sh
CHART_NAME=demo-chart IMAGE_NAME=demo-exporter GITHUB_REF_NAME=v4.2.0-rc.1 \
  python3 scripts/package-chart.py
helm template sample dist/demo-chart-4.2.0-rc.1.tgz
```

## Release flow

Start with the [dependency sweep](#dependency-updates-renovate). Review
compatible updates together and record any exceptions before tagging.
For a promotion, verify the sweep for the exact RC commit. Changes to
that commit require another candidate.

1. [Tag a release](.github/workflows/tag.yaml) uses semantic-release to
   compute the next version and notes from [Conventional Commits](#commit-messages).
   The default `dry-run` previews both without creating a tag. Review the
   workflow summary and the release notes artifact.
2. Use `main` for release candidates and `release` for stable versions.
   The first RC fixes the [version target](#breaking-changes) for the
   series. For example, `v4.3.0-rc.1` can lead to `v4.3.0-rc.2` or
   `v4.3.0`. To promote a candidate, `release` must point at the exact
   commit of the latest RC and its release build must have succeeded.
   Stable notes cover changes since the previous stable tag. The major
   version must match the Go module path.
3. With the preview option off, the workflow signs and verifies the
   annotated tag and the Git note commit recording its channel, pushes
   them together, prepares a draft GitHub Release and dispatches
   [Release](.github/workflows/release.yaml) on the tag.
4. Release verifies the tag and runs security, lint and test jobs,
   including E2E. GoReleaser attaches archives, checksums and the checksum
   signature to the draft. The workflow records archive provenance,
   publishes signed image indexes and attests SBOMs for each platform
   manifest. The chart job publishes the signed OCI chart and triggers
   the classic Helm repository update. Keep `version` and `appVersion`
   at `0.0.0` in [chart/Chart.yaml](chart/Chart.yaml).
5. A maintainer reviews and publishes the draft manually. Images and charts
   can already be in use at that point. For a failed run, verify the original
   tag and resume the failed stage. Corrections to published artifacts
   require a new version.

For verification commands, see the [hardening guide](docs/hardening.md).

### Release tooling tests

When changing the release planner or workflows, use the Node version in
[.node-version](.github/release/.node-version), npm, Git, Bash, jq and GnuPG.
Run the
[release tooling checks](.github/workflows/release-tools.yaml) separately
from `task check`. The signing test uses a disposable key and local Git remote.

```sh
cd .github/release
npm ci --ignore-scripts --no-audit --no-fund
node --test ./*.test.mjs
./sign-release.test.sh
```

## Troubleshooting

### A development resource is failing

Open its log in Tilt. Inspect the exporter in the development cluster
from the repository root, even if your current shell uses a different
kubeconfig.

```sh
kubectl --kubeconfig=kubeconfig.yaml -n monitoring logs -l app.kubernetes.io/instance=x509-certificate-exporter
kubectl --kubeconfig=kubeconfig.yaml -n monitoring describe pods -l app.kubernetes.io/instance=x509-certificate-exporter
```

### The registry port is busy or an E2E run was interrupted

Check `k3d cluster list`, `k3d registry list` and `docker ps -a`.
The development registry uses port 5000. If an abandoned development
cluster owns it, use `task dev:cluster:down` before restarting.

E2E normally cleans up on exit. After a hard stop, match the suffix of
the abandoned cluster, registry and temporary directory to the failed
run before cleaning up. Other runs can be active. Use the run's own
`KUBECONFIG` for k3d deletion and remove the private directory once
cleanup is complete. See the teardown in [Taskfile.yml](Taskfile.yml).

### A Go update breaks the build

Check `go version`, the affected module's directives and the pinned
Go image and linter in [dagger/base.go](dagger/base.go). Look for a
transitive upgrade that raised the minimum Go version or conflicts with
the Dagger SDK. Compare both modules with the last passing commit before
changing those pins.

## Conventions

### Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) with an
optional scope, for example `fix(chart): keep monitor selectors stable`.
The [release planner](.github/release/plan.mjs) groups public notes by type.

| Type | Use | Usual release effect |
| --- | --- | --- |
| `feat` | New user-visible behavior | Minor |
| `fix`, `perf` | Bug fix or performance improvement | Patch |
| `security` | Vulnerability fix or security hardening | Patch, listed under Security Updates |
| `deps` | Dependency update | Patch |
| `docs` | Documentation | Included in the next release, no bump on its own |
| `chore`, `ci`, `refactor`, `test`, `build` | Maintenance, CI, internal changes, tests or build changes | Hidden by default, no bump on their own |

The planner also has a Reverts section. Preview the actual history when
reverting a change, since the original and its revert can cancel out.

### Breaking changes

Mark every incompatible change with `!` after the type or scope and a
`BREAKING CHANGE:` footer. Explain what users need to do when upgrading,
even if only a few installations are affected.

```text
fix(helm)!: remove unused Kubernetes scrape cache settings

BREAKING CHANGE: remove secretsExporter.cache from Helm values before
upgrading. Reapply cleaned overrides if the release reuses old values.
```

Always include the warning in the release notes, even for commit types
normally hidden from the changelog. Breaking changes default to a
**minor** bump. A maintainer can select `allow-major` to authorize a
**major** bump if the release contains a breaking change. This decision
carries through subsequent RCs and promotion.

Maintainers generally reserve major releases for substantial changes to
the exporter's architecture or features, or for changes that break the
configuration APIs used in common deployments. An incompatible change to
a rarely used Helm value alone does not warrant a major release. Check
the release notes for migration steps before upgrading across minor versions.

### Pull requests

- For substantial changes, discuss the approach in an issue before
  committing to an implementation.
- Describe the problem, how you verified the fix and any migration steps.
  Include tests and regenerated files with the change.
- Sign commits and keep history linear. Check CI on the latest revision
  and request a code-owner review. [CODEOWNERS](.github/CODEOWNERS)
  covers the entire repository. The `sensitive` label highlights certain
  paths for reviewers. It does not determine approval requirements.
- Request another review if new commits dismiss an approval.

### Code style

Keep public APIs in `pkg/` and process wiring in `internal/`. Expose new
APIs for concrete consumers. Packages marked experimental in their Go
documentation can change between versions.

Colocate `*_test.go` files with the code and prefer table-driven tests for
parsers and registries. Explain non-obvious decisions in comments. If a
lint rule needs a local exception, document it at the call site with
`//nolint:checker-name // reason`.

Project instructions for coding agents live in [AGENTS.md](AGENTS.md).
Update them alongside this guide when changing development workflows.

## License

Contributions are licensed under the project's [MIT License](LICENSE).
