# Contributing

Welcome — this document is the developer's manual for the
`x509-certificate-exporter` repository. It walks you through environment
setup, the toolchain, the dev loop, common workflows, and troubleshooting.

If you're an end-user looking to deploy the exporter, head to the
[main README](./README.md) and the [chart README](./chart) instead. If you
came here because you want to fix a bug or ship a feature, you're in the
right place.

## Quickstart

For the impatient. Assumes a Linux or macOS host with [Nix](https://nixos.org/download)
installed and the Docker daemon running:

```sh
git clone git@github.com:enix/x509-certificate-exporter.git
cd x509-certificate-exporter
nix develop                    # drops you into a shell with every tool pinned
task --list                    # discover every available task and what it does
task dev:cluster:up            # spins up a k3d cluster + local registry
task dev:up                    # tilt up: builds, deploys, seeds, watches
```

Tilt's UI is available immediately at `http://localhost:10350`. Once Tilt
signals every resource as Ready, the exporter is being scraped on
`http://localhost:9793/metrics` and Prometheus is running at
`http://localhost:9090` with the chart's ServiceMonitor and PrometheusRule
already loaded. Edit a `.go` file under `cmd/`, `pkg/`, or `internal/` and
Tilt rebuilds + redeploys automatically.

## Prerequisites

### Supported platforms

The dev loop runs on Linux (any reasonably recent distro) and macOS. Windows
isn't tested but should work via WSL2.

You need a working **container runtime** that exposes a Docker-compatible
socket — Docker Desktop, Colima, OrbStack, or a native Docker installation
on Linux all work. Dagger and Tilt both interact with this socket; if
`docker ps` doesn't return cleanly, neither will work.

**RAM**: 8 GB minimum. The k3d cluster + Prometheus + the exporter consume
~2 GB; the Dagger engine needs 1-2 GB during builds; the rest is your
editor and OS.

**Disk**: 10 GB free. Dagger's cache volumes can grow to several GB. Run
`docker volume rm dagger-cache-go-mod dagger-cache-go-build` to reclaim
space (see Troubleshooting).

### What to install before everything else

The bare minimum the host machine must have:

- **A POSIX shell** (`bash` or `zsh`)
- **Git** ≥ 2.30
- **A Docker-compatible socket** (see above)
- **[Nix](https://nixos.org/download)** with flakes enabled (recommended), OR the manual list below

Everything else — Go, Dagger, GoReleaser, Task, Tilt, k3d, kubectl, Helm —
is pulled in by the Nix flake. Don't try to install them separately if
you go the Nix route; you'll fight version drift forever.

### The Nix way (recommended)

The repository ships a [`flake.nix`](./flake.nix) that pins the exact
versions of every CLI used in the dev loop. Activate it with:

```sh
nix develop
```

You'll find yourself in a shell where `go`, `dagger`, `goreleaser`, `python3`,
`task`, `tilt`, `k3d`, `kubectl` and `helm` are all on the `$PATH`, all
consistent with what CI uses. Exit with `Ctrl-D`.

To make this automatic on every `cd` into the repo, install
[direnv](https://direnv.net) and run `direnv allow` once. From that point
forward, entering the repo loads the dev shell; leaving unloads it. No
mental overhead.

The flake is tested on `x86_64-linux` and `aarch64-darwin`. If you're on
something more exotic, file an issue.

#### Why pinning Go feels different

The flake exposes `pkgs.go` (whatever Go version Nixpkgs ships at the
moment of `flake.lock`'s last update) — *unpinned at the patch level*.
This is intentional. The actual Go toolchain used by `go build` is the
one declared in [`go.mod`](./go.mod)'s `go X.Y.Z` directive, thanks to
`GOTOOLCHAIN=auto` (set in the Dagger `goBase` helper). If your local
shell's `go` is older than `go.mod`'s declared version, Go itself will
download the matching toolchain on first use. So:

- The flake's `go` is just a bootstrap.
- `go.mod`'s `go` directive is the single source of truth for the
  language version.
- Renovate keeps both close together so the bootstrap doesn't trigger
  toolchain downloads.

If you ever need to bump Go: edit `go.mod` only, or let Renovate do it.

### The "pet my system" way (without Nix)

Not recommended, but if you can't or won't use Nix, install these manually
at the versions Nixpkgs currently ships (run `nix develop` once on a
peer's machine to read the exact versions, or check `flake.lock`):

- **Go** ≥ what `go.mod` declares
- **[Dagger CLI](https://dagger.io)** matching `engineVersion` in
  `dagger.json` for the Dagger-backed tasks
- **Bash** and **Python 3** for the developer scripts and their tests
- **[GoReleaser](https://goreleaser.com/install/)** (for local image
  snapshots via `task build:image:host` / `task build:image:all`)
- **[Task](https://taskfile.dev/installation/)** ≥ 3
- **[Tilt](https://docs.tilt.dev/install.html)**
- **[k3d](https://k3d.io)**
- **`kubectl`** matching your target cluster
- **`helm`** ≥ 3.18

You're on your own for keeping these in sync with what CI uses.

## Toolchain

The repo deliberately uses a stack of small, sharp tools rather than one
monolithic build system. Each tool does one thing well and delegates
the rest. Here's what each one does and why it's there.

### Dagger — sandboxed QA/CI pipelines

[Dagger](https://dagger.io) drives every reproducible QA/CI pipeline
in the repo: linting, unit tests, security scans, helm chart docs.
It's wired as a [Dagger Module](https://docs.dagger.io/modules) —
[`dagger.json`](./dagger.json) at the repo root, source files under
[`dagger/`](./dagger/). The Dagger CLI locates the module via find-up
from any cwd in the repo, so `dagger call` Just Works. Container
image builds — both release and dev — go through GoReleaser instead,
so there's a single Dockerfile path.

Each exported method on the `X509Ce` struct is exposed as a function:

```sh
dagger call lint-go                          # full golangci-lint set
dagger call lint-markdown                    # markdownlint on hand-written docs
dagger call test                             # unit tests with race + coverage
dagger call test-helm-fixtures               # schema regression net
dagger call govulncheck                      # reachability-based CVE scan
dagger call helm-docs export --path=chart/README.md  # regenerate chart/README.md
```

Things that *don't* run via Dagger, on purpose: `go mod tidy` and
`go get -u` are pure toolchain operations — no third-party tools, no
heavy compilation — so `task go:{tidy,upgrade}` invokes them directly
on the host. `GOTOOLCHAIN=auto` (Go's default) makes the result
bit-identical to a sandboxed run, without paying engine-startup cost.

Why Dagger:

- **Reproducibility**: each function defines a container, a series of
  commands, and the inputs/outputs explicitly. Same result on your
  laptop and on a fresh CI runner.
- **Cache volumes**: persistent caches for `/go/pkg/mod` and
  `/root/.cache/go-build` are shared across runs; subsequent
  invocations are seconds, not minutes.
- **Just Go code**: pipelines are `*.go` files you read and debug like
  any other Go code. No DSL, no CI YAML.
- **Local Docker daemon as backend**: Dagger auto-starts an engine via
  the local Docker socket on first call. Nothing else to configure.

You'll rarely invoke `go run ./dagger ...` directly — [`Taskfile.yml`](./Taskfile.yml)
wraps every function as a `task` target. But for ad-hoc invocations or
debugging a pipeline definition, the SDK code is heavily commented in
[`dagger/`](./dagger/).

### GoReleaser — every container image (release AND dev)

[GoReleaser](https://goreleaser.com) handles every container image in
the repo. For releases: cross-compile binaries × OS/arch, package as
`.tar.gz` / `.zip`, compute checksums, build multi-arch container
images for the scratch (default) and busybox (alt) variants, push to
the three registries, sign everything with sigstore/cosign keyless,
attach assets to a GitHub Release.

Locally:

- `task build:image:host` — host-arch snapshot, fast iteration.
- `task build:image:all` — full snapshot (all archs, both variants);
  validates the release config end-to-end without pushing.
- Tilt's `custom_build` invokes `goreleaser` directly with
  `GORELEASER_TILT=1`, which gates a dedicated `dockers_v2` entry
  using `build/Dockerfile.busybox` (the alt release variant — picked
  for dev because it ships a shell, even though scratch is the project
  default). The dev image is the release image's alt variant — minus
  the multi-arch and the registry push.

The whole pipeline is declared in [`.goreleaser.yaml`](./.goreleaser.yaml).
CI runs it via [`.github/workflows/release.yaml`](./.github/workflows/release.yaml).

### Previewing the release chart

The chart job takes `IMAGE_NAME` from the image build and `CHART_NAME`
from the release environment. The two can differ. The image repository
is `enix/<IMAGE_NAME>`, matching GoReleaser. Use a DNS label for
`CHART_NAME` because both workloads use it as the container name. Keep
it stable on upgrades so Helm can find previously installed resources.

Run the same packaging step locally with Python 3 and Helm. This example
creates a prerelease archive in `dist/` without publishing it or editing
the source chart.

```sh
CHART_NAME=demo-chart IMAGE_NAME=demo-exporter GITHUB_REF_NAME=v4.2.0-rc.1 \
  python3 scripts/package-chart.py
helm template sample dist/demo-chart-4.2.0-rc.1.tgz
```

### Task — the developer façade

[go-task](https://taskfile.dev) is a Make replacement that's nice to
read, nice to write, and supports cross-platform shell quirks better
than Make ever did. Our [`Taskfile.yml`](./Taskfile.yml) is a thin
layer that maps short, namespaced names to either Dagger functions,
GoReleaser invocations, or direct CLI calls:

```sh
task --list                   # show every available task with description
task build:binary:host        # `goreleaser build --single-target` — host-arch binary, stable symlink at dist/x509-certificate-exporter
task build:image:host         # compile all three Linux binaries and build host-arch images
task build:image:all          # same but every cross-arch variant
task lint                     # runs lint:go, lint:helm, lint:renovate, lint:markdown
task test                     # run unit, Dagger module, script, fuzz, Helm and end-to-end tests
```

Whenever you're not sure what command to run, `task --list` is the answer.

A few things Task adds beyond aliasing:

- **Defer hooks** let `test:e2e` clean up on success, failure and Ctrl-C.
  SIGKILL and host crashes prevent these hooks from running.
- **Variable interpolation**: dev cluster name, registry port, Kubeconfig
  path — all defined once at the top of `Taskfile.yml`.
- **Task chaining**: `task lint` runs `lint:go`, `lint:helm`,
  `lint:renovate`, and `lint:markdown` in order, fail-fast.

### Nix — the dev shell

[Nix](https://nixos.org) is a package manager + functional configuration
language. Its only job in this repo is to provision the dev shell —
nothing builds the binary or the images via Nix.

The flake's `devShells.default` lists every CLI you need (`go`, `task`,
`dagger`, `goreleaser`, `tilt`, `k3d`, `kubectl`, `helm`, `cosign`,
`rekor-cli`, plus `goda` and `gsa` for Go binary-size analysis).
Activating the shell sets `$PATH` to include those, so they resolve
without you ever installing them globally. When you leave the shell,
they're gone from your `$PATH` again. No system pollution.

Adding a new tool: edit [`flake.nix`](./flake.nix), add the package to
`packages`, and run `task nix:update` to refresh the lockfile. Open a PR.

### Tilt — the live dev loop

[Tilt](https://tilt.dev) watches your source tree, rebuilds the image
when something changes, redeploys to the dev cluster, and shows you
everything in a web dashboard at `http://localhost:10350`.

Two Tiltfiles in the repo:

- **[`Tiltfile`](./Tiltfile)** drives `task dev:up`. It deploys the
  exporter into the long-lived `x509ce-dev` cluster alongside
  kube-prometheus-stack. Use this for daily development.
- **[`test/e2e/Tiltfile`](./test/e2e/Tiltfile)** drives `task test:e2e`. It runs
  in a throwaway cluster (`x509ce-e2e-<hex>`), seeds fixtures, runs the
  e2e test, and exits non-zero if anything fails. Its web UI is disabled
  so the dev dashboard can stay on port 10350.

Tilt's secret sauce in this repo is its `custom_build()` directive: when
a watched file changes, Tilt invokes `goreleaser release --snapshot`
in tilt mode (`GORELEASER_TILT=1`), which builds a single host-arch
image from `build/Dockerfile.busybox` (kept for dev because of the
shell — scratch is the project default), loads it into local Docker,
then Tilt pushes to the k3d registry and lets Helm reconcile. End-to-end on a small change is about a minute.

When something looks weird, the Tilt UI shows the build log per resource
in real time — usually the fastest way to debug.

### k3d — the local Kubernetes cluster

[k3d](https://k3d.io) wraps [k3s](https://k3s.io) (lightweight Kubernetes)
in Docker containers. It's our local cluster for both dev and e2e.

Two clusters live side by side:

| Cluster | Created by | Purpose | Registry port |
| --- | --- | --- | --- |
| `x509ce-dev` | `task dev:cluster:up` | Long-lived dev loop | 5000 |
| `x509ce-e2e-<hex>` | `task test:e2e` | Throwaway, per-run | random (free port allocated by the kernel) |

The e2e cluster and registry names carry a random hex suffix. k3d
assigns the registry's loopback port and `kubectl` allocates the four
local forwarding ports when it binds them. Each suite reads only its
own endpoints.

Both clusters run with Traefik and ServiceLB disabled (we don't need
ingress) and use a local registry (dev: `k3d-x509ce-dev-registry:5000`;
e2e: `k3d-x509ce-e2e-registry-<hex>:5000`) that the cluster nodes
pull from natively via `--registry-use`. This means Tilt can push to a
fast local registry instead of a remote one.

The kubeconfig for the dev cluster is written to `kubeconfig.yaml` at the
repo root (gitignored). Your `~/.kube/config` is **never** modified —
this is intentional, so you don't lose context to whatever else you run
on the side.

### direnv — optional auto-activation

[direnv](https://direnv.net) reads `.envrc` whenever you `cd` into a
directory and runs whatever's in it. The repo's `.envrc` activates the
Nix flake. After `direnv allow` once, every shell you open inside the
repo has the dev shell loaded, no manual `nix develop`.

If you don't want this, ignore `.envrc` — it has zero effect without
direnv.

## Repository layout

```text
.
├── cmd/x509-certificate-exporter/    Binary entrypoint (main.go and CLI flags)
├── pkg/                              Public Go API
│   ├── cert/                         Certificate parsing (PEM, PKCS#12)
│   ├── registry/                     Prometheus collector + label registry
│   ├── fileglob/                     Glob expansion helpers (EXPERIMENTAL)
│   └── source/                       Source implementations (EXPERIMENTAL)
│       ├── file/                     File / directory globbing
│       ├── k8s/                      Kubernetes Secret/ConfigMap LIST+WATCH
│       └── kubeconfig/               kubeconfig embedded-cert extraction
├── internal/                         Wiring & process lifecycle
│   ├── config/                       YAML config loader
│   ├── log/                          Structured logging setup
│   ├── server/                       HTTP server, metrics endpoint
│   └── product/                      Build-time injected version metadata
├── chart/                            Helm chart (THE primary deploy method)
├── dev/
│   ├── scenarios/                    Test fixtures shared by seed + e2e
│   ├── seed/                         Populates the dev cluster with scenarios
│   └── values.yaml                   Helm values for dev + e2e
├── test/
│   ├── e2e/                          End-to-end test (Go, build-tag e2e)
│   └── schema/                       JSON schema regression fixtures
│       ├── valid/                      Configs that must pass `helm lint`
│       └── invalid/                    Configs that must fail; paired
│                                       `*.expect.txt` lists expected substrings
├── dagger.json                       Dagger Module manifest (root level
│                                     so `dagger call` find-up works)
├── dagger/                           Dagger Module source: lint/test/etc.
│   ├── go.mod                        Isolated from the main module
│   ├── main.go                       X509Ce struct + New constructor
│   └── *.go                          One file per concern (lint, test, ...)
├── .goreleaser.yaml                  Release pipeline (binaries + images)
├── build/                            Dockerfiles for GoReleaser image variants
│   ├── Dockerfile.scratch            (default — minimal, no shell)
│   └── Dockerfile.busybox            (alt — shell for kubectl exec debugging)
├── Taskfile.yml                      Developer façade
├── Tiltfile                          Dev loop orchestration
├── flake.nix                         Dev shell definition
└── renovate.json5                    Dependency update config
```

## Daily development workflows

### Live dev loop

The most common workflow: cluster up once, Tilt up, edit code, watch it
redeploy.

```sh
task dev:cluster:up           # idempotent — fast no-op on subsequent runs
task dev:up                   # tilt up
```

Tilt's UI lives at `http://localhost:10350`. Each resource (Dagger build,
Helm install, seed, etc.) has its own log pane. Click on a resource to
see why it's red.

Forwarded ports while `tilt up` is running:

- **`localhost:9793`** — exporter `/metrics` and `/healthz` / `/readyz`
- **`localhost:9090`** — Prometheus UI (the chart's ServiceMonitor
  and PrometheusRule are already loaded)
- **`localhost:10350`** — Tilt dashboard

When you're done:

```sh
task dev:down                 # tilt down, then remove the registry, cluster, network and kubeconfig
```

To keep the cluster running between sessions (faster restart — no
prometheus-operator bootstrap), run `tilt down` directly instead;
`task dev:up` then brings Tilt back without rebuilding the cluster.

#### Build-cycle expectations

Tilt rebuilds whenever any of these change: `cmd/`, `pkg/`, `internal/`,
`go.mod`, `go.sum`, `dagger/`. End-to-end timing on a typical laptop:

- **Tiny code change** (one Go file): about a minute (Dagger cache
  volumes hit; only the final binary build + Docker push is fresh)
- **`go.mod` change** (Renovate-style dep bump): ~2-3 minutes (forces
  `go mod download` and full rebuild)
- **`dagger/` change**: depends on what you touched

If you've been hacking on the same branch for a while and rebuilds are
getting slow, see the troubleshooting section for cache cleanup.

### Running unit tests

```sh
task test:unit                # dagger call test
```

This runs `gotestsum` (a friendlier wrapper over `go test`) with:

- `-race`: data race detector enabled (we run watch loops + HTTP
  handlers concurrently, so this matters)
- `-coverprofile`: coverage written to `/tmp/coverage.out` inside the
  Dagger container, retrievable as an artifact

Output format is `pkgname-and-test-fails` — silent on green packages,
verbose only when something failed. JUnit XML is emitted at
`/tmp/junit.xml` for CI to consume.

To run a single package or test locally without Dagger (faster iteration
on a specific test):

```sh
go test -race ./pkg/cert/pem/...
go test -race -run TestParseChain ./pkg/cert/pem/
```

Tests follow the standard `*_test.go` colocated layout. Prefer
table-driven tests for the parser and registry packages — there are
plenty of examples to copy from.

### Running e2e tests

```sh
task test:e2e
```

1. Task creates a private temporary directory and a dedicated k3d cluster
   and registry. Both names include the same random suffix.
2. Tilt keeps its runtime kubeconfig and GoReleaser build outputs under
   the temporary directory, leaving the checkout's `dist/` available
   to other builds. Tilt's automatic Docker cache pruning is disabled
   during e2e runs to avoid interfering with concurrent builds.
3. Tilt installs the chart with the dev and e2e values, seeds the
   scenarios and brings up the auxiliary releases.
4. The Go tests scrape the four forwarded endpoints and check the
   expected metrics and access rules.
5. Task removes the registry, cluster, network and temporary directory,
   including the kubeconfig and the test client bundle.

For manual runs of `TestSecauth`, set `E2E_SECAUTH_BUNDLE_PATH` to a
file in a private temporary directory before running `go run ./dev/seed`
and use the same path for the test. Remove the directory afterwards.
Without that variable the seeder writes no client bundle to disk.
Reseeding uses `get` in addition to `create` and `update` on the webhook
configurations, APIServices and CRDs to preserve their current versions.

Adding a new test scenario: edit [`dev/scenarios/scenarios.go`](./dev/scenarios/scenarios.go),
add a `Scenario` struct describing the fixture and the expected metric
behavior. Both the seed and the e2e test pick it up automatically.
**Never edit YAML manifests for test data** — extend the scenarios list
instead.

### Linting

```sh
task lint:go                  # golangci-lint full set: staticcheck, errcheck, ineffassign, unused, gocritic
task lint:helm                # helm lint on the chart
task lint:renovate            # validates renovate.json5 schema
task lint:markdown            # markdownlint-cli2 on hand-written Markdown
task lint                     # all of the above
```

`lint:go` runs through Dagger so golangci-lint is compiled from source
against the project's Go toolchain (`GOTOOLCHAIN=auto`) — official
prebuilt images embed go/parser+go/types of whatever Go they were
built with, which drifts from `go.mod`.

`task lint:markdown` reads its rules from `.markdownlint-cli2.jsonc` at
the repo root. `CHANGELOG.md` and `chart/README.md` are ignored there
(both are auto-generated and would just produce noise on every PR).

### Vulnerability scanning

```sh
task security:govulncheck     # Reachability-based CVE scan on Go code (govulncheck)
task security:vuln-deps       # Trivy filesystem scan — Go deps + lockfiles + OS packages
task security:chart-misconfig # Trivy IaC misconfig scan on chart/
task security                 # all of the above
```

`govulncheck` is fast (~30 s) and reaches into the call graph to flag
only CVEs on code paths that actually execute. Run it before opening a
PR if you've touched dependencies.

CodeQL runs in CI on every push (see
[`.github/workflows/security.yaml`](./.github/workflows/security.yaml)).
We don't run it locally — the CLI is heavy (downloads + 3-5 min of DB
build per run) and CI catches everything before merge.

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

## Working on the Helm chart

The chart at [`chart/`](./chart) is the primary way users deploy the
exporter, so changes there have a wide blast radius. Useful tasks:

```sh
task lint:helm                # syntax + best practices via `helm lint`
task doc:helm                 # regenerate chart/README.md AND chart/values.schema.json
task test:helm-examples       # assert every docs/examples/**/*.values.yaml is accepted
task test:helm-fixtures       # schema regression net (positive + negative cases)
```

Two artefacts under `chart/` are **auto-generated** — never edit them
directly:

- **[`chart/README.md`](./chart/README.md)** — rendered by helm-docs
  from [`chart/README.md.gotmpl`](./chart/README.md.gotmpl) +
  the `# --` docstrings on each value in
  [`chart/values.yaml`](./chart/values.yaml).
- **[`chart/values.schema.json`](./chart/values.schema.json)** —
  emitted by [helm-schema](https://github.com/dadav/helm-schema) from
  [`chart/values.yaml`](./chart/values.yaml) + the inline
  `# @schema` annotation blocks living next to the values that need
  constraints. Helm validates user-provided values against this on
  every install / upgrade / lint.

`task doc:helm` regenerates both. The
[`chart-readme.yaml`](./.github/workflows/chart-readme.yaml) workflow
fails CI if either drifts out of sync with the source files; on `main`
it commits the regenerated artefacts back automatically.

### Updating the schema

Schema constraints live inline in `values.yaml` between paired
`# @schema` markers — see
[helm-schema's annotation reference](https://github.com/dadav/helm-schema#available-annotations)
for the full vocabulary. Patterns already in use:

- **Free-form K8s pass-through maps** (`nodeSelector`, `affinity`,
  `resources`, `*SecurityContext`, ...): `additionalProperties: true`,
  often paired with `properties: {}` to neutralize inference of inner
  field types so users can pass any K8s-valid quantity / object.
- **Enums** on chart-defined string values (`pullPolicy`, `severity`,
  `format`, ...): `enum: [...]`.
- **Numeric ranges** (ports, replicas, retention windows, ...):
  `minimum` / `maximum`.
- **Structural nesting** (e.g. `secretTypes` items with the
  `key | keyPatterns` mutex and a nested `pkcs12` sub-object):
  explicit `items.properties` + `oneOf`.

The base philosophy is **strict on the chart's own parameters,
permissive on Kubernetes pass-through fields** — the K8s API has its
own admission validation, no need to duplicate it inside the chart
schema.

Whenever you tighten or loosen the schema, add a fixture under
[`test/schema/`](./test/schema):

- Positive case → `test/schema/valid/<name>.yaml`. The fixture must
  pass `helm lint chart --values <fixture>`.
- Negative case → `test/schema/invalid/<name>.yaml` paired with
  `test/schema/invalid/<name>.expect.txt` listing one substring per
  line that the helm output must contain. Anchor on the JSON path of
  the rejection (e.g. `at '/secretsExporter/replicas'`) — it's the
  most stable part of the error format.

`task test:helm-fixtures` runs both lots; it's part of `task test` and
gated by `chart/**` and `test/schema/**` paths in
[`.github/workflows/test.yaml`](./.github/workflows/test.yaml).

### Testing chart changes interactively

The dev loop already deploys with `dev/values.yaml`. To exercise
additional values, override in `Tiltfile`:

```python
helm_resource(
    name="x509-certificate-exporter",
    chart="./chart",
    flags=["--values=./dev/values.yaml", "--set=server.tls.enabled=true"],
)
```

## Release flow

The [Tag a release workflow](./.github/workflows/tag.yaml) uses
semantic-release to calculate the next version and write the release
notes from Conventional Commits. Maintainers can preview both without
creating a tag. `main` produces release candidates (RCs) and `release`
produces stable versions.

Maintainers choose the [version bump](#breaking-changes) for the first
RC, or for the stable release if there is no RC. The first RC fixes the
target version for the series. For example, `v4.3.0-rc.1` can lead to
`v4.3.0-rc.2` or `v4.3.0`. Promotion requires the exact commit of the
latest successful candidate build. The stable notes cover all changes
since the previous stable tag. The major version must match the Go
module path.

The workflow signs and verifies both the annotated tag and the Git note
commit that records its release channel. It pushes them together, creates
a draft GitHub Release and starts the [Release workflow](./.github/workflows/release.yaml)
on that tag. The release workflow checks the signature and runs the
security, lint and test suites, including E2E. GoReleaser attaches the
archives, checksums and signature to the draft and publishes the signed
container images. The [chart packaging script](./scripts/package-chart.py)
derives Helm `version` and `appVersion` from the tag. Both stay at
`0.0.0` in `chart/Chart.yaml`.

A maintainer reviews the draft and publishes it manually. Images and
charts can already be in use at that point. Corrections to published
artifacts require a new version.

Verification commands for downstream consumers are documented in the
[hardening guide](./docs/hardening.md).

## Common tasks reference

`task --list` is the canonical reference. Quick summary:

| Task | What it does |
| --- | --- |
| `task build:binary:host` | Build host-arch binary via GoReleaser snapshot — symlinked at `dist/x509-certificate-exporter` (real path: `dist/x509ce_<os>_<arch>_<v>/x509-certificate-exporter`) |
| `task build:image:host` | Host-arch image variants via GoReleaser snapshot — fast iteration, no QEMU cross-build |
| `task build:image:all` | Like `task build:image:host` but every cross-arch variant — validates the full release matrix without pushing |
| `task dev:cluster:up` | Bring up dev k3d cluster + registry |
| `task dev:up` | Tilt up — full dev loop |
| `task dev:down` | Tilt down + full cluster teardown |
| `task dev:cluster:down` | Remove the dev registry, cluster, network and kubeconfig |
| `task test` | Run unit, Dagger module, script, fuzz, Helm and end-to-end tests sequentially |
| `task test:unit` | Unit tests with race detector + coverage (Dagger) |
| `task test:dagger` | Test `dagger/rendercheck` without SDK bindings. CI also runs `dagger develop` and tests the full module. |
| `task test:scripts` | Exercise release chart packaging, Dagger installation, Renovate updates, dev teardown and e2e port forwarding offline |
| `task test:fuzz` | Smoke-run every `Fuzz*` target (5s each) |
| `task test:helm-examples` | Assert every `docs/examples/**/*.values.yaml` is accepted by the chart (Dagger) |
| `task test:helm-fixtures` | Schema regression net — every `test/schema/{valid,invalid}/*.yaml` against the chart, with paired `.expect.txt` (Dagger) |
| `task test:helm-render` | Check rendered mounts, template errors, proxy settings and alert rules (Dagger) |
| `task test:e2e` | Full e2e against fresh throwaway cluster |
| `task lint` | All linters (Go + Helm + Renovate + Markdown) |
| `task lint:{go,helm,renovate,markdown}` | Single linter (Dagger) |
| `task security` | All security checks |
| `task security:govulncheck` | govulncheck only (Dagger) |
| `task go:tidy` | `go mod tidy` on main module + `dagger/` (direct, no sandbox) |
| `task go:upgrade` | `go get -u ./...` + tidy on main + `dagger/` (direct) |
| `task nix:update` | `nix flake update` (refresh flake.lock) |
| `task renovate:plan` | Dry-run Renovate locally; no PRs, just logs the bumps it would propose |
| `task renovate:patch` | Apply Renovate's planned bumps to the working tree (best-effort, format-preserving) |
| `task doc` | Regenerate all documentation |
| `task doc:helm` | Regenerate `chart/README.md` AND `chart/values.schema.json` from `chart/values.yaml` (Dagger) |
| `task analysis:graph` | Render & open the full package dependency graph (goda + graphviz) |
| `task analysis:size` | Build the host-arch binary then explore its size with `gsa --tui` |

## Troubleshooting

### Dagger build is suddenly slow on every run

The cache volumes (`go-mod`, `go-build`) might have grown stale. Reset
just those:

```sh
docker volume rm dagger-cache-go-mod dagger-cache-go-build
```

(Volume names follow Dagger's `dagger-cache-<name>` convention.) The
next build re-warms the caches; subsequent ones go back to fast.

For a more aggressive nuke — full Dagger engine reset:

```sh
docker rm -f $(docker ps -a --filter "name=dagger-engine" -q)
```

The engine auto-restarts on the next call.

### k3d cluster won't come up / port conflict

Most likely cause: a previous run died without cleanup, leaving a
container or network behind. Clean slate:

```sh
task dev:cluster:down         # destroy whatever's there
docker ps -a | grep k3d-      # confirm nothing lingers
docker network ls | grep k3d  # confirm no orphan networks
task dev:cluster:up
```

If `task dev:cluster:down` itself fails, fall back to:

```sh
k3d registry delete x509ce-dev-registry
k3d cluster delete x509ce-dev
rm -f kubeconfig.yaml
```

### Tilt UI shows a red resource I can't diagnose

Click the resource in the UI. The full build log is on the right pane.
If that's not enough:

```sh
kubectl --kubeconfig=kubeconfig.yaml -n x509-certificate-exporter logs -l app.kubernetes.io/name=x509-certificate-exporter -f
kubectl --kubeconfig=kubeconfig.yaml -n x509-certificate-exporter describe pod -l app.kubernetes.io/name=x509-certificate-exporter
```

### Renovate landed a Go dep update and now things don't build

If the failure is a compile error in a transitive package: usually a
patch is missing on the receiving end. Check the dep's release notes
for breaking changes. Workaround until upstream fixes it:

```sh
go get <module>@<previous-version>
go mod tidy
```

If the failure is a Go toolchain mismatch (e.g. `golangci-lint refuses
to load` with a Go-version error): the linter may have been compiled
against an older Go than `go.mod` declares. The fix is the
`golangciLint` constant in [`dagger/base.go`](./dagger/base.go) — bump
to a newer release (Renovate tracks this via the regex manager in
`renovate.json5`).

### `task test:e2e` hangs forever waiting on a pod

Check the `tilt ci` output for the last resource to become ready.
Interrupting Task normally triggers cleanup. After a hard stop, identify
the suffix of the abandoned run before removing its resources. Check
the system temporary directory for the matching `x509ce-e2e-<hex>`
directory and remove it too.

```sh
# Each run names its cluster x509ce-e2e-<hex> — find the leftover:
k3d cluster list
k3d registry delete "x509ce-e2e-registry-<hex>"  # replace <hex>
k3d cluster delete "x509ce-e2e-<hex>"
```

### CI is red on `Chart docs` after I edited `chart/values.yaml`

`chart/README.md` and/or `chart/values.schema.json` are out of sync
with `chart/values.yaml`. The
[`chart-readme.yaml`](./.github/workflows/chart-readme.yaml) workflow
regenerates both and refuses any drift on PRs. Fix locally:

```sh
task doc:helm
git add chart/README.md chart/values.schema.json
git commit -m "doc(chart): regenerate README and schema"
```

If only one of the two changed, staging just that file is fine — the
other will simply be a no-op rebuild.

### `cosign verify` fails on a tagged release I just made

Releases publish signatures to the Rekor public log, which can take a
few seconds to propagate after the workflow finishes. Wait a minute
and retry. If it still fails, check the release workflow's
`goreleaser` job logs (the cosign sign step) for the actual command
GoReleaser ran.

### My PR's `sensitive` label means it's blocked, right?

No — the label is a visibility cue, not a blocker. What blocks is
[`.github/CODEOWNERS`](./.github/CODEOWNERS): if the file you touched
matches a path in CODEOWNERS, the listed reviewer must approve before
the PR can merge. The label exists to make those PRs filterable in the
repo UI.

## Conventions

### Commit messages

semantic-release reads [Conventional Commits](https://www.conventionalcommits.org/)
to calculate the next version and group changes in the public release
notes. Use the appropriate type on each commit.

- `feat:` — new user-visible behavior. Triggers a minor bump.
- `fix:` — bug fix. Triggers a patch bump.
- `perf:` — performance improvement. Triggers a patch bump.
- `security:` — fix or hardening that addresses a CVE / vulnerability.
  Triggers a patch bump and appears under **Security Updates**. Use this for
  changes a security scanner or downstream operator would care about.
  Reserve plain `fix:` for functional bugs without security impact.
- `deps:` — dependency bump. Triggers a patch bump.
- `docs:` — documentation only.
- `chore:` — maintenance, infrastructure or internal cleanup. Hidden
  from the changelog and does not trigger a release on its own.
- `ci:` — CI / workflow changes. Hidden.
- `refactor:` — neither feature nor fix, internal restructure. Hidden.
- `test:` / `build:` — likewise hidden.

Optional scope after the type: `feat(chart): ...`,
`security(deps): bump golang.org/x/crypto`, `fix(k8s-source): ...`.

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

A PR is mergeable into `main` when:

1. CI is green (lint + tests + security workflows)
2. Code-owner approval, if any sensitive path was touched
3. Branch is up to date with `main` (the protection rule enforces this)

Larger changes welcome a design discussion in the issue tracker before
PR — gives you a chance to validate the direction before sinking time
into implementation.

### Code style

- **Public API in `pkg/`, internals in `internal/`.** Don't promote
  without a real consumer. Packages flagged EXPERIMENTAL in their
  godoc were promoted ahead of a settled API contract — pin a
  specific version if you depend on them.
- **Tests colocated with code** as `*_test.go`.
- **Table-driven tests** for parsers, registries, anything with many
  similar cases.
- **No comments stating the obvious** — comments explain *why*, not
  *what*.
- **No premature abstraction** — three similar lines beats a clever
  helper that only one of them actually needs.
- **golangci-lint** must pass clean. If a check is wrong for a specific
  spot, prefer a `//nolint:checker-name // reason` comment over disabling
  it globally.

## What's next

- **For the operator perspective**: the [chart README](./chart) is the
  authoritative reference for deployment.
- **For the supply-chain story**: the [release workflow](./.github/workflows/release.yaml)
  documents how images are signed (cosign keyless), how SBOMs are attached,
  and how SLSA Level 3 provenance is generated. Verification commands are
  in [docs/hardening.md](./docs/hardening.md).
- **For AI-assisted development**: the repository has a [`CLAUDE.md`](./CLAUDE.md)
  giving Claude / Cursor / Aider / similar tools the architectural context
  in a denser, agent-tuned format. Keep it up to date alongside this file
  when you change the dev workflow.

## License

By contributing, you agree that your contributions will be licensed
under the [MIT License](./LICENSE) — the same license as the project.
