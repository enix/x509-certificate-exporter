# Architecture and maintainability

Keep the existing separation of concerns. Sources discover inputs, parsers return a neutral `cert.Bundle`, and the registry turns bundles into Prometheus series.
The main design risk in `v4.3.0-rc.1` is the number of places that must agree when a source starts, refreshes or publishes an observation.
These six recommendations describe design risks. Focused race tests passed for startup, registry ownership, watch retries, rotation and malformed input.

## Improvements since the previous audit

- Registry keys include the owning source. Inserts and deletes update bundle counts under the mutation lock, eliminating the earlier full scan per write. Certificates, CRLs and failed items share collision resolution. See [pkg/registry/registry.go:73](../../../pkg/registry/registry.go#L73), [pkg/registry/registry.go:283](../../../pkg/registry/registry.go#L283) and [pkg/registry/collector.go:247](../../../pkg/registry/collector.go#L247).
- The file cache compares entry and target metadata, tracks failed reads for cleanup and retries them. Kubeconfig discovery keeps structured identities. See [pkg/source/file/file.go:259](../../../pkg/source/file/file.go#L259), [pkg/source/file/file.go:316](../../../pkg/source/file/file.go#L316) and [pkg/source/kubeconfig/kubeconfig.go:51](../../../pkg/source/kubeconfig/kubeconfig.go#L51).
- Kubernetes now waits for its LIST and WATCH workers, tracks live watch health separately from initial readiness and signals each resource loop on namespace admission. See [pkg/source/k8s/k8s.go:348](../../../pkg/source/k8s/k8s.go#L348), [pkg/source/k8s/k8s.go:488](../../../pkg/source/k8s/k8s.go#L488) and [pkg/source/k8s/k8s.go:1416](../../../pkg/source/k8s/k8s.go#L1416).

## A01 — P2 — Construct all sources before starting any

[cmd/x509-certificate-exporter/main.go:218](../../../cmd/x509-certificate-exporter/main.go#L218) starts each source as soon as its builder returns. A later source can still fail while compiling a pattern or reading a passphrase file. Earlier workers can already be collecting. Returning cancels the context, but there is no corresponding wait for the source goroutines alongside the main HTTP server shutdown at [cmd/x509-certificate-exporter/main.go:304](../../../cmd/x509-certificate-exporter/main.go#L304).

Move construction and execution into separate steps in `internal/`. Derive active formats, exposed labels and initial counters from the same validated rules used to construct the sources. Today these decisions span [cmd/x509-certificate-exporter/main.go:344](../../../cmd/x509-certificate-exporter/main.go#L344), [cmd/x509-certificate-exporter/main.go:398](../../../cmd/x509-certificate-exporter/main.go#L398) and [cmd/x509-certificate-exporter/main.go:553](../../../cmd/x509-certificate-exporter/main.go#L553). Keep signal handling and the process-wide client-go metrics registration in the executable. The latter uses `sync.Once` in [pkg/source/k8s/metrics.go:25](../../../pkg/source/k8s/metrics.go#L25).

Extend [cmd/x509-certificate-exporter/startup_test.go:16](../../../cmd/x509-certificate-exporter/startup_test.go#L16) with a valid first source and an invalid second one. Assert zero calls to `Run`. On listener failure, cancel and join started workers within the shutdown deadline. Preserve the existing separation between source construction and API access.

## A02 — P2 — Share retry policy across direct Kubernetes watches

[runSecretsDirect](../../../pkg/source/k8s/k8s.go#L518) and [runConfigMapsDirect](../../../pkg/source/k8s/k8s.go#L776) independently implement first-sync notification, LIST retries, WATCH backoff and cancellation. The two WATCH loops also return pairs of booleans whose meaning depends on their order. A retry change must preserve the same metric and timing behavior twice.

Extract one private loop that accepts the existing list and watch functions and handles explicit outcomes such as stop, relist immediately and relist after backoff. Preserve independent LIST and WATCH delays. Keep page processing local to each resource and leave the [passphrase reference queue](../../../pkg/source/k8s/passphrase.go#L111) in the Secret worker. Moving that queue into a generic watch abstraction would obscure when newer events supersede pending work.

Extend the existing [two-resource timing test](../../../pkg/source/k8s/watch_metrics_test.go#L23) with a failed second LIST page followed by success. Check that unseen objects survive the partial LIST, first sync fires once, and cancellation interrupts backoff.

## A03 — P2 — Specify what one scrape can observe during rotation

[Kubernetes reconciliation](../../../pkg/source/k8s/k8s.go#L1237) rechecks namespace selection under the source lock, publishes new keys, then [deletes removed keys](../../../pkg/source/k8s/k8s.go#L1297). Each registry operation takes its own lock. A [scrape snapshot](../../../pkg/registry/registry.go#L551) between calls can therefore contain both the new key and its retired sibling. This is a possible intermediate view inferred from locking. The [existing reconciliation test](../../../pkg/source/k8s/reconcile_test.go#L244) checks the final state.

Document per-key consistency and the requirement to leave published maps, slices and parsed objects immutable. Snapshot copies are shallow. Test a rotation by pausing publication between writes and gathering from a real registry. If consumers require whole-object consistency, apply a prepared set of updates and deletions under one registry lock, keeping parsing outside it. Use an optional batch operation to preserve compatibility with [pkg/cert/cert.go:157](../../../pkg/cert/cert.go#L157) and measure the effect on concurrent scrapes. Preserve retained keystores and avoid recounting errors on metadata-only updates.

## A04 — P2 — Define how many errors a failed format fallback reports

[PreferredFailure](../../../pkg/source/internal/parse/parse.go#L28) selects a complete failed bundle. The [file source](../../../pkg/source/file/file.go#L297) preserves its item errors. After a second unsuccessful matching rule, [keyResult.accept](../../../pkg/source/k8s/k8s.go#L970) truncates the selected errors to one. The file test expects two errors for two malformed PEM blocks. The Kubernetes test expects one error for two malformed blocks under overlapping rules. See [pkg/source/file/file_test.go:1106](../../../pkg/source/file/file_test.go#L1106) and [pkg/source/k8s/reconcile_test.go:110](../../../pkg/source/k8s/reconcile_test.go#L110). The registry [counts each retained error](../../../pkg/registry/registry.go#L322).

Separate parser selection from the decision to report per block or per key. Preserve the current counts during refactoring. Run the same input through both sources with one rule, overlapping failures and partial success. Assert error indices, source counters and per-item gauges. Any change in counting should include an explicit update to the [metric contract](../../../docs/metrics.md#L839) and a review of alert thresholds.

## A05 — P2 — Check rendered configuration with the exporter

The chart now shares [mount derivation](../../../chart/templates/_helpers.tpl#L428) and [probe settings](../../../chart/templates/_probes.tpl#L6). Both workloads still render common server and metric settings separately in [chart/templates/configmap.yaml:4](../../../chart/templates/configmap.yaml#L4) and [chart/templates/configmap.yaml:147](../../../chart/templates/configmap.yaml#L147). The render checks decode [selected fields](../../../dagger/rendercheck/config.go#L139), while the exporter [rejects unknown fields and applies defaults](../../../internal/config/config.go#L317). A renamed key outside the tested subset can evade those checks.

Pass rendered fixture configurations, including decoded Secret data, to a small root-module test that runs the real loader. After A01, also compile patterns without starting sources. Keep the existing manifest checks for wiring, mounts and [rollout isolation](../../../dagger/render_alignment.go#L200). Test both workload kinds and an unknown field. This adds a Go step to chart verification while avoiding a second configuration schema in the Dagger module.

## A06 — P3 — Make verification inputs and outputs visible

The RC contains 116 `test/render/*.yaml` cases. All have exactly one expectation file, with 53 positive and 63 negative cases. [Discovery](../../../dagger/render_alignment.go#L77) starts from expectation files, and [additional checks](../../../dagger/render_alignment.go#L134) depend on fixture names. A future missing expectation can skip a case. Renaming a pair can silently detach a structured assertion.

Check the pairing in both directions and fail on unreferenced validator names. Test the inventory logic with missing, duplicated and renamed pairs under the [separate Dagger module job](../../../.github/workflows/test.yaml#L168). Keep the Prometheus `.test.yml` inputs separate.

The unit test function in [dagger/test.go:17](../../../dagger/test.go#L17) creates JUnit and coverage files inside the container and returns stdout. The unit job in [.github/workflows/test.yaml:150](../../../.github/workflows/test.yaml#L150) has no export step for them. Export both from the same test execution, preserve failure status and verify that a failing test still leaves readable JUnit output. Keep local console output available without requiring an artifact download.

## Suggested order

1. Capture the current rotation and error-count behavior in A03 and A04 before changing publication.
2. Implement A01 and A02 independently. Keep each change covered by cancellation and first-sync tests.
3. Add A06 fixture checks alongside A05, then reuse the A01 construction step. Keep report export in a separate CI change.
