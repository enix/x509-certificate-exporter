# Test coverage and verification

Statement coverage increased from [63.9% in October](../2026-10-23/03-test-coverage.md#measured-statement-coverage) to **81.8%** across the main module. Excluding `dev/`, it rose from **68.6% to 87.2%**. The highest-value gaps are now in effective configuration, repeated collection and assertions that can pass with the wrong metrics.

## Executed checks

All results below refer to `v4.3.0-rc.1`. Tests and generators used a separate worktree, temporary output directories and, for release tooling, a copy of the indexed files. The temporary audit cases are excluded from both Go coverage profiles.

| Check | Result and boundary |
| --- | --- |
| Local Go 1.27.5, Linux amd64 | Both uncached test commands below passed. The first ran with the race detector. `go vet ./...` and `golangci-lint run --timeout=5m ./...` passed. |
| `task test:unit` | Dagger reported 788 tests. Some package results were cached. Percentages below come from the separate uncached runs. |
| `task test:dagger` | Passed with `-mod=readonly -vet=all`. Only `rendercheck` has test files. The module and generated packages also compiled. |
| `task test:scripts` | All 49 Python tests passed, including packaging, image SBOM planning and developer tools. |
| `task test:fuzz` | [Five targets](../../../Taskfile.yml#L241) passed their five-second smoke budgets. PEM, PKCS#12, DER, JKS and fileglob ran with four workers each. These short runs establish no long-duration limit. |
| `task lint` | Pinned Go, Helm, Renovate and Markdown checks passed on the tag. Local golangci-lint was 2.15.0, Dagger pins [2.16.0](../../../dagger/base.go#L20). |
| `task test:helm-examples`, `task test:helm-fixtures`, `task test:helm-render` | Passed. 11 examples, 29 valid and 52 invalid schema fixtures, 53 positive and 63 negative render fixtures. The 13-path alignment and rollout checks passed. Both promtool suites passed. |
| Extra chart checks | Helm 4.3.3 and promtool 3.17.0. In 93 positive files, strict client decoding accepted 746 registered resources and skipped 196 unregistered objects. The actual CLI loader accepted 140 embedded configurations from those files. Independent edge cases, simulated migration plans and dashboard results appear in [the chart review](02-chart-and-delivery.md) and its [October recheck](02-chart-and-delivery.md#recheck-of-the-october-helm-findings). |
| Generated chart documentation | Exported `helm-docs` and `chart-schema` with the repository's Dagger module into temporary files. Both matched byte for byte. |
| `task test:e2e` | Passed in a temporary k3d cluster using the project's Tilt snapshot. Five top-level tests, 68 passing subtests, **one skipped**. Covered 40 Secret, one ConfigMap, seven host path, one kubeconfig and five CA bundle subtests, source metrics, proxy rotation, authorization, [loopback](../../../test/e2e/rbacproxy_test.go#L248) and client authentication. The temporary cluster and registry were removed. |
| `task security` | The configured Gitleaks, govulncheck, Trivy filesystem and chart configuration checks passed. The filesystem scan uses [severity and ignore settings](../../../dagger/security.go#L89). Gitleaks scans a directory snapshot. See D03 for the omitted module. Database freshness and historical commits were outside this check. |
| Release tooling | Installed the locked packages with scripts disabled. [The Node suite](../../../.github/workflows/release-tools.yaml#L39) passed all 31 tests with [Node 26.15.1](../../../.github/release/.node-version#L1). An earlier sandboxed attempt on 26.13.0 stalled or failed in child tests. The pinned run passed outside that sandbox. The separate `sign-release.test.sh` passed using its disposable signing fixture and local file remote. |

## Measured statement coverage

```sh
go test -count=1 -race -coverprofile=/tmp/rc1-package.out ./...
go tool cover -func=/tmp/rc1-package.out
go test -count=1 -coverpkg=./cmd/...,./internal/...,./pkg/... \
  -coverprofile=/tmp/rc1-cross.out ./cmd/... ./internal/... ./pkg/...
```

The first profile instruments each package for its own tests. The second credits calls made by other tested packages and excludes development tools. Count each source block once, weight it by its statement count and mark it covered if any test binary in that profile reached it. The comparison with October uses the first scope. Source size, test inventory and Go versions have changed since that baseline.

| Package | Covered / instrumented by own tests | Own tests | Across packages |
| --- | ---: | ---: | ---: |
| `cmd/x509-certificate-exporter` | 213 / 358 | 59.5% | 59.5% |
| `internal/config` | 211 / 224 | 94.2% | 96.0% |
| `internal/log` | 23 / 23 | 100.0% | 100.0% |
| `internal/product` | 0 / 22 | 0.0% | 45.5% |
| `internal/server` | 87 / 93 | 93.5% | 93.5% |
| `internal/uniquename` | 10 / 10 | 100.0% | 100.0% |
| `pkg/cert` | 7 / 7 | 100.0% | 100.0% |
| `pkg/cert/der` | 21 / 22 | 95.5% | 95.5% |
| `pkg/cert/jks` | 142 / 151 | 94.0% | 94.0% |
| `pkg/cert/pem` | 79 / 80 | 98.8% | 98.8% |
| `pkg/cert/pkcs12` | 44 / 47 | 93.6% | 95.7% |
| `pkg/fileglob` | 461 / 479 | 96.2% | 96.2% |
| `pkg/registry` | 523 / 547 | 95.6% | 99.5% |
| `pkg/source/cabundle` | 177 / 205 | 86.3% | 86.3% |
| `pkg/source/file` | 114 / 126 | 90.5% | 90.5% |
| `pkg/source/internal/kubeinformer` | 59 / 76 | 77.6% | 100.0% |
| `pkg/source/internal/parse` | 0 / 18 | 0.0% | 94.4% |
| `pkg/source/internal/parsetest` | 0 / 21 | 0.0% | 81.0% |
| `pkg/source/k8s` | 666 / 753 | 88.4% | 88.4% |
| `pkg/source/kubeconfig` | 140 / 153 | 91.5% | 94.8% |
| `dev/scenarios` | 227 / 276 | 82.2% | — |
| `dev/scenarios/secauth` | 0 / 45 | 0.0% | — |
| `dev/seed` | 54 / 203 | 26.6% | — |
| `dev/seed-hostpath` | 0 / 45 | 0.0% | — |
| **Excluding `dev/`** | 2,977 / 3,415 | 87.2% | 89.9% |
| **Entire main module** | 3,258 / 3,984 | 81.8% | — |

The second profile covered **3,069 of 3,415** statements. The shared parser has 17 of 18 statements exercised indirectly. The test helper `parsetest` is included to maintain the directory-based scope. The CLI and Kubernetes source account for **232 of the 346** remaining unexecuted statements. Neither profile measures E2E, the nested Dagger module, templates or scripts.

## T01 — P2 — Make E2E assertions reject incorrect observations

Three temporary subtests passed logically wrong inputs to the real E2E helpers. All three returned successfully. The cases below should fail after the helpers are tightened.

| Synthetic input | Why the assertion passed | Regression to keep |
| --- | --- | --- |
| One `bad_passphrase` counter at 1 from an unrelated `file` source, with no Secret error | [The helper](../../../test/e2e/e2e_test.go#L416) matches only the reason. That one counter satisfied both [PKCS#12](../../../dev/scenarios/scenarios.go#L386) and [JKS](../../../dev/scenarios/scenarios.go#L435) cases. | Match source kind and name. To distinguish errors within one source, check format counters or isolate each change and measure its delta. A single shared counter cannot prove which object failed. |
| An ostensibly excluded ConfigMap with its matching `configmap_namespace` and `configmap_name` present | [The negative check](../../../test/e2e/e2e_test.go#L321) always compares Secret labels. The shipped ConfigMap scenario is positive. | Use [the existing kind-aware labels](../../../test/e2e/e2e_test.go#L424) and add a real excluded ConfigMap alongside the positive one. Also exercise the bad-PEM branch for both kinds. |
| A matching `x509_crl_next_update` sample, with the entire number and stale families absent | [The helper](../../../test/e2e/e2e_test.go#L523) conditionally checks each family only if present. | Require [the number gauge](../../../docs/metrics.md#L31). Require stale for dated lists when [expiry gauges are enabled](../../../chart/values.yaml#L129). Check the timestamp against a bounded interval or the seeded object's actual value. |

Keep synthetic metric-family tests independent of k3d. A helper returning a descriptive error permits positive and negative unit assertions. The [aggregated scrape](../../../test/e2e/e2e_test.go#L64) can then use the same comparison functions.

## T02 — P2 — Restore the memory budget check

The successful run logged `process_resident_memory_bytes not exposed`. [The test](../../../test/e2e/e2e_test.go#L300) skips its 80 MiB assertion when the family is missing. [The executable](../../../cmd/x509-certificate-exporter/main.go#L194) creates a fresh registry and registers its own collector. No process collector supplies that series. The run established no RSS bound.

Choose an explicit measurement per workload. Collect RSS from the test environment or register a process collector if those metrics belong in the public interface. Assert that both expected workloads supplied measurements before checking the limit. Preserve a clear distinction between RSS and container memory usage. Recalibrate the budget using the actual seed set and include a larger paginated workload.

## T03 — P2 — Exercise the second scan and watch transitions

- [The file discovery and deletion test](../../../pkg/source/file/file_test.go#L114) sleeps for 50 ms, cancels and checks initial upserts. It removes no file. The default interval is [30 seconds](../../../pkg/source/file/file.go#L46). `Run` has 46.7% direct coverage. Neither profile reaches the [scheduled second walk](../../../pkg/source/file/file.go#L175) or [jitter calculation](../../../pkg/source/file/file.go#L163). Wait on `FirstSyncDone`, remove one of two files, advance a controlled timer and assert one deletion, one retained item and a joined worker after cancellation.
- [Kubeconfig polling](../../../pkg/source/kubeconfig/kubeconfig.go#L105) has 0% direct function coverage despite the package's 91.5%. Repeat the R04–R05 cases with a second valid path and prove recovery without restart. Include real disappearance and transient read failure as separate cases.
- [ConfigMap label copying](../../../pkg/source/k8s/k8s.go#L1211) was untouched by either profile. [The update test](../../../pkg/source/k8s/reconcile_test.go#L244) checks removal and [E2E](../../../test/e2e/e2e_test.go#L356) checks initial labels. Change and then remove an exposed `team` label without changing bytes. Gather after an event and a relist. Require one bundle, the current `configmap_label_team` value and no old series.

## T04 — P2 — Exercise actual startup and monitoring contracts

| Area | Missing check |
| --- | --- |
| CLI and listeners | [`run`](../../../cmd/x509-certificate-exporter/main.go#L113), [the CA bundle builder](../../../cmd/x509-certificate-exporter/main.go#L716) and [`BuildProbe`](../../../internal/server/server.go#L179) had 0% direct coverage. Test a valid first source followed by an invalid one, conflicting listeners, server exit and shutdown. Assert probe routes and absence of metrics on the probe listener. E2E exercises only selected combinations. |
| Kubernetes diagnostics | [Process-wide registration](../../../pkg/source/k8s/metrics.go#L25), [response accounting](../../../pkg/source/k8s/metrics.go#L75) and [memory reporting](../../../pkg/source/k8s/k8s.go#L450) had no direct hits. Use an isolated process for `sync.Once`, exercise success and error responses on a fake transport and compare metric deltas with the documented reasons. |
| Parser contract | Pair high parser percentages with length and identity checks. Include R06, R08, separate PEM blocks and a valid first block followed by a malformed one. Require no lost or duplicated objects when another format also matches. |
| Helm and monitoring | Pass rendered arguments along with embedded YAML through the actual builder, including legacy flags. Feed invalid cases to a typed Kubernetes decoder. Add historical upgrade plans, baseline-free alerts, recovery and dashboard count checks to CI. Preserve test data for the exact cases in [H01–H10](02-chart-and-delivery.md). |

## T05 — P3 — Retain reproducible results across module and delivery boundaries

[The unit job](../../../.github/workflows/test.yaml#L150) prints output while [Dagger](../../../dagger/test.go#L23) writes JUnit and coverage files inside a container. Export both for the tested commit, including useful failed-test output. Track changes in covered statements per package. Report skips by name. Avoid a single percentage target that rewards exercising fixture utilities over source correctness.

Run the offline release cases in [D01 and D04–D06](02-chart-and-delivery.md#delivery-and-release-workflows) alongside the existing PR-only release-tooling suite. Keep generated-output comparisons read-only. Add coverage for the Dagger module as its handwritten logic grows. [A06](04-architecture.md) covers fixture discovery.

## Limits

The extra checks used local renderers, disposable fixtures, test overlays and mock workflow responses. They do not measure long-running resource use, HA failover, the full release OS matrix, a live upgrade from every historical version, external registry behavior, downstream repository changes or a production Operator and Grafana installation. The local cluster used a snapshot build of the tagged sources. No published artifact was authenticated or released as part of this audit.
