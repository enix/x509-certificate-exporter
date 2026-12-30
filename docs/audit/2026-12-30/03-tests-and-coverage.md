# Tests and coverage

What was run and with which result, the measured coverage, the scenarios that no test covers, and a regression plan in order of priority. Missing tests for a defect of another report are described there, under "Regression test".

## Checks performed

| Check | Result |
| --- | --- |
| `go build ./...`, `go vet ./...`, `go vet -tags e2e ./test/...` | Pass |
| `go test -race -count=1 ./...` | Pass: 788 tests and subtests, none skipped, no data race reported |
| Shuffled order: three runs of the packages outside `pkg/source`, two runs of `pkg/source/...` with the race detector | Pass. Three Kubernetes tests fail on a loaded machine, see [TST-01](#tst-01-kubernetes-source-tests-fail-at-random-because-a-test-does-not-wait-for-the-previous-source-to-stop) |
| Tests of the Dagger module, `go mod verify` and `go mod tidy -diff` in both modules | Pass, no difference |
| `task lint:go`, `lint:helm`, `lint:renovate`, `lint:markdown` | Pass |
| `task test:helm-examples`, `test:helm-fixtures`, `test:helm-render` | Pass |
| `task test:fuzz` | Pass: five targets, five seconds each |
| `task test:e2e` on its own k3d cluster | Pass: 73 tests and subtests, one skipped, see [TST-03](#tst-03-both-guards-against-caching-every-secret-pass-when-the-source-caches-them) |
| `task security:gitleaks`, `security:govulncheck`, `security:vuln-deps`, `security:chart-misconfig` | No finding |
| `task test:scripts` | 40 of 49 tests pass. The other nine fail only because the audit shell replaces `rm`. Their file passes in a clean container, with one test skipped |
| Tests of the release tooling | Pass: 31 Node tests and the signing script test |
| Compilation of all 21 declared targets | Pass |
| Vulnerability scan of both published candidate images for linux/amd64 | No known vulnerability on the audit date |
| Published chart 4.3.0-rc.1 compared with the tag, without the two templates that were not read | Identical, apart from version fields, one annotation and an added license file |

## Measured coverage

The suite was measured unchanged, before any test was added. Statement coverage is 81.8 % when each package counts only its own tests, which is the figure of `task test:unit`. It is 84.2 % when a statement counts if any unit test reaches it. Both figures include the development tools in `dev/`. Without them and without the test helper package `pkg/source/internal/parsetest`, the second figure is 89.9 % (3,052 of 3,394 statements). The end-to-end suite is not included in these figures.

| Package | Statements | Own tests | All unit tests |
| --- | --- | --- | --- |
| `cmd/x509-certificate-exporter` | 358 | 59.5 % | 59.5 % |
| `internal/config` | 224 | 94.2 % | 96.0 % |
| `internal/log` | 23 | 100.0 % | 100.0 % |
| `internal/product` | 22 | 0.0 % | 45.5 % |
| `internal/server` | 93 | 93.5 % | 93.5 % |
| `internal/uniquename` | 10 | 100.0 % | 100.0 % |
| `pkg/cert` | 7 | 100.0 % | 100.0 % |
| `pkg/cert/der` | 22 | 95.5 % | 95.5 % |
| `pkg/cert/jks` | 151 | 94.0 % | 94.0 % |
| `pkg/cert/pem` | 80 | 98.8 % | 98.8 % |
| `pkg/cert/pkcs12` | 47 | 93.6 % | 95.7 % |
| `pkg/fileglob` | 479 | 96.2 % | 96.2 % |
| `pkg/registry` | 547 | 95.6 % | 99.5 % |
| `pkg/source/cabundle` | 205 | 86.3 % | 86.3 % |
| `pkg/source/file` | 126 | 90.5 % | 90.5 % |
| `pkg/source/internal/kubeinformer` | 76 | 77.6 % | 100.0 % |
| `pkg/source/internal/parse` | 18 | 0.0 % | 94.4 % |
| `pkg/source/k8s` | 753 | 88.4 % | 88.4 % |
| `pkg/source/kubeconfig` | 153 | 91.5 % | 94.8 % |

Coverage says little about the quality of the assertions. A mutation run over 15 package groups created 4,104 small changes to the code: the tests detected 2,898, missed 721 and never executed 485. Many of the 721 are equivalent to the original code or concern log fields. The survivors that show a real gap are the source of several findings below.

The suite is strong in these areas: the informer tests with simulated time (streaming lists, expired versions, bookmarks, periodic re-list), the exact comparison of the rendered RBAC rules, the invalid schema fixtures, and the release tooling tests with a real Git repository and GPG key.

## Summary

| ID | Priority | Status | Finding |
| --- | --- | --- | --- |
| [TST-01](#tst-01-kubernetes-source-tests-fail-at-random-because-a-test-does-not-wait-for-the-previous-source-to-stop) | P2 | Reproduced | Kubernetes source tests fail at random because a test does not wait for the previous source to stop |
| [TST-02](#tst-02-no-test-serves-a-second-list-page-so-an-exporter-that-reads-only-the-first-page-passes-the-suite) | P2 | Reproduced | No test serves a second LIST page, so an exporter that reads only the first page passes the suite |
| [TST-03](#tst-03-both-guards-against-caching-every-secret-pass-when-the-source-caches-them) | P2 | Reproduced | Both guards against caching every Secret pass when the source caches them |
| [TST-04](#tst-04-unit-tests-do-not-check-that-most-options-of-the-configuration-file-reach-the-sources) | P2 | Reproduced | Unit tests do not check that most options of the configuration file reach the sources |
| [TST-05](#tst-05-the-end-to-end-suite-never-renews-or-deletes-a-certificate-and-never-upgrades-the-chart) | P2 | Code inspection | The end-to-end suite never renews or deletes a certificate and never upgrades the chart |
| [TST-06](#tst-06-promtool-never-evaluates-the-default-thresholds-of-the-renewal-expiration-and-error-alerts) | P2 | Reproduced | promtool never evaluates the default thresholds of the renewal, expiration and error alerts |
| [TST-07](#tst-07-added-and-modified-events-list-retries-filters-and-exposed-labels-of-configmaps-have-no-unit-test) | P3 | Reproduced | ADDED and MODIFIED events, LIST retries, filters and exposed labels of ConfigMaps have no unit test |
| [TST-08](#tst-08-unit-tests-do-not-cover-the-periodic-refresh-of-file-sources) | P3 | Reproduced | Unit tests do not cover the periodic refresh of file sources |
| [TST-09](#tst-09-unit-tests-do-not-assert-not_before-expired-and-most-location-labels-of-the-certificate-metrics) | P3 | Reproduced | Unit tests do not assert `not_before`, `expired` and most location labels of the certificate metrics |
| [TST-10](#tst-10-no-check-starts-the-default-scratch-image-before-it-is-published) | P3 | Code inspection | No check starts the default `scratch` image before it is published |
| [TST-11](#tst-11-the-cabundle-name-filter-test-passes-when-either-filter-is-ignored) | P3 | Reproduced | The caBundle name filter test passes when either filter is ignored |
| [TST-12](#tst-12-documented-configuration-defaults-can-change-without-a-failing-test) | P3 | Reproduced | Documented configuration defaults can change without a failing test |
| [TST-13](#tst-13-the-tests-of-the-probe-and-pprof-listeners-pass-when-nothing-listens) | P3 | Reproduced | The tests of the probe and pprof listeners pass when nothing listens |
| [TST-14](#tst-14-api-error-counters-for-401-403-429-and-5xx-and-namespace-rules-with-a-value-have-no-test) | P3 | Reproduced | API error counters for 401, 403, 429 and 5xx, and namespace rules with a value, have no test |
| [TST-15](#tst-15-chart-examples-and-valid-fixtures-pass-their-tests-although-a-template-guard-rejects-them) | P3 | Reproduced | Chart examples and valid fixtures pass their tests although a template guard rejects them |
| [TST-16](#tst-16-chart-checks-do-not-detect-writable-host-mounts-a-missing-security-context-or-a-wrong-role-binding) | P3 | Reproduced | Chart checks do not detect writable host mounts, a missing security context or a wrong role binding |
| [TST-17](#tst-17-no-pkcs12-test-reads-a-key-archive-that-another-tool-wrote) | P3 | Code inspection | No PKCS#12 test reads a key archive that another tool wrote |
| [TST-18](#tst-18-the-pkcs12-fuzz-target-never-reaches-the-decoder-and-no-fuzz-target-checks-a-property) | P3 | Reproduced | The PKCS#12 fuzz target never reaches the decoder, and no fuzz target checks a property |
| [TST-19](#tst-19-four-unit-tests-pass-although-the-tested-behavior-is-broken-or-never-runs) | P3 | Reproduced | Four unit tests pass although the tested behavior is broken or never runs |
| [TST-20](#tst-20-some-e2e-helpers-accept-a-wrong-result-or-a-missing-metric-family) | P3 | Reproduced | Some E2E helpers accept a wrong result or a missing metric family |
| [TST-21](#tst-21-a-failing-schema-fixture-is-reported-only-as-a-count-without-its-name-or-the-missing-text) | P3 | Reproduced | A failing schema fixture is reported only as a count, without its name or the missing text |

## Test gaps

### TST-01: Kubernetes source tests fail at random because a test does not wait for the previous source to stop

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/source/k8s/k8s.go:343` (The name stays reserved in the process until `Run` returns)
- `pkg/source/k8s/k8s_test.go:240` (The error of `Run` is dropped and the test does not wait for the return)
- `pkg/source/k8s/k8s_test.go:310`
- `pkg/source/k8s/k8s_test.go:421`
- `dagger/test.go:27` (The CI job runs the race build)

**Trigger:** The tests of `pkg/source/k8s` run on a machine with few or busy CPUs. The previous test cancels its context but does not wait until `Run` returns.

**Expected:** Every run of an unchanged tree gives the same result, and a failure of `Run` is reported with its own error.

**Observed:** Several tests use the source name `k`. client-go keeps informer names in a registry for the whole process, so `Run` returns `informer name "k" is already registered` at once if the source of the previous test is still stopping. The test drops this error and fails two seconds later with `timeout waiting for: initial upsert with v1`. The affected tests are `TestSecretRotationReplacesUpsert`, `TestConfigMapsWatchHandlesDelete` and `TestSecretAndConfigMapSameNameDisambiguated`.

**Impact:** A release or a pull request can be blocked by a failure that has no cause in the change. The dropped error also hides a real failure of `Run` in these tests. Production is not affected, because source names are unique and `Run` releases the name when its workers stop.

**Evidence:** With `GOMAXPROCS=1`, 10 of 10 runs of the package fail. The race build, which the CI job uses, fails in 10 of 15 runs with one CPU, in 11 of 40 runs when four processes share two CPUs, in 4 of 60 runs when they share four CPUs, and in none of 30 runs on an idle machine with two or four CPUs. After seven call sites use a helper that waits for `Run`, 185 runs under the same conditions have no failure. Version 4.2.7 fails in the same way.

**Reproduction:**

Two tests fail in each of the three passes. The command takes about 15 seconds.

```bash
GOMAXPROCS=1 go test -count=3 ./pkg/source/k8s
```

**Fix:** Add a helper that starts `Run`, registers a `t.Cleanup` which cancels the context and waits for the return, and reports every error except `context.Canceled`. Use it at all call sites of this file. A separate source name for each test also removes the conflict, but it still hides the errors.

**Regression test:** `GOMAXPROCS=1 go test -count=3 ./pkg/source/k8s` fails today and passes in 1.5 seconds with the helper.

**Priority:** The unit test job of a pull request or of a release can fail without a defect, and the message points to the wrong cause. Production is not affected, and a second run usually passes.

### TST-02: No test serves a second LIST page, so an exporter that reads only the first page passes the suite

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/source/k8s/k8s.go:82`
- `pkg/source/k8s/k8s.go:596`
- `pkg/source/k8s/k8s.go:613`
- `pkg/source/k8s/k8s.go:858` (The same loop for ConfigMaps)
- `pkg/source/k8s/k8s_test.go:447` (The name mentions pages, but the fake clientset returns one page)

**Trigger:** A change breaks the loop on `Continue`, the page size, or the handling of an error on a later page.

**Expected:** A test serves at least two pages, checks the token of each request, and checks that an error on a later page deletes nothing.

**Observed:** The fake clientset ignores `Limit` and `Continue`, and no test installs a reactor that serves pages. Five separate changes keep the whole Go suite green: only the first page of Secrets is read, only the first page of ConfigMaps is read, the token is not sent, the page size is not sent, and a failed later page counts as the end of the LIST.

**Impact:** A regression would drop every certificate after the first page, and `deleteAbsentRefs` would remove the series that existed before. The E2E suite creates 40 Secrets and one ConfigMap, fewer than the default page size, and asserts nothing about a second page.

**Evidence:** Each change is applied with `go test -overlay` and the full Go suite passes. A prototype test with a list reactor that returns three pages, and an expired token on the third one, passes on the unchanged code for both kinds and fails with each of the five changes.

**Reproduction:**

All packages pass although both LIST loops stop after the first page.

```bash
d=$(mktemp -d)
f=pkg/source/k8s/k8s.go
# Both LIST loops stop after the first page.
sed 's/cont = list\.Continue/cont = ""/' $f > "$d/k8s.go"
diff $f "$d/k8s.go"
printf '{"Replace":{"%s":"%s"}}' "$PWD/$f" "$d/k8s.go" > "$d/overlay.json"
go test -vet=off -overlay "$d/overlay.json" ./...
rm -r "$d"
```

**Fix:** Add a list reactor that slices the objects by `Limit` and returns a `Continue` token. Use it for the Secret worker and the ConfigMap worker.

**Regression test:** Serve five objects in pages of two. Expect the tokens in order, one publication per object and the WATCH at the `resourceVersion` of the LIST. Then expire the token of the last page once, with a 410 answer that contains no replacement token: expect one `list_failed` error, no deletion, and a complete LIST after the back-off. With `testing/synctest` the test needs no real delay.

**Priority:** The current code reads all pages. A regression would silently drop certificates in every cluster with more than 50 matching objects, and no level of the test suite would report it.

### TST-03: Both guards against caching every Secret pass when the source caches them

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/k8s/k8s_test.go:512` (Drops the source and any cache in it before the measurement)
- `pkg/source/k8s/k8s_test.go:447`
- `test/e2e/e2e_test.go:300`
- `test/e2e/e2e_test.go:303` (Always taken)
- `cmd/x509-certificate-exporter/main.go:194` (Only the collector of the exporter is registered)

**Trigger:** A change stores the listed Secrets in a field of `Source`, for example in a map or an informer store.

**Expected:** The unit test fails, as its comment promises, and the E2E check compares the resident memory of the exporter with its budget.

**Observed:** The unit test waits until `Run` returns and sets `src = nil` before the garbage collection, so a cache that belongs to the source is freed before the heap is measured. The E2E check `memory_under_budget` reads `process_resident_memory_bytes`. The exporter registers no process collector, so this metric never exists and the check is always skipped.

**Impact:** The most likely way to lose the low memory use is not protected. The skipped check looks like a protection in the test code, and its skip is easy to miss in a long log.

**Evidence:** With a copy of every Secret in a field of `Source`, the unit test reports 2015 KiB of its 2560 KiB budget and passes. The same copy in a package variable makes it fail. `/metrics` of the built exporter has no `process_` and no `go_` series, and a complete E2E run reports `memory_under_budget` as skipped.

**Reproduction:**

The unit test passes although the source keeps every Secret, and the exporter has no process metrics.

```bash
d=$(mktemp -d)
f=pkg/source/k8s/k8s.go
# The source keeps a copy of every Secret that it lists.
sed -e 's/^type Source struct {/&\n\tkept []*corev1.Secret/' \
    -e 's/^func (s \*Source) onSecret(.*{$/&\n\tif sec, ok := obj.(*corev1.Secret); ok {\n\t\ts.kept = append(s.kept, sec.DeepCopy())\n\t}/' $f > "$d/k8s.go"
diff $f "$d/k8s.go"
printf '{"Replace":{"%s":"%s"}}' "$PWD/$f" "$d/k8s.go" > "$d/overlay.json"
go test -vet=off -overlay "$d/overlay.json" -count=1 -run TestSecretsListPagesDoesNotCacheData -v ./pkg/source/k8s
# The E2E guard reads a metric that the exporter does not register.
go build -o "$d/exporter" ./cmd/x509-certificate-exporter
"$d/exporter" --watch-file /dev/null --listen-address 127.0.0.1:19793 2> "$d/log" & pid=$!
sleep 2
curl -s http://127.0.0.1:19793/metrics > "$d/metrics"
kill $pid
grep -c '^x509_' "$d/metrics"
grep '^process_\|^go_' "$d/metrics" || echo "no process or Go runtime metrics"
rm -r "$d"
```

**Fix:** Measure the heap while the source still runs and is referenced, and generate the pages on demand so that the fake client does not hold the data. In the E2E suite, use the process collector if it is registered ([OBS-15](02-security-deployment-and-ci.md#obs-15-the-exporter-exposes-no-process-or-go-runtime-metrics)), or read the memory of the container, and fail when the value is missing.

**Regression test:** A prototype serves 200 Secrets of 50 KiB in pages of 50 from a reactor and measures while the source runs, with `runtime.KeepAlive(src)` after the measurement. It retains about 630 KiB of a 4 MiB budget on the unchanged code and fails with both kinds of cache.

**Priority:** Low memory use with large Secrets is a documented property of this source. Both tests that protect it pass when it is lost, and the result in production would be an exporter killed for its memory use. The current code does not cache Secrets.

**Related:** [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop), [OBS-15](02-security-deployment-and-ci.md#obs-15-the-exporter-exposes-no-process-or-go-runtime-metrics).

### TST-04: Unit tests do not check that most options of the configuration file reach the sources

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `cmd/x509-certificate-exporter/main.go:524`
- `cmd/x509-certificate-exporter/main.go:525`
- `cmd/x509-certificate-exporter/main.go:528`
- `cmd/x509-certificate-exporter/main.go:611`
- `cmd/x509-certificate-exporter/main.go:695`
- `cmd/x509-certificate-exporter/main.go:181`
- `cmd/x509-certificate-exporter/main.go:716` (No coverage by Go tests)

**Trigger:** A field of the configuration is no longer passed on, or is passed to the wrong option, in `buildFileSource`, `buildKubeSource`, `buildCABundleSource` or `run`.

**Expected:** At least one test per source kind loads a configuration file, runs the source and checks what it publishes or requests.

**Observed:** The tests of the command call the builders for a few properties, or start the program without looking at certificate metrics. Twenty changes that drop one option each pass, including the paths of a file source. Several of them concern options that the E2E suite does not use either, such as `excludePaths`, `followSymlinkDirs`, file sources with PKCS#12, JKS or DER, `listPageSize`, `rateLimit` and `exposeSubjectFields`.

**Impact:** A refactoring of `main.go` could disable an option without a failing test. A lost `followSymlinkDirs` or a lost keystore format removes certificates from the monitoring, and a lost `excludePaths` adds unwanted series.

**Evidence:** A single build without these seven options passes `go test ./...`. The coverage of the package is 59.5 percent, and 0 percent for `buildCABundleSource`. In a systematic campaign, 124 of 516 changes in this package survive and 150 are never executed. The values and scenarios of the E2E suite set none of the seven.

**Reproduction:**

All packages pass although seven documented options are ignored.

```bash
d=$(mktemp -d)
f=cmd/x509-certificate-exporter/main.go
# Seven documented options no longer reach the sources.
sed -e 's/ Excludes: excludes,//' \
    -e 's/ FollowSymlinkDirs: s\.FollowSymlinkDirs,//' \
    -e 's/Formats: parsers,/Formats: parsers[:1],/' \
    -e '/^\t\tParseOpts: *parseOpts,$/d' \
    -e '/^\t\tListPageSize: *s\.ListPageSize,$/d' \
    -e 's/if s\.RateLimit != nil {/if false {/' \
    -e '/^\t\tSubjectFields: *cfg\.Metrics\.ExposeSubjectFields,$/d' $f > "$d/main.go"
diff $f "$d/main.go"
printf '{"Replace":{"%s":"%s"}}' "$PWD/$f" "$d/main.go" > "$d/overlay.json"
go test -vet=off -overlay "$d/overlay.json" ./...
# None of these options appears in the values or the scenarios of the E2E suite.
grep -rnE 'excludePaths|followSymlinkDirs|listPageSize|rateLimit|exposeSubjectFields|formats:' dev/values.yaml dev/scenarios test/e2e || echo "no match"
go test -coverprofile="$d/cover" ./cmd/x509-certificate-exporter
go tool cover -func="$d/cover" | grep -E 'buildCABundleSource|total'
rm -r "$d"
```

**Fix:** Add tests that load a configuration file and call `buildSource`, which needs no change in `main.go`. Use temporary directories for file sources and an `httptest` API server for the Kubernetes and caBundle sources. A `run` function that accepts a context and arguments would also make the registry options testable.

**Regression test:** A prototype checks the published certificates for `excludePaths`, `followSymlinkDirs`, `formats: [der]` and a PKCS#12 file with `passphraseFile`, and the `limit`, `labelSelector` and `fieldSelector` parameters that a fake API server receives. It detects 9 of the 20 changes. The rest needs cases for `rateLimit`, `refreshInterval`, name filters and the registry options.

**Priority:** Parsers and sources are well tested, but several documented options could stop working without a failing test at any level. Most common options are covered by the E2E suite and the current wiring is correct.

### TST-05: The end-to-end suite never renews or deletes a certificate and never upgrades the chart

**P2** · Code inspection · Already in v4.2.7 · Fix: one component

**References:**

- `test/e2e/e2e_test.go:177` (One scrape, then only assertions)
- `dev/seed/main.go:147` (Runs once on an empty cluster)
- `test/e2e/values.yaml:12` (Disabled, as the rules are)
- `test/e2e/Tiltfile:81`

**Trigger:** A change breaks the handling of a renewed or deleted Secret, of a missing permission, or of `helm upgrade` from the last stable chart.

**Expected:** The suite covers at least one renewal, one deletion, one denied permission and one upgrade on a real API server.

**Observed:** The fixtures are created after the exporter starts, so new objects and new files are covered. Afterwards no test changes or removes one. Also not covered in a cluster: file rotation, a denied `list secrets`, an upgrade from the previous chart, and the proxy on a DaemonSet. The migration Job is only rendered, never run.

**Impact:** Such a regression reaches the release candidate or the users. The chart decides with `lookup` which workloads its `pre-upgrade` Job deletes, and `helm template` cannot exercise this decision against a real release.

**Evidence:** Reading of all files in `test/e2e/`, of `dev/seed` and of `dev/scenarios`. The tests contain no call to update, patch or delete a watched object. `TestRbacproxyRotation` uses `--is-upgrade` with a server-side dry run and changes nothing.

**Fix:** Add three tests in the style of the suite. (1) Create, renew and delete a Secret with `k8sClient`, and wait for the new serial and then for no series. (2) Install a second release without the `secrets` rule and expect `x509_source_up` 0 and a higher `x509_source_errors_total`. (3) Install the last stable chart from the registry, run `helm upgrade` to the checkout with the same values, and repeat the scrape. The E2E values already render with the v4.2.7 chart.

**Regression test:** The three tests are the regression tests. A version of the first one with about 70 lines passes in 0.6 seconds as part of `task test:e2e`, and fails when the Secret worker ignores `DELETED` events. The other two were not written.

**Priority:** These transitions are the main purpose of the exporter and of the chart migration, and unit tests replace the API server with fakes. It is not higher, because unit tests cover the update and delete events and no defect follows from the gap itself.

**Related:** [TST-10](#tst-10-no-check-starts-the-default-scratch-image-before-it-is-published), [TST-16](#tst-16-chart-checks-do-not-detect-writable-host-mounts-a-missing-security-context-or-a-wrong-role-binding).

### TST-06: promtool never evaluates the default thresholds of the renewal, expiration and error alerts

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/templates/prometheusrule.yaml:124`
- `chart/templates/prometheusrule.yaml:137`
- `chart/templates/prometheusrule.yaml:41`
- `chart/templates/prometheusrule.yaml:75`
- `chart/templates/prometheusrule.yaml:165`
- `test/render/prometheus-overrides.test.yml:25` (Evaluates a user expression, not the default)
- `dagger/render_alignment.go:285`

**Trigger:** A change of the comparison, the unit, the number of days or the metric name in the PrometheusRule template.

**Expected:** The promtool tests of the default rules cover both sides of each threshold.

**Observed:** The tests evaluate `CertificateExpiration` only for two certificates, one 30 seconds before and one 30 seconds after its expiry, and `CertificateRenewal` only with an expression from user values. `SourceErrors`, `KubeTransportErrors`, their sustained variants and `CertificateCollision` are never evaluated. For these alerts only the name is compared with the rendered text.

**Impact:** With hours instead of days, the renewal alert would fire 28 hours before expiry instead of 28 days, and the release would still be green. With a wrong metric name, an error alert would never fire.

**Evidence:** Eight changes to a copy of the template pass both promtool files and the expectation on alert names: hours instead of days in both alerts, an inverted renewal comparison, the warning threshold in the critical alert, wrong metric names, an inverted sustained alert and the wrong collision counter. Two controls are detected. An added promtool file with values one minute around each threshold detects all eight and passes on the unchanged template.

**Reproduction:**

Both promtool files report success although five default alerts are broken. The recipe needs Helm and Docker, and pulls the Prometheus image.

```bash
d=$(mktemp -d)
cp -r chart "$d/chart"
t="$d/chart/templates/prometheusrule.yaml"
# Hours instead of days in both expiry alerts, and metric names that do not exist in three other alerts.
sed -i -e '/"Certificate\(Renewal\|Expiration\)"/s/86400/3600/' \
       -e '/"SourceErrors\(Sustained\)\?"/s/x509_source_errors_total/x509_source_error_total/' \
       -e '/"CertificateCollision"/s/collision_dropped_total/collision_lost_total/' "$t"
diff chart/templates/prometheusrule.yaml "$t"
# Render and test the rules in the same way as the CI job.
render() { helm template release-name "$d/chart" --show-only templates/prometheusrule.yaml "$@" | sed -e '1,/^spec:$/d' -e 's/^  //'; }
render > "$d/rules.yml"
render --values test/schema/valid/prometheusrules-alert-overrides.yaml > "$d/overrides.yml"
cp test/render/prometheus-alerts.test.yml "$d/alerts.yml"
cp test/render/prometheus-overrides.test.yml "$d/overrides.test.yml"
chmod -R a+rX "$d"
docker run --rm --volume "$d:/tests:ro,Z" --workdir /tests --entrypoint /bin/promtool \
  quay.io/prometheus/prometheus:v3.15.1 test rules alerts.yml overrides.test.yml
rm -r "$d"
```

**Fix:** Extend `test/render/prometheus-alerts.test.yml` with series on both sides of the default thresholds, and with error counters that grow faster and slower than five in 15 minutes. Do this first: [OBS-03](02-security-deployment-and-ci.md#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them), [OBS-04](02-security-deployment-and-ci.md#obs-04-fixed-28-and-14-day-thresholds-raise-expiry-alerts-for-healthy-short-lived-certificates), [OBS-05](02-security-deployment-and-ci.md#obs-05-crlwarningdaysleft-7-keeps-crlneedsrefresh-firing-for-crls-that-are-refreshed-on-schedule), [OBS-14](02-security-deployment-and-ci.md#obs-14-alerts-for-certificates-in-node-files-do-not-name-the-node) and [OBS-16](02-security-deployment-and-ci.md#obs-16-a-10-second-api-server-outage-raises-kubetransporterrors-after-the-cabundle-source-has-recovered) rewrite the same expressions.

**Regression test:** At a fixed evaluation time, certificates with 28 days plus and minus one minute, 14 days plus and minus one minute, and an expired one, with the exact set of pending alerts. After 50 minutes, a source with two errors per minute fires the four error alerts, a source with one error in five minutes fires none, and one dropped collision fires `CertificateCollision`, as long as [OBS-13](02-security-deployment-and-ci.md#obs-13-certificatecollision-cannot-fire-with-chart-generated-configuration-and-its-description-is-wrong) has not removed this rule from the default group.

**Priority:** These alerts are the main use of the chart, and a wrong unit or metric name would be released with all checks green. The current expressions are correct.

**Related:** [OBS-03](02-security-deployment-and-ci.md#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them), [OBS-04](02-security-deployment-and-ci.md#obs-04-fixed-28-and-14-day-thresholds-raise-expiry-alerts-for-healthy-short-lived-certificates), [OBS-05](02-security-deployment-and-ci.md#obs-05-crlwarningdaysleft-7-keeps-crlneedsrefresh-firing-for-crls-that-are-refreshed-on-schedule), [OBS-13](02-security-deployment-and-ci.md#obs-13-certificatecollision-cannot-fire-with-chart-generated-configuration-and-its-description-is-wrong), [OBS-14](02-security-deployment-and-ci.md#obs-14-alerts-for-certificates-in-node-files-do-not-name-the-node), [OBS-16](02-security-deployment-and-ci.md#obs-16-a-10-second-api-server-outage-raises-kubetransporterrors-after-the-cabundle-source-has-recovered).

### TST-07: ADDED and MODIFIED events, LIST retries, filters and exposed labels of ConfigMaps have no unit test

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/k8s/k8s.go:926` (No test executes this branch)
- `pkg/source/k8s/k8s.go:784` (Start of the retry after a failed LIST)
- `pkg/source/k8s/k8s.go:1147`
- `pkg/source/k8s/k8s.go:1152`
- `pkg/source/k8s/k8s.go:1212`
- `pkg/source/k8s/k8s.go:761` (Keeps the objects of the other kind after a LIST)
- `pkg/source/k8s/reconcile_test.go:244` (Uses the same namespace and name for the Secret and the ConfigMap, which hides a mix of the two kinds)

**Trigger:** A change breaks the ConfigMap copy of the LIST and WATCH loops, or the check that separates the two kinds.

**Expected:** The ConfigMap worker has the same tests as the Secret worker, because the code is duplicated.

**Observed:** Unit tests cover parsing of `data` and `binaryData`, deletion, periodic LISTs, WATCH failures and health for ConfigMaps. Eight other changes are not detected: ADDED and MODIFIED events are ignored, a failed LIST stops the worker, a failed LIST is not counted, the name filter or the namespace filter is ignored, exposed labels are dropped, the WATCH starts without a `resourceVersion`, and a LIST of one kind deletes the series of the other kind. The equivalent changes in the Secret worker that were tried are detected.

**Impact:** A rotated CA bundle in a ConfigMap could keep its old expiry date until the next periodic LIST, or its series could disappear after a LIST of Secrets, without a failing test. The E2E suite has one ConfigMap and never updates it. It checks the exposed labels, but the namespaces that it creates later start new LISTs, and these hide a lost ADDED event.

**Evidence:** Each change is applied with `go test -overlay` and the full Go suite passes. A test that creates a namespace, a ConfigMap and then another namespace, in the order of the E2E seed, publishes the ConfigMap even when ADDED events are ignored. Prototype tests of about 100 lines detect all eight changes and pass on the unchanged code.

**Reproduction:**

The packages pass with each of the two changes.

```bash
d=$(mktemp -d)
f=pkg/source/k8s/k8s.go
# check <sed expression>: runs the tests with one change in the ConfigMap worker.
check() {
  sed "$1" $f > "$d/k8s.go"
  diff $f "$d/k8s.go"
  printf '{"Replace":{"%s":"%s"}}' "$PWD/$f" "$d/k8s.go" > "$d/overlay.json"
  go test -vet=off -overlay "$d/overlay.json" ./pkg/source/... ./pkg/registry ./cmd/...
}
# The ConfigMap WATCH ignores created and modified objects.
check '/^func (s \*Source) runConfigMapsDirect/,$ s/case watch.Added, watch.Modified:/case "NEVER":/'
# A complete LIST of Secrets deletes the ConfigMap series, and the reverse.
check 's/if id\.kind != kind {/if false {/'
rm -r "$d"
```

**Fix:** Run the Secret tests as table cases for both kinds. Do this before the two loops are merged into one generic function ([ARC-03](04-architecture-and-maintainability.md#arc-03-the-list-and-watch-protocol-is-implemented-twice-once-for-secrets-and-once-for-configmaps)), because the merge could otherwise hide a gap of the ConfigMap copy. Give the Secret and the ConfigMap in `TestReconcileKeysOnUpdateAndRelist` different names.

**Regression test:** Fail the first LIST once and expect a retry and one `list_failed` error. Then create an accepted ConfigMap with a label, one excluded by name and one excluded by namespace, update the accepted one, and expect exactly two publications with the exposed label. In a second test, list a Secret and a ConfigMap with different names twice and expect no deletion.

**Related:** [TST-02](#tst-02-no-test-serves-a-second-list-page-so-an-exporter-that-reads-only-the-first-page-passes-the-suite), [ARC-03](04-architecture-and-maintainability.md#arc-03-the-list-and-watch-protocol-is-implemented-twice-once-for-secrets-and-once-for-configmaps).

### TST-08: Unit tests do not cover the periodic refresh of file sources

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/source/file/file.go:175` (No unit test executes this call)
- `pkg/source/file/file_test.go:114` (Deletes no file, despite its name)
- `pkg/source/file/file_test.go:134`

**Trigger:** A change breaks the interval, the jitter or the repeated scan in `Source.Run`.

**Expected:** A unit test starts `Run`, replaces one file, removes another one, and sees both changes after one interval.

**Observed:** The Go tests call `runOnce` directly or stop `Run` after the first scan. The suite passes when the repeated scan is removed, or when `Run` stops after the first pass. `TestRunOnceDiscoversAndDeletes` contains no deletion and relies on a 50 ms sleep.

**Impact:** Low. A regression appears only in the slower E2E job, where the seed creates the files after the exporter is ready. The interval and the 25 percent jitter have no check at any level.

**Evidence:** Both changes survive `go test ./...`. A binary without the repeated scan never publishes a file that is created two seconds after the start, while the unchanged binary publishes it, and the E2E seed job runs after the exporter is ready. Changes that suppress deletions are detected by four existing tests.

**Fix:** Test the loop with `testing/synctest`, as the tests of `kubeinformer` do. Make the deletion test remove a file, or rename it.

**Regression test:** With an interval of one minute and a jitter of 0.25: replace one file, remove another one, expect no scan after 44 seconds, and one publication and one deletion after 76 seconds. The prototype detects both changes and a wrong jitter.

### TST-09: Unit tests do not assert `not_before`, `expired` and most location labels of the certificate metrics

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/registry/collector.go:303`
- `pkg/registry/collector.go:306`
- `pkg/registry/labels.go:347`
- `pkg/registry/labels.go:135`
- `test/e2e/e2e_test.go:392` (Checks only that the date of a certificate that is not yet valid is in the future)

**Trigger:** A change in the collector or in the label mapping mixes two fields or leaves one empty.

**Expected:** A unit test publishes one bundle per source kind and compares the values and the location labels of all series.

**Observed:** The Go suite passes when `x509_cert_not_before` reports `NotAfter`, when `x509_cert_expired` is always 0 or always 1, when any of the Secret, ConfigMap, kubeconfig or caBundle labels is empty, when the ConfigMap namespace and name are swapped, and when the discriminator does not depend on the certificate. The values of `x509_cert_not_after` and of the CRL metrics, `filename`, and the subject and issuer labels are protected.

**Impact:** Low for most of these changes, because the E2E suite detects them later. With a wrong `x509_cert_not_before`, the `CertificateNotYetValid` alert would fire for every valid certificate, and no test would report it. A discriminator that ignores the certificate loses no series, but its values become numbers that change with the set of colliding items.

**Evidence:** Fifteen changes were applied with `go test -overlay` against `go test ./...`: eleven are not detected, and four controls are. The E2E helper finds series by namespace, name, key, entry and embedded labels and compares `x509_cert_expired` with 0 or 1.

**Reproduction:**

The tests pass although `x509_cert_not_before` reports the end of the validity period.

```bash
d=$(mktemp -d)
f=pkg/registry/collector.go
# x509_cert_not_before reports the end of the validity period.
sed 's/float64(c\.NotBefore\.Unix())/float64(c.NotAfter.Unix())/' $f > "$d/collector.go"
diff $f "$d/collector.go"
printf '{"Replace":{"%s":"%s"}}' "$PWD/$f" "$d/collector.go" > "$d/overlay.json"
go test -vet=off -overlay "$d/overlay.json" ./pkg/registry ./internal/server ./cmd/...
rm -r "$d"
```

**Fix:** Add one comparison test with a fixed clock and fixed certificates, one per source kind. In the E2E suite, compare `x509_cert_not_before` with the date in the certificate.

**Regression test:** A prototype of 80 lines publishes one certificate per source kind inside `testing/synctest`, and compares the non-empty labels and the three values with the expected lines. A second test expects digests without a numeric suffix for two colliding certificates with different content. Together they detect every change.

### TST-10: No check starts the default `scratch` image before it is published

**P3** · Code inspection · Already in v4.2.7 · Fix: local change

**References:**

- `build/Dockerfile.scratch:10`
- `.goreleaser.yaml:168`
- `Tiltfile:73`
- `test/e2e/Tiltfile:81` (The E2E suite tests the other variant)
- `test/e2e/rbacproxy_test.go:268` (This test needs a tool of the BusyBox image)

**Trigger:** A change makes the exporter need a file that BusyBox has and `scratch` does not, or breaks only `build/Dockerfile.scratch`.

**Expected:** CI starts the variant that the chart installs by default.

**Observed:** The development environment and the E2E suite build the BusyBox variant. The release job builds and pushes the `scratch` variant for three platforms, and no task or workflow runs it.

**Impact:** Such a fault is found only after the publication of a release candidate, or of a stable version if nobody tries the default variant of the candidate.

**Evidence:** Search for `docker run` and for both Dockerfiles in the workflows, `Taskfile.yml`, `scripts/` and the Tilt files. An image built from `build/Dockerfile.scratch` at this tag prints its version and exports `x509_cert_not_after` for a mounted PEM file, with a read-only root file system and without capabilities.

**Fix:** Add a short CI job that builds the image for the host platform (`task build:image:host`), runs it with `--version` and scrapes one mounted certificate. The E2E suite cannot simply switch to the `scratch` variant, because one of its tests runs `wget` inside the exporter container.

**Regression test:** In a temporary branch, copy the binary to another path in `build/Dockerfile.scratch` and check that the new step fails. No current check of a pull request builds this file.

**Related:** [TST-05](#tst-05-the-end-to-end-suite-never-renews-or-deletes-a-certificate-and-never-upgrades-the-chart).

### TST-11: The caBundle name filter test passes when either filter is ignored

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/source/cabundle/cabundle_test.go:294`
- `pkg/source/cabundle/cabundle_test.go:295`
- `pkg/source/cabundle/cabundle.go:436`

**Trigger:** The include or the exclude filter of the caBundle source stops working.

**Expected:** Each filter has a case that only this filter can decide.

**Observed:** The rejected object, `test-helper-webhook`, is outside the include pattern and inside the exclude pattern. Each filter therefore hides the loss of the other one.

**Impact:** Low. The include filter has no other test. Its loss would publish series for unwanted webhook configurations.

**Evidence:** With `go test -overlay`, a change that ignores the include patterns and a change that ignores the exclude patterns both pass `go test ./...`.

**Fix:** Test `acceptName` with a name for each combination of the two patterns.

**Regression test:** With include `team-*` and exclude `*-test`: `team-alpha` is accepted, and `team-alpha-test`, `other` and `other-test` are rejected. This table of four names detects both changes.

### TST-12: Documented configuration defaults can change without a failing test

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `internal/config/config.go:307`
- `internal/config/config.go:311`
- `internal/config/config.go:56`
- `internal/config/config.go:356`
- `internal/config/config_test.go:47`

**Trigger:** Someone edits `config.Default`, a default constant or the list of default configuration paths.

**Expected:** A test compares the defaults with the documented values.

**Observed:** The Go suite passes when `exposeExpired`, `enableStats` or `skipUnchanged` is off by default, when the poll interval changes from 30 to 90 seconds, when file sources lose their default format, and when the search in `$HOME/.config` or in `/etc` is removed. The defaults of `followSymlinks` and the search in `XDG_CONFIG_HOME` are protected.

**Impact:** `x509_cert_expired` and `x509_crl_stale` could disappear for users who run the binary without the chart, and alerts on them would become silent.

**Evidence:** Seven of nine changes applied with `go test -overlay` pass `go test ./...`.

**Fix:** Compare the result of `LoadFile` for a minimal file with a literal `Config` value. Move the list of default paths to a function so that a test can compare it.

**Regression test:** A comparison of the complete structure with literal values, and a lookup with a temporary `HOME`. The two prototype tests detect all changes except the removal of the path in `/etc`, which needs the separate function.

### TST-13: The tests of the probe and pprof listeners pass when nothing listens

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `internal/server/server.go:248`
- `internal/server/pprof.go:49`
- `internal/server/server_test.go:122`
- `internal/server/pprof_test.go:40`
- `internal/server/pprof_test.go:66` (Accepts the end of the context as well as the error)
- `internal/server/server.go:179` (No coverage)

**Trigger:** `server.Run` or `server.RunPprof` no longer starts its listener, loses the bind error, or does not stop the listener.

**Expected:** The tests send a request, check the error of an occupied port before the context ends, and check that the port is closed afterwards.

**Observed:** The tests wait only for the end of the context. They pass when the goroutine with `ListenAndServe` is removed, when the bind error is dropped and when `Shutdown` is not called, in both functions. The handler of the probe server has no unit test.

**Impact:** Low. The E2E releases with TLS and with the RBAC proxy depend on the probe listener. A lost bind error of the probe or pprof listener would stay unnoticed.

**Evidence:** Seven changes applied with `go test -overlay` pass the Go suite. In a systematic campaign, 35 of 93 changes in `internal/server` survive and 14 are never executed.

**Fix:** Send a request in the tests and assert the result before the context ends. If `Run` and `RunPprof` accept a `net.Listener`, the tests also avoid the short race on the free port.

**Regression test:** For both servers: occupy the port and expect a return before the end of the context, free it, expect status 200 on `/readyz` or `/debug/pprof/cmdline`, cancel, and expect a refused connection. The prototype detects all seven changes in 10 ms.

### TST-14: API error counters for 401, 403, 429 and 5xx, and namespace rules with a value, have no test

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/source/k8s/metrics.go:75` (No coverage)
- `pkg/source/k8s/metrics.go:81`
- `pkg/source/k8s/k8s.go:1387` (No coverage)
- `dev/scenarios/scenarios.go:571` (The only namespace label in the E2E suite. No namespace has another value)

**Trigger:** A missing permission or API throttling must appear in `x509_source_errors_total`, or a namespace rule has the form `key=value`.

**Expected:** A test checks the reason for each status code, and a namespace rule with a matching and with a different value.

**Observed:** No test executes `requestResult.Increment`, and `RegisterMetrics` can be empty. A rule `key=value` may accept any value without a failing test, and the E2E suite has no namespace with a different value.

**Impact:** The reasons `http_401`, `http_403`, `rate_limited` and those for 5xx codes could disappear from `x509_source_errors_total`. A namespace rule could exclude more namespaces than configured.

**Evidence:** Three changes applied with `go test -overlay` pass `go test ./...`: `Increment` does nothing, `RegisterMetrics` does nothing, and a rule `key=value` matches any value.

**Fix:** Test `Increment` and `labelRuleMatches` with tables, and register the metrics once in a test that sends a request to an `httptest` server which answers 403.

**Regression test:** Status codes 200, 401, 403, 404, 410, 429, 500 and 503 with the expected series, and rules for an absent label, a matching value, another value and an empty value. Three small prototype tests detect all changes.

### TST-15: Chart examples and valid fixtures pass their tests although a template guard rejects them

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `dagger/test.go:63` (Examples: only `helm lint`)
- `dagger/test.go:126` (Valid fixtures: only `helm lint`)

**Trigger:** A new guard in a template (`fail`) rejects a documented example or a file in `test/schema/valid/`.

**Expected:** `task test:helm-examples` and `task test:helm-fixtures` fail.

**Observed:** Both loops run `helm lint`. Helm 4 logs the call of `fail` at INFO level, reports `0 chart(s) failed` and exits with 0, also with `--strict`. A comment in the same file explains this for the negative cases, which use `helm template`.

**Impact:** A documented example that cannot be installed can be published without a failing check.

**Evidence:** With Helm 4.3.3, a copy of `test/schema/invalid/basicauth-over-http.yaml` placed in `test/schema/valid/` and in `docs/examples/` passes both tasks, while `helm template` exits with 1 for it.

**Reproduction:**

In a throw-away checkout of the tag, with Helm 4.3.3:

```sh
f=test/schema/invalid/basicauth-over-http.yaml
helm lint chart --values "$f"; echo "lint: $?"          # 0
helm template r chart --values "$f" >/dev/null; echo "template: $?"  # 1
cp "$f" test/schema/valid/planted.yaml
task test:helm-fixtures; echo "task: $?"                 # 0
rm test/schema/valid/planted.yaml
```

**Fix:** Run `helm template` after `helm lint` in both loops of `dagger/test.go`. Keep `helm lint`, which is stricter on the format of the rendered documents. With this change both tasks fail for the planted file and pass on the unmodified tree.

**Regression test:** Place a file that violates a guard in `test/schema/valid/` temporarily and check that the task fails. The normal run of the task then covers all examples.

### TST-16: Chart checks do not detect writable host mounts, a missing security context or a wrong role binding

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `dagger/rendercheck/rbac.go:77` (Bindings are skipped)
- `chart/templates/daemonset.yaml:110`
- `chart/templates/daemonset.yaml:87`
- `chart/templates/clusterrolebinding.yaml:38`
- `chart/templates/service.yaml:21`
- `test/e2e/Tiltfile:220` (E2E does not use the Service of the chart)

**Trigger:** A change to the templates makes one of five mistakes: the host mounts of the DaemonSet become writable, its security context is missing, its binding refers to the wrong role, its role lacks a permission that the RBAC proxy needs, or the Service uses a port name that no container has.

**Expected:** At least one chart check fails.

**Observed:** With all five mistakes in the templates, `lint:helm`, `test:helm-examples`, `test:helm-fixtures`, `test:helm-render` and `security:chart-misconfig` pass. The render suite compares selectors, labels, probes and the rules of the exporter role, and Trivy scans the chart with default values, which render no DaemonSet and no proxy.

**Impact:** These mistakes reach a release unnoticed. The E2E suite does not find them either: it passes with all five mistakes, because it connects to the Deployment and to an extra Service from its own values, and uses the proxy only with the Deployment. A Service with a wrong target port would stop the scrapes by Prometheus.

**Evidence:** Run of the five tasks and of `task test:e2e` on the modified chart (73 passes, 1 skip, as without the mistakes). Positive controls: a changed selector makes the render suite fail, and a missing security context on the Deployment makes the Trivy scan fail.

**Reproduction:**

In a throw-away checkout of the tag (four of the mistakes, about two minutes):

```sh
sed -i '110s/readOnly: true/readOnly: false/' chart/templates/daemonset.yaml
sed -i '87s/{{-.*/{{- with dict }}/' chart/templates/daemonset.yaml
sed -i '38s/hostPathsExporter/secretsExporter/' chart/templates/clusterrolebinding.yaml
sed -i '21s/metrics/metric/' chart/templates/service.yaml
for t in lint:helm test:helm-examples test:helm-fixtures test:helm-render security:chart-misconfig; do
  task "$t" >/dev/null 2>&1 && echo "$t: pass"
done
git checkout chart
```

**Fix:** Add one structural check to `dagger/rendercheck` that runs on every positive fixture: containers have a read-only root file system and drop all capabilities, `hostPath` mounts are read-only, each binding refers to a rendered role and account, the role of a proxy Pod allows `tokenreviews` and `subjectaccessreviews`, and Service ports exist in the selected Pods. In addition, give the Trivy scan a values file with a DaemonSet and the proxy (`--helm-values`).

**Regression test:** A prototype of the check (about 140 lines) passes for all positive fixtures and the default values, and reports each of the five mistakes when it is applied alone. The Trivy scan with a DaemonSet and the proxy is clean today and reports `KSV-0014` when the security context is missing.

**Related:** [TST-05](#tst-05-the-end-to-end-suite-never-renews-or-deletes-a-certificate-and-never-upgrades-the-chart).

### TST-17: No PKCS#12 test reads a key archive that another tool wrote

**P3** · Code inspection · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/cert/pkcs12/pkcs12_test.go:137` (The only test with another tool. It covers truststores and is skipped without OpenSSL)
- `pkg/cert/pkcs12/pkcs12_test.go:63`
- `pkg/cert/pkcs12/pkcs12.go:96`
- `dev/scenarios/pkcs12.go:8` (The E2E archives use the same library)

**Trigger:** The library changes its strictness in an update, or the project replaces its PKCS#12 reader, as [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole) recommends.

**Expected:** Small archives from the common tools are committed with their expected certificates, as the JKS tests do for truststores.

**Observed:** All archives with a private key in the unit tests and in the end-to-end scenarios come from the encoder of the library that also reads them. The only test with another tool covers truststores and is skipped when OpenSSL is missing.

**Impact:** A change that refuses more archives or returns their certificates in another order would not be noticed. The tests also gave no sign that several common forms are refused today ([BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole)).

**Evidence:** Read in `pkcs12_test.go` and `dev/scenarios/pkcs12.go`. Archives of OpenSSL 4.0.4, `keytool` 25 and GnuTLS 3.8.14 that the parser accepts or refuses are listed in [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole).

**Fix:** Commit small archives from `keytool`, OpenSSL (default, `-legacy`, `-nokeys`, `-nomac`) and GnuTLS, and assert the certificates or the documented refusal for each of them. The same files serve as the regression test of [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole).

**Regression test:** A table over the committed files with the expected serial numbers and roles, or the expected error for an archive that is refused today, and `bad_passphrase` with a wrong passphrase for the archives that have a MAC. It must not depend on installed tools.

**Related:** [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole), [SEC-03](02-security-deployment-and-ci.md#sec-03-a-tiny-pkcs12-file-with-a-huge-iteration-count-silently-stops-a-whole-source).

### TST-18: The PKCS#12 fuzz target never reaches the decoder, and no fuzz target checks a property

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/cert/pkcs12/pkcs12_fuzz_test.go:23` (The most complex of the four seeds)
- `pkg/cert/pkcs12/pkcs12_fuzz_test.go:32` (The target cannot report a wrong result)
- `Taskfile.yml:242`
- `pkg/fileglob/fileglob_fuzz_test.go:28`

**Trigger:** CI runs `task test:fuzz`.

**Expected:** The comment of the target mentions wrong salts and malformed MACs, so its seeds contain an archive with a MAC.

**Observed:** The PKCS#12 seeds are an empty input, two ASN.1 headers and a text. `verifyMac`, `pbDecrypt` and `decodeCertBag` of the library have no coverage, with these seeds and after 40 seconds of fuzzing. All five targets ignore their `*testing.T`, so only a panic or a crash is reported. There is no target for kubeconfig files or the configuration file.

**Impact:** CI suggests that the PKCS#12 parser is fuzzed, although only its outermost ASN.1 header is. The four other targets start with useful inputs.

**Evidence:** Library coverage is 4.1 percent with the committed seeds. In 40 seconds and 2.3 million executions, the coverage of `getSafeContents` stays at 7 percent. Six valid archives as seeds raise the coverage of the library and the parser from 6 to 57 percent. With the default settings, Go then spends most of the time on the minimization of new inputs, and shows long periods with no executions. With `-fuzzminimizetime=1x`, the same target runs about 40,000 inputs per second and finds more than 480 new inputs in 25 seconds.

**Reproduction:**

The functions behind the first header have no coverage.

```bash
d=$(mktemp -d)
# Library coverage of the committed seeds.
go test -run='^FuzzParse$' -coverpkg=software.sslmate.com/src/go-pkcs12 -coverprofile="$d/cover" ./pkg/cert/pkcs12
go tool cover -func="$d/cover" | grep -E 'getSafeContents|verifyMac|pbDecrypt\b|decodeCertBag|total'
rm -r "$d"
```

**Fix:** Add valid archives with a low iteration count as seeds, set `-fuzzminimizetime=1x` for the short run, and assert the contract of the parsers: either certificates or errors, a reason for each error, and no item without a certificate. A weekly job with a cached corpus would search for new defects.

**Regression test:** The target itself fails when a seed yields no certificate. A prototype with six seeds and these assertions ran 1.1 million inputs without a violation.

**Related:** [SEC-03](02-security-deployment-and-ci.md#sec-03-a-tiny-pkcs12-file-with-a-huge-iteration-count-silently-stops-a-whole-source).

### TST-19: Four unit tests pass although the tested behavior is broken or never runs

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/fileglob/fileglob_test.go:555`
- `pkg/registry/registry_test.go:489`
- `pkg/registry/registry_test.go:498` (The label is always present and can be empty, so this condition is always true)
- `pkg/source/cabundle/cabundle_test.go:406`
- `pkg/source/cabundle/cabundle_test.go:614`

**Trigger:** The behavior named by the test breaks, or the source under test does not start.

**Expected:** The test fails.

**Observed:** `TestWalkContextCancel` discards all results and passes when `Walk` ignores its context. `TestCollisionAlways` looks for the presence of the `discriminator` label, which exists in every mode, and passes when the `always` policy acts like `auto`. `TestAPIServiceEmptyCABundleSkipped` and `TestCRDWithoutConversionSkipped` wait 200 ms for the absence of a result, and also pass when `Run` returns an error at once.

**Impact:** Low. `TestCancelledWalkKeepsLastInventory` and `TestCRLAndErrorDiscriminators` detect the first two changes. The two caBundle tests detect a wrong publication, but do not notice a source that never starts.

**Evidence:** A `Walk` that ignores its context and an `always` policy that acts like `auto` pass the named tests, and fail in the other two. With no resource enabled, `Run` returns an error and both caBundle tests still pass.

**Fix:** Assert that a cancelled walk returns no file, compare the value of the label instead of its presence, and add an accepted object as a positive control to the two caBundle tests. Return the error of `Run` to the test.

**Regression test:** Each corrected test must fail when the tested condition is inverted.

### TST-20: Some E2E helpers accept a wrong result or a missing metric family

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `test/e2e/e2e_test.go:417`
- `test/e2e/e2e_test.go:327` (Never matches a ConfigMap)
- `test/e2e/secauth_test.go:218` (True for every wrapped error)
- `dev/scenarios/scenarios_test.go:29` (Certificates only. CRL expectations are not compared)

**Trigger:** A regression affects one scenario but leaves a matching sample elsewhere, or a whole metric family disappears.

**Expected:** Each scenario checks its own object, and a missing family is a failure.

**Observed:** `assertParseError` accepts any source with the same reason, and two scenarios share `bad_passphrase`, one with PKCS#12 and one with JKS. `assertNoSeries` compares only Secret labels. The checks of `x509_crl_stale` and `x509_crl_number` are skipped when the family is missing. `isTLSHandshakeFailure` returns true for a refused connection and for an unknown host name.

**Impact:** A lost `bad_passphrase` error for JKS would be hidden by the PKCS#12 scenario. A complete loss of `x509_crl_stale` or `x509_crl_number` would pass. The other two gaps have no effect with the present scenarios.

**Evidence:** The helpers were called without a cluster: `assertParseError` accepts a sample from another source, `assertNoSeries` accepts a series of an unwatched ConfigMap, and `isTLSHandshakeFailure` returns true for `connection refused` and `no such host`.

**Fix:** Compare the source name together with the reason and give the two passphrase scenarios different checks, for example the per-format counters. Choose the label names by kind, fail when an enabled family is missing, and remove the last condition of `isTLSHandshakeFailure`.

**Regression test:** Unit tests of the helpers with constructed metric families and errors, which need no cluster.

**Related:** [TST-03](#tst-03-both-guards-against-caching-every-secret-pass-when-the-source-caches-them).

### TST-21: A failing schema fixture is reported only as a count, without its name or the missing text

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `dagger/test.go:204`
- `dagger/test.go:79` (names the example but drops Helm's message)
- `dagger/dagger.gen.go:159` (the string result is discarded when the function returns an error)
- `dagger/render_alignment.go:116` (the render suite puts the details in the error)

**Trigger:** A chart change breaks one of the fixtures under `test/schema/`, locally or in the "Helm schema fixtures" job.

**Expected:** The output names the fixture and shows the substrings that are missing or Helm's error. The function builds exactly this report.

**Observed:** The function returns the report together with an error. The Dagger SDK forwards only the error, so the command prints `schema fixture failures: 1 case(s)`. The report, with the file name and the missing substrings, is lost. `TestHelmExamples` has the same pattern and loses Helm's message.

**Impact:** A contributor has to find the broken fixture among all the files of `test/schema/`. With the plain progress output the log also shows every expected rejection as an error, which makes the search harder.

**Evidence:** One unmatched line was added to `top-level-typo.expect.txt`. `dagger api call test-helm-fixtures` ended with status 1, and neither the fixture name nor the text appears in its output. The same change to a render fixture prints the file, the missing text and Helm's output. The unmodified suite passes.

**Reproduction:**

From a checkout of the tag:

```bash
echo "this text never appears" >> test/schema/invalid/top-level-typo.expect.txt
dagger api call test-helm-fixtures > fixtures.log 2>&1; echo "exit=$?"
grep "fixture failures" fixtures.log | sort -u
grep -c "top-level-typo" fixtures.log
rm fixtures.log
git checkout -q test/schema/invalid/top-level-typo.expect.txt
```

The last command before the clean-up prints 0: the fixture name never appears.

**Fix:** Put the details in the error: `fmt.Errorf("schema fixture failures: %d case(s): %s\n%s", len(failed), strings.Join(failed, ", "), report.String())`, and do the same in `TestHelmExamples`. Limiting the report to the failed cases keeps it short.

**Regression test:** Move the formatting of the result to a small function in `rendercheck` and test that its error contains the name of a failed fixture and the missing substring.

## Regression plan

The order follows the consequence of an undetected regression, and what later steps need. Each finding contains the detailed test under "Regression test". The third column names the existing task that would run the test.

| Step | Tests to add | Task | Findings |
| --- | --- | --- | --- |
| 1 | Wait for the end of `Run` in the Kubernetes source tests, so that the results of the next steps can be trusted | `test:unit` | [TST-01](#tst-01-kubernetes-source-tests-fail-at-random-because-a-test-does-not-wait-for-the-previous-source-to-stop) |
| 2 | Loss of monitoring without a signal: a failed bundle, a missing file, a PKCS#12 file with an extreme iteration count, a volume mounted after the exporter | `test:unit`, `test:helm-render`, `test:e2e` | [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert), [BUG-01](01-bugs-and-correctness.md#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line), [SEC-03](02-security-deployment-and-ci.md#sec-03-a-tiny-pkcs12-file-with-a-huge-iteration-count-silently-stops-a-whole-source), [DEP-01](02-security-deployment-and-ci.md#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started) |
| 3 | Bounded resources: simultaneous scrapes and clients that do not read, Secrets full of certificates, a CRL with 100,000 entries, large and special files, a directory with 200,000 files | `test:unit` | [SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests), [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop), [PERF-01](04-architecture-and-maintainability.md#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits), [SEC-04](02-security-deployment-and-ci.md#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources), [PERF-02](04-architecture-and-maintainability.md#perf-02-a-directory-with-several-hundred-thousand-unrelated-files-exhausts-the-memory-limit-of-the-daemonset) |
| 4 | `promtool` cases: first both sides of every default threshold, then a restarted or missing exporter, lost scrapes, and short-lived certificates and CRLs | `test:helm-render` | [TST-06](#tst-06-promtool-never-evaluates-the-default-thresholds-of-the-renewal-expiration-and-error-alerts), [OBS-02](02-security-deployment-and-ci.md#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped), [OBS-03](02-security-deployment-and-ci.md#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them), [OBS-04](02-security-deployment-and-ci.md#obs-04-fixed-28-and-14-day-thresholds-raise-expiry-alerts-for-healthy-short-lived-certificates), [OBS-05](02-security-deployment-and-ci.md#obs-05-crlwarningdaysleft-7-keeps-crlneedsrefresh-firing-for-crls-that-are-refreshed-on-schedule) |
| 5 | Life cycle on a cluster: renew and delete a Secret, start without permissions, upgrade from the last stable chart and from version 3 | `test:e2e` | [TST-05](#tst-05-the-end-to-end-suite-never-renews-or-deletes-a-certificate-and-never-upgrades-the-chart), [DEP-11](02-security-deployment-and-ci.md#dep-11-upgrades-from-427-with-reused-values-fail-on-the-removed-secretsexportercache-block), [DEP-05](02-security-deployment-and-ci.md#dep-05-the-migration-hook-ignores-scheduling-settings-and-globalimageregistry-and-has-no-deadline) |
| 6 | Kubernetes protocol: several pages, an expired token, one GET per shared passphrase, events and filters for ConfigMaps, memory with cached Secrets | `test:unit` | [TST-02](#tst-02-no-test-serves-a-second-list-page-so-an-exporter-that-reads-only-the-first-page-passes-the-suite), [TST-07](#tst-07-added-and-modified-events-list-retries-filters-and-exposed-labels-of-configmaps-have-no-unit-test), [TST-03](#tst-03-both-guards-against-caching-every-secret-pass-when-the-source-caches-them), [BUG-20](01-bugs-and-correctness.md#bug-20-a-list-that-outlives-its-continue-token-starts-again-at-page-1), [PERF-04](04-architecture-and-maintainability.md#perf-04-every-full-list-sends-one-get-per-keystore-for-the-same-passphrase-secret) |
| 7 | Small keystores and certificates from other tools, committed with their expected content | `test:unit` | [TST-17](#tst-17-no-pkcs12-test-reads-a-key-archive-that-another-tool-wrote), [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole), [BUG-03](01-bugs-and-correctness.md#bug-03-one-certificate-refused-by-go-hides-every-other-certificate-of-a-jks-or-pkcs12-store), [BUG-04](01-bugs-and-correctness.md#bug-04-certificates-that-cryptox509-refuses-expose-no-expiration-date) |
| 8 | Every documented option reaches its source, and documented defaults do not change unnoticed | `test:unit` | [TST-04](#tst-04-unit-tests-do-not-check-that-most-options-of-the-configuration-file-reach-the-sources), [TST-12](#tst-12-documented-configuration-defaults-can-change-without-a-failing-test) |
| 9 | Documentation as input: render the values of the guides, and check the signature expressions, the admission policy, the systemd unit and the OpenShift example | `test:helm-examples`, `test:scripts`, release jobs | [DEP-07](02-security-deployment-and-ci.md#dep-07-the-digest-pinning-example-of-the-hardening-guide-renders-an-image-that-does-not-exist), [DEP-08](02-security-deployment-and-ci.md#dep-08-the-systemd-example-of-the-faq-cannot-read-the-lets-encrypt-certificates-that-it-is-configured-to-watch), [SEC-06](02-security-deployment-and-ci.md#sec-06-the-documented-signature-checks-accept-any-workflow-and-any-branch-of-the-repository), [SEC-07](02-security-deployment-and-ci.md#sec-07-the-documented-policy-controller-example-rejects-the-official-images), [DEP-09](02-security-deployment-and-ci.md#dep-09-selinux-blocks-the-hostpath-daemonsets-and-the-openshift-example-grants-an-scc-that-cannot-allow-the-access) |
| 10 | Two builds of one commit give the same digests | Release jobs | [CI-01](02-security-deployment-and-ci.md#ci-01-re-running-the-release-build-moves-published-version-tags-to-different-images) |
| 11 | Remaining gaps of priority P3 | As stated in the finding | [TST-08](#tst-08-unit-tests-do-not-cover-the-periodic-refresh-of-file-sources), [TST-09](#tst-09-unit-tests-do-not-assert-not_before-expired-and-most-location-labels-of-the-certificate-metrics), [TST-10](#tst-10-no-check-starts-the-default-scratch-image-before-it-is-published), [TST-11](#tst-11-the-cabundle-name-filter-test-passes-when-either-filter-is-ignored), [TST-13](#tst-13-the-tests-of-the-probe-and-pprof-listeners-pass-when-nothing-listens), [TST-14](#tst-14-api-error-counters-for-401-403-429-and-5xx-and-namespace-rules-with-a-value-have-no-test), [TST-15](#tst-15-chart-examples-and-valid-fixtures-pass-their-tests-although-a-template-guard-rejects-them), [TST-16](#tst-16-chart-checks-do-not-detect-writable-host-mounts-a-missing-security-context-or-a-wrong-role-binding), [TST-18](#tst-18-the-pkcs12-fuzz-target-never-reaches-the-decoder-and-no-fuzz-target-checks-a-property), [TST-19](#tst-19-four-unit-tests-pass-although-the-tested-behavior-is-broken-or-never-runs), [TST-20](#tst-20-some-e2e-helpers-accept-a-wrong-result-or-a-missing-metric-family), [TST-21](#tst-21-a-failing-schema-fixture-is-reported-only-as-a-count-without-its-name-or-the-missing-text) |

Steps 2, 3, 9 and 10 first need the corrections of the findings, because their tests describe the corrected behavior. The same applies to the tests of [OBS-02](02-security-deployment-and-ci.md#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped), [OBS-03](02-security-deployment-and-ci.md#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them), [OBS-04](02-security-deployment-and-ci.md#obs-04-fixed-28-and-14-day-thresholds-raise-expiry-alerts-for-healthy-short-lived-certificates) and [OBS-05](02-security-deployment-and-ci.md#obs-05-crlwarningdaysleft-7-keeps-crlneedsrefresh-firing-for-crls-that-are-refreshed-on-schedule) in step 4, of [DEP-05](02-security-deployment-and-ci.md#dep-05-the-migration-hook-ignores-scheduling-settings-and-globalimageregistry-and-has-no-deadline) in step 5, of [BUG-20](01-bugs-and-correctness.md#bug-20-a-list-that-outlives-its-continue-token-starts-again-at-page-1) and [PERF-04](04-architecture-and-maintainability.md#perf-04-every-full-list-sends-one-get-per-keystore-for-the-same-passphrase-secret) in step 6, and of [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole), [BUG-03](01-bugs-and-correctness.md#bug-03-one-certificate-refused-by-go-hides-every-other-certificate-of-a-jks-or-pkcs12-store) and [BUG-04](01-bugs-and-correctness.md#bug-04-certificates-that-cryptox509-refuses-expose-no-expiration-date) in step 7. The other tests can be added now. They pass on the present code or only change the test tooling.
