# Architecture, maintainability and performance

Structure, contracts between components, duplication, technical debt and performance. Functional defects are in [report 01](01-bugs-and-correctness.md), security and deployment defects in [report 02](02-security-deployment-and-ci.md). Priorities and statuses are defined in the [README](README.md#priorities-and-statuses). All references are to the audited commit, or to v4.2.7 where the text says so.

## Assessment

The structure is sound, and this audit does not recommend a redesign. The import graph has no cycle. `pkg/cert` depends on no other package of the project, the parsers depend only on it, and `pkg/registry` is the only place that turns bundles into series. The sources do not know each other. `cmd/x509-certificate-exporter/main.go` is the single place where configuration becomes objects.

The debt is concentrated in four places:

- `pkg/source/k8s/k8s.go` (1,458 lines) contains the LIST and WATCH protocol twice, see [ARC-03](#arc-03-the-list-and-watch-protocol-is-implemented-twice-once-for-secrets-and-once-for-configmaps). Every correction of the protocol has to be written and tested twice, for example those of [BUG-20](01-bugs-and-correctness.md#bug-20-a-list-that-outlives-its-continue-token-starts-again-at-page-1), [PERF-05](#perf-05-each-watch-expiry-causes-a-full-list-so-a-refreshinterval-above-one-hour-or-0s-has-almost-no-effect) and [OBS-21](02-security-deployment-and-ci.md#obs-21-x509_source_up-drops-to-0-during-every-planned-list-of-a-healthy-kubernetes-source).
- Several contracts exist only as conventions between the sources, the registry and `main.go`. The table below lists them.
- The registry keeps complete certificates and rebuilds identical labels for each series. This sets the memory limit of large installations, see [PERF-08](#perf-08-the-registry-keeps-full-certificates-and-rebuilds-identical-labels-for-every-series-of-a-scrape), [SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests) and [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop).
- Unit tests do not check that `main.go` passes most configured options to the sources, and they cover only 59.5 % of the statements of this package, see [TST-04](03-tests-and-coverage.md#tst-04-unit-tests-do-not-check-that-most-options-of-the-configuration-file-reach-the-sources).

## Contracts between components

| Contract | Where | State |
| --- | --- | --- |
| A bundle is identified by source name, kind, location and key | `pkg/registry/registry.go:77` | Enforced. `internal/config/config.go:423` refuses duplicate source names. Labels and format are not part of the identity |
| `Upsert` replaces the whole bundle, `Delete` removes it | `pkg/cert/cert.go:157` | Followed by all sources. The interface comment does not say that a bundle without items replaces a good one, which is the origin of [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert) |
| A parser never returns a Go error. Failures are entries of `Bundle.Errors` with a reason | `pkg/cert/cert.go:132` | Followed. The comment still describes an error result. A panic is not covered, see [ARC-01](#arc-01-a-panic-while-a-watched-object-is-parsed-ends-the-process-instead-of-being-recovered) |
| `Run` blocks until the context is canceled | `pkg/cert/cert.go:163` | The result differs: the caBundle source returns nil after a cancellation (`pkg/source/cabundle/cabundle.go:281`), the three other sources return `ctx.Err()`. `main.go` accepts both |
| A source calls `OnReady` exactly once | `internal/server/server.go:235` | By convention only. A source that never calls it keeps `/readyz` at 503, and a second call would count for another source. The success argument is ignored, see [OBS-18](02-security-deployment-and-ci.md#obs-18-the-default-readiness-probe-lets-a-rollout-replace-a-working-exporter-with-one-that-collects-nothing) |
| A source reports its health with `OnHealth` | `cmd/x509-certificate-exporter/main.go:706` | The meaning differs by source: files and kubeconfigs report the last scan, Kubernetes sources report that all watches are open. Neither says that the content could be decoded, see [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert) |
| Optional abilities of the sink are found by a type assertion | `pkg/source/internal/parse/parse.go:18`, `pkg/source/k8s/k8s.go:1261` | A sink without them loses parse durations or label updates without a message. This is documented for the first case only |
| client-go metrics belong to one registry for each process | `pkg/source/k8s/metrics.go:25` | `sync.Once` keeps the first registry. This also makes `pkg/source/k8s` the only source package that imports the concrete registry, although the comment at `pkg/source/k8s/k8s.go:178` calls it decoupled |

A short comment on `cert.Sink`, `cert.Source` and `server.Aggregate` would settle most of these points. They do not need new types.

## Capacity with the default limits

The chart sets 150 MiB and 1 CPU for the Deployment, and 40 MiB for each DaemonSet Pod. The figures come from containers with these limits and a simulated API server. A certificate has about 1 KB in DER form. The rows that name a finding come from the runs described there.

| Load | Scrapes | Peak memory | Result |
| --- | --- | --- | --- |
| 1,000 Secrets with one certificate | One after the first sync | 21 MiB | Stable |
| 5,000 Secrets with one certificate | One after the first sync | 74 MiB | Stable |
| 10,000 Secrets with one certificate | One after the first sync | 122 MiB | Stable |
| 2,500 Secrets with two certificates | Two in a row every 10 seconds, never at the same time | 120 MiB | Stable |
| 5,000 Secrets with two certificates | Two in a row every 10 seconds, never at the same time | 133 MiB | Stable |
| 10,000 Secrets with two certificates | Two in a row every 10 seconds, never at the same time | Above the limit | Killed before the first LIST ends |
| 1,000, 2,000, 5,000 or 10,000 certificates | 40, 10, 4 or 2 at the same time | Above the limit | Killed, see [SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests) |
| 500 certificates | 100 clients that do not read the answer | Above the limit | Killed, see [SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests) |
| 5 Secrets with 3,100 small certificates each | Regular | Above the limit | Killed at the first scrape, see [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop) |
| 16 Secrets with one CRL of 1 MB each | None needed | Above the limit | Killed, see [PERF-01](#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits) |
| DaemonSet Pod, 1,000 files with two certificates | Regular | 39 MiB | Stable, without reserve |
| DaemonSet Pod, 2,000 files with two certificates | Regular | Above the limit | Killed |
| DaemonSet Pod, one CRL of 4.1 MB | None needed | Above the limit | Killed, see [PERF-01](#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits) |
| DaemonSet Pod, one PEM file of 3 MB with 9,300 small certificates | Regular | Above the limit | Killed at the first scrape, see [SEC-04](02-security-deployment-and-ci.md#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources) |
| DaemonSet Pod, one directory with 400,000 empty files | None needed | Above the limit | Killed, see [PERF-02](#perf-02-a-directory-with-several-hundred-thousand-unrelated-files-exhausts-the-memory-limit-of-the-daemonset) |

The Go runtime uses the room below the limit before it collects, so the peak of a long run is higher than that of a single scrape and does not grow in proportion to the inventory. As a rule, the default Deployment serves about 10,000 certificates with one scrape at a time and about 7,000 when two scrapes can overlap, and a DaemonSet Pod about 2,000. The FAQ gives lower orders of magnitude ("mid-thousands" and "hundreds"), which are safe for up to two scrapes at a time, but it mentions neither simultaneous scrapes nor CRLs.

## Summary

| ID | Priority | Status | Finding |
| --- | --- | --- | --- |
| [ARC-01](#arc-01-a-panic-while-a-watched-object-is-parsed-ends-the-process-instead-of-being-recovered) | P3 | Reproduced | A panic while a watched object is parsed ends the process instead of being recovered |
| [ARC-02](#arc-02-automaxprocs-replaces-the-container-aware-default-of-the-go-runtime) | P3 | Architecture recommendation | automaxprocs replaces the container-aware default of the Go runtime |
| [ARC-03](#arc-03-the-list-and-watch-protocol-is-implemented-twice-once-for-secrets-and-once-for-configmaps) | P3 | Architecture recommendation | The LIST and WATCH protocol is implemented twice, once for Secrets and once for ConfigMaps |
| [ARC-04](#arc-04-some-error-reasons-can-never-be-reported-and-several-functions-and-attributes-have-no-user) | P3 | Code inspection | Some error reasons can never be reported, and several functions and attributes have no user |
| [PERF-01](#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits) | P2 | Reproduced | CRLs keep 7 to 9 times their size in memory and can exceed the default limits |
| [PERF-02](#perf-02-a-directory-with-several-hundred-thousand-unrelated-files-exhausts-the-memory-limit-of-the-daemonset) | P2 | Reproduced | A directory with several hundred thousand unrelated files exhausts the memory limit of the DaemonSet |
| [PERF-03](#perf-03-with-followsymlinkdirs-a-recursive-scan-of-directories-that-link-to-each-other-grows-factorially) | P3 | Reproduced | With `followSymlinkDirs`, a recursive scan of directories that link to each other grows factorially |
| [PERF-04](#perf-04-every-full-list-sends-one-get-per-keystore-for-the-same-passphrase-secret) | P3 | Reproduced | Every full LIST sends one GET per keystore for the same passphrase Secret |
| [PERF-05](#perf-05-each-watch-expiry-causes-a-full-list-so-a-refreshinterval-above-one-hour-or-0s-has-almost-no-effect) | P3 | Reproduced | Each WATCH expiry causes a full LIST, so a `refreshInterval` above one hour or `0s` has almost no effect |
| [PERF-06](#perf-06-with-namespace-label-filters-each-new-namespace-triggers-a-cluster-wide-list) | P3 | Reproduced | With namespace label filters, each new namespace triggers a cluster-wide LIST |
| [PERF-07](#perf-07-the-crdconversion-option-keeps-full-crd-schemas-in-memory-although-the-values-call-it-cheap) | P3 | Reproduced | The `crdConversion` option keeps full CRD schemas in memory although the values call it cheap |
| [PERF-08](#perf-08-the-registry-keeps-full-certificates-and-rebuilds-identical-labels-for-every-series-of-a-scrape) | P3 | Architecture recommendation | The registry keeps full certificates and rebuilds identical labels for every series of a scrape |

## Architecture and maintainability

### ARC-01: A panic while a watched object is parsed ends the process instead of being recovered

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `cmd/x509-certificate-exporter/main.go:311` (The only recover for sources. It covers the goroutine that calls Run)
- `pkg/source/k8s/k8s.go:402` (Secrets are parsed in this goroutine)
- `pkg/source/k8s/k8s.go:408`
- `pkg/source/cabundle/cabundle.go:257` (Informer handlers run in client-go goroutines, which panic again after logging)
- `pkg/source/internal/parse/parse.go:17` (Shared entry point of all parsers: the place for the recover)
- `docs/metrics.md:692`
- `pkg/source/k8s/k8s.go:336` in v4.2.7 (Same structure)

**Trigger:** A parser or one of its dependencies panics on the content of a Secret, a ConfigMap or a CA bundle. No such input is known in this version.

**Expected:** The panic is logged and counted in `x509_panic_total`, as documented. Only the affected object is reported as failed, and the source continues.

**Observed:** The Kubernetes source parses objects in goroutines started with `sync.WaitGroup.Go`, which panics again, so the process ends with a stack trace. The caBundle source parses in informer handlers, where client-go also panics again by default. The file and kubeconfig sources parse in the recovered goroutine: the process survives, but the whole source stops until the next restart.

**Impact:** A single object that triggers a parser defect puts the Pod into a restart loop, because the first LIST reads the same object again. All sources of the Pod are lost and `x509_panic_total` can never report the cause for Kubernetes and caBundle sources.

**Evidence:** A test ran both source types with a parser that panics on the first object. File source: one panic counted, `Run` ended, the second file was never published. Kubernetes source: the test process ended with `panic: simulated parser defect [recovered, repanicked]` below `sync.(*WaitGroup).Go`. With a `recover` in the shared parse helper, both sources stay active, publish the second object and count the panic, and the tests of all source packages pass. The other goroutines (directory walk, watch tracking, memory reporter, HTTP servers) do not parse certificate data.

**Reproduction:**

Give `k8s.New` a rule with a `cert.FormatParser` whose `Parse` method panics for one Secret of a fake clientset, wrap `Run` in the same deferred `recover` as `runSource`, and run it as a Go test. The test binary ends with the panic instead of reaching the deferred function. The same stub in a file source is recovered.

**Fix:** Recover in `parse.Bundle`, return a bundle error with a dedicated reason such as `parser_panic`, and increment `x509_panic_total` through an optional interface of the sink, as `ObserveParse` does. Log this reason at ERROR with the object name, because bundle errors are only logged at debug level. Keep the outer `recoverPanic` as a last resort. It is also the only protection for the YAML parser of the kubeconfig source, which runs outside this helper and has a known panic, see [BUG-28](01-bugs-and-correctness.md#bug-28-an-unfixed-panic-in-the-archived-yaml-parser-stops-a-kubeconfig-source-until-restart). Stack overflow and out-of-memory conditions cannot be recovered.

**Regression test:** Table test over the file, kubernetes and caBundle sources with a parser that panics for one object. The caBundle source holds a concrete PEM parser (`pkg/source/cabundle/cabundle.go:152`), so first give this field the type `cert.FormatParser`. Assert that `Run` is still active, that the other object is published and that the panic counter is 1.

**Related:** [BUG-28](01-bugs-and-correctness.md#bug-28-an-unfixed-panic-in-the-archived-yaml-parser-stops-a-kubeconfig-source-until-restart), [ARC-03](#arc-03-the-list-and-watch-protocol-is-implemented-twice-once-for-secrets-and-once-for-configmaps).

### ARC-02: automaxprocs replaces the container-aware default of the Go runtime

**P3** · Architecture recommendation · Already in v4.2.7 · Fix: local change

**References:**

- `cmd/x509-certificate-exporter/main.go:141` (No longer true: Go reads the CPU limit of the cgroup since 1.25)
- `cmd/x509-certificate-exporter/main.go:144`
- `go.mod:3`
- `go.mod:15`

**Trigger:** Every start under a CPU limit, such as the chart default of 1 CPU.

**Expected:** The runtime derives GOMAXPROCS from the limit and follows later changes, as Go does by default for a module that requires Go 1.27.

**Observed:** With limits of 0.1, 1 and 2.5 CPUs the runtime chooses 2, 2 and 3, and automaxprocs then sets 1, 1 and 2. The explicit call also turns off the automatic update.

**Impact:** After an in-place change of the CPU limit, the exporter keeps the old value until it restarts. A direct dependency, an outdated comment and one log line remain for a function that the toolchain provides.

**Evidence:** A small program in a container whose limit was raised from 1 to 4 CPUs changed GOMAXPROCS from 2 to 4 without automaxprocs and stayed at 1 with it. Scrapes of 5,000 certificates with a limit of 1 CPU took 0.17 to 0.38 s in both variants.

**Fix:** Remove `go.uber.org/automaxprocs` and its call, and log `runtime.GOMAXPROCS(0)` if the value is useful. Keep automemlimit, because the runtime does not derive GOMEMLIMIT from the cgroup.

**Regression test:** Not needed. `go mod tidy` and the existing tests are sufficient.

### ARC-03: The LIST and WATCH protocol is implemented twice, once for Secrets and once for ConfigMaps

**P3** · Architecture recommendation · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/k8s/k8s.go:518`
- `pkg/source/k8s/k8s.go:776`
- `pkg/source/k8s/k8s.go:579`
- `pkg/source/k8s/k8s.go:827`
- `pkg/source/k8s/k8s.go:656`
- `pkg/source/k8s/k8s.go:877`
- `pkg/source/cabundle/cabundle.go:453` (The name matcher is also copied)

**Trigger:** Any change of pagination, backoff, resynchronization or error accounting, for example for an expired WATCH.

**Expected:** One implementation with a typed list function, watch function and object handler.

**Observed:** After the types are renamed, the run loops are identical (45 code lines), the list functions differ in 3 lines and the watch loops only in the reference queue of Secrets: 151 of 154 ConfigMap lines have an identical counterpart.

**Impact:** Each correction of the protocol must be written twice, and the ConfigMap copy is tested less: its run loop has 67 % statement coverage, against 90 % for Secrets.

**Evidence:** Line comparison after renaming, and coverage of the existing tests. A prototype with one generic type replaced the six functions, removed about 190 lines, left the public API of the package unchanged and passed the tests of the package and of the command with the race detector, after the calls to the replaced functions were adapted.

**Fix:** Extract a generic direct watch with list, watch and handler functions and an optional reference queue, in the same change as the next protocol fix. Move `matchGlob` to a shared internal package. A further split of the package is not needed.

**Regression test:** Run the existing LIST and WATCH tests as one table over both resources.

**Related:** [BUG-20](01-bugs-and-correctness.md#bug-20-a-list-that-outlives-its-continue-token-starts-again-at-page-1), [TST-01](03-tests-and-coverage.md#tst-01-kubernetes-source-tests-fail-at-random-because-a-test-does-not-wait-for-the-previous-source-to-stop), [TST-07](03-tests-and-coverage.md#tst-07-added-and-modified-events-list-retries-filters-and-exposed-labels-of-configmaps-have-no-unit-test), [ARC-04](#arc-04-some-error-reasons-can-never-be-reported-and-several-functions-and-attributes-have-no-user), [PERF-05](#perf-05-each-watch-expiry-causes-a-full-list-so-a-refreshinterval-above-one-hour-or-0s-has-almost-no-effect).

### ARC-04: Some error reasons can never be reported, and several functions and attributes have no user

**P3** · Code inspection · Already in v4.2.7 · Fix: several components

**References:**

- `pkg/cert/reason.go:67` (Never emitted, but starts at zero for each source)
- `pkg/cert/reason.go:71` (Never emitted)
- `pkg/cert/reason.go:73` (Only emitted for the API client, never for a bundle source)
- `pkg/source/file/file.go:295` (Written, never read: one map per file)
- `pkg/source/k8s/k8s.go:1433` (Unreachable: a direct WATCH delivers typed objects)
- `pkg/cert/cert.go:91` (Computed by four different classifiers, no consumer)
- `internal/config/config.go:672`
- `internal/server/server.go:39`

**Trigger:** Reading the reason list, or maintenance of these packages.

**Expected:** A reason that starts at zero can occur, and stored values have a reader.

**Observed:** `api_error` and `parse_timeout` have no user outside the reason list, and `rate_limited` cannot increase for a bundle source, so each source exports three constant series. `config.SourcePaths`, `log.Timed`, `Readiness.Reset`, `fileglob.MustCompile` and `(*fileglob.Error).Error` are not reachable from the command. `Item.Role` has no reader, and a self-signed CA is `ca` in PEM, DER and trust stores but `intermediate` in keystore chains (`pkcs12` and `jks`).

**Impact:** An alert on `parse_timeout` never fires, which gives false confidence. The remaining items are small maintenance costs.

**Evidence:** `deadcode` for the command package, a search for each identifier, and a comparison of the four classifiers. `api_error` and `parse_timeout` are also missing from the reason table of the documentation.

**Fix:** Remove the three reasons from the zero series of bundle sources, and the unused internal functions, the `pattern` attribute, the field `hasWildcard` (`pkg/fileglob/fileglob.go:55`, written but never read) and the unreachable branches. Emit `parse_timeout` if a time limit for parsers is added. Deprecate `Role` and `MustCompile` instead of removing them, because their packages are public. Keep `(*fileglob.Error).Error`, which makes this public type an `error`.

**Regression test:** Assert that every reason in `BundleReasons` appears in the documented reason table.

**Related:** [ARC-03](#arc-03-the-list-and-watch-protocol-is-implemented-twice-once-for-secrets-and-once-for-configmaps).

## Performance and scaling

### PERF-01: CRLs keep 7 to 9 times their size in memory and can exceed the default limits

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/cert/der/der.go:60` (builds one object per revoked entry, twice)
- `pkg/cert/der/der.go:61` (the bundle keeps the complete list)
- `pkg/cert/pem/pem.go:85` (same call for PEM)
- `chart/values.yaml:598` (default limit of the hostPath DaemonSets)
- `pkg/registry/labels.go:415` (the registry reads only the number, the issuer, the two dates and the raw bytes)

**Trigger:** A watched file or Secret contains a CRL with many revoked certificates. Public examples in December 2026: a DigiCert TLS CA with 246,770 entries (9.3 MB) and two CAs of the US Department of Defense with 76,910 entries (3.0 MB) and 615,076 entries (23 MB). All three are published in DER. The chart reads node files as PEM only, so its DaemonSets are concerned when the list was converted to PEM. A standalone exporter with `formats: [der]` reads it directly. In Secrets, 16 objects with one PEM CRL of 1 MB each are enough.

**Expected:** The metrics need only the header of the CRL and its number, so memory stays close to the file size.

**Observed:** `x509.ParseRevocationList` fills `RevokedCertificateEntries` and the deprecated `RevokedCertificates`. The bundle keeps 7 to 9 times the file size (210 to 345 bytes per entry), and parsing allocates about 25 to 35 times the file size in total. With the default limit of 40 MiB, a CRL of 4.1 MB or more gets the container killed at every start, and one of 3.0 MB in 3 of 7 starts. With 150 MiB, the 9.3 MB list works and uses 130 MiB.

**Impact:** One large CRL in a watched file stops all certificate monitoring of that DaemonSet Pod until the limit is raised. For the Secret source, a user who may create Secrets in one namespace can cause this on purpose, as in [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop).

**Evidence:** Retained heap after parsing: 25.7 MB for the 3.0 MB list, 68.8 MB for the 9.3 MB list, 212 MB for the 23 MB list. Container runs with `--memory 40m` and one CPU, three per case: 4.1 MB (150,000 generated entries) killed 3 of 3, 9.3 MB killed 3 of 3, 2.7 MB (100,000 entries) and 3.3 MB (80,000 entries with a reason code) survive 3 of 3. Secrets on Kubernetes 1.37.4 with the default values: 14 `kubernetes.io/tls` Secrets whose `tls.crt` holds a CRL with 36,000 minimal entries (1 MB) survive, and 16 end in `OOMKilled` and `CrashLoopBackOff` without any scrape. Standard library: `crypto/x509/parser.go` of Go 1.27.5, lines 1329 and 1335.

**Reproduction:**

```bash
d=$(mktemp -d); chmod 755 "$d"
cat > "$d/gen.go" <<'G'
package main

import (
    "crypto/ed25519"
    "crypto/rand"
    "crypto/x509"
    "encoding/pem"
    "math/big"
    "os"
    "time"
)

func main() {
    _, key, _ := ed25519.GenerateKey(rand.Reader)
    ca := &x509.Certificate{KeyUsage: x509.KeyUsageCRLSign, SubjectKeyId: []byte{1}}
    list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(240 * time.Hour)}
    for i := int64(0); i < 200000; i++ {
        list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(1<<60 + i), RevocationTime: time.Now()})
    }
    der, _ := x509.CreateRevocationList(rand.Reader, list, ca, key)
    pem.Encode(os.Stdout, &pem.Block{Type: "X509 CRL", Bytes: der})
}
G
go run "$d/gen.go" > "$d/list.crl"; stat -c '%s bytes' "$d/list.crl"
CGO_ENABLED=0 go build -o "$d/exporter" ./cmd/x509-certificate-exporter
echo 'sources: [{kind: file, name: f, paths: ["/w/*.crl"], formats: [pem]}]' > "$d/c.yaml"; chmod a+r "$d"/*
for limit in 40m 150m; do
  docker run -d --name crl-test --memory $limit --memory-swap $limit --cpus 1 -v "$d:/w:ro" --entrypoint /w/exporter alpine:3.24 --config /w/c.yaml > /dev/null
  sleep 8; echo "$limit: $(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}} oomKilled={{.State.OOMKilled}}' crl-test)"; docker rm -f crl-test > /dev/null
done
rm -rf "$d"
```

With this list, the container ends with `exited exit=137 oomKilled=true` under 40 MiB and keeps running under 150 MiB.

**Fix:** Read the header (version, issuer, dates, extensions) with `cryptobyte` and step over `revokedCertificates` without decoding it. A prototype of about 100 lines parses the same lists in 0.1 ms, keeps the 9.3 MB list at 28 MiB under the 40 MiB limit, passes the existing DER tests, and also accepts version 1 lists. Setting the two slices to nil after parsing is not enough: retained memory drops to zero, but the container is still killed during parsing. `cert.RevocationItem` is a public type, so document that its CRL no longer lists the entries. Make this change together with [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop), because a limit on the number of objects does not bound the memory of a CRL.

**Regression test:** Parse a generated CRL with 100,000 entries and assert that both the total allocation during parsing and the retained heap stay below twice the input size, in the DER and PEM parsers.

**Priority:** A CRL of this size in a watched path is unusual, the failure is loud (the container restarts with `OOMKilled`), and a higher memory limit avoids it, so the defect alone is not P1. The deliberate case with Secrets is a second way to [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop) and must be corrected with it. It is not P3 because it stops all monitoring of the Pod with the chart defaults.

**Related:** [BUG-09](01-bugs-and-correctness.md#bug-09-bytes-after-the-first-crl-in-a-der-file-or-pem-block-are-ignored-without-an-error), [BUG-10](01-bugs-and-correctness.md#bug-10-the-der-parser-reports-a-refused-crl-as-a-malformed-certificate-and-refuses-version-1-crls), [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop), [SEC-04](02-security-deployment-and-ci.md#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources).

### PERF-02: A directory with several hundred thousand unrelated files exhausts the memory limit of the DaemonSet

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/fileglob/fileglob.go:468` (loads the complete listing)
- `chart/values.yaml:598`
- `chart/values.yaml:702` (recursive patterns reach application data)

**Trigger:** A `**` pattern reaches a directory with several hundred thousand entries, for example the session or cache directory of an application in a Pod volume. None of the files needs to match. A Pod can also create them on purpose in its `emptyDir` when the documented Pod volume pattern is used, and empty files are enough.

**Expected:** Memory use depends on the files that match, not on unrelated names.

**Observed:** The complete listing is loaded and sorted before the names are compared with the pattern. With the chart's 40 MiB limit and one CPU, 200,000 entries take about one second per scan and 400,000 end in an OOM kill during the first scan.

**Impact:** The exporter of that node restarts in a loop because of files that it does not select, and the node's certificates are not monitored.

**Evidence:** A container with the chart's limits and a disk-backed volume, with names of about 30 characters: 100,000 and 200,000 entries reached a peak of 38 MiB, and 400,000 gave `OOMKilled` with exit code 137. The result is the same for empty files with short names in a directory laid out like an `emptyDir`, with the pattern `pods/**/*.crt`.

**Reproduction:**

Needs Go and Docker. The files are created in a Docker volume, which the recipe deletes.

```bash
d=$(mktemp -d); chmod 755 "$d"; v=x509-many-files
CGO_ENABLED=0 go build -o "$d/exporter" ./cmd/x509-certificate-exporter
echo 'sources: [{kind: file, name: f, paths: ["/pods/**/*.crt"], formats: [pem]}]' > "$d/c.yaml"; chmod a+r "$d/c.yaml"
for n in 100000 400000; do
  docker run --rm -v $v:/pods alpine:3.24 sh -c "mkdir -p /pods/a/volumes/x && cd /pods/a/volumes/x && seq $n | xargs touch"
  docker run -d --name $v --memory 40m --memory-swap 40m --cpus 1 -v $v:/pods:ro -v "$d:/w:ro" \
    --entrypoint /w/exporter alpine:3.24 --config /w/c.yaml > /dev/null
  sleep 8; echo "$n empty files: $(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}} oomKilled={{.State.OOMKilled}}' $v)"
  docker rm -f $v > /dev/null
done
docker volume rm $v > /dev/null; rm -rf "$d"
```

The exporter runs with 100,000 files and ends with `exited exit=137 oomKilled=true` with 400,000.

**Fix:** Read the directory in batches, for example `ReadDir(1024)`, and keep only entries that match a pattern or can lead to a match. `DirEntry.Type()` is sufficient to drop regular files whose name does not match, without an `Lstat`. Sort the entries that remain. The correction of [SEC-04](02-security-deployment-and-ci.md#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources) does not help here, because none of these files is opened.

**Regression test:** Walk a directory with 200,000 unrelated files and one certificate with a `**` pattern, and assert a bound on the allocated memory, for example through `runtime.MemStats`.

**Priority:** It needs a recursive pattern and an unusual directory, and a higher memory limit or a narrower pattern avoids it. Below the documented Pod volume pattern, however, any Pod can create this directory on purpose and stop the monitoring of its node, as in [SEC-04](02-security-deployment-and-ci.md#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources).

**Related:** [SEC-04](02-security-deployment-and-ci.md#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources), [DEP-02](02-security-deployment-and-ci.md#dep-02-the-documented-pod-volume-pattern-keeps-x509_source_up-at-0-when-a-pod-has-a-private-data-directory), [PERF-03](#perf-03-with-followsymlinkdirs-a-recursive-scan-of-directories-that-link-to-each-other-grows-factorially).

### PERF-03: With `followSymlinkDirs`, a recursive scan of directories that link to each other grows factorially

**P3** · Reproduced · New since v4.2.7 · Fix: local change

**References:**

- `pkg/fileglob/fileglob.go:613` (only the ancestors of a path stop the walk)
- `pkg/fileglob/fileglob.go:583` in v4.2.7 (Visited each directory once)
- `docs/metrics.md:86` (documents aliases, not the growth)

**Trigger:** A configuration file sets `followSymlinkDirs: true` and uses a `**` pattern over sibling directories that contain links to each other. A user who can write in a watched directory can create them.

**Expected:** The work stays in proportion to the number of directories and links, or a limit ends the walk with an error.

**Observed:** Every path that does not repeat a directory is walked, and each one exports the certificate as a separate file. The number of paths grows with the factorial of the number of directories.

**Impact:** A few directories are enough for a long scan, high CPU use and thousands of duplicate series from one certificate. Simple aliases such as `current -> v2` give one additional path per link, as documented.

**Evidence:** One certificate below fully linked directories: 7 directories took 0.6 seconds and gave 1,957 series, 8 took 5.7 seconds and gave 13,700 series. v4.2.7 needed at most 1 ms and gave one series in each case. Forty directories that only link to the first one gave 40 series in 3 ms.

**Fix:** Keep the documented aliases, which need the ancestor check, and add a budget: a maximum number of directories visited per scan, or of directory links followed in one path. When the budget is exhausted, end the walk with a `walk_error` that names the limit, and document it next to the option.

**Regression test:** Walk eight fully linked directories and assert that the walk ends below a fixed number of `ReadDir` calls and reports the limit. Keep the existing alias cases as a control.

**Related:** [PERF-02](#perf-02-a-directory-with-several-hundred-thousand-unrelated-files-exhausts-the-memory-limit-of-the-daemonset).

### PERF-04: Every full LIST sends one GET per keystore for the same passphrase Secret

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/source/k8s/k8s.go:999` (The map of resolved references lives for one keystore Secret)
- `pkg/source/k8s/passphrase.go:60` (One GET for each entry that this map does not hold)
- `pkg/source/k8s/k8s.go:609` (The GET runs inside the pagination loop, between two LIST pages)
- `pkg/source/k8s/k8s.go:681` (The WATCH is closed and the source reports itself down during a repeated LIST)
- `docs/faq.md:91` (True for rotations seen by the WATCH, not for a LIST)

**Trigger:** A `pkcs12` or `jks` rule with `passphraseSecretRef`, and many keystore Secrets that point at the same passphrase Secret. No rate limit setting is needed, because the client is limited to 5 requests per second by default.

**Expected:** One LIST pass reads each referenced Secret once, as the FAQ describes for rotations.

**Observed:** Each keystore causes its own GET, one after the other. A pass over N keystores takes about N/5 seconds. During a repeated pass the WATCH is closed and `x509_source_up` is 0, and this happens at every scheduled LIST and after every WATCH expiry.

**Impact:** 300 keystores take one minute per pass instead of less than one second. During the first pass `/readyz` answers 503, and later passes delay the detection of changes. From roughly 1,500 keystores a pass lasts more than five minutes, so the critical `SourceDown` alert can fire at each repeated LIST. Such long passes also risk the expiry of the continue token. Raising `kubeApiRateLimits` is a workaround.

**Evidence:** Kubernetes 1.37.4 with 300 keystore Secrets (`.p12`) and one shared reference: the API server counted 600 GET requests on Secrets for two LIST passes, each pass took 59.2 s, `/readyz` answered 503 for the first 59 s, and `x509_source_up` was 0 for 60 s during the scheduled LIST. The duration matches (300 GETs + 6 pages - 10 burst) / 5 per second. A prototype that shares successful reads between the keystores of one pass needed 1 GET and 0.47 s on the same cluster, and the existing tests of the package pass with it.

**Reproduction:**

Run in a checkout of the tag. The test uses the fake clientset and fails with 100 GET requests:

```sh
cat > pkg/source/k8s/zz_shared_ref_test.go <<'EOF'
package k8s

import (
    "fmt"
    "regexp"
    "testing"

    corev1 "k8s.io/api/core/v1"
    "k8s.io/client-go/kubernetes/fake"

    "github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

func TestSharedReferenceReadOncePerList(t *testing.T) {
    secret := func(name, key string) *corev1.Secret {
        s := &corev1.Secret{Data: map[string][]byte{key: {1}}}
        s.Namespace, s.Name = "ns", name
        return s
    }
    client := fake.NewSimpleClientset(secret("vault", "pass"))
    for i := range 100 {
        _ = client.Tracker().Add(secret(fmt.Sprintf("store-%d", i), "a.jks"))
    }
    src := New(Options{Name: "x", Client: client, SecretRules: []SecretTypeRule{{
        KeyRe: regexp.MustCompile(`\.jks$`), Parser: &recordingParser{format: cert.FormatJKS},
        JksPassphraseSecretRef: &PassphraseSecretRef{Name: "vault", Key: "pass"},
    }}}, nopLogger())
    _, _ = src.listSecretPages(t.Context(), &fakeSink{})
    gets := 0
    for _, a := range client.Actions() {
        if a.Matches("get", "secrets") {
            gets++
        }
    }
    if gets != 1 {
        t.Fatalf("one LIST pass sent %d GET requests for the same Secret, want 1", gets)
    }
}
EOF
go test ./pkg/source/k8s -run TestSharedReferenceReadOncePerList
rm pkg/source/k8s/zz_shared_ref_test.go
```

**Fix:** Correct [BUG-21](01-bugs-and-correctness.md#bug-21-kubeapiratelimitsenabled-false-still-limits-the-client-to-5-requests-per-second) first: without the client rate limit, most of the delay disappears. Then keep one map of resolved references for the duration of a LIST pass and consult it in `referenceReads.resolve` before sending a GET. Drop it when the pass ends, so that Secret contents are still never cached. Store successful reads and `NotFound` answers; without the second, a namespace that has no passphrase Secret still costs one GET per keystore. Do not store other failures, otherwise one temporary error marks every keystore as unreadable and `TestSharedPassphraseGETRecovery` fails. Do not reuse the per-Secret `reads` map for this, because its keys are registered as dependencies of the keystore.

**Regression test:** LIST with 100 keystores that share one reference, once with the passphrase Secret and once without it: assert exactly one GET per pass. The test of the reproduction fails at this tag and passes with the correction.

**Related:** [BUG-20](01-bugs-and-correctness.md#bug-20-a-list-that-outlives-its-continue-token-starts-again-at-page-1), [BUG-21](01-bugs-and-correctness.md#bug-21-kubeapiratelimitsenabled-false-still-limits-the-client-to-5-requests-per-second), [OBS-21](02-security-deployment-and-ci.md#obs-21-x509_source_up-drops-to-0-during-every-planned-list-of-a-healthy-kubernetes-source).

### PERF-05: Each WATCH expiry causes a full LIST, so a `refreshInterval` above one hour or `0s` has almost no effect

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/k8s/k8s.go:723` (A normal end of the stream requests a new LIST)
- `pkg/source/k8s/k8s.go:736` (Resuming from the last bookmark is excluded on purpose)
- `pkg/source/k8s/k8s.go:660` (The WATCH options leave the duration to the API server)
- `chart/values.yaml:464`
- `docs/faq.md:105` (An uninterrupted WATCH ends after at most one hour)
- `docs/migration-v3-to-v4.md:462` (The same paragraph documents the LIST on reconnection)

**Trigger:** Any Kubernetes source on an API server with default flags, without any error or change in the cluster.

**Expected:** When the API server ends a WATCH normally, the client opens it again from the last resource version that it received, as the client-go reflector does, and lists again only after a 410 error or at the configured interval. At least, the documentation states the real maximum period.

**Observed:** The API server ends every WATCH without `timeoutSeconds` after 30 to 60 minutes, and the source answers with a full LIST. The default timer of one hour therefore never fires first, and `24h` and `0s` cause the same requests as `1h`. The only trace is a debug message, because normal closures leave `x509_kube_watch_resyncs_total` unchanged, as documented.

**Impact:** Operators of large clusters who set `0s` or a long interval to remove periodic load still get about 32 full LISTs per day and per replica. With 10,000 matching Secrets each LIST takes about 38 s at the default client rate, and `x509_source_up` is 0 during that time. Smaller clusters hardly notice.

**Evidence:** k8s.io/apiserver v0.37.4, pkg/endpoints/handlers/get.go line 276 computes the timeout as `minRequestTimeout * (rand + 1)`, and pkg/server/config.go line 454 sets 1800 seconds. On Kubernetes 1.37.4 with `--min-request-timeout=60`, a source with `refreshInterval: 0s` and 5,000 unchanged Secrets completed 7 full LISTs in 12 minutes, one after each of the 6 closures. On the same server a WATCH opened from the last bookmark after such a closure delivered a Secret that was created in between.

**Fix:** Keep the latest resource version from events and bookmarks and open the next WATCH from it after a normal closure. List again only after a 410 answer or error event, a failed start, a namespace selection change or the refresh timer. The timer must then run across several WATCHes, because it currently starts again with each of them. If the present behavior stays, state in `chart/values.yaml`, `chart/README.md.gotmpl` and the FAQ that a full LIST happens at least every 30 to 60 minutes.

**Regression test:** Fake client whose WATCH sends a bookmark and closes after more than `WatchFlapThreshold`: assert that the next request is a WATCH from the bookmark's resource version, that no LIST is sent with `DisablePeriodicResync`, that a 410 answer does cause a LIST, and that the refresh timer still fires after several closures.

**Related:** [OBS-21](02-security-deployment-and-ci.md#obs-21-x509_source_up-drops-to-0-during-every-planned-list-of-a-healthy-kubernetes-source), [ARC-03](#arc-03-the-list-and-watch-protocol-is-implemented-twice-once-for-secrets-and-once-for-configmaps), [PERF-06](#perf-06-with-namespace-label-filters-each-new-namespace-triggers-a-cluster-wide-list).

### PERF-06: With namespace label filters, each new namespace triggers a cluster-wide LIST

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/k8s/k8s.go:1417` (Both resources are listed again in full)
- `pkg/source/k8s/k8s.go:1416`
- `docs/migration-v3-to-v4.md:468` (Documented behavior)
- `chart/templates/prometheusrule.yaml:59`

**Trigger:** `includeNamespaceLabels` or `excludeNamespaceLabels` is set. With exclusions only, every created namespace enters the selection.

**Expected:** A new namespace costs a LIST of that namespace. The existing WATCH, which already covers it, stays open.

**Observed:** Each namespace that enters the selection closes the WATCHes and starts a complete paginated LIST of Secrets and ConfigMaps. Several namespaces that arrive during one LIST cause one more LIST, but nothing spaces the passes. If namespaces keep arriving faster than a LIST completes, the passes follow each other without a pause and `x509_source_up` stays 0.

**Impact:** API traffic grows with the size of the cluster times the number of created namespaces. On platforms that create several namespaces per minute (preview environments, CI) with thousands of matching objects, the critical `SourceDown` alert can fire although the data is current. With 1,000 matching Secrets a pass takes 2 to 4 s, so ordinary clusters see only short dips.

**Evidence:** Kubernetes 1.37.4, 5,000 TLS Secrets, `excludeLabels`, default client rate. One new namespace: one LIST of 101 pages, 18 s with `x509_source_up` at 0. One namespace every 15 s: 21 consecutive LISTs of about 20 s, and the gauge was 0 in every sample (one per second) for 7 minutes, longer than the 5 minutes of `SourceDown`. It returned to 1 when the namespaces stopped.

**Fix:** List only the new namespace with the same selectors and process the result in the worker that owns the WATCH, which stays open and delivers later events of that namespace. As a smaller step, wait a few seconds to group several namespaces. Removing the default client rate limit shortens each pass by more than an order of magnitude.

**Regression test:** Label filter with objects in several namespaces: add a namespace and assert that the only new LIST is scoped to it, that no second WATCH is opened and that its Secrets are published.

**Related:** [BUG-21](01-bugs-and-correctness.md#bug-21-kubeapiratelimitsenabled-false-still-limits-the-client-to-5-requests-per-second), [OBS-21](02-security-deployment-and-ci.md#obs-21-x509_source_up-drops-to-0-during-every-planned-list-of-a-healthy-kubernetes-source), [PERF-05](#perf-05-each-watch-expiry-causes-a-full-list-so-a-refreshinterval-above-one-hour-or-0s-has-almost-no-effect).

### PERF-07: The `crdConversion` option keeps full CRD schemas in memory although the values call it cheap

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/cabundle/cabundle.go:243` (The informer caches complete CRDs)
- `pkg/source/internal/kubeinformer/watch.go:80` (No transform is set)
- `chart/values.yaml:524`
- `docs/examples/cabundles-opt-in.values.yaml:31`
- `chart/values.yaml:212` (Default limit)
- `pkg/source/cabundle/cabundle.go:259` in v4.2.7 (Same behavior)

**Trigger:** `cabundlesExporter.resources.crdConversion: true` on a cluster with several large operator suites, with the default memory limit of 150 MiB.

**Expected:** Memory grows with the number of conversion CA bundles, as the comment in the values file suggests.

**Observed:** The informer keeps every CRD with its OpenAPI schemas, at roughly 6 to 10 MiB of memory in total for each MB of CRD JSON. The size of the schemas matters, not the number of CRDs: 352 CRDs of 4.1 MB use 41 MiB, while 213 CRDs of 15.3 MB use 133 MiB. 445 CRDs of 26.9 MB are OOM-killed at start.

**Impact:** From about 15 MB of CRDs, little of the default limit remains for the Secret metrics of the same Pod. Above about 27 MB the Pod enters a restart loop when the option is enabled. The documentation gives no hint of the cost.

**Evidence:** Measured with published CRDs and a test API server that uses the real serializers, in a container with 150 MiB and 1 CPU. The CRDs of 20 common projects (232 CRDs, 11.5 MB) use 88 MiB, 500 CRDs of 24.3 MB use 140 MiB, and the same 232 CRDs together with 2,000 Secrets and two simultaneous scrapes use 132 MiB. v4.2.7 uses 93 MiB for the 232 CRDs and is also killed at 445.

**Reproduction:**

Serve the published CRD manifests of common operators from a test API server, start the exporter with only a caBundle source for CRD conversion in a container with `--memory 150m`, and read `memory.peak` of the cgroup. Repeat with an informer transform.

**Fix:** Set an informer transform that keeps the type, name, UID, resource version, labels and `spec.conversion`. In a prototype this lowered the 232 CRDs from 88 to 49 MiB and kept the 445 CRDs at 98 MiB with streaming lists. API servers without streaming lists return one complete response that is decoded first, so that case is still OOM-killed. Therefore also correct both texts that call the option cheap and state the memory cost per MB of CRDs.

**Regression test:** Start the CRD informer with a fake clientset and a CRD that has a schema. Assert that the cached object has no `spec.versions` while the CA bundle and the labels are exported.

**Related:** [SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests).

### PERF-08: The registry keeps full certificates and rebuilds identical labels for every series of a scrape

**P3** · Architecture recommendation · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/registry/collector.go:300` (Builds the label pairs of the same certificate again for each series)
- `pkg/registry/registry.go:135` (Keeps complete certificates)
- `pkg/source/file/file.go:96` (The cache of the file source keeps them too, but only uses the source reference)
- `chart/values.yaml:212`
- `chart/values.yaml:598`

**Trigger:** Several thousand certificates under the default limits of the chart, or several scrapes at the same time.

**Expected:** The exporter keeps and allocates what it exports: names, serial number, dates and a fingerprint.

**Observed:** Each certificate retains about 3.3 KB in the registry, where a record with only the exported data needs about 0.8 KB. One scrape allocates about 8 KB and 190 objects per certificate, and a gathered snapshot holds 6.2 KB per certificate, although the two default series have identical labels.

**Impact:** A single scrape of 5,000 certificates needs 28 MiB on top of the 46 MiB used after the first sync, and each further simultaneous one 35 to 41 MiB. The default limit still serves 10,000 Secrets with one certificate each, at 122 MiB with a single scrape. Two simultaneous scrapes of that inventory are fatal ([SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests)).

**Evidence:** Go benchmark with 1,000 certificates and heap measurements with 2,000. A prototype that shares the label pairs of a row reduces a gathered snapshot from 6.2 to 3.4 KB per certificate and a scrape from 7.99 to 4.88 MB and from 190,245 to 100,246 allocations. In the container with 150 MiB, three simultaneous scrapes of 5,000 certificates then use 109 instead of 150 MiB, and five fit instead of three. The certificate series are identical in the text and Protobuf output, and the tests of the registry, the server and the command pass.

**Fix:** First, build the label pairs once per row and emit them through a small `prometheus.Metric` implementation; this is a local change of about 20 lines without an API change. Second, if larger inventories matter, convert each certificate into a compact record at `Upsert`, and let the cache of the file source keep only the source reference, because otherwise the certificates stay in memory. `cert.Bundle` and `cert.Sink` do not change.

**Regression test:** A benchmark of a scrape with reported allocations, and a test with a generous upper bound for the allocations per certificate. The exposition tests must not change.

**Related:** [SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests), [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop).

## Order of the refactoring work

1. Build the label pairs once per certificate ([PERF-08](#perf-08-the-registry-keeps-full-certificates-and-rebuilds-identical-labels-for-every-series-of-a-scrape), first step). It is a local change that lowers the memory of each scrape by about 40 % and makes [SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests) less likely.
2. Recover panics in the shared parse helper ([ARC-01](#arc-01-a-panic-while-a-watched-object-is-parsed-ends-the-process-instead-of-being-recovered)), because one place covers the certificate parsers of all sources. The known panic of the YAML parser is outside this helper and needs [BUG-28](01-bugs-and-correctness.md#bug-28-an-unfixed-panic-in-the-archived-yaml-parser-stops-a-kubeconfig-source-until-restart).
3. Add the missing tests for pages and ConfigMaps ([TST-02](03-tests-and-coverage.md#tst-02-no-test-serves-a-second-list-page-so-an-exporter-that-reads-only-the-first-page-passes-the-suite), [TST-07](03-tests-and-coverage.md#tst-07-added-and-modified-events-list-retries-filters-and-exposed-labels-of-configmaps-have-no-unit-test)), and then merge the two LIST and WATCH implementations ([ARC-03](#arc-03-the-list-and-watch-protocol-is-implemented-twice-once-for-secrets-and-once-for-configmaps)) together with the first correction of the protocol, such as [PERF-05](#perf-05-each-watch-expiry-causes-a-full-list-so-a-refreshinterval-above-one-hour-or-0s-has-almost-no-effect). The tests must come first, because the ConfigMap copy has gaps that a merge could hide.
4. Reduce what the CRD informer keeps ([PERF-07](#perf-07-the-crdconversion-option-keeps-full-crd-schemas-in-memory-although-the-values-call-it-cheap)).
5. Remove code without a user ([ARC-04](#arc-04-some-error-reasons-can-never-be-reported-and-several-functions-and-attributes-have-no-user)) and the obsolete dependency ([ARC-02](#arc-02-automaxprocs-replaces-the-container-aware-default-of-the-go-runtime)).
