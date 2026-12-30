# Audit of x509-certificate-exporter v4.3.0-rc.1

The candidate has a sound foundation, but it should not be promoted unchanged. The audit found no P0, six P1, 30 P2 and 109 P3 findings, and 204 corrections for documentation, examples and comments. All P1 findings already exist in v4.2.7. Ten smaller findings are new in this candidate.

- **The main weakness is silence.** An exporter for expiration dates fails when it stops watching a certificate and nobody is told. This happens after a failed rotation ([OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert)), for a wrong or deleted path ([BUG-01](01-bugs-and-correctness.md#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line)), for volumes that are mounted after the exporter Pod ([DEP-01](02-security-deployment-and-ci.md#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started)), and when the exporter itself is missing ([OBS-02](02-security-deployment-and-ci.md#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped)).
- **Some inputs have no limit.** With default values, any Pod that reaches the metrics port can crash the exporter with parallel requests, about 100 for an inventory of 500 certificates ([SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests)), and a user with write access to one namespace can do so with five Secrets full of certificates ([SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop)). Where PKCS#12 is enabled, a keystore of 75 bytes stops the source silently ([SEC-03](02-security-deployment-and-ci.md#sec-03-a-tiny-pkcs12-file-with-a-huge-iteration-count-silently-stops-a-whole-source)).
- **The default alerts do not fit every healthy installation.** They fire for certificates with a short lifetime ([OBS-04](02-security-deployment-and-ci.md#obs-04-fixed-28-and-14-day-thresholds-raise-expiry-alerts-for-healthy-short-lived-certificates)) and for short-lived CRLs ([OBS-05](02-security-deployment-and-ci.md#obs-05-crlwarningdaysleft-7-keeps-crlneedsrefresh-firing-for-crls-that-are-refreshed-on-schedule)), and they start again when the exporter Pod is replaced or a scrape is lost ([OBS-03](02-security-deployment-and-ci.md#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them)).
- **Several documented examples do not work as printed,** among them digest pinning ([DEP-07](02-security-deployment-and-ci.md#dep-07-the-digest-pinning-example-of-the-hardening-guide-renders-an-image-that-does-not-exist)), the admission policy ([SEC-07](02-security-deployment-and-ci.md#sec-07-the-documented-policy-controller-example-rejects-the-official-images)), the systemd unit ([DEP-08](02-security-deployment-and-ci.md#dep-08-the-systemd-example-of-the-faq-cannot-read-the-lets-encrypt-certificates-that-it-is-configured-to-watch)) and the values for OpenShift ([DEP-09](02-security-deployment-and-ci.md#dep-09-selinux-blocks-the-hostpath-daemonsets-and-the-openshift-example-grants-an-scc-that-cannot-allow-the-access)).
- **Collection itself is reliable.** Renewals, deletions, lost permissions, restarts and a high rate of changes on a real API server gave the expected series. There was no data race, no leak and no known vulnerability in the published images.

## Audited revision

| Item | Value |
| --- | --- |
| Version | `v4.3.0-rc.1` |
| Commit | `83d589cb81cae712822d9c85cc4850e03c6ae322` |
| Reference for comparisons | `v4.2.7`, the previous stable version |
| Date | 2026-12-30 |
| Initial state of the repository | Branch `main` at `be3e0e1`, working tree clean. Outside `docs/audit/`, its content is identical to the tag |

Every `file:line` reference points to the audited commit, or to v4.2.7 where the text says so. On GitHub, open `https://github.com/enix/x509-certificate-exporter/blob/83d589cb81cae712822d9c85cc4850e03c6ae322/<file>#L<line>`.

## Reports

| Report | Content | P0 | P1 | P2 | P3 | Total |
| --- | --- | --- | --- | --- | --- | --- |
| [Bugs and correctness](01-bugs-and-correctness.md) | Bugs, state, concurrency, configuration, compatibility | 0 | 1 | 5 | 24 | 30 |
| [Security, deployment, observability and CI](02-security-deployment-and-ci.md) | Security, chart and deployment, observability, CI and release | 0 | 5 | 17 | 60 | 82 |
| [Tests and coverage](03-tests-and-coverage.md) | Checks, coverage, missing scenarios, regression plan | 0 | 0 | 6 | 15 | 21 |
| [Architecture, maintainability and performance](04-architecture-and-maintainability.md) | Responsibilities, contracts, debt, performance | 0 | 0 | 2 | 10 | 12 |
| [Documentation cleanup](05-documentation-cleanup.md) | Outdated documentation, examples and comments | 0 | 0 | 28 | 176 | 204 |
| **Total** | | **0** | **6** | **58** | **285** | **349** |

Of the 145 findings in reports 01 to 04, 123 were reproduced, 10 rest on code inspection, 3 are risks to confirm and 9 are recommendations. The 204 rows of report 05 are single corrections of text.

## Priorities and statuses

| Priority | Meaning |
| --- | --- |
| P0 | Exploitable by an unprivileged user with severe impact, data loss, or a default configuration that is unusable or misleading for most users. Blocks the release |
| P1 | Realistic trigger in a supported configuration with a serious consequence: certificates that are not monitored without a signal, a missing or false critical alert, a crash, an exposure, or a failed upgrade. Fix before the stable release |
| P2 | Limited conditions or an easy workaround, but correctness, reliability, security or diagnosis is degraded |
| P3 | Narrow case, hygiene, maintainability or a documentation detail with a concrete consequence |

| Status | Meaning |
| --- | --- |
| Reproduced | The defect was observed in a run, and the finding describes the method |
| Code inspection | Established by reading the code and its dependencies, not executed |
| Risk to confirm | Plausible, but it depends on something that could not be checked. The finding names it |
| Architecture recommendation | Not a defect, but a justified improvement with a concrete benefit |

Identifiers are stable. `BUG` is a functional defect, `SEC` security, `DEP` deployment, `OBS` observability, `CI` pipeline and release, `TST` tests, `ARC` architecture, `PERF` performance and `DOC` a documentation row.

## P1 findings

All six have the same consequence: certificates are no longer monitored, and no lasting alert of the chart says so. None of them is a regression.

| ID | Finding | Why it matters |
| --- | --- | --- |
| [BUG-01](01-bugs-and-correctness.md#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line) | A watched file that is absent or deleted leaves its source healthy, without an error or a log line | No signal reports a wrong path. When a watched file disappears, a firing expiration alert resolves as if the certificate had been renewed. |
| [SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests) | Any Pod that can reach the metrics port can kill the exporter with parallel requests | With default values, any Pod that reaches the metrics port can keep the exporter in a restart loop, without credentials. No rule of the chart reports it. |
| [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop) | Five Secrets full of small certificates keep the cluster-wide exporter in an OOM restart loop | With default values, one user with write access to one namespace stops the monitoring of all namespaces. No rule of the chart reports it. |
| [SEC-03](02-security-deployment-and-ci.md#sec-03-a-tiny-pkcs12-file-with-a-huge-iteration-count-silently-stops-a-whole-source) | A tiny PKCS#12 file with a huge iteration count silently stops a whole source | With a PKCS#12 rule, one user with write access to one namespace stops the monitoring of all namespaces. Health and metrics look normal until a restart. |
| [DEP-01](02-security-deployment-and-ci.md#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started) | The DaemonSets never see Secret, projected or CSI volumes that are mounted after the exporter started | With the example pattern for Pod volumes, the certificates in the Secret, projected, CSI and memory-backed volumes of every Pod that starts after the exporter are missing, and nothing shows it. CSI and projected volumes have no other source. |
| [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert) | Undecodable certificates leave the metrics without a log at info level or a lasting alert | After a failed rotation the expiration alert resolves, no lasting alert follows, and no log line at the default level names the object. |

## New since v4.2.7

These defects do not exist in v4.2.7. None has priority P1, but they are easiest to correct before users depend on the new behavior. Incompatible changes that were made on purpose are listed in [report 01](01-bugs-and-correctness.md#changes-since-v427-that-can-require-action).

| ID | Priority | Finding |
| --- | --- | --- |
| [BUG-06](01-bugs-and-correctness.md#bug-06-an-unreadable-home-directory-stops-an-exporter-that-only-uses-command-line-flags) | P2 | An unreadable home directory stops an exporter that only uses command line flags |
| [BUG-11](01-bugs-and-correctness.md#bug-11-with-several-formats-a-parser-that-does-not-know-the-file-can-hide-the-real-error) | P3 | With several formats, a parser that does not know the file can hide the real error |
| [BUG-24](01-bugs-and-correctness.md#bug-24-the-watchlist-fallback-of-client-go-is-counted-as-a-failed-watch) | P3 | The WatchList fallback of client-go is counted as a failed WATCH |
| [BUG-25](01-bugs-and-correctness.md#bug-25-the-30-s-limit-on-opening-a-watch-fails-behind-nginx-with-response-buffering) | P3 | The 30 s limit on opening a WATCH fails behind nginx with response buffering |
| [DEP-11](02-security-deployment-and-ci.md#dep-11-upgrades-from-427-with-reused-values-fail-on-the-removed-secretsexportercache-block) | P3 | Upgrades from 4.2.7 with reused values fail on the removed `secretsExporter.cache` block |
| [OBS-06](02-security-deployment-and-ci.md#obs-06-one-failed-scan-of-a-host-file-source-can-raise-the-critical-sourcedown-alert) | P3 | One failed scan of a host file source can raise the critical SourceDown alert |
| [OBS-21](02-security-deployment-and-ci.md#obs-21-x509_source_up-drops-to-0-during-every-planned-list-of-a-healthy-kubernetes-source) | P3 | `x509_source_up` drops to 0 during every planned LIST of a healthy Kubernetes source |
| [CI-02](02-security-deployment-and-ci.md#ci-02-editing-the-draft-notes-during-the-build-fails-the-release-after-the-images-are-public) | P3 | Editing the draft notes during the build fails the release after the images are public |
| [CI-12](02-security-deployment-and-ci.md#ci-12-the-sensitive-label-does-not-cover-the-script-that-signs-the-image-sboms-during-a-release) | P3 | The `sensitive` label does not cover the script that signs the image SBOMs during a release |
| [PERF-03](04-architecture-and-maintainability.md#perf-03-with-followsymlinkdirs-a-recursive-scan-of-directories-that-link-to-each-other-grows-factorially) | P3 | With `followSymlinkDirs`, a recursive scan of directories that link to each other grows factorially |

## Scope and method

The audit covers the whole repository at the tag, including old defects. The directory `docs/audit/` was removed from every working copy before the work started, and the earlier audits in it were not consulted.

1. Each area was read with its tests: parsers, file sources, Kubernetes sources, registry and configuration, process life cycle, security, chart, observability, CI and release, tests, architecture, and documentation.
2. The results were merged by cause. A separate examination then tried to refute every candidate with its own runs, and wrote the text that is published here. Five candidates were refuted and are not listed.
3. Two further examinations searched the runtime and the deployment for defects that no finding covered.
4. Three reviews checked the priorities, claims and corrections of all findings from the points of view of an operator, an attacker and a maintainer. New claims from these reviews were tested before they were added.
5. New readers read the finished reports completely and compared them with the source. Their corrections were checked before they were applied.
6. The reproduction commands that the reports print were run again as printed, in new checkouts and on disposable clusters. The only exception is [CI-18](02-security-deployment-and-ci.md#ci-18-an-aborted-renovate-run-looks-like-an-empty-plan-locally-and-like-a-success-in-github-actions).

Work was done in copies of the sources, disposable containers and local k3d clusters. Nothing was published, and no existing environment was changed.

## Components and main flows

| Component | Role | Go lines without tests |
| --- | --- | --- |
| `cmd/x509-certificate-exporter` | Flags, wiring of sources, registry and servers, signals | 850 |
| `internal/config`, `internal/log`, `internal/product`, `internal/server`, `internal/uniquename` | YAML configuration, logging, build data, HTTP servers and probes | 1,265 |
| `pkg/cert` | Data model and parsers for PEM, DER, PKCS#12, JKS and JCEKS | 1,131 |
| `pkg/source/file`, `pkg/source/kubeconfig`, `pkg/fileglob` | Polling of files and kubeconfigs, path patterns and mount mappings | 1,822 |
| `pkg/source/k8s`, `pkg/source/cabundle` | LIST and WATCH of Secrets and ConfigMaps, informers for namespaces and CA bundles | 2,433 |
| `pkg/source/internal` | Shared parse and informer helpers | 309 |
| `pkg/registry` | Series, labels, collisions, counters. The only entry point for sources and scrapes | 1,355 |
| `chart/` | Deployment, DaemonSets, RBAC, RBAC proxy, monitors, 14 alerts, dashboard, migration hook | 22 templates |
| `dagger/`, `.github/`, `.goreleaser.yaml`, `scripts/` | Checks, release and signing | 1,803 for `dagger/`, without generated code |
| `dev/`, `test/` | Local cluster, scenarios, fixtures and end-to-end suite | 2,569 for `dev/`; `test/e2e` has 1,129 lines, all tests |

The main flows are:

- **Collection.** A source reads bytes, a parser turns them into a bundle of items and item errors, and the registry stores the bundle under its source reference. A bundle replaces the previous one with the same reference, and a deletion removes it.
- **Files.** Each poll walks the patterns, compares file attributes with the last poll, parses what changed and deletes what disappeared. The chart mounts the directories in DaemonSet Pods and maps them back to the host paths.
- **Kubernetes.** A paginated LIST is followed by a WATCH from the same version. A periodic LIST repairs what the WATCH missed. Label filters on namespaces use an informer.
- **Scrape.** The registry copies its bundles under a lock, computes labels and collisions, and writes the series. Nothing is read from a source during a scrape.
- **Health.** `x509_source_up` follows the last scan or the watches. `/readyz` waits for the first pass of every source. The alerts use both counters and gauges.
- **Release.** A signed tag starts the gates, then GoReleaser builds, pushes and signs the images and archives. The chart is published after them, and a maintainer publishes the draft release.

## Checks

Everything below ran on copies of the tag. [Report 03](03-tests-and-coverage.md#checks-performed) has the complete list.

| Check | Result |
| --- | --- |
| Build, `go vet`, module verification | Pass |
| Unit tests with the race detector | Pass: 788 tests and subtests, no race reported |
| Statement coverage | 81.8 % overall, 89.9 % for the exporter code when all unit tests count |
| Go, chart, Markdown and Renovate linters | Pass |
| Chart examples, schema fixtures, render tests | Pass |
| Fuzz targets, five seconds each | Pass |
| End-to-end suite on k3d | Pass: 73 tests, one skipped, see [TST-03](03-tests-and-coverage.md#tst-03-both-guards-against-caching-every-secret-pass-when-the-source-caches-them) |
| Secret, vulnerability and chart scans | No finding |
| Release tooling and script tests | Pass, except nine script tests that only fail in the audit shell and pass in a clean container |
| Compilation of the 21 declared targets | Pass |
| Vulnerability scan of the published candidate images for linux/amd64 | No known vulnerability on the audit date |
| Mutation run, 4,104 changes | 2,898 detected, 721 missed, 485 never executed |
| Published chart compared with the tag, without the two templates that were not read | Identical, apart from version fields, one annotation and a license file |

## Behavior that was tested and holds

These points were suspected and checked with a run or a direct comparison. They are recorded so that they are not investigated again without a new reason.

- **Life cycle on a real API server.** Creating, renewing, repairing, deleting and recreating a Secret, and rotating a ConfigMap or a webhook `caBundle`, was visible at the next scrape. The certificates of a deleted namespace disappeared after 5.1 seconds, and all series were back 13 seconds after a restart of the node.
- **Loss of permissions.** After a restart without the RBAC rule, the source reported `x509_source_up` 0, counted `http_403` and logged a clear error. It recovered 8.7 seconds after the rule was restored, without a restart.
- **No leak under churn.** 65,640 file operations and 1,591 Secret operations in about one minute each left goroutines, file descriptors and heap at their initial level. The process ended with exit code 0.
- **No event is lost between LIST and WATCH.** All pages use the version of the first page, and the WATCH starts from it. Objects are deleted only after a complete pass.
- **Concurrency.** Concurrent updates, deletions, health changes and scrapes gave no race report. Scrapes do not block updates: the longest wait was 8.2 ms with 50,000 certificates.
- **Comparison with a model.** 12,222 random changes of Secrets and namespace labels, read in pages of two objects, gave the expected series in all 305 comparisons.
- **Interrupted connection.** With a paused API server, `x509_source_up` fell to 0 after 44 seconds, the certificates stayed visible, and the sources recovered within one second.
- **Label collisions.** 2,000 random configurations with frequent collisions, all policies and invalid UTF-8 produced no duplicate series.
- **Path mappings.** About 14,000 random trees with links and mappings gave no content from outside a mounted directory.
- **Isolation between tenants.** A Secret cannot forge the series of another namespace, inject log lines, or add HTML to the status page.
- **Input formats.** The keystores that cert-manager writes, OpenSSL files with modern and old ciphers, and the trust stores of current JDK versions are read completely. Lengths in JKS and JCEKS files are checked before memory is allocated.
- **Chart and exporter agree.** 112 configurations rendered from the fixtures load with the strict parser. Metric names in the code, the documentation, the alerts and the dashboard match.
- **Prometheus Operator 0.96.0.** Three variants of the chart (plain, RBAC proxy, TLS with Basic authentication) were scraped at the first attempt, and all 42 rules were healthy.
- **Upgrade and rollback.** An upgrade from 4.2.7 with default values keeps every series. A rollback from version 4 to version 3 succeeds.
- **Pod Security.** The default Deployment, also with `rbacProxy` and `caBundles`, is accepted under the `restricted` level.
- **Other architectures.** The published linux/arm64 and linux/riscv64 binaries run under emulation and export the same series as linux/amd64.
- **Release rules.** The stable tag must point to the commit of the latest tested candidate. A candidate does not move `latest`, `busybox` or the default chart version.

## Not verified

- **Files not read.** Three files whose name ends in `secret.yaml` were excluded by the rules of the audit environment: `chart/templates/rbacproxy-tls.secret.yaml`, `chart/templates/webconfig.secret.yaml` and `test/schema/valid/rbacproxy-existing-tls-secret.yaml`. The two templates were judged by their rendered output only.
- **Repository settings on GitHub.** Branch and tag protection, required checks, environments, the permissions of the Renovate App and the place of its key are not visible from the repository. Issues, pull requests and release pages were not consulted.
- **Windows, macOS, BSD, Illumos and Solaris.** The code compiles for these systems but was not run on them.
- **Publication.** No image, chart or release was pushed. Statements about a repeated release job follow from the workflow, the source of GoReleaser and local builds.
- **Large clusters.** Limits beyond 10,000 Secrets are extrapolated. Tests at that size used a simulated API server.
- **Kubernetes versions and distributions.** Cluster tests ran on k3s with Kubernetes 1.37.4, and one on Kubernetes 1.24.17. The examples for other distributions were rendered, not run there. The finding on OpenShift ([DEP-09](02-security-deployment-and-ci.md#dep-09-selinux-blocks-the-hostpath-daemonsets-and-the-openshift-example-grants-an-scc-that-cannot-allow-the-access)) follows from the source of its admission check, two SELinux policies and a run on Fedora. For Windows nodes, only the scheduling was tested, with a simulated node.
- **Long periods.** The longest continuous run lasted about one hour. Statements about longer periods follow from shortened intervals, the source of the API server and tests with a high rate of changes.
- **Storage failures.** A network or FUSE file system that stops answering was not available. The same code path was tested with a FIFO.
- **Third-party tools.** Flux, Argo CD, Kyverno and a real run of Renovate were not tested. Argo CD was imitated with `helm template` and `kubectl apply`. The dashboard queries ran through Grafana, but the panels were not inspected in a browser. The policy for policy-controller was evaluated with its own test program, not in a cluster.
- **Mutation tests of the chart** were not run.

## Remediation order

The order follows the consequence for users. Findings that concern the same code or file share a step, so that they can be corrected and tested together. A correction changes the commit, so `CONTRIBUTING.md` requires another candidate before the stable release.

| Step | Goal | Findings |
| --- | --- | --- |
| 1 | An input that is no longer monitored is always visible: one state for failed inputs and missing paths, with a metric, a log line and a lasting alert, and an alert for a missing exporter | [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert), [BUG-01](01-bugs-and-correctness.md#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line), [BUG-14](01-bugs-and-correctness.md#bug-14-an-emptied-kubeconfig-drops-its-certificates-without-an-error-or-a-log-line), [OBS-02](02-security-deployment-and-ci.md#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped) |
| 2 | Every request and object has a limit: scrapes, certificates and CRLs per object and namespace, iteration counts of PKCS#12 | [SEC-01](02-security-deployment-and-ci.md#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests), [SEC-02](02-security-deployment-and-ci.md#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop), [PERF-01](04-architecture-and-maintainability.md#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits), [SEC-03](02-security-deployment-and-ci.md#sec-03-a-tiny-pkcs12-file-with-a-huge-iteration-count-silently-stops-a-whole-source) |
| 3 | Host directories that other users can write, as one change: safe opening of files and bounded directory reads, then narrow patterns, and mount propagation last | [SEC-04](02-security-deployment-and-ci.md#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources), [PERF-02](04-architecture-and-maintainability.md#perf-02-a-directory-with-several-hundred-thousand-unrelated-files-exhausts-the-memory-limit-of-the-daemonset), [DEP-02](02-security-deployment-and-ci.md#dep-02-the-documented-pod-volume-pattern-keeps-x509_source_up-at-0-when-a-pod-has-a-private-data-directory), [BUG-15](01-bugs-and-correctness.md#bug-15-recursive-patterns-export-each-certificate-of-a-secret-configmap-or-projected-volume-twice), [DEP-01](02-security-deployment-and-ci.md#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started), [SEC-15](02-security-deployment-and-ci.md#sec-15-filesystems-mounted-below-a-watched-host-directory-stay-writable-for-the-exporter-container) |
| 4 | Defects that are new in this candidate, and a page for the upgrade from 4.2 | [BUG-06](01-bugs-and-correctness.md#bug-06-an-unreadable-home-directory-stops-an-exporter-that-only-uses-command-line-flags) and the other rows of [New since v4.2.7](#new-since-v427), [report 05](05-documentation-cleanup.md) |
| 5 | Alert rules in one release: first tests for the present thresholds, then the new expressions | [TST-06](03-tests-and-coverage.md#tst-06-promtool-never-evaluates-the-default-thresholds-of-the-renewal-expiration-and-error-alerts), [OBS-03](02-security-deployment-and-ci.md#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them), [OBS-14](02-security-deployment-and-ci.md#obs-14-alerts-for-certificates-in-node-files-do-not-name-the-node), [OBS-04](02-security-deployment-and-ci.md#obs-04-fixed-28-and-14-day-thresholds-raise-expiry-alerts-for-healthy-short-lived-certificates), [OBS-05](02-security-deployment-and-ci.md#obs-05-crlwarningdaysleft-7-keeps-crlneedsrefresh-firing-for-crls-that-are-refreshed-on-schedule), [OBS-16](02-security-deployment-and-ci.md#obs-16-a-10-second-api-server-outage-raises-kubetransporterrors-after-the-cabundle-source-has-recovered) |
| 6 | Installation, upgrade and documented examples, with an upgrade in the end-to-end suite | [TST-05](03-tests-and-coverage.md#tst-05-the-end-to-end-suite-never-renews-or-deletes-a-certificate-and-never-upgrades-the-chart), [DEP-05](02-security-deployment-and-ci.md#dep-05-the-migration-hook-ignores-scheduling-settings-and-globalimageregistry-and-has-no-deadline), [DEP-21](02-security-deployment-and-ci.md#dep-21-a-migration-job-left-by-a-failed-upgrade-can-later-delete-the-upgraded-deployment-and-service), [DEP-04](02-security-deployment-and-ci.md#dep-04-the-strict-root-schema-rejects-the-usual-enabled-condition-of-a-parent-chart), [DEP-03](02-security-deployment-and-ci.md#dep-03-offline-rendering-replaces-the-rbac-proxy-certificate-each-time-and-interrupts-verified-scrapes), [DEP-06](02-security-deployment-and-ci.md#dep-06-misspelled-keys-in-daemonset-overrides-and-alert-override-maps-are-ignored-without-a-message), [DEP-07](02-security-deployment-and-ci.md#dep-07-the-digest-pinning-example-of-the-hardening-guide-renders-an-image-that-does-not-exist), [DEP-08](02-security-deployment-and-ci.md#dep-08-the-systemd-example-of-the-faq-cannot-read-the-lets-encrypt-certificates-that-it-is-configured-to-watch), [DEP-09](02-security-deployment-and-ci.md#dep-09-selinux-blocks-the-hostpath-daemonsets-and-the-openshift-example-grants-an-scc-that-cannot-allow-the-access), [BUG-05](01-bugs-and-correctness.md#bug-05-the-migration-guide-says-that-version-3-metrics-are-unchanged-but-labels-and-meaning-differ) |
| 7 | Statements on the supply chain, and the release job | [SEC-05](02-security-deployment-and-ci.md#sec-05-the-project-claims-slsa-build-level-3-but-its-provenance-setup-provides-level-2), [SEC-06](02-security-deployment-and-ci.md#sec-06-the-documented-signature-checks-accept-any-workflow-and-any-branch-of-the-repository), [SEC-07](02-security-deployment-and-ci.md#sec-07-the-documented-policy-controller-example-rejects-the-official-images), [CI-01](02-security-deployment-and-ci.md#ci-01-re-running-the-release-build-moves-published-version-tags-to-different-images) |
| 8 | Keystores and certificates from other tools. Whether the project owns a PKCS#12 reader is one decision for [SEC-03](02-security-deployment-and-ci.md#sec-03-a-tiny-pkcs12-file-with-a-huge-iteration-count-silently-stops-a-whole-source), [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole) and [BUG-03](01-bugs-and-correctness.md#bug-03-one-certificate-refused-by-go-hides-every-other-certificate-of-a-jks-or-pkcs12-store) | [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole), [BUG-03](01-bugs-and-correctness.md#bug-03-one-certificate-refused-by-go-hides-every-other-certificate-of-a-jks-or-pkcs12-store), [BUG-04](01-bugs-and-correctness.md#bug-04-certificates-that-cryptox509-refuses-expose-no-expiration-date), [TST-17](03-tests-and-coverage.md#tst-17-no-pkcs12-test-reads-a-key-archive-that-another-tool-wrote) |
| 9 | Kubernetes protocol: first the missing tests, then the corrections in one common implementation | [TST-01](03-tests-and-coverage.md#tst-01-kubernetes-source-tests-fail-at-random-because-a-test-does-not-wait-for-the-previous-source-to-stop), [TST-02](03-tests-and-coverage.md#tst-02-no-test-serves-a-second-list-page-so-an-exporter-that-reads-only-the-first-page-passes-the-suite), [TST-07](03-tests-and-coverage.md#tst-07-added-and-modified-events-list-retries-filters-and-exposed-labels-of-configmaps-have-no-unit-test), [TST-03](03-tests-and-coverage.md#tst-03-both-guards-against-caching-every-secret-pass-when-the-source-caches-them), [ARC-03](04-architecture-and-maintainability.md#arc-03-the-list-and-watch-protocol-is-implemented-twice-once-for-secrets-and-once-for-configmaps), [BUG-20](01-bugs-and-correctness.md#bug-20-a-list-that-outlives-its-continue-token-starts-again-at-page-1), [PERF-05](04-architecture-and-maintainability.md#perf-05-each-watch-expiry-causes-a-full-list-so-a-refreshinterval-above-one-hour-or-0s-has-almost-no-effect), [BUG-21](01-bugs-and-correctness.md#bug-21-kubeapiratelimitsenabled-false-still-limits-the-client-to-5-requests-per-second), [PERF-04](04-architecture-and-maintainability.md#perf-04-every-full-list-sends-one-get-per-keystore-for-the-same-passphrase-secret) |
| 10 | Remaining tests, refactoring, P3 findings and documentation | [TST-04](03-tests-and-coverage.md#tst-04-unit-tests-do-not-check-that-most-options-of-the-configuration-file-reach-the-sources), [Regression plan](03-tests-and-coverage.md#regression-plan), [refactoring order](04-architecture-and-maintainability.md#order-of-the-refactoring-work) |

Steps 1 to 4 belong before the stable release. If step 3 takes longer, a release note that advises against the pattern for Pod volumes is an acceptable interim solution. Step 5 has a date: Let's Encrypt changes its default lifetime to 64 days on February 10, 2027, and the first of these certificates reach the 28-day threshold in mid-March.
