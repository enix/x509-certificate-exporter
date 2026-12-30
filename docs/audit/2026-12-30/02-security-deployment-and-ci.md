# Security, deployment, observability and CI

Security, the Helm chart and other ways to deploy, operational observability, CI and publication. Priorities and statuses are defined in the [README](README.md#priorities-and-statuses). All references are to the audited commit, or to v4.2.7 where the text says so.

## Summary

| ID | Priority | Status | Finding |
| --- | --- | --- | --- |
| [SEC-01](#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests) | P1 | Reproduced | Any Pod that can reach the metrics port can kill the exporter with parallel requests |
| [SEC-02](#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop) | P1 | Reproduced | Five Secrets full of small certificates keep the cluster-wide exporter in an OOM restart loop |
| [SEC-03](#sec-03-a-tiny-pkcs12-file-with-a-huge-iteration-count-silently-stops-a-whole-source) | P1 | Reproduced | A tiny PKCS#12 file with a huge iteration count silently stops a whole source |
| [SEC-04](#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources) | P2 | Reproduced | A huge or special file in a watched directory crashes or freezes the host certificate sources |
| [SEC-05](#sec-05-the-project-claims-slsa-build-level-3-but-its-provenance-setup-provides-level-2) | P2 | Code inspection | The project claims SLSA Build Level 3, but its provenance setup provides Level 2 |
| [SEC-06](#sec-06-the-documented-signature-checks-accept-any-workflow-and-any-branch-of-the-repository) | P2 | Reproduced | The documented signature checks accept any workflow and any branch of the repository |
| [SEC-07](#sec-07-the-documented-policy-controller-example-rejects-the-official-images) | P2 | Reproduced | The documented policy-controller example rejects the official images |
| [SEC-08](#sec-08-the-pprof-endpoint-listens-on-every-interface-when-no-address-is-given) | P3 | Reproduced | The pprof endpoint listens on every interface when no address is given |
| [SEC-09](#sec-09-the-chart-cannot-render-namespaced-permissions-for-an-exporter-that-watches-one-namespace) | P3 | Architecture recommendation | The chart cannot render namespaced permissions for an exporter that watches one namespace |
| [SEC-10](#sec-10-the-configuration-checksum-in-the-pod-template-allows-offline-guessing-of-a-weak-literal-passphrase) | P3 | Reproduced | The configuration checksum in the Pod template allows offline guessing of a weak literal passphrase |
| [SEC-11](#sec-11-with-hostnetwork-processes-on-the-node-can-read-metrics-without-passing-through-the-rbac-proxy) | P3 | Reproduced | With `hostNetwork`, processes on the node can read metrics without passing through the RBAC proxy |
| [SEC-12](#sec-12-the-development-registry-accepts-anonymous-pushes-on-every-network-interface) | P3 | Reproduced | The development registry accepts anonymous pushes on every network interface |
| [SEC-13](#sec-13-the-local-renovate-tasks-give-a-personal-github-token-to-an-image-that-is-not-pinned-by-digest) | P3 | Architecture recommendation | The local Renovate tasks give a personal GitHub token to an image that is not pinned by digest |
| [SEC-14](#sec-14-the-dev-loop-and-the-e2e-suite-execute-the-unpinned-default-branch-of-the-tilt-extensions) | P3 | Reproduced | The dev loop and the E2E suite execute the unpinned default branch of the Tilt extensions |
| [SEC-15](#sec-15-filesystems-mounted-below-a-watched-host-directory-stay-writable-for-the-exporter-container) | P3 | Reproduced | Filesystems mounted below a watched host directory stay writable for the exporter container |
| [DEP-01](#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started) | P1 | Reproduced | The DaemonSets never see Secret, projected or CSI volumes that are mounted after the exporter started |
| [DEP-02](#dep-02-the-documented-pod-volume-pattern-keeps-x509_source_up-at-0-when-a-pod-has-a-private-data-directory) | P2 | Reproduced | The documented Pod volume pattern keeps `x509_source_up` at 0 when a Pod has a private data directory |
| [DEP-03](#dep-03-offline-rendering-replaces-the-rbac-proxy-certificate-each-time-and-interrupts-verified-scrapes) | P2 | Reproduced | Offline rendering replaces the RBAC proxy certificate each time and interrupts verified scrapes |
| [DEP-04](#dep-04-the-strict-root-schema-rejects-the-usual-enabled-condition-of-a-parent-chart) | P2 | Reproduced | The strict root schema rejects the usual `enabled` condition of a parent chart |
| [DEP-05](#dep-05-the-migration-hook-ignores-scheduling-settings-and-globalimageregistry-and-has-no-deadline) | P2 | Reproduced | The migration hook ignores scheduling settings and `global.imageRegistry`, and has no deadline |
| [DEP-06](#dep-06-misspelled-keys-in-daemonset-overrides-and-alert-override-maps-are-ignored-without-a-message) | P2 | Reproduced | Misspelled keys in DaemonSet overrides and alert override maps are ignored without a message |
| [DEP-07](#dep-07-the-digest-pinning-example-of-the-hardening-guide-renders-an-image-that-does-not-exist) | P2 | Reproduced | The digest pinning example of the hardening guide renders an image that does not exist |
| [DEP-08](#dep-08-the-systemd-example-of-the-faq-cannot-read-the-lets-encrypt-certificates-that-it-is-configured-to-watch) | P2 | Reproduced | The systemd example of the FAQ cannot read the Let's Encrypt certificates that it is configured to watch |
| [DEP-09](#dep-09-selinux-blocks-the-hostpath-daemonsets-and-the-openshift-example-grants-an-scc-that-cannot-allow-the-access) | P2 | Reproduced | SELinux blocks the hostPath DaemonSets, and the OpenShift example grants an SCC that cannot allow the access |
| [DEP-10](#dep-10-the-chart-documentation-does-not-say-that-a-replaced-host-directory-stays-stale-until-the-pod-restarts) | P3 | Reproduced | The chart documentation does not say that a replaced host directory stays stale until the Pod restarts |
| [DEP-11](#dep-11-upgrades-from-427-with-reused-values-fail-on-the-removed-secretsexportercache-block) | P3 | Reproduced | Upgrades from 4.2.7 with reused values fail on the removed `secretsExporter.cache` block |
| [DEP-12](#dep-12-changing-serviceheadless-on-an-existing-release-has-no-effect-or-fails) | P3 | Reproduced | Changing `service.headless` on an existing release has no effect or fails |
| [DEP-13](#dep-13-the-installation-text-names-helm-38-or-later-but-the-chart-needs-helm-310) | P3 | Reproduced | The installation text names Helm 3.8 or later, but the chart needs Helm 3.10 |
| [DEP-14](#dep-14-the-policies-rendered-by-pspcreate-reject-the-pods-of-the-chart) | P3 | Reproduced | The policies rendered by `psp.create` reject the Pods of the chart |
| [DEP-15](#dep-15-releases-with-the-same-name-in-two-namespaces-share-one-clusterrole-and-one-binding) | P3 | Reproduced | Releases with the same name in two namespaces share one ClusterRole and one binding |
| [DEP-16](#dep-16-the-chart-accepts-values-that-enable-no-exporter-at-all) | P3 | Reproduced | The chart accepts values that enable no exporter at all |
| [DEP-17](#dep-17-helm-accepts-an-invalid-keypatterns-expression-that-stops-the-exporter-at-startup) | P3 | Reproduced | Helm accepts an invalid `keyPatterns` expression that stops the exporter at startup |
| [DEP-18](#dep-18-three-latest--image-tags-still-serve-version-3210-and-no-document-says-so) | P3 | Reproduced | Three `latest-*` image tags still serve version 3.21.0 and no document says so |
| [DEP-19](#dep-19-the-images-contain-no-ca-certificates-so-kubeconfigs-that-rely-on-public-cas-fail) | P3 | Reproduced | The images contain no CA certificates, so kubeconfigs that rely on public CAs fail |
| [DEP-20](#dep-20-release-archives-and-images-omit-the-license-texts-and-notice-files-of-linked-modules) | P3 | Reproduced | Release archives and images omit the license texts and NOTICE files of linked modules |
| [DEP-21](#dep-21-a-migration-job-left-by-a-failed-upgrade-can-later-delete-the-upgraded-deployment-and-service) | P3 | Reproduced | A migration Job left by a failed upgrade can later delete the upgraded Deployment and Service |
| [DEP-22](#dep-22-a-partial-securitycontext-or-resources-override-in-a-daemonset-entry-silently-drops-all-other-defaults) | P3 | Reproduced | A partial `securityContext` or `resources` override in a DaemonSet entry silently drops all other defaults |
| [DEP-23](#dep-23-the-migration-hook-creates-a-role-and-a-rolebinding-even-when-rbaccreate-is-false) | P3 | Reproduced | The migration hook creates a Role and a RoleBinding even when `rbac.create` is false |
| [DEP-24](#dep-24-by-default-the-linux-only-pods-can-be-scheduled-on-windows-nodes-in-a-mixed-cluster) | P3 | Reproduced | By default, the Linux-only Pods can be scheduled on Windows nodes in a mixed cluster |
| [OBS-01](#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert) | P1 | Reproduced | Undecodable certificates leave the metrics without a log at info level or a lasting alert |
| [OBS-02](#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped) | P2 | Reproduced | No default alert fires when the exporter disappears or cannot be scraped |
| [OBS-03](#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them) | P2 | Reproduced | Replacing the exporter Pod clears expiry alerts for 15 minutes, and each replica duplicates them |
| [OBS-04](#obs-04-fixed-28-and-14-day-thresholds-raise-expiry-alerts-for-healthy-short-lived-certificates) | P2 | Reproduced | Fixed 28 and 14 day thresholds raise expiry alerts for healthy short-lived certificates |
| [OBS-05](#obs-05-crlwarningdaysleft-7-keeps-crlneedsrefresh-firing-for-crls-that-are-refreshed-on-schedule) | P2 | Reproduced | `crlWarningDaysLeft: 7` keeps `CRLNeedsRefresh` firing for CRLs that are refreshed on schedule |
| [OBS-06](#obs-06-one-failed-scan-of-a-host-file-source-can-raise-the-critical-sourcedown-alert) | P3 | Reproduced | One failed scan of a host file source can raise the critical SourceDown alert |
| [OBS-07](#obs-07-a-host-source-whose-scan-never-finishes-keeps-its-last-health-value-and-no-metric-shows-the-stall) | P3 | Reproduced | A host source whose scan never finishes keeps its last health value, and no metric shows the stall |
| [OBS-08](#obs-08-informer-sources-retry-a-refused-connection-without-any-log-line) | P3 | Reproduced | Informer sources retry a refused connection without any log line |
| [OBS-09](#obs-09-errors-while-metrics-are-gathered-are-neither-logged-nor-counted) | P3 | Reproduced | Errors while metrics are gathered are neither logged nor counted |
| [OBS-10](#obs-10-the-json-start-message-contains-the-key-level-twice) | P3 | Reproduced | The JSON start message contains the key level twice |
| [OBS-11](#obs-11-some-client-go-messages-bypass-the-configured-log-format-and-level) | P3 | Reproduced | Some client-go messages bypass the configured log format and level |
| [OBS-12](#obs-12-kubernetes-api-requests-carry-a-generic-user-agent-without-the-version-of-the-exporter) | P3 | Reproduced | Kubernetes API requests carry a generic User-Agent without the version of the exporter |
| [OBS-13](#obs-13-certificatecollision-cannot-fire-with-chart-generated-configuration-and-its-description-is-wrong) | P3 | Reproduced | CertificateCollision cannot fire with chart-generated configuration, and its description is wrong |
| [OBS-14](#obs-14-alerts-for-certificates-in-node-files-do-not-name-the-node) | P3 | Reproduced | Alerts for certificates in node files do not name the node |
| [OBS-15](#obs-15-the-exporter-exposes-no-process-or-go-runtime-metrics) | P3 | Architecture recommendation | The exporter exposes no process or Go runtime metrics |
| [OBS-16](#obs-16-a-10-second-api-server-outage-raises-kubetransporterrors-after-the-cabundle-source-has-recovered) | P3 | Reproduced | A 10-second API server outage raises KubeTransportErrors after the caBundle source has recovered |
| [OBS-17](#obs-17-certificate-subjects-reach-alert-descriptions-with-line-breaks-and-chat-markup-intact) | P3 | Reproduced | Certificate subjects reach alert descriptions with line breaks and chat markup intact |
| [OBS-18](#obs-18-the-default-readiness-probe-lets-a-rollout-replace-a-working-exporter-with-one-that-collects-nothing) | P3 | Reproduced | The default readiness probe lets a rollout replace a working exporter with one that collects nothing |
| [OBS-19](#obs-19-the-chart-has-no-value-for-the-json-log-format-that-the-exporter-supports) | P3 | Architecture recommendation | The chart has no value for the JSON log format that the exporter supports |
| [OBS-20](#obs-20-with-the-rbac-proxy-the-servicemonitor-only-supports-the-deprecated-bearertokenfile) | P3 | Reproduced | With the RBAC proxy, the ServiceMonitor only supports the deprecated bearerTokenFile |
| [OBS-21](#obs-21-x509_source_up-drops-to-0-during-every-planned-list-of-a-healthy-kubernetes-source) | P3 | Reproduced | `x509_source_up` drops to 0 during every planned LIST of a healthy Kubernetes source |
| [OBS-22](#obs-22-the-alert-rules-of-one-release-also-fire-for-the-certificates-of-every-other-release) | P3 | Reproduced | The alert rules of one release also fire for the certificates of every other release |
| [CI-01](#ci-01-re-running-the-release-build-moves-published-version-tags-to-different-images) | P2 | Reproduced | Re-running the release build moves published version tags to different images |
| [CI-02](#ci-02-editing-the-draft-notes-during-the-build-fails-the-release-after-the-images-are-public) | P3 | Reproduced | Editing the draft notes during the build fails the release after the images are public |
| [CI-03](#ci-03-most-published-binaries-are-first-compiled-after-the-tag-and-the-documented-platform-list-is-wrong) | P3 | Reproduced | Most published binaries are first compiled after the tag, and the documented platform list is wrong |
| [CI-04](#ci-04-the-vulnerability-scans-never-look-at-the-go-module-of-the-dagger-pipeline) | P3 | Reproduced | The vulnerability scans never look at the Go module of the Dagger pipeline |
| [CI-05](#ci-05-a-repeated-local-vulnerability-scan-returns-the-stored-result-of-the-first-one) | P3 | Reproduced | A repeated local vulnerability scan returns the stored result of the first one |
| [CI-06](#ci-06-when-the-detection-of-changed-paths-fails-the-checks-that-depend-on-it-are-skipped) | P3 | Risk to confirm | When the detection of changed paths fails, the checks that depend on it are skipped |
| [CI-07](#ci-07-vulnerability-scans-run-only-on-pull-requests-and-releases-and-no-job-scans-the-published-images) | P3 | Code inspection | Vulnerability scans run only on pull requests and releases, and no job scans the published images |
| [CI-08](#ci-08-every-chart-release-tells-artifact-hub-that-it-contains-no-security-update-and-no-change) | P3 | Reproduced | Every chart release tells Artifact Hub that it contains no security update and no change |
| [CI-09](#ci-09-eighteen-workflow-jobs-have-no-time-limit-ten-of-them-on-the-path-of-a-release) | P3 | Code inspection | Eighteen workflow jobs have no time limit, ten of them on the path of a release |
| [CI-10](#ci-10-each-end-to-end-run-leaves-its-exporter-image-in-the-local-docker-daemon) | P3 | Reproduced | Each end-to-end run leaves its exporter image in the local Docker daemon |
| [CI-11](#ci-11-the-private-key-of-the-renovate-app-is-available-to-workflows-on-every-branch-of-the-repository) | P3 | Architecture recommendation | The private key of the Renovate App is available to workflows on every branch of the repository |
| [CI-12](#ci-12-the-sensitive-label-does-not-cover-the-script-that-signs-the-image-sboms-during-a-release) | P3 | Code inspection | The `sensitive` label does not cover the script that signs the image SBOMs during a release |
| [CI-13](#ci-13-the-release-job-can-restore-compiled-go-code-from-a-cache-shared-with-other-workflows) | P3 | Code inspection | The release job can restore compiled Go code from a cache shared with other workflows |
| [CI-14](#ci-14-the-checksum-of-the-downloaded-dagger-cli-comes-from-the-same-release-as-the-cli) | P3 | Architecture recommendation | The checksum of the downloaded Dagger CLI comes from the same release as the CLI |
| [CI-15](#ci-15-the-dev-loops-cluster-guard-accepts-any-other-local-development-cluster) | P3 | Reproduced | The dev loop's cluster guard accepts any other local development cluster |
| [CI-16](#ci-16-the-prometheus-port-forward-of-the-dev-loop-runs-once-and-stays-down-after-a-failure) | P3 | Risk to confirm | The Prometheus port-forward of the dev loop runs once and stays down after a failure |
| [CI-17](#ci-17-chart-readme-generation-ignores-helm-docs-failures-so-the-drift-check-passes-on-stale-or-truncated-output) | P3 | Reproduced | Chart README generation ignores helm-docs failures, so the drift check passes on stale or truncated output |
| [CI-18](#ci-18-an-aborted-renovate-run-looks-like-an-empty-plan-locally-and-like-a-success-in-github-actions) | P3 | Reproduced | An aborted Renovate run looks like an empty plan locally and like a success in GitHub Actions |
| [CI-19](#ci-19-the-dev-loop-does-not-redeploy-after-a-change-to-the-chart-or-to-the-dev-values) | P3 | Reproduced | The dev loop does not redeploy after a change to the chart or to the dev values |
| [CI-20](#ci-20-the-documented-renovate-app-permissions-do-not-allow-it-to-read-the-vulnerability-alerts-it-relies-on) | P3 | Risk to confirm | The documented Renovate App permissions do not allow it to read the vulnerability alerts it relies on |
| [CI-21](#ci-21-the-go-linter-does-not-analyze-the-end-to-end-tests-and-the-dagger-module) | P3 | Reproduced | The Go linter does not analyze the end-to-end tests and the Dagger module |

## Security

### SEC-01: Any Pod that can reach the metrics port can kill the exporter with parallel requests

**P1** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `internal/server/server.go:86` (No limit on simultaneous requests)
- `internal/config/config.go:55` (A client that does not read keeps its answer in memory for this time)
- `chart/values.yaml:212` (Default limit of the Deployment)
- `docs/faq.md:198` (Does not mention simultaneous scrapes)
- `internal/server/server.go:86` in v4.2.7 (Same options)

**Trigger:** A client opens many connections to the metrics port, sends `GET /metrics` on each and does not read the answers. Many ordinary requests at the same moment have the same effect. The port has no authentication by default, and neither the chart nor the documentation provides a NetworkPolicy. With the default limit of 150 MiB, about 100 connections are enough for 500 certificates, 200 to 400 for 200 certificates, and more than 1,000 for 50. With 10,000 certificates, two scrapes at the same moment are enough, for example from two Prometheus replicas.

**Expected:** The memory used by scrapes is bounded. Requests above the bound wait or receive 503, and the process survives.

**Observed:** Nothing limits the number of requests. Each one collects its own copy of all metric families and keeps it until the client has read the answer or the write timeout of 30 seconds ends. The exporter exceeds its memory limit and is killed. When the client repeats the requests, the Pod stays in `CrashLoopBackOff`.

**Impact:** A Pod without any Kubernetes permission can stop the certificate monitoring of the whole cluster, and no rule of the chart reports a missing exporter ([OBS-02](#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped)). Each lost scrape also restarts the hold time of the expiry alerts, so a client that repeats the requests every 13 minutes keeps these alerts from firing at all ([OBS-03](#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them)).

**Evidence:** Kubernetes 1.37.4 with the chart defaults: a Job in another namespace, under the `restricted` Pod Security level, without an API token and with 100m CPU, sent requests to the Service and did not read the answers. With 502 certificates, 100 connections killed the exporter in one run, and 116 in a second one. With 52 certificates, 1,000 connections survived and 1,583 were fatal. Static binary in a container with 150 MiB and 1 CPU, clients that read their answers: with 200 certificates, 120 simultaneous requests reach 149 MiB and 200 are fatal; 40 requests are fatal with 1,000 certificates, 10 with 2,000, 4 with 5,000 and 2 with 10,000. v4.2.7 behaves the same: ten requests are fatal with 2,000 certificates. The default limit of the DaemonSet (40 MiB) survived 40 requests with 100 files and 20 requests with 300 files.

**Reproduction:**

From a checkout of the tag, with Go, Docker and curl.

```bash
d=$(mktemp -d); chmod 755 "$d"; mkdir "$d/certs"
CGO_ENABLED=0 go build -o "$d/exporter" ./cmd/x509-certificate-exporter
cat > "$d/tool.go" <<'G'
package main

import (
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/x509"
    "crypto/x509/pkix"
    "encoding/pem"
    "fmt"
    "math/big"
    "net"
    "os"
    "strconv"
    "time"
)

func main() {
    n, _ := strconv.Atoi(os.Args[3])
    if os.Args[1] == "clients" { // each client sends a request and never reads the answer
        var open []net.Conn
        for range n {
            c, err := net.Dial("tcp", os.Args[2])
            if err != nil {
                break
            }
            _ = c.(*net.TCPConn).SetReadBuffer(4096)
            _, _ = fmt.Fprint(c, "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
            open = append(open, c)
        }
        time.Sleep(10 * time.Second)
        return
    }
    key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
    for i := range n {
        c := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: fmt.Sprintf("host-%04d.example", i)},
            NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0)}
        der, _ := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
        _ = os.WriteFile(fmt.Sprintf("%s/%04d.pem", os.Args[2], i), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
    }
}
G
go build -o "$d/tool" "$d/tool.go" && "$d/tool" certs "$d/certs" 500
docker run -d --name "${NAME:=x509-scrape-oom}" --memory 150m --memory-swap 150m --cpus 1 -p 127.0.0.1::9793 -v "$d:/w:ro" \
  --entrypoint /w/exporter busybox:1.37 --watch-dir /w/certs >/dev/null
addr=$(docker port "$NAME" 9793/tcp); sleep 3
state() { docker inspect -f "$1: {{.State.Status}} OOMKilled={{.State.OOMKilled}}" "$NAME"; }
echo "certificates: $(curl -s "http://$addr/metrics" | grep -c '^x509_cert_not_after')"
seq 2 | xargs -P 2 -I{} curl -s -o /dev/null -w '%{http_code}\n' "http://$addr/metrics"; state "2 ordinary scrapes"
"$d/tool" clients "$addr" 200; state "200 clients that do not read"
docker rm -f "$NAME" >/dev/null; rm -rf "$d"
```

The two ordinary scrapes return 200. After the 200 clients, the last line reports `exited OOMKilled=true`.

**Fix:** Run one collection at a time, limit the number of open requests, and encode the answer into a buffer before the next collection starts, so that a slow client delays nobody. Further requests wait a few seconds and then receive 503. A prototype of about 50 lines in `internal/server` (five open requests, a wait of 10 seconds) survives under the same limit: 400 simultaneous requests with 200 certificates, 40 with 5,000, two with 10,000, and 100 clients that never read with 5,000 certificates. With 10,000 certificates, three clients that never read are still fatal, so inventories above the documented size need a higher memory limit. `promhttp.HandlerOpts.MaxRequestsInFlight` alone is not sufficient: a value of 2 is fatal with 10,000 certificates, and 1 refuses the second Prometheus replica. Do not enable `CoalesceGather`, because overlapping requests keep sharing one old snapshot and return outdated values with status 200. The limit protects the process, not the scrapes: clients that occupy all places make Prometheus receive 503. For shared clusters, offer a NetworkPolicy as an option of the chart, and name it, the RBAC proxy and Basic authentication in `docs/hardening.md`. State the effect of simultaneous scrapes in the sizing section of the FAQ.

**Regression test:** Build the server with a collector that blocks, and send more requests than the limit. Assert that one collection runs at a time, that the surplus receives 503, and that a client that does not read its answer does not delay the next one. Run the recipe above against the new binary before the release.

**Priority:** Any Pod that can reach the port can stop certificate monitoring for the whole cluster, with the default values and without credentials. The consequence is that of [SEC-02](#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop), and the attacker needs fewer rights. It is not P0 because no data is exposed, the exporter recovers when the requests end, and generic platform alerts on crash loops can detect it.

**Related:** [SEC-02](#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop), [OBS-02](#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped), [OBS-03](#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them), [PERF-07](04-architecture-and-maintainability.md#perf-07-the-crdconversion-option-keeps-full-crd-schemas-in-memory-although-the-values-call-it-cheap), [PERF-08](04-architecture-and-maintainability.md#perf-08-the-registry-keeps-full-certificates-and-rebuilds-identical-labels-for-every-series-of-a-scrape).

### SEC-02: Five Secrets full of small certificates keep the cluster-wide exporter in an OOM restart loop

**P1** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `pkg/cert/pem/pem.go:50` (Every certificate of a data key is kept, without an upper bound)
- `internal/server/server.go:86` (Each scrape builds the complete exposition in memory)
- `pkg/registry/registry.go:135` (The registry has no ceiling on bundles or certificates)
- `chart/values.yaml:212` (Default limit of the Deployment)
- `chart/templates/prometheusrule.yaml:59` (No rule matches when the series are absent)
- `docs/faq.md:198` (Documents a size of mid-thousands of certificates, without the multi-tenant risk)

**Trigger:** The chart runs with its default values (cluster-wide Secrets, 150Mi) and Prometheus scrapes it. A user who may only create Secrets in one namespace, for example through the built-in `edit` ClusterRole, creates five `kubernetes.io/tls` Secrets whose `tls.crt` holds about 3,100 minimal certificates each. The number of certificates is what matters: 160 Secrets with 100 certificates each have the same effect.

**Expected:** The share of memory that one object or one namespace can take is bounded. Oversized objects are reported as errors and the certificates of the other namespaces stay monitored.

**Observed:** The first sync succeeds and memory stays near 50 MiB until the first scrape, which needs more than the remaining memory. The container is then OOMKilled at every scrape and restarts in a loop, because the Secrets are still there. Four such Secrets (12,524 certificates) survive at 129 MiB, five (15,655) are fatal. With 30 such Secrets the process already dies during the initial LIST. Long subjects and large private keys matter much less than the number of certificates. CRLs are a second way to the same state: 16 Secrets with one CRL of 1 MB each are fatal even without a scrape ([PERF-01](04-architecture-and-maintainability.md#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits)).

**Impact:** All namespaces lose certificate monitoring, and so does a caBundle source that runs in the same Deployment. Firing expiry alerts resolve when their series become stale, and none of the chart's rules covers a missing target. A cluster that has generic rules such as `KubePodCrashLooping` or `TargetDown` still gets a signal. The same limit applies without a hostile user once the cluster holds too many certificates (at most about 12,500 with one scrape at a time, fewer than 10,000 when two scrapes overlap, and fewer if they are larger), which the FAQ announces in general terms.

**Evidence:** Measured on Kubernetes 1.37.4 with a real API server, kubelet and cgroup limits, and scrapes with the request headers of Prometheus. Peak memory after several scrapes: 63 MiB with 1 Secret, 125 MiB with 3, 129 MiB with 4, OOMKilled with 5 and 6. v4.2.7 has the same threshold. `listPageSize: 10` changes nothing. Six Secrets of the same size with 1,000-character subjects (3,618 certificates) peak at 74 MiB, and 100 Secrets with a 1,000 KiB `tls.key` peak at 132 MiB and survive. With a real Prometheus and the rules of the chart, a firing `CertificateExpiration` alert of another namespace disappeared at the first failed scrape, and no alert was active during the following 8 minutes while `up` was 0.

**Reproduction:**

Needs Docker, k3d, kubectl, helm, openssl and Go. Takes about two minutes and removes what it creates.

```sh
set -eu
C=${C:-exporter-oom}; D=$(mktemp -d); export KUBECONFIG="$D/kubeconfig"
k3d cluster create "$C" --image rancher/k3s:v1.37.4-k3s1 --no-lb --kubeconfig-update-default=false >/dev/null
k3d kubeconfig get "$C" > "$KUBECONFIG"
CGO_ENABLED=0 go build -trimpath -o "$D/x509-certificate-exporter" ./cmd/x509-certificate-exporter
printf 'FROM scratch\nCOPY x509-certificate-exporter /\nENTRYPOINT ["/x509-certificate-exporter"]\n' > "$D/Dockerfile"
docker build -q -t "$C:dev" "$D" && k3d image import -c "$C" "$C:dev" >/dev/null
kubectl create namespace x509; kubectl create namespace tenant
helm template r chart -n x509 --set image.registry=docker.io,image.repository="$C",image.tag=dev,image.pullPolicy=Never \
  --set prometheusServiceMonitor.create=false,prometheusRules.create=false | kubectl apply -n x509 -f - >/dev/null
kubectl -n x509 rollout status deploy --timeout=90s
printf '[req]\ndistinguished_name=d\nprompt=no\n[d]\nCN=a\n' > "$D/cnf"
openssl req -x509 -newkey ed25519 -nodes -days 90 -config "$D/cnf" -keyout "$D/key" -out "$D/one" 2>/dev/null
for i in $(seq 2900); do cat "$D/one"; done > "$D/crt"   # one valid certificate 2900 times, about 1 MB
P=$(kubectl -n x509 get pod -o name)
scrape() { kubectl get --raw "/api/v1/namespaces/x509/pods/${P#pod/}:9793/proxy/metrics" | grep -c '^x509_cert_not_after' || true; }
state() { kubectl -n x509 get pod -o jsonpath='{.items[0].status.containerStatuses[0].restartCount} {.items[0].status.containerStatuses[0].lastState.terminated.reason}{"\n"}'; }
echo "before: $(scrape) certificates, restarts: $(state)"
for i in 1 2 3 4 5 6; do kubectl -n tenant create secret tls "dense-$i" --cert="$D/crt" --key="$D/key"; done
sleep 5; echo "no scrape yet, restarts: $(state)"
for i in 1 2 3; do echo "scrape $i: $(scrape) certificates"; sleep 10; echo "restarts: $(state)"; done
k3d cluster delete "$C" >/dev/null; docker rmi "$C:dev" >/dev/null; rm -r "$D"
```

Expected output: 2 certificates before, no restart until the first scrape, then `OOMKilled` and an increasing restart count.

**Fix:** Bound the inventory at two levels, with configurable limits: a maximum number of certificates, CRLs and refused blocks per data key (a few hundred is enough for a complete public CA bundle), and a total per namespace, because many smaller Secrets reach the same total. A total per source alone is not suitable: one tenant can use it up, and the certificates of the other namespaces are then the ones that are dropped. Read only the header of a CRL in the same change ([PERF-01](04-architecture-and-maintainability.md#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits)), because a CRL counts as one object but keeps several megabytes. Count what is dropped with a dedicated reason in `x509_source_errors_total` and log the object name. Announce the limits in the upgrade notes, because an existing bundle can exceed them. Until then, document the risk for shared clusters together with `secretsExporter.excludeNamespaces` and a higher memory limit. A `count/secrets` quota helps only against many smaller Secrets, because five large ones are enough. Lowering the page size does not help. Keeping only the exported fields of each certificate and alerting on an absent exporter are useful separate improvements.

**Regression test:** Give the Kubernetes source one Secret with more certificates than the per-key limit, enough smaller Secrets in the same namespace to exceed its total, and one ordinary Secret in another namespace. Assert that the ordinary certificate is published, that the number of retained certificates stays within the limits, and that the rejected objects are counted with the new reason. Today nothing is rejected.

**Priority:** Five ordinary objects that any user with the built-in `edit` role in one namespace can create stop certificate monitoring for the whole cluster, and no rule of the chart reports it. It is not P0 because it needs an authenticated user with write access to Secrets, exposes no data, and generic platform alerts on crash loops or failed scrapes can still detect it.

**Related:** [SEC-01](#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests), [OBS-02](#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped), [TST-03](03-tests-and-coverage.md#tst-03-both-guards-against-caching-every-secret-pass-when-the-source-caches-them), [PERF-01](04-architecture-and-maintainability.md#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits), [PERF-08](04-architecture-and-maintainability.md#perf-08-the-registry-keeps-full-certificates-and-rebuilds-identical-labels-for-every-series-of-a-scrape).

### SEC-03: A tiny PKCS#12 file with a huge iteration count silently stops a whole source

**P1** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/cert/pkcs12/pkcs12.go:42` (no look at the declared iteration counts before decoding)
- `pkg/cert/pkcs12/pkcs12.go:88` (first key derivation, before the passphrase is verified)
- `pkg/cert/pkcs12/pkcs12.go:96` (second derivation with the same passphrase)
- `pkg/cert/pkcs12/pkcs12.go:44` (the retry with an empty passphrase adds up to four MAC derivations and opens archives without a MAC)
- `pkg/source/k8s/k8s.go:728` (parsing runs inside the only WATCH loop for Secrets)
- `pkg/source/k8s/k8s.go:609` (and inside the LIST loop)
- `pkg/source/file/file.go:297` (and inside the scan loop of the file source)
- `pkg/cert/reason.go:20` (declared, never emitted)

**Trigger:** A source has a rule with format `pkcs12`, and a file or Secret selected by that rule declares a very large key derivation count. In Kubernetes, permission to create a Secret with a matching type and key in one watched namespace is enough. The passphrase is not needed: the count of the MAC is used before the passphrase can be checked, and with `tryEmptyPassphrase` (true unless set to false) an archive without a MAC that uses the empty passphrase is processed as well. The chart offers PKCS#12 for Secrets only. The standalone configuration also accepts it for files and ConfigMaps.

**Expected:** One object must not stop the monitoring of the others. The exporter refuses an unreasonable count quickly, as Java does (`PKCS12KeyStore.MAX_ITERATION_COUNT` is 5,000,000), and continues with the next object.

**Observed:** The library derives the key with the count found in the file, without a limit and without cancellation. The single goroutine of the source stays in that call, so creations, renewals and deletions of all its other objects are ignored. `x509_source_up` stays at 1, `/readyz` and `/healthz` answer 200, no error counter moves and nothing is logged. If the object already exists at startup, the initial scan does not finish. 2,147,483,647 iterations take about 9 minutes, or 25 minutes with the retry; the field also accepts 9,223,372,036,854,775,807, which never ends in practice.

**Impact:** In a shared cluster, a tenant with ordinary write access to one namespace freezes certificate monitoring for every namespace of that source. New certificates are not monitored, renewed ones raise false expiration alerts, and no default alert reports the state. Deleting the object does not release the goroutine; the exporter must be restarted.

**Evidence:** Real binary with a file source refreshed every second: 11 seconds after a 75-byte archive appears, a deleted certificate is still exported, a new one is missing and one CPU core is busy; the same archive with 2,048 iterations changes nothing. Secret source on a k3d cluster (Kubernetes 1.37.4) installed with the chart and a `pkcs12` rule: a 95-byte value that declares 9,223,372,036,854,775,807 iterations arrives through the WATCH. A Secret created later is never exported, a deleted certificate stays exported, both probes answer 200, nothing is logged, and deleting the Secret changes nothing. The control with 2,048 iterations processes both. Measured cost per declared iteration: 0.25 microseconds for a forged SHA-1 MAC, 0.70 with the empty retry (six derivations instead of two). `software.sslmate.com/src/go-pkcs12` v0.8.0 passes the count unchecked in `mac.go:141`, `mac.go:168-174`, `crypto.go:128-129` and `crypto.go:253`. The problem is known upstream and not fixed in the latest release (<https://github.com/SSLMate/go-pkcs12/issues/80> and pull request 81, both open).

**Reproduction:**

```bash
# 75 bytes: a forged MAC that declares 2147483647 iterations
archive=MEkCAQMwEQYJKoZIhvcNAQcBoAQEAjAAMDEwHzAHBgUrDgMCGgQUAAAAAAAAAAAAAAAAAAAAAAAAAAAECAAAAAAAAAAAAgR/////
# control with 2048 iterations:
# archive=MEcCAQMwEQYJKoZIhvcNAQcBoAQEAjAAMC8wHzAHBgUrDgMCGgQUAAAAAAAAAAAAAAAAAAAAAAAAAAAECAAAAAAAAAAAAgIIAA==
d=$(mktemp -d); mkdir "$d/w"; go build -o "$d/exporter" ./cmd/x509-certificate-exporter
new() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -out "$d/w/$1.crt" -days 30 -subj "/CN=$1" 2>/dev/null; }
show() { echo "$1"; curl -s 127.0.0.1:29793/metrics | grep -oE '^x509_source_up.*|subject_CN="[^"]*"' | sort -u; }
cat > "$d/c.yaml" <<Y
server: {listen: "127.0.0.1:29793"}
sources:
  - {kind: file, name: f, paths: ["$d/w/*"], formats: [pem, pkcs12], refreshInterval: 1s}
Y
new old
timeout 25 env -u KUBECONFIG "$d/exporter" --config "$d/c.yaml" > "$d/log" 2>&1 &
sleep 4; show "before:"
echo $archive | base64 -d > "$d/w/a.p12"
sleep 3; new added; rm "$d/w/old.crt"; sleep 8
show "11 s later, old.crt deleted and added.crt created:"
wait; rm -rf "$d"
```

Expected with a working source: `added` replaces `old`, as in the control run. The process stops by itself after 25 seconds.

**Fix:** Refuse counts above a documented limit before any derivation, and bound the work per object as well. A limit of 1,000,000 accepts the defaults of all tools tested (the highest is 600,000, NSS and GnuTLS). One forged archive with this count still costs about one second, and a Secret of 74 KB can hold a thousand of them, so also limit the sum over all keys of one Secret, for example to 5,000,000. A user with many such Secrets can still slow the source down. Only decoding outside the loop that handles the events prevents this completely. The counts of `MacData`, PBMAC1, each encrypted container (PBES2 and legacy PBE) and each shrouded key bag in an unencrypted container are readable without decryption, in about 130 lines and less than 0.1 ms. This check alone is not sufficient: a key bag inside an encrypted container carries its own count, invisible from outside, and a sender who uses the empty passphrase or the `passphraseKey` of the same Secret can write it. Close that path by not decrypting private keys at all, with the certificate-only reader of [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole), or by applying the limit inside `go-pkcs12` (upstream pull request 81, or a temporary fork). Decide this once for [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole), the PKCS#12 half of [BUG-03](01-bugs-and-correctness.md#bug-03-one-certificate-refused-by-go-hides-every-other-certificate-of-a-jks-or-pkcs12-store) and [TST-17](03-tests-and-coverage.md#tst-17-no-pkcs12-test-reads-a-key-archive-that-another-tool-wrote), because a reader that contains these limits makes the separate check unnecessary. If it is not ready for the stable release, release the limit first. Import a fork under its own module path: `replace` directives have no effect for users of the public package `pkg/cert/pkcs12`. Remove the third decode attempt, which repeats `DecodeChain` and can never succeed. A deadline that reports `parse_timeout` is only a second barrier, because Go cannot stop the abandoned goroutine.

**Regression test:** In `pkg/cert/pkcs12`, a table of archives that declare 2^31-1 and 2^63-1 iterations in the SHA MAC, in PBMAC1, in a PBES2 container, in a legacy PBE container, in a visible key bag and in a key bag nested in a container encrypted with the empty passphrase. Each must return within one second with `Pkcs12TryEmpty` true. Run each decode in a goroutine with a time limit, because the largest count never returns at this tag. In the Kubernetes source, a Secret created after such an archive, or after one Secret with 100 archives of 1,000,000 iterations, must still be published within a few seconds.

**Priority:** A `pkcs12` rule is opt-in but documented and supported, and any user who may create a matching Secret or file can trigger the defect with 75 bytes and without the passphrase. The effect is a silent and lasting stop of the whole source, which fits the denial-of-service case of P1. It is not P0 because the default configuration has no PKCS#12 rule. It is not P2 because no metric, log line or health check shows the problem and no setting limits it.

**Related:** [BUG-02](01-bugs-and-correctness.md#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole), [BUG-03](01-bugs-and-correctness.md#bug-03-one-certificate-refused-by-go-hides-every-other-certificate-of-a-jks-or-pkcs12-store), [SEC-04](#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources), [TST-17](03-tests-and-coverage.md#tst-17-no-pkcs12-test-reads-a-key-archive-that-another-tool-wrote).

### SEC-04: A huge or special file in a watched directory crashes or freezes the host certificate sources

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/file/file.go:40` (no size limit)
- `pkg/fileglob/target.go:99` (blocking open after the type check)
- `pkg/fileglob/target.go:108`
- `pkg/fileglob/fileglob.go:674` (type check by name, before the open)
- `pkg/source/kubeconfig/kubeconfig.go:183` (no type check and no size limit)
- `pkg/source/kubeconfig/kubeconfig.go:316`
- `chart/values.yaml:598`
- `chart/values.yaml:702` (this pattern includes the `emptyDir` volumes of all Pods)

**Trigger:** A less privileged user can write in a watched directory, for example an `emptyDir` below `/var/lib/kubelet/pods/**/*.crt`. The user creates a sparse file such as `truncate -s 1G x.crt`, writes a PEM file of a few megabytes full of small certificates, or alternates one name between a regular file and a FIFO. A `kubeconfig` source needs no race, because it opens its path and references without a type check.

**Expected:** The exporter opens files without blocking, accepts only regular files and reads a bounded amount, so that one unusable file adds one error and the other certificates stay monitored.

**Observed:** The complete file is read into memory. With the chart's 40 MiB limit, the `file` source handles 8 MiB and is killed at 16 MiB, at every start and for as long as the file exists. A PEM file of 3.0 MB with 9,287 small certificates is fatal at the first scrape. When `open` meets a FIFO, it waits for a writer forever: the source never scans again, even after the FIFO is gone, while `x509_source_up` stays at 1 and `/healthz` answers 200.

**Impact:** With the large file, the DaemonSet Pod restarts in a loop, and all certificates of the same DaemonSet entry lose monitoring. This includes the kubelet and the control plane if their paths are in the same entry as the Pod volumes. Each such Pod affects its own node, but a user with the built-in `edit` role can create a DaemonSet and reach every node that accepts it. With the FIFO, the exporter keeps publishing the old state without any sign, so renewals and new certificates are missed until a restart. No data is disclosed.

**Evidence:** On a Kubernetes 1.37.4 node with the chart's defaults, a Pod under the Restricted profile (UID 1000, no capabilities) placed a 100 GiB sparse file with 0 KiB on disk in its `emptyDir`; the exporter was `OOMKilled` with exit code 137 and restarted three times. With a FIFO exchange loop from the same kind of Pod, a certificate renewed on the node was still exported in its old version after the Pod was deleted, and one exporter thread waited in `wait_for_partner`, the kernel's FIFO open. Without the attack, the renewal appeared within 6 seconds. v4.2.7 has the same defects.

**Reproduction:**

Docker and Go are required. The container is limited to 40 MiB, and the sparse file uses no disk space.

```bash
T=$(mktemp -d); mkdir "$T/pki"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -out "$T/pki/ca.crt" -subj /CN=ca -days 90 2>/dev/null
CGO_ENABLED=0 go build -o "$T/exporter" ./cmd/x509-certificate-exporter
printf 'server: {listen: ":9793"}\nsources: [{kind: file, name: f, refreshInterval: 1s, paths: ["/w/pki/*.crt"]}]\n' > "$T/file.yaml"
echo 'clusters: [{name: c, cluster: {certificate-authority: pki/ref.pem}}]' > "$T/k.conf"
printf 'server: {listen: ":9793"}\nsources: [{kind: kubeconfig, name: k, refreshInterval: 1s, paths: [/w/k.conf]}]\n' > "$T/kubeconfig.yaml"
cp "$T/pki/ca.crt" "$T/pki/ref.pem"; chmod -R a+rX "$T"
run() { # the security context and the memory limit of the chart's DaemonSets
  docker run -d --name guard-test --user 0:0 --cap-drop ALL --read-only --memory 40m --memory-swap 40m \
    -v "$T:/w:ro,z" busybox:1.37 /w/exporter --config "/w/$1" >/dev/null; sleep 4; }
state() { docker inspect -f 'running={{.State.Running}} OOMKilled={{.State.OOMKilled}}' guard-test
  docker exec guard-test wget -qO- localhost:9793/metrics 2>/dev/null | grep -oE '^x509_source_up.*|subject_CN="[^"]*"'; }
run file.yaml; state; docker rm -f guard-test >/dev/null
truncate -s 1G "$T/pki/x.crt"; chmod 644 "$T/pki/x.crt"; echo "--- 1 GiB sparse file, $(du -k "$T/pki/x.crt" | cut -f1) KiB on disk"
run file.yaml; state; docker rm -f guard-test >/dev/null
echo '--- the certificate referenced by a kubeconfig becomes a FIFO'
run kubeconfig.yaml; rm "$T/pki/ref.pem"; mkfifo "$T/pki/ref.pem"; sleep 3
printf 'clusters: []\n' > "$T/k.conf"; sleep 3; state # the certificate should be gone
docker rm -f guard-test >/dev/null; rm -r "$T"
```

Result: the second run ends with `OOMKilled=true`. In the last run the kubeconfig no longer names a certificate, but `CN=ca` is still exported with `x509_source_up` 1.

**Fix:** Add one helper that opens with `O_NONBLOCK`, calls `Stat` on the descriptor, refuses everything except regular files, and reads through `io.LimitReader` with a configurable limit. The check must use the descriptor, because the name can change after `Lstat`. The default limit must leave room for real CRLs (a public list has 23 MB, see [PERF-01](04-architecture-and-maintainability.md#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits)) or be announced in the upgrade notes. The chart must set a lower limit that fits the memory of its containers, because a file of 16 MiB is fatal with 40 MiB. The size alone is not sufficient, so apply the number of certificates per object of [SEC-02](#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop) to files as well. Use the helper for watched files, kubeconfigs and referenced files, and report distinct reasons such as `file_too_large` and `not_regular`. Until then, recommend a separate DaemonSet entry for Pod volumes, which protects the certificates of the node.

**Regression test:** Read a regular file, a FIFO, a directory, `/dev/zero` and a 1 TiB sparse file through the helper, with and without path mappings; each call must return within one second, and all but the first with an error. Add a kubeconfig case whose reference is a FIFO, and assert that the next scan still runs.

**Priority:** A user without node privileges can stop host certificate monitoring, silently in the case of the FIFO. It is P2 because it needs the opt-in pattern for Pod volumes or another watched directory in which that user can write, and because only the DaemonSet entry with this path is affected. The source for Secrets continues.

**Related:** [SEC-02](#sec-02-five-secrets-full-of-small-certificates-keep-the-cluster-wide-exporter-in-an-oom-restart-loop), [SEC-15](#sec-15-filesystems-mounted-below-a-watched-host-directory-stay-writable-for-the-exporter-container), [DEP-01](#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started), [DEP-02](#dep-02-the-documented-pod-volume-pattern-keeps-x509_source_up-at-0-when-a-pod-has-a-private-data-directory), [PERF-01](04-architecture-and-maintainability.md#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits), [PERF-02](04-architecture-and-maintainability.md#perf-02-a-directory-with-several-hundred-thousand-unrelated-files-exhausts-the-memory-limit-of-the-daemonset).

### SEC-05: The project claims SLSA Build Level 3, but its provenance setup provides Level 2

**P2** · Code inspection · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `.github/workflows/release.yaml:99` (available to every step of the build job)
- `.github/workflows/release.yaml:229` (a step of the job that builds)
- `.github/workflows/release.yaml:224`
- `README.md:143` (also the badge at lines 12 and 20)
- `SECURITY.md:44`
- `docs/hardening.md:101`
- `docs/hardening.md:116`
- `chart/README.md.gotmpl:19`

**Trigger:** A consumer relies on the badge, SECURITY.md or the hardening guide to meet a Level 3 requirement.

**Expected:** SLSA requires for Build Level 3 that the secret material that authenticates the provenance "MUST NOT be accessible to the environment running the user-defined build steps", in version 1.0 and in the current version 1.2.

**Observed:** GoReleaser, the Go toolchain, the hooks and eight other actions run in the same job as `actions/attest-build-provenance`, with `id-token: write` and `attestations: write` for the whole job. Each of these steps can request the same signing identity and attest arbitrary content. No reusable workflow separates the build from the caller.

**Impact:** Consumers record a higher assurance level than the pipeline provides. A compromised build dependency could produce provenance that passes the documented check, which Level 3 is meant to exclude. The guide nevertheless says that the level implies a "non-tampered, ephemeral, isolated environment".

**Evidence:** GitHub documentation, "Artifact attestations" (<https://docs.github.com/en/actions/concepts/security/artifact-attestations>): "Artifact attestations by itself provides SLSA v1.0 Build Level 2." and "Reusable workflows can provide isolation between the build process and the calling workflow, to meet SLSA v1.0 Build Level 3." SLSA requirement "Provenance is Unforgeable": <https://slsa.dev/spec/v1.0/requirements> and <https://slsa.dev/spec/v1.2/build-requirements>. The provenance of 4.3.0-rc.1 names the project's own `release.yaml` as `builder.id`, and its 20 subjects are the archives. Images and chart have no such attestation.

**Fix:** Before the stable release, state "SLSA Build Level 2" in the badge, README.md, SECURITY.md, docs/hardening.md, docs/migration-v3-to-v4.md, the chart README template and the workflow comment. Say that it covers the archives, while images and chart are covered by signatures. To reach Level 3 later, move build and attestation to a reusable workflow, as GitHub describes, without a shared build cache, and document `gh attestation verify --signer-workflow`. The first option is recommended now, because the second one changes the release pipeline.

**Regression test:** No code test is needed for the text. If Level 3 is chosen, verify the published candidate with `gh attestation verify --signer-workflow` for the reusable workflow; the check fails with today's provenance.

**Priority:** A public security claim on every entry page is not true, and the guide derives guarantees from it. The provenance itself is valid and no artifact is exposed, so it is not P1.

**Related:** [SEC-06](#sec-06-the-documented-signature-checks-accept-any-workflow-and-any-branch-of-the-repository), [CI-13](#ci-13-the-release-job-can-restore-compiled-go-code-from-a-cache-shared-with-other-workflows).

### SEC-06: The documented signature checks accept any workflow and any branch of the repository

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `docs/hardening.md:90` (chart; the same expression is used for checksums (131), digests (229) and CI (250))
- `docs/hardening.md:281` (admission policy)
- `docs/hardening.md:108` (any repository of the organization)
- `docs/hardening.md:114` (stronger than the command)
- `docs/hardening.md:190`
- `docs/hardening.md:163` (the exact identity is presented as optional)
- `.github/workflows/scorecard.yaml:33` (another workflow that already obtains a matching identity)

**Trigger:** A consumer uses the documented command for the chart, the checksums, a digest, a CI pipeline or cluster admission. An attacker controls an account or token that can push a branch with a workflow file.

**Expected:** The recommended checks accept only what `release.yaml` signed on a release tag, as the text around them promises.

**Observed:** The expression ends after the repository name, so it matches the certificate of every workflow file on every branch. A pushed branch with a workflow that has `id-token: write` can sign any digest, without a review, the approval of the `release` environment or the GPG key of the tags. The expression does not check the version either, so an older signed image behind a newer tag passes. `gh attestation verify --owner enix` accepts any repository of the organization and does not enforce a GitHub-hosted runner.

**Impact:** Consumers and admission controllers trust more than they are told. The attacker must still deliver the artifact, for example by moving a tag. The release workflow pushes to ghcr.io with the workflow token, so another workflow with `packages: write` can probably do the same; this was not tested.

**Evidence:** With certificates from a throw-away CA, `cosign verify-blob` 3.1.7 and the documented expression accepted identities of an arbitrary workflow on a branch, of `scorecard.yaml` on `main` and of `release.yaml` on a branch, and rejected another repository. An expression anchored to `release.yaml@refs/tags/v…` rejected all of them and accepted the release tags. GitHub CLI 2.91.0 builds the pattern `(?i)^https://github.com/enix/` from `--owner` (pkg/cmd/attestation/verify/policy.go) and checks the runner only with `--deny-self-hosted-runners`.

**Reproduction:**

Bash, OpenSSL 3 and Cosign 3 are required:

```sh
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
expr=$(grep -m1 -oE "certificate-identity-regexp '[^']+'" docs/hardening.md | cut -d"'" -f2)
issuer=https://token.actions.githubusercontent.com
key() { openssl req "$@" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /O=test 2>/dev/null; }
# throw-away CA in place of Fulcio; no Sigstore service is involved
key -x509 -days 1 -keyout "$tmp/ca.key" -out "$tmp/ca.pem" -addext keyUsage=critical,keyCertSign
echo payload > "$tmp/blob"
for id in enix/x509-certificate-exporter/.github/workflows/new.yaml@refs/heads/feature \
          enix/other/.github/workflows/release.yaml@refs/tags/v4.3.0; do
  key -keyout "$tmp/key" -out "$tmp/csr"
  cat > "$tmp/ext" <<X
subjectAltName=critical,URI:https://github.com/$id
keyUsage=critical,digitalSignature
extendedKeyUsage=codeSigning
1.3.6.1.4.1.57264.1.1=DER:$(printf %s "$issuer" | od -An -v -tx1 | tr -d '\n' | sed 's/^ //; s/ /:/g')
X
  openssl x509 -req -in "$tmp/csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -days 1 -extfile "$tmp/ext" -out "$tmp/crt" 2>/dev/null
  openssl dgst -sha256 -sign "$tmp/key" "$tmp/blob" | base64 -w0 > "$tmp/sig"
  cosign verify-blob --new-bundle-format=false --insecure-ignore-sct --insecure-ignore-tlog \
    --certificate "$tmp/crt" --certificate-chain "$tmp/ca.pem" --signature "$tmp/sig" \
    --certificate-identity-regexp "$expr" --certificate-oidc-issuer "$issuer" "$tmp/blob" >/dev/null 2>&1 \
    && echo "accepted $id" || echo "rejected $id"
done
```

**Fix:** Use the exact identity `…/.github/workflows/release.yaml@refs/tags/v${VERSION}` in every example, as the image section already does. For admission use `^https://github\.com/enix/x509-certificate-exporter/\.github/workflows/release\.yaml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$`. Without the last group, the expression refuses release candidates such as this one. For archives use `--repo enix/x509-certificate-exporter --signer-workflow enix/x509-certificate-exporter/.github/workflows/release.yaml --source-ref refs/tags/v${VERSION} --deny-self-hosted-runners`, which passes for 4.3.0-rc.1. Rewrite the last paragraph of "Trust chain": with the exact identity, the trust rests on who can create `v*` tags, so mention the tag protection.

**Regression test:** Extract the identity expressions from docs/hardening.md in a script test. Assert that each accepts `release.yaml` on a version tag and rejects `release.yaml` on a branch and another workflow file. The two rejections fail today.

**Priority:** An attacker needs write access to the repository, which is a high bar. The guide says explicitly that a stolen account is not enough, and the weak check removes the benefit of the reviews, the protected environments and the signed tags. The exact form exists in the guide, so it is not P1.

**Related:** [SEC-05](#sec-05-the-project-claims-slsa-build-level-3-but-its-provenance-setup-provides-level-2), [SEC-07](#sec-07-the-documented-policy-controller-example-rejects-the-official-images).

### SEC-07: The documented policy-controller example rejects the official images

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `docs/hardening.md:270`
- `docs/hardening.md:278` (no `signatureFormat`, so the legacy format is expected)
- `docs/hardening.md:288` (not true for policy-controller)
- `.github/workflows/release.yaml:187` (Cosign 3 writes signatures in the bundle format by default)
- `.goreleaser.yaml:302` (no option that selects the legacy format)

**Trigger:** An administrator applies the `ClusterImagePolicy` of the hardening guide to a namespace that policy-controller checks, and deploys an official image.

**Expected:** The controller admits the signed image.

**Observed:** The validation code of policy-controller 0.15.1, the current release, refuses the image with `no signatures found`. Without `signatureFormat`, it looks for the legacy signature format, while Cosign 3, with the options of this project, stores the signature only as a bundle in an OCI referrer. With `signatureFormat: bundle` alone, it answers `bundle support for image signatures is not yet implemented`.

**Impact:** New exporter Pods are refused in the enforced namespaces, for example after a node drain or an upgrade. The guide also omits that only namespaces with the label `policy.sigstore.dev/include=true` are checked, and that an image without a matching policy is refused there by default.

**Evidence:** The project's own policy tester (`cmd/tester`), which calls the same `ValidatePolicy` function as the webhook, rejected 4.0.0, 4.2.7 and 4.3.0-rc.1 with the documented policy. A policy that requires the attestation type `https://sigstore.dev/cosign/sign/v1` in the bundle format accepted all three, and rejected an unsigned image of the same repository and another identity. The same tool accepted an image with a legacy keyless signature, so the setup works. The message for bundles comes from Cosign 3.0.5, pkg/cosign/verify.go, function `VerifyImageSignatures`. The policy was not run in a cluster.

**Reproduction:**

The tester comes from policy-controller 0.15.1. It reads the public image and needs no cluster:

```sh
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git clone -q --depth 1 -b v0.15.1 https://github.com/sigstore/policy-controller "$tmp/src" 2>/dev/null
(cd "$tmp/src" && CGO_ENABLED=0 go build -o "$tmp/tester" ./cmd/tester)
sed -n '/apiVersion: policy.sigstore.dev/,/subjectRegExp:/s/^  //p' docs/hardening.md > "$tmp/doc.yaml"
sed 's/^    - keyless:/    - signatureFormat: bundle\n      keyless:/' "$tmp/doc.yaml" > "$tmp/bundle.yaml"
{ cat "$tmp/bundle.yaml"; printf '      attestations:\n        - name: signature\n          predicateType: https://sigstore.dev/cosign/sign/v1\n'; } > "$tmp/fixed.yaml"
image=quay.io/enix/x509-certificate-exporter@sha256:46c4266cae70d8c7fd1b5b321b551c71268708af4dc33a001ec6919f894dc7dd # 4.3.0-rc.1
for policy in doc bundle fixed; do
  "$tmp/tester" --log-level error --policy "$tmp/$policy.yaml" --image "$image" 2>/dev/null && rc=0 || rc=$?
  echo "$policy.yaml: exit code $rc"
done
```

**Fix:** Add `signatureFormat: bundle` to the authority and an `attestations` entry with a name and `predicateType: https://sigstore.dev/cosign/sign/v1`. This works because Cosign 3 signs an in-toto statement of this type. Use the strict `subjectRegExp` for release tags at the same time. State that the example was checked with policy-controller 0.15.1, that `signatureFormat` needs 0.13.0 or later, and mention the namespace label and the default for unmatched images. Correct the sentence about caching: policy-controller ships without a result cache, and Kyverno caches successful results for 60 minutes by default.

**Regression test:** In a scheduled or release job, extract the policy from the guide and run the policy tester on the released image and on an unsigned image. The first must pass and the second must fail. The first check fails today.

**Priority:** The documented policy blocks every official 4.x image wherever it is enforced. It applies only to clusters that run this controller and opted in, and the refusal is explicit, so it is not P1.

**Related:** [SEC-06](#sec-06-the-documented-signature-checks-accept-any-workflow-and-any-branch-of-the-repository).

### SEC-08: The pprof endpoint listens on every interface when no address is given

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `internal/config/config.go:51`
- `cmd/x509-certificate-exporter/main.go:66`
- `internal/config/config.go:46` in v4.2.7 (Same default)

**Trigger:** `--profile`, or `diagnostics.pprof.enabled` without an address.

**Expected:** A debugging endpoint listens on the loopback interface unless the operator chooses another address.

**Observed:** The server listens on `:6060` without authentication, even if the metrics port requires TLS or client certificates.

**Impact:** Any host that reaches the port can read stacks, heap profiles and the command line, and can start CPU profiles.

**Evidence:** With `--profile` alone, the log shows `addr=:6060`, and requests from another network namespace for the goroutine, heap and command line pages receive 200.

**Reproduction:**

Start the exporter with `--profile` in a container and request `/debug/pprof/goroutine` through the address of the container.

**Fix:** Use `127.0.0.1:6060` as the default and mention `kubectl port-forward` in the help text.

**Regression test:** Assert that the default address resolves to a loopback address.

### SEC-09: The chart cannot render namespaced permissions for an exporter that watches one namespace

**P3** · Architecture recommendation · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/clusterrole.yaml:21`
- `chart/templates/clusterrole.yaml:40` (Does not depend on `includeNamespaces`)
- `chart/templates/clusterrole.yaml:56` (Names apply in every namespace)
- `chart/README.md.gotmpl:285` (Documents that filters do not reduce permissions)
- `docs/faq.md:187`
- `cmd/x509-certificate-exporter/main.go:756` (Namespaced requests for one literal name)
- `chart/templates/daemonset.yaml:164` (No `automountServiceAccountToken` field in the Pod)

**Trigger:** Set `secretsExporter.includeNamespaces` to one literal name.

**Expected:** The chart can create a Role and a RoleBinding in that namespace.

**Observed:** The chart renders the same ClusterRole with `list` and `watch` on all Secrets. With `rbac.create=false` and a Role that allows `list` and `watch` in one namespace, the exporter collects Secrets and ConfigMaps normally. This stops working with an exclusion, a namespace label filter, a second name or a pattern, because requests then cover the cluster.

**Impact:** A compromised exporter Pod can read every Secret, although the configuration needs one namespace. A team without cluster-wide rights cannot install the chart with its own RBAC. DaemonSet Pods without the proxy also receive an API token that they do not use.

**Evidence:** Ten configurations were run on a k3s cluster with a Role in one namespace. A `passphraseSecretRef` also needs get on that Secret in the referenced namespace. The `caBundles` source stays down with a namespaced Role because it reads cluster-scoped kinds, and the proxy needs cluster-wide token and access reviews.

**Reproduction:**

Install with `rbac.create=false`, a ServiceAccount bound to a Role with list and watch on secrets in one namespace, and `includeNamespaces` set to this name. Compare `x509_source_up` with and without an exclusion.

**Fix:** Add an option that renders a Role and a RoleBinding for one literal namespace, and refuse it with exclusions, label filters or `caBundles`. Until then, add the `rbac.create=false` example to the README. Set `automountServiceAccountToken: false` on DaemonSet Pods when the proxy is disabled.

**Regression test:** Render fixture with one literal namespace and the option, which expects a Role and no ClusterRole rule on Secrets.

**Related:** [SEC-11](#sec-11-with-hostnetwork-processes-on-the-node-can-read-metrics-without-passing-through-the-rbac-proxy).

### SEC-10: The configuration checksum in the Pod template allows offline guessing of a weak literal passphrase

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/templates/_helpers.tpl:133`

**Trigger:** Set a literal `pkcs12.passphrase` or `jks.passphrase` in `secretsExporter.secretTypes`.

**Expected:** Data that the view role can read does not depend on the passphrase alone.

**Observed:** The configuration moves to a Secret, but the Pod template carries its plain SHA-256. A user with the view role cannot read the Secret and can read the annotation on the Deployment. With the same chart version and values, a script found the word `changeit` after one million guesses in 1.2 seconds on one core.

**Impact:** Such a user can recover a weak keystore passphrase if the rest of the configuration is known, for example from a public or shared values file. One wrong byte elsewhere makes every guess fail. A random passphrase is not at risk.

**Evidence:** The permissions were checked with `kubectl auth can-i` for a ServiceAccount bound to view. The guessing script rendered the chart offline and compared hashes. The chart of v4.2.7 has the same checksum, and in addition writes the literal passphrase in plain text to a ConfigMap, which the view role can read.

**Reproduction:**

Install the chart with a literal passphrase, read the `checksum/config` annotation with a view-only ServiceAccount, render the same values offline with candidate passphrases, and compare the SHA-256 of `config.yaml`.

**Fix:** Compute the checksum without literal passphrases, and document that the Deployment must then be restarted by hand after a passphrase change. Another solution is to recommend `passphraseSecretRef` only and deprecate literal values.

**Regression test:** Render two different literal passphrases and require the same checksum. The two differ today.

### SEC-11: With `hostNetwork`, processes on the node can read metrics without passing through the RBAC proxy

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/values.yaml:1268` (The statement is not true with `hostNetwork`)
- `chart/templates/daemonset.yaml:142`
- `chart/templates/daemonset.yaml:164`
- `chart/templates/_helpers.tpl:60`

**Trigger:** Enable `rbacProxy` and `hostNetwork` with at least one DaemonSet.

**Expected:** The combination is refused, or the documentation states that the port is open on the node.

**Observed:** The exporter listens on 127.0.0.1:9091 of the node. An unauthenticated request from the network namespace of the node returns `x509_cert_not_after`. Without `hostNetwork`, the same request is refused.

**Impact:** Any local process and any Pod with host networking can bypass the authentication that the operator enabled. The data are subjects, serial numbers, file paths and dates, and contain no keys.

**Evidence:** Both cases were installed on a k3s cluster and tested with wget in the node container.

**Reproduction:**

Install with `rbacProxy.enabled=true`, `hostNetwork=true` and one DaemonSet, then request `http://127.0.0.1:9091/metrics` from the node.

**Fix:** Correct the comment on `upstreamListenPort` and describe this limit next to `hostNetwork`. Failing the render for the combination is another option, with `webConfiguration` as the alternative on the node network.

**Regression test:** Render test for the combination that expects the failure, or a documentation check if it stays allowed.

**Related:** [SEC-09](#sec-09-the-chart-cannot-render-namespaced-permissions-for-an-exporter-that-watches-one-namespace).

### SEC-12: The development registry accepts anonymous pushes on every network interface

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `Taskfile.yml:470` (no host address)
- `Taskfile.yml:469`
- `Taskfile.yml:300` (the E2E registry is limited to loopback)
- `Tiltfile:33` (only loopback access is needed)

**Trigger:** A developer runs `task dev:up` or `task dev:cluster:up` on a machine that others can reach, for example on an office or conference network.

**Expected:** The registry listens on `127.0.0.1` only, as the message of the task says and as the E2E task does.

**Observed:** k3d binds a port without a host address to `0.0.0.0`. The registry has no authentication, so any host that reaches port 5000 can list, download, push and replace images. The registry stays up until `task dev:down`.

**Impact:** Someone on the same network can overwrite the tag of the exporter image, which the dev cluster runs the next time it pulls it, with access to that cluster's Secrets. Docker publishes ports through its own firewall rules, so a host firewall does not always block the access.

**Evidence:** `k3d registry create <name> --port 45991` with k3d 5.9.0 gives `5000/tcp -> 0.0.0.0:45991`. Through the LAN address of the host, `GET /v2/_catalog` answers 200 and `POST /v2/demo/blobs/uploads/` answers 202 without credentials. With `--port 127.0.0.1:45991` the same request is refused. `DefaultAPIHost` in `pkg/types/defaults.go` of k3d is `0.0.0.0`.

**Fix:** Use `--port "127.0.0.1:$_DEV_REGISTRY_PORT"`. The cluster reaches the registry through the Docker network and Tilt already pushes to `127.0.0.1`, so nothing else changes. Existing registries keep the old binding until they are recreated with `task dev:down`.

**Regression test:** In `scripts/tests`, run `task dev:cluster:up` with a stub `k3d` and require a loopback address in the `registry create` arguments, as for the E2E task.

### SEC-13: The local Renovate tasks give a personal GitHub token to an image that is not pinned by digest

**P3** · Architecture recommendation · Already in v4.2.7 · Fix: local change

**References:**

- `Taskfile.yml:37`
- `Taskfile.yml:139`
- `Taskfile.yml:148` (read-write mount of the checkout)
- `dagger/base.go:14` (same image, pinned)
- `renovate.json5:260` (the stated reason for pinning)
- `renovate.json5:99`
- `.claude/settings.json:24` (runs without confirmation in the shared agent settings)

**Trigger:** A maintainer runs `task renovate:plan` or `task renovate:patch` while the tag `renovate/renovate:45.57.0` on Docker Hub points to a malicious image.

**Expected:** `renovate.json5` explains that images which inherit tokens are pinned by digest because they are the real supply-chain target. An image that receives the developer's own token follows the same rule.

**Observed:** Both tasks pull the image by tag only. They pass the token of the GitHub CLI, which normally has the `repo` scope of the user, and mount the whole working tree with write access. Renovate needs the token only to read public release data. The list of deliberate exceptions in `renovate.json5` names the K3s image and the Prometheus chart, but not this image.

**Impact:** Control of that tag would give access to every repository that the maintainer can write to, and write access to the checkout, including its scripts and Git hooks.

**Evidence:** Reading of the Taskfile, `dagger/base.go` and `renovate.json5`. The GitHub CLI manual for `gh auth login` lists `repo`, `read:org` and `gist` as the minimum scopes of its token. The two references to the image already move together through the `renovate` group.

**Fix:** Pin `RENOVATE_IMAGE` with the digest used in `dagger/base.go` and add an optional `currentDigest` group to the matching regex manager. Prefer a dedicated variable for a token without scopes, which is sufficient for public data, and fall back to no token instead of the CLI token. Mount the checkout read-only if the lookup mode accepts it. This last point was not tested.

**Regression test:** Check in `scripts/tests` that the image reference of the Taskfile contains a digest and equals `renovateImage` in `dagger/base.go`.

### SEC-14: The dev loop and the E2E suite execute the unpinned default branch of the Tilt extensions

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `Tiltfile:80`
- `test/e2e/Tiltfile:109`
- `Taskfile.yml:349` (also a gate of the release)

**Trigger:** Any first run of `task dev:up` on a machine, and every E2E job, because the runner starts without a cached copy.

**Expected:** Third-party code that runs in the pipeline is pinned and updated by Renovate, as the actions, images, Nix inputs and Go tools of this repository are.

**Observed:** `ext://helm_resource` makes Tilt clone the default branch of `tilt-dev/tilt-extensions` and run its Python helpers on the host for every Helm installation. Neither Tiltfile gives a revision and Renovate does not know about it. Two runs of the same commit of this project can use different code.

**Impact:** A faulty upstream change can break the release gate without any change here. A malicious one executes with the rights of the developer, including access to Docker. In CI the effect is limited to the runner and to the result of the E2E job.

**Evidence:** After an evaluation of the project's Tiltfile with Tilt 0.37.7 and an empty data directory, the extension checkout is on `master` at the newest upstream commit (2026-11-18). With `v1alpha1.extension_repo(name="default", url="https://github.com/tilt-dev/tilt-extensions", ref="<older commit>")` before the `load`, the checkout stays at the given commit and the same four resources are defined.

**Fix:** Declare the `default` extension repository with a full commit SHA before each `load`, in both Tiltfiles, and add a regex manager with the `git-refs` data source to `renovate.json5` so that the two references move together.

**Regression test:** Assert in `scripts/tests` that every Tiltfile with an `ext://` load also declares `extension_repo` with a 40-character revision, and that both use the same one.

### SEC-15: Filesystems mounted below a watched host directory stay writable for the exporter container

**P3** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `chart/templates/daemonset.yaml:110` (not recursive)
- `docs/examples/README.md:36`
- `chart/README.md.gotmpl:356`

**Trigger:** A watched host directory contains other mounts when the exporter starts, for example `/var/lib/kubelet/pods` with the Secret, projected, memory-backed `emptyDir`, CSI and `local` volumes of other Pods. Code runs in the exporter container, for example through a compromised dependency.

**Expected:** The container cannot write below a mount that the chart declares and documents as read-only.

**Observed:** `readOnly: true` applies to the top mount only. From the exporter container of the chart (UID 0, no capabilities), files can be created in the Secret, projected, memory, CSI and `local` volumes of another Pod, and existing files that belong to root can be changed. ConfigMap and disk-backed `emptyDir` volumes are read-only.

**Impact:** A compromised exporter can change the certificates and Secrets that other Pods on the node read, although the documentation presents the mounts as read-only. Without a compromise there is no effect.

**Evidence:** On a Kubernetes 1.37.4 node with containerd 2.3.8, the exporter container of the chart created files in five of seven volume types. A container with the same mount and security context overwrote `tls.crt` in the Secret volume of another Pod, and that Pod read the changed content; a token that belongs to UID 1000 was refused. With `recursiveReadOnly: IfPossible` the same writes failed with `Read-only file system`. The Kubernetes documentation (concepts/storage/volumes, "Read-only mounts") states: "On Linux, read-only mounts are not recursively read-only by default."

**Fix:** Decide together with the mount propagation of the same mounts, because the API server refuses `recursiveReadOnly` with `HostToContainer`. Recommended: `HostToContainer` below the kubelet directory, so that later volumes are monitored ([DEP-01](#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started)), `recursiveReadOnly: IfPossible` when propagation is set to `None` and the cluster knows the field, and a sentence in the chart README and `docs/examples/README.md` that nested mounts stay writable in the first case.

**Regression test:** Add render tests for both combinations: `recursiveReadOnly: IfPossible` with propagation `None`, and its absence with `HostToContainer`.

**Related:** [DEP-01](#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started).

## Deployment

### DEP-01: The DaemonSets never see Secret, projected or CSI volumes that are mounted after the exporter started

**P1** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/daemonset.yaml:109` (no `mountPropagation` in this volume mount)
- `chart/templates/daemonset.yaml:110`
- `chart/values.yaml:702` (documents the affected pattern)
- `chart/README.md.gotmpl:356` (no mention of later mounts)

**Trigger:** `watchDirectories` contains `/var/lib/kubelet/pods/**/*.crt`, the example in `chart/values.yaml`, or any directory below which the host mounts a filesystem later. A Pod with such a volume starts after the exporter Pod.

**Expected:** The exporter collects the certificates of every Pod on the node, as the value comment states.

**Observed:** The chart renders the host mounts without `mountPropagation`, so Kubernetes applies `None` and later host mounts stay invisible in the container. For a Pod started after the exporter, certificates in Secret, projected, memory-backed `emptyDir`, CSI and `local` persistent volumes are missing. ConfigMap and disk-backed `emptyDir` volumes are found, because they are plain directories. `x509_source_up` stays at 1 and no error is counted.

**Impact:** The DaemonSet misses most TLS certificates that Pods mount until its container restarts, and its coverage changes with every restart. The source for Secrets, which is enabled by default, still exports the certificates of `kubernetes.io/tls` Secrets. CSI, projected, memory-backed and `local` volumes have no other source. An in-place container restart is enough to pick up the volumes that exist at that moment.

**Evidence:** On a Kubernetes 1.37.4 node with containerd 2.3.8, two DaemonSets differed only in `mountPropagation`. With the chart's rendering, a later Pod had 0 of its Secret, projected, memory, CSI and `local` volume certificates; with `HostToContainer` all of them appeared at the next scan. The Kubernetes documentation (concepts/storage/volumes, "Mount propagation") states that `None` "will not receive any subsequent mounts that are mounted to this volume or any of its subdirectories by the host".

**Reproduction:**

```bash
# KUBECONFIG points to a disposable cluster, for example k3d. All resources stay in the namespaces demo and exporter.
T=$(mktemp -d); kubectl create ns demo; kubectl create ns exporter
pod() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/k" -out "$T/c" -subj "/CN=$1" -days 90 2>/dev/null
  kubectl -n demo create secret tls "$1" --cert="$T/c" --key="$T/k"
  kubectl -n demo apply -f - <<Y
{apiVersion: v1, kind: Pod, metadata: {name: $1}, spec: {
  containers: [{name: c, image: "registry.k8s.io/pause:3.10", volumeMounts: [{name: tls, mountPath: /tls}]}],
  volumes: [{name: tls, secret: {secretName: $1}}]}}
Y
  kubectl -n demo wait --for=condition=Ready "pod/$1" --timeout=60s
}
scrape() {
  kubectl -n exporter rollout status ds --timeout=90s; sleep 8
  p=$(kubectl -n exporter get pod -o jsonpath='{.items[0].metadata.name}')
  kubectl get --raw "/api/v1/namespaces/exporter/pods/$p:9793/proxy/metrics" |
    grep -oE '^x509_source_up.*|subject_CN="(before|after)"' | sort | uniq -c
}
pod before
helm install p ./chart -n exporter --set image.tag=4.3.0-rc.1,secretsExporter.enabled=false \
  --set prometheusServiceMonitor.create=false,prometheusRules.create=false,hostPathsExporter.refreshInterval=3s \
  --set 'hostPathsExporter.daemonSets.pods.watchDirectories={/var/lib/kubelet/pods/**/tls.crt}'
scrape; pod after; echo '--- Pod "after" started after the exporter'; scrape
kubectl -n exporter delete pod --all; echo '--- exporter restarted'; scrape
helm uninstall p -n exporter; kubectl delete ns demo exporter; rm -r "$T"
```

Result: the second scrape still lists only `before`, with `x509_source_up` 1. `after` appears once the exporter restarts.

**Fix:** Render `mountPropagation` on the host path mounts through a new value. Use `HostToContainer` by default for watched directories at or below the kubelet directory only, and `None` for all others. Users must also be able to set `None` below the kubelet directory. Directories such as `/etc/kubernetes` gain nothing from it, and on a host mount that is neither shared nor a slave, containerd refuses to create the container (`is not a shared or slave mount`). Document this requirement, which systemd meets by default. Do not release this change alone: it makes volumes visible that other Pods can write, private data directories and a second copy of each Secret certificate. It belongs together with [SEC-04](#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources), the patterns of [DEP-02](#dep-02-the-documented-pod-volume-pattern-keeps-x509_source_up-at-0-when-a-pod-has-a-private-data-directory) and [BUG-15](01-bugs-and-correctness.md#bug-15-recursive-patterns-export-each-certificate-of-a-secret-configmap-or-projected-volume-twice). `recursiveReadOnly` cannot be combined with this setting, so the choice also decides whether nested mounts stay writable ([SEC-15](#sec-15-filesystems-mounted-below-a-watched-host-directory-stay-writable-for-the-exporter-container)).

**Regression test:** Add a render test that expects `mountPropagation: HostToContainer` on the mounts below the kubelet directory, and its absence on other mounts and with `None`. Add an end-to-end case that starts a Pod with a TLS Secret volume after the DaemonSet is ready and waits for its certificate. This case cannot show the failure on a private mount, because k3d makes `/` a shared mount.

**Priority:** The pattern is the example in `values.yaml`, and the certificates in the Secret, projected, CSI, memory-backed and `local` volumes of every Pod that starts after the exporter are silently missing. For CSI and projected volumes no other source exists, and no chart value corrects it. It is not P0 because no default setting or shipped distribution example uses the pattern.

**Related:** [BUG-15](01-bugs-and-correctness.md#bug-15-recursive-patterns-export-each-certificate-of-a-secret-configmap-or-projected-volume-twice), [SEC-04](#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources), [SEC-15](#sec-15-filesystems-mounted-below-a-watched-host-directory-stay-writable-for-the-exporter-container), [DEP-02](#dep-02-the-documented-pod-volume-pattern-keeps-x509_source_up-at-0-when-a-pod-has-a-private-data-directory).

### DEP-02: The documented Pod volume pattern keeps `x509_source_up` at 0 when a Pod has a private data directory

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/values.yaml:702` (recommends the pattern without its condition)
- `chart/values.yaml:678` (UID 0 without capabilities cannot enter private directories of other users)
- `pkg/fileglob/fileglob.go:620`
- `pkg/source/file/file.go:198`
- `internal/config/config.go:110` (supported by the exporter, not offered by the chart)
- `docs/examples/README.md:40` (the capability is mentioned for control plane files only)

**Trigger:** `watchDirectories` contains `/var/lib/kubelet/pods/**/*.crt` with the chart's default security context, and a Pod on the node has a volume with a directory of mode 0700 that belongs to another UID, or a private `*.crt` file. A PostgreSQL data directory is a typical case. Any Pod can also create such a directory on purpose in its `emptyDir`.

**Expected:** The pattern given as an example works on an ordinary node, or its description names the condition.

**Observed:** Root without `DAC_READ_SEARCH` cannot list the directory. Every scan counts `permission_denied` and logs a warning, `x509_source_up` stays at 0, and `SourceDown` fires for as long as the Pod runs. Ordinary Pods, Secret volumes with `defaultMode: 0400` and `emptyDir` volumes with an `fsGroup` cause no error.

**Impact:** Operators get a permanent critical alert that says nothing about their certificates and hides a later real failure of the same source. The likely reactions are to disable the alert or to grant `DAC_READ_SEARCH` to a Pod with host mounts.

**Evidence:** On a Kubernetes 1.37.4 node, the PostgreSQL 17 image with its data directory in an `emptyDir` produced `permission_denied` at each scan and `x509_source_up` 0, both at the root of the volume and in a subdirectory. With PostgreSQL still running, one pattern per volume type, such as `/var/lib/kubelet/pods/*/volumes/kubernetes.io~secret/*/*.crt`, gave `x509_source_up` 1, no error, and every Secret and projected certificate once. A pattern for CSI volumes, `kubernetes.io~csi/*/mount/*.crt`, brings the defect back: with one private volume root of UID 70, `x509_source_up` is 0 again.

**Reproduction:**

```bash
# KUBECONFIG points to a disposable cluster, for example k3d. All resources stay in the namespaces demo and exporter.
kubectl create ns demo; kubectl create ns exporter
kubectl -n demo apply -f - <<Y
{apiVersion: v1, kind: Pod, metadata: {name: private}, spec: {securityContext: {runAsUser: 1000},
  containers: [{name: c, image: "registry.k8s.io/e2e-test-images/busybox:1.29-4", volumeMounts: [{name: v, mountPath: /v}],
    command: [sh, -c, "mkdir -m 700 /v/pgdata && sleep 3600"]}], volumes: [{name: v, emptyDir: {}}]}}
Y
kubectl -n demo wait --for=condition=Ready pod/private --timeout=60s
helm install p ./chart -n exporter --set image.tag=4.3.0-rc.1,secretsExporter.enabled=false \
  --set prometheusServiceMonitor.create=false,prometheusRules.create=false,hostPathsExporter.refreshInterval=3s \
  --set 'hostPathsExporter.daemonSets.pods.watchDirectories={/var/lib/kubelet/pods/**/*.crt}'
scrape() {
  kubectl -n exporter rollout status ds --timeout=90s; sleep 8
  p=$(kubectl -n exporter get pod -o jsonpath='{.items[0].metadata.name}')
  kubectl get --raw "/api/v1/namespaces/exporter/pods/$p:9793/proxy/metrics" |
    grep -E '^x509_source_up|^x509_source_errors_total.* [1-9]'
}
scrape
kubectl -n demo delete pod private --grace-period=0 --force; echo '--- without the Pod'; sleep 5; scrape
helm uninstall p -n exporter; kubectl delete ns demo exporter
```

Result: `x509_source_up` is 0 with a growing `permission_denied` count while the Pod runs, and 1 after it is deleted.

**Fix:** Replace the example with one pattern per volume type: `/var/lib/kubelet/pods/*/volumes/kubernetes.io~secret/*/*.crt`, and the same for `kubernetes.io~projected` and `kubernetes.io~configmap`. Mention `kubernetes.io~csi/*/mount/*.crt` only for drivers that deliver certificates and in a separate DaemonSet entry, because CSI directories also contain persistent volumes with private or writable content. Expose `excludePaths` in the chart for recursive patterns, and state next to them that private directories need an exclusion or `DAC_READ_SEARCH`. These patterns find the volumes of later Pods only together with the correction of [DEP-01](#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started).

**Regression test:** Extend the end-to-end scenario with a Pod that creates a 0700 directory of UID 1000 in an `emptyDir`, use the patterns of the documentation, and assert `x509_source_up` 1 and no `permission_denied`. Add a render test for `excludePaths`.

**Priority:** The documented pattern raises a permanent critical alert on nodes that run a common kind of workload, such as PostgreSQL. All readable certificates are still exported, the reason is counted and logged, and a narrower pattern avoids the problem.

**Related:** [BUG-15](01-bugs-and-correctness.md#bug-15-recursive-patterns-export-each-certificate-of-a-secret-configmap-or-projected-volume-twice), [SEC-04](#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources), [DEP-01](#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started), [DEP-08](#dep-08-the-systemd-example-of-the-faq-cannot-read-the-lets-encrypt-certificates-that-it-is-configured-to-watch).

### DEP-03: Offline rendering replaces the RBAC proxy certificate each time and interrupts verified scrapes

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/rbacproxy-tls.secret.yaml` (Source not read. The behavior comes from the rendered output)
- `chart/README.md.gotmpl:575` (States that offline renders generate a new pair, without the consequence for GitOps tools)
- `chart/values.yaml:1234`
- `docs/migration-v3-to-v4.md:56` (The Argo CD snippet does not mention the setting)

**Trigger:** Set `rbacProxy.enabled=true` without `rbacProxy.tls.existingSecretName`, and deploy with Argo CD or with `helm template` and `kubectl apply`.

**Expected:** Rendering unchanged input gives the same manifests, or the documentation tells users of these tools to supply their own certificate Secret.

**Observed:** Each offline render contains a new `tls.crt` and `tls.key`. After a second apply, a client that trusts the certificate in the Secret fails verification until kubelet updates the mounted file and the proxy reloads it: 112 seconds in the test. Argo CD 3.6.7 keeps its cached manifests during normal refreshes. When it renders again, it applies a new certificate with `selfHeal` and otherwise stays OutOfSync on the Secret.

**Impact:** Prometheus loses the target for up to about two minutes after each new render, because the monitors of this version trust the certificate in the Secret by default. A failed scrape also makes the certificate series stale, so pending alerts start their waiting period again. Flux is not affected according to its documentation, because its Helm controller performs real Helm upgrades, which reuse the existing pair.

**Evidence:** Two renders of the same input differ only in `tls.crt` and `tls.key`, and are identical with `existingSecretName` or without the proxy. The interruption was timed on a k3s 1.37 cluster with curl and the CA from the Secret. Argo CD states in its Helm user guide that Helm is only used to inflate charts with `helm template`, and its repository server caches manifests for 24 hours by default.

**Reproduction:**

```bash
# From a checkout of the tag, with Helm 3.10 or later (no cluster needed).
d=$(mktemp -d)
render() { helm template r ./chart --set rbacProxy.enabled=true "$@"; }
render > "$d/1.yaml"; render > "$d/2.yaml"
echo "changed lines between two renders of the same input:"
diff "$d/1.yaml" "$d/2.yaml" | grep '^<' | cut -c1-14
render --set rbacProxy.tls.existingSecretName=proxy-tls > "$d/3.yaml"
render --set rbacProxy.tls.existingSecretName=proxy-tls > "$d/4.yaml"
cmp "$d/3.yaml" "$d/4.yaml" && echo "identical with existingSecretName"
rm -r "$d"
```

**Fix:** State next to `rbacProxy.enabled` and in the Argo CD snippet that `existingSecretName` is needed with tools that render offline. An optional cert-manager Certificate, or a value that makes the chart fail instead of generating a pair, would prevent the mistake.

**Regression test:** Render the proxy configuration twice with `existingSecretName` and require identical output. Add an assertion that the documented Argo CD values set `existingSecretName` when the proxy is enabled.

**Priority:** The trigger needs the optional RBAC proxy and a tool that renders without cluster access, and `existingSecretName` avoids it. The effect is a repeated scrape interruption or a permanent difference in Argo CD.

### DEP-04: The strict root schema rejects the usual `enabled` condition of a parent chart

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/values.schema.json:3`

**Trigger:** A parent chart declares the dependency with `condition: x509-certificate-exporter.enabled` and sets that value to true.

**Expected:** The subchart renders, as chart 3.21.0 did and as the Helm documentation suggests with its `subchart1.enabled` example.

**Observed:** Helm passes the `enabled` key to the subchart, whose schema refuses it with `at '': additional properties 'enabled' not allowed`. With `false`, the dependency is removed before validation and nothing fails. Charts 4.0.0, 4.2.7 and this version behave in the same way.

**Impact:** Umbrella charts that worked with version 3 cannot be upgraded without renaming the condition, and the migration guide does not mention it. A condition outside the values of the subchart, such as `global.x509.enabled`, works.

**Evidence:** The same parent chart was rendered with four versions of the dependency. Chart 3.21.0 renders 7 objects with `enabled=true`, and the three version 4 charts fail.

**Reproduction:**

```bash
# From a checkout of the tag, with Helm 3.10 or later (no cluster needed).
d=$(mktemp -d)
mkdir -p "$d/platform/charts"
helm package ./chart --version 4.3.0-rc.1 -d "$d/platform/charts" >/dev/null
cat > "$d/platform/Chart.yaml" <<'YAML'
apiVersion: v2
name: platform
version: 0.1.0
dependencies:
- name: x509-certificate-exporter
  version: 4.3.0-rc.1
  repository: ""
  condition: x509-certificate-exporter.enabled
YAML
for v in true false; do
  echo "enabled=$v"
  helm template p "$d/platform" --set "x509-certificate-exporter.enabled=$v" 2>&1 |
    grep -E "additional properties|^kind:" | sort | uniq -c
done
rm -r "$d"
```

**Fix:** Accept an optional boolean `enabled` at the root of the schema, and fail with a clear message when it is false in a standalone installation. Otherwise, document the condition path to use in the README and in the migration guide.

**Regression test:** Render a parent chart with this condition set to true and to false.

**Priority:** A common Helm idiom for umbrella charts fails completely, but the error is immediate and another condition path works.

### DEP-05: The migration hook ignores scheduling settings and `global.imageRegistry`, and has no deadline

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/migrations/pre-upgrade.yaml:73` (No `activeDeadlineSeconds`)
- `chart/templates/migrations/pre-upgrade.yaml:86` (No tolerations, `nodeSelector` or affinity in the Pod)
- `chart/templates/migrations/pre-upgrade.yaml:97`
- `chart/templates/_helpers.tpl:482` (Only `migration.image.registry` is used)
- `chart/values.yaml:51`

**Trigger:** Upgrade a version 3 release on a cluster where every eligible node has a taint that `secretsExporter.tolerations` accepts, or where images must come from the registry set in `global.imageRegistry`.

**Expected:** The hook Pod runs wherever the exporter can run and pulls its image from the configured global registry.

**Observed:** The exporter runs, but the hook Pod stays Pending with `untolerated taint(s)` until Helm times out and marks the upgrade as failed. The schema refuses `migration.tolerations`. The kubectl image keeps `registry.k8s.io` when `global.imageRegistry` is set, and only `migration.image.registry` changes it.

**Impact:** The upgrade cannot succeed with chart values on such a cluster. The previous release keeps running, so monitoring is not lost. Deleting the old Deployment and Service by hand avoids the hook, but the failed migration Job must be deleted first, because it can otherwise start later and delete the upgraded objects ([DEP-21](#dep-21-a-migration-job-left-by-a-failed-upgrade-can-later-delete-the-upgraded-deployment-and-service)).

**Evidence:** The failure and the manual workaround were run on a tainted single-node k3s cluster with charts 3.21.0 and this version. A prototype that inherits the scheduling fields, applies the global registry and sets a deadline works in the same test.

**Reproduction:**

```bash
# From a checkout of the tag, with kubectl and helm pointed at a disposable
# single-node cluster. Every step uses the namespace x509-hook.
d=$(mktemp -d)
node=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
kubectl taint node "$node" dedicated=infra:NoSchedule
cat > "$d/values.yaml" <<'YAML'
secretsExporter:
  tolerations: [{key: dedicated, operator: Equal, value: infra, effect: NoSchedule}]
prometheusServiceMonitor: {create: false}
prometheusRules: {create: false}
YAML
helm install t oci://quay.io/enix/charts/x509-certificate-exporter --version 3.21.0 \
  -n x509-hook --create-namespace -f "$d/values.yaml" --wait --timeout 90s 2>&1 | grep STATUS
helm upgrade t ./chart -n x509-hook -f "$d/values.yaml" --timeout 20s 2>&1 | grep -m1 '^Error'
kubectl -n x509-hook get pods --no-headers | awk '{print $1, $3}'
kubectl -n x509-hook get events --field-selector reason=FailedScheduling \
  -o jsonpath='{.items[0].message}{"\n"}'
helm template t ./chart --set 'migration.tolerations[0].operator=Exists' 2>&1 | grep tolerations
kubectl taint node "$node" dedicated-
kubectl -n x509-hook delete job --all
helm uninstall t -n x509-hook; kubectl delete namespace x509-hook
rm -r "$d"
```

**Fix:** Give the hook Pod the `nodeSelector`, `tolerations` and `affinity` of the Deployment, with overrides under `migration`. Apply `global.imageRegistry` to the kubectl image as for the other images, and set `activeDeadlineSeconds` on the Job, which also corrects [DEP-21](#dep-21-a-migration-job-left-by-a-failed-upgrade-can-later-delete-the-upgraded-deployment-and-service).

**Regression test:** Render an upgrade fixture with tolerations and `global.imageRegistry`, and check the Job. Run one end-to-end upgrade from version 3 on a tainted node.

**Priority:** Only upgrades that recreate objects run the hook, mainly from version 3, and only clusters with restricted nodes or registries are affected. In that case the documented upgrade cannot complete without manual deletion.

**Related:** [DEP-21](#dep-21-a-migration-job-left-by-a-failed-upgrade-can-later-delete-the-upgraded-deployment-and-service), [DEP-23](#dep-23-the-migration-hook-creates-a-role-and-a-rolebinding-even-when-rbaccreate-is-false).

### DEP-06: Misspelled keys in DaemonSet overrides and alert override maps are ignored without a message

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/values.yaml:744` (DaemonSet entries accept any key)
- `chart/values.schema.json:221`
- `chart/values.schema.json:684`
- `chart/values.schema.json:705`
- `chart/values.yaml:1099`
- `chart/templates/prometheusrule.yaml:12` (Overrides are read by exact alert name)
- `chart/README.md.gotmpl:341` (Only five fields of a DaemonSet entry are checked)

**Trigger:** Write a wrong key under `hostPathsExporter.daemonSets.<name>`, or a wrong alert name in `alertExprOverrides` or `alertForOverrides`.

**Expected:** The schema refuses unknown keys, as it does in the rest of the values.

**Observed:** The schema allows additional properties in each DaemonSet entry and accepts any key in both alert maps. The templates only read the names that they know, so a wrong key has no effect and gives no message.

**Impact:** An operator can believe that a path, a toleration or an alert threshold is active when it is not. For a path, the certificates are not monitored and nothing reports it, as in [BUG-01](01-bugs-and-correctness.md#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line).

**Evidence:** Rendered with Helm 4.3.3. With `watchDirectory` instead of `watchDirectories` in a DaemonSet entry, the chart renders without a message and the directory appears nowhere in the output. `alertExprOverrides.CertificateExpirations` is accepted and has no effect. One level higher, the schema refuses the same wrong key with `additional properties 'watchDirectory' not allowed`.

**Reproduction:**

The first command prints 0, although the values ask for `/etc/kubernetes/pki`. The second one is the control and fails.

```bash
helm template r chart --set 'hostPathsExporter.daemonSets.nodes.watchFiles={/etc/a.crt}' \
  --set 'hostPathsExporter.daemonSets.nodes.watchDirectory={/etc/kubernetes/pki}' | grep -c /etc/kubernetes/pki
helm template r chart --set 'hostPathsExporter.watchDirectory={/etc/kubernetes/pki}'
```

**Fix:** List the allowed properties of a DaemonSet entry in the schema, and restrict the keys of both alert maps to the names of the built-in alerts. Announce the stricter schema in the upgrade notes, because values files with an unused key in these places will then fail at `helm upgrade`.

**Regression test:** Invalid schema fixtures with an unknown DaemonSet key and with an unknown alert name.

**Priority:** It needs a typing error, but the result is certificates that are not monitored without a signal. The rest of the schema is strict, so operators expect Helm to refuse a wrong key. The guard against a DaemonSet without any path helps only when no other path is set. It is not P1 because the rendered manifest and the exported `filepath` labels show the gap.

**Related:** [BUG-01](01-bugs-and-correctness.md#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line), [DEP-16](#dep-16-the-chart-accepts-values-that-enable-no-exporter-at-all), [DEP-22](#dep-22-a-partial-securitycontext-or-resources-override-in-a-daemonset-entry-silently-drops-all-other-defaults).

### DEP-07: The digest pinning example of the hardening guide renders an image that does not exist

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `docs/hardening.md:207` (registry repeated in the repository)
- `chart/templates/_helpers.tpl:164` (the registry is always added)
- `chart/values.yaml:32`
- `chart/values.yaml:38`

**Trigger:** A user copies the values block of the section "Pinning to immutable digests" and installs or upgrades the chart.

**Expected:** The Pod uses `quay.io/enix/x509-certificate-exporter@sha256:…`.

**Observed:** The chart puts `image.registry` (default `quay.io`) in front of `image.repository`, so the Pod refers to `quay.io/quay.io/enix/x509-certificate-exporter@sha256:…`. The registry answers `NAME_UNKNOWN: repository not found`.

**Impact:** A new installation never starts. After an upgrade, the old Pod of a Deployment keeps running, but a DaemonSet with its default update strategy removes the exporter from one node before the new Pod fails to pull. The doubled registry is visible in the Pod events.

**Evidence:** `helm template` with the documented block and the real digest of 4.3.0-rc.1 printed the doubled name with the charts of the tag, of 4.2.7 and with both published OCI charts. `crane digest` succeeds for the correct reference and fails for the doubled one. Setting only `image.digest` renders the correct reference.

**Reproduction:**

```sh
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
# the values block of "Pinning to immutable digests", as printed in the guide
sed -n '/^   image:/,/^     digest:/s/^   //p' docs/hardening.md > "$tmp/values.yaml"
helm template demo chart -f "$tmp/values.yaml" | grep 'image:'
# control: the same digest without a repository override
helm template demo chart --set image.digest=sha256:abcdef | grep 'image:'
```

**Fix:** Write `registry: quay.io` and `repository: enix/x509-certificate-exporter` in the example, or show only `digest`, which is sufficient with the defaults.

**Regression test:** Extract the chart values blocks of docs/hardening.md, render them as is done for docs/examples, and assert that the image is `quay.io/enix/x509-certificate-exporter@sha256:…`. The assertion fails today.

**Priority:** The only recipe of the guide for digest pinning fails for every reader who uses it as printed, with this chart and with chart 4.2.7. The failure is visible and the correction is one word, so it is not P1.

### DEP-08: The systemd example of the FAQ cannot read the Let's Encrypt certificates that it is configured to watch

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `docs/faq.md:295`
- `docs/faq.md:348` (unprivileged account)
- `docs/faq.md:349` (grants no read permission)
- `docs/faq.md:350` (already makes these paths read-only)

**Trigger:** A user of a host with certbot copies the configuration and the unit of "How do I monitor a non-Kubernetes host?".

**Expected:** The exporter reads `/etc/letsencrypt/live/*/fullchain.pem`.

**Observed:** Certbot creates `live` and `archive` with mode 0700 for root. The dynamic user cannot open them and `ReadOnlyPaths` changes only the mount options. The service is `active (running)`, exports the certificates of `/etc/ssl/certs`, reports `x509_source_errors_total{reason="permission_denied"}` and keeps `x509_source_up` at 0 for the whole source. No Let's Encrypt certificate is exported.

**Impact:** Standalone users miss the certificates with the shortest lifetime. Without the alert rules of the chart, only the log line or a custom rule on `x509_source_up` reveals it. Because both paths share one source, `x509_source_up` stays at 0 and can no longer signal a later error of `/etc/ssl/certs`.

**Evidence:** The unit and the configuration were extracted from the FAQ and started under systemd 257 with effective sandboxing. With mode 0700: `permission_denied`, 150 certificates from `/etc/ssl`, none from Let's Encrypt. With mode 0755 as the only change: `x509_source_up` 1 and the certificate exported. The certbot documentation states: "For historical reasons, the containing directories are created with permissions of 0700 meaning that certificates are accessible only to servers that run as the root user. If you will never downgrade to an older version of Certbot, then you can safely fix this using chmod 0755 /etc/letsencrypt/{live,archive}." (<https://github.com/certbot/certbot/blob/main/certbot/docs/using.rst>).

**Reproduction:**

The unit itself was run under systemd in a container. This shorter recipe shows the same result without systemd. Run it as an ordinary user, because root ignores the mode:

```sh
tmp=$(mktemp -d); trap 'chmod -R u+rwx "$tmp"; rm -rf "$tmp"' EXIT
CGO_ENABLED=0 go build -o "$tmp/x509ce" ./cmd/x509-certificate-exporter
mkdir -p "$tmp/live/example.test"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=example.test \
  -days 90 -keyout /dev/null -out "$tmp/live/example.test/fullchain.pem" 2>/dev/null
cat > "$tmp/config.yaml" <<YAML
server: {listen: "127.0.0.1:19875"}
sources:
  - {kind: file, name: host-pki, paths: ["$tmp/live/*/fullchain.pem"], refreshInterval: 1m}
YAML
run() {
  echo "== $1"
  timeout 3 "$tmp/x509ce" --config "$tmp/config.yaml" >/dev/null 2>&1 &
  sleep 2
  curl -s http://127.0.0.1:19875/metrics | grep -E '^x509_source_(up|errors_total.*permission_denied)'
  wait || true
}
run "directory that the service account can open"
chmod 000 "$tmp/live" # what mode 0700 owned by root means for a dynamic user
run "directory that it cannot open"
```

**Fix:** Add the permission step to the example. The command `chmod 0755 /etc/letsencrypt/{live,archive}` comes from the certbot documentation and leaves the private keys at mode 0600. A stricter variant is mode 0750 with a dedicated group and `SupplementaryGroups=` in the unit; both were tested. Advise against `AmbientCapabilities=CAP_DAC_READ_SEARCH`, which also opens the private keys. Remove `ReadOnlyPaths`, which is redundant with `ProtectSystem=strict`. Use one source per directory and tell the user to check `x509_source_up` after the start.

**Regression test:** Start the unit extracted from the FAQ in a systemd container that has a certbot layout prepared with the documented commands, and assert that `x509_source_up` is 1 and that the certificate under `/etc/letsencrypt/live` is exported.

**Priority:** The only standalone example does not monitor the certificates that it names on any host with the default certbot permissions, while the service looks healthy to systemd. The log and `x509_source_up` report it and the remedy is one command, so it is not P1.

**Related:** [DEP-02](#dep-02-the-documented-pod-volume-pattern-keeps-x509_source_up-at-0-when-a-pod-has-a-private-data-directory).

### DEP-09: SELinux blocks the hostPath DaemonSets, and the OpenShift example grants an SCC that cannot allow the access

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `docs/examples/distros/openshift.values.yaml:16` (This SCC forces the default SELinux type of containers)
- `docs/examples/distros/openshift.values.yaml:31` (Type `kubernetes_file_t` on the node)
- `docs/examples/distros/openshift.values.yaml:43` (Type `container_var_lib_t` on the node)
- `docs/examples/README.md:47`
- `docs/examples/README.md:42` (The only mention of SELinux, in the paragraph on Talos and k0s)
- `chart/values.yaml:661` (The default sets no `seLinuxOptions`)

**Trigger:** Enable `hostPathsExporter` on nodes where the container runtime applies SELinux labels and the policy is enforcing. This is the default on OpenShift nodes. RHEL and Fedora nodes do so when SELinux support is active in the runtime.

**Expected:** The values file for OpenShift, together with the SCC that its README tells the user to grant, lets the exporter read the listed certificates. For other distributions the documentation names the setting that SELinux requires.

**Observed:** The exporter runs with the type `container_t`, which may not read files under `/etc/kubernetes` or `/var/lib/kubelet/pki`. Every path gives `permission_denied`, `x509_source_up` is 0 and no certificate is exported. Running as UID 0 or adding `DAC_READ_SEARCH` does not help, because neither changes the SELinux decision.

**Impact:** OpenShift users who follow the example monitor no node or control plane certificate, and get a permanent critical alert that gives file access as a possible cause but does not mention SELinux. The obvious correction, `seLinuxOptions.type: spc_t`, is refused as long as the Pod requires the documented SCC.

**Evidence:** On Fedora 45 with SELinux enforcing, the image 4.3.0-rc.1 with the configuration that the chart renders exported 0 certificates as `container_t` and 2 as `spc_t`. `sesearch` finds no rule that lets `container_t` read files of type `kubernetes_file_t` or `container_var_lib_t`, neither in the Fedora policy (container-selinux 2.251.0) nor in the CentOS Stream 9 policy (2.250.0), and both policies assign these types to `/etc/kubernetes` and `/var/lib/kubelet`. The SCC `hostmount-anyuid` of OpenShift 4.22 has `seLinuxContext: MustRunAs`, and its validation rejects a Pod whose SELinux type differs from the empty type of the SCC (`openshift/apiserver-library-go`, `selinux/mustrunas.go`). The example was not run on an OpenShift cluster. Version 4.2.7 documents the same SCC.

**Reproduction:**

The two directories carry the SELinux types that the policy gives them on a node. The recipe downloads the exporter image.

```bash
# On a host with SELinux enforcing, podman, helm and openssl (Fedora or RHEL), from a checkout of the tag.
d=$(mktemp -d); k=/etc/kubernetes; p=/var/lib/kubelet/pki
mkdir -p "$d$k" "$d$p"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=node -keyout /dev/null -out "$d$k/kubelet-ca.crt" 2>/dev/null
cp "$d$k/kubelet-ca.crt" "$d$p/kubelet-client-current.pem"
# the types that the policy assigns to these two directories (matchpathcon $k $p)
/usr/bin/chcon -R -t kubernetes_file_t "$d$k"; /usr/bin/chcon -R -t container_var_lib_t "$d$p"
helm template r chart -s templates/configmap.yaml --set secretsExporter.enabled=false \
  --set "hostPathsExporter.daemonSets.nodes.watchFiles={$k/kubelet-ca.crt,$p/kubelet-client-current.pem}" |
  sed '1,/config.yaml: |/d; s/^    //' > "$d/config.yaml"
/usr/bin/chcon -t container_file_t "$d/config.yaml"
mount() { echo "-v $d$1:/mnt/watch/dir-$(printf %s "$1" | sha1sum | cut -c1-40)$1:ro"; }
c=/etc/x509-certificate-exporter/config.yaml
for type in container_t spc_t; do # the default type of containers, then the control
  id=$(podman run -d -p 127.0.0.1:19793:9793 --user 0:0 --cap-drop ALL --read-only \
    --security-opt label=type:$type -v "$d/config.yaml:$c:ro" $(mount $k) $(mount $p) \
    quay.io/enix/x509-certificate-exporter:4.3.0-rc.1 --config=$c)
  sleep 3; echo "== $type"
  curl -s localhost:19793/metrics > "$d/metrics"
  grep -E '^x509_source_up|^x509_source_errors_total.* [1-9]' "$d/metrics"
  echo "certificates: $(grep -c '^x509_cert_not_after' "$d/metrics")"
  podman rm -f -t 1 "$id" >/dev/null
done
rm -r "$d"
```

Result: as `container_t`, two `permission_denied` errors, `x509_source_up` 0 and no certificate. As `spc_t`, `x509_source_up` 1 and two certificates.

**Fix:** In the OpenShift example, set `hostPathsExporter.podSecurityContext.seLinuxOptions.type: spc_t` and replace `hostmount-anyuid` with a dedicated SCC that allows `hostPath` volumes and any UID, has `seLinuxContext: RunAsAny`, allows the `runtime/default` seccomp profile and drops all capabilities. The SCC of the OpenShift node exporter follows the same principle. The built-in `privileged` SCC also accepts the setting but grants far more. In `docs/examples/README.md`, add a section on SELinux for all distributions with the symptom, the setting and its price: `spc_t` removes the SELinux confinement of a Pod that runs as UID 0. The chart already passes `seLinuxOptions` through. Test the example once on OpenShift or OKD before publishing it.

**Regression test:** Add a render assertion that the OpenShift example contains `seLinuxOptions.type: spc_t` and does not require `hostmount-anyuid`. It fails today. The effect itself needs a host with SELinux enforcing, for example a manual check with the recipe above before a release.

**Priority:** The OpenShift example cannot collect a single node certificate, and SELinux is enforcing there by default. It is not P1 because the failure is loud: the source is down, the critical `SourceDown` alert fires and the log names each path.

**Related:** [DEP-02](#dep-02-the-documented-pod-volume-pattern-keeps-x509_source_up-at-0-when-a-pod-has-a-private-data-directory), [DEP-08](#dep-08-the-systemd-example-of-the-faq-cannot-read-the-lets-encrypt-certificates-that-it-is-configured-to-watch).

### DEP-10: The chart documentation does not say that a replaced host directory stays stale until the Pod restarts

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/templates/daemonset.yaml:176` (the mount is bound to the directory that exists at Pod start)
- `chart/README.md.gotmpl:356`
- `docs/examples/distros/openshift.values.yaml:29` (the only hint)

**Trigger:** The directory given in `watchDirectories`, or the parent directory of a `watchFiles` entry, is renamed or deleted on the host and created again, for example by a PKI tool that prepares a new directory and moves it into place.

**Expected:** The new certificates are read, or the documentation names the limitation where the paths are configured.

**Observed:** After a rename, the exporter keeps reading the old directory and reports `x509_source_up` 1 with the old certificate. After a deletion, it reports `not_found` and 0 until the Pod restarts, although the path exists again.

**Impact:** An expiration alert can fire for a certificate that was already renewed, and a defect in the new certificate stays unnoticed. In the rename case nothing indicates that the data is old.

**Evidence:** On a Kubernetes 1.37.4 node, three directories were replaced at the same time. The renamed one still exported the old certificate without an error, the recreated one gave `not_found`, and the same change below a mounted parent with a wildcard (`parent/*/*.crt`) was picked up. A Pod restart corrected all three.

**Fix:** Document the limitation next to `watchDirectories` and `watchFiles` in `chart/values.yaml` and in the chart README, with the remedy: put a wildcard at the level that is replaced, so that the stable parent directory is mounted, or restart the DaemonSet after the change.

**Regression test:** Not applicable to the documentation. An end-to-end case that replaces a directory below a mounted parent and waits for the new certificate protects the recommended pattern.

**Related:** [DEP-01](#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started).

### DEP-11: Upgrades from 4.2.7 with reused values fail on the removed `secretsExporter.cache` block

**P3** · Reproduced · New since v4.2.7 · Fix: needs a maintainer decision

**References:**

- `chart/values.schema.json:3`
- `chart/README.md.gotmpl:229`
- `docs/migration-v3-to-v4.md:167`
- `chart/values.yaml:449` in v4.2.7 (Default value)
- `docs/examples/secrets-tuned.values.yaml:173` in v4.2.7 (Example that the new schema rejects)
- `CONTRIBUTING.md:427` (The example of a breaking change is this removal)

**Trigger:** Run `helm upgrade --reuse-values` on a 4.2.7 release, or pass a values file that still contains `secretsExporter.cache`.

**Expected:** A removed value without effect is ignored or reported as deprecated, so that the usual upgrade commands keep working.

**Observed:** Helm stops with `at '/secretsExporter': additional properties 'cache' not allowed`. This also happens to a release that only used defaults, because its stored values contain the block. A plain upgrade, `--reset-then-reuse-values`, and `--reuse-values` with `secretsExporter.cache=null` all succeed.

**Impact:** The operator must change the upgrade command or the values file. The chart README and the migration guide describe one way: a cleaned values file with `--reset-values` instead of `--reuse-values`. After the refusal the 4.2.7 Pods keep running and the release history is unchanged.

**Evidence:** A release was installed with chart 4.2.7 and upgraded with each option on a k3s cluster. The templates of 4.2.7 never read this block, so removing it does not change behavior.

**Reproduction:**

Install chart 4.2.7 with default values, then run `helm upgrade` with this chart and `--reuse-values`. Repeat with `--reset-then-reuse-values`.

**Fix:** Accept and ignore the block for one minor version with a deprecation notice, or keep the refusal and add `--reset-then-reuse-values`, which needs Helm 3.14 or later, to the README note. The sentence "If you have only used chart defaults, no edit is needed" should exclude `--reuse-values`.

**Regression test:** Validate the default values of the previous stable chart against the current schema, with an explicit list of accepted refusals.

### DEP-12: Changing `service.headless` on an existing release has no effect or fails

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/service.yaml:15`
- `chart/templates/service.yaml:16`
- `chart/templates/_helpers.tpl:583` (The search stops at the first object with a published version, before the comparison of the headless setting at line 536)
- `docs/migration-v3-to-v4.md:239` (The value is documented without this limit)

**Trigger:** Run `helm upgrade` with `service.headless` changed on a release that was installed from a published version 4 chart. After an installation from a checkout, whose chart version is 0.0.0, the hook recreates the Service correctly.

**Expected:** The hook that recreates immutable objects also handles this field, or the documentation asks for a manual deletion.

**Observed:** From true to false, Helm reports deployed, but the Service keeps `clusterIP` None. From false to true, the upgrade fails with `spec.clusterIPs[0]: Invalid value: ["None"]: may not change once set`. No cleanup Job is rendered in either case.

**Impact:** The first direction leaves a cluster that differs from the values without any message. The second leaves a failed revision while the old Service continues to work.

**Evidence:** Both directions were run with Helm 4.3.3 on charts 4.2.7 and this version, and the first one also with Helm 3.20.0. A prototype that marks the Service for recreation when the field changes fixes both directions and adds no Job otherwise.

**Reproduction:**

Give the chart a published version with `helm package chart --version 4.3.0-rc.1`, because the defect does not appear with the version 0.0.0 of a checkout. Install the package, run `helm upgrade --set service.headless=false`, and read `spec.clusterIP` of the Service. Repeat from a new installation in the other direction.

**Fix:** In `migration.tasks`, compare the desired headless setting with the installed Service for published versions as well, and set `deleteService` when they differ. Otherwise, document the manual deletion next to the value.

**Regression test:** Add a render fixture in the style of `test/render/migration-source.yaml` with an installed Service that has the label of a published version, for example 4.2.7, and expect the cleanup Job in both directions. With the label 0.0.0, such a test passes today. Add the same change to the upgrade test that [TST-05](03-tests-and-coverage.md#tst-05-the-end-to-end-suite-never-renews-or-deletes-a-certificate-and-never-upgrades-the-chart) proposes.

### DEP-13: The installation text names Helm 3.8 or later, but the chart needs Helm 3.10

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/README.md.gotmpl:86`
- `docs/migration-v3-to-v4.md:40`
- `chart/templates/_monitor.tpl:12` (This template action does not exist in the engine of Helm 3.8 and 3.9)

**Trigger:** Install or render the chart with Helm 3.8.2 or 3.9.4.

**Expected:** The version named next to the installation command can install the chart, or the text gives the real minimum.

**Observed:** Both versions stop with `function "break" not defined`. Helm 3.10.2, 3.12.3, 3.20.0 and 4.3.0 render the default values. Chart 4.2.7 also fails with the two old versions, in another template.

**Impact:** Users of an old Helm get a template error instead of a version requirement. The cited sentences are correct for OCI support, but no text states a minimum for the chart.

**Evidence:** Both charts were rendered with six Helm versions in containers without network access.

**Reproduction:**

Run `helm template` on the packaged chart with the alpine/helm images 3.8.2, 3.9.4 and 3.10.2.

**Fix:** State Helm 3.10 as the minimum in the README template and in the migration guide, and keep 3.8 only as the version that introduced OCI support.

**Regression test:** Render the default values in CI with the oldest supported Helm version as well as with the pinned one.

### DEP-14: The policies rendered by `psp.create` reject the Pods of the chart

**P3** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `chart/templates/psp.yaml:16` (No `configMap` volume)
- `chart/templates/psp.yaml:53`
- `chart/templates/psp.yaml:59` (`hostNetwork` is refused although the chart has a value for it)
- `chart/values.yaml:1166`
- `chart/values.yaml:101` (Default seccomp profile that the policies do not allow)

**Trigger:** Set `psp.create=true` on Kubernetes 1.24 or older with the PodSecurityPolicy admission plugin.

**Expected:** The policies admit the Pods of the same release.

**Observed:** An API server 1.24.17 refuses the Pods of the Deployment and of the DaemonSet with `configMap volumes are not allowed to be used` and `seccomp may not be set`. Both are admitted after adding `configMap` to the volumes and the `runtime/default` seccomp annotation. On Kubernetes 1.37 the policy kind does not exist and Helm cannot apply it.

**Impact:** The option does not work on any Kubernetes version unless another policy admits the Pods.

**Evidence:** The rendered objects were applied to a real API server with the admission plugin, and the rendered Pod specifications were submitted with a server-side dry run.

**Reproduction:**

Apply the chart rendered with `psp.create=true` to a Kubernetes 1.24 API server with the PodSecurityPolicy plugin, then create the rendered Pods with `kubectl create --dry-run=server`.

**Fix:** Remove the templates, since current Kubernetes versions no longer have this API. Keep `psp` in the schema as an ignored value for one minor version and fail only for `psp.create: true`, because the strict schema would otherwise refuse every values file that contains the default block, as in [DEP-11](#dep-11-upgrades-from-427-with-reused-values-fail-on-the-removed-secretsexportercache-block). If it stays, allow `configMap` volumes and the `runtime/default` profile, and follow the `hostNetwork` value.

**Regression test:** If the option is kept, compare the volume types and the seccomp profile of the rendered Pods with the rendered policies.

### DEP-15: Releases with the same name in two namespaces share one ClusterRole and one binding

**P3** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `chart/templates/_helpers.tpl:215`
- `chart/templates/_helpers.tpl:230`

**Trigger:** Install the chart with the same release name in a second namespace.

**Expected:** Both releases work, or the documentation asks for distinct release names or a distinct `fullnameOverride`.

**Observed:** Helm refuses the second installation because the ClusterRole belongs to the first release. With `helm template` and `kubectl apply`, the second apply replaces the subject of the binding, and the first ServiceAccount can no longer list Secrets.

**Impact:** With applied manifests, the first exporter loses its permissions without a message at deployment time. It still reported `x509_source_up` 1 about 40 seconds later, because requests that are already open continue, so the failure appears later.

**Evidence:** Both paths were run on a k3s cluster with this version, with `kubectl auth can-i` for each ServiceAccount after each apply.

**Reproduction:**

Render the chart with one release name for two namespaces, apply both, and compare the subject of the ClusterRoleBinding and `kubectl auth can-i list secrets` for both ServiceAccounts.

**Fix:** Add the namespace to the names of the cluster-scoped objects, or document that the full name must be unique in the cluster.

**Regression test:** Render the chart for two namespaces and require different names for cluster-scoped objects, if the names change.

### DEP-16: The chart accepts values that enable no exporter at all

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/templates/service.yaml:1`
- `chart/templates/validate-sources.yaml:57` (Computed here, but never used to detect an empty release)

**Trigger:** Set `secretsExporter.enabled=false` without any DaemonSet and without `cabundlesExporter`.

**Expected:** The chart fails with a message, as it does for an enabled exporter without a data key.

**Observed:** `helm template` succeeds with one Service, one ServiceMonitor and one PrometheusRule, and no Pod.

**Impact:** No certificate is monitored while the release is reported as deployed. The built-in alerts contain no `absent()` expression, so they do not report the missing exporter.

**Evidence:** Rendered with both versions. The alert template was searched for `absent()`.

**Reproduction:**

Run `helm template r ./chart --set secretsExporter.enabled=false` and list the rendered kinds.

**Fix:** Fail in `validate-sources.yaml` when neither the Deployment nor any DaemonSet is enabled.

**Regression test:** Invalid fixture with every exporter disabled.

**Related:** [DEP-06](#dep-06-misspelled-keys-in-daemonset-overrides-and-alert-override-maps-are-ignored-without-a-message).

### DEP-17: Helm accepts an invalid `keyPatterns` expression that stops the exporter at startup

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/templates/configmap.yaml:63`
- `cmd/x509-certificate-exporter/main.go:542`

**Trigger:** Write a glob such as `*.pem` in `secretsExporter.secretTypes[].keyPatterns`.

**Expected:** The chart refuses the value at installation time.

**Observed:** The chart renders with exit code 0. The exporter started with the rendered configuration exits with `bad keyPattern "*.pem": error parsing regexp: missing argument to repetition operator`.

**Impact:** The new Pod restarts in a loop, and the mistake is visible only in its log.

**Evidence:** The rendered configuration was run with the exporter for `*.pem` and for an unclosed bracket. A valid expression starts normally. The Helm function `mustRegexMatch` reports the same syntax error during rendering.

**Reproduction:**

Render `keyPatterns: ["*.pem"]`, extract `config.yaml` from the ConfigMap, and start the exporter with it and a kubeconfig.

**Fix:** Test each pattern in the template with `regexMatch (printf "%s|" $pattern) ""`, which is false for an invalid expression, and stop with `fail` and a message that contains the value path. `mustRegexMatch` also refuses the value, but it ends the rendering with its own error, to which a template cannot add the path.

**Regression test:** Render fixture that expects a failure for `keyPatterns: ["*.pem"]`.

### DEP-18: Three `latest-*` image tags still serve version 3.21.0 and no document says so

**P3** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `.goreleaser.yaml:182` (the only floating tag of the scratch variant)
- `.goreleaser.yaml:224` (the only floating tag of the busybox variant)
- `chart/templates/_helpers.tpl:168` (`tag` and `tagSuffix` are concatenated)
- `chart/values.yaml:41`
- `docs/migration-v3-to-v4.md:136` (does not mention the floating tags)

**Trigger:** A manifest uses `latest-busybox`, `latest-scratch` or `latest-alpine`, or the chart is installed with `image.tag=latest` and `image.tagSuffix=-busybox`.

**Expected:** A tag named `latest-*` follows the current release, or it is removed or announced as retired.

**Observed:** Version 4 publishes only `latest` and `busybox`. On ghcr.io, quay.io and docker.io the three suffixed tags still point to images of version 3.21.0 built on 2026-04-23, while `latest` and `busybox` are at 4.2.7. With the two chart values above, the chart renders `latest-busybox` with the version 4 argument `--config`; the image answers `unknown option: --config`, prints its usage and exits with code 1.

**Impact:** Users of these tags have received no update since April and get no signal about it. A chart user who combines `latest` with the documented suffix gets a Pod in a crash loop, which is visible at once.

**Evidence:** `crane config` on the three registries returned the label version 3.21.0 for the three suffixed tags and 4.2.7 for `latest` and `busybox`. Trivy 0.77.0 reports 48 HIGH vulnerabilities with an available fix in the binary of each frozen image (28 in the Go standard library, 10 in `golang.org/x/crypto`), 33 more HIGH or CRITICAL ones in the Alpine packages of `latest-alpine`, and none in `4.2.7-busybox`. The reachability of these vulnerabilities in the exporter was not analyzed.

**Reproduction:**

Needs Docker with Buildx, `jq`, Helm and network access. Nothing is downloaded except the metadata of the images.

```sh
for t in latest busybox latest-busybox latest-scratch latest-alpine; do
  printf '%s ' "$t"
  docker buildx imagetools inspect --format '{{json .Image}}' quay.io/enix/x509-certificate-exporter:$t |
    jq -r '.["linux/amd64"].config.Labels["org.opencontainers.image.version"]'
done
helm template demo chart --set image.tag=latest --set image.tagSuffix=-busybox | grep 'image:'
```

**Fix:** Decide on one policy and write it down. Recommended: add `latest-busybox` to the tags of the busybox image so that `tag: latest` with `tagSuffix: -busybox` works, delete `latest-scratch` and `latest-alpine` from the three registries, and list the supported floating tags in the migration guide and the chart README. Moving `latest-busybox` to version 4 changes the major version for its current users, so announce it in the release notes. Deleting the three tags is the simpler alternative. The three unsigned `4.2.0-beta.3-SNAPSHOT-*-busybox-amd64` tags on quay.io can be removed at the same time.

**Regression test:** After a stable release, assert for each documented floating tag and registry that its digest equals the digest of the version tag. The assertion fails today for `latest-busybox`.

### DEP-19: The images contain no CA certificates, so kubeconfigs that rely on public CAs fail

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `build/Dockerfile.scratch:10`
- `build/Dockerfile.busybox:12` (the busybox base has no bundle either)
- `docs/faq.md:266`
- `README.md:68`

**Trigger:** The image runs with a `kubernetes` or `cabundle` source whose `kubeconfig` has no certificate authority, for an API endpoint with a certificate of a public CA, for example behind a managed gateway or proxy.

**Expected:** The connection is trusted as with `kubectl` or with the released binary on an ordinary host, or the documentation says what to add.

**Observed:** Both image variants fail every request with `tls: failed to verify certificate: x509: certificate signed by unknown authority` and retry forever, so the certificates of that cluster are not monitored.

**Impact:** This affects users who run the image with a hand-written configuration for such clusters. The in-cluster ServiceAccount and kubeconfigs with an embedded CA, the usual cases, are not affected.

**Evidence:** The published images 4.3.0-rc.1 and 4.3.0-rc.1-busybox gave this error for a public HTTPS host (`dl.k8s.io`). The same containers with a mounted CA bundle and `SSL_CERT_FILE` passed the TLS check and received an ordinary HTTP error. The file system of the scratch image holds only the binary, and the busybox image has no certificate file.

**Reproduction:**

Run the image with a `kubernetes` source whose kubeconfig contains only `server: https://dl.k8s.io` and a dummy token, then repeat with a CA bundle mounted and `SSL_CERT_FILE` set. The first run logs the unknown authority error, the second one logs `the server could not find the requested resource`.

**Fix:** Import `golang.org/x/crypto/x509roots/fallback` in the main package. Go uses these roots only if the system has none, so hosts and mounted bundles keep priority. A prototype fixed the scratch image and added 140 KiB to the binary; the module then needs regular updates. Copying a bundle from a pinned build stage into both images is an alternative. Otherwise document `SSL_CERT_FILE` in the FAQ section about clusters.

**Regression test:** In a container without CA files, load a kubeconfig without a CA for a public HTTPS host and assert that the error is not `x509.UnknownAuthorityError`. Without network access, assert that `x509.SystemCertPool` is not empty in the built image.

### DEP-20: Release archives and images omit the license texts and NOTICE files of linked modules

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `.goreleaser.yaml:97` (The project's own license is the only extra file in the archives)
- `build/Dockerfile.scratch:13` (The binary is the only file in the default image)
- `build/Dockerfile.busybox:15` (Same for the busybox image)
- `build/Dockerfile.busybox:12` (BusyBox is distributed under GPL version 2)
- `.goreleaser.yaml:234` (The same label value is used for both image variants)

**Trigger:** Any release: the archives and both image variants contain a statically linked binary with 56 third-party modules and the Go standard library.

**Expected:** The distribution carries the notices that the licenses ask for. Apache-2.0 section 4 says "You must give any other recipients of the Work or Derivative Works a copy of this License" and asks for a readable copy of the attribution notices when the work has a NOTICE file. The BSD licenses, including the one of Go, say "Redistributions in binary form must reproduce the above copyright notice" in the documentation or other materials provided with the distribution.

**Observed:** The archives add only the project's MIT `LICENSE`, and the images contain no license file at all. Eleven linked modules have a NOTICE file, and none is passed on. The busybox image also declares `MIT` as its license, although the OCI annotation covers the software that the image contains and that image includes BusyBox.

**Impact:** The published artifacts do not meet the attribution conditions of their dependencies. A company that mirrors or repackages them inherits the gap, and a compliance scan that relies on the image label gets an incomplete answer for the busybox variant.

**Evidence:** `go-licenses` v2.0.1 reports 27 Apache-2.0, 22 BSD-3-Clause, 13 MIT and 1 ISC packages, with no forbidden or restricted license. The file lists of the published 4.3.0-rc.1 images contain no file whose name includes license, notice or copying. The content of the archives comes from the GoReleaser configuration, not from a downloaded archive. v4.2.7 has the same configuration. The OCI image specification defines `org.opencontainers.image.licenses` as "License(s) under which contained software is distributed as an SPDX License Expression".

**Reproduction:**

Run this in a checkout of the tag. It needs Go, Docker with Buildx, and network access to the Go module proxy.

```bash
set -eu
tmp=$(mktemp -d)
pkg=./cmd/x509-certificate-exporter
arch=$(go env GOARCH)
gl="timeout 300 go run github.com/google/go-licenses/v2@v2.0.1"
own="--ignore github.com/enix/x509-certificate-exporter"
mkdir -p "$tmp/ctx/linux/$arch"
CGO_ENABLED=0 GOOS=linux go build -tags netgo,osusergo -o "$tmp/ctx/linux/$arch/x509-certificate-exporter" $pkg
echo "linked modules: $(go version -m "$tmp/ctx/linux/$arch/x509-certificate-exporter" | grep -c '[[:space:]]dep[[:space:]]')"
$gl report $pkg $own 2>/dev/null | cut -d, -f3 | sort | uniq -c
$gl save $pkg $own --save_path "$tmp/licenses" 2>/dev/null
echo "NOTICE files to pass on: $(find "$tmp/licenses" -iname 'NOTICE*' | wc -l)"
echo "extra files of the archives:"
sed -n '/^archives:/,/^checksum:/p' .goreleaser.yaml | sed -n '/files:/,/^$/p'
timeout 300 docker buildx build -q --output "type=tar,dest=$tmp/image.tar" \
  -f build/Dockerfile.scratch "$tmp/ctx"
echo "files of the default image:"
tar tf "$tmp/image.tar"
```

It prints 56 linked modules, the license counts, `NOTICE files to pass on: 11`, `LICENSE` as the only extra file of the archives, and `x509-certificate-exporter` as the only file of the image.

**Fix:** Generate the notices in a GoReleaser `before` hook with `go-licenses save`, which writes 71 files, about 30 KB compressed. Add the Go `LICENSE` by hand because the tool skips the standard library. Add the directory to `archives.files`, and copy it into both images through `extra_files` of `dockers_v2`. Set the label of the busybox variant to an expression that includes `GPL-2.0-only`, after checking the other files of that base image.

**Regression test:** In the snapshot build, list the files of each archive and image and fail when the notices directory is missing. Run `go-licenses check` in CI so that a new dependency with an unexpected license is noticed.

### DEP-21: A migration Job left by a failed upgrade can later delete the upgraded Deployment and Service

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/templates/migrations/pre-upgrade.yaml:72` (A failed or pending Job is not deleted)
- `chart/templates/migrations/pre-upgrade.yaml:73` (No `activeDeadlineSeconds`)

**Trigger:** The hook Pod stays Pending and the upgrade fails. The operator deletes the old Deployment and Service by hand, upgrades successfully, and a node later accepts the pending Pod.

**Expected:** A Job from a failed upgrade never acts on a later revision.

**Observed:** With Helm 3.14.4, the pending Job started when the taint was removed and deleted the Deployment and the Service of the successful upgrade within 15 seconds. The later upgrade renders no Job, so the hook policy `before-hook-creation` does not remove the old one. With Helm 3.20.0 the ServiceAccount of the Job is gone and its Pod cannot start.

**Impact:** The exporter disappears after an upgrade that was reported as deployed, until the next upgrade recreates the objects.

**Evidence:** The sequence was run on a k3s cluster with both Helm versions. The ServiceAccount remains after the failure with Helm 3.14.4, 3.16.4, 3.17.3 and 3.18.6, and not with 3.19.0, 3.20.0 and 4.3.3.

**Reproduction:**

Taint the only node, upgrade a 3.21.0 release with Helm 3.14 until it times out, delete the old Deployment and Service, upgrade again, remove the taint, and list the objects after 15 seconds.

**Fix:** Set `activeDeadlineSeconds` on the Job, with a value near the usual Helm timeout. Document that a failed migration Job must be deleted before a manual workaround.

**Regression test:** Render test that requires `activeDeadlineSeconds` on the migration Job.

**Related:** [DEP-05](#dep-05-the-migration-hook-ignores-scheduling-settings-and-globalimageregistry-and-has-no-deadline).

### DEP-22: A partial `securityContext` or `resources` override in a DaemonSet entry silently drops all other defaults

**P3** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `chart/templates/daemonset.yaml:87` (The local map replaces the shared one)
- `chart/templates/daemonset.yaml:73`
- `chart/templates/daemonset.yaml:91`
- `chart/values.yaml:752` (Does not say that maps are replaced as a whole)
- `chart/README.md.gotmpl:159` (The replacement is documented only for `podExtraLabels` and `podAnnotations`)

**Trigger:** Set one key below `hostPathsExporter.daemonSets.<name>.securityContext`, for example `capabilities.add: [DAC_READ_SEARCH]`, or one key below `resources`.

**Expected:** The other keys keep the values of `hostPathsExporter`, as they do for the probes of the same DaemonSet and for `secretsExporter.securityContext`, or the documentation says that the whole map is replaced.

**Observed:** The container is rendered with the given key only. `runAsUser: 0`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false` and `drop: [ALL]` disappear, and so do the CPU limit and the requests. The exporter then runs as UID 65534 from the image and can no longer read directories that belong to root.

**Impact:** An operator who adds a capability to solve a permission problem makes it worse, and loses the hardening of a Pod with host mounts without any message.

**Evidence:** On k3s 1.37.4, a DaemonSet that watches `/var/lib/rancher/k3s/server/tls/server-ca.crt` exported the certificate with the defaults. After adding only the capability, it reported `permission_denied` and `x509_source_up` 0, and its `securityContext` was `{"capabilities":{"add":["DAC_READ_SEARCH"]}}`. The k0s and Talos examples, which add the same capability, repeat the complete block.

**Reproduction:**

```bash
render() { helm template r chart -s templates/daemonset.yaml --set 'hostPathsExporter.daemonSets.nodes.watchFiles={/etc/kubernetes/pki/ca.crt}' "$@" |
  sed -n '/^        securityContext:/,/^        image:/p'; }
echo "== defaults"; render
echo "== one capability and one limit"
render --set 'hostPathsExporter.daemonSets.nodes.securityContext.capabilities.add={DAC_READ_SEARCH}' \
       --set hostPathsExporter.daemonSets.nodes.resources.limits.memory=80Mi
```

The second output contains only the added capability and the memory limit.

**Fix:** Merge `securityContext`, `podSecurityContext` and `resources` of each DaemonSet over the shared values with `mustMergeOverwrite` on a deep copy, as `_probes.tpl` does, and document `null` as the way to remove a single key. This changes the result for users who rely on the replacement, so mention it in the release notes. The smaller alternative is to state in the comment on `daemonSets` and in the chart README which maps are replaced and which are merged.

**Regression test:** Render a DaemonSet with only `securityContext.capabilities.add` and assert that `runAsUser: 0`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false` and `drop: [ALL]` are still present.

**Related:** [DEP-06](#dep-06-misspelled-keys-in-daemonset-overrides-and-alert-override-maps-are-ignored-without-a-message), [TST-16](03-tests-and-coverage.md#tst-16-chart-checks-do-not-detect-writable-host-mounts-a-missing-security-context-or-a-wrong-role-binding).

### DEP-23: The migration hook creates a Role and a RoleBinding even when `rbac.create` is false

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/migrations/pre-upgrade.yaml:6` (The only condition of the hook objects)
- `chart/templates/migrations/pre-upgrade.yaml:29`
- `chart/values.yaml:1170`

**Trigger:** Upgrade a version 3 release that uses `rbac.create=false`, with an account that may not manage roles, such as one bound to the `edit` ClusterRole.

**Expected:** With `rbac.create=false` the chart renders no RBAC object, or the documentation names this exception.

**Observed:** The hook still contains a ServiceAccount, a Role and a RoleBinding. Helm stops with `pre-upgrade hooks failed: roles.rbac.authorization.k8s.io "x-x509-certificate-exporter-pre-upgrade" is forbidden`. No value disables the hook or gives it an existing ServiceAccount.

**Impact:** Teams that install the chart without rights on roles cannot run the documented upgrade from version 3. They have to find out which objects to delete by hand. New installations and upgrades that recreate nothing are not affected.

**Evidence:** On k3s 1.37.4, a user with the `edit` role in one namespace installed chart 3.21.0 and, as a control, this version with `rbac.create=false`. The upgrade from 3.21.0 to this version by the same user failed with the message above. A server-side dry run shows the three objects.

**Reproduction:**

On a disposable cluster, bind the ClusterRole `edit` to a test user in one namespace. Install chart 3.21.0 with `rbac.create=false` and without the Prometheus Operator objects through `helm --kube-as-user`, then upgrade to this chart with the same options.

**Fix:** Add `migration.serviceAccountName`. If it is set, run the Job with this account and render no RBAC object. Mention the exception in the comment on `rbac.create`, and add the manual alternative to the migration guide: delete the Service, the Deployment and the listed DaemonSets before the upgrade, after which the hook is not rendered.

**Regression test:** Render an upgrade fixture with `rbac.create=false` and `migration.serviceAccountName`, and assert that the output has the Job with this account and no Role or RoleBinding.

**Related:** [DEP-05](#dep-05-the-migration-hook-ignores-scheduling-settings-and-globalimageregistry-and-has-no-deadline).

### DEP-24: By default, the Linux-only Pods can be scheduled on Windows nodes in a mixed cluster

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/values.yaml:241` (Deployment)
- `chart/values.yaml:627` (DaemonSets)
- `chart/templates/deployment.yaml:65`

**Trigger:** Install the chart with default values in a cluster that also has Windows nodes without a taint.

**Expected:** The Pods select Linux nodes, because the images exist for Linux only.

**Observed:** The Pod template has no `nodeSelector`, so the scheduler can choose a Windows node for the Deployment, and a DaemonSet creates a Pod on each of them. The image has no Windows variant, so these Pods cannot start.

**Impact:** Depending on the choice of the scheduler, no Secret is monitored after the installation, and no default alert reports the missing exporter. Most distribution examples set the selector for DaemonSets, but the chart README does not mention it for the Deployment.

**Evidence:** With a simulated node labeled `kubernetes.io/os=windows` beside a real k3s 1.37.4 node, one of two Deployment replicas and one DaemonSet Pod were assigned to the Windows node. The manifest of the image lists linux/amd64, linux/arm64 and linux/riscv64. The Kubernetes guide for Windows containers says that without such a `nodeSelector` "it is possible the Pod can be scheduled on any host, Windows or Linux" and calls the selector the best practice (<https://kubernetes.io/docs/concepts/windows/user-guide/>). The failing image pull follows from the manifest and was not run on Windows.

**Reproduction:**

Create a Node object with the label `kubernetes.io/os: windows`, set its status to Ready with some capacity, install the chart with two replicas and one DaemonSet, and list the nodes of the Pods within 40 seconds, before Kubernetes marks the simulated node as not ready because it has no kubelet.

**Fix:** Set `nodeSelector: {kubernetes.io/os: linux}` as the default for `secretsExporter` and `hostPathsExporter`, and use the same selector for the migration Job. Helm merges a selector from the user with this default. A DaemonSet entry with its own `nodeSelector` replaces the shared one, so its selector must repeat the label or the template must merge the two.

**Regression test:** Render the default values with one DaemonSet and assert `kubernetes.io/os: linux` in the Pod templates of the Deployment and of the DaemonSet.

**Related:** [DEP-05](#dep-05-the-migration-hook-ignores-scheduling-settings-and-globalimageregistry-and-has-no-deadline), [OBS-02](#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped).

## Observability

### OBS-01: Undecodable certificates leave the metrics without a log at info level or a lasting alert

**P1** · Reproduced · Already in v4.2.7 · Fix: several components

**References:**

- `pkg/registry/registry.go:324` (The registry counts each publication of a failed bundle. No metric holds the current state)
- `pkg/registry/registry.go:336` (The only log line that names the object. The chart sets the `info` level)
- `pkg/source/k8s/k8s.go:78` (One new error per failed Secret and LIST. The caBundle informers replay their objects every 30 minutes)
- `pkg/source/file/file.go:265` (An unchanged undecodable file is counted once)
- `pkg/source/kubeconfig/kubeconfig.go:195` (Sets `x509_source_up` to 0 without a log line. An unreadable certificate reference (line 241) does the same)
- `pkg/registry/collector.go:211` (Whole-input failures have no `x509_cert_error` sample, even when that metric is enabled)
- `chart/templates/prometheusrule.yaml:41` (The rule needs a rate of new errors)
- `chart/README.md.gotmpl:497` (The README presents `SourceErrors` and `SourceDown` as the signals for this case)

**Trigger:** The chart runs with its default intervals, log level and rules. A watched Secret, node file, kubeconfig entry or `caBundle` is replaced by content that the exporter cannot decode, or a keystore passphrase is wrong.

**Expected:** The README calls `SourceErrors` and `SourceDown` the early-warning canaries for malformed Secrets. A signal should last as long as the content is undecodable, and the default log should name the object.

**Observed:** The certificate series disappear, and a firing `CertificateExpiration` alert resolves. No line at `info` level names the object. `x509_source_up` stays at 1, except for a kubeconfig with invalid YAML or an unreadable certificate reference: `SourceDown` then fires, still without a log line. A Secret adds one error per LIST (every 30 to 60 minutes by default, see [PERF-05](04-architecture-and-maintainability.md#perf-05-each-watch-expiry-causes-a-full-list-so-a-refreshinterval-above-one-hour-or-0s-has-almost-no-effect)), a `caBundle` one every 30 minutes, an unchanged file one in total, and a kubeconfig entry one per 5-minute poll. One undecodable Secret, file or `caBundle` therefore never raises `SourceErrors`, 10 Secrets raise it for 9 minutes per LIST, and three kubeconfig entries raise it permanently. `KeystorePassphraseFailures` fires for about 14 minutes per LIST and misses a failure that is already present in the first scrape.

**Impact:** After a failed rotation, the operator sees an expiry alert resolve as if the certificate had been renewed, and no lasting alert follows. The remaining evidence is a counter by source and reason, so finding the object requires debug logs. The documented option `exposePerCertificateErrorMetrics` names the input only for malformed PEM blocks. It reports nothing for an input without a certificate block, a keystore with a wrong passphrase or an invalid kubeconfig.

**Evidence:** On k3s 1.37.4 with Prometheus Operator and default chart values, one undecodable TLS Secret, one keystore with a wrong passphrase, one file, one kubeconfig entry and one `caBundle` raised no alert in the first 42 minutes, and no log line named them in 58 minutes. The API server accepted the malformed TLS Secret with only a warning. A Secret with a firing `CertificateExpiration` alert was then made undecodable: the alert was gone 75 seconds later and nothing replaced it. The errors of the Secret source increased again only when the exporter listed the Secrets again, about 42 minutes after its start: `KeystorePassphraseFailures` then fired for 14 minutes and resolved, although the passphrase was still wrong. `promtool` gives the alert durations for the rendered default rules.

**Reproduction:**

Real binary with one-second polling. Four and eight seconds after the change, the certificate series are gone, the file error stays at 1, both kubeconfig errors keep growing, and the complete log names none of the inputs:

```bash
d=$(mktemp -d); go build -o "$d/x509ce" ./cmd/x509-certificate-exporter
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 10 -subj /CN=web \
  -keyout "$d/key.pem" -out "$d/web.crt" 2>/dev/null
kc() { printf 'clusters: [{name: c, cluster: {%s}}]\n' "$1"; }
kc "certificate-authority-data: $(base64 -w0 "$d/web.crt")" | tee "$d/pem.conf" > "$d/yaml.conf"
cat > "$d/config.yaml" <<YAML
server: {listen: "127.0.0.1:19793"}
cache: {filePoll: {interval: 1s}}
sources:
  - {kind: file, name: files, paths: ["$d/web.crt"]}
  - {kind: kubeconfig, name: kubeconfig-pem, paths: ["$d/pem.conf"]}
  - {kind: kubeconfig, name: kubeconfig-yaml, paths: ["$d/yaml.conf"]}
YAML
env -u KUBECONFIG HOME="$d" timeout 15 "$d/x509ce" --config "$d/config.yaml" 2> "$d/log" &
show() { echo "== $1"; curl -s http://127.0.0.1:19793/metrics |
  grep -E '^x509_(cert_not_after|source_up|source_errors_total.* [1-9])' |
  sed -E 's/\{.*source_name="([^"]*)".*\}/{\1}/'; }
sleep 2; show "all inputs valid"
echo 'not a certificate' > "$d/web.crt"
kc "certificate-authority-data: bm90IGEgY2VydGlmaWNhdGU=" > "$d/pem.conf"
echo 'clusters: [unclosed' > "$d/yaml.conf"
sleep 4; show "4 s after the change"; sleep 4; show "8 s after the change"
wait; echo "== complete log"; cut -d' ' -f2- "$d/log"; rm -r "$d"
```

Default alert rules over six hours. The test passes, which shows that one undecodable Secret raises nothing and that the expiry alerts end with the series:

```bash
d=$(mktemp -d); chmod 755 "$d"
helm template r chart -s templates/prometheusrule.yaml | sed '1,/^spec:/d; s/^  //' > "$d/rules.yml"
cat > "$d/test.yml" <<'YAML'
rule_files: [rules.yml]
evaluation_interval: 1m
tests:
  - interval: 1m
    input_series: # Secrets become undecodable at minute 10 and are counted again by each hourly LIST
      - {series: 'x509_source_up', values: '1x360'}
      - {series: 'x509_source_errors_total{case="1 Secret"}', values: '0x9 1x59 2x59 3x59 4x59 5x59 6x59'}
      - {series: 'x509_source_errors_total{case="10 Secrets"}', values: '0x9 10x59 20x59 30x59 40x59 50x59 60x59'}
      - {series: 'x509_pkcs12_passphrase_failures_total{case="1 keystore"}', values: '1x59 2x59 3x59 4x59 5x59 6x59'}
      - {series: 'x509_cert_not_after{secret_name="web"}', values: '864000x59 stale'} # 10 days left, then undecodable
    promql_expr_test: # minutes spent firing in 6 hours
      - expr: 'count_over_time(ALERTS{alertstate="firing"}[6h])'
        eval_time: 6h
        exp_samples: # nothing at all for the single undecodable Secret
          - {labels: '{alertname="SourceErrors",alertstate="firing",severity="warning",case="10 Secrets"}', value: 54}
          - {labels: '{alertname="KeystorePassphraseFailures",alertstate="firing",severity="warning",case="1 keystore"}', value: 70}
          - {labels: '{alertname="CertificateRenewal",alertstate="firing",severity="warning",secret_name="web"}', value: 45}
          - {labels: '{alertname="CertificateExpiration",alertstate="firing",severity="critical",secret_name="web"}', value: 45}
YAML
docker run --rm -v "$d":/w:ro -w /w --entrypoint promtool quay.io/prometheus/prometheus:v3.15.1 test rules test.yml
rm -r "$d"
```

**Fix:** Keep the failed state in the registry, which all sources share. Export a gauge such as `x509_source_failed_bundles{source_kind,source_name,reason}` with the number of tracked bundles whose last observation has an error, updated in `Upsert` and `Delete`. It adds one series per source and observed reason. Log one warning with the location, key, reasons and first error when the set of reasons changes, one info line on recovery, and keep repeats at debug level. Alert on `sum without (reason) (x509_source_failed_bundles{reason!="bad_passphrase"}) > 0` for 15 minutes with severity `warning` and its own toggle, and base `KeystorePassphraseFailures` on `reason="bad_passphrase"`. Keep the counters and the rate rules, so existing dashboards and overrides still work. Correct the comments in `prometheusrule.yaml` and `values.yaml`, the README, the FAQ and `docs/metrics.md`. Announce the new alert in the upgrade notes: it also fires for inputs that have been undecodable for a long time, such as TLS Secrets with an empty `tls.crt` that serve as placeholders, and `secretsExporter.excludeSecrets` silences them. A missing literal path ([BUG-01](01-bugs-and-correctness.md#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line)) can use the same state. The maintainers decide whether partly decoded inputs count.

**Regression test:** In `pkg/registry`, publish the same failed bundle twice, then a valid one, then a failed one that is deleted: assert gauge values 1, 1, 0, 1, 0 and one warning with the location per transition. Add a `promtool` test in which one failed bundle keeps the new alert firing for several hours and resolves after the repair.

**Priority:** The trigger is an ordinary mistake in the default configuration, and the certificate is no longer monitored without a lasting signal. It is not P0 because it needs an undecodable input, and the error counters record it for operators who query them.

**Related:** [OBS-03](#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them).

### OBS-02: No default alert fires when the exporter disappears or cannot be scraped

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/prometheusrule.yaml:59` (Needs a series from a running exporter, like every other rule of the chart)
- `docs/faq.md:38` (None of the three signals returns data without a target)
- `docs/faq.md:45`

**Trigger:** The exporter Deployment is deleted or scaled to zero, its Pod cannot start, the monitor is no longer selected by Prometheus, or the scrape fails.

**Expected:** The rules or the documentation cover the case in which the exporter itself is missing, because all certificate alerts depend on it.

**Observed:** All series become stale, firing expiry alerts resolve, and none of the default rules fires. The three FAQ signals for an exporter that has stopped seeing certificates return no data. The chart, the README and the FAQ mention neither `absent()` nor `up`.

**Impact:** The installation looks healthy while nothing is monitored. The `TargetDown` alert of kube-prometheus-stack covers a target that is still discovered and fails its scrape. It does not cover a target that is no longer discovered, for example after a scale to zero or a label mismatch.

**Evidence:** On k3s 1.37.4 with Prometheus Operator, the exporter Deployment was scaled to zero while a test alert with the default expression and a shorter hold time was firing. The alert ended two minutes later. After less than four minutes, `up`, `x509_source_up == 0` and the two other FAQ queries returned nothing for that namespace. A test rule with `absent(x509_source_up{namespace=…,job=…,source_name="cluster-secrets"})` fired in the same run.

**Reproduction:**

The test passes: two certificate alerts fire at minute 59, and no alert is pending or firing afterwards, although the scrape fails for three hours.

```bash
d=$(mktemp -d); chmod 755 "$d"
helm template r chart -s templates/prometheusrule.yaml | sed '1,/^spec:/d; s/^  //' > "$d/rules.yml"
cat > "$d/test.yml" <<'YAML'
rule_files: [rules.yml]
evaluation_interval: 1m
tests:
  - interval: 1m
    input_series: # a certificate with 10 days left; every series of the exporter ends at minute 60
      - {series: 'x509_cert_not_after{secret_name="web"}', values: '864000x59 stale'}
      - {series: 'x509_source_up{source_name="cluster-secrets"}', values: '1x59 stale'}
      - {series: 'x509_exporter_build_info', values: '1x59 stale'}
      - {series: 'up{job="x509-certificate-exporter"}', values: '1x59 0x180'} # scrape fails; remove the line for a deleted target
    promql_expr_test:
      - {expr: 'count(ALERTS{alertstate="firing"})', eval_time: 59m, exp_samples: [{labels: '{}', value: 2}]}
      - {expr: 'ALERTS', eval_time: 61m, exp_samples: []}
      - {expr: 'count_over_time(ALERTS[178m])', eval_time: 239m, exp_samples: []}
YAML
docker run --rm -v "$d":/w:ro -w /w --entrypoint promtool quay.io/prometheus/prometheus:v3.15.1 test rules test.yml
rm -r "$d"
```

**Fix:** Add an `ExporterAbsent` rule for each source that the chart generates, for example `absent(x509_source_up{namespace="<release namespace>",job="<job of the generated monitor>",source_name="cluster-secrets"})` for 15 minutes, with a toggle and an expression override. Render it only when the chart also creates the monitor, because custom relabeling and rules evaluated over several clusters need other labels. The sources of one DaemonSet have the same name on all nodes, so this rule fires only when the last node is gone; a single missing node needs a check of the DaemonSet status. The rule also needs a PrometheusRule that Prometheus loads, so describe the `release` label that the default selectors of kube-prometheus-stack expect. Add the case to the FAQ section and to the alerts table of the README.

**Regression test:** Render test for the rule with each combination of enabled sources, and a `promtool` test in which all exporter series end and the alert fires after its hold time.

**Priority:** The cause lies outside the exporter, and general platform alerts cover part of the cases. It is above P3 because all certificate alerts end together and the documentation does not mention it.

**Related:** [OBS-03](#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them), [OBS-18](#obs-18-the-default-readiness-probe-lets-a-rollout-replace-a-working-exporter-with-one-that-collects-nothing).

### OBS-03: Replacing the exporter Pod clears expiry alerts for 15 minutes, and each replica duplicates them

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/prometheusrule.yaml:137` (The `pod` and `instance` labels of the scrape are part of the alert identity)
- `chart/templates/prometheusrule.yaml:138`
- `docs/faq.md:254` (The `instance` label keeps the series of the replicas apart)
- `docs/examples/secrets-tuned.values.yaml:8`
- `chart/values.yaml:1107` (The workaround is documented here only)

**Trigger:** The exporter Pod is replaced by an upgrade, a configuration change or an eviction while a certificate alert is firing. For the duplicates, `replicas` is greater than 1.

**Expected:** An expiry alert describes a certificate, so it continues when another Pod reports the same certificate, and two replicas give one alert.

**Observed:** The new Pod has new `pod` and `instance` labels, so its alert starts again with the hold time of 15 minutes, while the old alert resolves. With a single replica, one missed scrape also ends the alert and restarts the hold time, so one lost scrape every 13 minutes keeps `CertificateExpiration` from firing at all. Two replicas give two alerts for each certificate, although the FAQ says that the series are deduplicated.

**Impact:** Alertmanager can send a resolved notification and then a new critical one for a certificate that has not changed. During the gap, no expiry alert is active. Alert counts and dashboard panels that count series are multiplied by the number of replicas.

**Evidence:** On k3s 1.37.4 with Prometheus Operator and default rules, `CertificateExpiration` stopped 105 seconds after `kubectl rollout restart` and fired again after 990 seconds, a gap of nearly 15 minutes. The certificate series themselves were missing for at most 10 seconds in four rolling updates with 300 Secrets, so the changed labels are the cause. In the same rollout, a test rule that removes the Pod labels stayed active. `promtool` 3.15.1 with a certificate that ends in 10 days and one lost scrape every 13 minutes: in 270 minutes, neither the default rule nor an aggregated rule with `keep_firing_for` fires. With a window of 5 minutes, the rule fires.

**Reproduction:**

The test passes: 14 minutes after the event, only the case with two replicas still has firing alerts, and it has two for one certificate.

```bash
d=$(mktemp -d); chmod 755 "$d"
helm template r chart -s templates/prometheusrule.yaml | sed '1,/^spec:/d; s/^  //' > "$d/rules.yml"
cat > "$d/test.yml" <<'YAML'
rule_files: [rules.yml]
evaluation_interval: 1m
tests:
  - interval: 1m
    input_series: # a certificate with 10 days left, scraped every 60 s
      - {series: 'x509_cert_not_after{case="missed-scrape",pod="a"}', values: '864000x59 stale 864000x59'}
      - {series: 'x509_cert_not_after{case="new-pod",pod="a"}', values: '864000x60 stale'}
      - {series: 'x509_cert_not_after{case="new-pod",pod="b"}', values: '_x60 864000x59'}
      - {series: 'x509_cert_not_after{case="two-replicas",pod="a"}', values: '864000x120'}
      - {series: 'x509_cert_not_after{case="two-replicas",pod="b"}', values: '864000x120'}
    promql_expr_test:
      - expr: 'count by (case) (ALERTS{alertname="CertificateExpiration",alertstate="firing"})'
        eval_time: 59m
        exp_samples: [{labels: '{case="missed-scrape"}', value: 1}, {labels: '{case="new-pod"}', value: 1}, {labels: '{case="two-replicas"}', value: 2}]
      - expr: 'count by (case) (ALERTS{alertname="CertificateExpiration",alertstate="firing"})'
        eval_time: 74m
        exp_samples: [{labels: '{case="two-replicas"}', value: 2}]
YAML
docker run --rm -v "$d":/w:ro -w /w --entrypoint promtool quay.io/prometheus/prometheus:v3.15.1 test rules test.yml
rm -r "$d"
```

**Fix:** Aggregate the certificate and CRL rules over the replicas and read the last value of a short window, for example `min without (pod, instance, container, endpoint, node) (last_over_time(x509_cert_not_after[5m]) - time())`. The window bridges a lost scrape also during the hold time; its price is that the old series of a renewed certificate stays for up to five more minutes. Add `keep_firing_for: 5m` for longer gaps; the alert of a renewed certificate then ends up to ten minutes after the renewal. This field needs Prometheus 2.42 and, for the resource definition, Prometheus Operator 0.66.0. For node files (`filepath!=""`) keep the `node` label, because the same path on two nodes would otherwise give one alert, and add this label to both monitors in the same change ([OBS-14](#obs-14-alerts-for-certificates-in-node-files-do-not-name-the-node)). Mention in the changelog that the alerts lose their Pod labels. Correct the FAQ: replicas need this aggregation.

**Regression test:** `promtool` tests of the rendered rules for a missed scrape, scrapes that are lost repeatedly during the hold time, a Pod replacement, two replicas, a renewal and the same file path on two nodes: one alert without interruption in the first four cases, an end within ten minutes after the renewal, and two alerts in the last case.

**Priority:** Every upgrade or node drain triggers it, but the alert returns by itself, and `alertExprOverrides` offers a workaround for the duplicates.

**Related:** [SEC-01](#sec-01-any-pod-that-can-reach-the-metrics-port-can-kill-the-exporter-with-parallel-requests), [OBS-14](#obs-14-alerts-for-certificates-in-node-files-do-not-name-the-node), [OBS-18](#obs-18-the-default-readiness-probe-lets-a-rollout-replace-a-working-exporter-with-one-that-collects-nothing), [TST-06](03-tests-and-coverage.md#tst-06-promtool-never-evaluates-the-default-thresholds-of-the-renewal-expiration-and-error-alerts).

### OBS-04: Fixed 28 and 14 day thresholds raise expiry alerts for healthy short-lived certificates

**P2** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `chart/values.yaml:1020`
- `chart/values.yaml:1019` (Correct for 90-day certificates only)
- `chart/templates/prometheusrule.yaml:123`
- `chart/templates/prometheusrule.yaml:137`
- `chart/values.yaml:126` (A threshold relative to the lifetime needs this metric)

**Trigger:** A watched certificate has a lifetime below about 84 days and is renewed at two thirds of it, which is the cert-manager default. The rules use the default thresholds.

**Expected:** A certificate that is renewed on schedule raises no alert.

**Observed:** A 64-day certificate raises `CertificateRenewal` for the last 6.6 days of each 42.7-day cycle, and a 45-day certificate for 13 of 30 days. A certificate valid for 160 hours raises `CertificateRenewal` and the critical `CertificateExpiration` for its whole life, apart from the 15-minute hold time.

**Impact:** Healthy certificates give recurring or permanent alerts, which hide the ones that need action. A lower global threshold removes the noise but shortens the warning for certificates with a long lifetime.

**Evidence:** Let's Encrypt announces for its default `classic` profile 64-day certificates from February 10, 2027 and 45-day certificates from February 16, 2028; the opt-in `tlsserver` profile has issued 45-day certificates since May 13, 2026 (<https://letsencrypt.org/2025/12/02/from-90-to-45.html>). The first 64-day certificates therefore pass the 28-day threshold in mid-March 2027. The cert-manager documentation says "By default this will be 2/3 through the X.509 certificate's duration" (<https://cert-manager.io/docs/usage/certificate/>). `promtool` gives the alert durations for the rendered default rules.

**Reproduction:**

The test passes. The expected values are half hours spent firing before a renewal on schedule: 318 (6.6 days) for 64 days, 622 (13 days) for 45 days, and nothing for 90 days.

```bash
d=$(mktemp -d); chmod 755 "$d"
helm template r chart -s templates/prometheusrule.yaml | sed '1,/^spec:/d; s/^  //' > "$d/rules.yml"
cat > "$d/test.yml" <<'YAML'
rule_files: [rules.yml]
evaluation_interval: 30m
tests:
  - interval: 30m # 2,048 samples are 42.7 days, two thirds of 64 days
    input_series:
      - {series: 'x509_cert_not_after{case="64 days"}', values: '5529600x2047 stale'}
      - {series: 'x509_cert_not_after{case="45 days"}', values: '3888000x1439 stale'}
      - {series: 'x509_cert_not_after{case="160 hours"}', values: '576000x159 stale'}
      - {series: 'x509_cert_not_after{case="90 days"}', values: '7776000x2879 stale'}
    promql_expr_test: # half hours spent firing before a renewal at 2/3 of the lifetime (1/2 for 160 hours)
      - expr: 'count_over_time(ALERTS{alertstate="firing"}[70d])'
        eval_time: 70d
        exp_samples:
          - {labels: '{alertname="CertificateRenewal",alertstate="firing",severity="warning",case="64 days"}', value: 318}
          - {labels: '{alertname="CertificateRenewal",alertstate="firing",severity="warning",case="45 days"}', value: 622}
          - {labels: '{alertname="CertificateRenewal",alertstate="firing",severity="warning",case="160 hours"}', value: 159}
          - {labels: '{alertname="CertificateExpiration",alertstate="firing",severity="critical",case="160 hours"}', value: 159}
YAML
docker run --rm -v "$d":/w:ro -w /w --entrypoint promtool quay.io/prometheus/prometheus:v3.15.1 test rules test.yml
rm -r "$d"
```

**Fix:** Limit each threshold to a share of the lifetime. With `x509_cert_not_before`, a warning at `clamp_max(0.3 * (x509_cert_not_after - x509_cert_not_before), 28 * 86400)` and a critical alert at `clamp_max(0.15 * (…), 14 * 86400)` stay quiet for all healthy lifetimes above and still warn when a renewal fails. This needs `exposeNotBeforeMetric`, which adds one series per certificate, so the maintainers have to choose: enable it by default, which also activates the rule `CertificateNotYetValid`, or use the relative rule only when it is enabled. The second option keeps the current cardinality and is a good first step, together with documentation of the affected lifetimes. If the rules do not change in the stable release, tell Let's Encrypt users in its notes to lower `warningDaysLeft` to about 20 before March 2027.

**Regression test:** `promtool` tests with lifetimes of 160 hours, 45, 64, 90 and 365 days: no alert when the renewal happens on schedule, a warning and then a critical alert when it does not.

**Priority:** Certificates with a lifetime of 90 days or more are not affected, and the thresholds are configurable. It is above P3 because the default Let's Encrypt profile will be affected from February 2027.

**Related:** [OBS-05](#obs-05-crlwarningdaysleft-7-keeps-crlneedsrefresh-firing-for-crls-that-are-refreshed-on-schedule).

### OBS-05: `crlWarningDaysLeft: 7` keeps `CRLNeedsRefresh` firing for CRLs that are refreshed on schedule

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/values.yaml:1051`
- `chart/values.yaml:1050` (The opposite holds when a weekly CRL is valid for 7 to 14 days)
- `chart/templates/prometheusrule.yaml:187`

**Trigger:** A watched CRL has less than 7 days between its replacement and its `nextUpdate`, and `crlWarningDaysLeft` has its default value.

**Expected:** A CRL that its publisher replaces on schedule raises no warning. The comment in `values.yaml` promises this for daily to weekly publishers.

**Observed:** `CRLNeedsRefresh` fires for 97 to 99 percent of the time for CRLs valid for 24 hours, 72 hours or 7 days, and for 85 percent of the time for a CRL valid for 8 days and replaced weekly. A CRL valid for 30 days and replaced weekly raises no warning.

**Impact:** The warning carries no information for these publishers. Setting the value to 1 still gives a permanent warning for a 24-hour CRL, and 0 disables the rule, so only `CRLStale` remains, after the CRL has expired.

**Evidence:** The Vault PKI secrets engine documents `expiry (string: "72h")` for its CRL (<https://developer.hashicorp.com/vault/api-docs/secret/pki>). step-ca documents that `cacheDuration` "Defaults to 24h" for its optional CRL (<https://smallstep.com/docs/step-ca/configuration/>). `cfssl` uses one week when no expiry is given (`crl/crl.go`). `promtool` gives the shares of time over 42 days for the rendered default rules.

**Reproduction:**

The test passes. The expected values are ten-minute evaluations spent firing until the replacement on schedule, for example 358 of 360 for a CRL valid for 72 hours and replaced after 60 hours.

```bash
d=$(mktemp -d); chmod 755 "$d"
helm template r chart -s templates/prometheusrule.yaml | sed '1,/^spec:/d; s/^  //' > "$d/rules.yml"
cat > "$d/test.yml" <<'YAML'
rule_files: [rules.yml]
evaluation_interval: 10m
tests:
  - interval: 10m
    input_series: # each CRL is replaced on schedule at the end of its series
      - {series: 'x509_crl_next_update{case="72 h, replaced after 60 h"}', values: '259200x359 stale'}
      - {series: 'x509_crl_next_update{case="7 days, replaced daily"}', values: '604800x143 stale'}
      - {series: 'x509_crl_next_update{case="8 days, replaced weekly"}', values: '691200x1007 stale'}
    promql_expr_test: # ten-minute evaluations spent firing before the replacement
      - expr: 'count_over_time(ALERTS{alertname="CRLNeedsRefresh",alertstate="firing"}[7d])'
        eval_time: 7d
        exp_samples:
          - {labels: '{alertname="CRLNeedsRefresh",alertstate="firing",severity="warning",case="72 h, replaced after 60 h"}', value: 358}
          - {labels: '{alertname="CRLNeedsRefresh",alertstate="firing",severity="warning",case="7 days, replaced daily"}', value: 141}
          - {labels: '{alertname="CRLNeedsRefresh",alertstate="firing",severity="warning",case="8 days, replaced weekly"}', value: 861}
YAML
docker run --rm -v "$d":/w:ro -w /w --entrypoint promtool quay.io/prometheus/prometheus:v3.15.1 test rules test.yml
rm -r "$d"
```

**Fix:** Limit the threshold to a share of the validity: `(x509_crl_next_update - time()) < clamp_max(0.1 * (x509_crl_next_update - x509_crl_this_update), 7 * 86400) and x509_crl_next_update >= time()`, with `crlWarningDaysLeft` as the upper limit. `x509_crl_this_update` is always exported, so no option or series is needed. Publishers that replace a CRL during the last tenth of its validity still need an expression override. Correct the comment in `values.yaml`.

**Regression test:** `promtool` tests with validities of 24 hours, 72 hours, 7, 8 and 30 days: no warning when the CRL is replaced on schedule, and a warning before `CRLStale` when it is not.

**Priority:** It affects only installations that watch CRLs, and a value can be changed. It is above P3 because the warning is nearly permanent with the defaults of common issuers, and no whole number of days suits a CRL valid for 24 hours.

**Related:** [OBS-04](#obs-04-fixed-28-and-14-day-thresholds-raise-expiry-alerts-for-healthy-short-lived-certificates).

### OBS-06: One failed scan of a host file source can raise the critical SourceDown alert

**P3** · Reproduced · New since v4.2.7 · Fix: one component

**References:**

- `chart/templates/prometheusrule.yaml:60` (shorter than the longest interval between two scans)
- `chart/values.yaml:569`
- `cmd/x509-certificate-exporter/main.go:532` (the interval varies between 225 and 375 seconds)
- `pkg/source/file/file.go:198` (any walk failure lowers the gauge until the next scan)
- `docs/metrics.md:857`

**Trigger:** The chart runs with its default interval and rules, and a single scan of a `file` source fails, for example because a matching file disappears between the directory listing and its `Lstat`.

**Expected:** An alert with a hold time ignores one failed collection that the next one corrects.

**Observed:** `x509_source_up` is only updated at the end of a scan, so it stays at 0 for 225 to 375 seconds. The alert fires when six consecutive samples at a 60-second scrape interval are 0. A single failed scan therefore raises the critical alert in about 30 % of cases with a 60-second scrape interval, 40 % with 30 seconds and 45 % with 15 seconds. The `kubeconfig` source has no jitter and is practically not affected. In v4.2.7 only the first scan set the gauge.

**Impact:** An occasional critical alert that resolves by itself within minutes and leaves only a `not_found` count to explain it. Extrapolated from the runs below, a cluster with 50 nodes, 100 deleted Pods per node and day and a recursive pattern gets about one such alert per month.

**Evidence:** A simulation of the jittered interval against scrape and evaluation intervals gives the percentages above, and 0 % with a hold time of 8 minutes. `promtool` confirms for the rendered rule that five zero samples at one-minute spacing do not fire and six do. The race itself is rare: 0 failed scans in 183 on a node where 120 Job Pods were created and deleted, and 0.9 % with 100 temporary matching files per second that live 200 ms. With `**/*.crt` over 110 Pod directories and one scan of about 30 ms per second, 4 of 72 scans failed while 662 directories were removed and created again.

**Fix:** Set the default hold time of `SourceDown` above one jittered interval plus one scrape, for example 8 minutes, or scan again after a short delay when a scan fails. A new hold time also changes `docs/metrics.md:441`, `docs/faq.md:57`, `chart/README.md.gotmpl:470` and `chart/values.yaml:966`, which name five minutes. Optionally ignore `fs.ErrNotExist` for entries that a wildcard listing discovered; `TestWalkErrorReasons` and `docs/metrics.md` currently define that case as `not_found` and need the same change. Mention in the upgrade notes that the gauge now follows every scan.

**Regression test:** Add a `promtool` case with the default rules: `x509_source_up` at 0 for 375 seconds and then at 1 must not fire, and at 0 for 15 minutes must fire.

**Related:** [BUG-01](01-bugs-and-correctness.md#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line), [DEP-02](#dep-02-the-documented-pod-volume-pattern-keeps-x509_source_up-at-0-when-a-pod-has-a-private-data-directory).

### OBS-07: A host source whose scan never finishes keeps its last health value, and no metric shows the stall

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/file/file.go:236` (only reached at the end of a scan)
- `pkg/source/kubeconfig/kubeconfig.go:139`
- `docs/metrics.md:427` (says nothing about the age of that scan)

**Trigger:** A directory listing, `stat`, `open` or `read` on a watched path does not return, for example on an unreachable NFS or FUSE mount.

**Expected:** A source that has not completed a scan for several intervals is visible in the metrics.

**Observed:** The single poll loop of the source waits inside the call. `x509_source_up` keeps the value of the last completed scan, usually 1, and the certificate series stay frozen. `/healthz` and `/readyz` keep answering 200, and no metric gives the time of the last completed scan.

**Impact:** Renewed, new and deleted certificates are no longer noticed, and no alert can detect it. An operator sees a healthy exporter with outdated data.

**Evidence:** A kubeconfig source whose certificate reference became a FIFO blocked in `open`. Three seconds after another watched certificate was renewed, at a 500 ms interval, the old one was still exported with `x509_source_up` 1 and `/healthz` 200. The same frozen state was observed on a Kubernetes node. A hung network filesystem was not tested; it blocks the same loop.

**Fix:** Export the time of the last completed scan per source, for example `x509_source_last_scan_timestamp_seconds{source_kind,source_name}`, and add an alert for an age above a few intervals. A watchdog that sets `x509_source_up` to 0 after several missed intervals also works and needs no new alert. A deadline alone cannot interrupt a blocked system call.

**Regression test:** Use a reader that blocks after the first scan and assert that the timestamp stops advancing, or that the health callback reports false, within a bounded number of intervals.

**Related:** [SEC-04](#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources), [OBS-02](#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped).

### OBS-08: Informer sources retry a refused connection without any log line

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/source/internal/kubeinformer/watch.go:71` (Counted, not logged)
- `pkg/source/internal/kubeinformer/watch.go:82` (Not called for a refused connection)

**Trigger:** The API endpoint refuses connections. This concerns a caBundle source at any time, and a Kubernetes source with namespace label filters until its first sync.

**Expected:** A warning states which resource fails and why, as for the Secret and ConfigMap loops.

**Observed:** client-go retries a refused connection inside its reflector and does not call the error handler. The log shows nothing after the normal start lines, while `x509_source_up` is 0 and `watch_start_failed` increases. Timeouts, DNS errors and rejected requests are logged, except for 429 answers to a WATCH, which client-go retries in the same silent way. After the first sync of a source with label filters, the failures of its Secret loop are visible.

**Impact:** The log of a Pod that never becomes ready gives no reason when the API server is down or its Service has no endpoint. The metric shows the failure without the error text.

**Evidence:** Real client against a closed port for 95 s: no WARN or ERROR line and 7 counted failures for the caBundle source and for the label filter, against 6 ERROR lines for a source that lists Secrets directly. With an unreachable address or an unknown host name the same informers logged `informer failed, will retry` with the cause. After a healthy start on Kubernetes 1.37.4 and 60 s of refused connections, the caBundle source had logged nothing. k8s.io/client-go v0.38.0, tools/cache/reflector.go, `isWatchErrorRetriable` returns true for refused connections and 429 answers.

**Fix:** Log in the WATCH wrapper next to the counter, with resource, reason and error, and limit repeats, for example to the first failure and then one line per minute. Exclude the refused streaming LIST of API servers without WatchList. The message of the error handler can then be removed to avoid duplicates.

**Regression test:** Informer whose LIST and WATCH return a refused connection: assert that a WARN record names the resource and the error. The test must not pass the fake clientset to `New`, otherwise client-go uses the LIST path, which is already logged.

**Related:** [BUG-24](01-bugs-and-correctness.md#bug-24-the-watchlist-fallback-of-client-go-is-counted-as-a-failed-watch), [OBS-16](#obs-16-a-10-second-api-server-outage-raises-kubetransporterrors-after-the-cabundle-source-has-recovered).

### OBS-09: Errors while metrics are gathered are neither logged nor counted

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `internal/server/server.go:87` (ErrorLog and Registry are not set)

**Trigger:** A collector returns a duplicate or invalid series, or panics during a scrape.

**Expected:** The response stays partial with status 200, as intended, and the error is logged or counted.

**Observed:** The response has status 200 with the remaining series, and the log stays empty even at debug level.

**Impact:** If a regression makes a series inconsistent, certificates disappear from a successful scrape and nothing explains why.

**Evidence:** A collector with a duplicate series and one that panics were registered behind the real server constructor. `Gather` returned the error in both cases, while the handler answered 200 and logged nothing. No configuration is known that makes the registry of the exporter inconsistent.

**Reproduction:**

In a Go test, register a collector that emits the same series twice, build the server with its constructor, and request `/metrics`.

**Fix:** Set `Registry` in the handler options so that `promhttp_metric_handler_errors_total` is exported, or `ErrorLog` with `slog.NewLogLogger`. The counter is less noisy, because `ErrorLog` also writes one line per metric family when a client disconnects.

**Regression test:** Keep the test above and assert status 200, the healthy series and one error count.

**Related:** [ARC-01](04-architecture-and-maintainability.md#arc-01-a-panic-while-a-watched-object-is-parsed-ends-the-process-instead-of-being-recovered).

### OBS-10: The JSON start message contains the key level twice

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `cmd/x509-certificate-exporter/main.go:138`
- `cmd/x509-certificate-exporter/main.go:108` in v4.2.7 (Same statement)

**Trigger:** Any start with `log.format: json`.

**Expected:** Each key appears once per record.

**Observed:** The record contains `"level":"INFO"` for the severity and `"level":"info"` for the configured level.

**Impact:** Parsers that keep the last value store the configured level as the severity, and strict parsers reject the line.

**Evidence:** Python, jq and `encoding/json` keep the last value. `encoding/json/v2` rejects the line with `duplicate object member name "level"`.

**Reproduction:**

Start the exporter with `log.format: json` and pass the first line to a strict JSON parser.

**Fix:** Rename the attribute, for example to `log_level`.

**Regression test:** Decode every line of a short JSON log with a decoder that rejects duplicate names.

**Related:** [OBS-11](#obs-11-some-client-go-messages-bypass-the-configured-log-format-and-level).

### OBS-11: Some client-go messages bypass the configured log format and level

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `cmd/x509-certificate-exporter/main.go:137` (klog, the logger of client-go, is not connected to this logger)

**Trigger:** `log.format: json`, and either a watch of an informer that ends with an error event, or a client-side rate limit that delays a request by more than one second.

**Expected:** Every line on stderr is a JSON record from the configured logger and respects the configured level.

**Observed:** client-go writes plain lines such as `I1230 ... reflector.go:665] "Warning: watch ended with error"` and `I1230 ... request.go:758] "Waited before sending request"` between the JSON records, also with `log.level: warn`.

**Impact:** Log pipelines reject or misclassify these lines.

**Evidence:** Both messages were seen with a test API server. Failed LIST and WATCH requests do not have this problem, because the informers use an error handler of the exporter for them. With `klog.SetSlogLogger` called before the clients are created, all lines are JSON and follow the configured level.

**Reproduction:**

Run a caBundle source with `log.format: json` against a test API server that sends an ERROR event in the CRD watch, or set `rateLimit` to `qps: 0.5, burst: 1`, and look for lines that do not start with `{`.

**Fix:** Call `klog.SetSlogLogger` with the application logger at start-up, before any client is created. klog then becomes a direct dependency.

**Regression test:** Set the logger as the command does, write a message through klog, and assert that the output is a JSON record.

**Related:** [OBS-10](#obs-10-the-json-start-message-contains-the-key-level-twice), [OBS-19](#obs-19-the-chart-has-no-value-for-the-json-log-format-that-the-exporter-supports).

### OBS-12: Kubernetes API requests carry a generic User-Agent without the version of the exporter

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `cmd/x509-certificate-exporter/main.go:803` (No UserAgent is set on the returned configuration)

**Trigger:** Any source that uses the Kubernetes API.

**Expected:** The User-Agent names the product and its version.

**Observed:** The default of client-go is sent: the name of the binary, `v0.0.0`, the platform and `kubernetes/$Format`.

**Impact:** Audit logs of the API server cannot separate exporter versions, for example to compare the request load before and after an upgrade.

**Evidence:** Header received by a test API server: `x509ce/v0.0.0 (linux/amd64) kubernetes/$Format` for a binary named `x509ce`.

**Reproduction:**

Point a kubeconfig at a local HTTP server that prints the request headers and start the exporter with a Kubernetes source.

**Fix:** Set `UserAgent` on the REST configuration from the product name and version.

**Regression test:** Assert that the configuration returned by `buildKubeClientConfig` has a User-Agent that starts with the product name.

### OBS-13: CertificateCollision cannot fire with chart-generated configuration, and its description is wrong

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/prometheusrule.yaml:165`
- `chart/templates/prometheusrule.yaml:170`
- `chart/values.yaml:1035`
- `pkg/registry/collector.go:249` (The certificate that expires first stays visible)
- `docs/metrics.md:656` (Contradicts the statement above it that the earliest expiry remains visible)

**Trigger:** Any chart installation with the default rules. For the text, a custom configuration file with `metrics.collisionDiscriminator: never`.

**Expected:** A rule that is enabled by default can fire, or its documentation says what it needs. Its description states the real consequence.

**Observed:** The rule watches a counter that increases only in the `never` mode. No chart value or template sets this mode, so the counter stays at 0. In the `never` mode, the exporter keeps the certificate that expires first, so the most urgent expiration does raise an alert, contrary to the description.

**Impact:** The rule suggests that collisions are monitored, although it has no effect. A user of the `never` mode is told that an expiration is hidden, when only certificates that expire later are.

**Evidence:** A search for `collisionDiscriminator` in `chart/values.yaml` and `chart/templates/configmap.yaml` finds nothing. With the real binary in `never` mode, a file with two certificates that have the same labels and expire in 40 and 10 days exposes the one that expires in 10 days, and `x509_cert_collision_dropped_total` increases at each scrape.

**Fix:** Remove the rule from the default group (and keep the key of its toggle in the schema for one minor version), or expose the mode as a chart value and render the rule only for `never`. Change the description to say that certificates with the same labels and a later expiration are hidden, and correct the paragraph in `docs/metrics.md`.

**Regression test:** Render test that expects the rule only when the generated configuration selects `never`, if the option is added.

### OBS-14: Alerts for certificates in node files do not name the node

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/servicemonitor.yaml:19` (No default relabeling adds the node)
- `chart/templates/podmonitor.yaml:15`
- `chart/templates/_helpers.tpl:345`
- `chart/values.yaml:849`

**Trigger:** A `hostPathsExporter` DaemonSet watches the same path on several nodes, with the default monitors.

**Expected:** An alert for `/etc/kubernetes/pki/apiserver.crt` says on which node the file is, or the documentation shows the relabeling to add.

**Observed:** The description contains the path only, for example "at location `/srv/pki/good.crt`". The labels contain the Pod name and address but no node, so the text is the same for the same path on every node.

**Impact:** The operator has to map the Pod to its node by hand. This is no longer possible from the cluster state once the Pod has been replaced, for example when reading an old notification.

**Evidence:** On k3s 1.37.4 with Prometheus Operator v0.96.0, a firing `CertificateExpiration` alert for a node file has `pod`, `instance` and `filepath` labels and no `node` label. With `prometheusServiceMonitor.relabelings` that copy `__meta_kubernetes_pod_node_name` to `node`, new alerts carry the node name.

**Fix:** Add this relabeling to both monitors by default, or document it in the `hostPathsExporter` section, and append the node to the location text when the label exists. A new default label changes the identity of the series once, which restarts pending alerts at the upgrade, so add it in the same release as the aggregation of [OBS-03](#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them).

**Regression test:** Render test for the relabeling on both monitors, and a `promtool` test of the description with and without a `node` label.

**Related:** [OBS-03](#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them).

### OBS-15: The exporter exposes no process or Go runtime metrics

**P3** · Architecture recommendation · Already in v4.2.7 · Fix: local change

**References:**

- `cmd/x509-certificate-exporter/main.go:194` (Only the certificate collector is registered here)

**Trigger:** Any installation, in particular a standalone binary outside Kubernetes, and every end-to-end run.

**Expected:** An exporter reports its own memory, open files, goroutines and start time.

**Observed:** No `process_` or `go_` series exists.

**Impact:** Restarts, leaks and memory close to the limit are not visible from the exporter itself. The end-to-end memory check needs one of these series and is therefore always skipped ([TST-03](03-tests-and-coverage.md#tst-03-both-guards-against-caching-every-secret-pass-when-the-source-caches-them)).

**Evidence:** A run of the real binary exposes 9 metric families, none of them from the runtime. With the Go and process collectors registered in `main.go`, the same run exposes 44 additional series, including `process_resident_memory_bytes`.

**Fix:** Decide once whether to register the two standard collectors, because [BUG-05](01-bugs-and-correctness.md#bug-05-the-migration-guide-says-that-version-3-metrics-are-unchanged-but-labels-and-meaning-differ) and [TST-03](03-tests-and-coverage.md#tst-03-both-guards-against-caching-every-secret-pass-when-the-source-caches-them) depend on it. If yes, register `collectors.NewGoCollector()` and `collectors.NewProcessCollector()`, with an option if the 44 series per Pod matter, and describe them in `docs/metrics.md`.

**Regression test:** A command test that finds `process_start_time_seconds` in a scrape.

**Related:** [BUG-05](01-bugs-and-correctness.md#bug-05-the-migration-guide-says-that-version-3-metrics-are-unchanged-but-labels-and-meaning-differ), [TST-03](03-tests-and-coverage.md#tst-03-both-guards-against-caching-every-secret-pass-when-the-source-caches-them).

### OBS-16: A 10-second API server outage raises KubeTransportErrors after the caBundle source has recovered

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/templates/prometheusrule.yaml:75` (The errors of all resources are added)
- `chart/templates/prometheusrule.yaml:71` (The comment presents such events as filtered)

**Trigger:** `cabundlesExporter` is enabled with its two default kinds, and the API endpoint is unreachable for about 10 seconds, for example during a restart of a single control-plane node.

**Expected:** The rule comment says that routine control-plane events stay below the threshold.

**Observed:** Each informer retries and counts on its own, and the rule adds their errors. A 10-second outage gives 8 errors for the two default kinds, above the threshold of 5. The warning fires about five minutes after the outage and lasts 9 minutes, although the source recovered shortly after the outage.

**Impact:** A short control-plane maintenance gives a late warning about a problem that no longer exists. Clusters with several API servers behind a load balancer are less exposed.

**Evidence:** A TCP proxy in front of a real k3s API server dropped and refused connections. Errors of the caBundle source with two kinds: 4 after 3 seconds, 8 after 10 seconds, 11 after 30 seconds. With all four kinds: 8 after 3 seconds, 15 after 10 seconds. The Secret source counted 2 to 4 and stays below the threshold. `x509_source_up` was 1 again at the end of each run. `promtool` with the rendered rules: the warning fires for 9 minutes.

**Reproduction:**

```bash
d=$(mktemp -d); chmod 755 "$d"
helm template r chart -s templates/prometheusrule.yaml | sed '1,/^spec:/d; s/^  //' > "$d/rules.yml"
cat > "$d/test.yml" <<'YAML'
rule_files: [rules.yml]
evaluation_interval: 1m
tests:
  - interval: 1m
    input_series: # 4 failed watch starts per informer during a 10 s outage at minute 10
      - {series: 'x509_kube_transport_errors_total{source_name="cluster-cabundles",resource="MutatingWebhookConfiguration",reason="watch_start_failed"}', values: '0x9 4x50'}
      - {series: 'x509_kube_transport_errors_total{source_name="cluster-cabundles",resource="ValidatingWebhookConfiguration",reason="watch_start_failed"}', values: '0x9 4x50'}
    promql_expr_test:
      - expr: 'count_over_time(ALERTS{alertstate="firing"}[1h])'
        eval_time: 1h
        exp_samples: [{labels: '{alertname="KubeTransportErrors",alertstate="firing",severity="warning",source_name="cluster-cabundles"}', value: 9}]
YAML
docker run --rm -v "$d":/w:ro -w /w --entrypoint promtool quay.io/prometheus/prometheus:v3.15.1 test rules test.yml
rm -r "$d"
```

**Fix:** Compare the worst resource instead of the sum: `max without (resource) (sum without (reason) (increase(x509_kube_transport_errors_total[15m]))) > 5`. The labels of the alert do not change. With this expression, the 10-second case above stays quiet. Update the comment with the measured numbers.

**Regression test:** `promtool` test with 4 errors for each of two resources in one minute, which expects no alert, and one with errors of a single resource that continue, which expects an alert.

### OBS-17: Certificate subjects reach alert descriptions with line breaks and chat markup intact

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/templates/_helpers.tpl:351`
- `chart/templates/_helpers.tpl:355`

**Trigger:** A user who can create a Secret in a watched namespace stores a certificate that expires soon and whose common name contains a backtick, line breaks, a link or a mention. With the documented pattern for Pod volumes, the name of a file in an `emptyDir` offers the same possibility without any right on Secrets.

**Expected:** Text chosen by a certificate author stays on one line inside its quotation marks and has a limited length.

**Observed:** The description contains the common name unchanged. The backtick closes the code span, and the rest continues as free text on separate lines. The template inserts `filepath`, `filename` and `embedded_key` in the same way. Alertmanager passes `<!channel>` and a labeled link to a Slack receiver without escaping them.

**Impact:** On-call staff can receive a critical alert that contains a message and a link written by a tenant. The rendering in a real Slack channel was not tested.

**Evidence:** A Secret with such a certificate was created on k3s. The default `CertificateExpiration` alert from Prometheus was sent through Alertmanager v0.35.1 to a local receiver. The Slack payload contains `<!channel>` and the link unescaped in the `text` field, for which Markdown is enabled. The Slack documentation says that `&`, `<` and `>` "must be converted to HTML entities" when they are not meant as control characters (<https://docs.slack.dev/messaging/formatting-message-text>).

**Fix:** Clean every name that a user can choose in the annotation templates (subject, issuer, `filepath`, `filename` and `embedded_key`), for example with ``reReplaceAll "[[:cntrl:]`<>]" "?"`` followed by `printf "%.80s"`. A `promtool` run gives a single line for the hostile name and leaves `*.réseau.example.org` unchanged. The labels keep the full subject, so notification templates that print labels need their own escaping.

**Regression test:** `promtool` test of the rendered rules with a hostile common name and a hostile file name, which expects a description on one line without `<`, `>` or an additional backtick.

### OBS-18: The default readiness probe lets a rollout replace a working exporter with one that collects nothing

**P3** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `chart/templates/_probes.tpl:27`
- `chart/templates/_probes.tpl:28` (With the RBAC proxy, the path cannot be changed)
- `chart/README.md.gotmpl:175`
- `internal/server/server.go:237` (`/readyz` also answers 200 when the first scan of a file source has failed)

**Trigger:** An upgrade starts a Pod that cannot list the Secrets, for example because of missing RBAC permissions, or the inventory has more than about 2,000 Secrets.

**Expected:** A rolling update keeps the old Pod until the new one has collected its first inventory.

**Observed:** The new Pod is ready as soon as it answers `/healthz`. With a service account that has no permissions, `kubectl rollout status` succeeds after about 10 seconds and the old Pod is removed. With 3,000 Secrets, the old Pod is gone when the new one has read about 2,500 of them. With 300 Secrets, the first sync takes less than 0.2 seconds and there is no effect.

**Impact:** A broken upgrade reports success and ends certificate monitoring until somebody reacts to `SourceDown`. For large inventories, some series can be missing for a few seconds.

**Evidence:** Measured on k3s 1.37.4. With `readinessProbe.httpGet.path=/readyz`, the rollout without permissions stops and the old Pod keeps serving its 301 certificates. With 3,000 Secrets, it takes 13 to 14 seconds instead of 7 to 8, and the new Pod is complete before the old one ends. The limit of about 2,000 Secrets is a calculation from the default client limits (pages of 50, 5 requests per second, burst of 10). The Pod that was not ready was still scraped through the ServiceMonitor, with `up` 1 and `x509_source_up` 0, so the documented reason for `/healthz` does not apply to it.

**Fix:** Use `/readyz` for readiness and keep `/healthz` for liveness, also with the RBAC proxy. Users who scrape through the Service address instead of the generated monitors lose the metrics of a Pod that is not ready, so mention this in the changelog. If the default stays, correct the reason in the README and recommend `/readyz` for upgrades.

**Regression test:** End-to-end test that upgrades a release to a service account without permissions and expects the rollout to stop while the old Pod keeps serving certificates.

**Related:** [OBS-02](#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped), [OBS-03](#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them).

### OBS-19: The chart has no value for the JSON log format that the exporter supports

**P3** · Architecture recommendation · Already in v4.2.7 · Fix: local change

**References:**

- `chart/templates/configmap.yaml:19`
- `chart/templates/configmap.yaml:162`
- `cmd/x509-certificate-exporter/main.go:137` (The configuration file accepts the format)

**Trigger:** An installation made with the chart needs structured logs.

**Expected:** A chart value selects text or JSON.

**Observed:** Both configuration templates contain `format: text`. The command line has no flag for the format, so `extraArgs` does not help.

**Impact:** Log pipelines that expect JSON need a parsing rule for this exporter.

**Evidence:** The exporter writes JSON lines when the configuration file contains `log.format: json`, and the chart schema refuses a `log` block. The help text of the exporter lists only `--debug` for logs.

**Reproduction:**

Start the exporter with `log: {format: json}`, then search the rendered chart for the log format.

**Fix:** Add a value with the choices text and json, and use it in both templates.

**Regression test:** Render case for json and an invalid schema fixture for another value.

### OBS-20: With the RBAC proxy, the ServiceMonitor only supports the deprecated bearerTokenFile

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `chart/templates/servicemonitor.yaml:24` (Rendered whenever the proxy is enabled, with no alternative)
- `chart/templates/podmonitor.yaml:28` (The PodMonitor already uses the supported field)
- `chart/values.yaml:915` (This value exists only for the PodMonitor)
- `chart/README.md.gotmpl:546` (The limitation is not mentioned)

**Trigger:** Set `rbacProxy.enabled=true` and keep the ServiceMonitor, on a cluster where the Prometheus resource sets `arbitraryFSAccessThroughSMs.deny: true`. User workload monitoring in OpenShift sets it.

**Expected:** The chart can render a ServiceMonitor with `authorization.credentials`, the field that the Prometheus Operator recommends, as it does for the PodMonitor.

**Observed:** The template always writes `bearerTokenFile`, which the operator API marks as "Deprecated: use `authorization` instead". The values schema rejects `prometheusServiceMonitor.authorization` as an unknown property.

**Impact:** In that configuration, the operator skips the whole ServiceMonitor and the exporter is not scraped. The signs are on the operator side: a Kubernetes Event on the ServiceMonitor, a warning in the operator log and its metric for rejected resources.

**Evidence:** Prometheus Operator v0.96.0 on a k3d cluster: within 22 seconds after `deny: true` is set, the target disappears, the operator logs `skipping object` with the reason "it accesses file system via bearer token file which Prometheus specification prohibits", and the ServiceMonitor gets a Warning Event `InvalidConfiguration`. The PodMonitor of the chart with `authorization.credentials` keeps working in the same setup. The user workload Prometheus manifest of the OpenShift cluster-monitoring-operator sets `deny: true`; OpenShift itself was not tested.

**Reproduction:**

Run this in a checkout of the tag. It only renders templates.

```bash
export HOME=$(mktemp -d)
helm template rel chart -n mon --set rbacProxy.enabled=true \
  --show-only templates/servicemonitor.yaml | grep -n 'bearerTokenFile\|authorization'
helm template rel chart -n mon --set rbacProxy.enabled=true \
  --set prometheusServiceMonitor.authorization.credentials.name=metrics-reader \
  --set prometheusServiceMonitor.authorization.credentials.key=token 2>&1 >/dev/null \
  | grep 'additional properties'
```

The first command shows `bearerTokenFile` and no `authorization`. The second prints that the additional property `authorization` is not allowed.

**Fix:** Add `prometheusServiceMonitor.authorization` with the same shape and checks as the PodMonitor value. Render it instead of `bearerTokenFile` when it is set, and keep the current output as the default. Mention `arbitraryFSAccessThroughSMs` in the RBAC proxy section of the chart README.

**Regression test:** Add a render test: with the proxy and `prometheusServiceMonitor.authorization.credentials`, the ServiceMonitor contains `authorization` and no `bearerTokenFile`. Add an invalid schema fixture that combines it with `basicAuth`.

### OBS-21: `x509_source_up` drops to 0 during every planned LIST of a healthy Kubernetes source

**P3** · Reproduced · New since v4.2.7 · Fix: local change

**References:**

- `pkg/source/k8s/k8s.go:681` (Runs for every reason that ends the loop, including the timer)
- `pkg/source/k8s/k8s.go:698` (Scheduled LIST: no error, but the gauge falls)
- `pkg/source/k8s/k8s.go:701` (Namespace selection change)
- `pkg/source/k8s/k8s.go:898`
- `docs/metrics.md:429` (Does not mention scheduled LISTs or their duration)

**Trigger:** The refresh timer fires, the API server ends the WATCH after 30 to 60 minutes, or a namespace enters the label selection.

**Expected:** The gauge stays at 1 while a healthy source refreshes its inventory and falls when a LIST or a WATCH fails. Otherwise the documentation states that every full LIST lowers it, and for how long.

**Observed:** The deferred call lowers the gauge as soon as the watch loop returns. It rises again only when the next WATCH is open, after all pages and all passphrase reads.

**Impact:** Dashboards show regular short outages of a source that works, about 4 s per 1,000 objects at the default client rate. An operator cannot tell a planned refresh from a real disconnection. A planned LIST that lasts more than five minutes raises the critical `SourceDown` alert, which needs about 75,000 objects or 1,500 keystores with passphrase references.

**Evidence:** Kubernetes 1.37.4: the gauge was 0 for 60 s during a scheduled LIST of 300 keystores with a shared passphrase reference and for 18 s when a namespace was added to a cluster with 5,000 Secrets. The WATCH was closed for the same 18 s after a normal expiry. In a unit test with the fake clientset and an interval of one minute, the health callback received true, false, true, false, true without any failure. In v4.2.7 the gauge is set once after the first sync.

**Fix:** Leave the gauge unchanged when the loop ends because of the timer, a namespace change or a normal closure, and lower it when the following LIST or WATCH fails. Keep the present behavior for error events, failed starts and flaps, and correct `docs/metrics.md:429`, which ties the value 1 to open watches. If the behavior stays as it is, add scheduled LISTs to this description.

**Regression test:** Run the source in a `synctest` bubble with `ResyncEvery` of one minute and a health callback for 150 seconds: assert that no false value follows the first true value. Add a case where the repeated LIST fails and the callback must receive false.

**Related:** [PERF-04](04-architecture-and-maintainability.md#perf-04-every-full-list-sends-one-get-per-keystore-for-the-same-passphrase-secret), [PERF-05](04-architecture-and-maintainability.md#perf-05-each-watch-expiry-causes-a-full-list-so-a-refreshinterval-above-one-hour-or-0s-has-almost-no-effect), [PERF-06](04-architecture-and-maintainability.md#perf-06-with-namespace-label-filters-each-new-namespace-triggers-a-cluster-wide-list).

### OBS-22: The alert rules of one release also fire for the certificates of every other release

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `chart/templates/prometheusrule.yaml:124` (No label selects the exporter of the release)
- `chart/templates/prometheusrule.yaml:137`
- `chart/values.yaml:1020`
- `chart/values.yaml:945`
- `docs/examples/secrets-tuned.values.yaml:177` (Example of a routing label)

**Trigger:** Install the chart twice for one Prometheus, for example once per team or once for Secrets and once for nodes, with different `warningDaysLeft`, toggles or `alertExtraLabels`.

**Expected:** The settings of a release apply to the certificates that this release exports, or the documentation says that they are global.

**Observed:** No built-in expression has a selector, so each PrometheusRule evaluates the series of all exporters. A certificate of the release `apps` with 40 days left raises `CertificateRenewal` with `team="nodes"`, because the release `nodes` uses 60 days. A certificate with 10 days left raises each alert twice, once per team.

**Impact:** Teams receive alerts for certificates that they do not own, and the most sensitive threshold wins for everyone. An alert that is disabled in one release still fires from the other. If the extra labels are identical, Alertmanager merges the duplicates.

**Evidence:** `promtool` evaluated the rules rendered for two releases against series of one release and confirmed the five expected alerts, three of them with the label of the other team.

**Reproduction:**

The test passes, which confirms the additional alerts.

```bash
d=$(mktemp -d); chmod 755 "$d"
rules() { helm template "$1" chart -s templates/prometheusrule.yaml --set "$2" | sed '1,/^spec:/d; s/^  //'; }
rules apps prometheusRules.alertExtraLabels.team=apps > "$d/apps.yml"
rules nodes prometheusRules.alertExtraLabels.team=nodes,prometheusRules.warningDaysLeft=60 > "$d/nodes.yml"
cat > "$d/test.yml" <<'YAML'
rule_files: [apps.yml, nodes.yml]
evaluation_interval: 1m
tests:
  - interval: 1m
    input_series: # both certificates are exported by the release "apps" only
      - {series: 'x509_cert_not_after{job="apps-x509-certificate-exporter",subject_CN="40 days"}', values: '3456000x60'}
      - {series: 'x509_cert_not_after{job="apps-x509-certificate-exporter",subject_CN="10 days"}', values: '864000x60'}
    promql_expr_test:
      - expr: 'count by (alertname, subject_CN, team) (ALERTS{alertstate="firing", alertname=~"CertificateRenewal|CertificateExpiration"})'
        eval_time: 30m
        exp_samples:
          - {labels: '{alertname="CertificateRenewal",subject_CN="40 days",team="nodes"}', value: 1}
          - {labels: '{alertname="CertificateRenewal",subject_CN="10 days",team="nodes"}', value: 1}
          - {labels: '{alertname="CertificateRenewal",subject_CN="10 days",team="apps"}', value: 1}
          - {labels: '{alertname="CertificateExpiration",subject_CN="10 days",team="nodes"}', value: 1}
          - {labels: '{alertname="CertificateExpiration",subject_CN="10 days",team="apps"}', value: 1}
YAML
docker run --rm -v "$d":/w:ro -w /w --entrypoint promtool quay.io/prometheus/prometheus:v3.15.1 test rules test.yml
rm -r "$d"
```

**Fix:** Add a value such as `prometheusRules.selector` that is inserted as label matchers in every built-in expression, empty by default, with `job="<service name>"` as the documented choice for a ServiceMonitor. A default selector would break installations that change `job` by relabeling or use a PodMonitor. Until then, state in the comments on `warningDaysLeft` and `alertExtraLabels` that the rules cover all exporters, and recommend `prometheusRules.create=false` in all releases but one. The rule for a missing exporter that [OBS-02](#obs-02-no-default-alert-fires-when-the-exporter-disappears-or-cannot-be-scraped) proposes belongs to a single release, so it must remain available when the other rules are off.

**Regression test:** A `promtool` test that loads the rules of two releases with different selectors and thresholds, and expects alerts only from the release that exports the certificate.

**Related:** [OBS-03](#obs-03-replacing-the-exporter-pod-clears-expiry-alerts-for-15-minutes-and-each-replica-duplicates-them), [OBS-04](#obs-04-fixed-28-and-14-day-thresholds-raise-expiry-alerts-for-healthy-short-lived-certificates).

## CI and release

### CI-01: Re-running the release build moves published version tags to different images

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `.goreleaser.yaml:74` (time of the run, embedded in the binary)
- `.goreleaser.yaml:191` (also line 233)
- `.github/workflows/release.yaml:193` (builds and pushes on every attempt)
- `.github/workflows/release.yaml:142` (requires an unpublished draft, but does not look for the tag in the registries)
- `.github/workflows/release.yaml:238` (last step of the same job)
- `CONTRIBUTING.md:348`
- `.goreleaser.yaml:311`

**Trigger:** The job "Build, push & sign" fails after at least one image is pushed, for example during the upload of the release files, the provenance or the SBOM step, and a maintainer re-runs it while the GitHub Release is still a draft.

**Expected:** A version tag that users can already pull keeps its digest. CONTRIBUTING.md says that images can already be in use at that point and that "Corrections to published artifacts require a new version".

**Observed:** Build, push, signature, provenance and SBOM are one job without a check for an existing image tag, so the re-run builds and pushes everything again. `{{.Date}}` changes the binary, and the image metadata also contains the build time, so the version tags move to other digests on the three registries. For a stable version, `latest` and `busybox` move too.

**Impact:** A user who pinned the first digest keeps an image that no tag references. It lacks the platform SBOMs if the first attempt failed before that step, and a registry can delete it: the Project Quay documentation says that garbage collection "automatically removes untagged images" (<https://docs.projectquay.io/manage_quay.html>). New nodes then cannot pull it. The archives are not affected, because they stay in the unpublished draft.

**Evidence:** Two snapshot builds of the same commit gave different hashes for all binaries and archives. GoReleaser 2.20.7 always adds `--push` (internal/pipe/docker/v2/docker.go:203), publishes images before it uploads the release files (internal/pipe/publish/publish.go), and has no check for existing tags. The public Docker Hub API reports `immutable_tags_settings.enabled: false` for the repository. The effect on the registries follows from this code; no push was made. The tag history of quay.io shows a single digest for 4.2.7 and 4.3.0-rc.1, so it did not happen for these versions.

**Reproduction:**

```sh
# in the development shell (GoReleaser 2.20.7); Linux binaries only, nothing is pushed, dist/ is replaced
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
export GORELEASER_LOCAL_PLATFORM=1 IMAGE_NAME=demo
for i in 1 2; do
  goreleaser release --snapshot --clean --skip=docker,sign >/dev/null 2>&1
  (cd dist && sha256sum */x509-certificate-exporter *.tar.gz) > "$tmp/$i"
  sleep 1
done
diff "$tmp/1" "$tmp/2" && echo identical
```

For the images, build `build/Dockerfile.scratch` twice for the three platforms with a `docker-container` builder and compare `containerimage.digest` in the metadata file.

**Fix:** Make the build reproducible, so that a re-run pushes the same digests. For binaries and archives: `{{ .CommitDate }}` for `buildTime` and the `created` labels, `mod_timestamp: '{{ .CommitTimestamp }}'` on the builds, and a fixed `info.mtime` for `LICENSE` in the archives. The images also need `build_args: {SOURCE_DATE_EPOCH: '{{ .CommitTimestamp }}'}` and, outside snapshots, the flags `--provenance=false` and `--output=type=image,rewrite-timestamp=true`. Pin the BuildKit image, because another version can change the layers. The alternative is to stop when the version tag exists in a registry and to move provenance and SBOMs to a job that reuses `dist/`; that costs another approval of the `release` environment and gives up a version when a push fails halfway. Both changes are large for the days before a stable release. Until then, correct [CI-02](#ci-02-editing-the-draft-notes-during-the-build-fails-the-release-after-the-images-are-public), which removes one cause of a re-run, and stop the job before the build when the version tag already exists in a registry.

**Regression test:** In CI, build linux/amd64 and the multi-platform scratch index twice from one commit, a few seconds apart, and require identical binary, archive and index digests. All three differ today.

**Priority:** It needs a job that fails after the first push and a manual re-run, but the workflow comments describe such failures and CONTRIBUTING.md asks to resume the failed stage. The result contradicts the published rule that a version is immutable. Only users who pulled the image before the re-run are affected, so it is not P1.

**Related:** [CI-02](#ci-02-editing-the-draft-notes-during-the-build-fails-the-release-after-the-images-are-public).

### CI-02: Editing the draft notes during the build fails the release after the images are public

**P3** · Reproduced · New since v4.2.7 · Fix: local change

**References:**

- `.github/workflows/release.yaml:214`
- `.github/workflows/release.yaml:193` (images are pushed in this earlier step)
- `.github/workflows/release.yaml:238` (skipped after the failure, like the provenance and the chart job)
- `.goreleaser.yaml:320` (already keeps the text of the draft)
- `CONTRIBUTING.md:346`

**Trigger:** A maintainer corrects the text of the draft GitHub Release while the job "Build, push & sign" runs.

**Expected:** The edited text is kept and the release completes, because the draft exists to be reviewed.

**Observed:** The step "Verify the draft notes and uploaded files" compares the text with a copy from the start of the job and fails with `The draft or its notes changed during the build`. The signed images and the release files are already uploaded. The archive provenance, the image SBOMs and the chart are missing.

**Impact:** The maintainer must re-run the job, which builds and pushes all images again and changes the digests of the version tags. The next attempt reads the edited text and passes this check.

**Evidence:** The step script was extracted from the workflow and run with a stand-in for `gh`. It passes with unchanged notes and exits with code 5 after a one-character change of the text. GoReleaser runs with `mode: keep-existing`, so it does not replace the text itself.

**Reproduction:**

```sh
set -u
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
awk '/name: Verify the draft notes/{f=1} f&&/run: \|/{r=1;next} r&&/^ {0,9}[^ ]/{exit} r{sub(/^ {10}/,"");print}' .github/workflows/release.yaml > "$d/step.sh"
mkdir -p "$d/bin" "$d/w/dist"; printf '#!/bin/sh\ncat "$REPLY_FILE"\n' > "$d/bin/gh"; chmod +x "$d/bin/gh"
echo "0000  a.tar.gz" > "$d/w/dist/checksums.txt"
assets='[{"name":"a.tar.gz","state":"uploaded","size":1},{"name":"checksums.txt","state":"uploaded","size":1},{"name":"checksums.txt.sigstore.json","state":"uploaded","size":1}]'
jq -n '{id:1,draft:true,tag_name:"v9.9.9-rc.1",body:"Notes"}' > "$d/draft.json"
check() { jq --argjson a "$assets" "$2" "$d/draft.json" | jq --argjson a "$assets" '.assets=$a' > "$d/reply.json"
  (cd "$d/w" && PATH="$d/bin:$PATH" REPLY_FILE="$d/reply.json" RUNNER_TEMP="$d" GITHUB_REPOSITORY=o/r bash "$d/step.sh" >"$d/out" 2>&1); echo "$1: rc=$? $(grep -o 'error.*' "$d/out")"; }
check "unchanged notes" .
check "typo fixed in the notes" '.body="Notes."'
check "draft published" '.draft=false'
```

**Fix:** Remove the comparison of the text. Keep the checks that the release is still a draft and that its tag is unchanged, add a check that the text is not empty, and print a warning if the text changed.

**Regression test:** Extend the release tooling tests with the extracted step and a stand-in `gh`: an edited text passes, while a published draft, another tag, an empty text and a missing file fail. The first case fails today.

**Related:** [CI-01](#ci-01-re-running-the-release-build-moves-published-version-tags-to-different-images).

### CI-03: Most published binaries are first compiled after the tag, and the documented platform list is wrong

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `.goreleaser.yaml:42` (8 systems and 4 architectures, 11 exclusions)
- `.goreleaser.yaml:45` (`freebsd/riscv64` is declared but never built)
- `pkg/source/file/fileid_other.go:1` (compiled only for Windows among the published targets)
- `README.md:126`
- `docs/migration-v3-to-v4.md:537`

**Trigger:** A change breaks the build only on a system other than Linux, or on `linux/386`. Separately, a user looks for one of the documented platforms.

**Expected:** Pull request checks compile every published target, and the documentation lists what is published.

**Observed:** Before the tag, only `linux/amd64`, `linux/arm64` and `linux/riscv64` are compiled. The other 17 of 20 archives are first compiled in the release job. The matrix declares 21 targets, but GoReleaser drops `freebsd/riscv64` with a debug message, because Go 1.27 marks this port as broken. README.md and the migration guide list `armv7`, which is not built, and omit `386`, which is. `riscv64` exists only for Linux.

**Impact:** A platform-specific error appears only after the signed tag is public and requires a new version number. Users of 32-bit ARM hosts find no binary despite the documentation.

**Evidence:** After renaming the function in `fileid_other.go`, `go vet` and `go test` of the package and the three Linux builds pass, while `GOOS=windows` fails with `undefined: fileIDOf`. GoReleaser 2.20.7 with this matrix built 20 of 21 targets and logged no reason without `--verbose`; its list of valid targets has no `freebsdriscv64`, and Go lists the port as broken (<https://go.dev/issue/76475>). The checksum files of 4.2.7 and 4.3.0-rc.1 contain 20 archives. All 20 published targets compile at this tag, in 2.5 minutes with four parallel jobs.

**Reproduction:**

```sh
sed -i 's/^func fileIDOf(/func fileIDRenamed(/' pkg/source/file/fileid_other.go
go vet ./pkg/source/file/ && echo 'vet passes'
for t in linux/amd64 linux/arm64 linux/riscv64 windows/amd64; do
  CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go build -o /dev/null ./cmd/x509-certificate-exporter 2>/dev/null
  echo "$t: exit code $?"
done
git checkout pkg/source/file/fileid_other.go
```

**Fix:** Add a job that compiles every published target when Go files, `go.mod` or `.goreleaser.yaml` change, for example with `goreleaser build --snapshot`, and require it for the release. Exclude `freebsd/riscv64` explicitly until Go supports it again. Correct the platform lists: `amd64` everywhere, `arm64` except Illumos and Solaris, `386` for Linux, Windows and the BSDs, `riscv64` for Linux.

**Regression test:** The new job fails for the change shown in the reproduction. It should also compare the built targets with an expected list, so that a target cannot disappear without notice.

**Related:** [CI-01](#ci-01-re-running-the-release-build-moves-published-version-tags-to-different-images).

### CI-04: The vulnerability scans never look at the Go module of the Dagger pipeline

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `dagger/main.go:22` (The default source leaves the module out)
- `dagger/security.go:109` (Trivy scans that source)
- `dagger/security.go:46` (So does govulncheck)
- `.github/workflows/security.yaml:60` (A change to the module does start the scans)

**Trigger:** A dependency in `dagger/go.mod` has a known vulnerability with a fix, and `task security` or the Security workflow runs.

**Expected:** `trivy fs` and `govulncheck` report it, as they do for the root module. The path filter of the workflow suggests this, because a change under `dagger/` starts both jobs.

**Observed:** Both functions work on a source directory from which `dagger/` is excluded. Trivy lists only `go.mod` and `.github/release/package-lock.json` as targets, and `govulncheck` analyzes the root module only.

**Impact:** A vulnerable dependency of the CI module passes the gate of pull requests and releases. The module of v4.2.7 is an example: `golang.org/x/net` v0.61.0 has two HIGH findings there (CVE-2026-78661 and CVE-2026-97044) that the gate did not show. The module of this candidate has none.

**Evidence:** Trivy 0.77.0 run directly on `dagger/` with the options of the project reports two HIGH findings for v4.2.7 and none for this tag. With `golang.org/x/net` v0.61.0 put back in `dagger/go.mod`, `dagger api call trivy --scan-type=fs` still exits with 0. The same call exits with 1 after the correction below.

**Fix:** Give `Trivy` and `Govulncheck` their own `source` argument with `+defaultPath="/"` and an ignore list without `dagger/`, as `Gitleaks` already has, and add a `govulncheck -C dagger ./...` step. Then run `task dagger:generate`. A prototype scans both modules in about 8 seconds and finds nothing at this tag.

**Regression test:** Set `golang.org/x/net` to v0.61.0 in `dagger/go.mod` on a temporary branch and check that the `vuln-deps` job fails. A permanent check can assert that the Trivy output lists `dagger/go.mod` among its targets.

### CI-05: A repeated local vulnerability scan returns the stored result of the first one

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `dagger/security.go:46` (The function has no cache directive)
- `dagger/security.go:109`
- `dagger/base.go:22` (The resolved version is stored as well)
- `Taskfile.yml:394` (This task repeats the stored result, as `security:vuln-deps` at line 399 does)

**Trigger:** A maintainer runs `task security:govulncheck` or `task security:vuln-deps` again on unchanged sources, days or weeks after the first run on the same Dagger engine.

**Expected:** The scan consults the current vulnerability database, because its result depends on the date and not only on the sources.

**Observed:** Dagger does not execute the function again. The second call prints `X509ce.govulncheck CACHED` and the former text `No vulnerabilities found.` in less than a second. The Trivy scan behaves in the same way.

**Impact:** A new advisory stays invisible in local checks until a source file changes or the engine drops the entry. The output does not show that it is old, except for the `CACHED` mark in the progress log.

**Evidence:** Two consecutive calls with Dagger 1.0.0 after adding a file: 5.1 s with a real scan, then 0.8 s marked `CACHED`. The source of Dagger 1.0.0 (`core/typedef.go`) states: "Without a declared TTL, the result doesn't expire: it is kept until the engine prunes it for space." The documentation of 0.21, used by v4.2.7, gives a limit of 7 days for the same default.

**Fix:** Add `// +cache="session"` to `Govulncheck` and `Trivy`, and set an environment variable with the current time before the `go install` and scan steps. The directive alone is not sufficient, because the container steps are cached separately. Then run `task dagger:generate`. With both changes in a prototype, each call scans again in about 4 seconds.

**Regression test:** Call the function twice on the same engine with `--progress=plain` and assert that the second log contains the execution of the scanner and not `CACHED` for the scan step.

### CI-06: When the detection of changed paths fails, the checks that depend on it are skipped

**P3** · Risk to confirm · Already in v4.2.7 · Fix: one component

**References:**

- `.github/workflows/lint.yaml:120`
- `.github/workflows/security.yaml:101`
- `.github/workflows/test.yaml:155`
- `.github/workflows/lint.yaml:45` (Same job name in the three workflows)
- `.github/workflows/security.yaml:27`
- `.github/workflows/test.yaml:28`

**Trigger:** On a pull request, the job `Detect changed paths` fails, for example because of an error of the GitHub API that `dorny/paths-filter` uses to list the files.

**Expected:** When the scope of a change is unknown, the checks run.

**Observed:** The outputs of the failed job are empty. The 15 conditions of the form `always() && (... || needs.changes.outputs.go == 'true')` are therefore false, and linters, tests and scans are skipped. Only Gitleaks has no such condition.

**Impact:** GitHub reports a skipped job as successful, also when it is a required check, so a pull request could be merged without these checks. The failed detection job blocks the merge only if it is itself required. The open question is which checks the branch rules require, which the repository does not show.

**Evidence:** Reading of the three workflows and of `dorny/paths-filter` at the pinned commit, which calls `core.setFailed` on any error. GitHub documentation on job conditions: "A job that is skipped will report its status as "Success". It will not prevent a pull request from merging, even if it is a required check."

**Fix:** Add `needs.changes.result != 'success' ||` inside the parentheses of each condition. This is more robust than requiring the detection jobs in the branch rules, because the three jobs have the same name.

**Regression test:** Add a case to the script tests that reads the three workflows and asserts that every condition with `needs.changes.outputs` also contains `needs.changes.result != 'success'`.

### CI-07: Vulnerability scans run only on pull requests and releases, and no job scans the published images

**P3** · Code inspection · Already in v4.2.7 · Fix: one component

**References:**

- `.github/workflows/security.yaml:6`
- `.github/workflows/security.yaml:7`
- `.github/workflows/codeql.yaml:18` (CodeQL has a schedule)
- `SECURITY.md:38`
- `SECURITY.md:39`

**Trigger:** An advisory for the Go standard library or for the BusyBox base image is published after a release, and no pull request touches the filtered paths.

**Expected:** A regular scan warns the maintainers, in line with the statement in `SECURITY.md` that advisories are tracked with `govulncheck`.

**Observed:** `security.yaml` starts only for pull requests and as part of a release. Only the CodeQL, Renovate and Scorecard workflows have a schedule. No workflow scans a published image.

**Impact:** Such a vulnerability in the published stable version is noticed when a pull request changes a filtered path, for example a weekly Renovate update, or when somebody reports it, not when the advisory appears. Alerts for Go modules can reach the maintainers earlier through Renovate, see [CI-20](#ci-20-the-documented-renovate-app-permissions-do-not-allow-it-to-read-the-vulnerability-alerts-it-relies-on).

**Evidence:** Reading of the triggers of all workflows. The conditions in `security.yaml` test `github.event_name != 'pull_request'`, so all its scan jobs would run on a schedule without another change.

**Fix:** Add a weekly `schedule` to `security.yaml`. Add a separate scheduled job that runs `trivy image` on the latest stable tag of both image variants.

**Regression test:** None in code. After the change, check with a test failure that a scheduled run reaches the maintainers and not only the last editor of the workflow file.

### CI-08: Every chart release tells Artifact Hub that it contains no security update and no change

**P3** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `chart/Chart.yaml:4`
- `chart/Chart.yaml:7`
- `scripts/package-chart.py:59` (Only the prerelease flag is set at packaging time)
- `.github/release/plan.mjs:15` (The release notes know the security changes)
- `.github/workflows/release.yaml:253` (The chart job cannot read the draft release)

**Trigger:** A version with security updates is released.

**Expected:** The package sets `artifacthub.io/containsSecurityUpdates` to `true`, or does not contain the annotation.

**Observed:** The two annotations are constants in `chart/Chart.yaml`, and `scripts/package-chart.py` replaces only `artifacthub.io/prerelease`.

**Impact:** Users who follow the chart on Artifact Hub are not told that an update matters for security. According to its documentation, Artifact Hub shows a special message in the interface and in the notification e-mail for such versions.

**Evidence:** Packaging version 4.3.0 with `scripts/package-chart.py` gives `containsSecurityUpdates: "false"` and empty `changes`. The public Artifact Hub API returns `contains_security_updates: false` for all versions from 4.2.0 to 4.3.0-rc.1.

**Fix:** Either remove both annotations, which is the simplest correct state, or set them at packaging time. In the second case the `goreleaser` job, which can read the draft release, must pass the information as a job output, because the chart job has only `contents: read` and drafts are visible only with write access.

**Regression test:** If the annotations are removed, check that the packaged `Chart.yaml` contains neither of them. If they are set at packaging time, extend the tests of `scripts/package-chart.py`: with release notes that contain a `Security Updates` section the packaged `Chart.yaml` has `containsSecurityUpdates: "true"`, and `"false"` without it.

### CI-09: Eighteen workflow jobs have no time limit, ten of them on the path of a release

**P3** · Code inspection · Already in v4.2.7 · Fix: one component

**References:**

- `.github/workflows/security.yaml:101` (`govulncheck`, one of the jobs without `timeout-minutes`)
- `.github/workflows/lint.yaml:120` (`lint-go`, another one)
- `.github/workflows/release.yaml:16` (Releases wait for each other)

**Trigger:** A download or the Dagger engine blocks in one of these jobs.

**Expected:** The job ends after a limit that fits its normal duration, as `unit`, `fuzz`, `e2e`, `goreleaser` and `chart` do.

**Observed:** No `timeout-minutes` is set for `verify` and `regenerate` (chart-readme), `label` (labeler), `changes`, `lint-go`, `lint-helm`, `lint-renovate` and `lint-markdown` (lint), `analysis` (scorecard), `changes`, `secrets`, `govulncheck`, `vuln-deps` and `chart-misconfig` (security), `changes`, `helm-examples`, `helm-fixtures` and `helm-render` (test).

**Impact:** GitHub cancels such a job after 360 minutes. In a release, ten of them (`lint-go`, `lint-helm`, `lint-markdown`, `secrets`, `govulncheck`, `vuln-deps`, `chart-misconfig`, `helm-examples`, `helm-fixtures`, `helm-render`) hold back the publication and the `release-publication` concurrency group until then or until somebody cancels the run.

**Evidence:** A script read all workflow files: 35 jobs with steps and 3 calls of reusable workflows, 17 `timeout-minutes` settings. GitHub documentation of `jobs.<job_id>.timeout-minutes`: "The maximum number of minutes to let a job run before GitHub automatically cancels it. Default: 360".

**Fix:** Set `timeout-minutes: 15` on the Dagger jobs and `timeout-minutes: 5` on `changes`, `label` and similar short jobs.

**Regression test:** Add a case to the script tests that fails for every job with `steps` and without `timeout-minutes`.

### CI-10: Each end-to-end run leaves its exporter image in the local Docker daemon

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `Taskfile.yml:293` (The cleanup steps handle cluster, registry, network and files, not images)
- `test/e2e/Tiltfile:48` (Tilt's own cleanup is off on purpose)
- `test/e2e/Tiltfile:84`

**Trigger:** A developer runs `task test:e2e` several times.

**Expected:** The task removes what it created, as it does for the cluster, the registry, the network and its directory.

**Observed:** The images are built in the local daemon under the address of the temporary registry (`127.0.0.1:<port>/...`). The registry is deleted at the end and the tags stay. No task removes them.

**Impact:** Each run with a new build keeps an exporter image of 55 to 66 MB. A development machine used for this check had 70 distinct exporter images with tags on 70 different local registry addresses, although part of them can come from other local work.

**Evidence:** Listing of the local daemon, and a search for `image rm` and `prune` in `Taskfile.yml`, `scripts/` and the Tilt files, which finds only the disabled Tilt cleanup.

**Fix:** Store the registry port in `$E2E_RUN_DIR` and add a deferred step that removes the tags of this port by name: `docker image ls --filter "reference=127.0.0.1:$PORT/*" --format '{{.Repository}}:{{.Tag}}' | xargs -r docker image rm`. Names are necessary, because identical images of parallel runs have the same ID. The command removed only the tags of the given port in a test with two addresses.

**Regression test:** Extend `scripts/tests/test_e2e_task.py`, whose stand-in for `docker` already answers `docker port`: assert that the task calls `docker image rm` only for tags of its own port, also when the tests fail.

### CI-11: The private key of the Renovate App is available to workflows on every branch of the repository

**P3** · Architecture recommendation · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `.github/workflows/renovate.yaml:34` (Documented setup: repository secrets)
- `.github/workflows/renovate.yaml:118`
- `.github/workflows/dagger-module.yaml:151` (Used on pull request branches of this repository)
- `.github/workflows/tag.yaml:83` (The signing key already has the safer setup)

**Trigger:** An account with write access is compromised and pushes a branch with a workflow that prints or sends the secret.

**Expected:** A long-lived credential that can write contents and workflows is available only to protected branches.

**Observed:** The setup notes store the key as a repository secret, and the jobs that use it name no environment. Repository secrets are available to workflows of all branches. Pull requests from forks do not receive them.

**Impact:** The key continues to work after the compromised account is blocked, until somebody rotates it. With it, new tokens with the permissions of the App can be created: write access to contents, pull requests, issues and workflows according to the setup notes.

**Evidence:** Reading of the three workflows and of the setup notes in `renovate.yaml`. The actual place of the secret in the repository settings is not visible and must be checked by a maintainer.

**Fix:** Move the key to an environment that is restricted to `main` for `renovate.yaml`. `dagger-module.yaml` runs on pull request branches and needs a different solution: a second App with only `contents: write`, whose key has less value.

**Regression test:** None in code. Add the check of the environment and its branch policy to the setup notes in `renovate.yaml`.

### CI-12: The `sensitive` label does not cover the script that signs the image SBOMs during a release

**P3** · Code inspection · New since v4.2.7 · Fix: local change

**References:**

- `.github/labeler.yml:30` (The other release script is listed)
- `.github/workflows/labeler.yaml:6`
- `.github/workflows/release.yaml:238`
- `.coderabbit.yaml:47`
- `renovate.json5:11`

**Trigger:** A pull request changes `scripts/attest-image-sboms.py`.

**Expected:** It gets the label `sensitive`, as changes to `scripts/package-chart.py` do.

**Observed:** The new script is not in the list of `.github/labeler.yml`, although it runs in the release job with registry credentials and the OIDC identity for signing. A similar mismatch exists in `.coderabbit.yaml`: the ignored title prefixes are `bump(deps):` and `chore(deps):`, while Renovate writes `deps:` and `security:`.

**Impact:** Reviewers miss the hint on a script with high privileges. The CodeRabbit entries match no Renovate pull request, so they have no effect. Whether CodeRabbit reviews these pull requests at all depends on its settings for bots.

**Evidence:** Comparison of `.github/labeler.yml` with the scripts that `release.yaml` calls, and of `.coderabbit.yaml` with `renovate.json5`. The script does not exist in v4.2.7. The CodeRabbit entries were already outdated there.

**Fix:** In `.github/labeler.yml`, replace the two script entries (lines 27 and 30) with `scripts/**`. Replace the two matching entries in `.github/CODEOWNERS` with `/scripts/`, because `labeler.yaml` asks that both lists stay in step. Add `deps:` and `security:` to `ignore_title_keywords`, or remove the two obsolete entries.

**Regression test:** Add a script test that extracts the `scripts/` paths called by `release.yaml` and checks that each one matches a pattern of the `sensitive` label.

### CI-13: The release job can restore compiled Go code from a cache shared with other workflows

**P3** · Code inspection · Already in v4.2.7 · Fix: local change

**References:**

- `.github/workflows/release.yaml:150` (caching is on by default)
- `.github/workflows/codeql.yaml:42` (same cache key on `main`)
- `.github/workflows/dagger-module.yaml:46` (same cache key)
- `.goreleaser.yaml:25` (checks modules, not compiled packages)

**Trigger:** A compromised action or tool runs in a job of the default branch that saves the Go cache, for example CodeQL analysis, before a release with the same Go version and `go.mod`.

**Expected:** A job that signs release files compiles everything from the checked source.

**Observed:** `actions/setup-go` restores the module and build caches by default. Its key contains the runner system, the Go version and the hash of `go.mod`, so it is the same in three workflows. A release tag can restore a cache of the default branch. `go mod verify` detects changed modules, but nothing checks the compiled packages in the build cache.

**Impact:** Changed compiled code could enter the signed binaries and images without a source change. Pull requests cannot write a cache that a tag can read, so the first step needs a compromise on the default branch.

**Evidence:** In a local test, a build cache entry of an unchanged package was pointed to other compiled code: `go mod verify` reported `all modules verified`, and the next `go build` linked the other code. A changed file in the module cache was accepted by `go build` but refused by `go mod verify`. GitHub documents that workflow runs can restore caches created in the current branch or the default branch. The content of the real cache was not inspected.

**Reproduction:**

Fill a private `GOCACHE` with a small program, compile a changed copy of one of its packages, and edit the cache index file of the original package so that it names the output of the changed copy. Restore the original source and build again: the binary shows the changed behavior, while `go mod verify` passes.

**Fix:** Set `cache: false` for `actions/setup-go` in `release.yaml`. The cost is a longer release build, because all packages are compiled again.

**Regression test:** Add a check to the script tests that the `setup-go` step of `release.yaml` contains `cache: false`. It fails today.

**Related:** [SEC-05](#sec-05-the-project-claims-slsa-build-level-3-but-its-provenance-setup-provides-level-2), [CI-01](#ci-01-re-running-the-release-build-moves-published-version-tags-to-different-images).

### CI-14: The checksum of the downloaded Dagger CLI comes from the same release as the CLI

**P3** · Architecture recommendation · Already in v4.2.7 · Fix: one component

**References:**

- `scripts/dagger-cli.sh:66`
- `scripts/dagger-cli.sh:69`
- `flake.nix:30` (The development shell pins a hash per platform for go-size-analyzer and GoReleaser, but takes the Dagger CLI from this script)
- `.github/workflows/chart-readme.yaml:80` (This job runs Dagger with a token that can write)

**Trigger:** Somebody replaces the assets of a published Dagger release.

**Expected:** The replaced file is rejected, because the expected hash is part of this repository.

**Observed:** The script downloads `checksums.txt` next to the archive and compares both. This detects a damaged download, not a replaced release. The release has no signature, and the GitHub API reports it as not immutable.

**Impact:** The replaced CLI would run in CI jobs and on developer machines. In `chart-readme.yaml` it would run in a job whose checkout keeps a token with `contents: write`. `dagger-module.yaml` avoids exactly this.

**Evidence:** Reading of `scripts/dagger-cli.sh` and `flake.nix`, the asset list of the Dagger v1.0.0 release, and its `immutable: false` field in the GitHub API.

**Fix:** Store the SHA-256 per platform in `scripts/dagger-cli.sh` and compare the download with it, as `flake.nix` does for GoReleaser. Renovate updates only the version there, so the hashes must be refreshed in the same pull request, by hand or with a small script. Independently, set `persist-credentials: false` in the `regenerate` job of `chart-readme.yaml` and give the token only to the push step. The second change is small and also covers the engine image.

**Regression test:** Extend `scripts/tests/test_dagger_cli.py`: let its stand-in for `curl` deliver a modified archive and a matching `checksums.txt`, and expect an error.

### CI-15: The dev loop's cluster guard accepts any other local development cluster

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `Tiltfile:31` (adds an allowed context, does not remove Tilt's built-in ones)
- `Tiltfile:30` (stated purpose)
- `Taskfile.yml:444` (an exported variable wins over this default)
- `Taskfile.yml:446`
- `Taskfile.yml:54` (the precedence is already known for the build tasks)
- `dev/seed/main.go:8` (the seed has no check of its own)

**Trigger:** A developer whose shell exports `KUBECONFIG` for another local cluster (kind, minikube, Docker Desktop or another k3d cluster) runs `task dev:up` outside the direnv environment and without the `export KUBECONFIG` command that `CONTRIBUTING.md` prints before it.

**Expected:** The comment above `allow_k8s_contexts` says that Tilt refuses to deploy anywhere other than the dedicated `k3d-x509ce-dev` cluster, precisely to protect against a stray `KUBECONFIG` that points at another local cluster.

**Observed:** `task dev:up` creates the `x509ce-dev` cluster, then starts Tilt with the exported `KUBECONFIG`, because exported variables take precedence over `env:` in a Taskfile. Tilt accepts every context that it recognizes as a development cluster before it reads the allow list, so it starts to deploy `kube-prometheus-stack` and the exporter into the other cluster.

**Impact:** Cluster-wide objects (operator CRDs, ClusterRoles, a `monitoring` namespace) land in an unrelated local cluster, where a release of the same name would be upgraded. The seed uses the same context if the exporter becomes ready. `task dev:down` targets the dedicated kubeconfig, so it does not remove them.

**Evidence:** Stub commands on `PATH` show that `tilt up` receives `/somewhere/other.yaml` when it is exported and the repository kubeconfig otherwise. `tilt alpha tiltfile-result` (Tilt 0.37.7) evaluated the project's Tiltfile with synthetic kubeconfigs: `k3d-another-project` and `kind-other` give exit status 0 and all four resources, and `production` stops with exit status 5. `State.IsAllowed` in Tilt's `internal/tiltfile/k8scontext/k8scontext.go` returns true for `IsDevCluster()` before it loops over the allow list. Nothing was deployed.

**Reproduction:**

From a checkout of the tag:

```bash
dir=$(mktemp -d)
for context in kind-other production; do
  cat > "$dir/$context.yaml" <<EOF
apiVersion: v1
kind: Config
current-context: $context
clusters: [{name: $context, cluster: {server: "https://127.0.0.1:1"}}]
users: [{name: u, user: {}}]
contexts: [{name: $context, context: {cluster: $context, user: u}}]
EOF
  KUBECONFIG="$dir/$context.yaml" tilt alpha tiltfile-result > "$dir/$context.json" 2> "$dir/$context.err"
  echo "$context: exit=$? resources=$(jq -r '[.Manifests[].Name] | join(",")' "$dir/$context.json" 2>/dev/null)"
done
```

`kind-other` prints exit status 0 and the four resources. `production` prints exit status 5.

**Fix:** In both Tiltfiles, compare the context explicitly before anything else: `if k8s_context() != "k3d-" + CLUSTER_NAME: fail(...)`. With this change the two foreign development contexts are refused and `k3d-x509ce-dev` still loads. In the Taskfile, also declare `_KUBECONFIG_DEV: "{{.KUBECONFIG_DEV}}"` in the `env:` block of `dev:up`, as `dev:cluster:up` does, and set the variable on the command itself, as the build tasks do: `KUBECONFIG="$_KUBECONFIG_DEV" tilt up`.

**Regression test:** In `scripts/tests`, run `task dev:up` with stub tools and an exported `KUBECONFIG`, and require that the stub `tilt` receives the repository kubeconfig. Evaluate the Tiltfile with a `kind-other` context and require a failure.

### CI-16: The Prometheus port-forward of the dev loop runs once and stays down after a failure

**P3** · Risk to confirm · Already in v4.2.7 · Fix: local change

**References:**

- `Tiltfile:157`
- `Tiltfile:160`
- `Taskfile.yml:321` (the same race is handled for `kube-system`)
- `test/e2e/ports.py:25` (the E2E helper restarts its TLS tunnels)

**Trigger:** The Prometheus operator becomes ready before it has created the Prometheus pod (first start of a new cluster), or the Prometheus pod restarts later.

**Expected:** `http://localhost:9090` works after `task dev:up`, as the contributor guide says, and comes back after a pod restart.

**Observed:** `kubectl wait` with a selector fails immediately with "no matching resources found" when no pod matches, and `kubectl port-forward` ends when its pod disappears. Tilt does not restart a `serve_cmd` that has exited, so the resource stays in the error state. How often the first case occurs was not measured on a real cluster.

**Impact:** The Prometheus interface is missing until the developer triggers the resource by hand. Metrics and the exporter are not affected.

**Evidence:** In a private Tilt 0.37.7 instance, a `serve_cmd` that exits with status 1 ran once in 35 seconds and its resource stayed in the runtime state `error`, while a control command stayed `ok`. `pkg/cmd/wait/wait.go` of kubectl 0.37.4 returns `errNoMatchingResources` for an empty result. In Prometheus Operator v0.96.0, `/healthz` always answers 200, and its controllers start at the same time as the web server, so readiness does not imply that the Prometheus pod exists. The open question is how often the operator is ready first in practice.

**Fix:** Loop in the command: `until kubectl ... wait ...; do sleep 1; done; while true; do kubectl ... port-forward ...; sleep 1; done`. The `serve` function of `test/e2e/ports.py` already uses this pattern for the TLS tunnels.

**Regression test:** None in CI. After `task dev:up` on a new cluster, `curl -fsS http://localhost:9090/-/ready` must succeed, also after the Prometheus pod was deleted.

### CI-17: Chart README generation ignores helm-docs failures, so the drift check passes on stale or truncated output

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `dagger/helm.go:23` (mounts the committed README.md too)
- `dagger/helm.go:25` (exits 0 when it could not generate)
- `dagger/helm.go:30`
- `Taskfile.yml:418`
- `.github/workflows/chart-readme.yaml:61`

**Trigger:** A change to `chart/README.md.gotmpl` or `chart/values.yaml` contains something that helm-docs cannot process: a template syntax error, an undefined template, or YAML that its own parser rejects.

**Expected:** `task doc:helm` and the workflow that guards the generated files fail and show the reason.

**Observed:** helm-docs logs a warning and exits with status 0. For a syntax error or unreadable values it writes nothing, so the function returns the committed `README.md` that was mounted with the chart, and the comparison finds no drift. For an error during execution it leaves a truncated file: `task doc:helm` then replaces 820 lines by 98 and reports success.

**Impact:** The reference can silently stop following `values.yaml` while the check stays green. If a contributor commits the truncated file, the check passes as well, because it regenerates the same truncated file.

**Evidence:** Pinned image `jnorwood/helm-docs:v1.16.1` through `dagger api call helm-docs export`: with `{{ if }}` inserted at line 100 of the template, exit status 0 and output identical to the committed file; with an undefined template at the same place, exit status 0 and 98 lines instead of 820; with an unterminated string in `values.yaml`, exit status 0 and identical output. Controls: the unchanged chart gives the committed file, and `chart-schema` fails with exit status 1 on an invalid annotation, so only the README half is affected.

**Reproduction:**

From a checkout of the tag:

```bash
dir=$(mktemp -d)
sed -i '100i {{ if }}' chart/README.md.gotmpl
dagger api call helm-docs export --path="$dir/parse.md" 2> "$dir/parse.log"; echo "syntax error: exit=$?"
cmp "$dir/parse.md" chart/README.md && echo "same bytes as the committed README"
git checkout -q chart/README.md.gotmpl
sed -i '100i {{ template "missing" . }}' chart/README.md.gotmpl
dagger api call helm-docs export --path="$dir/exec.md" 2> "$dir/exec.log"; echo "runtime error: exit=$?"
wc -l "$dir/exec.md" chart/README.md
git checkout -q chart/README.md.gotmpl
```

Requires Dagger and GNU `sed`. Both exports end with status 0.

**Fix:** Mount the chart without the old output (`Directory("chart").WithoutFile("README.md")`), read the standard error of helm-docs, and return an error when it contains `level=warning`. The function then returns `(*dagger.File, error)`, so the bindings must be regenerated. A prototype fails in all three cases and produces the committed file for the unchanged chart. Removing the old file alone is not sufficient, because the truncated output remains accepted.

**Regression test:** Call the function with a source whose template contains `{{ if }}` and with one that uses an undefined template. Both calls must fail.

### CI-18: An aborted Renovate run looks like an empty plan locally and like a success in GitHub Actions

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `Taskfile.yml:158` (no match is not an error)
- `Taskfile.yml:142` (the failure is known)
- `Taskfile.yml:193` (the log with the cause is deleted on exit)
- `.github/workflows/renovate.yaml:130` (no option for repository errors)

**Trigger:** A registry or another data source refuses a request during the lookup, for example when the anonymous Docker Hub limit is reached, and Renovate aborts with `external-host-error`.

**Expected:** `task renovate:plan` and the Renovate workflow fail, or at least say that no plan was produced.

**Observed:** Renovate logs `Host error` as a warning and exits with status 0. `renovate:plan` filters one log event, finds none, prints nothing and ends with status 0, which is also the output for "no updates". The scheduled job ends as successful without a pull request. `renovate:patch` does fail in this case.

**Impact:** A maintainer can conclude that every dependency is current. Only the helper for the release sweep, `scripts/release-deps.py`, refuses a run that did not finish normally. If the cause persists, the updates, including security updates, stop while the workflow stays green.

**Evidence:** With a stand-in for `docker` that prints the two log lines of such an abort and exits 0, `renovate:plan` exits 0 with no output and `renovate:patch` fails with "no `packageFiles with updates` event". With a normal log the plan is printed. The exit status comes from the source of Renovate 45.57.0: `lib/workers/repository/error.ts` logs the abort at warning level, and `lib/workers/global/index.ts` returns a non-zero code only for messages at error level or when `exitCodeForErrors` is set, whose default is `false`. No real Renovate run was made.

**Reproduction:**

From a checkout of the tag:

```bash
dir=$(mktemp -d)
cat > "$dir/docker" <<'EOF'
#!/bin/sh
echo '{"level":40,"msg":"Host error"}'
echo '{"level":30,"msg":"External host error causing abort - skipping"}'
EOF
printf '#!/bin/sh\nexit 1\n' > "$dir/gh"
chmod +x "$dir/docker" "$dir/gh"
PATH="$dir:$PATH" task --silent renovate:plan; echo "renovate:plan exit=$?"
PATH="$dir:$PATH" task --silent renovate:patch; echo "renovate:patch exit=$?"
```

The first task prints nothing and exits 0. The second one fails.

**Fix:** Set `RENOVATE_EXIT_CODE_FOR_ERRORS=true` in both tasks and in the workflow. The option is marked experimental, so also make the plan itself strict: collect the matching events with `jq -n` and `inputs`, and call `error("Renovate logged no plan")` when there are none. In `renovate:patch`, print the warnings and errors of the log before deleting it.

**Regression test:** Extend `scripts/tests/test_renovate_task.py`: with a log that has no plan event and an exit status of 0, `renovate:plan` must fail; with an empty plan event it must succeed.

### CI-19: The dev loop does not redeploy after a change to the chart or to the dev values

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `Tiltfile:173` (no `deps` argument)
- `Tiltfile:178`
- `CONTRIBUTING.md:130` (the list of watched files has no chart file and does not mention the limitation)

**Trigger:** A contributor edits a template, `chart/values.yaml` or `dev/values.yaml` while `task dev:up` runs.

**Expected:** Tilt redeploys the release, as it does for a change to the Go code. The chart is the second thing that this environment exists to test.

**Observed:** Nothing happens. `helm_resource` watches only the files listed in `deps`, which is empty here, so the change is deployed only at the next image build or manual trigger.

**Impact:** The contributor looks at the previous manifests and can conclude that a chart change works, or does not work, on the basis of a release that does not contain it.

**Evidence:** A private Tilt 0.37.7 instance loaded two `helm_resource` definitions, one written as in this Tiltfile and one with `deps=["./chart", "./dev/values.yaml"]`. `tilt get filewatches` lists a watch with both paths for the second one and none for the first one. The extension passes `deps` through unchanged, with an empty list as the default.

**Fix:** Add `deps=["./chart", "./dev/values.yaml"]` to the `helm_resource` of the exporter.

**Regression test:** None is necessary. A test could load the Tiltfile and require a file watch on `chart/` for the exporter resource.

### CI-20: The documented Renovate App permissions do not allow it to read the vulnerability alerts it relies on

**P3** · Risk to confirm · Already in v4.2.7 · Fix: local change

**References:**

- `.github/workflows/renovate.yaml:18` (The list below has no entry for Dependabot alerts)
- `renovate.json5:34`
- `renovate.json5:45` (No second source of advisories)

**Trigger:** The Renovate App is created with exactly the permissions in the setup notes of `renovate.yaml`.

**Expected:** Renovate reads the GitHub alerts and opens `security:` pull requests at any time, as `renovate.json5` intends.

**Observed:** The notes list contents, pull requests, issues, workflows and metadata. Reading alerts needs the permission `Dependabot alerts: Read`. Without it, Renovate logs a warning, continues with an empty list and the job stays green.

**Impact:** Security updates would then wait for the normal weekly schedule, and `SECURITY.md` would promise more than the setup delivers. The open question is whether the installed App has the permission. A line `Cannot access vulnerability alerts` in a Renovate job log answers it.

**Evidence:** Renovate 45.57.0, `lib/modules/platform/github/index.ts`, lines 2567 to 2575: the error is caught, the warning "Cannot access vulnerability alerts. Please ensure permissions have been granted." is logged and an empty list is returned. The Renovate documentation for GitHub Apps lists `Dependabot alerts: read`.

**Fix:** Add `Dependabot alerts: Read` to the setup notes and to the installed App, and confirm that alerts are enabled in the repository settings.

**Regression test:** Let the Renovate job fail, or write an annotation, when its log contains `Cannot access vulnerability alerts`.

**Related:** [CI-07](#ci-07-vulnerability-scans-run-only-on-pull-requests-and-releases-and-no-job-scans-the-published-images), [CI-11](#ci-11-the-private-key-of-the-renovate-app-is-available-to-workflows-on-every-branch-of-the-repository).

### CI-21: The Go linter does not analyze the end-to-end tests and the Dagger module

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `dagger/lint.go:25` (No build tag)
- `test/e2e/e2e_test.go:1`
- `dagger/main.go:22`

**Trigger:** A change to `test/e2e/*.go` or to the Go files in `dagger/` contains a problem that `golangci-lint` reports.

**Expected:** `task lint:go` reports it, because `CONTRIBUTING.md` presents it as the Go check of the repository.

**Observed:** The E2E files have the build tag `e2e`, which the linter call and `.golangci.yml` do not set, and the default source excludes `dagger/`. The task reports `0 issues`.

**Impact:** Problems in the code that decides whether a release is good are found only in review. Today these are four messages in the E2E tests and one in the Dagger module, none of which changes a result.

**Evidence:** `golangci-lint run --build-tags e2e ./...` in the same container reports three unchecked `resp.Body.Close` calls and one simplification in `test/e2e/`. A run in the Dagger module reports one message on `rendercheck/config.go`.

**Fix:** Add `--build-tags e2e` to the linter call, run it a second time in the Dagger module with a source that contains it, and correct the five messages.

**Regression test:** Add an unused function to `test/e2e/e2e_test.go` on a temporary branch and check that `task lint:go` fails.

**Related:** [CI-04](#ci-04-the-vulnerability-scans-never-look-at-the-go-module-of-the-dagger-pipeline).
