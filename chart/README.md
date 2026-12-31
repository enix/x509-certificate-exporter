<!-- markdownlint-disable-next-line MD041 -->
<p align="center">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://github.com/enix/x509-certificate-exporter/raw/main/docs/assets/logo2-dark.webp">
      <source media="(prefers-color-scheme: light)" srcset="https://github.com/enix/x509-certificate-exporter/raw/main/docs/assets/logo2.webp">
      <img alt="X.509 Certificate Exporter" title="X.509 Certificate Exporter" src="https://github.com/enix/x509-certificate-exporter/raw/main/docs/assets/logo2.webp">
    </picture>
</p>

<div align="center">

[![GitHub Release][release-img]][release] [![Cosign signed][cosign-img]][cosign] [![SLSA Level 3][slsa-img]][slsa] [![OpenSSF Scorecard][ossf-img]][ossf] [![Made at ENIX][enix-img]][enix]

[release]: https://github.com/enix/x509-certificate-exporter/releases/latest
[release-img]: https://img.shields.io/github/v/release/enix/x509-certificate-exporter?sort=semver&display_name=tag&style=flat&logo=github&label=Release&color=3a6ed7
[cosign]: https://docs.sigstore.dev
[cosign-img]: https://img.shields.io/badge/Sigstore-cosign_signed-chartreuse
[slsa]: https://slsa.dev/spec/v1.0/levels
[slsa-img]: https://img.shields.io/badge/SLSA-level%203-chartreuse
[ossf]: https://securityscorecards.dev/viewer/?uri=github.com/enix/x509-certificate-exporter
[ossf-img]: https://img.shields.io/ossf-scorecard/github.com/enix/x509-certificate-exporter?style=flat&label=OSSF%20Scorecard
[enix]: https://enix.io
[enix-img]: https://img.shields.io/badge/Banana--grade-ENIX-3a6ed7?logo=gamebanana

</div>

A Prometheus exporter for X.509 certificates, built **for Kubernetes first**.
It watches your cluster's TLS material as native Kubernetes resources —
Secrets, ConfigMaps, kubeconfigs, on-disk PKI on the nodes — and turns
expirations into actionable Prometheus series. Designed to run inside the
cluster it observes, but equally happy as a standalone binary.

---

| [🚀 Quick install](#-quick-install) | [📚 Examples](#-examples--starting-points) | [🧩 Concepts](#-configuration-concepts) | [🛡️ Hardening](#%EF%B8%8F-supply-chain-verification) | [🎛️ Values](#%EF%B8%8F-values-reference) |
| --- | --- | --- | --- | --- |

> [!WARNING]
> **Upgrading from version 3?** Start with the [v3 → v4 migration guide][v3-v4]
> — chart distribution moved to OCI on `quay.io`, the Alpine image variant is
> retired, and a few values keys changed shape.

[v3-v4]: https://github.com/enix/x509-certificate-exporter/blob/main/docs/migration-v3-to-v4.md

---

## 🔍️ What it watches

- **TLS Secrets** of any type — `kubernetes.io/tls`, Opaque bundles,
  full chains — across all namespaces or a curated subset.
- **ConfigMaps** holding cert or CRL data under any key you point at.
- **PKCS#12, JKS and JCEKS** keystores and truststores. The exporter
  detects JKS and JCEKS automatically with `format: jks`. All three
  support the same [passphrase sources](#multiple-secret-types-pkcs12-and-jks).
- **Certificate Revocation Lists** — `X509 CRL` PEM blocks (intermixed
  freely with `CERTIFICATE` blocks) and raw DER `*.crl` files
  (`format: der`) are parsed into the dedicated `x509_crl_*` family so
  a stale CRL pages on-call before its consumers start rejecting the
  issuer's certs.
- **Admission and API-discovery caBundles** — inline `caBundle` PEM
  fields on cluster-scoped admission resources
  (`MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`),
  the API-aggregation layer (`APIService`), and CRDs with a
  conversion webhook (`CustomResourceDefinition`).
- **PEM chains** — every certificate in a multi-cert bundle becomes its own
  series, so intermediate CAs and trust roots appear alongside leaf certs
  with no extra configuration.
- **Raw DER** certificates as well as CRLs (`format: der`) — the binary
  blobs some PKI tooling writes and HTTP CRL Distribution Points serve.
- **Kubeconfigs** with embedded base64 certificates or PEM file references —
  every `cluster` and `user` block exposed as its own series.
- **Any number of clusters from a single instance** — each Kubernetes
  source can point at its own kubeconfig, so one exporter fans in the
  certificates of several clusters.
- **Files on disk** — glob patterns (`*`, `**`, `?`), atomic symlink swaps
  detected on the next poll (certbot renewals, kubelet projected `..data/`
  mounts), and dual deployment: inside the exporter pod **or** as a
  node-local DaemonSet for cluster PKI (kubelet, etcd, kube-apiserver).
- **Your workload metadata** — chosen labels of the watched Secrets,
  ConfigMaps and caBundle resources are lifted onto the certificate
  series, so alerts can route to the team that owns them.

## 🚀 Quick install

The chart ships as an OCI artifact on `quay.io` — no `helm repo add`,
Helm 3.8+ pulls OCI refs directly. One command:

```sh
helm -n monitoring install x509-certificate-exporter \
  oci://quay.io/enix/charts/x509-certificate-exporter
```

That's the whole install. The exporter starts watching every
`kubernetes.io/tls` Secret in the cluster and serves metrics on `/metrics`.

The chart also drops a `ServiceMonitor` and a `PrometheusRule` so a
[prometheus-operator][po]-managed Prometheus picks the exporter up and
ships with ready-to-use alerts — no extra wiring.

[po]: https://github.com/prometheus-operator/prometheus-operator

No prometheus-operator in the cluster? Skip the CRDs and let Prometheus
discover the Pod via annotations instead. Save the snippet below as
`values.yaml` and pass it to Helm with `--values values.yaml`:

```yaml
# values.yaml
prometheusServiceMonitor:
  create: false
prometheusRules:
  create: false
secretsExporter:
  podAnnotations:
    prometheus.io/port: "9793"
    prometheus.io/scrape: "true"
```

## 📚 Examples & starting points

[Choose a values file][examples] for kubeadm, VKS (TKGS), K3s, RKE2,
k0s, Talos or OpenShift. The guide covers node permissions and how to
verify the certificates collected on each node. It also includes examples
for Secrets, ConfigMaps and custom node pools.

[examples]: https://github.com/enix/x509-certificate-exporter/blob/main/docs/examples/README.md

> [!TIP]
> The [project FAQ][faq] answers common questions, both Kubernetes-specific
> and about the exporter in general.

[faq]: https://github.com/enix/x509-certificate-exporter/blob/main/docs/faq.md

## 🛡️ Supply-chain verification

Curious how the chart and images are signed, or want to enforce that only
verified releases run in your cluster? The [hardening guide][hardening]
covers the territory:

- Immutable image-digest pinning via the chart's `image.digest` value
- cosign keyless signature verification (sigstore, Fulcio, Rekor)
- CycloneDX SBOM attestations on container images
- Strict certificate-identity pinning to the release workflow at a
  given tag
- Wiring cosign verification into CI pipelines and cluster admission
  (sigstore/policy-controller, Kyverno)

[hardening]: https://github.com/enix/x509-certificate-exporter/blob/main/docs/hardening.md

## 🧩 Configuration concepts

### Labels and annotations

The chart writes each key once. Resource-specific `extraLabels` override
global `extraLabels`. Exporter Pods start with `extraLabels`, then apply
global `podExtraLabels`, then the exporter's `podExtraLabels`. Exporter
`podAnnotations` override global `podAnnotations`. An explicitly empty
string also takes precedence.

For each DaemonSet, setting `podExtraLabels` or `podAnnotations` replaces
the corresponding `hostPathsExporter` defaults as a whole. Use `{}` to
keep only the global settings for that map.

The chart keeps its identity labels (`helm.sh/chart` and the
`app.kubernetes.io/` keys `name`, `instance`, `version` and `managed-by`).
It also sets `app.kubernetes.io/component` on exporter workloads and
Pods, the configured sidecar label on the Grafana dashboard, and
`checksum/config` and `checksum/webconfig` wherever it generates those
annotations. If `grafana.sidecarLabel` explicitly names an identity
label, the dashboard ConfigMap uses `grafana.sidecarLabelValue` for it.
Custom extras cannot change selectors or suppress a configuration rollout.

### Pod probes

The exporter uses HTTP `/healthz` for liveness and readiness by default.
This keeps a slow initial collection visible to Prometheus. To wait for
the first sync before marking a Pod ready, set `readinessProbe.httpGet.path`
to `/readyz`. Later source failures are reported by `x509_source_up`.

Without the RBAC proxy, set `httpGet` fields under `secretsExporter`
or `hostPathsExporter` probes. Each DaemonSet inherits the hostPath
settings and can override individual fields. For example, to change
readiness for one DaemonSet while keeping the default probe port, use

```yaml
hostPathsExporter:
  daemonSets:
    nodes:
      watchFiles: [/etc/kubernetes/pki/ca.crt]
      readinessProbe:
        httpGet:
          path: /readyz
```

The default port is `metrics` unless a separate `probe` listener is
enabled. That listener always uses plain HTTP, including when
`webConfiguration` enables HTTPS on `metrics`. To switch a DaemonSet
from an inherited HTTPS target back to the default HTTP listener,
reset both `httpGet.port` and `httpGet.scheme` to `null`.

With `rbacProxy.enabled=true`, the exporter always checks HTTP
`/healthz` on `probe` and the proxy checks TCP on `metrics`. Both
use the configured timings and ignore custom `httpGet` fields.
The chart rejects `exec`, `grpc` and `tcpSocket` in exporter probes
because Kubernetes accepts only one handler per probe.

### Watching Secrets

The default install runs a single Deployment watching
`kubernetes.io/tls` Secrets across all namespaces — disable with
`secretsExporter.enabled: false`.

The exporter lists Secrets and any configured ConfigMaps at startup,
then watches each resource for changes. Scrapes read the latest metrics
without listing objects.

By default, the exporter repeats the full LIST after each hour of
uninterrupted watching. Set `secretsExporter.refreshInterval` to a
positive duration in whole hours, minutes or seconds, such as `1h30m`
or `45s`. Shorter intervals increase API traffic. In the exporter's
Kubernetes source configuration, a missing or null `refreshInterval`
uses the same `1h` default.

Use exactly `0s` to disable periodic re-lists. The exporter still
processes WATCH events and runs a full LIST at startup, on reconnect
and when namespace label changes bring a new namespace into scope.

**Upgrading from v3 or an earlier v4 build?** Remove the entire
`secretsExporter.cache` block from your values before upgrading.
The schema rejects it. If stored values contain this block, supply
your cleaned overrides with `--reset-values -f values.yaml` and avoid
`--reuse-values`. The old scrape cache duration has no direct equivalent.

### Multiple Secret types, PKCS#12 and JKS

`secretsExporter.secretTypes` accepts any mix of types and keys: a
literal `key` (regex `^<key>$` is built for you) or a `keyPatterns`
list for full regex control, with optional `format: pkcs12` or
`format: jks` plus a matching `pkcs12:` / `jks:` block.

Within one rule, matching several patterns parses the data key once.
When several rules match the same key, the exporter tries them in order
until one returns a certificate or CRL. It keeps any item errors in that
result. If several matching rules fail, the exporter reports one error
for the key. It prioritizes recognized malformed blocks and decoded
empty keystores, followed by passphrase errors, format-specific errors
and finally generic misses. Ties follow rule order.

Prefer a sibling key in the same Secret (`passphraseKey`) or a key in
another Secret (`passphraseSecretRef`). Configuring either reference
disables both static options for that rule, even if lookup fails.
With no reference, `passphraseFile` takes precedence over `passphrase`.
Mount the file in the exporter container. The exporter reads it once
at startup and fails to start if it cannot read it. Restart the pods
after rotating the file. Set `tryEmptyPassphrase: false` to disable the
empty passphrase retry.

Rotating a Secret used by `passphraseSecretRef` refreshes its dependent
keystores through the existing WATCH. If the namespace, type or labels
put the reference outside that WATCH, a rotation can go unnoticed until
the next keystore update or full LIST. With `refreshInterval: 0s`, there
is no scheduled LIST to catch it. A rotation observed through the WATCH
triggers one GET of the reference and a name-scoped LIST per affected
keystore Secret. See the
[rotation FAQ](https://github.com/enix/x509-certificate-exporter/blob/main/docs/faq.md#how-do-kubernetes-passphrase-rotations-work).

When any enabled rule contains a non-empty literal `passphrase`, the
chart mounts the Deployment configuration from a Kubernetes Secret.
Otherwise it keeps the ConfigMap. The name and mount path stay the same.
**Helm still stores literal values in its release history.** Switching to
a reference does not remove literals from earlier revisions.

### Kubernetes API permissions

With `rbac.create: true`, the Deployment's ClusterRole grants `list`
and `watch` on the resources selected for collection. A ConfigMap-only
source needs no Secret access. An active Secret rule or an explicit
`--watch-kube-secrets` flag in `secretsExporter.extraArgs` enables
Secret collection. Namespace access is required only for namespace
label filters. Each enabled caBundle kind adds its own rule.

Only active PKCS#12 and JKS rules with a named `passphraseSecretRef`
add `get` on Secrets. The rule uses `resourceNames` and applies to
those names across namespaces. The exporter reads each reference in
its configured namespace or the namespace of the keystore Secret.
Name and label filters control collection within the permissions
granted by the ClusterRole.

### Watching ConfigMaps

Set `secretsExporter.configMapKeys` to a list of data keys and
ConfigMaps are watched alongside Secrets. Series come out under
`configmap_namespace` / `configmap_name` / `configmap_key` instead of
the `secret_*` set — same `subject_CN`, `not_after`, alerts.

### Filtering by namespace and label

The API server filters Secrets by label and, when all rules share a
single type, by type. The exporter checks Secret and ConfigMap name
patterns locally. Exclusions take precedence over inclusions.

A single literal `secretsExporter.includeNamespaces` entry with no
namespace exclusions or namespace label filters scopes LIST and WATCH
to that namespace. Otherwise the exporter watches cluster-wide and
filters namespaces locally. Namespace label filters also enable a
Namespace watch to track changes in membership.

Use `key` or `key=value` for namespace label filters and exclusions.
`key=` matches a present label with an empty value. For Secrets and
caBundles, `includeLabels` can also contain Kubernetes selectors such
as `"env in (prod,qa)"`. Helm rejects blank entries in active label
filters. The exporter checks the selector syntax at startup and exits
if any active filter is invalid. Use `[]` to leave labels unrestricted.

When upgrading, remove empty or whitespace-only entries from active
namespace, Secret, ConfigMap and caBundle name filters and data key
lists. Both Helm and the exporter reject these entries. Empty lists
(`[]`) keep their existing meaning. To match all names explicitly, use
`"*"`. To match all Secret keys, set `secretTypes[].keyPatterns` to
`[".*"]`. The chart treats `secretTypes[].key` and `configMapKeys`
as literal keys and escapes all regular expression metacharacters.

### Surfacing Secret labels as Prometheus labels

`secretsExporter.exposeSecretLabels` lifts selected Secret labels onto
every cert metric, prefixed with `secret_label_` —
e.g. `x509_cert_not_after{..., secret_label_environment="prod"}`.

### Metrics for node certificates (hostPath)

Each `hostPathsExporter.daemonSets` entry runs an exporter on the
selected nodes. Use `hostPathsExporter` for shared defaults and set
`nodeSelector`, `tolerations` and watch lists per DaemonSet.
The Pods run as UID 0 and use read-only host directories. Check the
[node access requirements][examples] before deploying.

**Upgrading DaemonSet overrides.** Use YAML booleans for `skipSymlinks`
and `debugMode` and an unquoted integer from 0 to 2147483647 for
`revisionHistoryLimit`. A null limit inherits the shared setting.
`restartPolicy` must be `Always`. For `hostPathVolumeType`, use
`Directory`, `DirectoryOrCreate`, `""` or `null`. The chart checks these
five fields against the same schema as the shared values.

* `watchDirectories` — a literal directory for one level or a pattern
  such as `/etc/kubernetes/**/*.crt` for recursive discovery
* `watchSpecificExtensionDirectories` — one level filtered by extension
* `watchFiles` — file paths with optional glob patterns in the filename
* `watchKubeconfFiles` — kubeconfigs with embedded or referenced PEMs

Use absolute host paths. Each DaemonSet must have at least one path
after applying overrides. An empty list clears the corresponding
inherited list. Within `watchFiles` or `watchKubeconfFiles`, paths
such as `/etc/pki/ca.pem` and `/etc/pki/./ca.pem` produce a single
mount and scan. Quote paths containing YAML punctuation in your values
file, for example `"/etc/site: west/client #2.conf"`.

Each DaemonSet mounts a given host directory once, read-only. For example,
`/etc/kubernetes/admin.conf` and `/etc/kubernetes/scheduler.conf` share
one mount. A watch on `/etc/kubernetes/pki` keeps a separate mount.
Files and kubeconfigs can share the same directory while retaining
their own scan paths and path mappings.

For file watches, the exporter resolves relative symlinks from the
link's host directory. For example, `/pki/live/site/fullchain.pem` can
point to `../../archive/site/fullchain1.pem` when both `/pki/live` and
`/pki/archive` are mounted by file watches in the same DaemonSet. The
`filepath` label still identifies `/pki/live/site/fullchain.pem`. A target
outside the file source's mounts reports `out_of_scope_symlink`.

**Upgrade note.** The internal paths `/mnt/watch/file-…` and
`/mnt/watch/kube-…` now use `/mnt/watch/dir-…` with a hash of the
directory. Update any custom references to the old volume names or
mount paths. The `filepath` label still shows the host path. A series
with a `discriminator` can get a new value at rollout because its hash
includes the full internal path.

Overlapping file rules in the same DaemonSet collect each host path once
per scan. Two different filenames containing the same certificate still
produce separate observations. In patterns, `?` and character classes each
match one Unicode code point, so `?.pem` matches `é.pem`.

In `watchFiles`, write the parent directory literally. For example,
`/etc/pki[1]/*.crt` selects all CRT files in the directory named
`pki[1]`. In the **filename**, use `[[]` for `[`, `[?]` for `?`, and
`[*]` for `*`. Use `/etc/pki[1]/ca[[]1].pem` to select `ca[1].pem`.
The pattern `ca[1].pem` matches `ca1.pem`. YAML quotes alone do not
escape glob characters. Kubeconfig paths are literal throughout.

Use `watchDirectories` for wildcards in directory components. The chart
rejects `..` after a wildcard because normalizing such a path can remove
part of the pattern. An extension must stay within one filename, and
`/` cannot serve as a file or kubeconfig.

For each entry in `watchKubeconfFiles`, the chart mounts the file's parent
directory. A kubeconfig at `/etc/kubernetes/admin.conf` can reference the
same CA as `pki/ca.crt` or `/etc/kubernetes/pki/ca.crt`. The exporter
resolves relative paths from the kubeconfig's host directory and uses
the most specific matching mount for both forms. For example, a file in
`/etc/kubernetes/clients` can reference `../pki/ca.crt` when another
watched kubeconfig mounts `/etc/kubernetes/pki` in the same DaemonSet.
Embedded certificate data takes precedence over file references.

**Upgrading custom mounts.** The kubeconfig source only reads referenced
files within its own `watchKubeconfFiles` mounts. Separate `watchFiles`,
`watchDirectories` and `extraVolumeMounts` entries do not extend that scope.
If a reference points outside it, the exporter reports `read_failed` and
sets `x509_source_up` to 0 for that source. Embed the PEM in the kubeconfig
or place it under a mounted kubeconfig directory. For symlinks, use a
relative target that stays within the same mount.

### Extra volumes and mounts

The Deployment uses `secretsExporter.extraVolumes` and
`secretsExporter.extraVolumeMounts` even when only CA bundles are enabled.
Each DaemonSet inherits these two lists from `hostPathsExporter` and can
replace them independently. To remove an inherited volume and its mount,
set **both** lists to `[]`. The top-level lists are always appended.
Mounts apply to the exporter container. The RBAC proxy has its own mounts.

Helm evaluates the templates in the entries before checking them against
the generated volumes and mounts. Volume names must be unique per Pod.
Each container can mount one volume at multiple destinations. Paths
such as `/mnt` and `/mnt/` count as the same destination, while a nested
mount like `/mnt/tls` is allowed.

Helm allows a mount to reference a volume supplied later by a
post-renderer or an admission webhook on the workload. Check that the
volume exists in the final Deployment or DaemonSet before validation.

### DaemonSet environment variables

The chart reads `hostPathsExporter.env` first and then each DaemonSet's
`env`. The first occurrence of a name sets its position. The last
definition replaces the entire entry, so switching between `value` and
`valueFrom` leaves only the requested field. An empty local list keeps
all inherited variables.

Kubernetes expands `$(VAR)` references in order. Declare dependencies
before the first occurrence of the variable that uses them. In this
example, `PATH_HINT` expands to `west/cert` on the `workers` DaemonSet.

```yaml
hostPathsExporter:
  env:
    - name: SITE
      value: default
    - name: PATH_HINT
      value: "$(SITE)/cert"
  daemonSets:
    workers:
      watchFiles: [/etc/kubernetes/pki/ca.crt]
      env:
        - name: SITE
          value: west
```

### Custom Resources for the Prometheus Operator

With [prometheus-operator][po], the chart creates a `ServiceMonitor`
and a `PrometheusRule` by default. To use a `PodMonitor`, set
`prometheusPodMonitor.create=true` and disable the ServiceMonitor to
avoid duplicate scrapes. Without the operator's CRDs, disable both
monitors and set `prometheusRules.create=false`.

The shipped alerts:

| Alert | Trigger | Default severity |
|---|---|---|
| `SourceErrors` | `sum without (reason) (increase(x509_source_errors_total[15m])) > 5` for 5m | warning |
| `SourceErrorsSustained` | Same expression, sustained 30m | critical |
| `SourceDown` | `x509_source_up == 0` for 5m | critical |
| `KubeTransportErrors` | `sum without (resource, reason) (increase(x509_kube_transport_errors_total[15m])) > 5` for 5m | warning |
| `KubeTransportErrorsSustained` | Same expression, sustained 30m | critical |
| `KeystorePassphraseFailures` | First observed increase in either keystore passphrase failure counter over 15m, with no hold time | warning |
| `CertificateError` | A certificate or CRL block fails to decode, `x509_cert_error > 0` for 15m (requires `exposePerCertificateErrorMetrics`) | warning |
| `CertificateRenewal` | `(x509_cert_not_after - time())` below `warningDaysLeft` (28 by default) | warning |
| `CertificateExpiration` | `(x509_cert_not_after - time())` below `criticalDaysLeft` (14 by default); also fires once past NotAfter | critical |
| `CertificateNotYetValid` | `(x509_cert_not_before - time()) > 0` (requires `exposeNotBeforeMetric`) | warning |
| `CertificateCollision` | `increase(x509_cert_collision_dropped_total[1h]) > 0` (only fires under `Collision=Never`) | warning |
| `CRLNeedsRefresh` | nextUpdate within `crlWarningDaysLeft` and not yet stale | warning |
| `CRLStale` | `x509_crl_next_update < time()` | critical |
| `CRLMissingNextUpdate` | `x509_crl_this_update unless x509_crl_next_update` for 15m | warning |

All three CRL alerts work with `exposeExpiredMetric=false`. When a CRL
omits `nextUpdate`, the exporter keeps it in the inventory and omits the
deadline and both staleness gauges. Only `CRLMissingNextUpdate` applies
to that CRL. Upgrade the exporter alongside the rules so an absent date
no longer appears as an overdue timestamp.

The built-in group always includes `CertificateRenewal`,
`CertificateExpiration` and the three CRL alerts.
The other nine each carry a `prometheusRules.alertOn<Name>` toggle
(default `true`). Per-alert tuning beyond thresholds and severities
goes through `alertExprOverrides` and `alertForOverrides` —
documented inline in `values.yaml`.

> ⚠️ `SourceErrors` and `SourceDown` are the early-warning canaries
> for misconfigurations (RBAC, missing files, malformed Secrets,
> apiserver unreachable). Keep them on, and split your
> `hostPathsExporter` DaemonSets along role boundaries rather than
> disabling them.

### Grafana source health

**Sources down** counts sources reporting `x509_source_up == 0` on the
selected targets, including startup and reconnects. **Source health**
lists up to 100 sources, with unavailable sources first. Narrow the
target filters to inspect more sources.

**Exporters with errors** counts each target once if it has reported a
source error or a Kubernetes transport failure since startup. The
dashboard shows these counters separately because a failed Kubernetes
request can increment both.

### Securing the `/metrics` endpoint

For TLS, mTLS or Basic authentication directly on the exporter, leave
`rbacProxy.enabled` off and supply an [exporter-toolkit web configuration][web-config]
in `webConfiguration`. The chart mounts it from a Secret and sets
`server.webConfigFile`. An existing Secret named by
`webConfigurationExistingSecret` takes precedence.

When `webConfiguration` enables TLS, both the ServiceMonitor and the
PodMonitor use HTTPS automatically. With `webConfigurationExistingSecret`,
set `scheme: https` on each enabled monitor if the external file enables
TLS. The same applies when `secretsExporter.extraArgs` selects another
file with `--web.config.file` or `--config`. Each monitor uses one scheme
for all its targets, so keep the Deployment and DaemonSets on the same
protocol. For a private CA or a certificate issued
to a DNS name, set `tlsConfig.ca` or `tlsConfig.serverName` as needed.
The [mTLS example][mtls-example] also supplies a client certificate and key.

For Kubernetes TokenReview, set `rbacProxy.enabled=true`. The proxy
terminates TLS and forwards plain HTTP to the exporter on loopback.
Helm rejects inline settings that enable TLS or require Basic
authentication on this upstream. HTTP headers and rate limits still work.
Helm cannot check an external Secret's `webconfig.yaml`. Keep that file
HTTP-only and free of Basic authentication, even if the probes are green.

With `rbacProxy.enabled=true`, both monitors use HTTPS. The chart sets
`tlsConfig.serverName` to the Service DNS name and uses the generated
Secret's `tls.crt` as the trust anchor. For a certificate supplied via
`rbacProxy.tls.existingSecretName`, the scraper uses its system roots by
default. Set the monitor's `tlsConfig.ca` for a private CA or override
`tlsConfig.serverName` if the certificate uses a different DNS name.

The ServiceMonitor uses the Prometheus service account's mounted token.
For a PodMonitor behind the proxy, provide a Secret reference in the
PodMonitor namespace. The token must grant access to `GET /metrics`.

```yaml
rbacProxy:
  enabled: true
prometheusServiceMonitor:
  create: false
prometheusPodMonitor:
  create: true
  authorization:
    credentials:
      name: metrics-reader
      key: token
```

Without these options, any Pod that can reach the port can read the
metrics. To save memory, the exporter collects for one `/metrics` request at
a time and serves at most five. Others wait for up to 20 seconds and then
receive `503`. No place is reserved for Prometheus, so a client that keeps
many requests open can still make its scrapes fail, and several thousand open
connections can still exhaust the default memory limit. On shared clusters,
admit only your monitoring namespace, as in the
[NetworkPolicy example][network-policy-example].

[web-config]: https://prometheus.io/docs/prometheus/latest/configuration/https/
[mtls-example]: https://github.com/enix/x509-certificate-exporter/blob/main/docs/examples/secrets-tuned.values.yaml
[network-policy-example]: https://github.com/enix/x509-certificate-exporter/blob/main/docs/examples/network-policy.values.yaml

#### Renewing the RBAC proxy certificate

The chart's self-signed certificate lasts 365 days. By default Helm
reuses the existing pair on upgrade, even after expiry.

To renew it, add `--set-string rbacProxy.tls.rotationId=renew-1` to
your usual `helm upgrade` before expiry. Helm records the ID on the
Secret. Repeating or clearing it keeps the same pair. Choose a different
ID for the next renewal. This requires a connected upgrade. Offline
renders such as `helm template` generate a new pair every time.
A rollback can restore an expired pair from an older revision.

The proxy and Prometheus load the new certificate independently, so
scrapes may fail briefly. Update any clients that pin the old certificate.
With `existingSecretName`, Helm ignores `rotationId` and leaves renewal
to the Secret owner.

##### Automatic renewal with cert-manager

For automatic renewal, use a separate serving Secret signed by a stable
CA. The [cert-manager example][proxy-example] requests the Service DNS
name, mounts the resulting Secret and configures the ServiceMonitor to
trust the CA. It requires a `ClusterIssuer` and a CA bundle in a ConfigMap
in the monitor namespace. Give the Prometheus service account permission
to `GET /metrics`.

To migrate an existing installation before expiry, stage the changes in
separate upgrades. Preserve the release's other values, including any
existing `extraDeploy` entries.

1. Add the example's `Certificate` under `extraDeploy` with a **new**
   Secret name. Keep the current proxy settings. Wait for the Certificate
   to become Ready and check that its SAN covers `<service>.<namespace>.svc`.
2. Put the current self-signed `tls.crt` and the new CA in one PEM bundle
   in the ConfigMap. Set `tlsConfig.ca.configMap` on each enabled monitor.
   Wait for Prometheus to load the bundle and check that scrapes succeed.
3. Set `rbacProxy.tls.existingSecretName` to the new Secret. Helm removes
   its generated Secret. Check every target after the rollout, then
   remove the old certificate from the trust bundle.

[cert-manager renews the certificate][proxy-renewal] independently of
Helm. Allow time for [Secret volume updates][proxy-volumes] and the proxy
to reload the pair. Keep the CA bundle separate from the serving key.

[proxy-example]: https://github.com/enix/x509-certificate-exporter/blob/main/docs/examples/rbac-proxy-cert-manager.values.yaml
[proxy-renewal]: https://cert-manager.io/docs/usage/certificate/#reissuance-triggered-by-expiry-renewal
[proxy-volumes]: https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets-as-files-from-a-pod

# 🎛️ Values reference

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| nameOverride | string | `""` | Partially override x509-certificate-exporter.fullname template (will prepend the release name) |
| fullnameOverride | string | `""` | Fully override x509-certificate-exporter.fullname template |
| namespaceOverride | string | `""` | Override the deployment namespace |
| extraDeploy | list | `[]` | Additional objects to deploy with the release |
| extraDeployVerbatim | list | `[]` | Same as `extraDeploy` but objects won't go through the templating engine |
| imagePullSecrets | list | `[]` | Image pull secrets for exporter Pods and the pre-upgrade migration Job, for example `[{name: private-mirror}]`. |
| image.registry | string | `"quay.io"` | Exporter image registry. Empty string opts out of the registry prefix and lets the CRI fall back to its configured default (typically docker.io). |
| image.repository | string | `"enix/x509-certificate-exporter"` | Exporter image repository |
| image.tag | string | `""` | Exporter image tag (defaults to Chart appVersion) |
| image.tagSuffix | string | `""` | Appended to the image tag to select a container flavor. Use `-busybox` for a shell-enabled image |
| image.digest | string | `""` | Exporter image digest. When set, takes precedence over `tag` (immutable reference) |
| image.pullPolicy | string | `"IfNotPresent"` | Exporter image pull policy |
| migration.image.registry | string | `"registry.k8s.io"` | kubectl image registry. Set to `""` to use the repository without a registry prefix. |
| migration.image.repository | string | `"kubectl"` | kubectl image repository |
| migration.image.tag | string | `""` | kubectl image tag. When set, takes precedence over the auto-detected cluster version. |
| migration.image.digest | string | `""` | kubectl image digest. When set, takes precedence over `tag` (immutable reference) |
| migration.image.pullPolicy | string | `"IfNotPresent"` | kubectl image pull policy |
| migration.annotations | object | `{}` | Annotations added to Helm hook Pods |
| migration.extraLabels | object | `{}` | Additional labels added to Helm hook Pods |
| migration.resources | object | see `values.yaml` | ResourceRequirements for containers of Helm hooks |
| migration.podSecurityContext | object | see `values.yaml` | PodSecurityContext for Pods of Helm hooks |
| migration.securityContext | object | see `values.yaml` | SecurityContext for containers of Helm hooks |
| exposePerCertificateErrorMetrics | bool | `false` | Emit `x509_cert_error` for parsed certificates and individual certificate or CRL decoding failures. Use `x509_source_errors_total` for whole-input failures such as unreadable files. |
| exposeRelativeMetrics | bool | `false` | Enable additional metrics with relative durations instead of absolute timestamps ; not recommended with Prometheus |
| exposeNotBeforeMetric | bool | `false` | Expose `x509_cert_not_before` (Unix timestamp of the certificate's NotBefore). Off by default — most users only alert on expiry; enable if you specifically need to detect "issued in the future" misconfigurations or clock skew. |
| exposeExpiredMetric | bool | `true` | Expose the `x509_cert_expired` and `x509_crl_stale` gauges. The built-in expiry and CRL alerts use timestamps and still work with these gauges disabled. |
| exposeDiagnosticMetrics | bool | `false` | Expose self-introspection metrics for debugging the exporter itself (`x509_parse_duration_seconds`, `x509_kube_request_duration_seconds`, `x509_kube_informer_scope`, `x509_informer_queue_depth`). Off by default ; enable when you actually need to look inside. |
| metricLabelsFilterList | list | `nil` | Select subject and issuer fields on certificate and CRL metrics. Use full labels such as `subject_CN` and `issuer_O`, or a bare field such as `CN` to select it for both. Null or an empty list keeps all fields. A list containing only location labels omits all subject and issuer fields. Identity and location labels remain available. Filtering can affect collision handling and the issuer panels in Grafana. |
| grafana.createDashboard | bool | `false` | Should the Grafana dashboard be deployed as a ConfigMap (requires Grafana sidecar) |
| grafana.sidecarLabel | string | `"grafana_dashboard"` | ConfigMap label name the Grafana sidecar is looking for |
| grafana.sidecarLabelValue | string | `"1"` | ConfigMap label value the Grafana sidecar is looking for |
| grafana.annotations | object | `{}` | Annotations added to the Grafana dashboard ConfigMap (example in `values.yaml`) |
| grafana.extraLabels | object | `{}` | Additional labels added to the Grafana dashboard ConfigMap |
| secretsExporter.enabled | bool | `true` | Should the TLS Secrets exporter be running |
| secretsExporter.annotations | object | `{}` | Additional Deployment annotations |
| secretsExporter.debugMode | bool | `false` | Should debug messages be produced by the TLS Secrets exporter |
| secretsExporter.replicas | int | `1` | Desired number of TLS Secrets exporter Pods |
| secretsExporter.restartPolicy | string | `"Always"` | restartPolicy for Pods of the TLS Secrets exporter |
| secretsExporter.strategy | object | `{}` | DeploymentStrategy for the TLS Secrets exporter |
| secretsExporter.revisionHistoryLimit | int | `nil` | Number of old ReplicaSets to retain for rollback |
| secretsExporter.resources | object | see `values.yaml` | ResourceRequirements for containers of the TLS Secrets exporter |
| secretsExporter.readinessProbe | object | see `values.yaml` | Readiness probe for the Secrets and caBundle Deployment. Customize `httpGet` when the RBAC proxy is disabled. |
| secretsExporter.livenessProbe | object | see `values.yaml` | Liveness probe for the Secrets and caBundle Deployment. Customize `httpGet` when the RBAC proxy is disabled. |
| secretsExporter.nodeSelector | object | `{}` | Node selector for Pods of the TLS Secrets exporter |
| secretsExporter.tolerations | list | `[]` | Tolerations for Pods of the TLS Secrets exporter |
| secretsExporter.affinity | object | `{}` | Affinity for Pods of the TLS Secrets exporter |
| secretsExporter.priorityClassName | string | `""` | PriorityClassName for Pods of the TLS Secrets exporter |
| secretsExporter.podExtraLabels | object | `{}` | Additional labels added to Pods of the TLS Secrets exporter |
| secretsExporter.podAnnotations | object | `{}` | Annotations added to Pods of the TLS Secrets exporter |
| secretsExporter.podSecurityContext | object | see `values.yaml` | PodSecurityContext for Pods of the TLS Secrets exporter |
| secretsExporter.securityContext | object | see `values.yaml` | SecurityContext for containers of the TLS Secrets exporter |
| secretsExporter.extraVolumes | list | `[]` | Deployment volumes, followed by global `extraVolumes`. Applies to the shared Secrets and CA bundles Deployment. |
| secretsExporter.extraVolumeMounts | list | `[]` | Mounts for the Deployment's exporter container, followed by global `extraVolumeMounts`. |
| secretsExporter.secretTypes | list | see `values.yaml` | Which type of Secrets should be watched. Each entry takes either `key` (a single Secret data key — the matching regex `^<key>$` is built for you) or `keyPatterns` (a list of regexes, full control). Optional `format` is `pem` (default), `pkcs12`, `der`, or `jks` (Java KeyStore); `pkcs12` and `jks` blocks accept the same passphrase options: `passphrase`, `passphraseKey` (read passphrase from a sibling key in the same Secret), `passphraseFile`, `passphraseSecretRef` (read from a separate Secret, optionally in another namespace), `tryEmptyPassphrase`. Prefer a Secret reference. A non-empty literal `passphrase` switches the Deployment config to a Secret and remains in Helm release history. |
| secretsExporter.configMapKeys | list | see `values.yaml` | If the exporter should watch for certificates in ConfigMaps, just specify the keys it needs to watch. E.g.: `configMapKeys: ["tls.crt"]` |
| secretsExporter.includeNamespaces | list | `[]` | Restrict the list of namespaces the TLS Secrets exporter should scan for certificates to watch (all namespaces if empty). Each entry is a shell-glob pattern (`*`, `?`, `[abc]`) or a literal name — e.g. `team-*` matches `team-alpha` and `team-beta`. |
| secretsExporter.excludeNamespaces | list | `[]` | Exclude namespaces from being scanned by the TLS Secrets exporter (evaluated after `includeNamespaces`). Same shell-glob syntax as `includeNamespaces`. |
| secretsExporter.includeNamespaceLabels | list | `[]` | Only watch namespaces having these labels (all namespaces if empty). Items can be keys such as `my-label` or also require a value with syntax `my-label=my-value`. |
| secretsExporter.excludeNamespaceLabels | list | `[]` | Exclude namespaces having these labels. Items can be keys such as `my-label` or also require a value with syntax `my-label=my-value`. |
| secretsExporter.includeSecrets | list | `[]` | Only watch Secrets whose name matches one of these entries (all matching Secrets if empty). Each entry is a shell-glob pattern (`*`, `?`, `[abc]`) or a literal name — e.g. `tls-*` matches `tls-prod` and `tls-dev`. |
| secretsExporter.excludeSecrets | list | `[]` | Exclude Secrets whose name matches one of these entries (evaluated after `includeSecrets`). Same shell-glob syntax as `includeSecrets`. |
| secretsExporter.includeConfigMaps | list | `[]` | Only watch ConfigMaps whose name matches one of these entries (all matching ConfigMaps if empty). Same shell-glob syntax as `includeSecrets`. |
| secretsExporter.excludeConfigMaps | list | `[]` | Exclude ConfigMaps whose name matches one of these entries (evaluated after `includeConfigMaps`). Same shell-glob syntax as `includeSecrets`. |
| secretsExporter.includeLabels | list | `[]` | Only watch TLS Secrets having these labels (all secrets if empty). Items can be keys such as `my-label` or also require a value with syntax `my-label=my-value`. |
| secretsExporter.excludeLabels | list | `[]` | Exclude TLS Secrets having these labels. Items can be keys such as `my-label` or also require a value with syntax `my-label=my-value`. |
| secretsExporter.exposeSecretLabels | list | `[]` | Expose selected labels from Kubernetes Secrets as Prometheus labels. **Beware of high-cardinality labels** (e.g. `pod-template-hash`, `controller-revision-hash`, build/git SHAs, timestamps, request IDs): each unique value adds a fresh series for every certificate metric, which can quickly explode the Prometheus index. Stick to slow-changing identifiers (app, team, environment, owner). |
| secretsExporter.exposeConfigMapLabels | list | `[]` | Expose selected labels from Kubernetes ConfigMaps as Prometheus labels. Same caveat as `exposeSecretLabels` — keep the list to slow-changing identifiers and avoid high-cardinality values. |
| secretsExporter.extraArgs | list | `[]` | Additional arguments to append to the exporter command line. E.g.: `--watch-file="/extra-cert/tls.crt"`. |
| secretsExporter.refreshInterval | string | `"1h"` | Time each Secret or ConfigMap WATCH runs before a full re-list. Use a positive duration in whole hours, minutes or seconds, such as `1h30m` or `45s`. Only `0s` disables the periodic re-list. Initial sync, reconnects, newly selected namespaces and WATCH events still work. Null keeps the exporter default of `1h`. Short intervals increase Kubernetes API load. |
| secretsExporter.kubeApiRateLimits.enabled | bool | `false` | Apply the limits below to the requests sent to the Kubernetes API server. Otherwise the exporter sends at most 20 per second, with bursts of up to 30. |
| secretsExporter.kubeApiRateLimits.queriesPerSecond | int | `5` | Maximum rate of queries sent to the API server (per second) |
| secretsExporter.kubeApiRateLimits.burstQueries | int | `10` | Burst bucket size for queries sent to the API server |
| secretsExporter.listPageSize | int | `0` | Page size used by the paginated initial LIST against the Kubernetes API. The exporter processes each page inline and releases it to the GC before fetching the next, so peak memory during sync is roughly proportional to this × average secret size. With `0`, a LIST starts with pages of 10 objects, which grow to 50 after 5,000 objects, or uses pages of 50 from the start if `kubeApiRateLimits` is enabled. A page needs up to three times its size in memory, and each object can have 1 MiB. A higher value reduces the load on the API server if you have many small objects. |
| secretsExporter.env | list | `[]` | Additional environment variables for the Secrets and caBundle exporter container |
| cabundlesExporter.enabled | bool | `false` | Should the cluster-wide caBundle exporter be active. Watches inline `caBundle` PEM fields of admission resources (and other API discovery resources) cluster-wide and emits one series per (resource, webhook entry). Opt-in because it requires cluster-wide `list` and `watch` on each enabled resource. |
| cabundlesExporter.resources | object | `{"apiservice":false,"crdConversion":false,"mutating":true,"validating":true}` | Per-resource opt-in. Each true flag adds the corresponding rule to the ClusterRole and starts the matching informer. Toggle off the resource kinds you don't use to keep the RBAC scope minimal. |
| cabundlesExporter.resources.mutating | bool | `true` | Watch `MutatingWebhookConfiguration` resources (admissionregistration.k8s.io/v1). |
| cabundlesExporter.resources.validating | bool | `true` | Watch `ValidatingWebhookConfiguration` resources (admissionregistration.k8s.io/v1). |
| cabundlesExporter.resources.apiservice | bool | `false` | Watch `APIService` resources (apiregistration.k8s.io/v1) — surfaces caBundle expiry on aggregated APIs (metrics-server, prometheus-adapter, etc.). |
| cabundlesExporter.resources.crdConversion | bool | `false` | Watch `CustomResourceDefinition` resources with a conversion webhook (apiextensions.k8s.io/v1). CRDs with `conversion.strategy: None` are skipped silently — the vast majority — so enabling this is cheap. |
| cabundlesExporter.includeNames | list | `[]` | Only watch caBundle-bearing resources whose name matches one of these entries (all matching if empty). Each entry is a shell-glob pattern (`*`, `?`, `[abc]`) or a literal name. |
| cabundlesExporter.excludeNames | list | `[]` | Exclude caBundle-bearing resources whose name matches one of these entries (evaluated after `includeNames`). Same shell-glob syntax as `includeNames`. |
| cabundlesExporter.includeLabels | list | `[]` | Only watch caBundle-bearing resources having these labels (all if empty). Items can be keys such as `my-label` or also require a value with syntax `my-label=my-value`. |
| cabundlesExporter.excludeLabels | list | `[]` | Exclude caBundle-bearing resources having these labels. Items can be keys such as `my-label` or also require a value with syntax `my-label=my-value`. |
| cabundlesExporter.exposeLabels | list | `[]` | Expose selected labels from caBundle-bearing resources as Prometheus labels (prefix `cabundle_label_`). Same caveat as `exposeSecretLabels` — keep the list to slow-changing identifiers and avoid high-cardinality values. |
| hostPathsExporter.annotations | object | `{}` | Additional DaemonSet annotations |
| hostPathsExporter.debugMode | bool | `false` | Should debug messages be produced by hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.skipSymlinks | bool | `false` | Skip symlinks when scanning files and directories. Does not apply to Kubernetes secrets. |
| hostPathsExporter.refreshInterval | string | `"300s"` | Polling interval at which the file source re-walks watched paths and re-parses changed files. Accepts a Go duration (e.g. `30s`, `5m`). Default is suited for slowly-rotated PKI; lower it for tests or fast-rotation flows. |
| hostPathsExporter.restartPolicy | string | `"Always"` | restartPolicy for Pods of hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.updateStrategy | object | `{}` | updateStrategy for DaemonSets of hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.revisionHistoryLimit | int | `nil` | Number of old DaemonSet revisions to retain for rollback. Set to 0 to keep no history. |
| hostPathsExporter.resources | object | see `values.yaml` | ResourceRequirements for containers of hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.readinessProbe | object | see `values.yaml` | Default readiness probe for hostPath DaemonSets. Each DaemonSet can override timing and, without the RBAC proxy, `httpGet` fields. |
| hostPathsExporter.livenessProbe | object | see `values.yaml` | Default liveness probe for hostPath DaemonSets. Each DaemonSet can override timing and, without the RBAC proxy, `httpGet` fields. |
| hostPathsExporter.nodeSelector | object | `{}` | Node selector for Pods of hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.tolerations | list | `[]` | Tolerations for Pods of hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.affinity | object | `{}` | Affinity for Pods of hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.priorityClassName | string | `""` | PriorityClassName for Pods of hostPath exporters |
| hostPathsExporter.podExtraLabels | object | `{}` | Additional labels added to Pods of hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.podAnnotations | object | `{}` | Annotations added to Pods of hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.podSecurityContext | object | see `values.yaml` | PodSecurityContext for Pods of hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.securityContext | object | see `values.yaml` | SecurityContext for containers of hostPath exporters (default for all hostPathsExporter.daemonSets) |
| hostPathsExporter.extraVolumes | list | `[]` | Default volumes for DaemonSets. Each DaemonSet can replace this list. Global `extraVolumes` are always appended. |
| hostPathsExporter.extraVolumeMounts | list | `[]` | Default mounts for DaemonSet exporter containers. Each DaemonSet can replace this list. Global `extraVolumeMounts` are always appended. |
| hostPathsExporter.hostPathVolumeType | string | `"Directory"` | Type for HostPath volumes used with watched paths. Can be set to `""` or null to use Kubernetes defaults. May be required with RKE if Pods don't start. |
| hostPathsExporter.watchDirectories | list | `[]` | [SEE README] List of directory paths of the host to scan for PEM encoded certificate files to be watched and exported as metrics. Each entry is a literal directory (scanned one level deep, default) or a shell-glob pattern with `**` for recursion — e.g. `/var/lib/kubelet/pods/**/*.crt` walks every Pod's volume subtree. The static prefix before any `*`/`?`/`[`/`**` is what gets mounted from the host, so a recursive pattern still binds the smallest containing directory rather than the whole filesystem. |
| hostPathsExporter.watchSpecificExtensionDirectories | list | `[]` | List of `{directory: /etc/ssl/certs, extension: crt}` entries to scan one level deep. Specify the extension without a leading dot. |
| hostPathsExporter.watchFiles | list | `[]` | Absolute paths to PEM files on the host. The parent directory is literal. Filenames accept glob patterns (see README for escaping). |
| hostPathsExporter.watchKubeconfFiles | list | `[]` | [SEE README] Host kubeconfig paths to scan for embedded certificates and referenced PEM files. The chart mounts each kubeconfig's parent directory. |
| hostPathsExporter.env | list | `[]` | Environment variables for hostPath exporters. DaemonSets replace inherited entries by name in place, then append new names in local order. Declare dependencies before variables that reference them. |
| hostPathsExporter.daemonSets | object | `{}` | [SEE README] Map to define one or many DaemonSets running hostPath exporters. Key is used as a name ; value is a map to override all default settings set by `hostPathsExporter.*`. |
| podListenPort | int | `9793` | TCP port to expose Pods on (whether kube-rbac-proxy is enabled or not) |
| probeListenPort | int | `0` | TCP port for a separate plain-HTTP server exposing only `/healthz` and `/readyz`, used as the kubelet probe target. `0` disables it; the chart auto-enables `8080` when the main `/metrics` port is auth-gated (`webConfiguration` set or `rbacProxy.enabled`), so kubelet probes can succeed without a TLS / mTLS / Bearer credential. Set explicitly to override the auto-default. This port, `podListenPort` and the proxy upstream port (when enabled) must be distinct. |
| hostNetwork | bool | `false` | Use the node network for hostPath DaemonSets only. The Secrets and caBundle Deployment keeps its Pod network. Avoid scheduling multiple host-networked exporters on the same node with the same ports. |
| web.enableStats | bool | `true` | Show certificate and CRL counts, source health, errors and informer statistics on the HTML page at `/`. |
| webConfiguration | string | `""` | [Exporter-toolkit web configuration](https://github.com/prometheus/exporter-toolkit/blob/master/docs/web-configuration.md). With the RBAC proxy, use HTTP settings only. The chart rejects TLS and Basic authentication on the proxy upstream. |
| webConfigurationExistingSecret | string | `""` | Load `webconfig.yaml` from this Secret instead of `webConfiguration`. With the RBAC proxy, the file must serve HTTP without Basic authentication. Helm cannot check its contents. |
| service.create | bool | `true` | Should a Service be installed, targeting all Deployment and DaemonSet instances (required for ServiceMonitor) |
| service.headless | bool | `true` | Should the Service be headless (`clusterIP: None`). |
| service.port | int | `9793` | TCP port to expose the Service on |
| service.annotations | object | `{}` | Annotations to add to the Service |
| service.extraLabels | object | `{}` | Additional labels to add to the Service |
| prometheusServiceMonitor.create | bool | `true` | Should a ServiceMonitor object be installed to scrape this exporter. For prometheus-operator (kube-prometheus) users. |
| prometheusServiceMonitor.scrapeInterval | string | `"60s"` | ServiceMonitor scrape interval as a Prometheus duration (e.g. `1m30s`). Set to `""` to inherit the global interval. |
| prometheusServiceMonitor.scrapeTimeout | string | `"30s"` | ServiceMonitor scrape timeout. Must not exceed the interval. Set to `""` to omit the timeout. |
| prometheusServiceMonitor.extraLabels | object | `{}` | Additional labels to add to ServiceMonitor objects |
| prometheusServiceMonitor.extraAnnotations | object | `{}` | Additional annotations to add to ServiceMonitor objects |
| prometheusServiceMonitor.metricRelabelings | list | `[]` | Metric relabel config for the ServiceMonitor, see: https://github.com/prometheus-operator/prometheus-operator/blob/main/Documentation/api-reference/api.md#monitoring.coreos.com/v1.Endpoint |
| prometheusServiceMonitor.relabelings | list | `[]` | Relabel config for the ServiceMonitor, see: https://github.com/prometheus-operator/prometheus-operator/blob/main/Documentation/api-reference/api.md#monitoring.coreos.com/v1.Endpoint |
| prometheusServiceMonitor.scheme | string | `"http"` | Scrape scheme for the ServiceMonitor. The RBAC proxy or TLS enabled in the active inline `webConfiguration` forces HTTPS. Set `https` explicitly for TLS in `webConfigurationExistingSecret`. |
| prometheusServiceMonitor.basicAuth | object | `{}` | [BasicAuth](https://github.com/prometheus-operator/prometheus-operator/blob/main/Documentation/api-reference/api.md#monitoring.coreos.com/v1.BasicAuth) credentials for the ServiceMonitor (Secret key selectors for `username` and `password`). Requires HTTPS and excludes `rbacProxy.enabled`. |
| prometheusServiceMonitor.tlsConfig | object | `{}` | ServiceMonitor TLS settings. With the proxy the chart supplies the Service DNS name and trusts the generated certificate. Set `ca` for an external private CA. |
| prometheusPodMonitor.create | bool | `false` | Should a PodMonitor object be installed to scrape this exporter. For prometheus-operator (kube-prometheus) users. |
| prometheusPodMonitor.scrapeInterval | string | `"60s"` | PodMonitor scrape interval as a Prometheus duration (e.g. `1m30s`). Set to `""` to inherit the global interval. |
| prometheusPodMonitor.scrapeTimeout | string | `"30s"` | PodMonitor scrape timeout. Must not exceed the interval. Set to `""` to omit the timeout. |
| prometheusPodMonitor.extraLabels | object | `{}` | Additional labels to add to PodMonitor objects |
| prometheusPodMonitor.metricRelabelings | list | `[]` | Metric relabel config for the PodMonitor, see: https://github.com/prometheus-operator/prometheus-operator/blob/main/Documentation/api-reference/api.md#monitoring.coreos.com/v1.Endpoint |
| prometheusPodMonitor.relabelings | list | `[]` | Relabel config for the PodMonitor, see: https://github.com/prometheus-operator/prometheus-operator/blob/main/Documentation/api-reference/api.md#monitoring.coreos.com/v1.Endpoint |
| prometheusPodMonitor.scheme | string | `"http"` | Scrape scheme for the PodMonitor. The RBAC proxy or TLS enabled in the active inline `webConfiguration` forces HTTPS. Set `https` explicitly for TLS in `webConfigurationExistingSecret`. |
| prometheusPodMonitor.authorization | object | `{}` | Set `credentials.name` and `credentials.key` to reference a bearer token in a Secret in the PodMonitor namespace. Required with the RBAC proxy. Requires HTTPS and excludes `basicAuth`. |
| prometheusPodMonitor.basicAuth | object | `{}` | [BasicAuth](https://github.com/prometheus-operator/prometheus-operator/blob/main/Documentation/api-reference/api.md#monitoring.coreos.com/v1.BasicAuth) credentials for the PodMonitor (Secret key selectors for `username` and `password`). Requires HTTPS and excludes `rbacProxy.enabled`. |
| prometheusPodMonitor.tlsConfig | object | `{}` | PodMonitor TLS settings. With the proxy the chart supplies the Service DNS name and trusts the generated certificate. Set `ca` for an external private CA. |
| prometheusRules.create | bool | `true` | Should a PrometheusRule object be installed to alert on certificate expiration. For prometheus-operator (kube-prometheus) users. |
| prometheusRules.rulePrefix | string | `""` | Prefix prepended to the alert rule names of PrometheusRule rules |
| prometheusRules.extraLabels | object | `{}` | Additional labels to add to PrometheusRule objects |
| prometheusRules.alertExtraLabels | object | `{}` | Labels for all built-in alerts. Setting `severity` here overrides every per-alert severity. |
| prometheusRules.alertExtraAnnotations | object | `{}` | Annotations for all built-in alerts. Setting `summary` or `description` here replaces that text on every built-in alert. |
| prometheusRules.alertOnSourceErrors | bool | `true` | Should the SourceErrors / SourceErrorsSustained alerting rules be created to notify when a source produces decode or transport errors. Two bands share one toggle and one expression: warning fires after >5 errors in 15 minutes (aggregated across reasons, so a single malformed cert won't page), critical fires once that condition has held continuously for 30 minutes. |
| prometheusRules.sourceErrorsSeverity | string | `"warning"` | Severity for the SourceErrors alerting rule (warning band — >5 errors in 15min) |
| prometheusRules.sourceErrorsSustainedSeverity | string | `"critical"` | Severity for the SourceErrorsSustained alerting rule (critical band — warning condition has held for ≥30min) |
| prometheusRules.alertOnSourceDown | bool | `true` | Alert when a source stays at `x509_source_up == 0` for five minutes, including a stalled startup or a failed collection. Some certificates may be missing or stale. |
| prometheusRules.sourceDownSeverity | string | `"critical"` | Severity for the SourceDown alerting rule |
| prometheusRules.alertOnKubeTransportErrors | bool | `true` | Enable `KubeTransportErrors` and `KubeTransportErrorsSustained` for Kubernetes GET, LIST, WATCH and informer failures, including failed reads of passphrase Secrets. By default, more than five failures per source over 15 minutes trigger a warning if the condition persists for 5 minutes and a critical alert after 30 minutes. |
| prometheusRules.kubeTransportErrorsSeverity | string | `"warning"` | Severity for the KubeTransportErrors alerting rule (warning band — >5 events in 15min) |
| prometheusRules.kubeTransportErrorsSustainedSeverity | string | `"critical"` | Severity for the KubeTransportErrorsSustained alerting rule (critical band — warning condition has held for ≥30min) |
| prometheusRules.alertOnKeystorePassphraseFailures | bool | `true` | Should the KeystorePassphraseFailures alerting rule be created to notify when PKCS#12 or JKS/JCEKS decoding fails with `bad_passphrase`. A misconfigured passphraseKey/passphraseSecretRef would otherwise leak only into logs and a counter that no one watches. |
| prometheusRules.keystorePassphraseFailuresSeverity | string | `"warning"` | Severity for the KeystorePassphraseFailures alerting rule |
| prometheusRules.alertOnCertificateError | bool | `true` | Create the CertificateError alert for individual certificate or CRL decoding failures. Requires `exposePerCertificateErrorMetrics: true` to emit `x509_cert_error`. |
| prometheusRules.certificateErrorSeverity | string | `"warning"` | Severity for the CertificateError alerting rule |
| prometheusRules.certificateRenewalsSeverity | string | `"warning"` | Severity for the CertificateRenewal alerting rule |
| prometheusRules.certificateExpirationsSeverity | string | `"critical"` | Severity for the CertificateExpiration alerting rule |
| prometheusRules.warningDaysLeft | int | `28` | Raise a warning alert when fewer than this many days are left before a certificate expiration (cert-manager would renew Let's Encrypt certs before day 29) |
| prometheusRules.criticalDaysLeft | int | `14` | Raise a critical alert when fewer than this many days are left before a certificate expiration (two weeks to deal with ACME rate limiting should this be an issue) |
| prometheusRules.alertOnCertificateNotYetValid | bool | `true` | Should the CertificateNotYetValid alerting rule be created to notify when a certificate's `notBefore` is in the future. Depends on `exposeNotBeforeMetric: true` — without it the underlying `x509_cert_not_before` series isn't emitted and the rule is a silent no-op. |
| prometheusRules.certificateNotYetValidSeverity | string | `"warning"` | Severity for the CertificateNotYetValid alerting rule |
| prometheusRules.alertOnCertificateCollision | bool | `true` | Should the CertificateCollision alerting rule be created to notify when at least one certificate was dropped because of a label collision (registry `Collision=Never` policy). The detect-only counter `x509_cert_collision_total` keeps ticking under the default `Collision=Auto` policy where the discriminator label resolves the overlap — that signal stays on dashboards but does not page. |
| prometheusRules.certificateCollisionSeverity | string | `"warning"` | Severity for the CertificateCollision alerting rule |
| prometheusRules.crlWarningDaysLeft | int | `7` | Raise a warning alert when fewer than this many days are left before a CRL reaches its nextUpdate. CRLs are typically refreshed daily to weekly; 7 days gives a comfortable margin for a publisher running on a weekly cadence. |
| prometheusRules.crlNeedsRefreshSeverity | string | `"warning"` | Severity for the CRLNeedsRefresh alerting rule |
| prometheusRules.crlStaleSeverity | string | `"critical"` | Severity for the CRLStale alerting rule (the CRL's nextUpdate is in the past) |
| prometheusRules.crlMissingNextUpdateSeverity | string | `"warning"` | Severity for CRLMissingNextUpdate when a CRL has no nextUpdate date for 15 minutes. |
| prometheusRules.disableBuiltinAlertGroup | bool | `false` | Skip all built-in alerts when using extraAlertGroups |
| prometheusRules.extraAlertGroups | list | `[]` | Additional alert groups for custom configuration (example in `values.yaml`) |
| prometheusRules.alertExprOverrides | object | `{}` | Map of alertName -> Prometheus expression that replaces the default `expr:` of the built-in rule with the same name. Use it to filter labels or group observations across scrape targets. The example below selects the nearest upcoming renewal per cluster, subject and location. |
| prometheusRules.alertForOverrides | object | `{}` | Map of alertName -> `for:` duration that replaces the default. KeystorePassphraseFailures fires on the first observed increase (0s). Other defaults are 5m for operational signals (Source*, KubeTransport*), 15m for state-based ones (Certificate*, CRL*), and 30m for the Sustained critical bands. Use whole numbers with each unit at most once in descending order, for example `30s`, `5m` or `1h30m`. |
| extraLabels | object | `{}` | Additional labels added to all chart objects |
| podExtraLabels | object | `{}` | Additional labels added to all Pods |
| podAnnotations | object | `{}` | Annotations added to all Pods |
| priorityClassName | string | `""` | PriorityClassName set for all Pods by default (can be overridden with `secretsExporter` and `hostPathsExporter` specific values) |
| extraVolumes | list | `[]` | Additional volumes for every exporter Pod. Each volume needs a unique name within the Pod after templating. |
| extraVolumeMounts | list | `[]` | Additional mounts for every exporter container. Each destination must be unique within its container. The RBAC proxy has separate mounts. |
| psp.create | bool | `false` | Should Pod Security Policy objects be created |
| rbac.create | bool | `true` | Should RBAC objects be created |
| rbac.secretsExporter.serviceAccountName | string | `nil` | ServiceAccount name for the Secrets and caBundle Deployment. With `rbac.create=false` this defaults to `default`. Use distinct names when the chart creates both ServiceAccounts. |
| rbac.secretsExporter.serviceAccountAnnotations | object | `{}` | Annotations added to the ServiceAccount for the Secrets exporter |
| rbac.secretsExporter.clusterRoleAnnotations | object | `{}` | Annotations added to the ClusterRole for the Secrets exporter |
| rbac.secretsExporter.clusterRoleBindingAnnotations | object | `{}` | Annotations added to the ClusterRoleBinding for the Secrets exporter |
| rbac.hostPathsExporter.serviceAccountName | string | `nil` | ServiceAccount name for the hostPath DaemonSets. With `rbac.create=false` this defaults to `default`. Use distinct names when the chart creates both ServiceAccounts. |
| rbac.hostPathsExporter.serviceAccountAnnotations | object | `{}` | Annotations added to the ServiceAccount for the hostPath exporters |
| rbac.hostPathsExporter.clusterRoleAnnotations | object | `{}` | Annotations added to the ClusterRole for the hostPath exporters |
| rbac.hostPathsExporter.clusterRoleBindingAnnotations | object | `{}` | Annotations added to the ClusterRoleBinding for the hostPath exporters |
| rbacProxy.enabled | bool | `false` | Expose metrics through kube-rbac-proxy over HTTPS. The exporter keeps HTTP health probes on its separate listener. The proxy uses TCP probes on the metrics port with the same timing. |
| rbacProxy.tls.existingSecretName | string | `""` | Pre-provisioned Secret carrying `tls.crt` + `tls.key` for the kube-rbac-proxy serving cert. When empty, the chart auto-generates a self-signed cert at install time and reuses it across upgrades via `lookup`. Set this to a cert-manager-managed Secret (or similar) for a cert with a real chain you can rotate independently. |
| rbacProxy.tls.rotationId | string | `""` | Set a new ID (e.g. `renew-1`) to replace the self-signed certificate on a connected Helm upgrade. Start with a letter or digit and use up to 128 ASCII letters, digits, dots, underscores or hyphens. Keeping or clearing the ID reuses the pair. Ignored with `existingSecretName`. |
| rbacProxy.image.registry | string | `"quay.io"` | kube-rbac-proxy image registry. Empty string opts out of the registry prefix and lets the CRI fall back to its configured default (typically docker.io). |
| rbacProxy.image.repository | string | `"brancz/kube-rbac-proxy"` | kube-rbac-proxy image repository |
| rbacProxy.image.tag | string | `"v0.23.1"` | kube-rbac-proxy image tag |
| rbacProxy.image.digest | string | `""` | kube-rbac-proxy image digest. When set, takes precedence over `tag` (immutable reference) |
| rbacProxy.image.pullPolicy | string | `"IfNotPresent"` | kube-rbac-proxy image pull policy |
| rbacProxy.upstreamListenPort | int | `9091` | Listen port for the exporter running inside kube-rbac-proxy exposed Pods. Bound to `127.0.0.1` only: kube-rbac-proxy is its sole client, so `/metrics` can't be scraped around the proxy. The probe listener (`probeListenPort`) still binds every interface. |
| rbacProxy.resources | object | see `values.yaml` | ResourceRequirements for all containers of kube-rbac-proxy |
| rbacProxy.securityContext | object | see `values.yaml` | SecurityContext for all containers of kube-rbac-proxy |
