# Metrics

Every metric exposed by the exporter, with its label schema, the conditions
under which it is emitted, and worked PromQL examples where useful.

The exporter splits its output into four families:

- **Per-certificate metrics** — one series per certificate found, dense
  label set. The bread-and-butter of expiry alerts.
- **Per-source metrics** — one series per configured source. The right
  lens for "is this watcher healthy".
- **Diagnostic metrics** — gated by `metrics.exposeDiagnostics` and off
  by default. Parse / Kubernetes-API latencies, source scope, namespace
  informer queue depth (when label-based namespace rules are configured).
  Useful when troubleshooting the exporter; noise otherwise.
- **Health and process metrics** — cardinality-1 series describing the
  exporter process itself, independent of the data it watches.

## At a glance

| Family | Metric | Type | Gating |
| --- | --- | --- | --- |
| Per-certificate | `x509_cert_not_after` | gauge | always |
| Per-certificate | `x509_cert_not_before` | gauge | `metrics.exposeNotBefore: true` (off by default) |
| Per-certificate | `x509_cert_expired` | gauge | `metrics.exposeExpired: true` (**on by default**) |
| Per-certificate | `x509_cert_expires_in_seconds` | gauge | `metrics.exposeRelative: true` |
| Per-certificate | `x509_cert_valid_since_seconds` | gauge | `metrics.exposeRelative: true` |
| Per-certificate | `x509_cert_error` | gauge | `metrics.exposePerCertError: true` |
| Per-CRL | `x509_crl_next_update` | gauge | `nextUpdate` present |
| Per-CRL | `x509_crl_this_update` | gauge | always (when a CRL is parsed) |
| Per-CRL | `x509_crl_number` | gauge | always (when a CRL is parsed) |
| Per-CRL | `x509_crl_stale` | gauge | `nextUpdate` present and `metrics.exposeExpired: true` (**on by default**) |
| Per-CRL | `x509_crl_stale_in_seconds` | gauge | `nextUpdate` present and `metrics.exposeRelative: true` |
| Per-CRL | `x509_crl_fresh_since_seconds` | gauge | `metrics.exposeRelative: true` |
| Per-source | `x509_source_up` | gauge | always |
| Per-source | `x509_source_bundles` | gauge | always |
| Per-source | `x509_source_errors_total` | counter | always |
| Per-source | `x509_kube_watch_resyncs_total` | counter | Kubernetes sources only |
| Per-source | `x509_kube_transport_errors_total` | counter | `kubernetes` and `cabundle` sources |
| Per-source | `x509_pkcs12_passphrase_failures_total` | counter | auto: when any source declares `format: pkcs12` |
| Per-source | `x509_jks_passphrase_failures_total` | counter | auto: when any source declares `format: jks` |
| Per-source | `x509_cert_collision_total` | counter | always |
| Per-source | `x509_cert_collision_dropped_total` | counter | always |
| Diagnostic | `x509_parse_duration_seconds` | histogram | `metrics.exposeDiagnostics: true` |
| Diagnostic | `x509_kube_request_duration_seconds` | histogram | `metrics.exposeDiagnostics: true`, Kubernetes sources only |
| Diagnostic | `x509_kube_informer_scope` | gauge | `metrics.exposeDiagnostics: true`, Kubernetes sources only |
| Diagnostic | `x509_informer_queue_depth` | gauge | `metrics.exposeDiagnostics: true`, Kubernetes sources only |
| Health | `x509_scrape_duration_seconds` | histogram | always |
| Health | `x509_panic_total` | counter | always |
| Health | `x509_exporter_build_info` | gauge | always |

## Common labels (per-certificate metrics)

Per-certificate metrics share a single label schema. Every per-cert
metric (`x509_cert_*`) emits the same label set; values irrelevant to
a given source kind are populated as the empty string `""` so that
PromQL aggregation across heterogeneous source kinds remains valid.

| Label | When populated | Notes |
| --- | --- | --- |
| `source_name` | When any source kind is configured more than once | Configured source name. See [source selection](#source-selection) |
| `serial_number` | always | Decimal serial number of the certificate (empty string when the bundle item failed to parse) |
| `subject_C`, `subject_ST`, `subject_L`, `subject_O`, `subject_OU`, `subject_CN` | always | Subject DN fields. The set of fields kept is configurable via `metrics.exposeSubjectFields` (default: all six). Unselected fields don't appear at all |
| `issuer_C`, `issuer_ST`, `issuer_L`, `issuer_O`, `issuer_OU`, `issuer_CN` | always | Same shape as `subject_*`, configurable via `metrics.exposeIssuerFields` |
| `filename`, `filepath` | `file`, `kubeconfig` | Container-local path. Empty for Kubernetes sources |
| `embedded_kind`, `embedded_key` | `kubeconfig` only | Whether the cert came from a `cluster` or `user` block, plus the YAML key. Empty for other source kinds |
| `secret_namespace`, `secret_name`, `secret_key` | `kube-secret` only | Identifies the Secret and the data key within it |
| `configmap_namespace`, `configmap_name`, `configmap_key` | `kube-configmap` only | Same, for ConfigMaps |
| `cabundle_resource_kind`, `cabundle_resource_name` | `kube-cabundle` only | Kubernetes resource Kind and cluster-scoped resource name. Possible Kinds: `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`, `APIService`, `CustomResourceDefinition`. caBundle resources are not namespaced — there is no `cabundle_namespace`. |
| `cabundle_entry` | `kube-cabundle` only | Per-webhook entry name (`.webhooks[].name`) for `MutatingWebhookConfiguration` / `ValidatingWebhookConfiguration`. Empty for single-caBundle resources (`APIService`, `CustomResourceDefinition`). |
| `secret_label_<name>` | `kube-secret`, optional | One label per entry in `sources[].secrets.exposeLabels` (chart: `secretsExporter.exposeSecretLabels`). Names are sanitised: any non-alnum/underscore char becomes `_`, leading digit gets a `_` prefix |
| `configmap_label_<name>` | `kube-configmap`, optional | One label per entry in `sources[].configMaps.exposeLabels` (chart: `secretsExporter.exposeConfigMapLabels`). Same sanitisation rule. |
| `cabundle_label_<name>` | `kube-cabundle`, optional | One label per entry in `sources[].cabundles.exposeLabels` (chart: `cabundlesExporter.exposeLabels`). Same sanitisation rule. |
| `discriminator` | conditional | Distinguishes items with identical labels. See [collision handling](#collision-handling) |

Use `metrics.trimPathComponents` to strip a fixed number of leading
directory components from `filepath` — handy on hostPath-style
deployments where every path starts with the same `/mnt/watch/...`
prefix.

Within a single `file` source, overlapping patterns collect each path
once per scan. If two mounts cover the same host path, the exporter uses
the first matching local path for the read. Different paths containing
identical certificates and different sources remain independent.

With `followSymlinkDirs: true`, the walker matches the path through a
directory link and keeps it in `filepath`. If `current` points to `v2`,
then `/pki/**/*.pem` can report both `/pki/current/leaf.pem` and
`/pki/v2/leaf.pem`. A link back to an ancestor ends that branch of the
walk. Following directory links is off by default.

For absolute symlink targets, the most specific `pathMappings` entry
wins. A mapping from `/` to `/mnt/host` translates `/pki/ca.pem` to
`/mnt/host/pki/ca.pem`. The walker checks every link in a chain against
the declared directories, including links inside the target path. A
mapping with `to: /` puts the entire local filesystem in scope for that
check.

File patterns count Unicode code points. For example, `?.pem` and
`[é].pem` match `é.pem`, while `??.pem` does not. Each invalid UTF-8 byte
counts as one character. The exporter cleans redundant separators and
`.` and `..` components in the static directory prefix before matching.
An `excludePaths` rule matching a directory excludes its entire subtree,
even when another include starts inside that directory. A broken symlink
only affects the scan if the name matches a followed file or could lead
to a match through a followed directory.

With `sources[].pathMappings`, a `kubeconfig` source reads certificate
references within its mapped directories. Relative paths start at the
kubeconfig's host directory. Both forms use the longest matching host
directory prefix. A reference outside these directories
produces `read_failed` and sets `x509_source_up` to 0. With no mappings,
the exporter reads paths directly, relative to the kubeconfig for
relative references.

### Label values and UTF-8

Prometheus requires valid UTF-8. A file name on Unix can contain arbitrary
bytes. If a label value contains invalid UTF-8 or starts with the reserved
prefix `~hex:`, the exporter writes `~hex:` followed by the lowercase
hexadecimal encoding of the entire original value. All other values pass
through unchanged.

For example, the single byte `0xff` becomes `~hex:ff`. The literal text
`~hex:ff` becomes `~hex:7e6865783a6666`. To recover the original bytes,
strip the prefix and decode the remainder once. The same rule applies
to source names on both item and source metrics.

### Exposed Kubernetes label names

The exporter combines the keys from all sources separately for Secrets,
ConfigMaps and CA bundles. Repeating the same key creates a single label.
When distinct keys produce the same name, each gets the suffix `_h`
followed by the first eight hexadecimal characters of the SHA-256 digest
of the original key. For example, `app-name` and `app/name` on Secrets
become `secret_label_app_name_h8ea81629` and `secret_label_app_name_h99fffaa3`.
Adding `app.name` gives it `secret_label_app_name_h7f75361a` and leaves
the other two names unchanged. If only one key remains, it goes back
to `secret_label_app_name`.

The exporter reserves all unsuffixed names first. If a generated name
is taken, the exporter extends the digest one character at a time until
the name is available, then appends `_1`, `_2`, etc. only if the full
digest is also taken. This rule is independent of `discriminator`,
which distinguishes items with identical label values.

### Source selection

The exporter chooses the label set once at startup, after applying CLI
watch flags. If two or more sources share a YAML `kind`, all certificate,
per-item error and CRL series include `source_name`. This lets you select
one source even when two clusters serve identical certificates under the
same Secret name. A source can stop reporting without changing the labels
on the other series.

For example, with two `kubernetes` sources named `east` and `west`, use
`x509_cert_not_after{source_name="east"}`. With one `kubernetes` source and
one `cabundle` source, the label is absent. Adding or removing the last
repeated kind changes the series identities on restart.

Source names must be unique across **all** kinds. Before upgrading,
rename any duplicates. The check includes the names generated by
`--watch-file` (`cli-files`), `--watch-kubeconf` (`cli-kubeconf`),
`--watch-kube-secrets` (`cli-kube`) and `--watch-dir` (`cli-dir-…`).
If distinct `--watch-dir` paths generate the same name, each gets a
stable hash suffix based on its path. Repeating a directory with or
without trailing slashes creates just one source. Explicit YAML names
must still be distinct from the generated names.

### Collision handling

`metrics.collisionDiscriminator` applies to certificates, CRLs and
per-item parse errors. The exporter compares the labels after applying
path trimming and label filters. All gauges for an item share the same
discriminator, including the CRL freshness and update timestamps.

| Mode | Behaviour |
| --- | --- |
| `auto` (default) | Populate `discriminator` only for colliding items. Other rows carry an empty value. |
| `always` | Populate `discriminator` for every item. |
| `never` | Omit the label. For identical labels, keep the certificate expiring first, the CRL with the earliest known next update, or one error gauge with value 1. |

The discriminator is a SHA-256 prefix derived from the untrimmed source
location and key, the item index and the certificate or CRL bytes. Failed
items use the error reason in place of the bytes.

`metrics.collisionDiscriminatorLength` sets the minimum prefix length in
hexadecimal characters. Values outside 1–64 fall back to the default of 8.
Within a group of otherwise identical labels, only ambiguous prefixes
grow, just enough to distinguish them.
For example, with a minimum of 4, two entries starting with `ab12` may
use `ab12c` and `ab12f`, while `ef45` stays unchanged. If full values
are identical, each receives a numeric suffix (`-1`, `-2`, …).
Prefixes can shorten again when an item disappears. This changes the
identity of the affected time series.

The two certificate collision counters track certificates only. Each
parse failure still contributes to `x509_source_errors_total`, even in
`never` mode.

---

## Per-certificate metrics

### `x509_cert_not_before`

Unix timestamp of the certificate's `NotBefore` field.

- **Type**: gauge
- **Labels**: see [common labels](#common-labels-per-certificate-metrics)
- **Emitted only when `metrics.exposeNotBefore` is `true` (off by default).**

Off by default because the canonical "is this cert usable" check works
against `NotAfter`. Turn this on if you specifically need to detect
"issued in the future" misconfigurations or clock skew.

### `x509_cert_not_after`

Unix timestamp of the certificate's `NotAfter` field. The series users
end up alerting on most.

- **Type**: gauge
- **Labels**: see [common labels](#common-labels-per-certificate-metrics)
- **Always emitted.**

```promql
# Days remaining for every cert in scope
(x509_cert_not_after - time()) / 86400

# Anything expiring in the next 14 days
(x509_cert_not_after - time()) / 86400 < 14

# Same, but exclude trust roots stored in kube-public (they're meant
# to outlive everything else, you don't want them in your alert noise)
(x509_cert_not_after - time()) / 86400 < 14
  unless x509_cert_not_after{secret_namespace="kube-public"}

# Earliest-expiring cert per namespace — driver for a "what to renew
# next" dashboard panel
bottomk(1, x509_cert_not_after - time()) by (secret_namespace)

# Total cert count per namespace (the per-cert label set has no
# `source_kind` — for a count by source kind, use `x509_source_bundles`)
count by (secret_namespace) (x509_cert_not_after{secret_namespace!=""})
```

> The "exclude trust roots" example uses `unless` rather than a label
> matcher. `x509_cert_not_after - time()` has the same label set as
> `x509_cert_not_after`, so the right-hand side aligns naturally.
> To omit these series entirely, configure exclusions in the chart.
> The exporter applies `excludeNamespaces` locally and sends Secret
> label filters to the API server.

### `x509_cert_expired`

`1` if the cert is currently expired (`now > NotAfter`), `0` otherwise.

- **Type**: gauge
- **Labels**: see [common labels](#common-labels-per-certificate-metrics)
- **Emitted when `metrics.exposeExpired` is `true` (default on).**

A convenience: `x509_cert_expired == 1` selects the same series as
`x509_cert_not_after < time()` (use the `bool` modifier —
`(x509_cert_not_after < bool time())` — if you need a 0/1 gauge from
the comparison form). Pick whichever reads better in your alerts.
Set `exposeExpired: false` to drop the metric if you only ever alert
on the `not_after - time()` form.

### `x509_cert_expires_in_seconds`

Number of seconds until `NotAfter`. Negative once expired.

- **Type**: gauge
- **Labels**: see [common labels](#common-labels-per-certificate-metrics)
- **Emitted only when `metrics.exposeRelative` is `true`.**

This is redundant with `x509_cert_not_after - time()` and is off by
default to keep cardinality minimal. Enable it when scraping from a
backend that lacks PromQL-style timestamp arithmetic (Datadog, OTLP
collectors with restrictive transforms, etc.).

### `x509_cert_valid_since_seconds`

Number of seconds since `NotBefore`. Negative if the cert is not yet
valid (rare but happens with clock skew or pre-issued certs).

- **Type**: gauge
- **Labels**: see [common labels](#common-labels-per-certificate-metrics)
- **Emitted only when `metrics.exposeRelative` is `true`.**

### `x509_cert_error`

`1` for an individual item that failed to decode, including a malformed
certificate or CRL block. It is also `1` if a PEM block or a DER file
contains more data after a CRL, although the CRL itself is exported. Each
successfully parsed certificate reports `0`. Successfully parsed CRLs have
their own `x509_crl_*` series.

- **Type**: gauge
- **Labels**: see [common labels](#common-labels-per-certificate-metrics)
- **Emitted only when `metrics.exposePerCertError` is `true`.**

Whole-input errors, such as a file that cannot be read, have no item
index and produce no `x509_cert_error` sample. Monitor
[`x509_source_errors_total`](#x509_source_errors_total) to include them.

---

## Per-CRL metrics

`x509_crl_*` series are emitted for every CRL surfaced by a parser,
alongside the regular `x509_cert_*` series for any certificates in
the same input.

- The **PEM parser** picks up `X509 CRL` blocks freely intermixed with
  `CERTIFICATE` blocks.
- The **DER parser** (`format: der`) consumes a single raw ASN.1
  blob and dispatches it as either a cert or a CRL — this is the
  format produced by HTTP CRL Distribution Points (`*.crl` files).

Both parsers read CRL versions 1 and 2. They skip the revoked
certificates, so an error inside one of these entries is not reported.

No opt-in flag is required — point any source (file, Secret data key,
ConfigMap data key) at content that contains a CRL and the metrics
appear. The same source-kind labels (`filename`/`filepath` for files,
`secret_*` for Secrets, etc.) are reused; CRL-specific fields land in
`issuer_*` (the CRL issuer) and `crl_number` (the cRLNumber extension).
The `subject_*` and `serial_number` columns are empty on CRL series
(CRLs have neither).

Use `nextUpdate` to find CRLs that are overdue or due for refresh soon.

```promql
# Includes CRLs that are already overdue
(x509_crl_next_update - time()) / 86400 < 14
```

[RFC 5280 §5.1.2.5](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.1.2.5)
requires issuers to include `nextUpdate`, although the encoding permits
omitting it. Without a deadline, the exporter still reports `thisUpdate`,
the CRL number and, when enabled, the age. It omits `x509_crl_next_update`,
`x509_crl_stale` and `x509_crl_stale_in_seconds`. The chart's
`CRLMissingNextUpdate` alert warns after 15 minutes using the query below.

```promql
x509_crl_this_update unless x509_crl_next_update
```

In `never` mode a CRL with a date takes precedence over one without a
date if their labels collide. Keep the default `auto` mode to observe both.

### `x509_crl_next_update`

Unix timestamp of the CRL's `nextUpdate` field (RFC 5280 §5.1.2.5).
Omitted if the date is absent.

- **Type**: gauge
- **Labels**: source-kind labels + `issuer_*` + `crl_number`

### `x509_crl_this_update`

Unix timestamp of the CRL's `thisUpdate` field (RFC 5280 §5.1.2.4).
Useful for detecting CRLs that never get refreshed.

- **Type**: gauge
- **Labels**: same as `x509_crl_next_update`

### `x509_crl_number`

Value of the `cRLNumber` X.509 extension (RFC 5280 §5.2.3), exposed as
a gauge. Issuers increment this on every CRL publish, so an alert on
"crl_number stuck for N days" catches a CRL publisher that has stopped
generating updates without yet having gone stale. The exact integer
value is also carried in the `crl_number` label (the gauge loses
precision past 2^53).

- **Type**: gauge
- **Labels**: same as `x509_crl_next_update`

### `x509_crl_stale`

`1` if the current time is past `nextUpdate`, `0` otherwise.
Omitted if the date is absent.

- **Type**: gauge
- **Labels**: same as `x509_crl_next_update`
- **Emitted only when `metrics.exposeExpired` is `true`** (on by default).

### `x509_crl_stale_in_seconds`

Seconds until `nextUpdate` (negative once stale). Omitted if the date
is absent.

- **Type**: gauge
- **Emitted only when `metrics.exposeRelative` is `true`.**

### `x509_crl_fresh_since_seconds`

Seconds since `thisUpdate`. Pendant of
[`x509_cert_valid_since_seconds`](#x509_cert_valid_since_seconds).

- **Type**: gauge
- **Emitted only when `metrics.exposeRelative` is `true`.**

---

## Per-source metrics

A **source** is one configured input the exporter watches: a Kubernetes
Secrets watcher, a kubeconfig path, a file glob on disk, etc. Each is
identified by a `source_name` label (the `name` field in the YAML
config) and a `source_kind` label. The health gauge uses the configured
kind. Bundle counts and errors distinguish the resources listed below.

| `source_kind` value | Origin |
| --- | --- |
| `file` | `kind: file` source — disk paths and globs |
| `kubeconfig` | `kind: kubeconfig` source |
| `kube-secret` | `kind: kubernetes` watching Secrets |
| `kube-configmap` | `kind: kubernetes` watching ConfigMaps |
| `kube-cabundle` | `kind: cabundle` watching admission resources' inline `caBundle` fields |

### `x509_source_up`

This gauge starts at `0` for each configured source and returns to `0`
when the source stops. Its labels are `source_name` and `source_kind`.
The condition for a value of `1` depends on the source.

| `source_kind` | When the gauge reads `1` |
| --- | --- |
| `file` | The last scan completed without errors walking paths or reading files. |
| `kubeconfig` | The last scan could read and decode every kubeconfig and read its referenced certificate files. |
| `kubernetes` | All configured Secret and ConfigMap watches are open after their respective LISTs. Namespace label filters also require a live namespace WATCH. The gauge drops to `0` during watch reconnection. A failed GET of a passphrase Secret leaves the watches active. |
| `cabundle` | All handlers have published the initial inventory and every enabled resource has an active WATCH. A disconnected WATCH drops the gauge to `0`. A streaming initial list must reach its end bookmark before that WATCH counts as active. |

An empty inventory can be healthy. A certificate parse error is reported
through [source errors](#x509_source_errors_total) and leaves collection
health unchanged. The `/readyz` endpoint tracks completion of the initial
sync only. A `kubernetes` source can finish its initial LISTs before the
WATCH requests succeed. A `cabundle` source also waits for its handlers
to publish the initial inventory. A later disconnect affects the gauge
and leaves readiness unchanged.

Allow time for startup and normal watch reconnections when alerting.
The chart's `SourceDown` rule uses `for: 5m` by default.

```promql
# Sources currently down
x509_source_up == 0

# Sources with only zero samples in the last minute.
# This includes new sources with less than a minute of samples.
max_over_time(x509_source_up[1m]) == 0
```

### `x509_source_bundles`

Number of bundles currently held by the source. A "bundle" is one
addressable unit — a Secret, a ConfigMap, a file path. The number of
*certificates* may be larger if a single bundle holds a chain.

- **Type**: gauge
- **Labels**: `source_kind`, `source_name`
- **Emitted from the first `Upsert` per (kind, name).** Before any
  bundle has been published by a source, the series doesn't exist;
  after subsequent deletions bring the count back to zero, the series
  remains and reads `0`.

This is the right metric to size cluster-wide watches against — if
it's an order of magnitude bigger than expected, your label selectors
are too loose.

### `x509_source_errors_total`

Per-source error counter, broken down by reason code.

- **Type**: counter
- **Labels**: `source_kind`, `source_name`, `reason`
- **Bundle sources** start with a zero counter for each static reason.
  Once Prometheus has scraped that zero, `increase()` can detect the first error.
- **[Kubernetes API errors](#transport-level-kubernetes-api)** create one
  counter per observed reason on demand. This avoids publishing 103 series
  per exporter for HTTP codes that may never occur.

Prometheus uses the first sample of each series as its baseline. For
example, a single HTTP 429 creates the `kube-api` counter for `rate_limited`
at 1. The cumulative counter and warning log record the event, but
`increase()` and `rate()` miss it. This also affects the recent errors
table and the `SourceErrors` and `SourceErrorsSustained` alert rules.
See the [reason codes reference](#reason-codes) for the full list.

```promql
# Counter increases observed in the last 15 minutes
increase(x509_source_errors_total[15m]) > 0

# PKCS#12 passphrase failures specifically
increase(x509_source_errors_total{reason="bad_passphrase"}[15m]) > 0

# File-source filesystem issues (broken symlinks, permission denied,
# missing files announced by inotify but gone by the time we read them)
increase(x509_source_errors_total{reason=~"broken_symlink|permission_denied|not_found|walk_error|read_failed"}[15m]) > 0

# Top-3 most-frequent reasons across all sources (driver for an
# "errors breakdown" dashboard panel)
topk(3, sum by (reason) (rate(x509_source_errors_total[1h])))

# Kubernetes transport-layer issues — these come in via client-go and
# show up with source_kind="kubernetes", source_name="kube-api" rather
# than per user-defined source. Worth a separate alert.
increase(x509_source_errors_total{source_kind="kubernetes", reason=~"rate_limited|http_5..|http_401|http_403"}[15m]) > 0
```

### `x509_kube_watch_resyncs_total`

Number of forced re-lists after a WATCH fails to open, delivers an
error event (including HTTP `410 Gone`), or closes in under five
seconds. An early error counts once. Scheduled refreshes, namespace
selection changes, normal closures and shutdown leave the counter
unchanged.

- **Type**: counter
- **Labels**: `source_name`, `resource`
- **Emitted only for Kubernetes sources** (`kind: kubernetes`). Each
  configured source starts at zero for every direct WATCH it runs.

`source_name` is the configured source name. `resource` is `secrets`
or `configmaps`. The namespace informer handles its own retries
internally and does not expose a forced re-list count.

A steady increase signals network instability, a flapping API server,
or a watch cache too small on the apiserver side. A few per hour is
normal; dozens per minute warrants investigation.

```promql
# Resync rate over 15 minutes — anything sustained > 1/min is
# probably a watch-cache issue on the apiserver side
rate(x509_kube_watch_resyncs_total[15m]) * 60 > 1
```

### `x509_kube_transport_errors_total`

Counts Kubernetes GET, LIST and WATCH failures, including errors reported
by the namespace and CA bundle informers. Use
[`x509_source_up`](#x509_source_up) to check whether the watches are
active. A normal stream closure can trigger a reconnect without
incrementing the counter.

Only sources with an active `passphraseSecretRef` rule initialise a
`get_failed` series for Secrets. A temporary GET failure can leave
an unchanged keystore serving its previous certificates. See
[passphrase rotations](faq.md#how-do-kubernetes-passphrase-rotations-work)
for retry and fallback behaviour.

Each LIST page and each attempt to open a WATCH has a 30-second
timeout. A timeout counts as `list_failed` or `watch_start_failed` and
the source retries. Once the stream opens, this deadline no longer
applies. Disabling scheduled re-lists does not disable these retries.

- **Type**: counter
- **Labels**: `source_name`, `resource`, `reason`
- **Emitted for `kubernetes` and `cabundle` sources.**

For `kubernetes`, `resource` is `secrets`, `configmaps` or `namespaces`.
For `cabundle`, it is the affected kind (`MutatingWebhookConfiguration`,
`ValidatingWebhookConfiguration`, `APIService` or `CustomResourceDefinition`).
All resources distinguish LIST failures, failed WATCH requests and
error events on an open stream. A streaming LIST starts with a WATCH
request, so failure to open it counts as `watch_start_failed`.

The exporter initialises these three reasons at zero for each enabled
informer so `increase()` can see the first failure after a successful
scrape. This adds three series when filtering namespaces by label and
three per enabled caBundle kind. The default chart enables neither.

| Reason | Trigger |
| --- | --- |
| `get_failed` | A passphrase Secret GET failed, excluding confirmed absence (404) and shutdown. A failed retry counts separately. |
| `list_failed` | LIST call returned an error (per attempt, including inside the retry/backoff loop). |
| `watch_start_failed` | `Watch()` call failed to open a stream. |
| `watch_error_event` | An `Error` event arrived on the watch stream (token expiry, server-side stream termination, etc.). |
| `watch_flapped` | A Secret or ConfigMap watch closed within `WatchFlapThreshold` (5s) of opening without an error event. |
| `namespace_sync_failed` | The namespace informer failed to converge before context cancellation (set only when label-based namespace rules are in use, i.e. the informer is actually started). |

Each failed WATCH counts once. An early error event or a failed start
still triggers backoff, but only its specific reason increments.

The Helm chart ships a two-band PrometheusRule on this counter:
`KubeTransportErrors` (warning) fires when the 15-minute increase summed
across resources and reasons exceeds five for five minutes.
`KubeTransportErrorsSustained`
(critical) uses the same expression but only fires once the condition
has held continuously for 30 minutes, signalling that the issue is no
longer transient.

### `x509_pkcs12_passphrase_failures_total`

PKCS#12 failures caused by a missing, incorrect or unsupported passphrase.
The decoder accepts characters in the Unicode Basic Multilingual Plane
(UCS-2). A character outside this range, such as most emoji, counts as
`bad_passphrase` unless the configured empty passphrase retry succeeds.

- **Type**: counter
- **Labels**: `source_name`
- **Auto-gated**: registered only when at least one source declares
  `format: pkcs12` (file source `formats:`, kubernetes source
  `secrets.types[].format`, or `configMaps.format`). Deployments
  without PKCS#12 don't see the metric in `/metrics` at all.

A spike usually means a Secret was rotated but the sibling passphrase
key wasn't, or a `passphraseFile` was stale.

### `x509_jks_passphrase_failures_total`

JKS / JCEKS keystore decoding attempts that failed because the passphrase
was wrong.

- **Type**: counter
- **Labels**: `source_name`
- **Auto-gated**: registered only when at least one source declares
  `format: jks` (file source `formats:`, kubernetes source
  `secrets.types[].format`, or `configMaps.format`). Deployments
  without JKS don't see the metric in `/metrics` at all.

A spike usually means a Secret was rotated but the sibling passphrase
key wasn't, or a `passphraseFile` was stale.

### `x509_cert_collision_total`

Each group of N certificate observations with identical labels before
disambiguation adds N−1 to this counter on **every scrape**, starting
with the scrape that detects the collision. Repeated copies of the
same certificate also count. This diagnostic applies to all collision
policies.

For the data-loss-only signal, see [`x509_cert_collision_dropped_total`](#x509_cert_collision_dropped_total).

- **Type**: counter
- **Labels**: `source_kind`
- **Always emitted.**

Collisions usually indicate an over-aggressive `metrics.trimPathComponents`
or a too-narrow `metrics.exposeSubjectFields`/`exposeIssuerFields`. The
counter increasing means the exporter is working around the ambiguity
with the discriminator scheme set in `metrics.collisionDiscriminator`
(default `auto`); investigate so you can disambiguate at the source
rather than rely on the auto-discriminator.

### `x509_cert_collision_dropped_total`

Number of certificate observations dropped because of a label collision
under the `never` policy. Each scrape reports N−1 drops per group of N
colliding observations. The earliest expiry remains visible. Stays at 0 under the default
`CollisionAuto` and under `CollisionAlways`, where the discriminator
disambiguates colliding rows instead of dropping them.

- **Type**: counter
- **Labels**: `source_kind`
- **Always emitted.**

This is the right signal to page on for "a watched cert went silently
invisible". The `CertificateCollision` PrometheusRule alert shipped by
the Helm chart watches this counter rather than the detect-only
[`x509_cert_collision_total`](#x509_cert_collision_total) so it stays
quiet under the default policy.

---

## Health and process metrics

These describe the exporter process itself, regardless of how many or
which sources it watches.

### `x509_scrape_duration_seconds`

Time spent collecting exporter metrics. Each collection takes a snapshot
of the cached bundles, resolves label collisions and emits samples.
Larger inventories can take longer to collect even though the exporter
parses bundles before the scrape.

- **Type**: histogram
- **Labels**: none
- **Buckets**: `0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30` seconds

The histogram excludes encoding, compressing and sending the HTTP response,
and the time a request waits while the exporter serves another one.
To check how close a target is to its scrape timeout, use
[`scrape_duration_seconds`](https://prometheus.io/docs/concepts/jobs_instances/#automatically-generated-labels-and-time-series),
which Prometheus records for each target.

### `x509_panic_total`

Goroutine panics caught by the exporter's recover handlers, by
component. **Should always be `0`** in a steady-state deployment.

- **Type**: counter
- **Labels**: `component` — typical values: `source/<source-name>`
  (one of the source goroutines panicked), `pprof` (the optional
  pprof endpoint goroutine panicked)
- **Emitted lazily**: the series for a given component appears only
  after that component has panicked at least once. In a healthy
  deployment, `/metrics` shows no `x509_panic_total` series at all.

```promql
# Any panic in the last hour, regardless of component
increase(x509_panic_total[1h]) > 0

# Has any source ever panicked since the process started
sum by (component) (x509_panic_total{component=~"source/.*"}) > 0
```

### `x509_exporter_build_info`

Constant gauge equal to `1`, whose label set carries the exporter's
build information.

- **Type**: gauge
- **Labels** (constant per build): `version`, `built` (build timestamp),
  `git_commit`, `go_runtime`, `go_os`, `go_arch`
- **Always emitted.**

The standard pattern for surfacing version skew in dashboards:

```promql
# Number of distinct exporter versions running across all replicas
count by (version) (x509_exporter_build_info)

# Pin alerts to a specific version (in case a rollout broke metric shape)
x509_cert_not_after * on(instance) group_left(version) x509_exporter_build_info
```

---

## Diagnostic metrics

Self-introspection of the exporter — parser latencies, Kubernetes-API
latencies, source scope, namespace-informer queue. Useful when
troubleshooting the exporter itself; pure noise during normal
operations. The whole family is gated by `metrics.exposeDiagnostics:
true` and **off by default**.

The chart values name is `exposeDiagnosticMetrics`. Flip it on
temporarily, scrape, investigate, flip it off.

### `x509_parse_duration_seconds`

Time spent in each call to a format parser, including failed attempts.
For example, trying DER and then successfully reading a file as PEM
adds one observation to each format. File reads, Kubernetes API calls
and kubeconfig decoding happen outside the timer. A cache hit that
skips parsing adds no observations.

- **Type**: histogram
- **Labels**: `format`
- **Buckets**: `0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5` seconds
- **Emitted only when `metrics.exposeDiagnostics` is `true`.**

`format` takes one of `pem`, `pkcs12`, `der`, or `jks`. PKCS#12 and JKS are
meaningfully slower because of their KDF — expect millisecond-range parse
times on PEM/DER and double-digit-millisecond on PKCS#12/JKS.

### `x509_kube_request_duration_seconds`

Latency of Kubernetes API requests issued by the exporter. Ordinary
requests such as LIST use client-go's
[`metrics.LatencyMetric`](https://pkg.go.dev/k8s.io/client-go/tools/metrics#LatencyMetric).
The exporter times each call to open a WATCH, including failed attempts
and streaming LISTs. Timing ends when the call returns, before the
exporter processes events. A long-lived stream adds just one observation.
The `verb` label is the HTTP method. Both LIST and WATCH use `GET`.

- **Type**: histogram
- **Labels**: `verb` (HTTP method, uppercase), `resource` (Kubernetes
  collection, e.g. `secrets`, `configmaps`, `namespaces`). Listing
  Secrets and fetching a single Secret both use `resource="secrets"`.
  The server version endpoint uses `version` and unrecognised paths
  use `unknown`.
- **Buckets**: `0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30` seconds
- **Emitted only when `metrics.exposeDiagnostics` is `true`** (and only
  for Kubernetes sources).

```promql
# p95 GET latency to the API server, broken down by resource
histogram_quantile(0.95,
  sum by (le, resource) (
    rate(x509_kube_request_duration_seconds_bucket{verb="GET"}[5m])
  )
)

# Request rate by resource (Secrets vs ConfigMaps vs Namespaces) —
# useful to understand whether a chatty watch loop is responsible for
# the load on your apiserver
sum by (resource) (rate(x509_kube_request_duration_seconds_count[5m]))
```

### `x509_kube_informer_scope`

`1` for the scope mode the source is currently running with, `0` for
every other mode. Useful when investigating whether the adaptive
cluster-vs-namespace logic chose what you expected for a given source.
The metric name still carries the `informer` prefix for backwards
compatibility with existing dashboards.

- **Type**: gauge
- **Labels**: `source_name`, `scope`
- **Emitted only when `metrics.exposeDiagnostics` is `true`** (and only
  for Kubernetes sources).

`scope` takes one of `cluster` or `namespace`.

### `x509_informer_queue_depth`

Current depth of the namespace informer's event queue. A growing
queue means namespace events are arriving faster than the consumer
processes them. Only label-based namespace filters start this informer.
Secrets and ConfigMaps use direct LIST + WATCH loops.

- **Type**: gauge
- **Labels**: `source_name`, `resource`
- **Emitted only when `metrics.exposeDiagnostics` is `true`** (and only
  for Kubernetes sources).

`source_name` is the configured source name and `resource` is
`namespaces`. Each Kubernetes source has its own queue.

---

## Reference

### Reason codes

Stable values for the `reason` label of `x509_source_errors_total`.
Reason names are exported as constants in
[`pkg/cert/reason.go`](../pkg/cert/reason.go) so external consumers
can pin to them.

The codes split into two groups: **bundle-level** errors emitted by
the configured sources (file, kubeconfig, kube-secret, kube-configmap)
and **transport-level** errors emitted by the Kubernetes client-go
metrics provider with the synthetic `source_kind="kubernetes"`,
`source_name="kube-api"` pair.

#### Bundle-level

For a file with several `formats`, the first parser to return a certificate
or CRL wins. If every parser fails, files and overlapping Kubernetes rules
use the same priority. A malformed block or a decoded empty keystore takes
precedence over a passphrase error, followed by other format errors and
finally a generic `no_certificate_found`. Ties keep the earlier format.
For example, trying PEM after JKS preserves `bad_passphrase` for a JKS
file with an incorrect password.

| Reason | Emitted by | Cause |
| --- | --- | --- |
| `bad_pem` | PEM parser | Malformed certificate envelope or certificate data. Later valid blocks are still exported |
| `bad_crl` | PEM parser | Malformed `X509 CRL` envelope or revocation list data, or more data after the CRL inside the block. A readable CRL is still exported |
| `bad_der` | DER parser | Neither a certificate nor a CRL, or more data after a CRL. A readable CRL is still exported |
| `no_certificate_found` | PEM, DER, PKCS#12 or JKS parser | No certificate or CRL found, including PEM files containing only keys and valid empty truststores |
| `bad_pkcs12` | any source running the PKCS#12 parser (file with `formats: [pkcs12]`, kube-secret / kube-configmap with `format: pkcs12`) | PKCS#12 archive malformed or uses an unsupported algorithm |
| `bad_jks` | any source running the JKS parser (file with `formats: [jks]`, kube-secret / kube-configmap with `format: jks`) | JKS / JCEKS archive malformed or magic bytes not recognised |
| `bad_passphrase` | PKCS#12, JKS or JCEKS | Passphrase missing, incorrect or unsupported by the decoder |
| `read_failed` | `file`, `kubeconfig`, `kube-secret` | File read failed, or a failed passphrase Secret GET left a keystore without a usable result |
| `permission_denied` | `file` | Permission denied while listing a directory, accessing a file or resolving a symlink |
| `not_found` | `file` | A path was missing during traversal or disappeared before the read |
| `broken_symlink` | `file` | Symlink target is missing or unreachable for a reason other than permissions |
| `out_of_scope_symlink` | `file` | A link in the target chain points outside the configured mounts |
| `walk_error` | `file` | Other filesystem traversal failure |
| `decode_failed` | `kubeconfig` | Base64 decoding of an embedded `(client-)?certificate-data` field failed |

#### Transport-level (Kubernetes API)

All Kubernetes clients in one exporter share the synthetic labels
`source_kind="kubernetes"` and `source_name="kube-api"`. The first
response matching a reason below creates its counter. See the
[first-sample limitation](#x509_source_errors_total).

| Reason | Cause |
| --- | --- |
| `rate_limited` | HTTP 429 — the apiserver is throttling client-go (typically because the configured `rateLimit.qps` is too high or the apiserver is overloaded) |
| `http_401` | Unauthorized — token expired or service-account RBAC missing |
| `http_403` | Forbidden — RBAC denies the verb on the resource |
| `http_5xx` (where `xx` is the actual code: `http_500`, `http_502`, `http_503`, …) | Any 5xx response — the apiserver hit an internal error or its etcd backend is unreachable. Filter with `reason=~"http_5.."` in PromQL to catch all of them at once |

### Source kinds

| `source_kind` | YAML `kind:` | What it watches | Where it shows up |
| --- | --- | --- | --- |
| `file` | `file` | Files and directories on the exporter's filesystem | All metrics carrying `source_kind` |
| `kubeconfig` | `kubeconfig` | One or more kubeconfig YAML documents | All metrics carrying `source_kind` |
| `kube-secret` | `kubernetes` (Secret rules) | Kubernetes Secrets | Bundle, error and collision metrics |
| `kube-configmap` | `kubernetes` (ConfigMap rules) | Kubernetes ConfigMaps | Bundle, error and collision metrics |
| `kube-cabundle` | `cabundle` | Inline `caBundle` fields on admission, API-aggregation and CRD conversion webhook resources | Bundle, error and collision metrics |
| `kubernetes` | `kubernetes` | Secret and ConfigMap collection | `x509_source_up` |
| `cabundle` | `cabundle` | CA bundle informer sync and WATCH health | `x509_source_up` |
| `kubernetes` | (none — synthetic) | Transport layer (client-go HTTP round-trips) | `x509_source_errors_total` with `source_name="kube-api"` (see [transport-level reasons](#transport-level-kubernetes-api)) |

### Cardinality budget

The [common label set](#common-labels-per-certificate-metrics) includes
one slot per exposed Secret, ConfigMap or CA bundle label. When
`source_name` is enabled, the same certificate observed by two sources
produces a separate series for each source.

Total active series ≈ **(certs in scope) × (per-cert metrics enabled)**.
Worked example for a Kubernetes cluster with 5 000 watched certs and
the default config (`exposeExpired` on, the others off):

- 5 000 × 2 = 10 000 series for `x509_cert_not_after` + `x509_cert_expired`.
- ~30 series total across the per-source / health / diagnostic
  families.

Levers to bring this down, in order of impact:

1. **Narrow scope at the source.** `secrets.includeLabels`,
   `excludeNamespaces`, file globs that don't `**`-recurse — the metric
   isn't emitted at all, which beats every PromQL filter.
2. **Drop one or both per-cert gauges you don't query.**
   `metrics.exposeExpired: false` halves the per-cert series count
   if you alert only on `not_after - time()`. `exposeRelative: false`
   (the default) is already saving you 2× another duplication.
3. **Trim the DN field set** with `exposeSubjectFields` /
   `exposeIssuerFields`. This doesn't reduce series count (each cert
   still produces one series), but it reduces the per-series label
   payload — relevant if Prometheus's WAL or remote-write throughput
   is the bottleneck rather than series count.
4. **Skip `secret_label_*` / `configmap_label_*`** if your Secret
   labels include high-churn values (build IDs, timestamps). They
   don't multiply cardinality directly but a Secret label that
   changes between scrapes will leave behind stale series until
   they fall out of retention.

If your Prometheus is groaning under the cert load, attack lever #1
first.
