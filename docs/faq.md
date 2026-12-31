# FAQ

- [Why expose `not_after` rather than a remaining duration?](#why-expose-not_after-rather-than-a-remaining-duration)
- [How do I detect that the exporter has stopped seeing my certs?](#how-do-i-detect-that-the-exporter-has-stopped-seeing-my-certs)
- [Does the exporter read or store private keys?](#does-the-exporter-read-or-store-private-keys)
- [How do Kubernetes passphrase rotations work?](#how-do-kubernetes-passphrase-rotations-work)
- [How do I select all Kubernetes names or keys?](#how-do-i-select-all-kubernetes-names-or-keys)
- [Which certificate and passphrase encodings work?](#which-certificate-and-passphrase-encodings-work)
- [What's the memory footprint? How many certs can it handle?](#whats-the-memory-footprint-how-many-certs-can-it-handle)
- [How do I keep label cardinality under control?](#how-do-i-keep-label-cardinality-under-control)
- [Can I run multiple replicas?](#can-i-run-multiple-replicas)
- [Which cluster does the exporter connect to?](#which-cluster-does-the-exporter-connect-to)
- [How do I monitor a non-Kubernetes host?](#how-do-i-monitor-a-non-kubernetes-host)

## Why expose `not_after` rather than a remaining duration?

Because constant values store and query best in Prometheus, and because
doing the math in PromQL keeps the result accurate down to scrape time
rather than baking in stale "minutes-ago" values:

```promql
(x509_cert_not_after - time()) / 86400   # days remaining, exact at query time
```

The TSDB's chunk encoding compresses runs of identical samples into a
near-zero footprint. A relative-duration gauge would change every
scrape (`-15s`, `-30s`, `-45s`, …), defeating that compression and
inflating disk usage on long-retained data.

For backends that lack timestamp arithmetic (Datadog scraping
`/metrics`, OTLP collectors with restrictive transforms, etc.),
`metrics.exposeRelative: true` adds two extra gauges,
`x509_cert_expires_in_seconds` and `x509_cert_valid_since_seconds`,
that ship the relative durations precomputed. They cost roughly 2× the
storage of the absolute series, so leave them off unless you actually
consume them.

## How do I detect that the exporter has stopped seeing my certs?

Check these three signals. The chart includes alerts for source health
and repeated errors. Use the bundle count to investigate inventory changes.

```promql
# 1. The source is starting, reconnecting or failing to collect
x509_source_up == 0

# 2. The source produces errors (parse failures, API errors, missing files)
increase(x509_source_errors_total[15m]) > 0

# 3. The set of bundles in scope shrank — a cert was renamed,
#    relabelled out of scope, or its file disappeared
delta(x509_source_bundles[15m]) < 0
```

The [source health gauge](metrics.md#x509_source_up) starts at zero.
An initial scan or a Kubernetes watch reconnection can take time. The
chart waits five minutes before firing `SourceDown`. The `/readyz`
endpoint records completion of the initial sync and stays ready during
later collection failures.

An empty inventory can be healthy. For example, a label change can
move a Secret out of scope and reduce the bundle count without an error.

## Does the exporter read or store private keys?

The exporter reads the source bytes, which may include private keys.
It exports certificate and CRL metadata only. The
[PEM parser](../pkg/cert/pem) skips private key blocks. The JKS and
JCEKS parser skips encrypted keys and reads the certificate chains.
The PKCS#12 decoder may decrypt a key while extracting a chain. The
exporter discards that key and keeps only the certificates.

What the exporter needs to function:

- Read access on the certificate-bearing resources (Kubernetes RBAC
  for `secrets`/`configmaps`, filesystem permissions for files).
- Read access on the passphrase carrier for PKCS#12, JKS or JCEKS — the
  sibling Secret key, an external file, or another Secret referenced
  by `passphraseSecretRef`.

The exporter never connects to a service to verify its certificate,
re-signs a certificate or writes back to its sources. In Kubernetes
mode it uses LIST and WATCH to read objects and GET to read referenced
Secrets.

## How do Kubernetes passphrase rotations work?

With `passphraseKey`, updating the keystore Secret triggers a new parse.
With `passphraseSecretRef`, the exporter also follows changes to the
referenced Secret. A WATCH event triggers a GET of that reference.
The exporter shares this GET across all dependents. A new resource
version or a deletion triggers a name-scoped LIST for each affected
keystore Secret, using the original selectors. The exporter handles WATCH events
between those requests. API rate limits and the number of dependents
affect how long a rotation takes. The dependency index keeps names,
versions and fingerprints of the keystore bytes. It never caches Secret
contents. A reference to the keystore Secret itself uses the same
snapshot as the keystore.

If the namespace, type or labels place the reference outside the
WATCH, its changes are picked up when the keystore itself changes or
at the next full LIST. There is no separate polling loop. The default
resync interval is one hour. Set `refreshInterval: 0s` on a Kubernetes
source to disable the timer. Reconnects and newly selected namespaces
still trigger re-lists. With the timer off and the WATCH uninterrupted,
a rotation outside that WATCH can remain invisible indefinitely.

If a GET fails temporarily, the exporter keeps the last successful
result for each unchanged keystore and updates its exposed Secret labels.
New or changed keys without a successful fallback report `read_failed`.
Removed keys disappear and other keys can still rotate.
The exporter batches failed lookups for
one delayed retry through the existing WATCH worker, even with
`refreshInterval: 0s`. A failed name-scoped LIST also gets one retry.
If the retry fails, recovery waits for the next relevant event or full
LIST. A missing Secret or key follows the usual `tryEmptyPassphrase`
and `bad_passphrase` rules.

## How do I select all Kubernetes names or keys?

In the exporter YAML, use `include: ["*"]` for all names and
`keyPatterns: [".*"]` for all data keys. When upgrading, check active
namespace, Secret, ConfigMap and caBundle name filters and key patterns
for empty or whitespace-only entries. These now fail validation because
an empty namespace can select the entire cluster and an empty regular
expression matches every key.

Empty lists keep their existing meaning. For example, `include: []`
allows every name subject to exclusions, and `keyPatterns: []` selects
no keys for that rule. A Kubernetes source still needs at least one key
pattern across all its Secret and ConfigMap rules.

Use `includeLabels: []` and `excludeLabels: []` to leave labels
unrestricted. Blank entries in active label filters now fail startup.
For namespace labels, the exporter accepts a key (any value) or
`key=value`. For example, `team=` matches an explicitly empty label and
skips objects without that label. For Secrets and CA bundles, the
exporter validates the combined selector with the Kubernetes parser.
You can keep expressions such as `includeLabels: ["env in (prod,qa)"]`.
Invalid active selectors prevent startup of the whole exporter. Fix
the reported source before restarting it.

## Which certificate and passphrase encodings work?

- **PEM and DER**. A `CERTIFICATE` block or a raw DER certificate file
  must contain exactly one certificate. OpenSSL `TRUSTED CERTIFICATE`
  blocks can also contain one `X509_CERT_AUX` structure. The exporter
  checks its format and ignores local trust settings. These settings
  do not change certificate identity in metrics.
- **JKS and JCEKS**. Supply Unicode passphrases as UTF-8. The exporter
  converts them to Java's UTF-16 code units, including surrogate pairs.
  If a file or Secret contains invalid UTF-8, the exporter retains the
  legacy behaviour of treating every byte as a separate code unit.
- **PKCS#12**. The Go decoder supports passphrases in the Unicode Basic
  Multilingual Plane (UCS-2). OpenSSL also accepts characters outside
  that range, such as 😀. With such a passphrase the exporter reports
  [`bad_passphrase`](metrics.md#x509_pkcs12_passphrase_failures_total)
  unless `tryEmptyPassphrase` is enabled and the empty passphrase works.

## What's the memory footprint? How many certs can it handle?

Two distinct workloads, two distinct sizing rules.

**Cluster-wide Kubernetes mode** — the chart's `secretsExporter`.
The exporter caches neither Secret nor ConfigMap objects. It pages
through the API (LIST + WATCH)
and processes each batch inline, so peak memory during the initial
sync is bounded by `pageSize × average object size`, not by the
total count in scope. Between scrapes it keeps only the values that
the metrics export, a few KiB per certificate. A scrape builds all
series in memory. It sets the peak, unless the objects are very large.

The page size is tunable via the chart's `secretsExporter.listPageSize`
value (or `sources[].listPageSize` in the YAML config). By default (`0`)
a LIST starts with pages of 10 objects, because an object can have 1 MiB
and a page needs up to three times its size in memory. The pages grow to
50 objects during the first 5,000, because each page costs the API server
more in a large cluster. Raise the value (e.g. `200`) to reduce this cost
if your objects are small.

For each source, the exporter requests one page of Secrets and one of
ConfigMaps at a time. By default it sends at most 20 requests per second,
with bursts of up to 30. In a test cluster, reading 10,000 Secrets took 17
seconds and hardly slowed down other clients. To change the limit, enable
`secretsExporter.kubeApiRateLimits`. If `listPageSize` is `0`, all pages
then have 50 objects.

Server-side filtering still matters because every object the API
server returns has to be parsed, even if most are quickly discarded:

- **Automatic Secret type filter** — when every `secretTypes` entry
  shares the same `type` (e.g. `kubernetes.io/tls`), the exporter
  appends a server-side `fieldSelector=type=...`. This is automatic
  and dramatically reduces the API payload on clusters with many
  Helm release secrets, ServiceAccount tokens, or docker configs.
- A single literal `namespaces.include` entry scopes requests to that
  namespace if there are no namespace exclusions or namespace label
  filters. Otherwise, requests are cluster-wide. The exporter applies
  name patterns locally and watches namespaces for label changes when
  namespace label filters are configured.
- The API server applies `secrets.includeLabels` and
  `secrets.excludeLabels` via `labelSelector`. The exporter checks
  Secret and ConfigMap name patterns locally.
- A focused `secretTypes` list — narrows the per-object work the
  exporter performs after the LIST returns.

The chart's defaults (`20 Mi` request / `150 Mi` limit) hold about
15,000 certificates. In tests with one certificate per Secret, memory
peaked at about 20 MiB for 1,000 certificates, 65 MiB for 5,000 and
120 MiB for 10,000, scrapes included. Long names, exposed labels and
optional metrics need more. Several Prometheus replicas add little, because
the exporter collects for one request at a time and keeps each answer
compressed until it is sent. Tighten filters first if the bottleneck is
API server load rather than memory.

The exporter never leaves out certificates to save memory. If its limit
is too low, Kubernetes kills the container (`OOMKilled`) and restarts it.
Raise the limit in that case. On a shared cluster, anyone who can create
Secrets in a watched namespace can cause the same with thousands of
certificates. Exclude such namespaces with
`secretsExporter.excludeNamespaces`, or watch them with another release.

**Per-node hostPath mode** — the
`hostPathsExporter.daemonSets.<name>` entries. Just the exported values
in memory. The chart's defaults (`20 Mi` / `40 Mi`) hold hundreds of
node-local certs comfortably.

In both modes, `x509_source_bundles` is the operational load metric:

```promql
sum by (source_kind, source_name) (x509_source_bundles)
```

Watch this curve over a week before raising memory limits — bundles
fluctuate as Secrets get rotated and cert-manager Orders churn. CPU
sits idle in steady state; the only spike-prone phase is the initial
LIST at pod boot, which scales linearly with the number of objects
returned by the API server (after server-side selectors apply) and
typically completes in seconds.

## How do I keep label cardinality under control?

Per-certificate metrics carry a wide label set
([full schema](./metrics.md#common-labels-per-certificate-metrics)).
Cardinality is the product of:

- the number of distinct certificates in scope (one series per cert),
- the number of distinct values for `subject_*` and `issuer_*` fields
  (a sprawling chain set inflates this),
- the optional `secret_label_*` / `configmap_label_*` exposed via
  `metrics.exposeSecretLabels` / `exposeConfigMapLabels`.

Knobs that genuinely cut cardinality:

- `metrics.exposeSubjectFields: ["CN"]` — keep only the Common Name in
  the subject DN, drop `C/ST/L/O/OU`. Same for `exposeIssuerFields`.
  Often halves the per-series label width.
- `metrics.trimPathComponents: <n>` — drop the first *n* directory
  components from `filename`/`filepath`, useful when watching deeply
  nested PKI trees.
- Tighter `secrets.includeLabels` / namespace selectors — fewer
  bundles in scope, fewer series.

Don't expose `secret_label_*` for labels with high-cardinality values
(commit SHAs, timestamps, request IDs). Each distinct value adds a
full series.

## Can I run multiple replicas?

Yes — the chart's `replicas` value defaults to `1` but is safe to
raise. There is **no leader election**: every replica runs its own
LIST + WATCH against `kube-apiserver`, parses its own bundles, and
serves its own `/metrics`. Prometheus's `honor_labels: false` and
standard `instance` relabeling deduplicates the resulting series
naturally.

The HA cost is RAM and API-server load: `N` replicas means `N`
parallel watch streams plus `N` copies of the exported values in memory.
[Server-side filtering](#how-do-i-keep-label-cardinality-under-control)
is the same lever as for sizing a single replica — the cost is
per-replica, but each replica still benefits from the same selector
narrowing.

## Which cluster does the exporter connect to?

Each `kubernetes` or `cabundle` source can set `kubeconfig` to a single
file. That file takes precedence over `KUBECONFIG`. To select different
clusters, give each source its own file and a unique name.

Otherwise a non-empty `KUBECONFIG` selects one file or a list of files,
separated by `:` on Unix or `;` on Windows. The Kubernetes client merges
the list in order and uses the resulting current context. For example,
`KUBECONFIG=/etc/kube/contexts:/etc/kube/clusters` can select a context
from the first file whose cluster is defined in the second. Relative
paths resolve from the file defining them. If this list cannot select
a cluster, startup fails.

With neither setting, the exporter tries the in-cluster ServiceAccount,
then `$HOME/.kube/config`.

## How do I monitor a non-Kubernetes host?

Run the binary directly with only `file` or `kubeconfig` sources. Both
read certificates from disk without connecting to a Kubernetes API.

```yaml
# /etc/x509-exporter.yaml
server:
  listen: :9793
sources:
  - kind: file
    name: host-pki
    paths:
      - /etc/ssl/certs/*.pem
      - /etc/letsencrypt/live/*/fullchain.pem
    refreshInterval: 1m
```

```sh
x509-certificate-exporter --config /etc/x509-exporter.yaml
```

Without `--config`, the exporter looks for `x509-certificate-exporter/config.yaml`
under `$XDG_CONFIG_HOME` (or `$HOME/.config` if unset or empty), then
under `/etc`. A missing file lets the search continue. Other filesystem
errors stop startup, even when CLI flags also specify sources.

File and kubeconfig sources inherit `cache.filePoll.interval` (default
`30s`) when their `refreshInterval` is omitted or zero. The exporter
rejects negative values for either setting. Only Kubernetes watches use
an explicit `0s` to disable periodic re-lists.

With the default `cache.filePoll.skipUnchanged: true`, the exporter
compares modification time, size and mode between polls. On Unix it
also checks device, inode, owner, group and status change time (`ctime`).
These checks use the metadata already collected for the watched path
and, for a symlink, its final target. The next poll retries the read
when it detects any of these changes:

- a certbot renewal, which atomically swaps the
  `live/<domain>/fullchain.pem` symlink onto a new
  `archive/<domain>/fullchainN.pem` target;
- a kubelet update of a ConfigMap, Secret or projected volume, which
  swaps the volume's inner `..data` symlink and leaves the watched
  `<key>` link untouched;
- a file rewritten in place or replaced by a rename,
- a change in permissions that may affect access to the file.

On Unix, a change in `ctime` also detects a same-size in-place rewrite
that preserves `mtime`. If your filesystem can report identical metadata
across writes, set `cache.filePoll.skipUnchanged: false` in the exporter
configuration to read every file on every poll.

A ConfigMap or Secret key mounted with `subPath` never receives updates
(a Kubernetes limitation): the exporter keeps seeing the original
certificate until the pod restarts. Mount the whole volume instead.

Typical systemd unit:

```ini
[Unit]
Description=X.509 certificate exporter
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/x509-certificate-exporter --config /etc/x509-exporter.yaml
DynamicUser=true
ReadOnlyPaths=/etc/ssl /etc/letsencrypt
ProtectSystem=strict
ProtectHome=true
NoNewPrivileges=true
RestrictNamespaces=true
SystemCallFilter=@system-service
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

For socket activation on Linux, set `server.systemdSocket: true` in the
exporter configuration or add `--web.systemd-socket` to `ExecStart`.
Give the socket and service units the same base name (for example,
`x509-certificate-exporter.socket` and `x509-certificate-exporter.service`).
Enable and start the socket unit so that systemd starts the service on
the first connection.

```ini
[Socket]
ListenStream=9793

[Install]
WantedBy=sockets.target
```

With activation enabled, the main HTTP server uses the listeners passed
by systemd and ignores `server.listen`. Startup fails if no listener is
passed. A separate `server.probeListen` still binds its own address.
Leave activation disabled for an ordinary service like the one above.
