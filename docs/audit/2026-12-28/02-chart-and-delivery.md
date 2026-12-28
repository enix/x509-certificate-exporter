# Helm, monitoring and delivery

The key distinction is between the values accepted by Helm, the configuration the executable receives and the state an existing installation would carry into an upgrade. Delivery findings start at [D01](#delivery-and-release-workflows).

## Helm and monitoring

Helm 4.3.3 passed chart lint and all 208 example, schema and render cases.
A local driver ran the tag's Go manifest checks, including all 13 watch paths
and three rollout changes. Both shipped alert suites passed with promtool
3.17.0. These additional renders did not exercise admission, a connected upgrade,
an Operator scrape or a Grafana session. The [separate k3d run](03-test-coverage.md) used the project's own scenarios. The additional tests below
compare the rendered resources with their consumers.

### H01 · P2 · A packaged version can hide immutable field changes

Only a packaged version on the first existing resource can decide cleanup
for every enabled resource. In that case the loop exits even when both
comparisons reject a prerelease. If the first existing resource has version
`0.0.0` or no recognized version, the loop instead checks ownership and
immutable fields individually for resources with recognized versions.
See [chart/templates/_helpers.tpl:570](../../../chart/templates/_helpers.tpl#L570)
and [chart/templates/_helpers.tpl:527](../../../chart/templates/_helpers.tpl#L527).
The resulting list controls the
[hook command](../../../chart/templates/migrations/pre-upgrade.yaml#L107).

**Reproduction.** We packaged seven historical chart trees locally with
`--version` and `--app-version` set from their tags, omitting the leading
`v`. The v3 charts live in `deploy/charts/x509-certificate-exporter`.
We used `fullnameOverride=sample` and one `node` DaemonSet watching
`/etc/ca.crt`. Following
[test/render/migration-source.yaml:12](../../../test/render/migration-source.yaml#L12),
we supplied Helm ownership annotations and a synthetic IP for regular
Services, substituted the rendered objects for `migration.lookup` and ran
the RC's `migration.tasks` with `IsUpgrade=true`. The comparison covers
Service headlessness and controller selectors.

| Previous layout | Fields requiring recreation | RC deletion plan |
| --- | --- | --- |
| 3.19.0-beta.1 | Service, Deployment, DaemonSet | None |
| 3.19.1 | All three | All three |
| 3.20.0-beta.3 | Service | None |
| 3.21.0 | Service | All three |
| 4.0.0-alpha.3 | None | None |
| 4.0.0 | None | DaemonSet |
| 4.2.7 | None | None |
| 4.2.7 Service with 3.19.1 controllers | Deployment, DaemonSet | None |
| 3.19.1 Service with 4.2.7 controllers | Service | All three |

This strengthens the old H6 evidence. An upgrade from the two beta layouts
can encounter an immutable-field rejection. The mixed rows model a partial
upgrade. The broad stable-v3 cleanup is
[documented](../../../docs/migration-v3-to-v4.md#L242) and can replace
compatible Pods. The table measures the plan only. It establishes neither
historical registry availability nor an observed outage.

**Repair and regression.** Use the existing ownership and immutable-field
comparison on each recognized resource, including packaged versions. Retain
any additional version-specific recreation only where the historical layout
requires it. Assert the exact Job arguments and matching Role rules for
both mixed orders, a foreign-owned sibling, both betas and an unchanged RC.

### H02 · P2 · Deployment flags can undo the proxy listener setting

With `rbacProxy.enabled=true`, both generated configurations use
`127.0.0.1:9091`. We added a legacy listen-address override in
`secretsExporter.extraArgs` for the same port with an empty host. Helm
accepted it. Feeding the rendered arguments and configuration into Kong
and `loadConfig` changed the effective Deployment address to `:9091`.
The sidecar still forwards to loopback. The upstream can therefore be
reachable outside the Pod where networking permits it. This requires an
operator-supplied override. We tested configuration resolution only.

The chart appends flags at
[chart/templates/deployment.yaml:102](../../../chart/templates/deployment.yaml#L102).
The CLI passes them to
[internal/config/config.go:571](../../../internal/config/config.go#L571)
after reading the chart's YAML. The
[port checks](../../../chart/templates/_helpers.tpl#L29) see only Helm values.
Separately, [host networking](../../../chart/templates/daemonset.yaml#L164)
makes loopback node-local, so the proxy's
[sole-client claim](../../../chart/values.yaml#L1268) needs qualification.

**Repair and regression.** Reserve the main and probe listener flags for
the chart in proxy mode or validate the effective settings at startup.
Exercise the long and short flag forms, split values, alternate config
files and the default path. Check both the bind address and the sidecar's
destination after CLI processing.

### H03 · P2 · A second Secret watch ignores the first watch's filters

**Reproduced with the CLI.** Set `secretsExporter.includeNamespaces: [team]`
and retain `extraArgs: [--watch-kube-secrets]` in the same block.
The effective configuration contains `cluster-secrets` scoped to `team`
and a second `cli-kube` TLS source with no namespace, Secret name or label
filters. The
[legacy flag](../../../internal/config/config.go#L605) appends a source.
[cmd/x509-certificate-exporter/main.go:750](../../../cmd/x509-certificate-exporter/main.go#L750)
maps absent namespace rules to cluster scope. The chart grants
[cluster-wide list and watch](../../../chart/templates/clusterrole.yaml#L40).

A user retaining the enable flag during migration can collect TLS
observations outside the configured team and duplicate observations
inside it. Actual scope depends on the ServiceAccount. No Kubernetes
requests were sent.

**Repair and regression.** Reject or explicitly opt into the additional
unfiltered watch when YAML collection is enabled. Document its independent
scope. Test the effective source list and fake-client request namespaces
for a restricted YAML source, the flag alone and an explicit false flag.

### H04 · P2 · An initial keystore failure can remain silent

The new zero hold fixes the single increment **after** a baseline in
[test/render/prometheus-alerts.test.yml:6](../../../test/render/prometheus-alerts.test.yml#L6).
The rule still uses
[`increase` over 15 minutes](../../../chart/templates/prometheusrule.yaml#L93).
The process starts sources
[before serving HTTP](../../../cmd/x509-certificate-exporter/main.go#L218).
A failed decode can increment the
[passphrase counter](../../../pkg/registry/registry.go#L337) before the
first scrape. A running Kubernetes watch can remain
[healthy](../../../pkg/source/k8s/k8s.go#L502) throughout.

**Reproduced with promtool.** Against all 14 default rules, we supplied
one-minute samples `1+0x30` for `x509_pkcs12_passphrase_failures_total`,
`x509_source_errors_total{reason="bad_passphrase"}` and `x509_source_up`
for the same source. `ALERTS` was empty at every minute from 0 through
30. There was no later retry in the trace. A subsequent increment can
alert. The default chart also disables
[per-item error gauges](../../../chart/values.yaml#L120).

**Repair and regression.** Distinguish an observed failure event from
an unresolved decode failure. If operators need the latter, expose the
current count of unreadable keystores per source and clear it on recovery
or removal. Test initial failure, recovery, a failed rotation after a
baseline and a restart with an unchanged bad passphrase for both formats.

### H05 · P2 · Per-DaemonSet mistakes can silently select the wrong files

The [override schema](../../../chart/values.yaml#L744) constrains five
fields and accepts arbitrary siblings. With global
`watchFiles: [/etc/global.pem]` and a local
`daemonSets.nodes.watchFile: [/etc/local.pem]`, Helm succeeded and the
only generated scan was for `global.pem`. The unknown singular key is
ignored during [inheritance](../../../chart/templates/_helpers.tpl#L449).
A mapping such as `watchFiles: {first: /etc/file.crt}` also rendered as
a list of watches because the template ranges over its values.

**Repair and regression.** Enumerate supported override keys and reuse
the shared array and item schemas. Keep Kubernetes pass-through objects
open at their documented boundaries. Test misspellings, non-list
overrides and explicit empty lists alongside a nonempty inherited list.
Check which paths were selected, including which ones disappeared.

### H06 · P2 · Host path normalization can select the node root

The [glob guard](../../../chart/templates/_helpers.tpl#L402) rejected
`watchDirectories: ["/*.crt"]`. In separate renders,
`watchFiles: [/ca.pem]`, `watchKubeconfFiles: [/client.conf]`,
`watchDirectories: [/etc/pki/../..]` and an extension rule with
`directory: /` each emitted a read-only `hostPath.path: /` and a source
mapping from `/`. The chart checks the file itself before taking its
[parent](../../../chart/templates/_helpers.tpl#L453) and then mounts
[each computed root](../../../chart/templates/daemonset.yaml#L173).

The Pod would receive the whole host tree for a nominally narrow scan.
The scan pattern still controls discovery. Actual file access depends on
node permissions and admission policy. No host tree was mounted.

**Repair and regression.** Check the final normalized mount roots for
every watch mode. Require explicit consent for the node root if it must
remain supported. Test direct and normalized spellings for all four
modes and confirm ordinary nested paths still share read-only mounts.

### Other verified boundaries

| ID | Reproduction and consequence | Repair and regression |
| --- | --- | --- |
| H07 · P3 | The [nonblank checks](../../../chart/templates/validate-sources.yaml#L50) accepted `includeNamespaces: ["team-["]`, `includeLabels: ["team=bad label"]` and Secret `keyPatterns: ["*.crt"]` separately. The [Go loader](../../../internal/config/config.go#L529), [selector parser](../../../internal/config/label_filters.go#L35) or [rule builder](../../../cmd/x509-certificate-exporter/main.go#L538) rejected them. Four more rendered file inputs failed [glob compilation](../../../pkg/fileglob/fileglob.go#L88), including a literal parent `/etc/abc{1}/ca.crt` and extension `[crt`. These inputs can stop startup. | Add an offline validation path using the actual Go parsers for nested configuration. Keep a negative corpus for names, selectors, key regexes and each file-watch form. Document the unsupported literal characters. |
| H08 · P3 | [DaemonSet keys](../../../chart/templates/daemonset.yaml#L19) feed both resource names and component labels. The Kubernetes validators rejected `control_plane` in the resulting names and a 59-letter key in the 64-byte component label. The strict client decoder also rejected a boolean local `podExtraLabels.onsite` and [replicas](../../../chart/values.yaml#L179) of 2147483648. Helm accepted each input. | Validate the composed names and labels, reuse the string-map schema and cap replicas at the signed 32-bit maximum. Cover the 58/59 character boundary, empty keys, booleans and both integer limits. |
| H09 · P3 | The [packager](../../../scripts/package-chart.py#L47) accepts a 58-letter chart name. For this RC the [63-byte truncation](../../../chart/templates/_helpers.tpl#L98) produced a `helm.sh/chart` ending in `-4.3.`. Kubernetes label validation failed on all six registered resources in the default render. With 56 letters the [migration reader](../../../chart/templates/_helpers.tpl#L499) returned the stable-looking `4.3.0` for this RC, and with 59 it returned nothing. | Preserve a valid, bounded display label and store the complete version separately for migrations. Test packaged prereleases at truncation boundaries and validate every generated label. |
| H10 · P3 | [Hold-time validation](../../../chart/values.yaml#L1115) checks unit ordering. `prometheusRules.alertForOverrides.SourceDown: 293y` rendered, then promtool rejected the rule file with `duration out of range`. | Reuse the [duration limit check](../../../chart/templates/_helpers.tpl#L287) for active hold overrides. Test values around the limit and composite durations with promtool. |

## Recheck of the October Helm findings

The identifiers in this table refer to the
[earlier report](../2026-10-23/02-chart-and-delivery.md).

| Earlier ID | Evidence on this candidate |
| --- | --- |
| H1, H10 | Both workloads defaulted to [loopback](../../../chart/templates/_helpers.tpl#L58) in proxy mode. The listener-conflict fixtures passed. H02 above covers the separate CLI path. |
| H2, H3 | A global directory watch and two extension filters on `/etc/pki` rendered three patterns and one [shared mount](../../../chart/templates/_helpers.tpl#L468). The per-DaemonSet alignment test passed. |
| H4, H5 | [HTTPS and trust selection](../../../chart/templates/_monitor.tpl#L60) and [separate probe handlers](../../../chart/templates/_probes.tpl#L24) passed the scoped manifest checks. Live trust reload and container restarts remain unverified. |
| H6 | The historical comparison in H01 identifies incompatible beta layouts and a separate mixed-version case. |
| H7 | The dashboard now [groups by target](../../../chart/grafana-dashboards/x509-certificate-exporter.json#L131). One target with four positive error reasons counted as one reporting exporter and one exporter with errors. All 39 expressions in each of two renders passed promtool syntax checks after substituting variables. Nine numerical assertions passed per render. |
| H8 | A post-baseline increment now fires immediately for both formats. H04 covers the missing baseline. |
| H9 | [Explicit renewal](../../../chart/templates/rbacproxy-tls.secret.yaml#L11) is available. The [documented default](../../../chart/README.md.gotmpl#L568) still retains an existing pair after expiry. Operators must schedule renewal or manage the Secret externally. |
| H11 | [Inline TLS and Basic authentication](../../../chart/templates/validate-sources.yaml#L61) are rejected behind the proxy. The external Secret case remains an [operator responsibility](../../../chart/README.md.gotmpl#L532). |
| H12, H13 | The version-reader fixture handled an ordinary custom name. We locally packaged `audit-name` with `IMAGE_NAME=audit-exporter`. Both workloads selected `quay.io/enix/audit-exporter:4.3.0-rc.1`, and the [schema and README](../../../scripts/package-chart.py#L25) agreed. H09 covers long names. No package was published. |

## Delivery and release workflows

The [tag planner](../../../.github/release/plan.mjs#L167) checks promotion consistency. [The tag job](../../../.github/workflows/tag.yaml#L110) verifies the candidate and checks for a successful build before promotion. The [release workflow](../../../.github/workflows/release.yaml#L67) now calls security, lint and tests, including E2E. These close much of the earlier D1 gap. The following observations concern other boundaries. No project release job was dispatched.

### D01 · P2 · Optional logins leave mandatory publication targets

**Workflow inspection.** The [settings check](../../../.github/workflows/release.yaml#L106) requires `IMAGE_NAME`. The [login steps](../../../.github/workflows/release.yaml#L161) skip Quay or Docker Hub if the respective token is absent. Both [scratch](../../../.goreleaser.yaml#L176) and [BusyBox](../../../.goreleaser.yaml#L218) still publish to all three registries. A runner lacking one credential pair can therefore attempt a push it cannot complete. Other artifacts may already have been uploaded, and [the chart depends on the image job](../../../.github/workflows/release.yaml#L248). The audit did not inspect any real registry settings.

**Repair and regression.** Require both username/token pairs in a preflight before publication, or derive image targets from an explicit supported registry set. Keep the packaged chart's default registry and platform SBOM expectations aligned. Exercise all missing-pair combinations against a publication plan without network writes.

### D02 · P2 · The documented provenance level exceeds the workflow evidence

**Workflow and guidance review.** [The archive build](../../../.github/workflows/release.yaml#L190) and [attestation from checksums](../../../.github/workflows/release.yaml#L224) run inside the same [GoReleaser job](../../../.github/workflows/release.yaml#L90). The reusable validation jobs do not build those archives. [GitHub's guidance on SLSA levels](https://docs.github.com/en/actions/concepts/security/artifact-attestations#slsa-levels-for-artifact-attestations) describes artifact attestations alone as Build Level 2 and identifies isolation through vetted reusable build instructions as a path to Level 3. This repository does not establish that additional boundary. This review did not certify any release or verify a published attestation.

**Repair and regression.** State exactly which artifacts carry provenance and how to verify the producing repository, workflow and ref. Align the [badge](../../../README.md#L12), [binary description](../../../README.md#L143), [policy](../../../SECURITY.md#L43), [verification guide](../../../docs/hardening.md#L101), [guarantees](../../../docs/hardening.md#L115), [comparison](../../../docs/hardening.md#L141) and [workflow comment](../../../.github/workflows/release.yaml#L224). If Level 3 is a goal, document the builder boundary and check it against the stated standard before restoring the claim. Test the verification instructions on an approved archive, including a mismatched tag as a negative control.

### D03 · P2 · Dependency scans omit the Dagger module

**Observed and traced.** In `task security`, Trivy's dependency table showed the root `go.mod` and `.github/release/package-lock.json`. [The shared source filter](../../../dagger/main.go#L22) removes `dagger/`. Both [govulncheck](../../../dagger/security.go#L45) and [Trivy](../../../dagger/security.go#L109) use that source. Root `./...` would also stop at the [second Go module](../../../dagger/go.mod#L1). PR filters select [govulncheck](../../../.github/workflows/security.yaml#L46) and [Trivy](../../../.github/workflows/security.yaml#L60) for `dagger/**` changes, which can obscure this difference in scope. [Gitleaks](../../../dagger/security.go#L19) retains those files and [the separate test job](../../../.github/workflows/test.yaml#L166) compiles the module.

**Repair and regression.** Give dependency scanning an input including both module manifests and run Go reachability checks from each module root. Keep the filtered source for checks that benefit from its caching. Record which modules each check visits. Verify scope with a harmless change limited to `dagger/go.mod`. This finding concerns coverage only.

### D04 · P3 · A draft retry can dispatch a release that will fail its draft check

**Reproduced offline.** The workflow [resumes a draft](../../../.github/workflows/tag.yaml#L177) by tag, title and draft status. The [consumer](../../../.github/workflows/release.yaml#L142) also requires the matching prerelease flag and nonblank notes. The latter runs after validation jobs and the release environment gate.

Using the [existing mock](../../../.github/release/draft.test.mjs#L10) with one matching `v4.3.0-rc.1` draft and running the actual consumer `jq` filter on the same JSON gave these results.

| Prerelease | Notes | Mock dispatch | Consumer |
| --- | --- | --- | --- |
| true | `edited` | Requested | Accepted |
| false | `edited` | Requested | Rejected |
| true | Whitespace only | Requested | Rejected |

The later check prevented acceptance. Fail early with a precise diagnostic and preserve human edits. Test the same cases for a stable draft, retain the consumer recheck and compare the two predicates using one shared fixture table.

### D05 · P3 · A late chart retry can repoint the rolling index

**Conditional, workflow inspection.** The [latest-stable check](../../../.github/workflows/release.yaml#L133) is in the image job. The [chart job](../../../.github/workflows/release.yaml#L275) checks tag identity and builds [an index for the packaged version](../../../.github/workflows/release.yaml#L343). It always updates [both the rolling and version-specific tags](../../../.github/workflows/release.yaml#L368). A delayed retry of an older chart job can therefore make `index-latest.yaml` describe an earlier package. The downstream dispatch already uses the version-specific tag. No regression in the external classic Helm repository was established.

**Repair and regression.** Define whether the rolling alias means latest attempt, newest version or newest stable version. If consumers require monotonic versions, guard that alias independently or retire it once consumers have migrated. Test a new stable build followed by an older retry and a prerelease, retaining version-specific dispatches.

### D06 · P3 · Generated chart outputs are current but receive no tag-time comparison

**Verified clean on this commit.** Both Dagger generators produced byte-identical copies. [The path filters](../../../.github/workflows/chart-readme.yaml#L19) now include inputs, generators and generated files, addressing much of October D3. The [release gates](../../../.github/workflows/release.yaml#L67) still omit the comparison. A change incorporated outside the PR checks could reach a tag before a separate regeneration commit.

**Repair and regression.** Extract a read-only comparison shared by PRs and releases. Reusing the whole workflow as written is risky because [verification](../../../.github/workflows/chart-readme.yaml#L49) excludes push events and [regeneration](../../../.github/workflows/chart-readme.yaml#L77) attempts to commit and push [changed outputs](../../../.github/workflows/chart-readme.yaml#L91) on push events. Its direct push trigger is limited to matching changes on `main`. Exercise stale, missing and unchanged outputs for both release event types. Keep all release-side verification read-only.
