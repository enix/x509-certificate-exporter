# Runtime and correctness

These results come from the tagged code with temporary Go test overlays. The overlays added tests outside the checkout. R01 also redirected client-go's service account file paths to a local fixture. No remote cluster was contacted by these probes. See the [verification record](03-test-coverage.md) for the separate k3d run.

## R01 — P2 — An empty explicit kubeconfig can select the local cluster

**Reproduced with simulated in-cluster configuration.** In a Pod configured to monitor a second cluster, an empty file mounted at `sources[].kubeconfig` can result in monitoring the local cluster under the remote source's name. Success depends on the local ServiceAccount's permissions. This affects both `kubernetes` and `cabundle` API clients. The local certificate reader named `kubeconfig` is a different feature.

[The documented priority](../../../docs/faq.md#L266) puts the explicit file first. [cmd/x509-certificate-exporter/main.go:806](../../../cmd/x509-certificate-exporter/main.go#L806) uses client-go's deferred loader for it. In client-go v0.38.0, `tools/clientcmd/merged_client_builder.go` lines 104–123 allow in-cluster fallback after an empty result. The adjacent [environment branch](../../../cmd/x509-certificate-exporter/main.go#L820) already guards against this.

**Control and fix.** With a dummy token file, service host `local.invalid` and port `6443`, an explicit zero-byte file returned `https://local.invalid:6443`. Selecting the same file via `KUBECONFIG` returned an error. Reuse the explicit load and non-deferred resolution path for both. Keep an explicit file name intact even if it contains a path-list separator. Reserve fallback for an absent selection. Extend [cmd/x509-certificate-exporter/kubeclient_test.go:46](../../../cmd/x509-certificate-exporter/kubeclient_test.go#L46) with an available in-cluster fixture and empty, missing, invalid and valid explicit files. Assert the selected host without making requests.

## R02 — P2 — Null entries silently drop standalone Kubernetes filters

**Reproduced.** The following standalone configuration loaded with an empty request namespace, an unrestricted namespace filter and no Secret label entries. [Selector assembly](../../../internal/config/label_filters.go#L13) therefore produces an empty selector. That asks for a cluster-wide watch within the permissions already granted. A templated value rendered as `~` had the same effect.

```yaml
sources:
  - kind: kubernetes
    name: secrets
    namespaces: {include: [null]}
    secrets:
      includeLabels: [null]
      types: [{keyPatterns: [cert]}]
```

An explicit empty string in the namespace list failed validation. Using `[test]` in both positions selected namespace `test` and retained the label requirement. The typed [YAML decoder](../../../internal/config/config.go#L323) drops null list elements before the [blank checks](../../../internal/config/config.go#L516). Empty lists intentionally select defaults in [scope selection](../../../cmd/x509-certificate-exporter/main.go#L750) and [selector construction](../../../cmd/x509-certificate-exporter/main.go#L672).

**Fix and test.** Reject null elements in active name, label and key-pattern lists while their YAML positions are available. Keep absent lists and explicit `[]` compatible. Extend [internal/config/config_test.go:307](../../../internal/config/config_test.go#L307) with null-only, mixed, quoted `"null"` and blank entries. Assert effective selectors as well as error paths. This test bypassed Helm.

## R03 — P2 — Known options on the wrong source kind are ignored

**Reproduced at load time and traced through the builders.** The schema combines all kinds into [one Go struct](../../../internal/config/config.go#L105). Strict field decoding catches spelling mistakes, while [kind-specific validation](../../../internal/config/config.go#L441) requires certain fields and lets unrelated ones through. An operator can believe an exclusion is active or a second set of inputs is monitored.

| Input accepted by `loadConfig` | Actual behavior |
| --- | --- |
| `kind: kubeconfig`, `paths: [/pki/config]` and `excludePaths: [/pki/config]` | [Construction](../../../cmd/x509-certificate-exporter/main.go#L448) forwards the path without exclusions. |
| `kind: cabundle`, `namespaces.include: [accounting]` and `cabundles.resources.mutating: true` | [The builder](../../../cmd/x509-certificate-exporter/main.go#L730) still selects cluster-scoped webhook objects. |
| `kind: file` with a valid path and Secret rules, or `kind: kubernetes` with Secret rules and `paths` | [Dispatch](../../../cmd/x509-certificate-exporter/main.go#L445) constructs one source. The other input is silently unused. |

**Fix and test.** Define supported fields per kind before merging defaults. Warn on existing inert fields during migration if hard rejection breaks deployed configurations. Give exclusions and selection rules first priority. Use a valid base for every kind, vary one incompatible field per row and verify path-specific diagnostics. Preserve the shared `kubeconfig` and `rateLimit` settings for both API source kinds.

## R04 — P2 — Nested local mounts can select the wrong host directory

**Reproduced on disk.** Map `/pki` to a temporary directory `D` and `/different` to `D/nested`. Put a certificate labelled `unrelated` in `D/nested/ca.pem`. This custom standalone layout passed configuration loading. It models one mount hiding part of another. The file test used a real certificate. A separate kubeconfig test called `readReference` directly with the sentinel bytes `unrelated` at the same relative path. Neither required a physical mount.

| Reference | Observed selection |
| --- | --- |
| File symlink in `D` pointing to `/pki/nested/ca.pem` | Published the unrelated certificate without errors. |
| Same symlink using `nested/ca.pem` | Reported `out_of_scope_symlink`. |
| Referenced certificate from `D/config`, with either spelling | Both reads returned the nested mount's bytes without errors. |

[File target translation](../../../pkg/fileglob/target.go#L158) checks the selected local root only when a relative target supplied a host context. [Kubeconfig translation](../../../pkg/source/kubeconfig/kubeconfig.go#L281) chooses the longest host prefix, then [opens beneath its local root](../../../pkg/source/kubeconfig/kubeconfig.go#L311). Containment inside a parent directory does not establish that a translated child still belongs to that host mapping.

**Fix and test.** Resolve the resulting path back through the most specific local mapping and verify that it represents the requested host path, or reject conflicting layouts during configuration. Preserve legitimate aliases and matching nested prefixes. Extend [pkg/source/kubeconfig/kubeconfig_test.go:177](../../../pkg/source/kubeconfig/kubeconfig_test.go#L177) and [pkg/source/file/file_test.go:657](../../../pkg/source/file/file_test.go#L657) with both mapping orders, both reference forms and a matching nested mapping as a positive control. Assert certificate identity.

## R05 — P2 — A special file can stall an entire kubeconfig polling loop

**Reproduced on Linux.** After one successful poll, a test replaced the mapped, referenced `leaf.pem` with a named pipe and held a local writer open without data. At 100 ms after cancellation, the 10 ms poller still had one old registry item, no new health callback and had not returned. Closing the writer let it finish. The next parse reported `no_certificate_found`. The probe measured the source loop only. Process shutdown follows a separate path.

The other two read sites share this risk by inspection. The [poller](../../../pkg/source/kubeconfig/kubeconfig.go#L105) visits paths serially. It checks context between paths, then uses whole-file reads for the [config](../../../pkg/source/kubeconfig/kubeconfig.go#L183), [plain reference](../../../pkg/source/kubeconfig/kubeconfig.go#L278) or [mapped reference](../../../pkg/source/kubeconfig/kubeconfig.go#L316). Health is published [after the loop](../../../pkg/source/kubeconfig/kubeconfig.go#L138). The previous success can persist while other configured files stop refreshing.

**Fix and test.** Limit this source to regular files, preserving symlinks to regular targets and mapped-root checks. On Unix avoid blocking at open before checking the descriptor. Report a read failure and continue with other paths. Test a regular-to-special transition and recovery with a bounded timeout, guaranteed cleanup, a second valid path and cancellation.

## R06 — P2 — Trailing bytes after a CRL are silently discarded

**Reproduced.** Two independently generated DER revocation lists, numbered 1 and 2, were concatenated. The parser returned one CRL, number 1, with 203 raw bytes out of 407 and zero errors. Appending a single zero byte produced the same result. Wrapping the bytes in one `X509 CRL` PEM block behaved identically. Two concatenated DER certificates correctly yielded `bad_der`.

The [DER contract](../../../pkg/cert/der/der.go#L18) requires a single object. Both the [DER fallback](../../../pkg/cert/der/der.go#L60) and [PEM CRL branch](../../../pkg/cert/pem/pem.go#L85) accept the returned list without checking how much of the payload was consumed. A second list with an earlier deadline can disappear from monitoring with no parse signal.

**Fix and test.** Require the parsed CRL's raw length to match the supplied object length. Return `bad_der` at index -1 for standalone DER and `bad_crl` at the affected CRL index for PEM. Add these two negative inputs beside [pkg/cert/der/der_test.go:129](../../../pkg/cert/der/der_test.go#L129) and in the PEM suite. Keep two separate, valid PEM blocks working. Add a full-consumption assertion to the [DER fuzz target](../../../pkg/cert/der/der_fuzz_test.go#L60).

## Lower-priority compatibility and policy decisions

| ID | Evidence and observed result | Proposed action |
| --- | --- | --- |
| R07 · P3 | Two users named `app` in one kubeconfig, each carrying a different valid embedded certificate, yielded one bundle, one item, healthy status and no error. [Entry identity](../../../pkg/source/kubeconfig/kubeconfig.go#L55) includes kind, file and name. The [loop](../../../pkg/source/kubeconfig/kubeconfig.go#L205) publishes each duplicate under that same identity. The input is ambiguous. | Diagnose duplicate names within a kind. Test duplicates, an identically named cluster and user, and recovery after correction. Preserve the existing metric identity. |
| R08 · P3 | The exporter read a one-CA archive created with `openssl pkcs12 -export -nokeys` and returned `bad_pkcs12` and “private key missing”. Adding `-jdktrust anyExtendedKeyUsage` to the same export yielded one certificate. The [decoder sequence](../../../pkg/cert/pkcs12/pkcs12.go#L88) supports particular truststore and chain layouts. | Document tested PKCS#12 profiles. Keep both independent producer fixtures and distinguish unsupported container layouts from wrong passwords. Treat broader support as a compatibility decision. |
| R09 · P3 | With two watched files under one subdirectory, temporarily removing directory permissions changed the visible certificate count from 2 to 0 and back to 2 on recovery. One `permission_denied` bundle remained during failure and health went down. [Cleanup](../../../pkg/source/file/file.go#L212) protects cancelled scans but treats unseen descendants of an unreadable directory as absent. | Decide whether failed walks should expire affected inventory or retain marked stale entries. Document the policy alongside [source health](../../../docs/metrics.md#L419). Exercise a healthy sibling and a real deletion during recovery. Retaining last-known values without a freshness signal could also mislead operators. |

## Recheck of the October runtime findings

These IDs refer to the [earlier report](../2026-10-23/01-runtime-and-correctness.md). This is a check of the cited failure paths. A passing test does not establish every possible variant.

| Earlier IDs | RC evidence and remaining boundary |
| --- | --- |
| B01 | [Declared length regression](../../../pkg/cert/jks/jks_test.go#L390) passed, as did JCEKS length cases. |
| B02–B05, B13, B15 | [Exact deletion](../../../pkg/source/k8s/reconcile_test.go#L24), [key reconciliation](../../../pkg/source/k8s/reconcile_test.go#L244), [both watches](../../../pkg/source/k8s/reconcile_test.go#L303), [selection during parsing](../../../pkg/source/k8s/reconcile_test.go#L385) and [binary data](../../../pkg/source/k8s/reconcile_test.go#L216) have regression coverage. The [namespace test](../../../pkg/source/k8s/reconcile_test.go#L337) swaps even empty-valued labels. |
| B06–B09 | [Target changes](../../../pkg/source/file/file_test.go#L325), [fallback diagnostics](../../../pkg/source/file/file_test.go#L1106), [registry ownership](../../../pkg/registry/registry.go#L73) and [collision handling](../../../pkg/registry/collector.go#L247) have changed. R04 is a separate mapping case. See also A03–A04 in [architecture](04-architecture.md). |
| B10–B12 | Tests cover [normalized label conflicts](../../../pkg/registry/exposed_labels_test.go#L46), [chained symlinks](../../../pkg/fileglob/mapping_test.go#L52) and [neighboring paths](../../../pkg/fileglob/fileglob_test.go#L371). |
| B14, B19 | [Passphrase rotation](../../../pkg/source/k8s/rotation_test.go#L18) and [static passphrase construction](../../../cmd/x509-certificate-exporter/secret_rules_test.go#L39) are present. References outside the watch can still depend on [relisting](../../../pkg/source/k8s/reference_relist_test.go#L15). |
| B16–B17 | [Unicode keystore fixtures](../../../pkg/cert/jks/jks_test.go#L220) and [trusted certificate parsing](../../../pkg/cert/pem/trusted_test.go#L23) cover the compatibility work. |
| B18, B20–B22 | Strict decoding, [explicit config tests](../../../cmd/x509-certificate-exporter/main_test.go#L93), [poll defaults](../../../internal/config/config_test.go#L57) [resync counts](../../../pkg/source/k8s/watch_metrics_test.go#L23), [URL grouping](../../../pkg/source/k8s/metrics_test.go#L13) and [watch timing tests](../../../pkg/source/k8s/watch_latency_test.go#L44) are in place. R01–R03 show remaining configuration gaps. |
