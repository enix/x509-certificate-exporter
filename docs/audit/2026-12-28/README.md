# Project audit — 2026-12-28

**Version** `v4.3.0-rc.1` at `83d589cb81cae712822d9c85cc4850e03c6ae322`

**Reviewers** GPT-6.3 Astra with Ultra reasoning effort for the domain reviews and cross-checks.

All six urgent findings from [October](../2026-10-23/README.md#fix-first) have fixes and regression evidence on this candidate. **No new P1 was established.** The most consequential remaining cases involve selecting the wrong cluster or files, widening the intended watch scope and missing the first keystore failure. Each depends on a specific configuration, input or timing condition.

**Recommendation.** Before promoting the candidate, review the actual source configurations and Helm overrides against the cases below. Prioritize unambiguous selection and startup diagnostics. If a fix changes the candidate, follow the [project's release flow](../../../CONTRIBUTING.md#release-flow) with a new tested RC. This audit makes no release decision.

## Reports

| Report | Contents |
| --- | --- |
| [01 · Runtime and correctness](01-runtime-and-correctness.md) | R01–R09. Client and source selection, filesystem mapping, polling, parsing, compatibility and the recheck of B01–B22. |
| [02 · Chart and delivery](02-chart-and-delivery.md) | H01–H10 and D01–D06. Upgrade plans, final CLI arguments, monitoring, schema validation, packaging and workflow checks. |
| [03 · Test coverage](03-test-coverage.md) | T01–T05. Executed checks, two coverage profiles, false positives in E2E assertions and the tests to add. |
| [04 · Architecture](04-architecture.md) | A01–A06. Startup, retries, publication consistency, diagnostic counts, configuration checks and CI outputs. |
| [05 · Documentation cleanup](05-documentation-cleanup.md) | DOC-01–DOC-48. Short, grouped corrections for operator guides, examples, inline comments and development instructions. |

The first two reports contain **25 findings and policy decisions** across runtime, Helm and delivery. Of these, 15 are P2 and 10 are P3. Tests, design recommendations and documentation edits are separate work lists. They refer back to the same cases where appropriate.

## Fix first

| Priority and ID | When it matters | First action |
| --- | --- | --- |
| P2 · [R01–R03](01-runtime-and-correctness.md) | An explicitly selected kubeconfig is empty, a template emits null filter entries or a filter belongs to a different source kind. | Validate selection before starting any source. Test the effective client, watch namespace and selectors. |
| P2 · [H02–H03](02-chart-and-delivery.md#helm-and-monitoring) | A Deployment retains legacy flags alongside a proxy or a restricted Secret source. | Check effective arguments and reject conflicting listener or collection settings. |
| P2 · [R04–R05](01-runtime-and-correctness.md) and [H05–H06](02-chart-and-delivery.md#helm-and-monitoring) | A nested mount shadows another mapping, a referenced file stops behaving like a regular file, or a chart override selects unexpected paths. | Verify actual certificate identity, final mount roots, health and continued polling of unaffected files. |
| P2 · [R06](01-runtime-and-correctness.md) | A single CRL payload contains trailing bytes, including another revocation list. | Check complete input consumption and keep multiple PEM blocks working. |
| P2 · [H04](02-chart-and-delivery.md#helm-and-monitoring) and [T01](03-test-coverage.md) | Failure occurs before the first scrape. A different source can satisfy the test's error assertion. | Test startup with an already-invalid keystore and recovery. Decide how unresolved failures should be surfaced. |
| P2 · [H01](02-chart-and-delivery.md#helm-and-monitoring) | Existing resources have mixed versions or come from historical prereleases. | Compare immutable fields and ownership per resource before deciding what to recreate. |
| P2 · [D01–D03](02-chart-and-delivery.md#delivery-and-release-workflows) | Publishing targets, the stated provenance guarantee and dependency-scan scope diverge from the workflow. | Validate all destinations before publication, align the public claims with evidence and report per-module scan coverage. |

## What changed since October

The [earlier audit](../2026-10-23/README.md) reviewed `294f721b74990447a72ca9fd216e2674ec217d04`. The RC includes 310 additional commits and changes to 504 files. This review used the full tagged tree. The following evidence addresses the earlier P1 triggers specifically.

| October finding | Evidence on this candidate |
| --- | --- |
| B01 · JKS length handling | [Declared-length regression](../../../pkg/cert/jks/jks_test.go#L390) and the JKS fuzz smoke run passed. |
| B02 · Prefix-based deletion | [Exact object deletion](../../../pkg/source/k8s/reconcile_test.go#L24) passed. |
| B03 · Removed keys retained | [Update and relist tests](../../../pkg/source/k8s/reconcile_test.go#L244) passed for Secrets and ConfigMaps. |
| B04 · Invalidation reaches only one watch | [Paired namespace reconciliation](../../../pkg/source/k8s/reconcile_test.go#L303) passed. |
| B06 · Rotation behind a stable symlink | [Target replacement](../../../pkg/source/file/file_test.go#L325) and [intermediate link rotation](../../../pkg/source/file/file_test.go#L400) passed. |
| H1 · Proxy upstream listener | Both workload renders bound the upstream to loopback by default. The [live k3d check](../../../test/e2e/rbacproxy_test.go#L248) passed. H02 requires an additional user override. |

## Verification and limits

- Main-module statement coverage reached **81.8%**, up from **63.9%**. Excluding development packages, coverage reached **87.2%**, up from **68.6%**. A separate cross-package run reached **89.9%** for that scope.
- Go race tests, vet, Dagger module tests, five short fuzz runs, 49 script tests, 31 Node tests and a local signing simulation passed. The pinned linters, 208 Helm cases, both alert suites and the configured scans passed. Both generated chart outputs matched.
- E2E passed on a fresh k3d cluster with **one skipped memory assertion**. Separate synthetic checks showed three ways incorrect observations could pass. The [verification record](03-test-coverage.md) distinguishes those from regressions in the exporter.
- Historical upgrades were simulated from rendered resources. No live upgrade, registry publication, external workflow dispatch or production cluster operation was part of the audit.

## Evidence and priorities

**Reproduced** means a local test, consumer, generator or render demonstrated the result. A simulated lookup establishes the migration plan only. **Inspection** identifies a code path and its prerequisites. **Recommendations** describe changes to consider. Each source link is relative to the audit directory and uses line numbers from the tag.

| Level | Meaning |
| --- | --- |
| P1 | Urgent defect with a demonstrated severe consequence under a supported scenario. |
| P2 | Material correctness, operability or verification problem with a concrete trigger. Add a focused regression before changing behavior. |
| P3 | Conditional risk, compatibility or policy choice, or lower-impact maintenance item. |

## Remediation order

1. Reproduce the affected deployment profiles and add the negative assertions in T01–T04. Correct the misleading installation examples in DOC-01–DOC-06 in parallel.
2. Fix source selection, path resolution and CRL consumption in independent changes. Keep alert and dashboard expectations synchronized with any metric changes.
3. Exercise upgrades against a disposable cluster and make publication checks agree before an external run. Use the existing narrow Helm and tooling suites for fast feedback.
4. Refactor lifecycle and publication only after the new tests pin the current behavior. Follow the [architecture sequence](04-architecture.md#suggested-order).

Only the six English reports under this dated directory belong to the audit commit. The project code, tests, chart and previous audit remain unchanged.
