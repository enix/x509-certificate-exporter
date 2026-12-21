package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"dagger/x-509-ce/internal/dagger"
	"dagger/x-509-ce/rendercheck"
	"gopkg.in/yaml.v3"
)

// TestHelmRender checks rendered resources and evaluates the shipped alerts.
//
//  1. POSITIVE — renders the chart with `test/render/all-watch-modes.yaml`
//     (covers every host-path watch mode the chart supports) and verifies
//     cross-template alignment between the rendered ConfigMap's scan
//     paths and the rendered DaemonSet's volume mounts. Catches the
//     class of bugs where the chart's volume mount path and the in-pod
//     scan path disagree on the directory boundary — resolved files
//     end up at the wrong in-pod location, the scan finds nothing, and
//     no `x509_cert_*` series are emitted. Silent for users (no error,
//     just no metrics); e2e catches it eventually in minutes — this
//     check renders the chart in seconds.
//
//  2. NEGATIVE — every `test/render/*.yaml` paired with a
//     `<name>.expect.txt` is rendered and MUST fail at template time,
//     with each non-blank, non-comment line of the .expect.txt
//     appearing as a substring in the helm stderr/stdout. Companion to
//     TestHelmFixtures, which covers schema-validation failures (`helm
//     lint`); this one covers template-fail rejections that helm lint
//     surfaces only as `[INFO] Fail:` (exit 0).
//
// Alignment rule: for every `paths:` entry in the rendered exporter
// config, the corresponding required mount is derived as
//   - the parent directory, when the entry is a literal file path; or
//   - the static prefix (segments before the first glob meta), when the
//     entry contains a shell-glob (`*`, `?`, `[`, or `**`).
//
// The exporter must mount the required directory. Resolving each
// scan through that volume must reproduce the fixture's host paths.
func (m *X509Ce) TestHelmRender(ctx context.Context) (string, error) {
	base := dag.Container().
		From(helmImage).
		WithWorkdir("/src").
		WithDirectory("/src/chart", m.Source.Directory("chart")).
		WithDirectory("/src/test/render", m.Source.Directory("test/render"))

	var report strings.Builder

	// Positive: render the comprehensive fixture and validate alignment.
	rendered, err := base.
		WithExec([]string{"helm", "template", "release-name", "chart", "--values", "test/render/all-watch-modes.yaml"}).
		Stdout(ctx)
	if err != nil {
		return "", fmt.Errorf("helm template all-watch-modes: %w", err)
	}
	posReport, err := rendercheck.ValidateMountAlignment(rendered)
	if err != nil {
		return posReport, err
	}
	fmt.Fprintf(&report, "all-watch-modes: %s", posReport)

	if err := testConfigRollouts(ctx, base); err != nil {
		return report.String(), fmt.Errorf("testing config rollouts: %w", err)
	}
	report.WriteString("config-rollouts: OK\n")

	// Negative: every <name>.yaml under test/render/ with a paired
	// <name>.expect.txt MUST cause `helm template` to fail, and each
	// non-blank, non-comment line of the .expect.txt MUST appear as a
	// substring in the combined stderr/stdout.
	renderDir := m.Source.Directory("test/render")
	expectFiles, err := renderDir.Glob(ctx, "*.expect.txt")
	if err != nil {
		return report.String(), fmt.Errorf("globbing render fixtures: %w", err)
	}
	sort.Strings(expectFiles)
	for _, expect := range expectFiles {
		name := strings.TrimSuffix(expect, ".expect.txt")
		yamlPath := "test/render/" + name + ".yaml"
		expectContents, err := m.Source.File("test/render/" + expect).Contents(ctx)
		if err != nil {
			return report.String(), fmt.Errorf("reading %s: %w", expect, err)
		}
		var expects []string
		for _, line := range strings.Split(expectContents, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			expects = append(expects, line)
		}

		_, err = base.
			WithExec([]string{"helm", "template", "release-name", "chart", "--values", yamlPath}).
			Sync(ctx)
		if err == nil {
			return report.String(), fmt.Errorf("%s: expected helm template to fail, got success", yamlPath)
		}
		var execErr *dagger.ExecError
		if !errors.As(err, &execErr) {
			return report.String(), fmt.Errorf("%s: dagger error: %w", yamlPath, err)
		}
		combined := execErr.Stdout + "\n" + execErr.Stderr
		var missing []string
		for _, e := range expects {
			if !strings.Contains(combined, e) {
				missing = append(missing, e)
			}
		}
		if len(missing) > 0 {
			return report.String(), fmt.Errorf("%s: rendered failed (good) but stderr/stdout missing expected substrings: %v\n--- combined output ---\n%s",
				yamlPath, missing, combined)
		}
		fmt.Fprintf(&report, "%s: OK (failed with expected substrings)\n", name)
	}

	// Positive substring check. Each `test/render/<name>.yaml` paired
	// with a `<name>.expect-pass.txt` MUST `helm template` successfully
	// AND every non-blank, non-comment line of the .expect-pass.txt
	// MUST appear as a substring in stdout. Used to ratchet behaviours
	// the chart promises and that would otherwise only surface as silent
	// regressions — for instance the exact set of PrometheusRule alert
	// names emitted with default values.
	expectPassFiles, err := renderDir.Glob(ctx, "*.expect-pass.txt")
	if err != nil {
		return report.String(), fmt.Errorf("globbing render-pass fixtures: %w", err)
	}
	sort.Strings(expectPassFiles)
	manifestChecks := map[string]func(string) error{
		"daemonset-env":           rendercheck.ValidateDaemonSetEnv,
		"http-probes":             rendercheck.ValidateHTTPProbes,
		"metadata":                rendercheck.ValidateMetadata,
		"names-as-strings":        rendercheck.ValidateStringNames,
		"shared-external-account": rendercheck.ValidateSharedExternalAccount,
		"volume-overrides":        rendercheck.ValidateVolumeOverrides,
	}
	for _, expect := range expectPassFiles {
		name := strings.TrimSuffix(expect, ".expect-pass.txt")
		yamlPath := "test/render/" + name + ".yaml"
		expectContents, err := m.Source.File("test/render/" + expect).Contents(ctx)
		if err != nil {
			return report.String(), fmt.Errorf("reading %s: %w", expect, err)
		}
		var expects []string
		for _, line := range strings.Split(expectContents, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			expects = append(expects, line)
		}

		stdout, err := base.
			WithExec([]string{"helm", "template", "release-name", "chart", "--values", yamlPath}).
			Stdout(ctx)
		if err != nil {
			return report.String(), fmt.Errorf("%s: expected helm template to succeed, got error: %w", yamlPath, err)
		}
		if err := checkProxyFixture(name, stdout); err != nil {
			return report.String(), fmt.Errorf("%s: %w", yamlPath, err)
		}
		if err := rendercheck.ValidateConfigFixture(name, stdout); err != nil {
			return report.String(), fmt.Errorf("%s: %w", yamlPath, err)
		}
		if err := rendercheck.ValidateWatchRBACFixture(name, stdout); err != nil {
			return report.String(), fmt.Errorf("%s: %w", yamlPath, err)
		}
		if check := manifestChecks[name]; check != nil {
			if err := check(stdout); err != nil {
				return report.String(), fmt.Errorf("%s: %w", yamlPath, err)
			}
		}
		var missing []string
		for _, e := range expects {
			if !strings.Contains(stdout, e) {
				missing = append(missing, e)
			}
		}
		if len(missing) > 0 {
			return report.String(), fmt.Errorf("%s: rendered successfully but stdout missing expected substrings: %v",
				yamlPath, missing)
		}
		fmt.Fprintf(&report, "%s: OK (passed with expected substrings)\n", name)
	}

	if err := m.testPrometheusAlerts(ctx, base); err != nil {
		return report.String(), fmt.Errorf("testing rendered Prometheus alerts: %w", err)
	}
	report.WriteString("prometheus-alerts: OK (promtool)\n")
	return report.String(), nil
}

// Change settings that affect config.yaml without also changing volume mounts.
// Only Pods that consume a changed config should receive a new checksum.
func testConfigRollouts(ctx context.Context, helm *dagger.Container) error {
	render := func(override string) (map[string]string, error) {
		cmd := []string{"helm", "template", "release-name", "chart",
			"--set", "fullnameOverride=sample",
			"--set", "podAnnotations.checksum/config=custom",
			"--set", "hostPathsExporter.daemonSets.east.watchFiles[0]=/etc/east.pem",
			"--set", "hostPathsExporter.daemonSets.west.watchFiles[0]=/etc/west.pem",
		}
		if override != "" {
			cmd = append(cmd, "--set", override)
		}
		manifest, err := helm.WithExec(cmd).Stdout(ctx)
		if err != nil {
			return nil, err
		}
		return rendercheck.ConfigChecksums(manifest)
	}
	before, err := render("")
	if err != nil {
		return err
	}
	workloads := []string{"sample", "sample-east", "sample-west"}
	for _, tc := range []struct {
		override string
		changed  []string
	}{
		{"secretsExporter.refreshInterval=2h", []string{"sample"}},
		{"hostPathsExporter.daemonSets.east.refreshInterval=10m", []string{"sample-east"}},
		{"web.enableStats=false", workloads},
	} {
		after, err := render(tc.override)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.override, err)
		}
		for _, name := range workloads {
			if before[name] == "" || after[name] == "" {
				return fmt.Errorf("%s: missing workload %q", tc.override, name)
			}
			if changed := before[name] != after[name]; changed != slices.Contains(tc.changed, name) {
				return fmt.Errorf("%s: checksum/config changed for %q = %t, expected changes only for %v", tc.override, name, changed, tc.changed)
			}
		}
	}
	return nil
}

func renderPrometheusRules(ctx context.Context, helm *dagger.Container, args ...string) (string, error) {
	cmd := []string{"helm", "template", "release-name", "chart", "--show-only", "templates/prometheusrule.yaml"}
	rendered, err := helm.WithExec(append(cmd, args...)).Stdout(ctx)
	if err != nil {
		return "", err
	}
	var rule struct {
		Spec map[string]yaml.Node `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(rendered), &rule); err != nil {
		return "", err
	}
	// promtool check rules accepts an empty rules file.
	if groups := rule.Spec["groups"]; groups.Kind != yaml.SequenceNode || len(groups.Content) == 0 {
		return "", errors.New("rendered PrometheusRule has no rule groups")
	}
	rules, err := yaml.Marshal(rule.Spec)
	return string(rules), err
}

// Exercise the rendered defaults and the schema's positive overrides
// in separate rule sets so their alert names cannot interfere.
func (m *X509Ce) testPrometheusAlerts(ctx context.Context, helm *dagger.Container) error {
	rules, err := renderPrometheusRules(ctx, helm)
	if err != nil {
		return fmt.Errorf("render defaults: %w", err)
	}
	const fixture = "test/schema/valid/prometheusrules-alert-overrides.yaml"
	overrides, err := renderPrometheusRules(ctx, helm.WithFile(fixture, m.Source.File(fixture)), "--values", fixture)
	if err != nil {
		return fmt.Errorf("render %s: %w", fixture, err)
	}
	_, err = dag.Container().From(prometheusImage).
		WithWorkdir("/tests").
		WithNewFile("overrides.yml", overrides).
		WithExec([]string{"/bin/promtool", "check", "rules", "overrides.yml"}).
		WithNewFile("rules.yml", rules).
		WithFile("alerts.yml", m.Source.File("test/render/prometheus-alerts.test.yml")).
		WithFile("overrides.test.yml", m.Source.File("test/render/prometheus-overrides.test.yml")).
		WithExec([]string{"/bin/promtool", "test", "rules", "alerts.yml", "overrides.test.yml"}).
		Sync(ctx)
	return err
}
