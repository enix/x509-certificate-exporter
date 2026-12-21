package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestActiveLabelFilters(t *testing.T) {
	const secrets = "secrets: {types: [{keyPatterns: [cert]}]"
	const kube = "kind: kubernetes, name: test, "
	const ca = "kind: cabundle, name: ca, cabundles: {resources: {mutating: true}, "
	for _, tc := range []struct{ name, source, field string }{
		{"empty namespace label", kube + secrets + "}, namespaces: {includeLabels: ['']}", "namespaces.includeLabels[0]"},
		{"bad namespace key", kube + secrets + "}, namespaces: {excludeLabels: [team, 'app/']}", "namespaces.excludeLabels[1]"},
		{"bad namespace value", kube + secrets + "}, namespaces: {includeLabels: [team=a=b]}", "namespaces.includeLabels[0]"},
		{"unsupported local selector", kube + secrets + "}, namespaces: {includeLabels: ['env in (a,b)']}", "namespaces.includeLabels[0]"},
		{"present empty labels", kube + secrets + ", excludeLabels: ['role=']}, namespaces: {includeLabels: ['a.io/role='], excludeLabels: [internal]}", ""},
		{"blank Secret label", kube + secrets + ", includeLabels: ['  ']}", "secrets.includeLabels[0]"},
		{"malformed inclusion", kube + secrets + ", includeLabels: ['env in (a,b']}", "secrets: invalid label selector"},
		{"malformed exclusion", kube + secrets + ", excludeLabels: ['a=b=c']}", "secrets: invalid label selector"},
		{"advanced selector", kube + secrets + ", includeLabels: ['env in (a,b)', '!internal', 'tier!=edge']}", ""},
		{"inactive Secrets", kube + "configMaps: {keyPatterns: [cert]}, secrets: {includeLabels: [''], excludeLabels: ['a=b=c']}", ""},
		{"blank caBundle label", ca + "excludeLabels: [' ']}", "cabundles.excludeLabels[0]"},
		{"invalid caBundle selector", ca + "includeLabels: ['env in (']}", "cabundles: invalid label selector"},
		{"advanced caBundle selector", ca + "includeLabels: ['env notin (a,b)'], excludeLabels: [internal]}", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte("sources: [{"+tc.source+"}]"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadFile(path)
			if tc.field == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "sources[0]."+tc.field) {
				t.Fatalf("want error for %s, got %v", tc.field, err)
			}
		})
	}
}

func TestLabelSelectorKeepsServerSyntax(t *testing.T) {
	got := LabelSelector([]string{"env in (prod,preprod)", "!private"}, []string{"team", "role=", "zone=test"})
	if want := "env in (prod,preprod),!private,!team,role!=,zone!=test"; got != want {
		t.Fatalf("selector = %q, want %q", got, want)
	}
}
