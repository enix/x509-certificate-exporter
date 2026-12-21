package rendercheck

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// ValidateWatchRBACFixture checks the Deployment's entire ClusterRole.
// These fixtures enable neither the proxy nor host-path DaemonSets.
func ValidateWatchRBACFixture(fixture, rendered string) error {
	const (
		mutating   = "admissionregistration.k8s.io/mutatingwebhookconfigurations"
		validating = "admissionregistration.k8s.io/validatingwebhookconfigurations"
		apis       = "apiregistration.k8s.io/apiservices"
		crds       = "apiextensions.k8s.io/customresourcedefinitions"
	)
	var watches, references []string
	switch fixture {
	case "kubernetes-refresh-interval-default", "config-pkcs12-literal":
		watches = []string{"/secrets"}
	case "config-passphrase-refs":
		watches = []string{"/secrets"}
		references = []string{"other-passphrase"}
	case "kubernetes-configmaps-only", "kubernetes-empty-secret-patterns":
		watches = []string{"/configmaps"}
	case "kubernetes-disabled":
		watches = []string{mutating, validating}
	case "rbac-watch-references":
		watches = []string{"/secrets", "/configmaps"}
		references = []string{"alpha", "zulu"}
	case "rbac-watch-namespaces":
		watches = []string{"/configmaps", "/namespaces"}
	case "rbac-watch-include":
		watches = []string{"/secrets", "/namespaces"}
	case "rbac-watch-cli":
		watches = []string{"/secrets", apis, crds}
	case "rbac-watch-cli-off":
		watches = []string{validating}
	default:
		return nil
	}

	// Expand groups, resources and verbs so equivalent rule groupings pass.
	// Keep resourceNames in order to catch duplicates and unstable rendering.
	want := make(map[string][]string)
	for _, resource := range watches {
		want["list "+resource] = nil
		want["watch "+resource] = nil
	}
	if len(references) != 0 {
		want["get /secrets"] = references
	}
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	found := false
	for {
		var doc struct {
			Kind            string
			Metadata        struct{ Name string }
			AggregationRule *yaml.Node `yaml:"aggregationRule"`
			Rules           []struct {
				APIGroups        []string `yaml:"apiGroups"`
				Resources, Verbs []string
				ResourceNames    []string `yaml:"resourceNames"`
				NonResourceURLs  []string `yaml:"nonResourceURLs"`
			}
		}
		if err := decoder.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
		if doc.Kind != "ClusterRole" {
			continue
		}
		if found || doc.Metadata.Name != "release-name-x509-certificate-exporter" || doc.AggregationRule != nil {
			return fmt.Errorf("unexpected or aggregated ClusterRole %q", doc.Metadata.Name)
		}
		found = true
		for _, rule := range doc.Rules {
			if len(rule.NonResourceURLs) != 0 || len(rule.APIGroups) == 0 || len(rule.Resources) == 0 || len(rule.Verbs) == 0 {
				return fmt.Errorf("unexpected ClusterRole rule %+v", rule)
			}
			for _, group := range rule.APIGroups {
				for _, resource := range rule.Resources {
					for _, verb := range rule.Verbs {
						key := verb + " " + group + "/" + resource
						names, ok := want[key]
						if !ok {
							return fmt.Errorf("unexpected or duplicate permission %q", key)
						}
						if !slices.Equal(rule.ResourceNames, names) {
							return fmt.Errorf("%s: resourceNames %q, want %q", key, rule.ResourceNames, names)
						}
						delete(want, key)
					}
				}
			}
		}
	}
	if len(want) != 0 {
		return fmt.Errorf("missing ClusterRole permissions: %v", want)
	}
	return nil
}
