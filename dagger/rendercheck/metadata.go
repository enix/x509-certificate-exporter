package rendercheck

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"

	"gopkg.in/yaml.v3"
)

// ValidateMetadata checks the collision fixture. Decode each map so that
// duplicate keys fail even when the last value would satisfy the assertion.
func ValidateMetadata(rendered string) error {
	type metadata struct {
		Name                string
		Labels, Annotations map[string]string
	}
	type resource struct {
		Kind     string
		Metadata metadata
		Spec     struct {
			Selector struct {
				MatchLabels map[string]string `yaml:"matchLabels"`
				Direct      map[string]string `yaml:",inline"`
			}
			Template struct{ Metadata metadata }
		}
	}
	const (
		name      = "app.kubernetes.io/name"
		instance  = "app.kubernetes.io/instance"
		component = "app.kubernetes.io/component"
	)
	common := map[string]string{name: "x509-certificate-exporter", instance: "release-name"}
	docs := map[string]resource{}
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var d resource
		if err := decoder.Decode(&d); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
		id := d.Kind + "/" + d.Metadata.Name
		labels := d.Metadata.Labels
		if labels[name] != common[name] || labels[instance] != common[instance] ||
			!strings.HasPrefix(labels["helm.sh/chart"], "x509-certificate-exporter-") || labels["on"] != "yes" {
			return fmt.Errorf("%s: wrong common labels %v", id, labels)
		}
		docs[id] = d
	}

	for id, selector := range map[string]map[string]string{
		"Service/sample":               docs["Service/sample"].Spec.Selector.Direct,
		"ServiceMonitor/sample":        docs["ServiceMonitor/sample"].Spec.Selector.MatchLabels,
		"PodMonitor/sample-podmonitor": docs["PodMonitor/sample-podmonitor"].Spec.Selector.MatchLabels,
	} {
		if !maps.Equal(selector, common) {
			return fmt.Errorf("%s: wrong selector %v", id, selector)
		}
	}
	for id, team := range map[string]string{
		"Service/sample": "service", "ServiceMonitor/sample": "service-monitor",
		"PodMonitor/sample-podmonitor": "pod-monitor", "PrometheusRule/sample": "rules",
		"ConfigMap/sample-dashboard": "grafana",
	} {
		labels := docs[id].Metadata.Labels
		if labels["team"] != team || labels[component] != "platform" {
			return fmt.Errorf("%s: expected team %q and global component, got %v", id, team, labels)
		}
	}
	if docs["ConfigMap/sample-dashboard"].Metadata.Labels["dashboard"] != "selected" {
		return errors.New("dashboard lost its discovery label")
	}

	for id, want := range map[string]struct{ role, team, owner string }{
		"Deployment/sample":      {"secrets", "deployment", "deployment"},
		"DaemonSet/sample-east":  {"host-east", "host", "host"},
		"DaemonSet/sample-north": {"host-north", "pods", "all"},
		"DaemonSet/sample-west":  {"host-west", "", ""},
	} {
		d := docs[id]
		pod := d.Spec.Template.Metadata
		selector := d.Spec.Selector.MatchLabels
		expected := maps.Clone(common)
		expected[component] = want.role
		if !maps.Equal(selector, expected) || d.Metadata.Labels[component] != want.role {
			return fmt.Errorf("%s: expected component %q and selector %v, got %v and %v", id, want.role, expected, d.Metadata.Labels[component], selector)
		}
		for key, value := range selector {
			if pod.Labels[key] != value {
				return fmt.Errorf("%s: selector %v does not identify Pod %v", id, selector, pod.Labels)
			}
		}
		team, hasTeam := pod.Labels["team"]
		owner, hasOwner := pod.Annotations["owner"]
		if !hasTeam || !hasOwner || team != want.team || owner != want.owner || pod.Annotations["global"] != "modified" {
			return fmt.Errorf("%s: wrong Pod metadata %+v", id, pod)
		}
		for _, fields := range []map[string]string{pod.Labels, pod.Annotations} {
			if _, inherited := fields["from-defaults"]; inherited != (want.role == "host-east") {
				return fmt.Errorf("%s: unexpected host defaults in %v", id, fields)
			}
		}
		for _, key := range []string{"checksum/config", "checksum/webconfig"} {
			if len(pod.Annotations[key]) != 64 {
				return fmt.Errorf("%s: missing or overridden %s", id, key)
			}
		}
	}
	return nil
}
