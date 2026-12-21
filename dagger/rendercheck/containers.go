package rendercheck

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// ValidateHTTPProbes checks the effective handlers in the http-probes
// fixture. Kubernetes distinguishes numeric ports from named ports.
func ValidateHTTPProbes(rendered string) error {
	type probe struct {
		Delay int            `yaml:"initialDelaySeconds"`
		HTTP  map[string]any `yaml:"httpGet"`
	}
	type container struct {
		Ready probe `yaml:"readinessProbe"`
		Live  probe `yaml:"livenessProbe"`
	}
	headers := []any{map[string]any{"name": "X-Release", "value": "release-name"}}
	return checkContainers(rendered, map[string]container{
		"sample": {
			Ready: probe{5, map[string]any{"path": "/readyz", "port": "metrics", "scheme": "HTTPS"}},
			Live:  probe{0, map[string]any{"path": "/healthz", "port": "probe"}},
		},
		"sample-custom": {
			Ready: probe{0, map[string]any{"path": "/readyz", "port": "probe", "httpHeaders": headers}},
			Live:  probe{5, map[string]any{"path": "/custom-live", "port": "probe"}},
		},
		"sample-inherited": {
			Ready: probe{5, map[string]any{"path": "/healthz", "port": 9793, "scheme": "HTTPS", "httpHeaders": headers}},
			Live:  probe{5, map[string]any{"path": "/healthz", "port": "probe"}},
		},
	})
}

// ValidateDaemonSetEnv checks order as well as complete replacement of
// value and valueFrom entries in the daemonset-env fixture.
func ValidateDaemonSetEnv(rendered string) error {
	type container struct{ Env []map[string]any }
	hint := map[string]any{"name": "PATH_HINT", "value": "$(SITE)/cert"}
	field := map[string]any{"fieldRef": map[string]any{"fieldPath": "metadata.name"}}
	inherited := container{Env: []map[string]any{
		{"name": "SITE", "value": "default"}, hint,
		{"name": "POD", "valueFrom": field},
		{"name": "ID", "value": "static"},
	}}
	return checkContainers(rendered, map[string]container{
		"sample-custom": {Env: []map[string]any{
			{"name": "SITE", "value": "west"}, hint,
			{"name": "POD", "value": ""},
			{"name": "ID", "valueFrom": field},
			{"name": "ZONE", "value": "west-1"},
			{"name": "ADDRESS", "value": "$(ZONE)/$(ID)"},
		}},
		"sample-empty":     inherited,
		"sample-inherited": inherited,
	})
}

// ValidateVolumeOverrides checks both destinations of the shared volume.
// The proxy mounts a different volume at the same path as the exporter.
func ValidateVolumeOverrides(rendered string) error {
	const exporter = "x509-certificate-exporter"
	const tls = "/etc/rbac-proxy/tls"
	type entry struct{ volume, container, path string }
	workloads := map[string]string{"sample": "Deployment", "sample-inherited": "DaemonSet", "sample-cleared": "DaemonSet"}
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var doc watchResource
		if err := decoder.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
		if doc.Kind != "Deployment" && doc.Kind != "DaemonSet" {
			continue
		}
		name := doc.Metadata.Name
		if workloads[name] != doc.Kind {
			return fmt.Errorf("unexpected %s %q", doc.Kind, name)
		}
		delete(workloads, name)
		want := map[entry]int{
			{volume: "config"}: 1, {volume: "release-name"}: 1, {volume: "rbac-proxy-tls"}: 1,
			{"config", exporter, "/etc/x509-certificate-exporter"}: 1,
			{"release-name", exporter, tls}:                        1,
			{"release-name", exporter, "/data/release-name"}:       1,
			{"rbac-proxy-tls", "kube-rbac-proxy", tls}:             1,
		}
		if name == "sample-inherited" {
			want[entry{volume: "cache"}] = 1
			want[entry{"cache", exporter, "/cache"}] = 1
		}
		pod := doc.Spec.Template.Spec
		got := map[entry]int{}
		host := map[string]bool{}
		for _, v := range pod.Volumes {
			if v.HostPath.Path != "" {
				host[v.Name] = true
			} else {
				got[entry{volume: v.Name}]++
			}
		}
		for _, c := range pod.Containers {
			for _, m := range c.Mounts {
				if !host[m.Name] {
					got[entry{m.Name, c.Name, m.Path}]++
				}
			}
		}
		if !maps.Equal(got, want) {
			return fmt.Errorf("%s: got volumes and mounts %v, want %v", name, got, want)
		}
	}
	if len(workloads) != 0 {
		return fmt.Errorf("missing workloads: %v", workloads)
	}
	return nil
}

// Decode only fields under test in single-container workload fixtures.
// Compare each workload separately so an inherited value cannot mask a
// missing override on another DaemonSet.
func checkContainers[T any](rendered string, want map[string]T) error {
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var d struct {
			Kind     string
			Metadata struct{ Name string }
			Spec     struct {
				Template struct {
					Spec struct{ Containers []T }
				}
			}
		}
		if err := decoder.Decode(&d); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
		if d.Kind != "Deployment" && d.Kind != "DaemonSet" {
			continue
		}
		name := d.Metadata.Name
		got := d.Spec.Template.Spec.Containers
		expected, ok := want[name]
		if !ok || len(got) != 1 || !reflect.DeepEqual(got[0], expected) {
			return fmt.Errorf("%s: got container settings %+v, want %+v", name, got, expected)
		}
		delete(want, name)
	}
	if len(want) > 0 {
		return fmt.Errorf("missing workloads: %v", want)
	}
	return nil
}
