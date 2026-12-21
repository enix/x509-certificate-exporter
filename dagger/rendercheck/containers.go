package rendercheck

import (
	"errors"
	"fmt"
	"io"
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
