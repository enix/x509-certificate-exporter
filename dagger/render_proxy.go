package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"

	"gopkg.in/yaml.v3"
)

// Scope assertions to the resource that consumes each setting. A matching
// Secret name elsewhere in the manifest or a sibling probe can mask a typo.
func checkProxyFixture(name, rendered string) error {
	var kind, caType, caName, caKey string
	var readyPeriod, livePeriod int
	switch name {
	case "rbacproxy-servicemonitor":
		kind, caType, caName, caKey = "ServiceMonitor", "secret", "sample-rbac-proxy-tls", "tls.crt"
	case "rbacproxy-podmonitor":
		kind, caType, caName, caKey = "PodMonitor", "secret", "sample-rbac-proxy-tls", "tls.crt"
	case "rbacproxy-custom-tls":
		kind, caType, caName, caKey = "ServiceMonitor", "configMap", "custom-ca", "ca.pem"
	case "rbacproxy-upstream-loopback-deployment":
		kind, readyPeriod, livePeriod = "Deployment", 3, 3
	case "rbacproxy-upstream-loopback-daemonset":
		kind, readyPeriod, livePeriod = "DaemonSet", 17, 19
	case "rbacproxy-probe-override":
		kind, readyPeriod, livePeriod = "Deployment", 11, 13
	default:
		return nil
	}

	type endpoint struct {
		TLS struct {
			CA map[string]map[string]string `yaml:"ca"`
		} `yaml:"tlsConfig"`
	}
	type probe struct {
		HTTP   map[string]string `yaml:"httpGet"`
		TCP    map[string]string `yaml:"tcpSocket"`
		Period int               `yaml:"periodSeconds"`
	}
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	found := false
	for {
		var doc struct {
			Kind string
			Type string
			Spec struct {
				Endpoints    []endpoint
				PodEndpoints []endpoint `yaml:"podMetricsEndpoints"`
				Template     struct {
					Spec struct {
						Containers []struct {
							Name  string
							Ready probe `yaml:"readinessProbe"`
							Live  probe `yaml:"livenessProbe"`
						}
					}
				}
			}
		}
		if err := decoder.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
		if name == "rbacproxy-custom-tls" && doc.Kind == "Secret" && doc.Type == "kubernetes.io/tls" {
			return errors.New("existingSecretName must suppress the generated TLS Secret")
		}
		if doc.Kind != kind {
			continue
		}
		found = true
		if caType != "" {
			endpoints := doc.Spec.Endpoints
			if kind == "PodMonitor" {
				endpoints = doc.Spec.PodEndpoints
			}
			if len(endpoints) == 0 {
				return fmt.Errorf("%s has no scrape endpoints", kind)
			}
			for i, ep := range endpoints {
				ca := ep.TLS.CA
				if len(ca) != 1 || ca[caType]["name"] != caName || ca[caType]["key"] != caKey {
					return fmt.Errorf("%s endpoint %d: want CA %s %s/%s, got %v", kind, i, caType, caName, caKey, ca)
				}
			}
			continue
		}
		want := map[string]probe{
			"x509-certificate-exporter": {HTTP: map[string]string{"path": "/healthz", "port": "probe"}},
			"kube-rbac-proxy":           {TCP: map[string]string{"port": "metrics"}},
		}
		for _, c := range doc.Spec.Template.Spec.Containers {
			p, ok := want[c.Name]
			if !ok {
				continue
			}
			for _, check := range []struct {
				name   string
				got    probe
				period int
			}{{"readiness", c.Ready, readyPeriod}, {"liveness", c.Live, livePeriod}} {
				if check.got.Period != check.period || !maps.Equal(check.got.HTTP, p.HTTP) || !maps.Equal(check.got.TCP, p.TCP) {
					return fmt.Errorf("%s %s %s: got %+v, want HTTP %v TCP %v period %ds", kind, c.Name, check.name, check.got, p.HTTP, p.TCP, check.period)
				}
			}
			delete(want, c.Name)
		}
		if len(want) != 0 {
			return fmt.Errorf("%s missing containers %v", kind, want)
		}
	}
	if !found {
		return fmt.Errorf("missing %s", kind)
	}
	return nil
}
