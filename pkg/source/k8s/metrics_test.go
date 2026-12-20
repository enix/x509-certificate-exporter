package k8s

import (
	"net/url"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

func TestExtractResource(t *testing.T) {
	for _, tt := range []struct{ path, want string }{
		{"/api/v1/secrets", "secrets"},
		{"/api/v1/namespaces/team/secrets", "secrets"},
		{"/api/v1/namespaces/team/secrets/password", "secrets"},
		{"/api/v1/namespaces/{namespace}/secrets/{name}", "secrets"},
		{"/api/v1/watch/namespaces/team/secrets", "secrets"},
		{"/proxy/clusters/east/api/v1/namespaces/{namespace}/configmaps/", "configmaps"},
		{"/api/v1/clusters/east/proxy/api/v1/secrets", "secrets"},
		{"/api/v1/namespaces/team/services/gateway/proxy/api/v1/namespaces/{namespace}/secrets/{name}", "secrets"},
		{"/apis/proxy/clusters/east/api/v1/configmaps", "configmaps"},
		{"/api/v1/namespaces", "namespaces"},
		{"/api/v1/namespaces/team", "namespaces"},
		{"/api/v1/namespaces/{name}/status", "namespaces"},
		{"/api/v1/namespaces/team/finalize", "namespaces"},
		{"/api/v1/namespaces/team/pods/example/log", "pods"},
		{"/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations", "mutatingwebhookconfigurations"},
		{"/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}/status", "customresourcedefinitions"},
		{"/proxy/apis/apiregistration.k8s.io/v1/apiservices/{name}", "apiservices"},
		{"/apis/metrics.k8s.io/v1beta1/namespaces/team/pods", "pods"},
		{"/apis/apps/v1/namespaces/team/deployments/web/scale", "deployments"},
		{"/version", "version"},
		{"/proxy/version", "version"},
		{"/api/v1/tenant-east/version", "version"},
		// A gateway at /api/v1/nodes and a node named "version" have
		// identical raw URLs but different client-go latency templates.
		{"/api/v1/nodes/version", "version"},
		{"/api/v1/nodes/{name}", "nodes"},
		{"/api/v1/namespaces/team/services/gateway/proxy/version", "version"},
		{"/apis/management.example.org/v1/clusters/east/version/", "version"},
		{"", "unknown"},
		{"/", "unknown"},
		{"/{prefix}", "unknown"},
		{"/api/v1", "unknown"},
		{"/api/v1/{name}", "unknown"},
		{"/apis/apps/v1", "unknown"},
		{"/other/path/object", "unknown"},
	} {
		if got := extractResource(tt.path); got != tt.want {
			t.Errorf("extractResource(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestRequestLatencyGroupsSecretRequests(t *testing.T) {
	reg := registry.New(registry.Config{ExposeDiagnostics: true}, nopLogger())
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(reg)
	// Invoke the hook directly to avoid replacing client-go's global metrics.
	hook := requestLatency{reg: reg}
	for _, path := range []string{
		"/api/v1/namespaces/{namespace}/secrets/{name}",
		"/api/v1/namespaces/team/secrets/password",
		"/api/v1/secrets",
	} {
		hook.Observe(t.Context(), "GET", url.URL{Path: path}, time.Millisecond)
	}
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "x509_kube_request_duration_seconds" {
			continue
		}
		if got := len(family.Metric); got != 1 {
			t.Fatalf("got %d request histograms, want 1", got)
		}
		if got := family.Metric[0].GetHistogram().GetSampleCount(); got != 3 {
			t.Fatalf("got %d observations, want 3", got)
		}
		labels := map[string]string{}
		for _, label := range family.Metric[0].Label {
			labels[label.GetName()] = label.GetValue()
		}
		if labels["resource"] != "secrets" || labels["verb"] != "GET" {
			t.Errorf("unexpected request labels: %v", labels)
		}
		return
	}
	t.Fatal("missing Kubernetes request histogram")
}
