package k8s

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/metrics"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/pem"
	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

type watchLatencyTransport struct {
	calls int
}

func (rt *watchLatencyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.calls++
	body := `{"metadata":{"resourceVersion":"1"},"items":[]}`
	if req.URL.Query().Get("watch") == "true" {
		if rt.calls == 3 {
			return nil, errors.New("watch unavailable")
		}
		body = "" // A successful WATCH that immediately reaches EOF.
	}
	return &http.Response{
		StatusCode: http.StatusOK, Request: req,
		Header: http.Header{"Content-Type": {"application/json"}},
		Body:   io.NopCloser(strings.NewReader(body)),
	}, nil
}

func TestWatchRequestLatency(t *testing.T) {
	for _, resource := range []string{"secrets", "configmaps"} {
		t.Run(resource, func(t *testing.T) {
			rt := &watchLatencyTransport{}
			client, err := kubernetes.NewForConfig(&rest.Config{
				Host: "https://cluster.invalid", Transport: rt,
			})
			if err != nil {
				t.Fatal(err)
			}
			reg := registry.New(registry.Config{EnableStats: true, ExposeDiagnostics: true}, nopLogger())
			// Exercise the real typed client. If a future client-go starts timing
			// Watch itself, this test will catch the duplicate observation.
			previous := metrics.RequestLatency
			metrics.RequestLatency = &requestLatency{reg: reg}
			t.Cleanup(func() { metrics.RequestLatency = previous })
			src := New(Options{Client: client, Recorder: reg}, nopLogger())
			list, open := src.listSecretPages, src.watchSecretLoop
			if resource == "configmaps" {
				list, open = src.listConfigMapPages, src.watchConfigMapLoop
			}
			rv, err := list(t.Context(), reg)
			if err != nil {
				t.Fatal(err)
			}
			check := func(want int) {
				t.Helper()
				if got := reg.Stats().KubeRequests; got != int64(want) || rt.calls != want {
					t.Fatalf("got %d requests in stats and %d on the wire, want %d", got, rt.calls, want)
				}
				checkRequestCounts(t, reg, map[string]uint64{resource: uint64(want)})
			}
			check(1)
			open(t.Context(), reg, rv)
			check(2)
			open(t.Context(), reg, rv)
			check(3)
		})
	}
}

func TestWatchListRequestLatency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, diagnostics := range []bool{false, true} {
			reg := registry.New(registry.Config{EnableStats: !diagnostics, ExposeDiagnostics: diagnostics}, nopLogger())
			src := New(Options{
				// Hide the fake client's WatchList opt-out. The namespace
				// WATCH opens, then waits for the initial-events-end bookmark.
				Client: struct{ kubernetes.Interface }{fake.NewSimpleClientset()},
				Name:   "latency", Recorder: reg,
				NamespaceFilter: NamespaceFilter{IncludeLabels: []string{"watch"}},
				SecretRules:     []SecretTypeRule{{KeyRe: regexp.MustCompile("cert"), Parser: pem.New()}},
			}, nopLogger())
			ctx, cancel := context.WithCancel(t.Context())
			go func() { _ = src.Run(ctx, reg) }()
			synctest.Wait()
			cancel()
			synctest.Wait()
			if diagnostics {
				checkRequestCounts(t, reg, map[string]uint64{"namespaces": 1})
				if reg.Stats().KubeRequests != 0 {
					t.Error("recorded a request with stats disabled")
				}
			} else {
				checkRequestCounts(t, reg, nil)
				if reg.Stats().KubeRequests != 1 {
					t.Error("missing WATCH in stats with diagnostics disabled")
				}
			}
		}
	})
}

func checkRequestCounts(t *testing.T, reg *registry.Registry, want map[string]uint64) {
	t.Helper()
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(reg)
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, f := range families {
		if f.GetName() != "x509_kube_request_duration_seconds" {
			continue
		}
		for _, m := range f.Metric {
			labels := map[string]string{}
			for _, label := range m.Label {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["verb"] != http.MethodGet {
				t.Fatalf("unexpected request labels: %v", labels)
			}
			got[labels["resource"]] = m.GetHistogram().GetSampleCount()
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("request counts = %v, want %v", got, want)
	}
}
