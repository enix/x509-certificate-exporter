package server

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

func TestStatsPage(t *testing.T) {
	r := registry.New(registry.Config{EnableStats: true}, nopLogger())
	ready := &Readiness{}
	ready.Mark()
	srv := Build(Options{Registry: prometheus.NewRegistry(), Readiness: ready, EnableStats: true, Stats: r})
	get := func(path string) string {
		t.Helper()
		resp := httptest.NewRecorder()
		srv.Handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, path, nil))
		if resp.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", path, resp.Code)
		}
		return resp.Body.String()
	}
	if body := get("/"); !strings.Contains(body, "<li>None</li>") || strings.Contains(body, "<ul>\n</ul>") {
		t.Fatalf("missing placeholders on empty page:\n%s", body)
	}

	const name = "east<&>"
	r.MarkSourceUp("kubernetes", "west", true)
	r.MarkSourceUp("kubernetes", name, false)
	r.MarkTransportError(name, "secrets", cert.ReasonListFailed)
	r.MarkSourceError("kubernetes", name, cert.ReasonBadPEM)
	r.TrackScrapeDuration(25 * time.Millisecond)
	r.Upsert(cert.Bundle{
		Source:          cert.SourceRef{Kind: cert.KindFile, Location: "/crl.pem", Format: cert.FormatPEM},
		RevocationItems: []cert.RevocationItem{{CRL: &x509.RevocationList{}}},
	})
	r.Upsert(cert.Bundle{Source: cert.SourceRef{Kind: cert.KindFile, Location: "/unreadable"}})
	body := get("/")
	for _, want := range []string{
		"<li>Total Items (Certificates): 0</li>",
		"<li>Total CRLs: 1</li>",
		"<li>Last Metric Collection Duration: 25ms</li>",
		"<li>unknown: 1</li>",
		"<h3>Source Health</h3>\n<ul>\n<li>east&lt;&amp;&gt;: down</li>\n<li>west: up</li>",
		"<h3>Source Errors</h3>\n<ul>\n<li>east&lt;&amp;&gt;:bad_pem: 1</li>",
		"<h3>Kubernetes Transport Errors</h3>\n<ul>\n<li>east&lt;&amp;&gt;:secrets:list_failed: 1</li>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in page:\n%s", want, body)
		}
	}
	if strings.Contains(body, name) {
		t.Errorf("source name rendered without escaping: %q", name)
	}
	if got := get("/readyz"); got != "ready\n" {
		t.Errorf("a down source changed initial readiness: %q", got)
	}
}

func TestStatsPageDisabled(t *testing.T) {
	r := registry.New(registry.Config{EnableStats: true}, nopLogger())
	r.MarkSourceUp("kubernetes", "east", true)
	srv := Build(Options{Registry: prometheus.NewRegistry(), Stats: r})
	resp := httptest.NewRecorder()
	srv.Handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/", nil))
	if body := resp.Body.String(); strings.Contains(body, "Cache Statistics") || strings.Contains(body, "east") {
		t.Fatalf("stats rendered on disabled page:\n%s", body)
	}
}
