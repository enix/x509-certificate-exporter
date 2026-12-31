package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/pem"
	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

func nopLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestEndpoints(t *testing.T) {
	r := &Readiness{}
	reg := prometheus.NewRegistry()
	srv := Build(Options{Listen: ":0", Registry: reg, Readiness: r, Logger: nopLogger()})
	ts := httptest.NewServer(srv.Handler)
	defer ts.Close()

	get := func(path string) int {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("get %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}

	if got := get("/healthz"); got != 200 {
		t.Fatalf("healthz: %d", got)
	}
	if got := get("/readyz"); got != 503 {
		t.Fatalf("readyz before mark: %d", got)
	}
	r.Mark()
	if got := get("/readyz"); got != 200 {
		t.Fatalf("readyz after mark: %d", got)
	}
	if got := get("/metrics"); got != 200 {
		t.Fatalf("metrics: %d", got)
	}
	if got := get("/"); got != 200 {
		t.Fatalf("root: %d", got)
	}
	if got := get("/nope"); got != 404 {
		t.Fatalf("not-found: %d", got)
	}
}

func TestMetricsRetainsAllInvalidPEMItems(t *testing.T) {
	// Each block decodes as PEM but contains invalid DER. The first
	// certificate and the first CRL both have index zero.
	data := []byte(`-----BEGIN CERTIFICATE-----
AQID
-----END CERTIFICATE-----
-----BEGIN X509 CRL-----
AQID
-----END X509 CRL-----
-----BEGIN CERTIFICATE-----
AQID
-----END CERTIFICATE-----
`)
	ref := cert.SourceRef{Kind: cert.KindFile, Location: "/bundle.pem", SourceName: "files"}
	r := registry.New(registry.Config{ExposePerCertError: true}, nopLogger())
	r.Upsert(pem.New().Parse(data, ref, cert.ParseOptions{}))
	g := prometheus.NewRegistry()
	g.MustRegister(r)
	srv := Build(Options{Registry: g, Logger: nopLogger()})
	resp := httptest.NewRecorder()
	srv.Handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	// ContinueOnError can return HTTP 200 after dropping duplicate series.
	if resp.Code != http.StatusOK || strings.Count(resp.Body.String(), "\nx509_cert_error{") != 3 {
		t.Fatalf("want HTTP 200 with three errors, got %d\n%s", resp.Code, resp.Body)
	}
}

func TestReadinessOps(t *testing.T) {
	r := &Readiness{}
	if r.IsReady() {
		t.Fail()
	}
	r.Mark()
	if !r.IsReady() {
		t.Fail()
	}
	r.Reset()
	if r.IsReady() {
		t.Fail()
	}
}

func TestAggregate(t *testing.T) {
	r := &Readiness{}
	a := NewAggregate(r, 2)
	cb := a.Reach()
	cb(true)
	if r.IsReady() {
		t.Fatal("not ready until all reached")
	}
	cb(false)
	if !r.IsReady() {
		t.Fatal("should be ready")
	}
	// Zero-source aggregate marks immediately.
	r2 := &Readiness{}
	NewAggregate(r2, 0)
	if !r2.IsReady() {
		t.Fail()
	}
}

func TestRunGracefulShutdown(t *testing.T) {
	srv := Build(Options{Listen: "127.0.0.1:0", Registry: prometheus.NewRegistry(), Readiness: &Readiness{}, Logger: nopLogger()})
	// Use httptest.NewServer for accurate shutdown semantics.
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.Start()
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	// Run must return the ctx error after graceful shutdown, not a
	// server-side error (e.g. bind failure).
	if err := Run(ctx, &http.Server{Addr: "127.0.0.1:0", Handler: srv.Handler}, nopLogger()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run: expected context.DeadlineExceeded, got %v", err)
	}
}

// Without this limit, a client that stops reading keeps its requests open for
// as long as it likes.
func TestWriteTimeout(t *testing.T) {
	for configured, want := range map[time.Duration]time.Duration{time.Minute: time.Minute, 0: 5 * time.Minute} {
		srv := Build(Options{Registry: prometheus.NewRegistry(), WriteTimeout: configured})
		if srv.WriteTimeout != want || srv.HTTP2 == nil || srv.HTTP2.WriteByteTimeout != want {
			t.Errorf("configured %s: HTTP/1 %s and HTTP/2 %+v, want %s", configured, srv.WriteTimeout, srv.HTTP2, want)
		}
	}
}
