package registry

import (
	"crypto/x509"
	"maps"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

func TestStatsCollectionDurationMatchesHistogram(t *testing.T) {
	r := New(Config{EnableStats: true}, nopLogger())
	g := prometheus.NewRegistry()
	g.MustRegister(r)
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "x509_scrape_duration_seconds" {
			continue
		}
		h := family.Metric[0].GetHistogram()
		if got := h.GetSampleCount(); got != 1 {
			t.Fatalf("got %d observations after one collection", got)
		}
		if got, want := r.Stats().LastScrapeDuration.Seconds(), h.GetSampleSum(); got != want {
			t.Errorf("collection duration in stats = %v, histogram = %v", got, want)
		}
		return
	}
	t.Fatal("missing x509_scrape_duration_seconds")
}

func TestStatsSourceHealthAndTransportErrors(t *testing.T) {
	r := New(Config{EnableStats: true}, nopLogger())
	r.MarkSourceUp("kubernetes", "east", false)
	r.MarkSourceUp("kubernetes", "west", true)
	r.PreInitKubeTransport("east", []string{"secrets"}, false)
	before := r.Stats()

	r.MarkSourceUp("kubernetes", "east", true)
	r.MarkSourceUp("kubernetes", "west", false)
	r.MarkSourceError("kubernetes", "kube-api", "http_503")
	r.MarkTransportError("east", "secrets", cert.ReasonListFailed)
	r.MarkTransportError("east", "secrets", cert.ReasonListFailed)
	r.MarkTransportError("east", "configmaps", cert.ReasonListFailed)
	r.MarkTransportError("east", "secrets", cert.ReasonWatchStartFailed)
	r.MarkTransportError("west", "secrets", cert.ReasonListFailed)

	if !maps.Equal(before.SourceUp, map[string]bool{"east": false, "west": true}) || len(before.TransportErrors) != 0 {
		t.Errorf("initial snapshot changed or includes zero counters: %+v", before)
	}
	s := r.Stats()
	if !maps.Equal(s.SourceUp, map[string]bool{"east": true, "west": false}) {
		t.Errorf("wrong source health: %v", s.SourceUp)
	}
	if !maps.Equal(s.Errors, map[string]int64{"kube-api:http_503": 1}) {
		t.Errorf("wrong source errors: %v", s.Errors)
	}
	if !maps.Equal(s.TransportErrors, map[string]int64{
		"east:secrets:list_failed":        2,
		"east:configmaps:list_failed":     1,
		"east:secrets:watch_start_failed": 1,
		"west:secrets:list_failed":        1,
	}) {
		t.Errorf("wrong transport errors: %v", s.TransportErrors)
	}
}

func TestStatsDisabledStillExportsHealthAndTransportErrors(t *testing.T) {
	r := New(Config{}, nopLogger())
	r.MarkSourceUp("kubernetes", "east", true)
	r.MarkTransportError("east", "secrets", cert.ReasonListFailed)
	if s := r.Stats(); len(s.SourceUp) != 0 || len(s.TransportErrors) != 0 {
		t.Errorf("UI tracking active with stats disabled: %+v", s)
	}
	if got := testutil.ToFloat64(r.sourceUp.WithLabelValues("kubernetes", "east")); got != 1 {
		t.Errorf("source up = %v, want 1", got)
	}
	if got := testutil.ToFloat64(r.transportErrors.WithLabelValues("east", "secrets", cert.ReasonListFailed)); got != 1 {
		t.Errorf("transport errors = %v, want 1", got)
	}
}

func TestStatsCountCurrentCRLsAndUnknownFormats(t *testing.T) {
	r := New(Config{EnableStats: true}, nopLogger())
	b := bundleFile(&x509.Certificate{}, "/bundle.pem")
	b.RevocationItems = []cert.RevocationItem{{CRL: &x509.RevocationList{}}, {Index: 1, CRL: &x509.RevocationList{}}}
	r.Upsert(b)
	if s := r.Stats(); s.TotalItems != 1 || s.TotalCRLs != 2 || s.ByFormat[cert.FormatPEM] != 1 {
		t.Fatalf("unexpected mixed bundle counts: %+v", s)
	}
	ref := b.Source
	ref.Format = ""
	r.Upsert(cert.Bundle{Source: ref, Errors: []cert.ItemError{{Index: -1, Reason: cert.ReasonReadFailed}}})
	if s := r.Stats(); s.TotalItems != 0 || s.TotalCRLs != 0 || !maps.Equal(s.ByFormat, map[string]int{"unknown": 1}) {
		t.Fatalf("unexpected counts after read failure: %+v", s)
	}
	r.Upsert(b)
	r.Delete(b.Source)
	if s := r.Stats(); s.TotalCRLs != 0 || len(s.ByFormat) != 0 {
		t.Fatalf("stale counts after delete: %+v", s)
	}
}
