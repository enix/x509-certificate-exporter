// Package parsetest checks parse diagnostics through a real registry and scrape.
package parsetest

import (
	"log/slog"
	"maps"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

// Check runs a fresh source with and without diagnostics. Counts are per
// parser invocation, even if an unsuccessful format did not reach Upsert.
func Check(t *testing.T, want map[string]uint64, run func(cert.Sink)) {
	t.Helper()
	for _, enabled := range []bool{true, false} {
		reg := registry.New(registry.Config{ExposeDiagnostics: enabled}, slog.New(slog.DiscardHandler))
		prom := prometheus.NewRegistry()
		prom.MustRegister(reg)
		run(reg)
		families, err := prom.Gather()
		if err != nil {
			t.Fatal(err)
		}
		got := make(map[string]uint64)
		for _, family := range families {
			if family.GetName() != "x509_parse_duration_seconds" {
				continue
			}
			if !enabled {
				t.Fatal("parse histogram exposed with diagnostics disabled")
			}
			for _, m := range family.Metric {
				if len(m.Label) != 1 || m.Label[0].GetName() != "format" {
					t.Fatalf("unexpected parse histogram labels: %v", m.Label)
				}
				got[m.Label[0].GetValue()] = m.GetHistogram().GetSampleCount()
			}
		}
		if enabled && !maps.Equal(got, want) {
			t.Errorf("parse counts = %v, want %v", got, want)
		}
	}
}
