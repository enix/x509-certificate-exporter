package registry

import (
	"maps"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// Each fixture below collapses to one visible location. Gather must
// succeed, and all gauges for the same CRL must share a discriminator.
func gatherDiscriminators(t *testing.T, g prometheus.Gatherer, policy CollisionPolicy) map[string]map[string]float64 {
	t.Helper()
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]map[string]float64)
	for _, family := range families {
		name := family.GetName()
		switch name {
		case "x509_crl_next_update", "x509_crl_this_update", "x509_crl_number",
			"x509_crl_stale", "x509_crl_stale_in_seconds", "x509_crl_fresh_since_seconds",
			"x509_cert_error":
		default:
			continue
		}
		out[name] = map[string]float64{}
		for _, metric := range family.Metric {
			disc, present := "", false
			for _, label := range metric.Label {
				if label.GetName() == "discriminator" {
					disc, present = label.GetValue(), true
				}
			}
			if present != (policy != CollisionNever) {
				t.Fatalf("%s discriminator present = %t for policy %d", name, present, policy)
			}
			out[name][disc] = metric.Gauge.GetValue()
		}
	}
	return out
}

func TestCRLAndErrorDiscriminators(t *testing.T) {
	later := mkCRL(t, "ca", 7, time.Now().Add(48*time.Hour))
	sooner := mkCRL(t, "ca", 7, time.Now().Add(24*time.Hour))
	for name, policy := range map[string]CollisionPolicy{"auto": CollisionAuto, "always": CollisionAlways, "never": CollisionNever} {
		t.Run(name, func(t *testing.T) {
			r := New(Config{
				Collision: policy, DiscriminatorLength: 12,
				ExposeExpired: true, ExposeRelative: true, ExposePerCertError: true,
			}, nopLogger())
			g := prometheus.NewPedanticRegistry()
			g.MustRegister(r)
			b := cert.Bundle{
				Source:          cert.SourceRef{Kind: cert.KindFile, Location: "/bundle.pem", SourceName: "files"},
				RevocationItems: []cert.RevocationItem{{Index: 1, CRL: later}, {Index: 2, CRL: sooner}},
				// PEM counts CRL and certificate blocks separately.
				Errors: []cert.ItemError{
					{Index: 0, Reason: cert.ReasonBadPEM}, {Index: 0, Reason: cert.ReasonBadCRL},
					{Index: -1, Reason: cert.ReasonReadFailed},
				},
			}
			r.Upsert(b)
			got := gatherDiscriminators(t, g, policy)
			want := 2
			if policy == CollisionNever {
				want = 1
				if got["x509_crl_next_update"][""] != float64(sooner.NextUpdate.Unix()) {
					t.Fatal("expected the earliest nextUpdate in never mode")
				}
			}
			if len(got) != 7 {
				t.Fatalf("got %d families, want six CRL gauges and one error gauge", len(got))
			}
			for family, rows := range got {
				if len(rows) != want {
					t.Fatalf("%s has %d rows, want %d", family, len(rows), want)
				}
				for disc, value := range rows {
					if policy != CollisionNever && len(disc) != 12 {
						t.Errorf("%s unexpected discriminator %q", family, disc)
					}
					if family == "x509_cert_error" {
						if value != 1 {
							t.Errorf("error gauge = %v, want 1", value)
						}
					} else if _, ok := got["x509_crl_next_update"][disc]; !ok {
						t.Errorf("%s discriminator %q missing from next_update", family, disc)
					}
				}
			}
			for _, counter := range []*prometheus.CounterVec{r.collisionTotal, r.collisionDropped} {
				if n := testutil.ToFloat64(counter.WithLabelValues(cert.KindFile)); n != 0 {
					t.Fatalf("CRLs and errors raised a certificate collision counter to %v", n)
				}
			}
			// Remove the duplicates and verify when the label stays populated.
			b.RevocationItems = b.RevocationItems[:1]
			b.Errors = b.Errors[:1]
			r.Upsert(b)
			for family, rows := range gatherDiscriminators(t, g, policy) {
				_, empty := rows[""]
				if len(rows) != 1 || empty != (policy != CollisionAlways) {
					t.Errorf("%s unexpected singleton labels: %v", family, rows)
				}
			}
		})
	}
}

func TestTrimmedPathsDistinguishCRLsAndErrors(t *testing.T) {
	r := New(Config{TrimPathComponents: 1, ExposePerCertError: true}, nopLogger())
	g := prometheus.NewRegistry()
	g.MustRegister(r)
	crl := mkCRL(t, "ca", 1, time.Now().Add(time.Hour))
	crl.Number = nil
	for _, path := range []string{"/a/bundle.pem", "/b/bundle.pem"} {
		r.Upsert(cert.Bundle{
			Source:          cert.SourceRef{Kind: cert.KindFile, Location: path, SourceName: "files"},
			RevocationItems: []cert.RevocationItem{{CRL: crl}},
			Errors:          []cert.ItemError{{Reason: cert.ReasonBadPEM}},
		})
	}
	first := gatherDiscriminators(t, g, CollisionAuto)
	second := gatherDiscriminators(t, g, CollisionAuto)
	for _, family := range []string{"x509_cert_error", "x509_crl_next_update"} {
		if len(first[family]) != 2 || !maps.Equal(first[family], second[family]) {
			t.Errorf("%s unstable or missing series: %v, %v", family, first[family], second[family])
		}
	}
}

func TestGroupingPreservesLabelBoundaries(t *testing.T) {
	groups := rowGroups{}
	groups.add(metricRow{values: []string{"a\x00b", "c"}})
	groups.add(metricRow{values: []string{"a", "b\x00c"}})
	if len(groups) != 2 {
		t.Fatal("a NUL in a label was treated as a label separator")
	}
}

func TestNeverResolvesTiedDeadlinesConsistently(t *testing.T) {
	r := New(Config{Collision: CollisionNever}, nopLogger())
	first := mkCRL(t, "ca", 1, time.Now().Add(time.Hour))
	second := *first
	second.ThisUpdate = first.ThisUpdate.Add(time.Minute)
	a, b := metricRow{crl: first}, metricRow{crl: &second}
	for _, rows := range [][]metricRow{{a, b}, {b, a}} {
		if got := r.resolve(rows); len(got) != 1 || got[0].crl != first {
			t.Fatal("equal NextUpdate must consistently select the earlier ThisUpdate")
		}
	}
}
