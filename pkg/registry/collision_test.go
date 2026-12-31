package registry

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"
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
		case "x509_cert_not_after", "x509_crl_next_update", "x509_crl_this_update", "x509_crl_number",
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

func TestCollisionCountersIncludeCurrentScrape(t *testing.T) {
	r := New(Config{Collision: CollisionNever}, nopLogger())
	c := mkCert(t, "same", 1)
	b := bundleFile(c, "/bundle.pem")
	b.Items = append(b.Items, cert.Item{Index: 1, Cert: c})
	r.PreInitBundleSource(b.Source.Kind, b.Source.SourceName)
	r.Upsert(b)
	detected := r.collisionTotal.WithLabelValues(b.Source.Kind)
	dropped := r.collisionDropped.WithLabelValues(b.Source.Kind)

	for scrape := 1; scrape <= 2; scrape++ {
		// Read each counter on delivery. A buffered Gather may read the
		// live counter after Collect has already processed the bundle.
		ch := make(chan prometheus.Metric)
		go func() {
			defer close(ch)
			r.Collect(ch)
		}()
		gotDetected, gotDropped := -1.0, -1.0
		for metric := range ch {
			switch metric {
			case detected:
				gotDetected = testutil.ToFloat64(detected)
			case dropped:
				gotDropped = testutil.ToFloat64(dropped)
			}
		}
		if gotDetected != float64(scrape) || gotDropped != float64(scrape) {
			t.Errorf("scrape %d: detected %v, dropped %v, want %d each", scrape, gotDetected, gotDropped, scrape)
		}
	}
}

func TestShortestUniqueDiscriminators(t *testing.T) {
	full := map[string]string{
		"east": "ab12c0", "west": "ab12c1", "south": "ab12f0", "north": "ef4501",
		"first": "acd111", "second": "acd111", "third": "acd112",
	}
	resolve := func(names ...string) map[string]string {
		var rows []metricRow
		for _, name := range names {
			rows = append(rows, metricRow{
				source: &cert.SourceRef{SourceName: name},
				values: []string{full[name]},
				entry:  &entry{},
			})
		}
		shortenDiscriminators(rows, 0, 4)
		got := make(map[string]string)
		for _, row := range rows {
			got[row.source.SourceName] = row.values[0]
		}
		return got
	}
	want := map[string]string{
		"east": "ab12c0", "west": "ab12c1", "south": "ab12f", "north": "ef45",
		"first": "acd111-1", "second": "acd111-2", "third": "acd112",
	}
	order := []string{"east", "south", "second", "north", "first", "third", "west"}
	for range 2 {
		if got := resolve(order...); !maps.Equal(got, want) {
			t.Errorf("order %v: got %v, want %v", order, got, want)
		}
		slices.Reverse(order)
	}
	if got := resolve("east", "north"); got["east"] != "ab12" || got["north"] != "ef45" {
		t.Errorf("prefixes should return to the minimum after removal: %v", got)
	}
}

func TestDiscriminatorLengthBounds(t *testing.T) {
	c := mkCert(t, "same", 1)
	b := cert.Bundle{
		Source: cert.SourceRef{Kind: cert.KindFile, Location: "/bundle.pem", SourceName: "files"},
		Items:  []cert.Item{{Index: 1, Cert: c}},
	}
	full := fmt.Sprintf("%x", sha256.Sum256(slices.Concat(c.Raw, []byte("\x00file:/bundle.pem\x00\x00\x00\x00\x01"))))
	for length, want := range map[int]int{-1: 8, 0: 8, 1: 1, 64: 64, 65: 8} {
		r := New(Config{Collision: CollisionAlways, DiscriminatorLength: length}, nopLogger())
		g := prometheus.NewPedanticRegistry()
		g.MustRegister(r)
		r.Upsert(b)
		rows := gatherDiscriminators(t, g, CollisionAlways)["x509_cert_not_after"]
		if _, ok := rows[full[:want]]; !ok || len(rows) != 1 {
			t.Errorf("length %d: got %v, want %q", length, rows, full[:want])
		}
	}
}

func TestShortDiscriminatorsPreserveAllSeries(t *testing.T) {
	const count = 17 // More rows than one hexadecimal digit can distinguish.
	c := mkCert(t, "same", 1)
	crl := mkCRL(t, "ca", 7, time.Now().Add(time.Hour))
	for name, policy := range map[string]CollisionPolicy{"auto": CollisionAuto, "always": CollisionAlways} {
		t.Run(name, func(t *testing.T) {
			r := New(Config{Collision: policy, DiscriminatorLength: 1, ExposePerCertError: true}, nopLogger())
			g := prometheus.NewPedanticRegistry()
			g.MustRegister(r)
			b := cert.Bundle{Source: cert.SourceRef{Kind: cert.KindFile, Location: "/bundle.pem", SourceName: "files"}}
			for i := range count {
				b.Items = append(b.Items, cert.Item{Index: i, Cert: c})
				b.RevocationItems = append(b.RevocationItems, cert.RevocationItem{Index: i, CRL: crl})
			}
			r.Upsert(b)
			first := gatherDiscriminators(t, g, policy)
			b.Items = slices.Clone(b.Items)
			b.RevocationItems = slices.Clone(b.RevocationItems)
			slices.Reverse(b.Items)
			slices.Reverse(b.RevocationItems)
			r.Upsert(b)
			second := gatherDiscriminators(t, g, policy)
			for _, family := range []string{"x509_cert_not_after", "x509_cert_error", "x509_crl_next_update"} {
				if len(first[family]) != count || !maps.Equal(first[family], second[family]) {
					t.Errorf("%s missing or unstable discriminators: %v, %v", family, first[family], second[family])
				}
			}
			for disc := range first["x509_cert_not_after"] {
				if value, ok := first["x509_cert_error"][disc]; !ok || value != 0 {
					t.Errorf("certificate %q is missing its matching zero error gauge", disc)
				}
			}
			if got := testutil.ToFloat64(r.collisionDropped.WithLabelValues(cert.KindFile)); got != 0 {
				t.Fatalf("unexpected certificate drops: %v", got)
			}
		})
	}
}

func TestIdenticalErrorRowsGetNumericSuffixes(t *testing.T) {
	r := New(Config{ExposePerCertError: true}, nopLogger())
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(r)
	item := cert.ItemError{Index: 0, Reason: cert.ReasonBadPEM}
	r.Upsert(cert.Bundle{
		Source: cert.SourceRef{Kind: cert.KindFile, Location: "/bundle.pem", SourceName: "files"},
		Errors: []cert.ItemError{item, item, item},
	})
	rows := gatherDiscriminators(t, g, CollisionAuto)["x509_cert_error"]
	if len(rows) != 3 {
		t.Fatalf("expected three separate error rows, got %v", rows)
	}
	for disc := range rows {
		full, _, _ := strings.Cut(disc, "-")
		if len(full) != 64 || rows[full+"-1"] != 1 || rows[full+"-2"] != 1 || rows[full+"-3"] != 1 {
			t.Fatalf("expected numeric suffixes on identical full values, got %v", rows)
		}
	}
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
					if policy != CollisionNever && len(disc) < 12 {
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
	now := time.Now()
	first := &entry{start: now, end: now.Add(time.Hour)}
	second := &entry{start: now.Add(time.Minute), end: first.end}
	a, b := metricRow{entry: first}, metricRow{entry: second}
	for _, rows := range [][]metricRow{{a, b}, {b, a}} {
		if got := r.resolve(rows); len(got) != 1 || got[0].entry != first {
			t.Fatal("equal NextUpdate must consistently select the earlier ThisUpdate")
		}
	}
}
