package registry

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

func nopLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func mkCert(t *testing.T, cn string, serial int64) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Acme"}},
		Issuer:                pkix.Name{CommonName: "issuer", Organization: []string{"Acme"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	x, _ := x509.ParseCertificate(der)
	return x
}

func bundleFile(c *x509.Certificate, path string) cert.Bundle {
	return cert.Bundle{
		Source: cert.SourceRef{Kind: "file", Location: path, Format: "pem", SourceName: "files"},
		Items:  []cert.Item{{Index: 0, Cert: c, Role: cert.RoleLeaf}},
	}
}

func TestUpsertDelete(t *testing.T) {
	r := New(Config{}, nopLogger())
	c := mkCert(t, "cn", 1)
	b := bundleFile(c, "/etc/x.pem")
	r.Upsert(b)
	if got := testutil.ToFloat64(r.sourceBundles.WithLabelValues("file", "files")); got != 1 {
		t.Fatalf("source bundles = %v want 1", got)
	}
	r.Delete(b.Source)
	if got := testutil.ToFloat64(r.sourceBundles.WithLabelValues("file", "files")); got != 0 {
		t.Fatalf("source bundles = %v want 0 after delete", got)
	}
}

func TestBundleOwnership(t *testing.T) {
	r := New(Config{}, nopLogger())
	east := cert.SourceRef{Kind: cert.KindKubeSecret, Location: "ns/ingress", Key: "tls.crt", SourceName: "east"}
	west := east
	west.SourceName = "west"
	r.Upsert(cert.Bundle{Source: east})
	r.Upsert(cert.Bundle{Source: west})
	check := func(name string, want float64) {
		t.Helper()
		if got := testutil.ToFloat64(r.sourceBundles.WithLabelValues(east.Kind, name)); got != want {
			t.Errorf("%s bundle count = %v, want %v", name, got, want)
		}
	}
	check("east", 1)
	check("west", 1)
	r.Delete(east)
	r.Delete(east)
	check("east", 0)
	check("west", 1)
	if got := r.snapshot(); len(got) != 1 || got[0].source.SourceName != "west" {
		t.Fatalf("want only the west bundle, got %+v", got)
	}
}

func TestBundleKeyPreservesComponents(t *testing.T) {
	r := New(Config{}, nopLogger())
	a := cert.SourceRef{Kind: cert.KindKubeconfig, SourceName: "configs", Location: "/a#user/b", Key: "user/c"}
	b := cert.SourceRef{Kind: cert.KindKubeconfig, SourceName: "configs", Location: "/a", Key: "user/b#user/c"}
	r.Upsert(cert.Bundle{Source: a})
	r.Upsert(cert.Bundle{Source: b})
	r.Delete(a)
	if got := r.snapshot(); len(got) != 1 || got[0].source.Key != b.Key {
		t.Fatalf("deleting %q affected a different kubeconfig entry: %+v", a.Location, got)
	}
}

func TestBundleFormatChangeReplacesPreviousObservation(t *testing.T) {
	r := New(Config{}, nopLogger())
	ref := cert.SourceRef{Kind: cert.KindFile, SourceName: "files", Location: "/cert", Format: cert.FormatPEM}
	r.Upsert(cert.Bundle{Source: ref})
	ref.Format = cert.FormatDER
	r.Upsert(cert.Bundle{Source: ref})
	if got := r.Stats(); got.TotalBundles != 1 || got.ByFormat[cert.FormatDER] != 1 {
		t.Fatalf("format change should replace the existing bundle, got %+v", got)
	}
	r.Delete(ref)
	if got := r.Stats().TotalBundles; got != 0 {
		t.Fatalf("%d bundles left after removal", got)
	}
}

func TestBundleGaugeConcurrentUpdates(t *testing.T) {
	r := New(Config{}, nopLogger())
	var wg sync.WaitGroup
	const writers = 32
	for i := range writers {
		wg.Go(func() {
			b := cert.Bundle{Source: cert.SourceRef{Kind: cert.KindFile, SourceName: "files", Location: "/cert-" + strconv.Itoa(i)}}
			r.Upsert(b)
			r.Upsert(b)
			if i%2 == 0 {
				r.Delete(b.Source)
				r.Delete(b.Source)
			}
		})
	}
	wg.Wait()
	got := testutil.ToFloat64(r.sourceBundles.WithLabelValues(cert.KindFile, "files"))
	if got != writers/2 || int(got) != r.Stats().TotalBundles {
		t.Fatalf("gauge=%v, bundles=%d, want %d", got, r.Stats().TotalBundles, writers/2)
	}
}

func TestEmitsCertMetrics(t *testing.T) {
	r := New(Config{
		ExposeRelative:  true,
		ExposeNotBefore: true,
		ExposeExpired:   true,
	}, nopLogger())
	r.Upsert(bundleFile(mkCert(t, "leaf", 42), "/etc/leaf.pem"))

	reg := prometheus.NewRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatal(err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, mf := range mfs {
		names[*mf.Name] = true
	}
	for _, want := range []string{
		"x509_cert_not_before",
		"x509_cert_not_after",
		"x509_cert_expired",
		"x509_cert_expires_in_seconds",
		"x509_cert_valid_since_seconds",
		"x509_exporter_build_info",
		"x509_scrape_duration_seconds",
	} {
		if !names[want] {
			t.Errorf("missing metric %s", want)
		}
	}
}

func TestRelativeGaugesBeyondDurationRange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(250 * time.Millisecond) // Preserve fractional seconds too.
		now := time.Now()
		start := time.Date(1500, 1, 1, 0, 0, 0, 0, time.UTC)
		end := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
		b := bundleFile(&x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: end}, "/bundle.pem")
		b.RevocationItems = []cert.RevocationItem{{CRL: &x509.RevocationList{ThisUpdate: start, NextUpdate: end}}}
		r := New(Config{ExposeRelative: true}, nopLogger())
		r.Upsert(b)
		g := prometheus.NewPedanticRegistry()
		g.MustRegister(r)
		families, err := g.Gather()
		if err != nil {
			t.Fatal(err)
		}
		gauges := map[string]float64{}
		for _, family := range families {
			gauges[family.GetName()] = family.Metric[0].GetGauge().GetValue()
		}
		until := float64(end.Unix()-now.Unix()) - 0.25
		since := float64(now.Unix()-start.Unix()) + 0.25
		for name, want := range map[string]float64{
			"x509_cert_expires_in_seconds":  until,
			"x509_cert_valid_since_seconds": since,
			"x509_crl_stale_in_seconds":     until,
			"x509_crl_fresh_since_seconds":  since,
		} {
			if got := gauges[name]; got != want {
				t.Errorf("%s = %v, want %v", name, got, want)
			}
		}
	})
}

func mkCRL(t *testing.T, issuerCN string, number int64, nextUpdate time.Time) *x509.RevocationList {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: issuerCN},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCRLSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &key.PublicKey, key)
	caCert, _ := x509.ParseCertificate(caDER)
	thisUpdate := time.Now().Add(-time.Hour)
	if !nextUpdate.After(thisUpdate) {
		// nextUpdate must be strictly after thisUpdate per RFC 5280; for
		// "past nextUpdate" test cases, slide thisUpdate earlier.
		thisUpdate = nextUpdate.Add(-time.Hour)
	}
	tpl := &x509.RevocationList{
		Number:     big.NewInt(number),
		ThisUpdate: thisUpdate,
		NextUpdate: nextUpdate,
	}
	der, err := x509.CreateRevocationList(rand.Reader, tpl, caCert, key)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

func TestEmitsCRLMetrics(t *testing.T) {
	r := New(Config{
		ExposeRelative: true,
		ExposeExpired:  true,
	}, nopLogger())
	crl := mkCRL(t, "ca-issuer", 7, time.Now().Add(48*time.Hour))
	crl.Number.Lsh(crl.Number, 70) // more than 64 bits
	b := cert.Bundle{
		Source:          cert.SourceRef{Kind: "file", Location: "/etc/x.crl", Format: "pem", SourceName: "files"},
		RevocationItems: []cert.RevocationItem{{Index: 0, CRL: crl}},
	}
	r.Upsert(b)

	reg := prometheus.NewRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatal(err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]float64{}
	for _, mf := range mfs {
		for _, m := range mf.Metric {
			if m.Gauge != nil {
				byName[*mf.Name] = *m.Gauge.Value
			}
		}
	}
	for _, want := range []string{
		"x509_crl_next_update",
		"x509_crl_this_update",
		"x509_crl_number",
		"x509_crl_stale",
		"x509_crl_stale_in_seconds",
		"x509_crl_fresh_since_seconds",
	} {
		if _, ok := byName[want]; !ok {
			t.Errorf("missing metric %s", want)
		}
	}
	if got := byName["x509_crl_next_update"]; got != float64(crl.NextUpdate.Unix()) {
		t.Errorf("next_update = %v, want %v", got, crl.NextUpdate.Unix())
	}
	if got := byName["x509_crl_number"]; got != 7<<70 {
		t.Errorf("crl_number = %v, want 7<<70", got)
	}
	if got := byName["x509_crl_stale"]; got != 0 {
		t.Errorf("stale = %v, want 0 (CRL has not yet reached nextUpdate)", got)
	}
}

func TestEmitsCRLMetricsStaleWhenPastNextUpdate(t *testing.T) {
	r := New(Config{ExposeExpired: true}, nopLogger())
	crl := mkCRL(t, "ca", 1, time.Now().Add(-time.Hour))
	b := cert.Bundle{
		Source:          cert.SourceRef{Kind: "file", Location: "/etc/old.crl", Format: "pem", SourceName: "files"},
		RevocationItems: []cert.RevocationItem{{Index: 0, CRL: crl}},
	}
	r.Upsert(b)

	reg := prometheus.NewRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatal(err)
	}
	mfs, _ := reg.Gather()
	for _, mf := range mfs {
		if *mf.Name == "x509_crl_stale" {
			if got := *mf.Metric[0].Gauge.Value; got != 1 {
				t.Errorf("stale = %v, want 1 for past-nextUpdate CRL", got)
			}
			return
		}
	}
	t.Fatal("x509_crl_stale not emitted")
}

func TestCRLMissingNextUpdate(t *testing.T) {
	issued := time.Unix(-3600, 0)
	missing := &x509.RevocationList{ThisUpdate: issued, Number: big.NewInt(7)}
	// A real deadline at the Unix epoch is present and overdue.
	known := &x509.RevocationList{ThisUpdate: issued.Add(time.Second), NextUpdate: time.Unix(0, 0), Number: big.NewInt(7)}
	for name, policy := range map[string]CollisionPolicy{"auto": CollisionAuto, "never": CollisionNever} {
		t.Run(name, func(t *testing.T) {
			r := New(Config{Collision: policy, ExposeExpired: true, ExposeRelative: true}, nopLogger())
			g := prometheus.NewPedanticRegistry()
			g.MustRegister(r)
			b := cert.Bundle{
				Source:          cert.SourceRef{Kind: cert.KindFile, Location: "/bundle.pem", SourceName: "files"},
				RevocationItems: []cert.RevocationItem{{Index: 0, CRL: missing}},
			}
			r.Upsert(b)
			rows := gatherDiscriminators(t, g, policy)
			if len(rows) != 3 || rows["x509_crl_this_update"][""] != float64(issued.Unix()) ||
				rows["x509_crl_number"][""] != 7 || rows["x509_crl_fresh_since_seconds"][""] <= 0 {
				t.Fatalf("expected only inventory and age for an undated deadline, got %v", rows)
			}

			// A collision must never suppress a known deadline. In auto mode
			// the CRL without one must still be identifiable by an unless query.
			b.RevocationItems = []cert.RevocationItem{{Index: 0, CRL: missing}, {Index: 1, CRL: known}}
			r.Upsert(b)
			rows = gatherDiscriminators(t, g, policy)
			want := 2
			if policy == CollisionNever {
				want = 1
			}
			if len(rows["x509_crl_this_update"]) != want || len(rows["x509_crl_next_update"]) != 1 ||
				len(rows["x509_crl_stale"]) != 1 || len(rows["x509_crl_stale_in_seconds"]) != 1 {
				t.Fatalf("unexpected series counts: %v", rows)
			}
			for disc, deadline := range rows["x509_crl_next_update"] {
				if deadline != 0 || rows["x509_crl_this_update"][disc] != float64(known.ThisUpdate.Unix()) ||
					rows["x509_crl_stale"][disc] != 1 || rows["x509_crl_stale_in_seconds"][disc] >= 0 {
					t.Errorf("inconsistent deadline series: %v", rows)
				}
			}
		})
	}
}

func TestCRLMetricsAbsentWhenNoCRLItems(t *testing.T) {
	r := New(Config{ExposeExpired: true, ExposeRelative: true}, nopLogger())
	r.Upsert(bundleFile(mkCert(t, "leaf", 1), "/etc/leaf.pem"))
	reg := prometheus.NewRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatal(err)
	}
	mfs, _ := reg.Gather()
	for _, mf := range mfs {
		if strings.HasPrefix(*mf.Name, "x509_crl_") && len(mf.Metric) > 0 {
			t.Errorf("expected no x509_crl_* series, found %s with %d entries", *mf.Name, len(mf.Metric))
		}
	}
}

func TestSourceNameSeparatesIdenticalObservations(t *testing.T) {
	b := cert.Bundle{
		Source:          cert.SourceRef{Kind: cert.KindKubeSecret, Location: "ns/ingress", Key: "tls.crt", SourceName: "east"},
		Items:           []cert.Item{{Cert: mkCert(t, "shared", 1)}},
		RevocationItems: []cert.RevocationItem{{Index: 1, CRL: mkCRL(t, "ca", 7, time.Now().Add(time.Hour))}},
		Errors:          []cert.ItemError{{Index: 2, Reason: cert.ReasonBadPEM}},
	}
	for name, policy := range map[string]CollisionPolicy{"auto": CollisionAuto, "always": CollisionAlways, "never": CollisionNever} {
		t.Run(name, func(t *testing.T) {
			r := New(Config{ExposeSourceName: true, ExposePerCertError: true, Collision: policy}, nopLogger())
			g := prometheus.NewPedanticRegistry()
			g.MustRegister(r)
			check := func(want ...string) {
				t.Helper()
				families, err := g.Gather()
				if err != nil {
					t.Fatal(err)
				}
				got := map[string][]string{}
				for _, f := range families {
					switch f.GetName() {
					case "x509_cert_not_after", "x509_crl_next_update", "x509_cert_error":
					default:
						continue
					}
					for _, m := range f.Metric {
						if f.GetName() == "x509_cert_error" && m.Gauge.GetValue() == 0 {
							continue // Only count the failed item.
						}
						for _, l := range m.Label {
							if l.GetName() == "source_name" {
								got[f.GetName()] = append(got[f.GetName()], l.GetValue())
							}
						}
					}
				}
				for _, family := range []string{"x509_cert_not_after", "x509_crl_next_update", "x509_cert_error"} {
					slices.Sort(got[family])
					if !slices.Equal(got[family], want) {
						t.Errorf("%s sources = %v, want %v", family, got[family], want)
					}
				}
			}
			r.Upsert(b)
			check("east")
			west := b
			west.Source.SourceName = "west"
			r.Upsert(west)
			check("east", "west")
			r.Delete(b.Source)
			check("west")
			if got := testutil.ToFloat64(r.collisionTotal.WithLabelValues(b.Source.Kind)); got != 0 {
				t.Errorf("collisions across source names = %v, want 0", got)
			}
		})
	}
}

func TestCollisionAuto(t *testing.T) {
	r := New(Config{Collision: CollisionAuto}, nopLogger())
	c := mkCert(t, "shared", 1)
	// Bundle-internal collision: a single PEM file containing the exact
	// same certificate twice. Both items have identical labels (same
	// filepath, same serial, same DN), so we expect the discriminator
	// to be activated for both.
	b := cert.Bundle{
		Source: cert.SourceRef{Kind: "file", Location: "/etc/x.pem", SourceName: "files"},
		Items:  []cert.Item{{Index: 0, Cert: c}, {Index: 1, Cert: c}},
	}
	r.Upsert(b)
	reg := prometheus.NewRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatal(err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather failed (collision not handled?): %v", err)
	}
	// Both rows should be present with discriminator label.
	found := false
	for _, mf := range mfs {
		if *mf.Name != "x509_cert_not_after" {
			continue
		}
		for _, m := range mf.Metric {
			for _, l := range m.Label {
				if *l.Name == "discriminator" && *l.Value != "" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("expected discriminator label on collision in auto mode")
	}
	// `_total` reflects "detected", so it ticks. `_dropped_total` only
	// fires when an item is actually thrown away (CollisionNever) — must
	// stay at 0 when the discriminator resolves the collision.
	if got := testutil.ToFloat64(r.collisionTotal.WithLabelValues("file")); got < 1 {
		t.Fatalf("collisionTotal = %v want >=1 (collision was detected)", got)
	}
	if got := testutil.ToFloat64(r.collisionDropped.WithLabelValues("file")); got != 0 {
		t.Fatalf("collisionDropped = %v want 0 (auto resolves via discriminator)", got)
	}
}

func TestCollisionAlways(t *testing.T) {
	r := New(Config{Collision: CollisionAlways}, nopLogger())
	r.Upsert(bundleFile(mkCert(t, "x", 1), "/etc/x.pem"))
	reg := prometheus.NewRegistry()
	_ = reg.Register(r)
	mfs, _ := reg.Gather()
	for _, mf := range mfs {
		if *mf.Name != "x509_cert_not_after" {
			continue
		}
		for _, m := range mf.Metric {
			has := false
			for _, l := range m.Label {
				if *l.Name == "discriminator" {
					has = true
				}
			}
			if !has {
				t.Fatalf("CollisionAlways should always include discriminator")
			}
		}
	}
}

func TestCollisionNeverDedups(t *testing.T) {
	r := New(Config{Collision: CollisionNever}, nopLogger())
	c1 := mkCert(t, "x", 1)
	c2 := mkCert(t, "x", 1)
	c2.NotAfter = c1.NotAfter.Add(-time.Hour) // earlier
	// Bundle-internal collision (same path, same DN, same serial).
	b := cert.Bundle{
		Source: cert.SourceRef{Kind: "file", Location: "/etc/x.pem", SourceName: "files"},
		Items:  []cert.Item{{Index: 0, Cert: c1}, {Index: 1, Cert: c2}},
	}
	r.Upsert(b)
	reg := prometheus.NewRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatal(err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(r.collisionTotal.WithLabelValues("file")); got < 1 {
		t.Fatalf("collisionTotal = %v want >=1", got)
	}
	// CollisionNever is the only mode that actually drops data — alerts
	// must be wired to this counter to distinguish "config overlap" from
	// "silently lost certificate".
	if got := testutil.ToFloat64(r.collisionDropped.WithLabelValues("file")); got < 1 {
		t.Fatalf("collisionDropped = %v want >=1 (Never drops the loser)", got)
	}
	// Survivor identity: the registry keeps the earliest-expiring cert
	// (pessimistic — alert on the one that dies soonest). Exactly one
	// x509_cert_not_after series must remain, equal to c2's NotAfter.
	var notAfter []float64
	for _, mf := range mfs {
		if mf.GetName() != "x509_cert_not_after" {
			continue
		}
		for _, m := range mf.Metric {
			notAfter = append(notAfter, m.Gauge.GetValue())
		}
	}
	if len(notAfter) != 1 {
		t.Fatalf("want exactly 1 surviving x509_cert_not_after series, got %d", len(notAfter))
	}
	if want := float64(c2.NotAfter.Unix()); notAfter[0] != want {
		t.Fatalf("survivor not_after = %v, want %v (earliest-expiring c2)", notAfter[0], want)
	}
}

// TestCRLMetricsGatedOff verifies the gated CRL series are absent when
// their feature flags are off: x509_crl_stale needs ExposeExpired,
// x509_crl_stale_in_seconds / x509_crl_fresh_since_seconds need
// ExposeRelative. The always-on series (next_update, this_update,
// number) must still appear. Guards against a Desc-wiring mistake that
// would leak gated metrics regardless of config.
func TestCRLMetricsGatedOff(t *testing.T) {
	r := New(Config{ExposeExpired: false, ExposeRelative: false}, nopLogger())
	crl := mkCRL(t, "ca", 3, time.Now().Add(24*time.Hour))
	r.Upsert(cert.Bundle{
		Source:          cert.SourceRef{Kind: "file", Location: "/etc/x.crl", Format: "pem", SourceName: "files"},
		RevocationItems: []cert.RevocationItem{{Index: 0, CRL: crl}},
	})
	reg := prometheus.NewRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatal(err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	present := map[string]bool{}
	for _, mf := range mfs {
		present[mf.GetName()] = true
	}
	for _, gated := range []string{"x509_crl_stale", "x509_crl_stale_in_seconds", "x509_crl_fresh_since_seconds"} {
		if present[gated] {
			t.Errorf("%s must be absent when its feature flag is off", gated)
		}
	}
	for _, always := range []string{"x509_crl_next_update", "x509_crl_this_update", "x509_crl_number"} {
		if !present[always] {
			t.Errorf("%s must be emitted regardless of feature flags", always)
		}
	}
}

func TestRecordBundleErrorsBumpsCounters(t *testing.T) {
	r := New(Config{Pkcs12InUse: true, JksInUse: true}, nopLogger())
	// PKCS#12 bundle with a bad-passphrase error: routes to
	// pkcs12PassphraseFailures (not jksPassphraseFailures).
	r.Upsert(cert.Bundle{
		Source: cert.SourceRef{Kind: "file", Location: "/x.p12", SourceName: "files", Format: cert.FormatPKCS12},
		Errors: []cert.ItemError{
			{Index: -1, Reason: cert.ReasonBadPEM, Err: errors.New("nope")},
			{Index: -1, Reason: cert.ReasonBadPassphrase, Err: errors.New("nope")},
		},
	})
	if got := testutil.ToFloat64(r.sourceErrors.WithLabelValues("file", "files", "bad_pem")); got != 1 {
		t.Errorf("bad_pem counter = %v", got)
	}
	if got := testutil.ToFloat64(r.pkcs12PassphraseFailures.WithLabelValues("files")); got != 1 {
		t.Errorf("pkcs12 passphrase counter = %v", got)
	}
	if got := testutil.ToFloat64(r.jksPassphraseFailures.WithLabelValues("files")); got != 0 {
		t.Errorf("jks passphrase counter must not increment on pkcs12 bundle, got %v", got)
	}
	// JKS bundle with a bad-passphrase error: routes to
	// jksPassphraseFailures.
	r.Upsert(cert.Bundle{
		Source: cert.SourceRef{Kind: "file", Location: "/x.jks", SourceName: "files", Format: cert.FormatJKS},
		Errors: []cert.ItemError{
			{Index: -1, Reason: cert.ReasonBadPassphrase, Err: errors.New("nope")},
		},
	})
	if got := testutil.ToFloat64(r.jksPassphraseFailures.WithLabelValues("files")); got != 1 {
		t.Errorf("jks passphrase counter = %v, want 1", got)
	}
}

func TestMarkTransportError(t *testing.T) {
	r := New(Config{}, nopLogger())
	// Two distinct (resource, reason) pairs land on separate series.
	r.MarkTransportError("kube-secrets", "secrets", cert.ReasonWatchFlapped)
	r.MarkTransportError("kube-secrets", "secrets", cert.ReasonWatchFlapped)
	r.MarkTransportError("kube-cms", "configmaps", cert.ReasonListFailed)
	if got := testutil.ToFloat64(r.transportErrors.WithLabelValues("kube-secrets", "secrets", "watch_flapped")); got != 2 {
		t.Errorf("watch_flapped counter = %v, want 2", got)
	}
	if got := testutil.ToFloat64(r.transportErrors.WithLabelValues("kube-cms", "configmaps", "list_failed")); got != 1 {
		t.Errorf("list_failed counter = %v, want 1", got)
	}
}

// TestPreInitMaterializesZeroSeries is the regression net for the
// "no series until first event" UX hit: it asserts that every counter
// series we promise to expose for a given (kind, name) exists at zero
// after PreInitBundleSource + PreInitKubeTransport, so dashboards and
// alerts see a defined baseline before any error has fired.
func TestPreInitMaterializesZeroSeries(t *testing.T) {
	reasons := len(cert.KubeTransportPerResourceReasons)
	cases := []struct {
		name          string
		resources     []string
		nsInformer    bool
		wantTransport int // x509_kube_transport_errors_total series
		wantResyncs   int // x509_kube_watch_resyncs_total series
	}{
		{
			name:          "secrets+configmaps with namespace informer",
			resources:     []string{"secrets", "configmaps"},
			nsInformer:    true,
			wantTransport: reasons*2 + 4, // 3 informer failures + namespace_sync_failed
			wantResyncs:   2,             // only direct watches
		},
		{
			name:          "secrets only, no namespace informer",
			resources:     []string{"secrets"},
			nsInformer:    false,
			wantTransport: reasons,
			wantResyncs:   1,
		},
		{
			name:          "configmaps only, no namespace informer",
			resources:     []string{"configmaps"},
			nsInformer:    false,
			wantTransport: reasons,
			wantResyncs:   1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := New(Config{Pkcs12InUse: true, JksInUse: true}, nopLogger())
			r.PreInitBundleSource(cert.KindKubeSecret, "kube")
			r.PreInitKubeTransport("kube", tc.resources, tc.nsInformer)

			reg := prometheus.NewRegistry()
			if err := reg.Register(r); err != nil {
				t.Fatal(err)
			}
			mfs, err := reg.Gather()
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]int{} // metric name → series count
			for _, mf := range mfs {
				got[*mf.Name] = len(mf.Metric)
			}

			// Bundle-source series are independent of the transport
			// permutation: one series per reason, one collision pair per
			// source_kind, one passphrase series per source_name.
			if n := got["x509_source_errors_total"]; n != len(cert.BundleReasons) {
				t.Errorf("x509_source_errors_total: got %d series, want %d", n, len(cert.BundleReasons))
			}
			if n := got["x509_cert_collision_total"]; n != 1 {
				t.Errorf("x509_cert_collision_total: got %d, want 1", n)
			}
			if n := got["x509_cert_collision_dropped_total"]; n != 1 {
				t.Errorf("x509_cert_collision_dropped_total: got %d, want 1", n)
			}
			if n := got["x509_pkcs12_passphrase_failures_total"]; n != 1 {
				t.Errorf("x509_pkcs12_passphrase_failures_total: got %d, want 1", n)
			}
			if n := got["x509_jks_passphrase_failures_total"]; n != 1 {
				t.Errorf("x509_jks_passphrase_failures_total: got %d, want 1", n)
			}
			if n := got["x509_kube_transport_errors_total"]; n != tc.wantTransport {
				t.Errorf("x509_kube_transport_errors_total: got %d series, want %d", n, tc.wantTransport)
			}
			if n := got["x509_kube_watch_resyncs_total"]; n != tc.wantResyncs {
				t.Errorf("x509_kube_watch_resyncs_total: got %d, want %d", n, tc.wantResyncs)
			}

			// All pre-init'd series must be at value 0 (never incremented).
			for _, mf := range mfs {
				if !strings.HasPrefix(*mf.Name, "x509_") {
					continue
				}
				for _, m := range mf.Metric {
					if m.Counter == nil {
						continue
					}
					if v := m.Counter.GetValue(); v != 0 {
						t.Errorf("%s: pre-init'd series has value %v, want 0", *mf.Name, v)
					}
				}
			}
		})
	}
}

// TestStatsCacheTracksAllCounters is the regression guard for the
// `/` stats page: every field of CacheStats is fed by its canonical
// setter. A future setter that writes directly to the prometheus vec
// (the way `recordBundleErrors` historically did for sourceErrors)
// would silently leave the UI counter empty and this test would
// catch it.
func TestStatsCacheTracksAllCounters(t *testing.T) {
	r := New(Config{EnableStats: true}, nopLogger())

	r.MarkSourceError("file", "files", cert.ReasonWalkError)
	r.SetInformerQueueDepth("k8s", "secrets", 7)
	r.MarkWatchResync("k8s", "secrets")
	r.MarkPanic("walker")
	r.ObserveKubeRequest("LIST", "secrets", 5*time.Millisecond)

	stats := r.Stats()
	if got := stats.Errors["files:walk_error"]; got != 1 {
		t.Errorf("Errors[files:walk_error] = %v want 1", got)
	}
	if got := stats.QueueDepths["k8s:secrets"]; got != 7 {
		t.Errorf("QueueDepths[k8s:secrets] = %v want 7", got)
	}
	if got := stats.WatchResyncs["k8s:secrets"]; got != 1 {
		t.Errorf("WatchResyncs[k8s:secrets] = %v want 1", got)
	}
	if got := stats.Panics; got != 1 {
		t.Errorf("Panics = %v want 1", got)
	}
	if got := stats.KubeRequests; got != 1 {
		t.Errorf("KubeRequests = %v want 1", got)
	}
}

// TestStatsCacheUpdatedWhenDiagnosticsGated locks in the ordering
// inside `ObserveKubeRequest` and `SetInformerQueueDepth`: the UI
// counter update must happen BEFORE the nil-check on the diagnostic
// metric, so disabling `ExposeDiagnostics` doesn't blind the stats
// page.
func TestStatsCacheUpdatedWhenDiagnosticsGated(t *testing.T) {
	r := New(Config{EnableStats: true /* ExposeDiagnostics: false */}, nopLogger())
	if r.kubeRequestDuration != nil || r.informerQueueDepth != nil {
		t.Fatalf("test premise broken: diagnostic metrics should be nil when ExposeDiagnostics=false")
	}

	r.SetInformerQueueDepth("k8s", "secrets", 12)
	r.ObserveKubeRequest("GET", "secrets", time.Millisecond)

	stats := r.Stats()
	if got := stats.QueueDepths["k8s:secrets"]; got != 12 {
		t.Errorf("QueueDepths[k8s:secrets] = %v want 12 (UI must still update with diagnostics off)", got)
	}
	if got := stats.KubeRequests; got != 1 {
		t.Errorf("KubeRequests = %v want 1 (UI must still update with diagnostics off)", got)
	}
}

// TestBundleErrorsFeedUIStats verifies that errors emitted as part of
// a bundle (parse failures, bad passphrases, etc.) reach the UI
// counter cache that drives the `/` stats endpoint — previously they
// went straight to the prometheus vec and the stats page never saw
// them.
func TestBundleErrorsFeedUIStats(t *testing.T) {
	r := New(Config{EnableStats: true}, nopLogger())
	b := cert.Bundle{
		Source: cert.SourceRef{Kind: "file", Location: "/x.pem", SourceName: "files"},
		Errors: []cert.ItemError{
			{Index: -1, Reason: cert.ReasonBadPEM, Err: errors.New("nope")},
			{Index: -1, Reason: cert.ReasonBadPEM, Err: errors.New("nope")},
		},
	}
	r.Upsert(b)
	stats := r.Stats()
	if got := stats.Errors["files:bad_pem"]; got != 2 {
		t.Errorf("stats.Errors[files:bad_pem] = %v want 2", got)
	}
}

// TestPkcs12FailuresGatedOff verifies that when no source declares
// PKCS#12 (`Pkcs12InUse=false`), `recordBundleErrors` doesn't panic
// even though a bundle reports a passphrase failure — the metric
// simply isn't registered.
func TestPkcs12FailuresGatedOff(t *testing.T) {
	r := New(Config{}, nopLogger())
	b := cert.Bundle{
		Source: cert.SourceRef{Kind: "file", Location: "/x.pem", SourceName: "files"},
		Errors: []cert.ItemError{
			{Index: -1, Reason: cert.ReasonBadPassphrase, Err: errors.New("nope")},
		},
	}
	r.Upsert(b)
	if r.pkcs12PassphraseFailures != nil {
		t.Fatalf("pkcs12PassphraseFailures should be nil when Pkcs12InUse=false")
	}
	if got := testutil.ToFloat64(r.sourceErrors.WithLabelValues("file", "files", "bad_passphrase")); got != 1 {
		t.Errorf("source_errors_total{reason=bad_passphrase} = %v want 1", got)
	}
}

func TestJksFailuresGatedOff(t *testing.T) {
	// Twin of TestPkcs12FailuresGatedOff: a JKS bad-passphrase bundle
	// with JksInUse=false must not allocate the per-format counter, and
	// the generic source_errors_total still records it. Guards the nil
	// branch the format-aware routing relies on.
	r := New(Config{}, nopLogger())
	r.Upsert(cert.Bundle{
		Source: cert.SourceRef{Kind: "file", Location: "/x.jks", SourceName: "files", Format: cert.FormatJKS},
		Errors: []cert.ItemError{
			{Index: -1, Reason: cert.ReasonBadPassphrase, Err: errors.New("nope")},
		},
	})
	if r.jksPassphraseFailures != nil {
		t.Fatalf("jksPassphraseFailures should be nil when JksInUse=false")
	}
	if got := testutil.ToFloat64(r.sourceErrors.WithLabelValues("file", "files", "bad_passphrase")); got != 1 {
		t.Errorf("source_errors_total{reason=bad_passphrase} = %v want 1", got)
	}
}

func TestPreInitIsIdempotent(t *testing.T) {
	// Pre-init runs once per source at startup, but a future resync or
	// re-registration path could call it twice. WithLabelValues is
	// idempotent (returns the existing series), so a double call must
	// not duplicate series nor reset counts.
	r := New(Config{}, nopLogger())
	r.PreInitBundleSource(cert.KindKubeSecret, "kube")
	r.PreInitKubeTransport("kube", []string{"secrets"}, false)
	// Bump one series, then pre-init again.
	r.MarkTransportError("kube", "secrets", cert.ReasonWatchFlapped)
	r.PreInitBundleSource(cert.KindKubeSecret, "kube")
	r.PreInitKubeTransport("kube", []string{"secrets"}, false)

	reg := prometheus.NewRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatal(err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "x509_kube_transport_errors_total" {
			continue
		}
		if n := len(mf.Metric); n != len(cert.KubeTransportPerResourceReasons) {
			t.Fatalf("transport series count = %d after double pre-init, want %d (no duplication)", n, len(cert.KubeTransportPerResourceReasons))
		}
	}
	// The bumped count must survive the second pre-init.
	if got := testutil.ToFloat64(r.transportErrors.WithLabelValues("kube", "secrets", "watch_flapped")); got != 1 {
		t.Fatalf("watch_flapped = %v after re-pre-init, want 1 (not reset)", got)
	}
}

// TestExpiredAndNotBeforeGatedOff verifies the new defaults: with
// neither ExposeNotBefore nor ExposeExpired set, neither
// `x509_cert_not_before` nor `x509_cert_expired` shows up in
// `/metrics`, and `x509_cert_not_after` still does.
func TestExpiredAndNotBeforeGatedOff(t *testing.T) {
	r := New(Config{}, nopLogger())
	r.Upsert(bundleFile(mkCert(t, "leaf", 1), "/etc/leaf.pem"))
	reg := prometheus.NewRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatal(err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, mf := range mfs {
		names[*mf.Name] = true
	}
	if !names["x509_cert_not_after"] {
		t.Errorf("x509_cert_not_after must always be exposed")
	}
	if names["x509_cert_not_before"] {
		t.Errorf("x509_cert_not_before should be gated off by default")
	}
	if names["x509_cert_expired"] {
		t.Errorf("x509_cert_expired should not show up unless ExposeExpired is true")
	}
}

// TestDiagnosticsGatedOff verifies that the four self-introspection
// metrics gated by ExposeDiagnostics are absent from `/metrics` when
// the flag is off, regardless of whether the corresponding code paths
// fire.
func TestDiagnosticsGatedOff(t *testing.T) {
	r := New(Config{}, nopLogger())
	// Drive the code paths that would normally observe the gated
	// metrics. They must be no-ops here.
	r.ObserveParse("pem", 0)
	r.ObserveKubeRequest("get", "secrets", 0)
	r.MarkInformerScope("k8s", "cluster")
	r.SetInformerQueueDepth("k8s", "secrets", 5)

	reg := prometheus.NewRegistry()
	if err := reg.Register(r); err != nil {
		t.Fatal(err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		switch *mf.Name {
		case "x509_parse_duration_seconds",
			"x509_kube_request_duration_seconds",
			"x509_kube_informer_scope",
			"x509_informer_queue_depth":
			t.Errorf("%s should be gated off by default", *mf.Name)
		}
	}
}

func TestMarkSourceUp(t *testing.T) {
	r := New(Config{}, nopLogger())
	r.MarkSourceUp("file", "files", true)
	if got := testutil.ToFloat64(r.sourceUp.WithLabelValues("file", "files")); got != 1 {
		t.Fail()
	}
	r.MarkSourceUp("file", "files", false)
	if got := testutil.ToFloat64(r.sourceUp.WithLabelValues("file", "files")); got != 0 {
		t.Fail()
	}
}

func TestObserveAndMark(t *testing.T) {
	r := New(Config{ExposeDiagnostics: true}, nopLogger())
	r.ObserveParse("pem", 5*time.Millisecond)
	r.ObserveKubeRequest("LIST", "secrets", 12*time.Millisecond)
	r.MarkPanic("walker")
	r.MarkInformerScope("k8s", "cluster")
	r.SetInformerQueueDepth("k8s", "secrets", 7)
	r.MarkWatchResync("k8s", "secrets")
	r.MarkSourceError("file", "files", cert.ReasonWalkError)
	if got := testutil.ToFloat64(r.panicTotal.WithLabelValues("walker")); got != 1 {
		t.Fail()
	}
	if got := testutil.ToFloat64(r.informerScope.WithLabelValues("k8s", "cluster")); got != 1 {
		t.Fail()
	}
	if got := testutil.ToFloat64(r.informerScope.WithLabelValues("k8s", "namespace")); got != 0 {
		t.Fail()
	}
	if got := testutil.ToFloat64(r.informerQueueDepth.WithLabelValues("k8s", "secrets")); got != 7 {
		t.Fail()
	}
	if got := testutil.ToFloat64(r.watchResyncs.WithLabelValues("k8s", "secrets")); got != 1 {
		t.Fail()
	}
	if got := testutil.ToFloat64(r.sourceErrors.WithLabelValues("file", "files", "walk_error")); got != 1 {
		t.Fail()
	}
}

func TestSanitiseLabel(t *testing.T) {
	cases := map[string]string{
		"app.kubernetes.io/name": "app_kubernetes_io_name",
		"":                       "_",
		"123":                    "_123",
		"foo-bar":                "foo_bar",
	}
	for in, want := range cases {
		if got := sanitiseLabel(in); got != want {
			t.Errorf("sanitiseLabel(%q) = %q want %q", in, got, want)
		}
	}
}

func TestTrimPath(t *testing.T) {
	if trimPath("/a/b/c", 1) != "/b/c" {
		t.Fail()
	}
	if trimPath("/a/b/c", 0) != "/a/b/c" {
		t.Fail()
	}
	if trimPath("/a/b/c", 5) != "" {
		t.Fail()
	}
	if trimPath("a/b/c", 1) != "b/c" {
		t.Fail()
	}
}

func TestDnFields(t *testing.T) {
	got := dnFields([]string{"cn", "o", "extra"}, "SUBJECT_")
	if !equalSlices(got, []string{"O", "CN"}) {
		t.Fatalf("got %v", got)
	}
	if !equalSlices(dnFields(nil, "ISSUER_"), fieldsAll) {
		t.Fatal("nil should expand to all")
	}
}

func TestChartMetricLabelsFilterList(t *testing.T) {
	// The chart passes the same list to both subject and issuer fields.
	for _, tt := range []struct {
		name   string
		fields []string
		want   []string
	}{
		{"subject only", []string{"filepath", "secret_namespace", "secret_name", "subject_CN"}, []string{"subject_CN"}},
		{"issuer only", []string{"issuer_CN"}, []string{"issuer_CN"}},
		{"mixed", []string{"subject_CN", "issuer_O", "OU"}, []string{"issuer_O", "issuer_OU", "subject_OU", "subject_CN"}},
		{"bare and prefixed", []string{"cn", "subject_CN", " ISSUER_cn "}, []string{"issuer_CN", "subject_CN"}},
		{"location only", []string{"filepath"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newSchema(Config{SubjectFields: tt.fields, IssuerFields: tt.fields})
			var got []string
			for _, name := range s.names {
				if strings.HasPrefix(name, "subject_") || strings.HasPrefix(name, "issuer_") {
					got = append(got, name)
				}
			}
			if !slices.Equal(got, tt.want) || !slices.Contains(s.names, "filepath") || !slices.Contains(s.names, "serial_number") {
				t.Fatalf("labels %v, want DN fields %v and location and serial labels", s.names, tt.want)
			}
		})
	}
}

func equalSlices(a, b []string) bool {
	return strings.Join(a, ",") == strings.Join(b, ",")
}

func TestKubeSecretLabels(t *testing.T) {
	c := mkCert(t, "leaf", 5)
	b := cert.Bundle{
		Source: cert.SourceRef{
			Kind: "kube-secret", Location: "ns/secret-a", Key: "tls.crt",
			SourceName: "kube",
			Attributes: map[string]string{"secret_label/app": "demo"},
		},
		Items: []cert.Item{{Index: 0, Cert: c}},
	}
	r := New(Config{ExposedSecretLabels: []string{"app"}}, nopLogger())
	r.Upsert(b)
	reg := prometheus.NewRegistry()
	_ = reg.Register(r)
	mfs, _ := reg.Gather()
	saw := false
	for _, mf := range mfs {
		if *mf.Name != "x509_cert_not_after" {
			continue
		}
		for _, m := range mf.Metric {
			for _, l := range m.Label {
				if l.GetName() == "source_name" {
					t.Fatal("unexpected source_name in the default label schema")
				}
				if *l.Name == "secret_label_app" && *l.Value == "demo" {
					saw = true
				}
			}
		}
	}
	if !saw {
		t.Fatal("exposed secret label missing")
	}
}
