package registry

import (
	"maps"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

func TestNonUTF8FilenamesStayDistinct(t *testing.T) {
	r := New(Config{Collision: CollisionNever}, nopLogger())
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(r)
	c := mkCert(t, "leaf", 1)
	for _, path := range []string{"\xff", "\xfe", "�", "~hex:ff", "é.pem"} {
		r.Upsert(bundleFile(c, path))
	}
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, family := range families {
		if family.GetName() != "x509_cert_not_after" {
			continue
		}
		for _, metric := range family.Metric {
			var filename, path string
			for _, label := range metric.Label {
				switch label.GetName() {
				case "filename":
					filename = label.GetValue()
				case "filepath":
					path = label.GetValue()
				}
			}
			got[filename] = path
		}
	}
	want := map[string]string{
		"~hex:ff": "~hex:ff", "~hex:fe": "~hex:fe", "�": "�",
		"~hex:7e6865783a6666": "~hex:7e6865783a6666", "é.pem": "é.pem",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("got filenames and paths %v, want %v", got, want)
	}
}

func TestEncodedLabelsAcrossMetrics(t *testing.T) {
	r := New(Config{ExposeSourceName: true, ExposePerCertError: true, ExposedSecretLabels: []string{"team"}}, nopLogger())
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(r)
	c := mkCert(t, "leaf", 1)
	c.Subject.CommonName = "\x80"
	crl := mkCRL(t, "ca", 1, time.Now().Add(time.Hour))
	crl.Issuer.CommonName = "\x81"
	ref := cert.SourceRef{
		Kind: cert.KindKubeSecret, Location: "ns/object", Key: "tls.crt", SourceName: "\x82",
		Attributes: map[string]string{cert.AttrSecretLabelPrefix + "team": "\x83"},
	}
	r.PreInitBundleSource(ref.Kind, ref.SourceName)
	r.MarkSourceUp(ref.Kind, ref.SourceName, true)
	r.Upsert(cert.Bundle{
		Source: ref, Items: []cert.Item{{Cert: c}},
		RevocationItems: []cert.RevocationItem{{CRL: crl}},
		Errors:          []cert.ItemError{{Index: 1, Reason: cert.ReasonBadPEM}},
	})
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, family := range families {
		name := family.GetName()
		switch name {
		case "x509_cert_not_after", "x509_cert_error", "x509_crl_next_update", "x509_source_up", "x509_source_bundles", "x509_source_errors_total":
		default:
			continue
		}
		for _, m := range family.Metric {
			labels := map[string]string{}
			for _, l := range m.Label {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["source_name"] != "~hex:82" {
				t.Errorf("%s unexpected source label: %v", name, labels)
			}
			if team, ok := labels["secret_label_team"]; ok && team != "~hex:83" {
				t.Errorf("%s unexpected team label: %q", name, team)
			}
			if name == "x509_cert_not_after" && labels["subject_CN"] != "~hex:80" ||
				name == "x509_crl_next_update" && labels["issuer_CN"] != "~hex:81" {
				t.Errorf("%s unexpected DN labels: %v", name, labels)
			}
			counts[name]++
		}
	}
	if len(counts) != 6 || counts["x509_cert_error"] != 2 || counts["x509_source_errors_total"] != len(cert.BundleReasons) {
		t.Fatalf("missing or duplicate encoded series: %v", counts)
	}
	r.Delete(ref)
	if r.Stats().TotalBundles != 0 {
		t.Fatal("original source reference no longer identifies the bundle")
	}
}
