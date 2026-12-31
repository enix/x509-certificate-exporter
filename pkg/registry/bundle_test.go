package registry

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// The parsed form can take much more memory than the exported values.
func TestParsedObjectsAreReleased(t *testing.T) {
	r := New(Config{ExposePerCertError: true}, nopLogger())
	c, crl := mkCert(t, "cn", 1), mkCRL(t, "ca", 1, time.Now().Add(time.Hour))
	b := bundleFile(c, "/bundle.pem")
	b.RevocationItems = []cert.RevocationItem{{CRL: crl}}
	b.Errors = []cert.ItemError{{Index: 1, Reason: cert.ReasonBadPEM}}
	parsedCert, parsedCRL := weak.Make(c), weak.Make(crl)
	certBytes, crlBytes := weak.Make(&c.Raw[0]), weak.Make(&crl.Raw[0])
	r.Upsert(b)
	b = cert.Bundle{}
	runtime.GC()
	if parsedCert.Value() != nil || parsedCRL.Value() != nil || certBytes.Value() != nil || crlBytes.Value() != nil {
		t.Error("the registry keeps the parsed certificate or CRL in memory")
	}
	if got := r.Stats(); got.TotalItems != 1 || got.TotalCRLs != 1 {
		t.Errorf("stats = %+v", got)
	}
}

// A scrape reads the stored bundles after it has released the lock.
func TestScrapeDuringUpdates(t *testing.T) {
	r := New(Config{ExposedSecretLabels: []string{"team"}}, nopLogger())
	b := bundleFile(mkCert(t, "cn", 1), "ns/name")
	b.Source.Kind = cert.KindKubeSecret
	r.Upsert(b)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 200 {
			ref := b.Source
			ref.Attributes = map[string]string{cert.AttrSecretLabelPrefix + "team": strconv.Itoa(i)}
			r.UpdateAttributes(ref)
			r.Upsert(b)
		}
	})
	for range 20 {
		if n := testutil.CollectAndCount(r, "x509_cert_not_after"); n != 1 {
			t.Errorf("%d certificates in a scrape", n)
		}
	}
	wg.Wait()
}

func TestBundleValues(t *testing.T) {
	r := New(Config{ExposePerCertError: true}, nopLogger())
	number, _ := new(big.Int).SetString("100000000000000000000", 10)
	issuer, subject := pkix.Name{CommonName: "issuer"}, pkix.Name{CommonName: "subject"}
	b := r.newBundle(cert.Bundle{
		Source: cert.SourceRef{Kind: cert.KindFile, Location: "/a"},
		Items:  []cert.Item{{Index: 1, Cert: &x509.Certificate{Raw: []byte("cert"), SerialNumber: big.NewInt(5), Issuer: issuer, Subject: subject}}},
		RevocationItems: []cert.RevocationItem{
			{Index: 2, CRL: &x509.RevocationList{Raw: []byte("crl"), Number: number, Issuer: issuer}},
			{Index: 3, CRL: &x509.RevocationList{Raw: []byte("no number"), Issuer: issuer}},
		},
		Errors: []cert.ItemError{{Index: 4, Reason: "bad"}},
	})
	for _, tc := range []struct {
		entry                                    entry
		content, serial, number, issuer, subject string
	}{
		{b.certs[0], "cert\x00file:/a\x00\x00\x00\x00\x01", "5", "", "issuer", "subject"},
		{b.crls[0], "crl\x00file:/a\x00\x00\x00\x00\x02", "", "100000000000000000000", "issuer", ""},
		{b.crls[1], "no number\x00file:/a\x00\x00\x00\x00\x03", "", "", "issuer", ""},
		{b.failures[0], "bad\x00file:/a\x00\x00\x00\x00\x04", "", "", "", ""},
	} {
		if tc.entry.discriminator != sha256.Sum256([]byte(tc.content)) {
			t.Errorf("wrong discriminator for %q", tc.content)
		}
		labels := map[string]string{}
		for i, v := range r.descs.schema.values(b.source, &tc.entry, LabelOptions{}) {
			labels[r.descs.schema.names[i]] = v
		}
		if labels["serial_number"] != tc.serial || labels["crl_number"] != tc.number ||
			labels["issuer_CN"] != tc.issuer || labels["subject_CN"] != tc.subject {
			t.Errorf("wrong labels for %q: %v", tc.content, labels)
		}
	}
}

// Only a CRL can have no deadline. The zero time of a certificate is a date.
func TestNeverKeepsCertificateFromYearOne(t *testing.T) {
	r := New(Config{Collision: CollisionNever}, nopLogger())
	valid, expired := mkCert(t, "cn", 1), mkCert(t, "cn", 1)
	expired.NotAfter = time.Time{}
	b := bundleFile(valid, "/bundle.pem")
	b.Items = append(b.Items, cert.Item{Index: 1, Cert: expired})
	r.Upsert(b)
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(r)
	if got := gatherDiscriminators(t, g, CollisionNever)["x509_cert_not_after"][""]; got != float64(expired.NotAfter.Unix()) {
		t.Errorf("not_after = %v, want the certificate that expires first", got)
	}
}
