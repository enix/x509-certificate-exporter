package pkcs12

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	pk "software.sslmate.com/src/go-pkcs12"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

const passphrase = "letmein"

func genCA(t *testing.T, cn string) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := x509.ParseCertificate(der)
	return key, x
}

func genLeaf(t *testing.T, cn string, caKey *ecdsa.PrivateKey, caCert *x509.Certificate) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, caCert, &key.PublicKey, caKey)
	x, _ := x509.ParseCertificate(der)
	return key, x
}

func TestParseChain(t *testing.T) {
	caKey, caCert := genCA(t, "rootCA")
	leafKey, leafCert := genLeaf(t, "leaf", caKey, caCert)
	data, err := pk.Modern.Encode(leafKey, leafCert, []*x509.Certificate{caCert}, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	b := New().Parse(data, cert.SourceRef{Kind: "file"}, cert.ParseOptions{Pkcs12Passphrase: passphrase})
	if len(b.Items) != 2 {
		t.Fatalf("want 2 items got %d (errs %v)", len(b.Items), b.Errors)
	}
	if b.Items[0].Role != cert.RoleLeaf {
		t.Fatalf("first should be leaf, got %s", b.Items[0].Role)
	}
	if b.Items[1].Role != cert.RoleIntermediate {
		// CA in a Chain context is classified as intermediate.
		t.Fatalf("second should be intermediate, got %s", b.Items[1].Role)
	}
}

func TestParseTrustStore(t *testing.T) {
	_, ca1 := genCA(t, "ca1")
	_, ca2 := genCA(t, "ca2")
	data, err := pk.Modern.EncodeTrustStore([]*x509.Certificate{ca1, ca2}, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	b := New().Parse(data, cert.SourceRef{Kind: "file"}, cert.ParseOptions{Pkcs12Passphrase: passphrase})
	if len(b.Items) != 2 {
		t.Fatalf("want 2 items got %d", len(b.Items))
	}
	for _, it := range b.Items {
		if it.Role != cert.RoleCA {
			t.Fatalf("trust store entries should be CA, got %s", it.Role)
		}
	}
}

func TestParseBadPassphrase(t *testing.T) {
	caKey, caCert := genCA(t, "rootCA")
	leafKey, leafCert := genLeaf(t, "leaf", caKey, caCert)
	data, _ := pk.Modern.Encode(leafKey, leafCert, []*x509.Certificate{caCert}, passphrase)
	b := New().Parse(data, cert.SourceRef{}, cert.ParseOptions{Pkcs12Passphrase: "wrong"})
	if !b.HasFatalError() || b.Errors[0].Reason != cert.ReasonBadPassphrase {
		t.Fatalf("expected bad_passphrase, got %v", b.Errors)
	}
}

func TestParseEmptyTrustStore(t *testing.T) {
	for _, tc := range []struct {
		name    string
		encoder *pk.Encoder
		pass    string
	}{
		{"encrypted", pk.Modern, passphrase},
		{"passwordless", pk.Passwordless, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := tc.encoder.EncodeTrustStore(nil, tc.pass)
			if err != nil {
				t.Fatal(err)
			}
			b := New().Parse(data, cert.SourceRef{}, cert.ParseOptions{Pkcs12Passphrase: tc.pass})
			if len(b.Items) != 0 || len(b.Errors) != 1 || !b.HasFatalError() || b.Errors[0].Reason != cert.ReasonNoCertificateFound {
				t.Fatalf("want no_certificate_found for an empty truststore, got %+v", b)
			}
		})
	}
}

// OpenSSL 4 generated these truststores from the same public certificate.
//
//	openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
//	  -noenc -subj '/CN=x509-synthetic-test' -keyout /dev/null -out public.pem
//	openssl pkcs12 -export -in public.pem -nokeys -jdktrust anyExtendedKeyUsage \
//	  -passout 'pass:fixture-é' -out testdata/openssl-bmp.p12
//	openssl pkcs12 -export -in public.pem -nokeys -jdktrust anyExtendedKeyUsage \
//	  -passout 'pass:fixture-é-😀' -out testdata/openssl-supplementary.p12
func TestOpenSSLUnicodePassphrase(t *testing.T) {
	data, err := os.ReadFile("testdata/openssl-bmp.p12")
	if err != nil {
		t.Fatal(err)
	}
	b := New().Parse(data, cert.SourceRef{}, cert.ParseOptions{Pkcs12Passphrase: "fixture-é"})
	if len(b.Errors) != 0 || len(b.Items) != 1 || b.Items[0].Cert.Subject.CommonName != "x509-synthetic-test" {
		t.Fatalf("want one certificate with a BMP passphrase, got %d items and %v", len(b.Items), b.Errors)
	}

	data, err = os.ReadFile("testdata/openssl-supplementary.p12")
	if err != nil {
		t.Fatal(err)
	}
	const pass = "fixture-é-😀"
	for _, tryEmpty := range []bool{false, true} {
		b = New().Parse(data, cert.SourceRef{}, cert.ParseOptions{Pkcs12Passphrase: pass, Pkcs12TryEmpty: tryEmpty})
		if len(b.Items) != 0 || len(b.Errors) != 1 || !b.HasFatalError() || b.Errors[0].Reason != cert.ReasonBadPassphrase {
			t.Fatalf("tryEmpty=%t: want bad_passphrase, got %d items and %v", tryEmpty, len(b.Items), b.Errors)
		}
		if msg := b.Errors[0].Err.Error(); !strings.Contains(msg, "UCS-2") || strings.Contains(msg, pass) {
			t.Fatal("expected an encoding error without the passphrase")
		}
	}
}

func TestParseTryEmpty(t *testing.T) {
	caKey, caCert := genCA(t, "rootCA")
	leafKey, leafCert := genLeaf(t, "leaf", caKey, caCert)
	// Encode with empty passphrase
	data, err := pk.Passwordless.Encode(leafKey, leafCert, []*x509.Certificate{caCert}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, pass := range []string{"wrong", "fixture-é-😀"} {
		b := New().Parse(data, cert.SourceRef{}, cert.ParseOptions{Pkcs12Passphrase: pass, Pkcs12TryEmpty: true})
		if len(b.Errors) != 0 || len(b.Items) == 0 {
			t.Fatalf("try-empty fallback should succeed, got %d items and %v", len(b.Items), b.Errors)
		}
	}
}

func TestParseGarbage(t *testing.T) {
	b := New().Parse([]byte("garbage"), cert.SourceRef{}, cert.ParseOptions{Pkcs12Passphrase: passphrase})
	if !b.HasFatalError() || b.Errors[0].Reason != cert.ReasonBadPKCS12 {
		t.Fatalf("expected bad_pkcs12, got %v", b.Errors)
	}
}

func TestFormat(t *testing.T) {
	if New().Format() != "pkcs12" {
		t.Fail()
	}
}
