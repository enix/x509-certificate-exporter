package pem

import (
	"bytes"
	_ "embed"
	"encoding/asn1"
	encpem "encoding/pem"
	"testing"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// Public fixture generated with OpenSSL. No private key is needed to run tests.
//
//	openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
//	  -noenc -subj '/CN=trusted.example.test' -days 365 -keyout /dev/null | \
//	  openssl x509 -addtrust serverAuth -addreject clientAuth -setalias 'Root CA' \
//	    -out testdata/openssl-trusted.pem
//
//go:embed testdata/openssl-trusted.pem
var opensslTrusted []byte

func TestOpenSSLTrustedCertificate(t *testing.T) {
	block, _ := encpem.Decode(opensslTrusted)
	if block == nil || block.Type != "TRUSTED CERTIFICATE" {
		t.Fatal("expected an OpenSSL trusted certificate fixture")
	}
	var certDER asn1.RawValue
	aux, err := asn1.Unmarshal(block.Bytes, &certDER)
	if err != nil || len(aux) == 0 {
		t.Fatalf("fixture must include auxiliary trust data, got %d bytes, err %v", len(aux), err)
	}

	b := New().Parse(opensslTrusted, cert.SourceRef{}, cert.ParseOptions{})
	if len(b.Items) != 1 || len(b.Errors) != 0 {
		t.Fatalf("got %d certificates, errors %v", len(b.Items), b.Errors)
	}
	got := b.Items[0]
	if got.Cert.Subject.CommonName != "trusted.example.test" || !bytes.Equal(got.Cert.Raw, certDER.FullBytes) {
		t.Fatal("trust metadata must not change the certificate identity or raw DER")
	}
}

func TestCertificateAuxiliaryData(t *testing.T) {
	leaf, leafPEM := gen(t, "leaf", false)
	// Optional key ID, then an implicit [1] list of AlgorithmIdentifiers
	// with and without parameters.
	keyAndOther := []byte{
		0x30, 0x11, 0x04, 0x01, 0xff, 0xa1, 0x0c,
		0x30, 0x03, 0x06, 0x01, 0x2a,
		0x30, 0x05, 0x06, 0x01, 0x2a, 0x05, 0x00,
	}
	for _, tc := range []struct {
		name, blockType string
		trailer         []byte
		valid           bool
	}{
		{"empty auxiliary sequence", "TRUSTED CERTIFICATE", []byte{0x30, 0}, true},
		{"key ID and other algorithms", "TRUSTED CERTIFICATE", keyAndOther, true},
		{"regular cert with auxiliary data", "CERTIFICATE", keyAndOther, false},
		{"second certificate", "TRUSTED CERTIFICATE", leaf.Raw, false},
		{"truncated sequence", "TRUSTED CERTIFICATE", []byte{0x30, 1}, false},
		{"trailing data", "TRUSTED CERTIFICATE", []byte{0x30, 0, 0}, false},
		{"unexpected field", "TRUSTED CERTIFICATE", []byte{0x30, 2, 0x05, 0}, false},
		{"invalid trust OID", "TRUSTED CERTIFICATE", []byte{0x30, 4, 0x30, 2, 0x06, 0}, false},
		{"invalid alias", "TRUSTED CERTIFICATE", []byte{0x30, 3, 0x0c, 1, 0xff}, false},
		{"invalid algorithm", "TRUSTED CERTIFICATE", []byte{0x30, 4, 0xa1, 2, 0x30, 0}, false},
		{"nonempty NULL parameter", "TRUSTED CERTIFICATE", []byte{
			0x30, 10, 0xa1, 8, 0x30, 6, 0x06, 1, 0x2a, 0x05, 1, 0,
		}, false},
		{"constructed NULL parameter", "TRUSTED CERTIFICATE", []byte{
			0x30, 9, 0xa1, 7, 0x30, 5, 0x06, 1, 0x2a, 0x25, 0,
		}, false},
		{"OID parameter", "TRUSTED CERTIFICATE", []byte{
			0x30, 10, 0xa1, 8, 0x30, 6, 0x06, 1, 0x2a, 0x06, 1, 0x2b,
		}, true},
		{"multiple algorithm parameters", "TRUSTED CERTIFICATE", []byte{
			0x30, 11, 0xa1, 9, 0x30, 7, 0x06, 1, 0x2a, 0x05, 0, 0x05, 0,
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der := append(bytes.Clone(leaf.Raw), tc.trailer...)
			p := encpem.EncodeToMemory(&encpem.Block{Type: tc.blockType, Bytes: der})
			b := New().Parse(append(p, leafPEM...), cert.SourceRef{}, cert.ParseOptions{})
			if tc.valid {
				if len(b.Errors) != 0 || len(b.Items) != 2 || !bytes.Equal(b.Items[0].Cert.Raw, leaf.Raw) {
					t.Fatalf("valid trailer, got %d certificates, errors %v", len(b.Items), b.Errors)
				}
				return
			}
			if len(b.Errors) != 1 || b.Errors[0].Index != 0 || b.Errors[0].Reason != cert.ReasonBadPEM {
				t.Fatalf("want bad_pem at index 0, got %v", b.Errors)
			}
			if len(b.Items) != 1 || b.Items[0].Index != 1 || b.Items[0].Role != cert.RoleLeaf {
				t.Fatalf("failed to recover the following leaf: %v", b.Items)
			}
		})
	}
}
