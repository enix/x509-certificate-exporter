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

func TestParseTrustedCertificateInBundle(t *testing.T) {
	ca, caPEM := gen(t, "scoped CA", true)
	_, leafPEM := gen(t, "leaf", false)
	// OpenSSL appends an ASN.1 sequence with local trust settings after the certificate.
	aux, err := asn1.Marshal(struct {
		Trust  []asn1.ObjectIdentifier
		Reject []asn1.ObjectIdentifier `asn1:"tag:0"`
	}{
		Trust:  []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 2}},
		Reject: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	withAux := append(bytes.Clone(ca.Raw), aux...)
	tests := []struct {
		name      string
		blockType string
		data      []byte
		wantError bool
	}{
		{name: "trusted with metadata", blockType: "TRUSTED CERTIFICATE", data: withAux},
		{name: "trusted without metadata", blockType: "TRUSTED CERTIFICATE", data: ca.Raw},
		{name: "truncated metadata", blockType: "TRUSTED CERTIFICATE", data: withAux[:len(withAux)-1], wantError: true},
		{name: "unexpected metadata field", blockType: "TRUSTED CERTIFICATE", data: append(bytes.Clone(ca.Raw), 0x30, 0x02, 0x05, 0x00), wantError: true},
		{name: "trailing garbage", blockType: "TRUSTED CERTIFICATE", data: append(bytes.Clone(withAux), 0xff), wantError: true},
		{name: "invalid certificate", blockType: "TRUSTED CERTIFICATE", data: []byte{0x30, 0x00}, wantError: true},
		{name: "plain block with trailing data", blockType: "CERTIFICATE", data: withAux, wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			block := encpem.EncodeToMemory(&encpem.Block{Type: tt.blockType, Bytes: tt.data})
			input := append(bytes.Clone(leafPEM), block...)
			input = append(input, caPEM...)
			b := New().Parse(input, cert.SourceRef{Kind: "file"}, cert.ParseOptions{})
			if tt.wantError {
				if len(b.Items) != 2 || len(b.Errors) != 1 || b.Errors[0].Index != 1 || b.Errors[0].Reason != cert.ReasonBadPEM {
					t.Fatalf("want two good certificates and one bad_pem error at index 1, got %d items and %v", len(b.Items), b.Errors)
				}
				if b.Items[1].Index != 2 || !bytes.Equal(b.Items[1].Cert.Raw, ca.Raw) {
					t.Fatal("the CA after the bad block should still be parsed")
				}
				return
			}
			if len(b.Items) != 3 || len(b.Errors) != 0 {
				t.Fatalf("want leaf, trusted CA and plain CA with no errors, got %d items and %v", len(b.Items), b.Errors)
			}
			item := b.Items[1]
			if item.Index != 1 || item.Role != cert.RoleCA || !bytes.Equal(item.Cert.Raw, ca.Raw) || !item.Cert.NotAfter.Equal(ca.NotAfter) {
				t.Fatalf("trusted block should yield the original CA and its expiry")
			}
		})
	}
}
