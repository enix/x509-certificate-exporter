package crl

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// tbsCertList can leave out fields that x509.CreateRevocationList requires.
type tbsCertList struct {
	Version    int `asn1:"optional"`
	Signature  pkix.AlgorithmIdentifier
	Issuer     pkix.RDNSequence
	ThisUpdate time.Time                 `asn1:"optional"`
	NextUpdate time.Time                 `asn1:"optional"`
	Revoked    []pkix.RevokedCertificate `asn1:"optional"`
	Extensions []pkix.Extension          `asn1:"optional,explicit,tag:0"`
}

var (
	thisUpdate = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	nextUpdate = thisUpdate.AddDate(0, 0, 7)
	extensions = []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 20}, Value: []byte{2, 1, 42}}, // cRLNumber
		{Id: asn1.ObjectIdentifier{1, 2, 3}, Critical: true, Value: []byte{5, 0}},
	}
	revoked = []pkix.RevokedCertificate{
		{SerialNumber: big.NewInt(7), RevocationTime: thisUpdate},
		{SerialNumber: big.NewInt(1 << 60), RevocationTime: thisUpdate, Extensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 21}, Value: []byte{10, 1, 1}}, // reasonCode
		}},
	}
)

func encode(t testing.TB, tbs tbsCertList) []byte {
	t.Helper()
	tbs.Signature.Algorithm = asn1.ObjectIdentifier{1, 3, 101, 112}
	tbs.Issuer = pkix.Name{Country: []string{"FR"}, CommonName: "issuer"}.ToRDNSequence()
	der, err := asn1.Marshal(struct {
		TBS       tbsCertList
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{tbs, tbs.Signature, asn1.BitString{Bytes: make([]byte, 64), BitLength: 512}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func samples(t testing.TB) map[string][]byte {
	t.Helper()
	full := encode(t, tbsCertList{1, pkix.AlgorithmIdentifier{}, nil, thisUpdate, nextUpdate, revoked, extensions})
	return map[string][]byte{
		"full":          full,
		"followed":      slices.Concat(full, full),
		"no entries":    encode(t, tbsCertList{Version: 1, ThisUpdate: thisUpdate, NextUpdate: nextUpdate, Extensions: extensions}),
		"empty entries": encode(t, tbsCertList{Version: 1, ThisUpdate: thisUpdate, NextUpdate: nextUpdate, Revoked: revoked[:0]}),
		"no deadline":   encode(t, tbsCertList{Version: 1, ThisUpdate: thisUpdate, Revoked: revoked, Extensions: extensions}),
		"no extensions": encode(t, tbsCertList{Version: 1, ThisUpdate: thisUpdate, NextUpdate: nextUpdate, Revoked: revoked}),
		"year 2050":     encode(t, tbsCertList{Version: 1, ThisUpdate: thisUpdate, NextUpdate: nextUpdate.AddDate(30, 0, 0), Revoked: revoked}),
	}
}

// compare checks that Parse returns the same fields as the standard library,
// without the entries. It reports false if the standard library refuses der.
func compare(t *testing.T, der []byte) bool {
	t.Helper()
	want, err := x509.ParseRevocationList(der)
	if err != nil {
		return false
	}
	want.RevokedCertificateEntries = nil
	want.RevokedCertificates = nil //nolint:staticcheck // deprecated copy of the entries
	got, rest, err := Parse(der)
	if err != nil {
		t.Fatalf("Parse refuses a valid CRL: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Parse = %+v\nwant %+v", got, want)
	}
	if !bytes.Equal(rest, der[len(want.Raw):]) {
		t.Errorf("Parse returns %d bytes after the CRL, want %d", len(rest), len(der)-len(want.Raw))
	}
	return true
}

func TestParse(t *testing.T) {
	for name, der := range samples(t) {
		t.Run(name, func(t *testing.T) {
			if !compare(t, der) {
				t.Fatal("crypto/x509 refuses this sample")
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	for _, der := range samples(f) {
		f.Add(der)
	}
	f.Fuzz(func(t *testing.T, der []byte) { compare(t, der) })
}

func TestParseVersion1(t *testing.T) {
	// Written by openssl ca -gencrl without a crlnumber file.
	block, _ := pem.Decode([]byte(`-----BEGIN X509 CRL-----
MIGWMEowBQYDK2VwMA0xCzAJBgNVBAMMAnYxFw0yNjEyMzAxMjAwMDBaFw0yNzAx
MzAxMjAwMDBaMBQwEgIBBxcNMjYxMjMwMDAwMDAwWjAFBgMrZXADQQCeB3YG6iGu
WWRk2lOEEjbZu4I1wEoYTOlhZNL9x4dv8CjGFG8q3EKcNO5q+CJXecikAQlZsuK3
AL1YsUgVF0IG
-----END X509 CRL-----`))
	list, rest, err := Parse(block.Bytes)
	if err != nil || len(rest) != 0 {
		t.Fatalf("Parse error = %v with %d bytes left", err, len(rest))
	}
	if list.Issuer.CommonName != "v1" || list.Number != nil || !bytes.Equal(list.Raw, block.Bytes) ||
		!list.ThisUpdate.Equal(time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)) ||
		!list.NextUpdate.Equal(time.Date(2027, 1, 30, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("Parse = %+v", list)
	}
}

func TestParseInvalid(t *testing.T) {
	full := samples(t)["full"]
	replace := func(from, to string) []byte { return bytes.Replace(full, []byte(from), []byte(to), 1) }
	for _, tc := range []struct {
		name string
		der  []byte
		want string
	}{
		{"empty", nil, "malformed CRL"},
		{"truncated", full[:len(full)-1], "malformed CRL"},
		{"other object", []byte{0x30, 4, 0x30, 2, 2, 0}, "malformed CRL"},
		{"version 3", replace("\x02\x01\x01", "\x02\x01\x02"), "unsupported crl version"},
		{"no date", encode(t, tbsCertList{Version: 1, Extensions: extensions}), "unsupported time format"},
		{"damaged entry", replace("\x30\x12\x02\x01\x07", "\x31\x12\x02\x01\x07"), "malformed list of revoked certificates"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if list, _, err := Parse(tc.der); list != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse = %v, %v, want %q", list, err, tc.want)
			}
		})
	}
}

func TestParseAllocations(t *testing.T) {
	der := encode(t, tbsCertList{Version: 1, ThisUpdate: thisUpdate, Revoked: slices.Repeat(revoked, 5000)})
	if n := testing.AllocsPerRun(1, func() { _, _, _ = Parse(der) }); n > 1000 {
		t.Errorf("Parse allocates %v objects for a CRL with 10000 entries", n)
	}
}
