// Package crl reads Certificate Revocation Lists (RFC 5280 §5) without
// their revoked certificates.
package crl

import (
	"crypto/x509"
	"errors"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// ErrTrailingData is the error that parsers report for data after a CRL.
var ErrTrailingData = errors.New("trailing data after the CRL")

var errMalformed = errors.New("malformed CRL")

// Parse reads the first CRL of der and returns the bytes that follow it.
//
// The result is the same as from x509.ParseRevocationList, except that
// RevokedCertificateEntries and RevokedCertificates are empty. Decoded, they
// take seven to nine times their size in the CRL, and public CRLs list
// hundreds of thousands of certificates. Parse steps over them and does not
// check their content. It also accepts CRLs of version 1.
func Parse(der []byte) (list *x509.RevocationList, rest []byte, err error) {
	input := cryptobyte.String(der)
	var raw, rawTBS, revoked cryptobyte.String
	if !input.ReadASN1Element(&raw, asn1.SEQUENCE) {
		return nil, nil, errMalformed
	}
	outer := raw
	if !outer.ReadASN1(&outer, asn1.SEQUENCE) || !outer.ReadASN1Element(&rawTBS, asn1.SEQUENCE) {
		return nil, nil, errMalformed
	}
	tbs := rawTBS
	if !tbs.ReadASN1(&tbs, asn1.SEQUENCE) {
		return nil, nil, errMalformed
	}
	tail := tbs
	if !tail.SkipOptionalASN1(asn1.INTEGER) || // version
		!tail.SkipASN1(asn1.SEQUENCE) || // signature algorithm
		!tail.SkipASN1(asn1.SEQUENCE) || // issuer
		!skipTime(&tail) || // thisUpdate
		!skipTime(&tail) { // nextUpdate, optional
		return nil, nil, errMalformed
	}
	head := tbs[:len(tbs)-len(tail)]
	var present bool
	ok := tail.ReadOptionalASN1(&revoked, &present, asn1.SEQUENCE)
	for ok && !revoked.Empty() {
		ok = revoked.SkipASN1(asn1.SEQUENCE)
	}
	if !ok {
		return nil, nil, errors.New("malformed list of revoked certificates")
	}

	// The standard library reads a copy of the CRL with an empty list.
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
			if !head.PeekASN1Tag(asn1.INTEGER) {
				b.AddASN1Int64(1) // stands for version 2, the only one it accepts
			}
			b.AddBytes(head)
			if present {
				b.AddASN1(asn1.SEQUENCE, func(*cryptobyte.Builder) {})
			}
			b.AddBytes(tail) // extensions
		})
		b.AddBytes(outer) // signature algorithm and signature
	})
	short, err := b.Bytes()
	if err != nil {
		return nil, nil, err
	}
	list, err = x509.ParseRevocationList(short)
	if err != nil {
		return nil, nil, err
	}
	list.Raw, list.RawTBSRevocationList = raw, rawTBS
	return list, input, nil
}

// skipTime steps over a time, if there is one.
func skipTime(s *cryptobyte.String) bool {
	if s.PeekASN1Tag(asn1.GeneralizedTime) {
		return s.SkipASN1(asn1.GeneralizedTime)
	}
	return s.SkipOptionalASN1(asn1.UTCTime)
}
