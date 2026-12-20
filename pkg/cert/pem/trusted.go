package pem

import (
	"crypto/x509"
	encpem "encoding/pem"
	"errors"
	"unicode/utf8"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

func parseCertificate(block *encpem.Block) (*x509.Certificate, error) {
	if block.Type != "TRUSTED CERTIFICATE" {
		return x509.ParseCertificate(block.Bytes)
	}

	// OpenSSL can append one X509_CERT_AUX object after the certificate
	// in a trusted block. Keep only the certificate DER for identity and
	// metrics. The exporter does not interpret local trust policies.
	input := cryptobyte.String(block.Bytes)
	var der cryptobyte.String
	if !input.ReadASN1Element(&der, asn1.SEQUENCE) {
		return nil, errors.New("invalid trusted certificate")
	}
	if !input.Empty() && !validAux(input) {
		return nil, errors.New("invalid OpenSSL certificate auxiliary data")
	}
	return x509.ParseCertificate(der)
}

// X509_CERT_AUX (OpenSSL crypto/x509/x_x509a.c) has five optional fields
// in this order. Check the contents as well as the outer sequence so a
// second certificate or unrelated trailing data cannot pass as metadata.
func validAux(input cryptobyte.String) bool {
	var aux, trust, reject, alias, other cryptobyte.String
	if !input.ReadASN1(&aux, asn1.SEQUENCE) || !input.Empty() ||
		!aux.ReadOptionalASN1(&trust, nil, asn1.SEQUENCE) ||
		!aux.ReadOptionalASN1(&reject, nil, asn1.Tag(0).ContextSpecific().Constructed()) ||
		!aux.ReadOptionalASN1(&alias, nil, asn1.UTF8String) || !utf8.Valid(alias) ||
		!aux.SkipOptionalASN1(asn1.OCTET_STRING) || // key ID
		!aux.ReadOptionalASN1(&other, nil, asn1.Tag(1).ContextSpecific().Constructed()) ||
		!aux.Empty() {
		return false
	}

	for _, purposes := range []cryptobyte.String{trust, reject} {
		for !purposes.Empty() {
			if !readOID(&purposes) {
				return false
			}
		}
	}
	// Each AlgorithmIdentifier contains one OID and optional parameters.
	for !other.Empty() {
		var algorithm, params cryptobyte.String
		if !other.ReadASN1(&algorithm, asn1.SEQUENCE) || !readOID(&algorithm) {
			return false
		}
		if algorithm.Empty() {
			continue
		}
		var tag asn1.Tag
		if !algorithm.ReadAnyASN1(&params, &tag) || !algorithm.Empty() {
			return false
		}
		// Parameters depend on the algorithm, but DER NULL is always
		// primitive with zero content octets.
		if tag == asn1.NULL.Constructed() || (tag == asn1.NULL && !params.Empty()) {
			return false
		}
	}
	return true
}

func readOID(input *cryptobyte.String) bool {
	var der cryptobyte.String
	var oid x509.OID
	return input.ReadASN1(&der, asn1.OBJECT_IDENTIFIER) && oid.UnmarshalBinary(der) == nil
}
