// Package pem implements the PEM FormatParser.
//
// Behaviour:
//   - iterate every PEM block;
//   - keep "CERTIFICATE" / "TRUSTED CERTIFICATE" blocks as Items, and
//     "X509 CRL" blocks as RevocationItems;
//   - silently ignore other block types (private keys, DH params, etc.);
//   - a malformed block of a known kind becomes an ItemError, the bundle keeps
//     processing the next blocks;
//   - a file with zero parsed Items and zero RevocationItems produces a
//     Bundle-level error with Index == -1 and reason "no_certificate_found";
//   - all good certs and CRLs are exposed as separate entries, no aggregation.
package pem

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	encpem "encoding/pem"
	"errors"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// Parser is the PEM FormatParser. It has no state and is safe for concurrent
// use. The zero value is usable.
type Parser struct{}

// New returns a Parser. Provided for symmetry with other parsers; the zero
// value works just as well.
func New() Parser { return Parser{} }

// Format implements cert.FormatParser.
func (Parser) Format() string { return cert.FormatPEM }

// Parse implements cert.FormatParser.
//
// TODO(memory): on cert-manager-style installs (hundreds of TLS Secrets
// referencing the same intermediate CA), every Bundle holds an
// independently parsed copy of the shared CA — wasting ~2 MB per 500
// secrets versus the ~5 KB theoretical floor. A SHA-256(DER) → cached
// *x509.Certificate interner here would dedupe shared chain links. Not
// a leak (cleared on Bundle drop), just byte-level redundancy. Deferred
// until the steady-state heap profile says it matters — see Lot 4 of
// the audit plan.
func (Parser) Parse(data []byte, ref cert.SourceRef, _ cert.ParseOptions) cert.Bundle {
	b := cert.Bundle{Source: ref}

	rest := data
	idx := 0
	crlIdx := 0
	for {
		var block *encpem.Block
		block, rest = encpem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE", "TRUSTED CERTIFICATE":
			x, err := parseCertificate(block)
			if err != nil {
				b.Errors = append(b.Errors, cert.ItemError{
					Index:  idx,
					Reason: cert.ReasonBadPEM,
					Err:    err,
				})
				idx++
				continue
			}
			b.Items = append(b.Items, cert.Item{
				Index: idx,
				Cert:  x,
				Role:  classify(x, idx),
			})
			idx++
		case "X509 CRL":
			crl, err := x509.ParseRevocationList(block.Bytes)
			if err != nil {
				b.Errors = append(b.Errors, cert.ItemError{
					Index:  crlIdx,
					Reason: cert.ReasonBadCRL,
					Err:    err,
				})
				crlIdx++
				continue
			}
			b.RevocationItems = append(b.RevocationItems, cert.RevocationItem{
				Index: crlIdx,
				CRL:   crl,
			})
			crlIdx++
		default:
			// Not a cert or CRL: silently ignore (keys, DH params, etc.).
			continue
		}
	}

	if len(b.Items) == 0 && len(b.RevocationItems) == 0 && len(b.Errors) == 0 {
		// No PEM blocks at all (or only non-cert blocks). Distinguish
		// "garbage" from "valid PEM with no cert blocks":
		// pem.Decode returned nil from the first call when data has no
		// PEM markers at all; in either case the user-visible signal is
		// the same — no certificate found.
		_ = rest
		b.Errors = append(b.Errors, cert.ItemError{
			Index:  -1,
			Reason: cert.ReasonNoCertificateFound,
		})
	}
	return b
}

func parseCertificate(block *encpem.Block) (*x509.Certificate, error) {
	if block.Type != "TRUSTED CERTIFICATE" {
		return x509.ParseCertificate(block.Bytes)
	}

	// OpenSSL stores a certificate followed by optional local trust settings.
	// Go's certificate parser expects only the certificate.
	var certificate asn1.RawValue
	rest, err := asn1.Unmarshal(block.Bytes, &certificate)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		var trust struct {
			Trust   []asn1.ObjectIdentifier    `asn1:"optional"`
			Reject  []asn1.ObjectIdentifier    `asn1:"optional,tag:0"`
			Alias   string                     `asn1:"optional,utf8"`
			KeyID   []byte                     `asn1:"optional"`
			Other   []pkix.AlgorithmIdentifier `asn1:"optional,tag:1"`
			Unknown asn1.RawValue              `asn1:"optional"`
		}
		extra, err := asn1.Unmarshal(rest, &trust)
		if err != nil {
			return nil, err
		}
		if len(extra) != 0 || len(trust.Unknown.FullBytes) != 0 {
			return nil, errors.New("unexpected data in OpenSSL certificate trust settings")
		}
	}
	return x509.ParseCertificate(certificate.FullBytes)
}

// classify makes a best-effort guess at the role of a cert in a chain.
// First cert is assumed to be the leaf unless it is itself a CA; subsequent
// certs are intermediates unless self-signed.
func classify(x *x509.Certificate, idx int) cert.Role {
	if x == nil {
		return cert.RoleUnknown
	}
	if x.IsCA {
		// Self-signed CA: treat as root. Otherwise intermediate.
		if isSelfSigned(x) {
			return cert.RoleCA
		}
		return cert.RoleIntermediate
	}
	if idx == 0 {
		return cert.RoleLeaf
	}
	return cert.RoleUnknown
}

func isSelfSigned(x *x509.Certificate) bool {
	return bytes.Equal(x.RawIssuer, x.RawSubject)
}
