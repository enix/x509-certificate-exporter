// Package pem implements the PEM FormatParser.
//
// Behaviour:
//   - iterate every PEM block;
//   - keep "CERTIFICATE" / "TRUSTED CERTIFICATE" blocks as Items, and
//     "X509 CRL" blocks as RevocationItems;
//   - silently ignore other block types (private keys, DH params, etc.);
//   - a malformed block of a known kind becomes an ItemError, the bundle keeps
//     processing the next blocks;
//   - a file without any known PEM blocks produces a
//     Bundle-level error with Index == -1 and reason "no_certificate_found";
//   - all good certs and CRLs are exposed as separate entries, no aggregation.
package pem

import (
	"bytes"
	"crypto/x509"
	encpem "encoding/pem"
	"errors"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/internal/crl"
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

	idx := 0
	crlIdx := 0
	for len(data) > 0 {
		candidate, rest := splitBlock(data)
		data = rest
		block, _ := encpem.Decode(candidate)
		if block == nil {
			line, _, _ := bytes.Cut(candidate, []byte("\n"))
			switch string(bytes.TrimRight(line, " \t\r")) {
			case "-----BEGIN CERTIFICATE-----", "-----BEGIN TRUSTED CERTIFICATE-----":
				b.Errors = append(b.Errors, cert.ItemError{Index: idx, Reason: cert.ReasonBadPEM, Err: errEnvelope})
				idx++
			case "-----BEGIN X509 CRL-----":
				b.Errors = append(b.Errors, cert.ItemError{Index: crlIdx, Reason: cert.ReasonBadCRL, Err: errEnvelope})
				crlIdx++
			}
			continue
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
				Role:  classify(x, len(b.Items)),
			})
			idx++
		case "X509 CRL":
			list, rest, err := crl.Parse(block.Bytes)
			if err == nil {
				b.RevocationItems = append(b.RevocationItems, cert.RevocationItem{
					Index: crlIdx,
					CRL:   list,
				})
				if len(rest) > 0 {
					err = crl.ErrTrailingData
				}
			}
			if err != nil {
				b.Errors = append(b.Errors, cert.ItemError{
					Index:  crlIdx,
					Reason: cert.ReasonBadCRL,
					Err:    err,
				})
			}
			crlIdx++
		default:
			// Not a cert or CRL: silently ignore (keys, DH params, etc.).
			continue
		}
	}

	if len(b.Items) == 0 && len(b.RevocationItems) == 0 && len(b.Errors) == 0 {
		// No known blocks, including the case of a file containing only keys.
		b.Errors = append(b.Errors, cert.ItemError{
			Index:  -1,
			Reason: cert.ReasonNoCertificateFound,
		})
	}
	return b
}

// classify makes a best-effort guess at the role of a cert in a chain.
// A non-CA certificate is a leaf only in the first successfully parsed
// position. Invalid blocks still have their own indices in the bundle.
func classify(x *x509.Certificate, position int) cert.Role {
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
	if position == 0 {
		return cert.RoleLeaf
	}
	return cert.RoleUnknown
}

func isSelfSigned(x *x509.Certificate) bool {
	return bytes.Equal(x.RawIssuer, x.RawSubject)
}

var errEnvelope = errors.New("invalid PEM envelope")

// Decode silently skips malformed blocks. Bound each call by the next
// BEGIN line so a missing footer cannot hide a failure or consume a
// subsequent block. Every call advances, even through non-PEM preambles.
func splitBlock(data []byte) (candidate, rest []byte) {
	if i := bytes.Index(data, []byte("\n-----BEGIN ")); i >= 0 {
		return data[:i+1], data[i+1:]
	}
	return data, nil
}
