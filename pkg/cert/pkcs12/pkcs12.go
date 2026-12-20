// Package pkcs12 implements the PKCS#12 / PFX FormatParser.
//
// Behaviour:
//
//  1. attempt DecodeTrustStore(data, password). On success, every cert is
//     an Item;
//  2. otherwise attempt DecodeChain(data, password). The leaf becomes
//     Item index 0, the chain follows;
//  3. otherwise attempt the legacy Decode(data, password) (one cert);
//  4. otherwise produce a Bundle-level ItemError with reason
//     bad_passphrase for an incorrect or unsupported passphrase,
//     else bad_pkcs12.
//
// Passphrases are never logged.
package pkcs12

import (
	"crypto/x509"
	"errors"
	"strings"

	pk "software.sslmate.com/src/go-pkcs12"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// Parser is stateless and safe for concurrent use.
type Parser struct{}

func New() Parser { return Parser{} }

// Format implements cert.FormatParser.
func (Parser) Format() string { return cert.FormatPKCS12 }

// Parse implements cert.FormatParser. The passphrase is taken from
// opts.Pkcs12Passphrase; if it fails and opts.Pkcs12TryEmpty is true, a
// second attempt is made with "".
func (p Parser) Parse(data []byte, ref cert.SourceRef, opts cert.ParseOptions) cert.Bundle {
	b := cert.Bundle{Source: ref}

	pass := opts.Pkcs12Passphrase
	items, err := decode(data, pass)
	if err != nil && opts.Pkcs12TryEmpty && pass != "" {
		if items2, err2 := decode(data, ""); err2 == nil {
			items = items2
			err = nil
		}
	}
	if err != nil {
		reason := cert.ReasonBadPKCS12
		// go-pkcs12 encodes the passphrase as UCS-2 before reading the
		// archive. Only classify the failure after any empty retry.
		if strings.ContainsFunc(pass, func(r rune) bool { return r > 0xffff }) {
			reason = cert.ReasonBadPassphrase
			err = errors.New("pkcs12: passphrase contains characters outside the Unicode Basic Multilingual Plane (UCS-2)")
		} else if errors.Is(err, pk.ErrIncorrectPassword) {
			reason = cert.ReasonBadPassphrase
		}
		b.Errors = append(b.Errors, cert.ItemError{
			Index: -1, Reason: reason, Err: err,
		})
		return b
	}
	if len(items) == 0 {
		b.Errors = append(b.Errors, cert.ItemError{
			Index: -1, Reason: cert.ReasonNoCertificateFound,
		})
		return b
	}
	for i, it := range items {
		b.Items = append(b.Items, cert.Item{
			Index: i,
			Cert:  it.cert,
			Role:  it.role,
		})
	}
	return b
}

type itemWithRole struct {
	cert *x509.Certificate
	role cert.Role
}

func decode(data []byte, pass string) ([]itemWithRole, error) {
	// 1. A valid truststore can be empty. Let Parse report that case as
	// no_certificate_found instead of trying to decode a key pair.
	if certs, err := pk.DecodeTrustStore(data, pass); err == nil {
		out := make([]itemWithRole, 0, len(certs))
		for _, c := range certs {
			out = append(out, itemWithRole{cert: c, role: classifyTrustStore(c)})
		}
		return out, nil
	}
	// 2. chain
	if _, leaf, chain, err := pk.DecodeChain(data, pass); err == nil && leaf != nil {
		out := []itemWithRole{{cert: leaf, role: cert.RoleLeaf}}
		for _, c := range chain {
			out = append(out, itemWithRole{cert: c, role: classifyChain(c)})
		}
		return out, nil
	} else if errors.Is(err, pk.ErrIncorrectPassword) {
		return nil, err
	}
	// 3. legacy single
	_, c, err := pk.Decode(data, pass)
	if err != nil {
		return nil, err
	}
	return []itemWithRole{{cert: c, role: cert.RoleLeaf}}, nil
}

func classifyTrustStore(c *x509.Certificate) cert.Role {
	if c.IsCA {
		return cert.RoleCA
	}
	return cert.RoleUnknown
}

func classifyChain(c *x509.Certificate) cert.Role {
	if c.IsCA {
		return cert.RoleIntermediate
	}
	return cert.RoleUnknown
}
