package registry

import (
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/binary"
	"time"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// bundle is what the registry keeps of a cert.Bundle: the values that the
// metrics export, and not the parsed certificates and CRLs, which are several
// times larger. Scrapes read bundles without the lock, so replace a stored
// bundle instead of changing it.
type bundle struct {
	source                cert.SourceRef
	certs, crls, failures []entry
}

// entry holds the exported values of a certificate, a CRL or an item that
// could not be parsed.
type entry struct {
	index           int
	serial          string   // of a certificate
	number          string   // of a CRL
	issuer, subject []string // one value per exposed field
	start, end      time.Time
	endless         bool              // for a CRL without nextUpdate
	discriminator   [sha256.Size]byte // at its full length
}

func (r *Registry) newBundle(b cert.Bundle) *bundle {
	s := r.descs.schema
	out := &bundle{source: b.Source}
	for _, it := range b.Items {
		if c := it.Cert; c != nil {
			e := newEntry(b.Source, it.Index, c.Raw)
			if c.SerialNumber != nil {
				e.serial = c.SerialNumber.String()
			}
			e.issuer, e.subject = dnValues(c.Issuer, s.issFields), dnValues(c.Subject, s.subFields)
			e.start, e.end = c.NotBefore, c.NotAfter
			out.certs = append(out.certs, e)
		}
	}
	for _, it := range b.RevocationItems {
		if c := it.CRL; c != nil {
			e := newEntry(b.Source, it.Index, c.Raw)
			if c.Number != nil {
				e.number = c.Number.String()
			}
			e.issuer = dnValues(c.Issuer, s.issFields)
			e.start, e.end, e.endless = c.ThisUpdate, c.NextUpdate, c.NextUpdate.IsZero()
			out.crls = append(out.crls, e)
		}
	}
	if r.descs.certError != nil {
		for _, e := range b.Errors {
			// Bundle-level errors only contribute to source metrics.
			if e.Index >= 0 {
				// PEM numbers certificates and CRLs independently. The reason
				// distinguishes their failures even when both have index zero.
				out.failures = append(out.failures, newEntry(b.Source, e.Index, []byte(e.Reason)))
			}
		}
	}
	return out
}

// Keep the existing certificate discriminator format. Use the original
// location before path trimming, and the parser's index within the bundle.
func newEntry(source cert.SourceRef, index int, content []byte) entry {
	h := sha256.New()
	h.Write(content)
	h.Write([]byte{0})
	h.Write([]byte(source.String()))
	h.Write([]byte{0})
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(index)))
	return entry{index: index, discriminator: [sha256.Size]byte(h.Sum(nil))}
}

func dnValues(name pkix.Name, fields []string) []string {
	out := make([]string, len(fields))
	for i, f := range fields {
		out[i] = dnValue(name, f)
	}
	return out
}

func (e *entry) earlierThan(other *entry) bool {
	// In never mode an unknown deadline must not hide a known one.
	if e.endless != other.endless {
		return other.endless
	}
	if e.end.Equal(other.end) {
		return e.start.Before(other.start)
	}
	return e.end.Before(other.end)
}
