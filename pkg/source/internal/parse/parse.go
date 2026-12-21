// Package parse instruments parser calls and selects diagnostics across formats.
package parse

import (
	"time"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// Sinks can expose diagnostics without making metrics part of cert.Sink.
type observer interface {
	ObserveParse(format string, d time.Duration)
}

// Bundle times one parser invocation, including unsuccessful format attempts.
// The caller handles I/O, cache lookups and publication outside the timer.
func Bundle(sink cert.Sink, parser cert.FormatParser, data []byte, ref cert.SourceRef, opts cert.ParseOptions) cert.Bundle {
	obs, ok := sink.(observer)
	if !ok {
		return parser.Parse(data, ref, opts)
	}
	start := time.Now()
	b := parser.Parse(data, ref, opts)
	obs.ObserveParse(ref.Format, time.Since(start))
	return b
}

// PreferredFailure keeps the most specific diagnosis when neither parser
// produced a certificate or CRL. Ties keep the earlier format. Return the
// entire bundle so the caller can report every malformed block.
func PreferredFailure(first, next cert.Bundle) cert.Bundle {
	if failurePriority(next) > failurePriority(first) {
		return next
	}
	return first
}

// Prefer evidence that the format was recognized, then passphrase and
// format-specific errors.
func failurePriority(b cert.Bundle) int {
	switch {
	case len(b.Errors) == 0:
		return 0
	case !b.HasFatalError():
		return 4
	case b.Errors[0].Reason == cert.ReasonBadPassphrase:
		return 3
	case b.Errors[0].Reason == cert.ReasonNoCertificateFound:
		// JKS and PKCS12 return this only after decoding an empty store.
		if b.Source.Format == cert.FormatJKS || b.Source.Format == cert.FormatPKCS12 {
			return 4
		}
		return 1
	default:
		return 2
	}
}
