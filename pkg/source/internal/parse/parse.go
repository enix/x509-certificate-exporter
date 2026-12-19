// Package parse instruments certificate parser calls shared by the sources.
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
