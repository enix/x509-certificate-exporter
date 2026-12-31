// Package cert defines the neutral data model used across the exporter.
//
// All certificate sources produce Bundles, all format parsers consume bytes
// and produce Bundles. The registry consumes Bundles. No layer below this
// package knows anything about the specifics of files, Kubernetes Secrets,
// PEM, or PKCS#12.
package cert

import (
	"context"
	"crypto/x509"
)

// Canonical values for SourceRef.Kind. These strings appear verbatim in
// exposed Prometheus labels (`source_kind`), so they are part of the
// public contract — do not change the literal values.
const (
	KindFile          = "file"           // local filesystem entry (single file or glob match)
	KindKubeconfig    = "kubeconfig"     // certs embedded in a kubeconfig file
	KindKubeSecret    = "kube-secret"    // Kubernetes Secret resource
	KindKubeConfigMap = "kube-configmap" // Kubernetes ConfigMap resource
	KindKubeCABundle  = "kube-cabundle"  // inline caBundle field of an admission/aggregation resource
)

// Canonical attribute key prefixes used in SourceRef.Attributes for
// per-object Kubernetes labels exposed as Prometheus labels. Both the
// writer (the Kubernetes source) and the reader (the metric registry)
// must use the same prefix; centralising them here prevents silent
// drift that would cause exposeLabels series to disappear.
const (
	AttrSecretLabelPrefix    = "secret_label/"
	AttrConfigMapLabelPrefix = "configmap_label/"
	AttrCABundleLabelPrefix  = "cabundle_label/"
)

// Canonical values for SourceRef.Format and FormatParser.Format(). Used
// as a discriminator at YAML-config validation, parser dispatch, and
// the Prometheus `format` label on diagnostic histograms.
const (
	FormatPEM    = "pem"
	FormatPKCS12 = "pkcs12"
	// FormatDER consumes a single ASN.1 DER blob and surfaces it as
	// either a cert Item or a CRL RevocationItem, whichever it can be
	// read as.
	// The wire format has no self-framing so concatenated DER is not
	// supported — one DER object per source bytes.
	FormatDER = "der"
	// FormatJKS consumes a Java KeyStore (JKS) or Java Cryptography
	// Extension KeyStore (JCEKS). Both variants are auto-detected via
	// their leading magic bytes (`0xFEEDFEED` for JKS, `0xCECECECE` for
	// JCEKS). Truststore and keystore entries are both surfaced; only
	// the cert chain attached to each entry is read — private keys are
	// never decrypted.
	FormatJKS = "jks"
)

// SourceRef identifies where a Bundle was found. The registry uses
// SourceName, Kind, Location and Key for both upserts and deletes.
type SourceRef struct {
	Kind       string            // one of the Kind* constants above
	Location   string            // file path, "namespace/name" for k8s, kubeconfig path
	Key        string            // sub-key within Location (Secret data key, JSONPath in kubeconfig); empty for plain file
	Format     string            // "pem" | "pkcs12"
	SourceName string            // logical config-level name (sources[].name)
	Attributes map[string]string // free-form per-kind attributes (k8s labels, etc.)
}

// String describes the location for logs. It omits the source name and
// does not escape separators, so it cannot uniquely identify a bundle.
func (r SourceRef) String() string {
	if r.Key == "" {
		return r.Kind + ":" + r.Location
	}
	return r.Kind + ":" + r.Location + "#" + r.Key
}

// Role classifies an Item inside a multi-item Bundle. Useful for chains.
type Role string

const (
	RoleUnknown      Role = "unknown"
	RoleLeaf         Role = "leaf"
	RoleIntermediate Role = "intermediate"
	RoleCA           Role = "ca"
)

// Item is one parsed certificate within a Bundle.
type Item struct {
	Index int               // position within the Bundle, 0-based
	Cert  *x509.Certificate // never nil for a successfully parsed Item
	Role  Role
}

// RevocationItem is one parsed Certificate Revocation List within a Bundle.
// CRLs flow through the same Bundle pipeline as certificates but emit a
// separate Prometheus metric family (x509_crl_*) keyed on the CRL's
// nextUpdate horizon rather than a certificate's notAfter. The parsers skip
// the revoked certificates: RevokedCertificateEntries and RevokedCertificates
// of the CRL are always empty.
type RevocationItem struct {
	Index int                   // position within the Bundle's revocation items, 0-based
	CRL   *x509.RevocationList  // never nil for a successfully parsed RevocationItem
}

// ItemError captures a partial failure in a Bundle. Index == -1 means the
// failure applies to the whole Bundle (e.g., bad_pkcs12, no_certificate_found).
type ItemError struct {
	Index  int
	Reason string // canonical reason code; see reason package
	Err    error
}

// Bundle is the unit of work flowing from sources to the registry.
type Bundle struct {
	Source           SourceRef
	Items            []Item
	RevocationItems  []RevocationItem
	Errors           []ItemError
}

// HasFatalError returns true if the bundle has a Bundle-level error
// (Index == -1) preventing any meaningful Items from being present.
func (b Bundle) HasFatalError() bool {
	for _, e := range b.Errors {
		if e.Index == -1 {
			return true
		}
	}
	return false
}

// FormatParser parses raw bytes into a Bundle. Implementations must be
// stateless and safe for concurrent use.
type FormatParser interface {
	// Format returns the canonical name ("pem", "pkcs12").
	Format() string
	// Parse always returns a Bundle. A parsing failure is reported as an
	// ItemError, never as a non-nil error from this function — error returns
	// are reserved for programmer mistakes (nil opts, etc.).
	Parse(data []byte, ref SourceRef, opts ParseOptions) Bundle
}

// ParseOptions carries per-call hints. Most parsers ignore most fields.
type ParseOptions struct {
	// Pkcs12Passphrase is the passphrase to use for PKCS#12 decoding.
	// Empty string is a valid passphrase for unencrypted bundles.
	Pkcs12Passphrase string
	// Pkcs12TryEmpty, if true and Pkcs12Passphrase fails, retries with "".
	Pkcs12TryEmpty bool
	// JksPassphrase is the passphrase to use for JKS / JCEKS decoding.
	// Empty string is a valid passphrase for unprotected keystores.
	JksPassphrase string
	// JksTryEmpty, if true and JksPassphrase fails, retries with "".
	JksTryEmpty bool
}

// Sink receives Bundles from Sources and forwards them to the registry.
// Implementations must be safe for concurrent use.
type Sink interface {
	Upsert(b Bundle)
	Delete(ref SourceRef)
}

// Source produces Bundles. Run blocks until the context is cancelled.
type Source interface {
	Name() string
	Run(ctx context.Context, sink Sink) error
}
