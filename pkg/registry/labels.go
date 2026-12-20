package registry

import (
	"cmp"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// LabelOptions are the runtime options used to build labels.
type LabelOptions struct {
	SubjectFields      []string
	IssuerFields       []string
	TrimPathComponents int
}

// fieldsAll is the canonical order of subject/issuer fields used in labels.
var fieldsAll = []string{"C", "ST", "L", "O", "OU", "CN"}

// dnFields accepts bare DN fields and full metric labels. Only strip the
// matching prefix so the chart can pass one filter list to both groups.
func dnFields(in []string, prefix string) []string {
	if len(in) == 0 {
		return fieldsAll
	}
	want := map[string]struct{}{}
	for _, s := range in {
		field := strings.ToUpper(strings.TrimSpace(s))
		want[strings.TrimPrefix(field, prefix)] = struct{}{}
	}
	out := make([]string, 0, len(want))
	for _, f := range fieldsAll {
		if _, ok := want[f]; ok {
			out = append(out, f)
		}
	}
	return out
}

func dnValue(n pkix.Name, field string) string {
	switch field {
	case "C":
		return first(n.Country)
	case "ST":
		return first(n.Province)
	case "L":
		return first(n.Locality)
	case "O":
		return first(n.Organization)
	case "OU":
		return first(n.OrganizationalUnit)
	case "CN":
		return n.CommonName
	}
	return ""
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func trimPath(p string, n int) string {
	if n <= 0 {
		return p
	}
	abs := strings.HasPrefix(p, "/")
	parts := strings.Split(strings.TrimLeft(p, "/"), "/")
	if n >= len(parts) {
		return ""
	}
	res := strings.Join(parts[n:], "/")
	if abs {
		res = "/" + res
	}
	return res
}

// Escape the reserved prefix too, so no literal value can impersonate an
// encoded one. Keep the original bytes in bundle keys and discriminators.
func encodeLabelValue(value string) string {
	const prefix = "~hex:"
	if !utf8.ValidString(value) || strings.HasPrefix(value, prefix) {
		return prefix + hex.EncodeToString([]byte(value))
	}
	return value
}

// encodeLabelValues prepares a fresh set of values for Prometheus in place.
func encodeLabelValues(values ...string) []string {
	for i, value := range values {
		if value != "" {
			values[i] = encodeLabelValue(value)
		}
	}
	return values
}

func sanitiseLabel(s string) string {
	if s == "" {
		return "_"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "_"
	}
	if out[0] >= '0' && out[0] <= '9' {
		return "_" + out
	}
	return out
}

// Keep the existing certificate discriminator format. Use the original
// location before path trimming, and the parser's index within the bundle.
func (row metricRow) fullDiscriminator() string {
	h := sha256.New()
	switch {
	case row.certificate != nil:
		h.Write(row.certificate.Raw)
	case row.crl != nil:
		h.Write(row.crl.Raw)
	default:
		// PEM numbers certificates and CRLs independently. The reason
		// distinguishes their failures even when both have index zero.
		h.Write([]byte(row.reason))
	}
	h.Write([]byte{0})
	h.Write([]byte(row.source.String()))
	h.Write([]byte{0})
	var ib [4]byte
	ib[0] = byte(row.index >> 24)
	ib[1] = byte(row.index >> 16)
	ib[2] = byte(row.index >> 8)
	ib[3] = byte(row.index)
	h.Write(ib[:])
	return hex.EncodeToString(h.Sum(nil))
}

// Each group already shares every other label. In sorted order, only
// the immediate neighbours can require a longer prefix for a given row.
func shortenDiscriminators(group []metricRow, slot, minimum int) {
	if len(group) == 1 {
		values := group[0].values
		values[slot] = values[slot][:minimum]
		return
	}
	slices.SortFunc(group, func(a, b metricRow) int {
		if order := cmp.Compare(a.values[slot], b.values[slot]); order != 0 {
			return order
		}
		// Make suffixes independent of the order of the registry snapshot.
		return cmp.Or(
			cmp.Compare(a.source.SourceName, b.source.SourceName),
			cmp.Compare(a.source.Kind, b.source.Kind),
			cmp.Compare(a.source.Location, b.source.Location),
			cmp.Compare(a.source.Key, b.source.Key),
			cmp.Compare(a.index, b.index),
			cmp.Compare(a.reason, b.reason),
		)
	})
	previous := ""
	ordinal := 0
	for i, row := range group {
		full := row.values[slot]
		next := ""
		if i+1 < len(group) {
			next = group[i+1].values[slot]
		}
		if full != previous {
			ordinal = 0
		}
		if full == previous || full == next {
			ordinal++
			row.values[slot] = full + "-" + strconv.Itoa(ordinal)
		} else {
			n := minimum
			for n < len(full) && (strings.HasPrefix(previous, full[:n]) || strings.HasPrefix(next, full[:n])) {
				n++
			}
			row.values[slot] = full[:n]
		}
		previous = full
	}
}

func splitNS(loc string) (string, string) {
	i := strings.IndexByte(loc, '/')
	if i < 0 {
		return "", loc
	}
	return loc[:i], loc[i+1:]
}

func serialString(it cert.Item) string {
	if it.Cert == nil || it.Cert.SerialNumber == nil {
		return ""
	}
	return it.Cert.SerialNumber.String()
}

// schema is the unified label schema. All x509_cert_* metrics share this
// schema; values irrelevant to the source kind are empty strings.
type schema struct {
	names                []string
	issFields            []string
	subFields            []string
	exposedSecretLabels  []string
	exposedCfgmapLabels  []string
	exposedCABundleLabels []string
	// indexes used during values-getter
	idxSourceName                                                         int
	idxFilename, idxFilepath                                              int
	idxEmbeddedKind, idxEmbeddedKey                                       int
	idxSecretNS, idxSecretName, idxSecretKey                              int
	idxCMNS, idxCMName, idxCMKey                                          int
	idxCABundleResource, idxCABundleName, idxCABundleEntry                int
	idxSerial                                                             int
	idxCRLNumber                                                          int
	idxIssuerStart, idxSubjectStart                                       int
	idxSecretLabelStart, idxCMLabelStart, idxCABundleLabelStart           int
	idxDiscriminator                                                      int
}

// Use the original key, independent of its position in the sorted list.
// A literal key may already occupy a generated name, even at full length.
func disambiguateLabelName(base, key string, reserved map[string]int) string {
	sum := sha256.Sum256([]byte(key))
	digest := hex.EncodeToString(sum[:])
	for n := 8; n <= len(digest); n++ {
		name := base + "_h" + digest[:n]
		if reserved[name] == 0 {
			return name
		}
	}
	for i := 1; ; i++ {
		name := base + "_h" + digest + "_" + strconv.Itoa(i)
		if reserved[name] == 0 {
			return name
		}
	}
}

// addExposedLabels returns the original keys in the same order as their
// metric labels. Reserve all natural names before resolving conflicts.
func (s *schema) addExposedLabels(prefix string, keys []string) []string {
	keys = slices.Clone(keys)
	slices.Sort(keys)
	keys = slices.Compact(keys)
	counts := make(map[string]int, len(keys))
	for _, key := range keys {
		counts[sanitiseLabel(key)]++
	}
	for _, key := range keys {
		name := sanitiseLabel(key)
		if counts[name] > 1 {
			name = disambiguateLabelName(name, key, counts)
			counts[name] = 1
		}
		s.names = append(s.names, prefix+name)
	}
	return keys
}

// newSchema builds the unified label schema with a deterministic order.
func newSchema(cfg Config) *schema {
	s := &schema{
		issFields:     dnFields(cfg.IssuerFields, "ISSUER_"),
		subFields:     dnFields(cfg.SubjectFields, "SUBJECT_"),
		idxSourceName: -1,
	}
	add := func(n string) int {
		s.names = append(s.names, n)
		return len(s.names) - 1
	}
	if cfg.ExposeSourceName {
		s.idxSourceName = add("source_name")
	}
	s.idxFilename = add("filename")
	s.idxFilepath = add("filepath")
	s.idxEmbeddedKind = add("embedded_kind")
	s.idxEmbeddedKey = add("embedded_key")
	s.idxSecretNS = add("secret_namespace")
	s.idxSecretName = add("secret_name")
	s.idxSecretKey = add("secret_key")
	s.idxCMNS = add("configmap_namespace")
	s.idxCMName = add("configmap_name")
	s.idxCMKey = add("configmap_key")
	// `cabundle_resource_kind` carries the K8s Kind ("MutatingWebhookConfiguration",
	// "APIService", etc.), `cabundle_resource_name` the cluster-scoped resource
	// name, and `cabundle_entry` the per-webhook entry name when the resource
	// holds multiple caBundles (MutatingWebhookConfiguration /
	// ValidatingWebhookConfiguration); empty for single-caBundle resources.
	s.idxCABundleResource = add("cabundle_resource_kind")
	s.idxCABundleName = add("cabundle_resource_name")
	s.idxCABundleEntry = add("cabundle_entry")
	s.idxSerial = add("serial_number")
	s.idxCRLNumber = add("crl_number")
	s.idxIssuerStart = len(s.names)
	for _, f := range s.issFields {
		add("issuer_" + f)
	}
	s.idxSubjectStart = len(s.names)
	for _, f := range s.subFields {
		add("subject_" + f)
	}
	s.idxSecretLabelStart = len(s.names)
	s.exposedSecretLabels = s.addExposedLabels("secret_label_", cfg.ExposedSecretLabels)
	s.idxCMLabelStart = len(s.names)
	s.exposedCfgmapLabels = s.addExposedLabels("configmap_label_", cfg.ExposedConfigMapLabels)
	s.idxCABundleLabelStart = len(s.names)
	s.exposedCABundleLabels = s.addExposedLabels("cabundle_label_", cfg.ExposedCABundleLabels)
	if cfg.Collision != CollisionNever {
		s.idxDiscriminator = add("discriminator")
	} else {
		s.idxDiscriminator = -1
	}
	return s
}

// fillLocationLabels populates the source-kind-specific location
// columns (filename/filepath, secret_*, configmap_*, cabundle_*) on a
// values slice. Shared between values() and crlValues() so the two
// paths cannot drift: any new source kind added here surfaces on both
// the x509_cert_* and x509_crl_* families with a single edit.
//
// Note: caBundle resources hold trust-anchor PEM chains, but the
// upstream Kubernetes API only validates "is PEM", so a misconfigured
// resource could in principle carry an `X509 CRL` block. Including
// KindKubeCABundle here makes such a CRL surface with consistent
// labels rather than as a series with all source-kind columns empty.
func (s *schema) fillLocationLabels(v []string, b cert.Bundle, opts LabelOptions) {
	if s.idxSourceName >= 0 {
		v[s.idxSourceName] = b.Source.SourceName
	}
	switch b.Source.Kind {
	case cert.KindFile:
		v[s.idxFilename] = filepath.Base(b.Source.Location)
		v[s.idxFilepath] = trimPath(b.Source.Location, opts.TrimPathComponents)
	case cert.KindKubeconfig:
		v[s.idxFilename] = filepath.Base(b.Source.Location)
		v[s.idxFilepath] = trimPath(b.Source.Location, opts.TrimPathComponents)
		v[s.idxEmbeddedKind] = b.Source.Attributes["embedded_kind"]
		v[s.idxEmbeddedKey] = b.Source.Attributes["embedded_key"]
	case cert.KindKubeSecret:
		ns, name := splitNS(b.Source.Location)
		v[s.idxSecretNS] = ns
		v[s.idxSecretName] = name
		v[s.idxSecretKey] = b.Source.Key
	case cert.KindKubeConfigMap:
		ns, name := splitNS(b.Source.Location)
		v[s.idxCMNS] = ns
		v[s.idxCMName] = name
		v[s.idxCMKey] = b.Source.Key
	case cert.KindKubeCABundle:
		// Location holds the Kubernetes resource Kind + name in the
		// form "<Kind>/<name>" since caBundle resources are cluster-
		// scoped (no namespace prefix). Key carries the per-webhook
		// entry name when applicable (MWC/VWC), empty otherwise.
		kind, name := splitNS(b.Source.Location)
		v[s.idxCABundleResource] = kind
		v[s.idxCABundleName] = name
		v[s.idxCABundleEntry] = b.Source.Key
	}
}

// values builds the values slice for a single Item in a Bundle. The
// caller fills in the discriminator after collision-resolution.
func (s *schema) values(b cert.Bundle, it cert.Item, opts LabelOptions) []string {
	v := make([]string, len(s.names))
	s.fillLocationLabels(v, b, opts)
	v[s.idxSerial] = serialString(it)
	if it.Cert != nil {
		for i, f := range s.issFields {
			v[s.idxIssuerStart+i] = dnValue(it.Cert.Issuer, f)
		}
		for i, f := range s.subFields {
			v[s.idxSubjectStart+i] = dnValue(it.Cert.Subject, f)
		}
	}
	s.fillExposedLabels(v, b)
	return v
}

// fillExposedLabels populates the per-source-kind `*_label_<name>`
// columns from Bundle.Source.Attributes. Shared between values() and
// crlValues() for the same drift-prevention reason as
// fillLocationLabels: a new exposed-label family added to one path
// must surface on the other without a separate edit.
func (s *schema) fillExposedLabels(v []string, b cert.Bundle) {
	switch b.Source.Kind {
	case cert.KindKubeSecret:
		for i, l := range s.exposedSecretLabels {
			v[s.idxSecretLabelStart+i] = b.Source.Attributes[cert.AttrSecretLabelPrefix+l]
		}
	case cert.KindKubeConfigMap:
		for i, l := range s.exposedCfgmapLabels {
			v[s.idxCMLabelStart+i] = b.Source.Attributes[cert.AttrConfigMapLabelPrefix+l]
		}
	case cert.KindKubeCABundle:
		for i, l := range s.exposedCABundleLabels {
			v[s.idxCABundleLabelStart+i] = b.Source.Attributes[cert.AttrCABundleLabelPrefix+l]
		}
	}
}

// crlValues builds the values slice for a single RevocationItem. Same
// label schema as values() — source-kind dispatch fills the location
// columns identically; serial_number / subject_* stay empty (CRLs have
// no subject and no per-cert serial); crl_number holds the cRLNumber
// extension (RFC 5280 §5.2.3); issuer_* mirrors the CRL's issuer.
func (s *schema) crlValues(b cert.Bundle, ri cert.RevocationItem, opts LabelOptions) []string {
	v := make([]string, len(s.names))
	s.fillLocationLabels(v, b, opts)
	if ri.CRL != nil {
		if ri.CRL.Number != nil {
			v[s.idxCRLNumber] = ri.CRL.Number.String()
		}
		for i, f := range s.issFields {
			v[s.idxIssuerStart+i] = dnValue(ri.CRL.Issuer, f)
		}
	}
	s.fillExposedLabels(v, b)
	return v
}
