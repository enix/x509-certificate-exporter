package registry

import (
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// descTable holds the per-metric prometheus.Desc set built from the unified
// schema. Single Desc per metric name; Prometheus allows nothing else.
type descTable struct {
	cfg                          Config
	schema                       *schema
	notBefore, notAfter, expired *prometheus.Desc
	expiresIn, validSince        *prometheus.Desc
	certError                    *prometheus.Desc
	// CRL family — emitted whenever a Bundle carries RevocationItems.
	// `stale` mirrors `expired` (gated by ExposeExpired); `staleIn` and
	// `freshSince` are the relative counterparts gated by ExposeRelative.
	// crlNumber and crlThisUpdate are always emitted. Only a CRL with
	// nextUpdate has a deadline or a known staleness state.
	crlNextUpdate, crlThisUpdate        *prometheus.Desc
	crlNumber                           *prometheus.Desc
	crlStale, crlStaleIn, crlFreshSince *prometheus.Desc
}

func newDescTable(cfg Config) descTable {
	s := newSchema(cfg)
	t := descTable{cfg: cfg, schema: s}
	t.notAfter = prometheus.NewDesc("x509_cert_not_after", "Unix timestamp of the certificate's NotAfter.", s.names, nil)
	if cfg.ExposeNotBefore {
		t.notBefore = prometheus.NewDesc("x509_cert_not_before", "Unix timestamp of the certificate's NotBefore.", s.names, nil)
	}
	if cfg.ExposeExpired {
		t.expired = prometheus.NewDesc("x509_cert_expired", "1 if the certificate is expired, 0 otherwise.", s.names, nil)
	}
	if cfg.ExposeRelative {
		t.expiresIn = prometheus.NewDesc("x509_cert_expires_in_seconds", "Seconds until the certificate's NotAfter.", s.names, nil)
		t.validSince = prometheus.NewDesc("x509_cert_valid_since_seconds", "Seconds since the certificate's NotBefore.", s.names, nil)
	}
	if cfg.ExposePerCertError {
		t.certError = prometheus.NewDesc("x509_cert_error", "1 if the corresponding bundle item failed to parse, 0 otherwise.", s.names, nil)
	}
	t.crlNextUpdate = prometheus.NewDesc("x509_crl_next_update", "Unix timestamp of the CRL's nextUpdate (RFC 5280 §5.1.2.5).", s.names, nil)
	t.crlThisUpdate = prometheus.NewDesc("x509_crl_this_update", "Unix timestamp of the CRL's thisUpdate (RFC 5280 §5.1.2.4).", s.names, nil)
	t.crlNumber = prometheus.NewDesc("x509_crl_number", "Value of the CRL's cRLNumber extension (RFC 5280 §5.2.3); 0 if absent.", s.names, nil)
	if cfg.ExposeExpired {
		t.crlStale = prometheus.NewDesc("x509_crl_stale", "1 if the current time is past the CRL's nextUpdate, 0 otherwise.", s.names, nil)
	}
	if cfg.ExposeRelative {
		t.crlStaleIn = prometheus.NewDesc("x509_crl_stale_in_seconds", "Seconds until the CRL's nextUpdate (negative once stale).", s.names, nil)
		t.crlFreshSince = prometheus.NewDesc("x509_crl_fresh_since_seconds", "Seconds since the CRL's thisUpdate.", s.names, nil)
	}
	return t
}

func (t descTable) describe(ch chan<- *prometheus.Desc) {
	ch <- t.notAfter
	if t.notBefore != nil {
		ch <- t.notBefore
	}
	if t.expired != nil {
		ch <- t.expired
	}
	if t.expiresIn != nil {
		ch <- t.expiresIn
	}
	if t.validSince != nil {
		ch <- t.validSince
	}
	if t.certError != nil {
		ch <- t.certError
	}
	ch <- t.crlNextUpdate
	ch <- t.crlThisUpdate
	ch <- t.crlNumber
	if t.crlStale != nil {
		ch <- t.crlStale
	}
	if t.crlStaleIn != nil {
		ch <- t.crlStaleIn
	}
	if t.crlFreshSince != nil {
		ch <- t.crlFreshSince
	}
}

// Describe implements prometheus.Collector.
func (r *Registry) Describe(ch chan<- *prometheus.Desc) {
	r.sourceUp.Describe(ch)
	r.sourceErrors.Describe(ch)
	r.sourceBundles.Describe(ch)
	r.collisionTotal.Describe(ch)
	r.collisionDropped.Describe(ch)
	ch <- r.scrapeDuration.Desc()
	r.panicTotal.Describe(ch)
	r.watchResyncs.Describe(ch)
	r.transportErrors.Describe(ch)
	if r.parseDuration != nil {
		r.parseDuration.Describe(ch)
	}
	if r.informerScope != nil {
		r.informerScope.Describe(ch)
	}
	if r.informerQueueDepth != nil {
		r.informerQueueDepth.Describe(ch)
	}
	if r.kubeRequestDuration != nil {
		r.kubeRequestDuration.Describe(ch)
	}
	if r.pkcs12PassphraseFailures != nil {
		r.pkcs12PassphraseFailures.Describe(ch)
	}
	if r.jksPassphraseFailures != nil {
		r.jksPassphraseFailures.Describe(ch)
	}
	ch <- r.buildInfo.Desc()
	r.descs.describe(ch)
}

// Collect implements prometheus.Collector.
func (r *Registry) Collect(ch chan<- prometheus.Metric) {
	start := time.Now()
	defer func() {
		elapsed := time.Since(start)
		r.TrackScrapeDuration(elapsed)
		r.scrapeDuration.Observe(elapsed.Seconds())
		ch <- r.scrapeDuration
	}()

	r.sourceUp.Collect(ch)
	r.sourceErrors.Collect(ch)
	r.sourceBundles.Collect(ch)
	r.panicTotal.Collect(ch)
	r.watchResyncs.Collect(ch)
	r.transportErrors.Collect(ch)
	if r.parseDuration != nil {
		r.parseDuration.Collect(ch)
	}
	if r.informerScope != nil {
		r.informerScope.Collect(ch)
	}
	if r.informerQueueDepth != nil {
		r.informerQueueDepth.Collect(ch)
	}
	if r.kubeRequestDuration != nil {
		r.kubeRequestDuration.Collect(ch)
	}
	if r.pkcs12PassphraseFailures != nil {
		r.pkcs12PassphraseFailures.Collect(ch)
	}
	if r.jksPassphraseFailures != nil {
		r.jksPassphraseFailures.Collect(ch)
	}
	ch <- r.buildInfo

	r.emitBundleMetrics(ch, r.snapshot())
	// Report collisions after resolving this scrape's certificate labels.
	r.collisionTotal.Collect(ch)
	r.collisionDropped.Collect(ch)
}

// A row represents all the gauges for one item. Resolve its labels once so
// that e.g. a CRL's next_update and stale gauges always match in PromQL.
type metricRow struct {
	source *cert.SourceRef
	values []string
	entry  *entry
}

type rowGroups map[string][]metricRow

func (groups rowGroups) add(row metricRow) {
	row.values = encodeLabelValues(row.values...)
	// All values are final except the still-empty discriminator. A byte
	// outside valid UTF-8 separates labels even when a value contains NUL.
	key := strings.Join(row.values, "\xff")
	groups[key] = append(groups[key], row)
}

func (r *Registry) emitBundleMetrics(ch chan<- prometheus.Metric, bundles []*bundle) {
	opts := LabelOptions{
		SubjectFields:      r.cfg.SubjectFields,
		IssuerFields:       r.cfg.IssuerFields,
		TrimPathComponents: r.cfg.TrimPathComponents,
	}
	add := func(groups rowGroups, b *bundle, entries []entry) {
		for i := range entries {
			values := r.descs.schema.values(b.source, &entries[i], opts)
			groups.add(metricRow{source: &b.source, values: values, entry: &entries[i]})
		}
	}
	certs, crls, failures := rowGroups{}, rowGroups{}, rowGroups{}
	for _, b := range bundles {
		add(certs, b, b.certs)
		add(crls, b, b.crls)
		add(failures, b, b.failures)
	}

	now := time.Now()
	for _, group := range certs {
		// The CertificateCollision alert is specifically about lost certs.
		if len(group) > 1 {
			kind := group[0].source.Kind
			extra := float64(len(group) - 1)
			r.collisionTotal.WithLabelValues(encodeLabelValue(kind)).Add(extra)
			if r.cfg.Collision == CollisionNever {
				r.collisionDropped.WithLabelValues(encodeLabelValue(kind)).Add(extra)
			}
		}
		for _, row := range r.resolve(group) {
			r.emitCertificate(ch, row, now)
		}
	}
	for _, group := range crls {
		for _, row := range r.resolve(group) {
			r.emitCRL(ch, row, now)
		}
	}
	for _, group := range failures {
		for _, row := range r.resolve(group) {
			r.emitter(ch, row)(r.descs.certError, 1)
		}
	}
}

// rowGauge is one series of a row. All series of the row share their label
// pairs, which are immutable by contract.
type rowGauge struct {
	desc   *prometheus.Desc
	labels []*dto.LabelPair
	value  float64
}

func (g *rowGauge) Desc() *prometheus.Desc { return g.desc }

func (g *rowGauge) Write(out *dto.Metric) error {
	out.Label = g.labels
	out.Gauge = &dto.Gauge{Value: &g.value}
	return nil
}

// emitter returns a function that sends the enabled gauges of one row. The
// label pairs are built once, because every family has the same schema.
func (r *Registry) emitter(ch chan<- prometheus.Metric, row metricRow) func(*prometheus.Desc, float64) {
	labels := prometheus.MakeLabelPairs(r.descs.notAfter, row.values)
	return func(d *prometheus.Desc, v float64) {
		if d != nil {
			ch <- &rowGauge{desc: d, labels: labels, value: v}
		}
	}
}

func (r *Registry) resolve(group []metricRow) []metricRow {
	if r.cfg.Collision == CollisionNever {
		// Keep the most urgent deadline. Error rows all report the same 1.
		for i := 1; i < len(group); i++ {
			if group[i].entry.earlierThan(group[0].entry) {
				group[0] = group[i]
			}
		}
		return group[:1]
	}
	if len(group) > 1 || r.cfg.Collision == CollisionAlways {
		slot := r.descs.schema.idxDiscriminator
		for _, row := range group {
			row.values[slot] = hex.EncodeToString(row.entry.discriminator[:])
		}
		shortenDiscriminators(group, slot, r.cfg.DiscriminatorLength)
	}
	return group
}

// secondsBetween returns end - start without time.Duration's 292-year
// limit. Certificates can have a NotAfter as late as 9999-12-31.
func secondsBetween(end, start time.Time) float64 {
	return float64(end.Unix()-start.Unix()) + float64(end.Nanosecond()-start.Nanosecond())/1e9
}

func (r *Registry) emitCertificate(ch chan<- prometheus.Metric, row metricRow, now time.Time) {
	e, emit := row.entry, r.emitter(ch, row)
	emit(r.descs.notBefore, float64(e.start.Unix()))
	emit(r.descs.notAfter, float64(e.end.Unix()))
	expired := 0.0
	if now.After(e.end) {
		expired = 1
	}
	emit(r.descs.expired, expired)
	emit(r.descs.expiresIn, secondsBetween(e.end, now))
	emit(r.descs.validSince, secondsBetween(now, e.start))
	emit(r.descs.certError, 0)
}

func (r *Registry) emitCRL(ch chan<- prometheus.Metric, row metricRow, now time.Time) {
	e, emit := row.entry, r.emitter(ch, row)
	emit(r.descs.crlThisUpdate, float64(e.start.Unix()))
	// The crl_number label preserves exact values beyond float64 precision.
	num, _ := strconv.ParseFloat(e.number, 64)
	emit(r.descs.crlNumber, num)
	emit(r.descs.crlFreshSince, secondsBetween(now, e.start))
	if e.endless {
		return
	}
	emit(r.descs.crlNextUpdate, float64(e.end.Unix()))
	stale := 0.0
	if now.After(e.end) {
		stale = 1
	}
	emit(r.descs.crlStale, stale)
	emit(r.descs.crlStaleIn, secondsBetween(e.end, now))
}
