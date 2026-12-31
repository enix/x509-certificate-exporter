// Package registry holds the in-memory state of all discovered bundles and
// emits Prometheus metrics describing them. It is the single point where
// label sets, metric names, and collision handling are defined.
//
// Concurrency model: an internal RWMutex protects the bundle store. Sources
// call Upsert/Delete (writers); the Prometheus Collect path takes a RLock
// briefly to obtain a list of bundles, then iterates without holding the
// lock. This is sufficient given our scale and avoids the complexity of
// a swap-an-immutable-snapshot pattern.
package registry

import (
	"crypto/sha256"
	"log/slog"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/enix/x509-certificate-exporter/v4/internal/product"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// CollisionPolicy is the strategy for the discriminator label.
type CollisionPolicy int

const (
	CollisionAuto   CollisionPolicy = iota // discriminator only on collisions
	CollisionAlways                        // discriminator always present
	CollisionNever                         // dedup colliding items, no discriminator
)

// Config drives the registry's metric shape and behaviour.
type Config struct {
	// ExposeSourceName adds source_name to the shared certificate and CRL
	// schema. Enable it when several sources can publish the same kind.
	ExposeSourceName       bool
	ExposeRelative         bool
	ExposePerCertError     bool
	ExposeNotBefore        bool
	// ExposeExpired gates `x509_cert_expired`. Defaults to true at the
	// config-loading layer; passing the zero value here disables the
	// metric entirely.
	ExposeExpired          bool
	// ExposeDiagnostics enables the exporter's self-introspection
	// metrics (parse / kube API latencies, source scope, namespace
	// informer queue depth). Off by default.
	ExposeDiagnostics      bool
	// Pkcs12InUse, when true, registers the
	// `x509_pkcs12_passphrase_failures_total` counter. The flag is
	// computed by the caller from the source list, so the metric only
	// shows up in `/metrics` when at least one source actually parses
	// PKCS#12 material.
	Pkcs12InUse            bool
	// JksInUse mirrors Pkcs12InUse for the JKS / JCEKS parser. When
	// true, the registry exposes `x509_jks_passphrase_failures_total`.
	JksInUse               bool
	SubjectFields          []string
	IssuerFields           []string
	TrimPathComponents     int
	Collision              CollisionPolicy
	DiscriminatorLength    int // minimum hexadecimal prefix length (default 8)
	ExposedSecretLabels    []string
	ExposedConfigMapLabels []string
	ExposedCABundleLabels  []string
	EnableStats            bool
}

// Each source owns its observations. Format and attributes can change on
// rotation without creating a second bundle at the same location and key.
type bundleKey struct {
	sourceName, kind, location, key string
}

func keyFor(ref cert.SourceRef) bundleKey {
	return bundleKey{ref.SourceName, ref.Kind, ref.Location, ref.Key}
}

// Registry implements cert.Sink and prometheus.Collector.
type Registry struct {
	cfg    Config
	logger *slog.Logger

	mu      sync.RWMutex
	bundles map[bundleKey]*bundle

	lastScrapeDurationNs atomic.Int64

	// Internal stats for the UI
	statsMu           sync.Mutex
	uiSourceUp        map[string]bool
	uiErrors          map[string]int64
	uiTransportErrors map[string]int64
	uiQueues          map[string]int
	uiResyncs         map[string]int64
	uiPanics          int64
	uiKubeReqs        int64

	// Per-source self-metrics.
	sourceUp                 *prometheus.GaugeVec
	sourceErrors             *prometheus.CounterVec
	sourceBundles            *prometheus.GaugeVec
	collisionTotal           *prometheus.CounterVec
	collisionDropped         *prometheus.CounterVec
	scrapeDuration           prometheus.Histogram
	parseDuration            *prometheus.HistogramVec
	panicTotal               *prometheus.CounterVec
	informerScope            *prometheus.GaugeVec
	informerQueueDepth       *prometheus.GaugeVec
	watchResyncs             *prometheus.CounterVec
	transportErrors          *prometheus.CounterVec
	pkcs12PassphraseFailures *prometheus.CounterVec
	jksPassphraseFailures    *prometheus.CounterVec
	kubeRequestDuration      *prometheus.HistogramVec
	buildInfo                prometheus.Gauge

	// Static reusable Descs for cert metrics, keyed by source kind +
	// "with disc" / "without disc".
	descs descTable
}

// New constructs a Registry. Pass a non-nil logger.
func New(cfg Config, logger *slog.Logger) *Registry {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.DiscriminatorLength <= 0 || cfg.DiscriminatorLength > sha256.Size*2 {
		cfg.DiscriminatorLength = 8
	}
	r := &Registry{
		cfg:       cfg,
		logger:    logger,
		bundles:   map[bundleKey]*bundle{},
		uiErrors:  map[string]int64{},
		uiQueues:  map[string]int{},
		uiResyncs: map[string]int64{},
	}
	if cfg.EnableStats {
		r.uiSourceUp = make(map[string]bool)
		r.uiTransportErrors = make(map[string]int64)
	}
	r.initSelfMetrics()
	r.descs = newDescTable(cfg)
	return r
}

func (r *Registry) initSelfMetrics() {
	r.sourceUp = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "x509_source_up", Help: "1 if the source is collecting successfully, 0 during startup, collection failure or shutdown.",
	}, []string{"source_kind", "source_name"})
	r.sourceErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "x509_source_errors_total", Help: "Errors emitted by sources, by reason code.",
	}, []string{"source_kind", "source_name", "reason"})
	r.sourceBundles = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "x509_source_bundles", Help: "Number of bundles currently tracked per source.",
	}, []string{"source_kind", "source_name"})
	r.collisionTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "x509_cert_collision_total", Help: "Number of label-collision events detected by the registry, regardless of resolution policy. Increments on every scrape while a collision persists — useful as a diagnostic that the config has overlapping rules, but not a data-loss signal on its own. For that, see x509_cert_collision_dropped_total.",
	}, []string{"source_kind"})
	r.collisionDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "x509_cert_collision_dropped_total", Help: "Number of certificate label-collision events that resulted in actual data loss — i.e. one or more colliding items were dropped because the registry is configured with Collision=Never. Stays at 0 under the default CollisionAuto policy (discriminator added) and under CollisionAlways. Alert on this for real silently-invisible certificates.",
	}, []string{"source_kind"})
	r.scrapeDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "x509_scrape_duration_seconds",
		Help:    "Time spent collecting exporter metrics, excluding HTTP response encoding and transfer.",
		Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30},
	})
	r.panicTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "x509_panic_total", Help: "Goroutine panics caught by recover, by component.",
	}, []string{"component"})
	r.watchResyncs = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "x509_kube_watch_resyncs_total", Help: "Forced relists after a failed WATCH start, error event or premature stream closure.",
	}, []string{"source_name", "resource"})
	r.transportErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "x509_kube_transport_errors_total", Help: "Kubernetes GET, LIST and WATCH failures by source, resource and reason, including namespace and CA bundle informers, flapping Secret and ConfigMap watches and incomplete namespace sync.",
	}, []string{"source_name", "resource", "reason"})
	if r.cfg.ExposeDiagnostics {
		r.parseDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "x509_parse_duration_seconds",
			Help:    "Time spent parsing one bundle, by format.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5},
		}, []string{"format"})
		r.informerScope = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "x509_kube_informer_scope", Help: "Scope of a Kubernetes source: 1 for the active scope, 0 otherwise. Metric name kept for dashboard compatibility.",
		}, []string{"source_name", "scope"})
		r.informerQueueDepth = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "x509_informer_queue_depth", Help: "Current depth of an informer event queue. Populated only by the namespace informer (Secret and ConfigMap watches do not use SharedInformer).",
		}, []string{"source_name", "resource"})
		r.kubeRequestDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "x509_kube_request_duration_seconds",
			Help:    "Latency of Kubernetes API requests issued by the exporter.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30},
		}, []string{"verb", "resource"})
	}
	if r.cfg.Pkcs12InUse {
		r.pkcs12PassphraseFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "x509_pkcs12_passphrase_failures_total", Help: "PKCS#12 passphrase failures due to missing, incorrect or unsupported passphrases.",
		}, []string{"source_name"})
	}
	if r.cfg.JksInUse {
		r.jksPassphraseFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "x509_jks_passphrase_failures_total", Help: "JKS / JCEKS decoding attempts failed because of a wrong passphrase.",
		}, []string{"source_name"})
	}
	variadicBuildInfo := product.VariadicBuildInfo()
	buildLabels := make(prometheus.Labels, len(variadicBuildInfo)/2)
	for i := 0; i < len(variadicBuildInfo); i += 2 {
		buildLabels[variadicBuildInfo[i].(string)] = encodeLabelValue(variadicBuildInfo[i+1].(string))
	}
	r.buildInfo = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "x509_exporter_build_info", Help: "Constant 1, with build labels.",
		ConstLabels: buildLabels,
	})
	r.buildInfo.Set(1)
}

// CacheStats represents statistics about the registry cache.
type CacheStats struct {
	TotalBundles       int
	TotalItems         int // certificates only
	TotalCRLs          int
	ByKind             map[string]int
	ByFormat           map[string]int
	LastScrapeDuration time.Duration // duration of the last metric collection

	SourceUp        map[string]bool
	Errors          map[string]int64
	TransportErrors map[string]int64
	QueueDepths     map[string]int
	WatchResyncs    map[string]int64
	Panics          int64
	KubeRequests    int64
}

// TrackScrapeDuration records the collector's elapsed time for the stats page.
func (r *Registry) TrackScrapeDuration(d time.Duration) {
	if r.cfg.EnableStats {
		r.lastScrapeDurationNs.Store(int64(d))
	}
}

// Stats returns a snapshot of the registry's cache statistics.
func (r *Registry) Stats() CacheStats {
	r.mu.RLock()
	defer r.mu.RUnlock()

	stats := CacheStats{
		TotalBundles:       len(r.bundles),
		ByKind:             make(map[string]int),
		ByFormat:           make(map[string]int),
		LastScrapeDuration: time.Duration(r.lastScrapeDurationNs.Load()),
	}

	for _, b := range r.bundles {
		stats.ByKind[b.source.Kind]++
		format := b.source.Format
		if format == "" {
			format = "unknown"
		}
		stats.ByFormat[format]++
		stats.TotalItems += len(b.certs)
		stats.TotalCRLs += len(b.crls)
	}

	r.statsMu.Lock()
	stats.SourceUp = maps.Clone(r.uiSourceUp)
	stats.Errors = maps.Clone(r.uiErrors)
	stats.TransportErrors = maps.Clone(r.uiTransportErrors)
	stats.QueueDepths = maps.Clone(r.uiQueues)
	stats.WatchResyncs = maps.Clone(r.uiResyncs)
	stats.Panics = r.uiPanics
	stats.KubeRequests = r.uiKubeReqs
	r.statsMu.Unlock()

	return stats
}

// --- cert.Sink implementation ---------------------------------------------

// Upsert stores or replaces a Bundle. It does not keep the parsed
// certificates and CRLs.
func (r *Registry) Upsert(b cert.Bundle) {
	key, stored := keyFor(b.Source), r.newBundle(b)
	r.mu.Lock()
	if _, exists := r.bundles[key]; !exists {
		r.sourceBundles.WithLabelValues(encodeLabelValues(b.Source.Kind, b.Source.SourceName)...).Inc()
	}
	r.bundles[key] = stored
	r.mu.Unlock()
	r.recordBundleErrors(b)
}

// UpdateAttributes replaces the labels on a retained bundle without
// republishing its items or counting previous parse errors again.
func (r *Registry) UpdateAttributes(ref cert.SourceRef) {
	key := keyFor(ref)
	r.mu.Lock()
	defer r.mu.Unlock()
	if b, ok := r.bundles[key]; ok {
		updated := *b
		updated.source.Attributes = maps.Clone(ref.Attributes)
		r.bundles[key] = &updated
	}
}

// Delete removes the Bundle keyed by ref. No-op if absent.
func (r *Registry) Delete(ref cert.SourceRef) {
	key := keyFor(ref)
	r.mu.Lock()
	if b, ok := r.bundles[key]; ok {
		delete(r.bundles, key)
		r.sourceBundles.WithLabelValues(encodeLabelValues(b.source.Kind, b.source.SourceName)...).Dec()
	}
	r.mu.Unlock()
}

// recordBundleErrors increments error counters from a bundle. Routes
// through MarkSourceError so the UI cache (`/` stats endpoint) sees
// bundle-level errors alongside out-of-bundle ones — historically
// these went straight to the prometheus vec, which left the stats
// page blind to parse/passphrase/etc. failures.
func (r *Registry) recordBundleErrors(b cert.Bundle) {
	for _, e := range b.Errors {
		r.MarkSourceError(b.Source.Kind, b.Source.SourceName, e.Reason)
		args := []any{
			"source_kind", b.Source.Kind,
			"source_name", b.Source.SourceName,
			"location", b.Source.Location,
			"key", b.Source.Key,
			"format", b.Source.Format,
			"reason", e.Reason,
		}
		if e.Err != nil {
			args = append(args, "err", e.Err)
		}
		r.logger.Debug("bundle parse error", args...)
		if e.Reason == cert.ReasonBadPassphrase {
			// Route to the per-format counter when one is registered.
			// Format is set on the SourceRef by every parser-aware
			// emit path (file source, k8s source's secretTypes,
			// configMaps rule), so dispatching here keeps the two
			// counters faithful to which decoder actually failed.
			switch b.Source.Format {
			case cert.FormatPKCS12:
				if r.pkcs12PassphraseFailures != nil {
					r.pkcs12PassphraseFailures.WithLabelValues(encodeLabelValue(b.Source.SourceName)).Inc()
				}
			case cert.FormatJKS:
				if r.jksPassphraseFailures != nil {
					r.jksPassphraseFailures.WithLabelValues(encodeLabelValue(b.Source.SourceName)).Inc()
				}
			}
		}
	}
}

// --- helpers exposed to sources -------------------------------------------

// MarkSourceUp sets x509_source_up to up (true => 1).
func (r *Registry) MarkSourceUp(kind, name string, up bool) {
	gauge := r.sourceUp.WithLabelValues(encodeLabelValues(kind, name)...)
	if r.cfg.EnableStats {
		// Serialize the two gauges so concurrent updates leave them in sync.
		r.statsMu.Lock()
		defer r.statsMu.Unlock()
		r.uiSourceUp[name] = up
	}
	v := 0.0
	if up {
		v = 1
	}
	gauge.Set(v)
}

// MarkSourceError increments x509_source_errors_total for an out-of-bundle
// error (e.g., a walk error not tied to a specific bundle).
// MarkSourceError increments the error counter.
func (r *Registry) MarkSourceError(kind, name, reason string) {
	if r.cfg.EnableStats {
		r.statsMu.Lock()
		r.uiErrors[name+":"+reason]++
		r.statsMu.Unlock()
	}
	r.sourceErrors.WithLabelValues(encodeLabelValues(kind, name, reason)...).Inc()
}

// ObserveParse observes a parse duration. No-op when diagnostic
// metrics are gated off.
func (r *Registry) ObserveParse(format string, d time.Duration) {
	if r.parseDuration == nil {
		return
	}
	r.parseDuration.WithLabelValues(encodeLabelValue(format)).Observe(d.Seconds())
}

// ObserveKubeRequest observes a kubernetes request duration. The UI
// counter still updates so the cache-stats endpoint remains useful
// even when diagnostic histograms are gated off.
func (r *Registry) ObserveKubeRequest(verb, resource string, d time.Duration) {
	if r.cfg.EnableStats {
		r.statsMu.Lock()
		r.uiKubeReqs++
		r.statsMu.Unlock()
	}
	if r.kubeRequestDuration == nil {
		return
	}
	r.kubeRequestDuration.WithLabelValues(encodeLabelValues(verb, resource)...).Observe(d.Seconds())
}

// MarkPanic increments the panic counter for a component.
func (r *Registry) MarkPanic(component string) {
	if r.cfg.EnableStats {
		r.statsMu.Lock()
		r.uiPanics++
		r.statsMu.Unlock()
	}
	r.panicTotal.WithLabelValues(encodeLabelValue(component)).Inc()
}

// MarkInformerScope sets the active scope for a kubernetes source.
// No-op when diagnostic metrics are gated off.
func (r *Registry) MarkInformerScope(sourceName, scope string) {
	if r.informerScope == nil {
		return
	}
	for _, s := range []string{"cluster", "namespace"} {
		v := 0.0
		if s == scope {
			v = 1
		}
		r.informerScope.WithLabelValues(encodeLabelValues(sourceName, s)...).Set(v)
	}
}

// SetInformerQueueDepth updates the queue depth gauge. The UI cache
// still tracks depth so the cache-stats endpoint reflects backpressure
// even when the diagnostic gauge is gated off.
func (r *Registry) SetInformerQueueDepth(sourceName, resource string, depth int) {
	if r.cfg.EnableStats {
		r.statsMu.Lock()
		r.uiQueues[sourceName+":"+resource] = depth
		r.statsMu.Unlock()
	}
	if r.informerQueueDepth == nil {
		return
	}
	r.informerQueueDepth.WithLabelValues(encodeLabelValues(sourceName, resource)...).Set(float64(depth))
}

// MarkWatchResync increments the resync counter.
func (r *Registry) MarkWatchResync(sourceName, resource string) {
	if r.cfg.EnableStats {
		r.statsMu.Lock()
		r.uiResyncs[sourceName+":"+resource]++
		r.statsMu.Unlock()
	}
	r.watchResyncs.WithLabelValues(encodeLabelValues(sourceName, resource)...).Inc()
}

// MarkTransportError increments the kubernetes-source transport error
// counter for (sourceName, resource, reason). The reason should be one
// of the cert.Reason* transport constants — anything else is accepted
// but breaks alert expressions that match on those literals.
func (r *Registry) MarkTransportError(sourceName, resource, reason string) {
	if r.cfg.EnableStats {
		r.statsMu.Lock()
		r.uiTransportErrors[sourceName+":"+resource+":"+reason]++
		r.statsMu.Unlock()
	}
	r.transportErrors.WithLabelValues(encodeLabelValues(sourceName, resource, reason)...).Inc()
}

// PreInitBundleSource materialises counter series at zero for a source
// that emits bundles under (kind, name). Without this, a CounterVec
// series only appears the first time an event fires — so an exporter
// that has been running cleanly shows no `x509_source_errors_total`
// series at all, which dashboards and `rate()`/`increase()` cannot
// distinguish from "metric not reporting". After pre-init the alert
// query already sees a baseline of 0 for every static reason; the
// first real event makes `increase()` jump immediately on the next
// scrape rather than waiting for two samples.
//
// Materialises:
//   - x509_source_errors_total{source_kind=kind, source_name=name,
//     reason=...} for every reason in cert.BundleReasons.
//   - x509_cert_collision_total{source_kind=kind} and
//     x509_cert_collision_dropped_total{source_kind=kind}.
//   - x509_{pkcs12,jks}_passphrase_failures_total{source_name=name}
//     when the corresponding format is in use cluster-wide
//     (Pkcs12InUse / JksInUse on Config). The conservative choice is
//     to pre-init for every source even though only sources that
//     actually parse those formats will ever bump them — series
//     cardinality is bounded by source count, which is small.
//
// Safe to call multiple times; WithLabelValues is idempotent.
func (r *Registry) PreInitBundleSource(kind, name string) {
	for _, reason := range cert.BundleReasons {
		r.sourceErrors.WithLabelValues(encodeLabelValues(kind, name, reason)...)
	}
	r.collisionTotal.WithLabelValues(encodeLabelValue(kind))
	r.collisionDropped.WithLabelValues(encodeLabelValue(kind))
	if r.pkcs12PassphraseFailures != nil {
		r.pkcs12PassphraseFailures.WithLabelValues(encodeLabelValue(name))
	}
	if r.jksPassphraseFailures != nil {
		r.jksPassphraseFailures.WithLabelValues(encodeLabelValue(name))
	}
}

// PreInitKubeTransport materialises the Kubernetes-source transport
// counter series at zero for the given source name. Companion to
// PreInitBundleSource for k8s sources.
//
// Materialises:
//   - x509_kube_watch_resyncs_total{source_name=name, resource=...}
//   - x509_kube_transport_errors_total{source_name=name, resource=...,
//     reason=...} for every reason in cert.KubeTransportPerResourceReasons.
//   - When namespaceInformer is true, the namespace informer transport
//     errors and the namespace_sync_failed counter.
//
// Safe to call multiple times.
func (r *Registry) PreInitKubeTransport(name string, resources []string, namespaceInformer bool) {
	for _, resource := range resources {
		r.watchResyncs.WithLabelValues(encodeLabelValues(name, resource)...)
		for _, reason := range cert.KubeTransportPerResourceReasons {
			r.transportErrors.WithLabelValues(encodeLabelValues(name, resource, reason)...)
		}
	}
	if namespaceInformer {
		r.PreInitKubeInformer(name, "namespaces")
		r.transportErrors.WithLabelValues(encodeLabelValues(name, "namespaces", cert.ReasonNamespaceSyncFail)...)
	}
}

// PreInitPassphraseGET sets a baseline only for sources that can read
// passphrase references. The other resources never issue these GETs.
func (r *Registry) PreInitPassphraseGET(name string) {
	r.transportErrors.WithLabelValues(encodeLabelValues(name, "secrets", cert.ReasonGetFailed)...)
}

// PreInitKubeInformer sets a baseline for one enabled informer. Only
// direct watches emit resync or watch_flapped counters.
func (r *Registry) PreInitKubeInformer(name, resource string) {
	for _, reason := range []string{cert.ReasonListFailed, cert.ReasonWatchStartFailed, cert.ReasonWatchErrorEvent} {
		r.transportErrors.WithLabelValues(encodeLabelValues(name, resource, reason)...)
	}
}

// snapshot lists the bundles under the read lock.
func (r *Registry) snapshot() []*bundle {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*bundle, 0, len(r.bundles))
	for _, b := range r.bundles {
		out = append(out, b)
	}
	return out
}
