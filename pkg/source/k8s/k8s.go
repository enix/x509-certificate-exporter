// Package k8s implements a Source that watches Kubernetes Secrets (and
// optionally ConfigMaps).
//
// EXPERIMENTAL: this package was promoted from internal/ to enable external
// reuse but its API surface may still change without notice in v5.
//
// Architecture: Secrets and ConfigMaps are observed via a direct paginated
// LIST + WATCH loop, not a client-go SharedInformer. The reason is that
// client-go's pager.List accumulates every page into a single in-memory
// list before yielding to a transform or event handler — on clusters with
// many large objects (Helm release secrets, OPA-policy ConfigMaps) the
// initial sync OOMs the pod before any object can be filtered or freed.
// The direct loop processes each page inline (at most 50 objects by default) and
// drops it before fetching the next, bounding peak memory to roughly
// pageSize × average object size.
//
// Namespaces are still observed via a SharedInformer (small objects, no
// OOM risk; we need a queryable cache of namespace labels). The namespace
// informer is started only when the source declares label-based namespace
// rules.
//
// Key features:
//
//   - Server-side LabelSelector / FieldSelector pushed onto every LIST and
//     WATCH call. The Secret type is automatically translated into a
//     fieldSelector when all secret rules share a single Type.
//   - Initial paginated LIST then WATCH from the returned ResourceVersion;
//     an optional resync timer (default one hour) re-runs the LIST cycle.
//   - First sync gates the source's "ready" state.
//   - Delete events propagate immediately so deleted Secrets/ConfigMaps
//     disappear from the registry.
//   - Passphrase references follow the existing Secret WATCH. Changes
//     outside that stream are picked up when the keystore is read again.
//   - A namespace label change short-circuits the resync timer so
//     newly-allowed objects come back without waiting up to ResyncEvery.
//
// What is not covered: adaptive RBAC scope detection
// (SelfSubjectAccessReview), the WatchListClient feature gate (was tested
// during the OOM investigation; it does not avoid the accumulation since
// the DeltaFIFO buffers events before the consumer processes them).
package k8s

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"path"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	kruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/source/internal/kubeinformer"
	"github.com/enix/x509-certificate-exporter/v4/pkg/source/internal/parse"
)

// Built-in defaults applied by New() and the LIST/WATCH loops. Centralised
// so a tweak in one place doesn't drift the others.
const (
	// DefaultResyncEvery is how often the source re-LISTs from scratch
	// even when the WATCH stream is healthy. Defends against missed
	// events and namespace label changes the source can't otherwise
	// detect.
	DefaultResyncEvery = time.Hour
	// DefaultListPageSize is the per-page Limit that a long LIST reaches
	// when the user hasn't set Options.ListPageSize. See
	// Options.ListPageSize for the memory/throughput trade-off.
	DefaultListPageSize = 50
	// firstListPageSize is the per-page Limit at the start of such a LIST.
	firstListPageSize = 10
	// MaxListPageSize clamps Options.ListPageSize to a value the
	// kube-apiserver will actually serve in one round-trip.
	MaxListPageSize = 1000
	// InitialBackoff is the wait between the first and second retry
	// after a failed LIST. Doubles up to MaxBackoff and is jittered
	// (±25%) to avoid replicas synchronising their retries.
	InitialBackoff = 2 * time.Second
	// MaxBackoff caps the exponential retry delay. Tuned to align with
	// typical etcd-quorum-loss recovery (~30s–1min): a longer cap means
	// the source misses the API server's recovery window and metrics
	// stay stale for minutes after the cluster is healthy again. Stays
	// generous enough to not hammer a sustained outage.
	MaxBackoff = 1 * time.Minute
	// ListRequestTimeout bounds each LIST page and reference lookup.
	// Opening a WATCH uses the same limit, independent of stream lifetime.
	ListRequestTimeout = kubeinformer.RequestTimeout
	// WatchFlapThreshold classifies a WATCH that closes within this
	// duration as a flap. Such closes trigger a separate backoff on top
	// of the LIST retry logic so that an auth-token-expiry or transient
	// network issue doesn't translate into a tight LIST/WATCH loop.
	WatchFlapThreshold = 5 * time.Second
)

// SecretTypeRule selects data keys and a parser. A key matching multiple
// patterns within one rule is parsed only once.
type SecretTypeRule struct {
	Type                   string
	KeyRe                  *regexp.Regexp
	AdditionalKeyPatterns  []*regexp.Regexp
	Parser                 cert.FormatParser
	ParseOpts              cert.ParseOptions
	PassphraseKey          string               // when format is pkcs12
	JksPassphraseKey       string               // when format is jks
	PassphraseSecretRef    *PassphraseSecretRef // pkcs12: optional cross-Secret passphrase ref
	JksPassphraseSecretRef *PassphraseSecretRef // jks: optional cross-Secret passphrase ref
}

func (r *SecretTypeRule) matchesKey(key string) bool {
	if r.KeyRe != nil && r.KeyRe.MatchString(key) {
		return true
	}
	for _, re := range r.AdditionalKeyPatterns {
		if re != nil && re.MatchString(key) {
			return true
		}
	}
	return false
}

// PassphraseSecretRef points at a Secret key holding a passphrase, used
// by the PKCS#12 and JKS rules. An empty Namespace defaults to the cert
// Secret's own namespace at resolution time.
type PassphraseSecretRef struct {
	Namespace string
	Name      string
	Key       string
}

// Selectors carry server-side filters.
type Selectors struct {
	LabelSelector string
	FieldSelector string
}

// SecretFilter expresses extra client-side checks not expressible in
// LabelSelector (name globs, exclude rules).
type SecretFilter struct {
	IncludeNames []string // shell-glob (`*`, `?`, `[abc]`) or literal
	ExcludeNames []string // applied after Include, same glob syntax
}

// NamespaceFilter applies cluster-wide rules: object's namespace must pass
// every active rule (include/exclude on name, include/exclude on labels).
// When all four lists are empty the filter accepts every namespace and no
// Namespace informer is started.
type NamespaceFilter struct {
	IncludeNames  []string // shell-glob (`*`, `?`, `[abc]`) or literal
	ExcludeNames  []string // applied after Include, same glob syntax
	IncludeLabels []string // each entry is "key" (exists) or "key=value"
	ExcludeLabels []string
}

// IsZero returns true when no namespace rules are configured.
func (f NamespaceFilter) IsZero() bool {
	return len(f.IncludeNames) == 0 && len(f.ExcludeNames) == 0 &&
		len(f.IncludeLabels) == 0 && len(f.ExcludeLabels) == 0
}

// needsLabels returns true if the filter requires reading namespace labels.
func (f NamespaceFilter) needsLabels() bool {
	return len(f.IncludeLabels) > 0 || len(f.ExcludeLabels) > 0
}

// Recorder is the subset of the registry's API that the source uses to
// emit transport-level operational metrics. Kept as a local interface so
// the source remains decoupled from the concrete *registry.Registry type
// and so tests can plug a recording fake. Nil is a valid value — the
// source no-ops every call in that case.
type Recorder interface {
	MarkTransportError(sourceName, resource, reason string)
}

// Options configure a Kubernetes Source. Either Secrets or ConfigMaps (or
// both) must be set.
type Options struct {
	Name        string
	Client      kubernetes.Interface
	Namespace   string        // "" => cluster scope
	ResyncEvery time.Duration // defaults to DefaultResyncEvery

	// DisablePeriodicResync takes precedence over ResyncEvery. The
	// initial LIST, reconnects and namespace changes still work.
	DisablePeriodicResync bool

	// ListPageSize is the per-call Limit applied to the paginated initial
	// LIST and to resync re-LISTs. Bounded to [1, 1000]. When zero, a
	// LIST starts with 10 and reaches 50 after 5,000 objects. Larger
	// values reduce round-trips but raise the peak memory during sync
	// (proportional to average object size).
	ListPageSize int64

	SecretRules         []SecretTypeRule
	SecretSelector      Selectors
	SecretFilter        SecretFilter
	ExposedSecretLabels []string

	ConfigMapRules         []SecretTypeRule
	ConfigMapSelector      Selectors
	ConfigMapFilter        SecretFilter
	ExposedConfigMapLabels []string

	NamespaceFilter NamespaceFilter

	FirstSyncDone chan struct{}
	OnReady       func(success bool)

	// OnHealth reports whether all required watches are active, including
	// namespaces when filtering by their labels. Calls are serialised.
	OnHealth func(up bool)

	// Recorder receives transport-level error events (LIST/WATCH/
	// namespace-informer). Nil keeps the source's behaviour identical to
	// the unmetered path — only the logs surface the failure. Production
	// wires it to the registry; tests can plug a fake.
	Recorder Recorder
}

// objectID separates Kubernetes objects even when one name prefixes another.
type objectID struct {
	kind, location string
}

// Source implements cert.Source.
type Source struct {
	opts Options
	log  *slog.Logger

	mu         sync.Mutex
	tracked    map[objectID]trackedObject
	dependents map[types.NamespacedName]map[objectID]referenceVersion // guarded by mu

	// Only the Secret LIST/WATCH worker accesses this set. A full LIST
	// supersedes pending retries and seeds the next WATCH with new ones.
	retryRefs map[types.NamespacedName]struct{}

	// Only the label selection result matters. Unknown namespaces stay
	// excluded until the informer has evaluated their labels.
	allowedNamespaces map[string]bool // guarded by mu, like tracked

	// counters incremented per object processed during list/watch.
	// Reset at the start of each list cycle so the value reflects the
	// current cycle's progress (used by the debug memory reporter).
	secretsSeen atomic.Int64
	cmsSeen     atomic.Int64

	// Independent one-slot signals coalesce bursts without allowing one
	// resource loop to consume the other loop's wake-up.
	relistSecrets    chan struct{}
	relistConfigMaps chan struct{}

	healthMu           sync.Mutex
	watchingNamespaces bool
	watchingSecrets    bool
	watchingConfigMaps bool
}

func New(opts Options, logger *slog.Logger) *Source {
	if logger == nil {
		logger = slog.Default()
	}
	if opts.DisablePeriodicResync {
		opts.ResyncEvery = 0
	} else if opts.ResyncEvery <= 0 {
		opts.ResyncEvery = DefaultResyncEvery
	}
	opts.ListPageSize = min(max(opts.ListPageSize, 0), MaxListPageSize)
	return &Source{
		opts:              opts,
		log:               logger.With("source_name", opts.Name),
		tracked:           make(map[objectID]trackedObject),
		dependents:        make(map[types.NamespacedName]map[objectID]referenceVersion),
		retryRefs:         make(map[types.NamespacedName]struct{}),
		allowedNamespaces: make(map[string]bool),
		relistSecrets:     make(chan struct{}, 1),
		relistConfigMaps:  make(chan struct{}, 1),
	}
}

func (s *Source) Name() string { return s.opts.Name }

// recordTransportErr is a nil-safe wrapper around the Recorder. Every
// LIST/WATCH/namespace-informer failure site goes through it so the
// behaviour stays identical when no Recorder is wired (tests, library
// consumers without metrics) — only logs.
func (s *Source) recordTransportErr(resource, reason string) {
	if s.opts.Recorder == nil {
		return
	}
	s.opts.Recorder.MarkTransportError(s.opts.Name, resource, reason)
}

// Count forced relists separately from transport errors. Each watch
// failure has one reason, even when it also triggers backoff. The extra
// metric is optional for callers implementing Recorder.
func (s *Source) recordWatchResync(resource string) {
	if recorder, ok := s.opts.Recorder.(interface {
		MarkWatchResync(sourceName, resource string)
	}); ok {
		recorder.MarkWatchResync(s.opts.Name, resource)
	}
}

// Run wires up the namespace informer (when needed) and the Secret /
// ConfigMap direct watches, then blocks until ctx is cancelled.
//
// Secrets and ConfigMaps each run their own paginated LIST + WATCH loop
// (see runSecretsDirect / runConfigMapsDirect). The Namespace informer
// is the only client-go SharedInformer still in use; it is created only
// when the source declares label-based namespace rules.
func (s *Source) Run(ctx context.Context, sink cert.Sink) error {
	if s.opts.Client == nil {
		return fmt.Errorf("k8s source %q: no client", s.opts.Name)
	}
	scope := "cluster"
	if s.opts.Namespace != "" {
		scope = "namespace"
	}
	runStart := time.Now()
	s.log.Debug("kubernetes source starting",
		"scope", scope,
		"namespace", s.opts.Namespace,
		"resync_every", s.opts.ResyncEvery,
		"secret_rules", len(s.opts.SecretRules),
		"configmap_rules", len(s.opts.ConfigMapRules),
	)

	infName, err := cache.NewInformerName(s.opts.Name)
	if err != nil {
		return fmt.Errorf("create informer name %q: %w", s.opts.Name, err)
	}
	defer infName.Release()
	// Keep the sink and metric identifier until every worker has stopped,
	// including when cancellation arrives during the first LIST.
	var workers sync.WaitGroup
	defer workers.Wait()
	if s.opts.NamespaceFilter.needsLabels() {
		var selector string
		if s.opts.Namespace != "" {
			selector = fields.OneTermEqualSelector("metadata.name", s.opts.Namespace).String()
		}
		nsInf := kubeinformer.New(s.opts.Client, s.opts.Client.CoreV1().Namespaces(), &corev1.Namespace{}, kubeinformer.Options{
			Source: s.opts.Name, Resource: "namespaces", Collection: "namespaces", FieldSelector: selector,
			Identifier:   infName.WithResource(corev1.SchemeGroupVersion.WithResource("namespaces")),
			ResyncPeriod: s.opts.ResyncEvery, Logger: s.log, Recorder: s.opts.Recorder,
			SetWatching: func(active bool) { s.setWatching("namespaces", active) },
		})
		handler, err := nsInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc:    func(obj any) { s.onNamespace(sink, obj, false) },
			UpdateFunc: func(_, obj any) { s.onNamespace(sink, obj, false) },
			DeleteFunc: func(obj any) { s.onNamespace(sink, obj, true) },
		})
		if err != nil {
			return fmt.Errorf("register namespace handler: %w", err)
		}
		workers.Go(func() { nsInf.RunWithContext(ctx) })
		// The informer cache may be current while its handler is still
		// populating allowedNamespaces. Wait for delivery of initial events.
		nsSyncStart := time.Now()
		s.log.Debug("waiting for namespace informer sync")
		if !cache.WaitFor(ctx, "", handler.HasSyncedChecker()) {
			s.log.Error("namespace informer sync did not complete",
				"cause", ctx.Err(), "elapsed", time.Since(nsSyncStart))
			s.recordTransportErr("namespaces", cert.ReasonNamespaceSyncFail)
			s.signalReady(false)
			return ctx.Err()
		}
		// The initial LISTs below already include newly allowed namespaces.
		// Drain only the pending signal for each loop before either starts.
		for _, ch := range []chan struct{}{s.relistSecrets, s.relistConfigMaps} {
			select {
			case <-ch:
			default:
			}
		}
		s.log.Debug("namespace informer synced", "elapsed", time.Since(nsSyncStart))
	}

	// --- Secrets and ConfigMaps: direct paginated LIST + WATCH ---
	// Both resources use the same memory-safe approach (replaces the
	// SharedInformer that would accumulate all objects via pager.List
	// before our transform could fire). Each goroutine signals its
	// initial sync via a dedicated channel.
	secretsSynced := make(chan struct{})
	cmsSynced := make(chan struct{})
	if len(s.opts.SecretRules) > 0 {
		workers.Go(func() { s.runSecretsDirect(ctx, sink, secretsSynced) })
	} else {
		close(secretsSynced)
	}

	if len(s.opts.ConfigMapRules) > 0 {
		workers.Go(func() { s.runConfigMapsDirect(ctx, sink, cmsSynced) })
	} else {
		close(cmsSynced)
	}

	// Memory reporter: only runs during the initial sync (debug only).
	// Stops as soon as ready is signalled — in steady state pprof is
	// the right tool, not 1Hz STW ReadMemStats.
	syncCtx, syncCancel := context.WithCancel(ctx)
	defer syncCancel()
	if s.log.Enabled(ctx, slog.LevelDebug) {
		go s.runMemoryReporter(syncCtx)
	}

	s.log.Debug("waiting for initial sync",
		"secrets", len(s.opts.SecretRules) > 0,
		"configmaps", len(s.opts.ConfigMapRules) > 0,
	)
	for _, ch := range []<-chan struct{}{secretsSynced, cmsSynced} {
		select {
		case <-ctx.Done():
			s.signalReady(false)
			return ctx.Err()
		case <-ch:
		}
	}
	syncCancel()
	s.signalReady(true)
	s.log.Info("initial sync complete",
		"namespace", s.opts.Namespace, "elapsed", time.Since(runStart))

	// Block until cancelled; the secrets/configmaps goroutines run their
	// own loops driven by ctx.
	<-ctx.Done()
	s.log.Debug("kubernetes source stopping", "cause", ctx.Err())
	return ctx.Err()
}

// runMemoryReporter logs heap stats once a second until ctx is cancelled.
// Used during the initial sync to correlate memory growth with the count
// of secrets/configmaps already processed. ReadMemStats does a brief STW,
// so we deliberately stop it as soon as the initial sync completes.
func (s *Source) runMemoryReporter(ctx context.Context) {
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			s.log.Debug("memory",
				"secrets_seen", s.secretsSeen.Load(),
				"cms_seen", s.cmsSeen.Load(),
				"heap_alloc_mb", ms.HeapAlloc>>20,
				"heap_inuse_mb", ms.HeapInuse>>20,
				"heap_sys_mb", ms.HeapSys>>20,
				"next_gc_mb", ms.NextGC>>20,
				"num_gc", ms.NumGC,
			)
		}
	}
}

func (s *Source) signalReady(success bool) {
	if s.opts.OnReady != nil {
		s.opts.OnReady(success)
	}
	if s.opts.FirstSyncDone != nil {
		select {
		case <-s.opts.FirstSyncDone:
		default:
			close(s.opts.FirstSyncDone)
		}
	}
}

// Keep the readiness latch tied to initial LIST completion. A failed
// WATCH can still leave a complete initial inventory available to scrape.
func (s *Source) setWatching(kind string, active bool) {
	if s.opts.OnHealth == nil {
		return
	}
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	switch kind {
	case "namespaces":
		s.watchingNamespaces = active
	case cert.KindKubeSecret:
		s.watchingSecrets = active
	case cert.KindKubeConfigMap:
		s.watchingConfigMaps = active
	}
	s.opts.OnHealth((!s.opts.NamespaceFilter.needsLabels() || s.watchingNamespaces) &&
		(len(s.opts.SecretRules) == 0 || s.watchingSecrets) &&
		(len(s.opts.ConfigMapRules) == 0 || s.watchingConfigMaps))
}

// runSecretsDirect is the memory-safe replacement for the Secrets
// SharedInformer. It loops:
//
//  1. Paginated LIST (Limit=pageLimit): processes each page inline so the
//     GC can reclaim each batch before the next is fetched. Peak memory is
//     bounded to one page of secrets regardless of cluster size.
//  2. WATCH from the list's ResourceVersion: processes incremental events.
//  3. On watch error / channel close: go back to step 1 (full resync).
//  4. On resync timer: go back to step 1.
//
// The goroutine exits when ctx is cancelled.
func (s *Source) runSecretsDirect(ctx context.Context, sink cert.Sink, firstSyncDone chan<- struct{}) {
	listBackoff := InitialBackoff
	watchBackoff := InitialBackoff
	firstSync := true

	for {
		rv, err := s.listSecretPages(ctx, sink)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// Jittered exponential backoff (±25%, capped at MaxBackoff).
			// Without jitter several replicas retry in lockstep when the
			// API server flakes.
			jittered := time.Duration(float64(listBackoff) * (0.75 + rand.Float64()*0.5))
			s.log.Error("secret list failed, will retry", "err", err, "backoff", jittered)
			s.recordTransportErr("secrets", cert.ReasonListFailed)
			select {
			case <-ctx.Done():
				return
			case <-time.After(jittered):
				listBackoff = min(listBackoff*2, MaxBackoff)
				continue
			}
		}
		listBackoff = InitialBackoff

		if firstSync {
			firstSync = false
			close(firstSyncDone)
		}

		needResync, backoff := s.watchSecretLoop(ctx, sink, rv)
		if !needResync {
			return // ctx cancelled
		}
		if backoff {
			// Watch failed to start or closed within WatchFlapThreshold:
			// avoid the tight LIST→WATCH-close→LIST loop by sleeping for
			// an exponentially-increasing, jittered backoff before the
			// next iteration. Tracked separately from listBackoff because
			// LIST and WATCH have independent failure modes.
			jittered := time.Duration(float64(watchBackoff) * (0.75 + rand.Float64()*0.5))
			s.log.Warn("secret watch failed, backing off before re-list", "wait", jittered)
			select {
			case <-ctx.Done():
				return
			case <-time.After(jittered):
				watchBackoff = min(watchBackoff*2, MaxBackoff)
			}
		} else {
			watchBackoff = InitialBackoff
		}
		s.log.Debug("resyncing secrets (full relist)")
	}
}

// pageLimit returns the size of the next page of a LIST that has returned seen
// objects. An object can have 1 MiB, and a page needs up to three times its
// size in memory, so the default starts low. It grows in a long LIST, because
// the API server walks through all remaining objects for each page.
func (s *Source) pageLimit(seen int) int64 {
	if s.opts.ListPageSize > 0 {
		return s.opts.ListPageSize
	}
	return int64(min(max(firstListPageSize, seen/100), DefaultListPageSize))
}

// listSecretPages fetches all secrets page by page (Limit=pageLimit), calls
// onSecret for each, and releases each page to the GC before fetching the
// next. After the full list, refs for secrets that no longer exist are
// removed from the registry.
func (s *Source) listSecretPages(ctx context.Context, sink cert.Sink) (rv string, err error) {
	clear(s.retryRefs)
	var cont string
	seen := map[string]struct{}{}
	page := 0
	listStart := time.Now()
	// Reset the counter at the start of each list cycle so the debug
	// reporter shows progress for THIS cycle, not a cumulative total.
	s.secretsSeen.Store(0)

	for {
		var list *corev1.SecretList
		listCtx, cancel := context.WithTimeout(ctx, ListRequestTimeout)
		list, err = s.opts.Client.CoreV1().Secrets(s.opts.Namespace).List(listCtx, metav1.ListOptions{
			LabelSelector: s.opts.SecretSelector.LabelSelector,
			FieldSelector: s.opts.SecretSelector.FieldSelector,
			Limit:         s.pageLimit(len(seen)),
			Continue:      cont,
		})
		cancel()
		if err != nil {
			return
		}
		page++
		s.log.Debug("secret list page", "page", page, "count", len(list.Items), "more", list.Continue != "")

		for i := range list.Items {
			sec := &list.Items[i]
			s.secretsSeen.Add(1)
			seen[sec.Namespace+"/"+sec.Name] = struct{}{}
			s.onSecret(ctx, sink, sec, false)
		}

		rv = list.ResourceVersion
		cont = list.Continue

		// Drop the only reference to this page so its objects become
		// GC-eligible before the next API call allocates the next batch.
		// We don't force a GC: with the heap target tracking, the GC
		// already keeps up at this allocation rate.
		list = nil

		if cont == "" {
			break
		}
	}

	s.log.Debug("secret list complete",
		"pages", page,
		"total", len(seen),
		"elapsed", time.Since(listStart),
	)
	s.deleteAbsentRefs(sink, cert.KindKubeSecret, seen)
	return
}

// resyncTimer starts only once the WATCH opens. A nil channel disables
// the timer case in select without affecting other re-list triggers.
func (s *Source) resyncTimer() (<-chan time.Time, func()) {
	if s.opts.DisablePeriodicResync {
		return nil, func() {}
	}
	timer := time.NewTimer(s.opts.ResyncEvery)
	return timer.C, func() { timer.Stop() }
}

// watchSecretLoop watches secrets from rv, processing events until the watch
// closes, an error occurs, or the resync timer fires.
//
// Returns:
//
//   - needResync: true if the caller should re-list, false if ctx was cancelled.
//   - backoff: true when the watch failed to open or closed within
//     WatchFlapThreshold of starting. The caller uses this to apply an
//     extra backoff on top of any LIST retry, so an auth-token-expiry or
//     network blip that re-establishes a watch only to immediately drop
//     it doesn't translate into a tight LIST/WATCH loop.
func (s *Source) watchSecretLoop(ctx context.Context, sink cert.Sink, rv string) (needResync, backoff bool) {
	watcher, err := kubeinformer.OpenWatch(ctx, s.opts.Client.CoreV1().Secrets(s.opts.Namespace).Watch, metav1.ListOptions{
		LabelSelector:       s.opts.SecretSelector.LabelSelector,
		FieldSelector:       s.opts.SecretSelector.FieldSelector,
		ResourceVersion:     rv,
		AllowWatchBookmarks: true,
	}, s.opts.Recorder, "secrets")
	if err != nil {
		if ctx.Err() != nil {
			return false, false
		}
		s.log.Error("secret watch start failed, triggering resync", "err", err)
		s.recordTransportErr("secrets", cert.ReasonWatchStartFailed)
		s.recordWatchResync("secrets")
		return true, true
	}
	defer watcher.Stop()
	// A slow LIST or reconnect must not consume the next WATCH interval.
	resync, stopResync := s.resyncTimer()
	defer stopResync()
	queue := newReferenceQueue(s)
	var retry <-chan time.Time
	ready := make(chan struct{})
	close(ready)
	s.setWatching(cert.KindKubeSecret, true)
	defer s.setWatching(cert.KindKubeSecret, false)
	started := time.Now()
	s.log.Debug("watching secrets", "resource_version", rv)

	for {
		if retry == nil && len(s.retryRefs) > 0 {
			retry = time.After(InitialBackoff)
		}
		var work <-chan struct{}
		if queue.hasWork() {
			work = ready
		}
		select {
		case <-ctx.Done():
			return false, false
		case <-resync:
			s.log.Debug("resync timer fired")
			return true, false
		case <-s.relistSecrets:
			s.log.Debug("namespace labels changed, triggering immediate resync")
			return true, false
		case <-work:
			queue.step(ctx, sink)
		case <-retry:
			retry = nil
			for name := range s.retryRefs {
				if _, pending := queue.pending[name]; !pending {
					queue.pending[name] = true
				}
			}
			clear(s.retryRefs)
		case event, ok := <-watcher.ResultChan():
			if ctx.Err() != nil {
				return false, false
			}
			if !ok {
				flap := time.Since(started) < WatchFlapThreshold
				if flap {
					s.recordTransportErr("secrets", cert.ReasonWatchFlapped)
					s.recordWatchResync("secrets")
				}
				s.log.Debug("secret watch channel closed, triggering resync", "flap", flap)
				return true, flap
			}
			switch event.Type {
			case watch.Added, watch.Modified:
				if sec, ok := event.Object.(*corev1.Secret); ok {
					queue.onEvent(ctx, sink, sec, false)
				}
			case watch.Deleted:
				if sec, ok := event.Object.(*corev1.Secret); ok {
					queue.onEvent(ctx, sink, sec, true)
				}
			case watch.Bookmark:
				// Bookmarks advance the API server's notion of the watch
				// resourceVersion. We deliberately don't track them: any
				// disconnect or resync triggers a full re-LIST that
				// obtains a fresh RV, so locally bookkeeping bookmark
				// RVs would be pure dead state.
			case watch.Error:
				flap := time.Since(started) < WatchFlapThreshold
				s.log.Error("secret watch error event, triggering resync",
					"event", fmt.Sprintf("%v", event.Object), "flap", flap)
				s.recordTransportErr("secrets", cert.ReasonWatchErrorEvent)
				s.recordWatchResync("secrets")
				return true, flap
			}
		}
	}
}

// deleteAbsentRefs removes from the cert registry any ref of the given
// kind ("kube-secret" or "kube-configmap") whose location ("namespace/name")
// is not present in seen. Called after each full list to clean up objects
// that disappeared while the watch was disconnected (or, for the very first
// list, that disappeared between previous runs).
func (s *Source) deleteAbsentRefs(sink cert.Sink, kind string, seen map[string]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.tracked {
		if id.kind != kind {
			continue
		}
		if _, ok := seen[id.location]; !ok {
			s.replaceKeysLocked(sink, id, nil)
		}
	}
}

// runConfigMapsDirect is the memory-safe replacement for the ConfigMap
// SharedInformer. Same shape as runSecretsDirect: paginated LIST + WATCH
// with each page processed inline so the GC can reclaim before the next
// page arrives. Listed here instead of in the informer because client-go's
// pager.List accumulates all pages before yielding, which OOMs on clusters
// with many large ConfigMaps (Helm hooks, OPA policies, kubeadm cluster-info).
func (s *Source) runConfigMapsDirect(ctx context.Context, sink cert.Sink, firstSyncDone chan<- struct{}) {
	listBackoff := InitialBackoff
	watchBackoff := InitialBackoff
	firstSync := true

	for {
		rv, err := s.listConfigMapPages(ctx, sink)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			jittered := time.Duration(float64(listBackoff) * (0.75 + rand.Float64()*0.5))
			s.log.Error("configmap list failed, will retry", "err", err, "backoff", jittered)
			s.recordTransportErr("configmaps", cert.ReasonListFailed)
			select {
			case <-ctx.Done():
				return
			case <-time.After(jittered):
				listBackoff = min(listBackoff*2, MaxBackoff)
				continue
			}
		}
		listBackoff = InitialBackoff

		if firstSync {
			firstSync = false
			close(firstSyncDone)
		}

		needResync, backoff := s.watchConfigMapLoop(ctx, sink, rv)
		if !needResync {
			return // ctx cancelled
		}
		if backoff {
			jittered := time.Duration(float64(watchBackoff) * (0.75 + rand.Float64()*0.5))
			s.log.Warn("configmap watch failed, backing off before re-list", "wait", jittered)
			select {
			case <-ctx.Done():
				return
			case <-time.After(jittered):
				watchBackoff = min(watchBackoff*2, MaxBackoff)
			}
		} else {
			watchBackoff = InitialBackoff
		}
		s.log.Debug("resyncing configmaps (full relist)")
	}
}

// listConfigMapPages fetches all configmaps page by page (Limit=pageLimit) and
// processes each page inline. Mirrors listSecretPages.
func (s *Source) listConfigMapPages(ctx context.Context, sink cert.Sink) (rv string, err error) {
	var cont string
	seen := map[string]struct{}{}
	page := 0
	listStart := time.Now()
	s.cmsSeen.Store(0)

	for {
		var list *corev1.ConfigMapList
		listCtx, cancel := context.WithTimeout(ctx, ListRequestTimeout)
		list, err = s.opts.Client.CoreV1().ConfigMaps(s.opts.Namespace).List(listCtx, metav1.ListOptions{
			LabelSelector: s.opts.ConfigMapSelector.LabelSelector,
			FieldSelector: s.opts.ConfigMapSelector.FieldSelector,
			Limit:         s.pageLimit(len(seen)),
			Continue:      cont,
		})
		cancel()
		if err != nil {
			return
		}
		page++
		s.log.Debug("configmap list page", "page", page, "count", len(list.Items), "more", list.Continue != "")

		for i := range list.Items {
			cm := &list.Items[i]
			s.cmsSeen.Add(1)
			seen[cm.Namespace+"/"+cm.Name] = struct{}{}
			s.onConfigMap(sink, cm, false)
		}

		rv = list.ResourceVersion
		cont = list.Continue
		list = nil

		if cont == "" {
			break
		}
	}

	s.log.Debug("configmap list complete",
		"pages", page,
		"total", len(seen),
		"elapsed", time.Since(listStart),
	)
	s.deleteAbsentRefs(sink, cert.KindKubeConfigMap, seen)
	return
}

// watchConfigMapLoop is the WATCH counterpart to watchSecretLoop. See
// that function's doc-comment for the meaning of needResync and backoff.
func (s *Source) watchConfigMapLoop(ctx context.Context, sink cert.Sink, rv string) (needResync, backoff bool) {
	watcher, err := kubeinformer.OpenWatch(ctx, s.opts.Client.CoreV1().ConfigMaps(s.opts.Namespace).Watch, metav1.ListOptions{
		LabelSelector:       s.opts.ConfigMapSelector.LabelSelector,
		FieldSelector:       s.opts.ConfigMapSelector.FieldSelector,
		ResourceVersion:     rv,
		AllowWatchBookmarks: true,
	}, s.opts.Recorder, "configmaps")
	if err != nil {
		if ctx.Err() != nil {
			return false, false
		}
		s.log.Error("configmap watch start failed, triggering resync", "err", err)
		s.recordTransportErr("configmaps", cert.ReasonWatchStartFailed)
		s.recordWatchResync("configmaps")
		return true, true
	}
	defer watcher.Stop()
	// As for Secrets, start a fresh resync deadline once the WATCH opens.
	resync, stopResync := s.resyncTimer()
	defer stopResync()
	s.setWatching(cert.KindKubeConfigMap, true)
	defer s.setWatching(cert.KindKubeConfigMap, false)
	started := time.Now()
	s.log.Debug("watching configmaps", "resource_version", rv)

	for {
		select {
		case <-ctx.Done():
			return false, false
		case <-resync:
			s.log.Debug("resync timer fired (configmaps)")
			return true, false
		case <-s.relistConfigMaps:
			s.log.Debug("namespace labels changed, triggering immediate resync (configmaps)")
			return true, false
		case event, ok := <-watcher.ResultChan():
			if ctx.Err() != nil {
				return false, false
			}
			if !ok {
				flap := time.Since(started) < WatchFlapThreshold
				if flap {
					s.recordTransportErr("configmaps", cert.ReasonWatchFlapped)
					s.recordWatchResync("configmaps")
				}
				s.log.Debug("configmap watch channel closed, triggering resync", "flap", flap)
				return true, flap
			}
			switch event.Type {
			case watch.Added, watch.Modified:
				if cm, ok := event.Object.(*corev1.ConfigMap); ok {
					s.onConfigMap(sink, cm, false)
				}
			case watch.Deleted:
				if cm, ok := event.Object.(*corev1.ConfigMap); ok {
					s.onConfigMap(sink, cm, true)
				}
			case watch.Bookmark:
				// See watchSecretLoop's matching case for why bookmark
				// RVs are intentionally ignored.
			case watch.Error:
				flap := time.Since(started) < WatchFlapThreshold
				s.log.Error("configmap watch error event, triggering resync",
					"event", fmt.Sprintf("%v", event.Object), "flap", flap)
				s.recordTransportErr("configmaps", cert.ReasonWatchErrorEvent)
				s.recordWatchResync("configmaps")
				return true, flap
			}
		}
	}
}

func (s *Source) onSecret(ctx context.Context, sink cert.Sink, obj any, deleted bool) {
	sec := extractSecret(obj)
	if sec == nil {
		return
	}
	if deleted {
		id := objectID{kind: cert.KindKubeSecret, location: sec.Namespace + "/" + sec.Name}
		s.reconcile(sink, id, nil)
		s.log.Debug("secret deleted", "namespace", sec.Namespace, "name", sec.Name)
		return
	}
	s.processSecret(ctx, sink, sec, nil)
}

// A key has a single registry identity regardless of its format. Try
// matching rules in order and publish just the first usable bundle.
type keyResult struct {
	bundle cert.Bundle
	tried  bool
}

func (r *keyResult) accept(b cert.Bundle) bool {
	if len(b.Items) > 0 || len(b.RevocationItems) > 0 {
		r.bundle, r.tried = b, true
		return true
	}
	if !r.tried {
		r.bundle, r.tried = b, true
	} else {
		r.bundle = parse.PreferredFailure(r.bundle, b)
		if len(r.bundle.Errors) > 1 {
			r.bundle.Errors = r.bundle.Errors[:1]
		}
	}
	return false
}

func (s *Source) processSecret(ctx context.Context, sink cert.Sink, sec *corev1.Secret, changed *referenceRead) {
	id := objectID{kind: cert.KindKubeSecret, location: sec.Namespace + "/" + sec.Name}
	if !s.acceptName(sec.Name, s.opts.SecretFilter) {
		s.reconcile(sink, id, nil)
		s.log.Debug("secret rejected", "namespace", sec.Namespace, "name", sec.Name, "reason", cert.ReasonNameFilter)
		return
	}
	if !s.namespaceAllowed(sec.Namespace) {
		s.reconcile(sink, id, nil)
		s.log.Debug("secret rejected", "namespace", sec.Namespace, "name", sec.Name, "reason", cert.ReasonNamespaceFilter)
		return
	}
	var bundles []cert.Bundle
	var reads referenceReads
	var stores storeDigests
	for k, v := range sec.Data {
		var result keyResult
		var lookupErr error
		var referenced bool
		for i := range s.opts.SecretRules {
			rule := &s.opts.SecretRules[i]
			if (rule.Type != "" && string(sec.Type) != rule.Type) || !rule.matchesKey(k) {
				continue
			}
			ref := s.refSecret(sec, k, rule.Parser.Format())
			po := rule.ParseOpts
			resolveRef := func(secretRef *PassphraseSecretRef, dest *string) error {
				if reads == nil {
					reads = make(referenceReads)
				}
				referenced = true
				read := reads.resolve(ctx, s, secretRef, sec, changed)
				pp, err := read.passphrase(secretRef.Key)
				if read.failed() {
					lookupErr = err
				}
				if err != nil {
					s.log.Info("passphraseSecretRef lookup failed",
						"namespace", sec.Namespace, "name", sec.Name, "format", ref.Format,
						"ref_namespace", secretRef.Namespace, "ref_name", secretRef.Name,
						"ref_key", secretRef.Key, "err", err)
					return err
				}
				*dest = pp
				s.log.Debug("passphraseSecretRef resolved",
					"namespace", sec.Namespace, "name", sec.Name, "format", ref.Format,
					"ref_namespace", secretRef.Namespace, "ref_name", secretRef.Name,
					"ref_key", secretRef.Key)
				return nil
			}
			tryKey := func(passphraseKey string, dest *string) error {
				if pp, ok := sec.Data[passphraseKey]; ok {
					*dest = strings.TrimRight(string(pp), "\r\n")
					return nil
				}
				s.log.Debug("passphraseKey not found in secret data",
					"namespace", sec.Namespace, "name", sec.Name, "format", ref.Format,
					"passphrase_key", passphraseKey)
				return fmt.Errorf("passphraseKey %q not found in secret data", passphraseKey)
			}
			// Per-rule passphrase resolution. A rule is mono-format
			// (Parser.Format()), so only the matching pair of fields is
			// populated by the wiring layer — the other pair is zero
			// values that no-op here. The bundle error preserves the
			// concrete cause (missing key vs failed SecretRef lookup)
			// of the last failed source, so the operator sees a useful
			// reason in metrics + logs instead of a generic message.
			passphraseAttempted := false
			passphraseObtained := false
			var passphraseErr error
			recordResult := func(err error) {
				passphraseAttempted = true
				if err == nil {
					passphraseObtained = true
					return
				}
				passphraseErr = err
			}
			if rule.PassphraseKey != "" {
				recordResult(tryKey(rule.PassphraseKey, &po.Pkcs12Passphrase))
			}
			if rule.PassphraseSecretRef != nil {
				recordResult(resolveRef(rule.PassphraseSecretRef, &po.Pkcs12Passphrase))
			}
			if rule.JksPassphraseKey != "" {
				recordResult(tryKey(rule.JksPassphraseKey, &po.JksPassphrase))
			}
			if rule.JksPassphraseSecretRef != nil {
				recordResult(resolveRef(rule.JksPassphraseSecretRef, &po.JksPassphrase))
			}
			tryEmpty := false
			switch ref.Format {
			case cert.FormatPKCS12:
				tryEmpty = po.Pkcs12TryEmpty
			case cert.FormatJKS:
				tryEmpty = po.JksTryEmpty
			}
			if passphraseAttempted && !passphraseObtained && !tryEmpty {
				b := cert.Bundle{Source: ref, Errors: []cert.ItemError{{
					Index:  -1,
					Reason: cert.ReasonBadPassphrase,
					Err:    passphraseErr,
				}}}
				result.accept(b)
				continue
			}
			if result.accept(parse.Bundle(sink, rule.Parser, v, ref, po)) {
				break
			}
		}
		if referenced {
			// A successful fallback (inline key, empty password or another
			// format) still wins. An unavailable GET cannot prove a bad password.
			usable := len(result.bundle.Items) > 0 || len(result.bundle.RevocationItems) > 0
			if lookupErr != nil && !usable {
				result.bundle.Errors = []cert.ItemError{{Index: -1, Reason: cert.ReasonReadFailed, Err: lookupErr}}
			}
			if usable || retryable(lookupErr) {
				if stores == nil {
					stores = make(storeDigests)
				}
				stores[k] = sha256.Sum256(v)
			}
		}
		if result.tried {
			bundles = append(bundles, result.bundle)
		}
	}
	if ctx.Err() != nil {
		return
	}
	// A secondary lookup can also fail while processing a rotation.
	// Never chain more work from a retry, even for cyclic references.
	if changed == nil || !changed.retry {
		for name, read := range reads {
			if read.failed() && retryable(read.err) {
				s.retryRefs[name] = struct{}{}
			}
		}
	}
	s.reconcileWithReferences(sink, id, bundles, reads, stores)
	if len(bundles) == 0 {
		s.log.Debug("secret matched no rule",
			"namespace", sec.Namespace, "name", sec.Name, "type", string(sec.Type))
	} else {
		s.log.Debug("secret accepted",
			"namespace", sec.Namespace, "name", sec.Name, "type", string(sec.Type), "bundles", len(bundles))
	}
}

func (s *Source) onConfigMap(sink cert.Sink, obj any, deleted bool) {
	cm := extractConfigMap(obj)
	if cm == nil {
		return
	}
	id := objectID{kind: cert.KindKubeConfigMap, location: cm.Namespace + "/" + cm.Name}
	if deleted {
		s.reconcile(sink, id, nil)
		s.log.Debug("configmap deleted", "namespace", cm.Namespace, "name", cm.Name)
		return
	}
	if !s.acceptName(cm.Name, s.opts.ConfigMapFilter) {
		s.reconcile(sink, id, nil)
		s.log.Debug("configmap rejected", "namespace", cm.Namespace, "name", cm.Name, "reason", cert.ReasonNameFilter)
		return
	}
	if !s.namespaceAllowed(cm.Namespace) {
		s.reconcile(sink, id, nil)
		s.log.Debug("configmap rejected", "namespace", cm.Namespace, "name", cm.Name, "reason", cert.ReasonNamespaceFilter)
		return
	}
	var bundles []cert.Bundle
	parseKey := func(key string, text string, data []byte) {
		var result keyResult
		for i := range s.opts.ConfigMapRules {
			rule := &s.opts.ConfigMapRules[i]
			if !rule.matchesKey(key) {
				continue
			}
			if data == nil {
				data = []byte(text)
			}
			ref := s.refConfigMap(cm, key, rule.Parser.Format())
			if result.accept(parse.Bundle(sink, rule.Parser, data, ref, rule.ParseOpts)) {
				break
			}
		}
		if result.tried {
			bundles = append(bundles, result.bundle)
		}
	}
	for k, v := range cm.Data {
		parseKey(k, v, nil)
	}
	for k, v := range cm.BinaryData {
		parseKey(k, "", v)
	}
	s.reconcile(sink, id, bundles)
	if len(bundles) == 0 {
		s.log.Debug("configmap matched no rule",
			"namespace", cm.Namespace, "name", cm.Name)
	} else {
		s.log.Debug("configmap accepted",
			"namespace", cm.Namespace, "name", cm.Name, "bundles", len(bundles))
	}
}

func (s *Source) refSecret(sec *corev1.Secret, key, format string) cert.SourceRef {
	attrs := map[string]string{}
	for _, l := range s.opts.ExposedSecretLabels {
		if v, ok := sec.Labels[l]; ok {
			attrs[cert.AttrSecretLabelPrefix+l] = v
		}
	}
	return cert.SourceRef{
		Kind:     cert.KindKubeSecret,
		Location: fmt.Sprintf("%s/%s", sec.Namespace, sec.Name),
		Key:      key, Format: format, SourceName: s.opts.Name,
		Attributes: attrs,
	}
}

func (s *Source) refConfigMap(cm *corev1.ConfigMap, key, format string) cert.SourceRef {
	attrs := map[string]string{}
	for _, l := range s.opts.ExposedConfigMapLabels {
		if v, ok := cm.Labels[l]; ok {
			attrs[cert.AttrConfigMapLabelPrefix+l] = v
		}
	}
	return cert.SourceRef{
		Kind:     cert.KindKubeConfigMap,
		Location: fmt.Sprintf("%s/%s", cm.Namespace, cm.Name),
		Key:      key, Format: format, SourceName: s.opts.Name,
		Attributes: attrs,
	}
}

// Sinks that support metadata updates can refresh exposed labels while
// retaining the last successful parse. Keep cert.Sink backwards compatible.
type attributeUpdater interface {
	UpdateAttributes(cert.SourceRef)
}

// reconcile replaces the complete set of matching keys for one object on
// every LIST and WATCH update. Parsing and Secret lookups happen outside
// the lock. Serialize publication with namespace eviction so the tracking
// index and the sink always agree on which keys are live.
func (s *Source) reconcile(sink cert.Sink, id objectID, bundles []cert.Bundle) {
	s.reconcileWithReferences(sink, id, bundles, nil, nil)
}

func (s *Source) reconcileWithReferences(sink cert.Sink, id objectID, bundles []cert.Bundle, reads referenceReads, stores storeDigests) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// A namespace may have been excluded while we parsed the object.
	if s.opts.NamespaceFilter.needsLabels() {
		ns, _, _ := strings.Cut(id.location, "/")
		if !s.allowedNamespaces[ns] {
			return
		}
	}
	if len(bundles) == 0 {
		s.replaceKeysLocked(sink, id, nil)
		return
	}
	next := make(map[string]string, len(bundles))
	prev := s.tracked[id]
	for _, b := range bundles {
		key := b.Source.Key
		if digest, ok := stores[key]; ok && len(b.Items) == 0 && len(b.RevocationItems) == 0 {
			// The GET failed temporarily. A changed or new keystore has
			// no valid cached result. Never retain a removed sibling key.
			if old, found := prev.stores[key]; found && old == digest {
				next[key] = prev.keys[key]
				if updater, ok := sink.(attributeUpdater); ok && len(s.opts.ExposedSecretLabels) > 0 {
					updater.UpdateAttributes(b.Source)
				}
				continue
			}
			delete(stores, key)
		}
		sink.Upsert(b)
		next[key] = b.Source.Format
	}
	s.replaceKeysLocked(sink, id, next)
	if len(reads) != 0 {
		tracked := s.tracked[id]
		tracked.stores = stores
		for name, read := range reads {
			if name.String() == id.location {
				continue // A self-reference already follows the keystore WATCH.
			}
			if s.dependents[name] == nil {
				s.dependents[name] = make(map[objectID]referenceVersion)
			}
			s.dependents[name][id] = read.version()
			tracked.refs = append(tracked.refs, name)
		}
		s.tracked[id] = tracked
	}
}

func (s *Source) replaceKeysLocked(sink cert.Sink, id objectID, keep map[string]string) {
	prev := s.tracked[id]
	for _, name := range prev.refs {
		delete(s.dependents[name], id)
		if len(s.dependents[name]) == 0 {
			delete(s.dependents, name)
		}
	}
	for key, format := range prev.keys {
		if _, ok := keep[key]; !ok {
			sink.Delete(cert.SourceRef{
				Kind: id.kind, Location: id.location, SourceName: s.opts.Name,
				Key: key, Format: format,
			})
		}
	}
	if len(keep) == 0 {
		delete(s.tracked, id)
	} else {
		s.tracked[id] = trackedObject{keys: keep}
	}
}

func (s *Source) acceptName(name string, f SecretFilter) bool {
	for _, n := range f.ExcludeNames {
		if matchGlob(n, name) {
			return false
		}
	}
	if len(f.IncludeNames) == 0 {
		return true
	}
	for _, n := range f.IncludeNames {
		if matchGlob(n, name) {
			return true
		}
	}
	return false
}

// matchGlob matches `s` against a shell-glob `pat` (`*`, `?`, `[abc]`).
// Patterns without metacharacters reduce to literal equality. Returns
// false on a malformed pattern — startup-time validation catches those
// in internal/config.Validate, so a runtime false here only happens if
// validation is bypassed.
func matchGlob(pat, s string) bool {
	ok, err := path.Match(pat, s)
	return ok && err == nil
}

// namespaceAllowed evaluates the configured NamespaceFilter against the
// secret/configmap's namespace. Name rules are evaluated directly; label
// rules need the namespace cache populated by the namespace informer.
// Returns true if the object's namespace passes every active rule.
func (s *Source) namespaceAllowed(ns string) bool {
	f := s.opts.NamespaceFilter
	if f.IsZero() {
		return true
	}
	if !s.namespaceNameAllowed(ns) {
		return false
	}
	if !f.needsLabels() {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allowedNamespaces[ns]
}

func (s *Source) namespaceNameAllowed(ns string) bool {
	if s.opts.Namespace != "" && s.opts.Namespace != ns {
		return false
	}
	f := s.opts.NamespaceFilter
	return s.acceptName(ns, SecretFilter{IncludeNames: f.IncludeNames, ExcludeNames: f.ExcludeNames})
}

func (f NamespaceFilter) acceptsLabels(labels map[string]string) bool {
	for _, rule := range f.ExcludeLabels {
		if labelRuleMatches(rule, labels) {
			return false
		}
	}
	for _, rule := range f.IncludeLabels {
		if !labelRuleMatches(rule, labels) {
			return false
		}
	}
	return true
}

// labelRuleMatches evaluates a single rule of the form "key" (key exists,
// any value) or "key=value" (exact match) against a label set.
func labelRuleMatches(rule string, labels map[string]string) bool {
	if eq := strings.IndexByte(rule, '='); eq >= 0 {
		k, v := rule[:eq], rule[eq+1:]
		got, ok := labels[k]
		return ok && got == v
	}
	_, ok := labels[rule]
	return ok
}

// A namespace leaving the selection loses its keys immediately. Only
// newly allowed namespaces need a relist. Unrelated label edits must
// not interrupt monitoring or cause a cluster-wide scan.
func (s *Source) onNamespace(sink cert.Sink, obj any, deleted bool) {
	ns := kubeinformer.ClusterObject[corev1.Namespace](obj, deleted)
	if ns == nil || !s.namespaceNameAllowed(ns.Name) {
		return
	}
	allowed := !deleted && s.opts.NamespaceFilter.acceptsLabels(ns.Labels)
	s.mu.Lock()
	defer s.mu.Unlock()
	if allowed == s.allowedNamespaces[ns.Name] {
		return
	}
	if !allowed {
		delete(s.allowedNamespaces, ns.Name)
		for id := range s.tracked {
			if strings.HasPrefix(id.location, ns.Name+"/") {
				s.replaceKeysLocked(sink, id, nil)
			}
		}
		return
	}
	s.allowedNamespaces[ns.Name] = true
	for _, ch := range []chan struct{}{s.relistSecrets, s.relistConfigMaps} {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// extractSecret handles both *Secret and DeletedFinalStateUnknown.
func extractSecret(obj any) *corev1.Secret {
	if obj == nil {
		return nil
	}
	if sec, ok := obj.(*corev1.Secret); ok {
		return sec
	}
	if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		if sec, ok := d.Obj.(*corev1.Secret); ok {
			return sec
		}
		// May be a runtime.Object wrapping
		if obj, ok := d.Obj.(kruntime.Object); ok {
			_ = obj
		}
	}
	return nil
}

func extractConfigMap(obj any) *corev1.ConfigMap {
	if obj == nil {
		return nil
	}
	if cm, ok := obj.(*corev1.ConfigMap); ok {
		return cm
	}
	if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		if cm, ok := d.Obj.(*corev1.ConfigMap); ok {
			return cm
		}
	}
	return nil
}
