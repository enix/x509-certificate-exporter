package cabundle

import (
	"sync"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/cache"

	"github.com/enix/x509-certificate-exporter/v4/pkg/source/internal/kubeinformer"
)

// All enabled kinds are registered before the informers start. Serialise
// callbacks with the updates so a late notification cannot undo a failure.
type watchHealth struct {
	mu       sync.Mutex
	synced   bool
	watching map[string]bool
	report   func(bool)
}

func (h *watchHealth) setSynced(synced bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.synced = synced
	h.reportLocked()
}

func (h *watchHealth) setWatching(kind string, active bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.watching[kind] = active
	if h.synced {
		h.reportLocked()
	}
}

func (h *watchHealth) reportLocked() {
	if h.report == nil {
		return
	}
	for _, active := range h.watching {
		if !active {
			h.report(false)
			return
		}
	}
	h.report(h.synced)
}

func newInformer[L runtime.Object](s *Source, health *watchHealth, kind, collection string, clientset any, resource kubeinformer.Client[L], obj runtime.Object) cache.SharedInformer {
	health.watching[kind] = false
	return kubeinformer.New(clientset, resource, obj, kubeinformer.Options{
		Source: s.opts.Name, Resource: kind, Collection: collection, LabelSelector: s.opts.LabelSelector,
		ResyncPeriod: s.opts.ResyncEvery, Logger: s.log, Recorder: s.opts.Recorder,
		SetWatching: func(active bool) { health.setWatching(kind, active) },
	})
}
