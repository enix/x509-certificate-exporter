package cabundle

import (
	"context"
	"sync"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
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

type resourceClient[L runtime.Object] interface {
	List(context.Context, metav1.ListOptions) (L, error)
	Watch(context.Context, metav1.ListOptions) (watch.Interface, error)
}

// Use the same typed clients and WatchList negotiation as the generated
// informers. The reflector's error handler alone misses normal stream
// closures and successful reconnects on quiet resources.
func newInformer[L runtime.Object](s *Source, health *watchHealth, kind string, clientset any, resource resourceClient[L], obj runtime.Object) cache.SharedInformer {
	health.watching[kind] = false
	lw := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
			opts.LabelSelector = s.opts.LabelSelector
			return resource.List(ctx, opts)
		},
		WatchFuncWithContext: func(ctx context.Context, opts metav1.ListOptions) (watch.Interface, error) {
			opts.LabelSelector = s.opts.LabelSelector
			w, err := resource.Watch(ctx, opts)
			if err != nil || health.report == nil {
				return w, err
			}
			streaming := opts.SendInitialEvents != nil && *opts.SendInitialEvents
			return trackWatch(w, streaming, func(active bool) { health.setWatching(kind, active) }), nil
		},
	}
	inf := cache.NewSharedInformer(cache.ToListWatcherWithWatchListSemantics(lw, clientset), obj, s.opts.ResyncEvery)
	_ = inf.SetWatchErrorHandler(s.watchErrHandler(kind))
	return inf
}

type trackedWatch struct {
	events <-chan watch.Event
	stop   func()
}

func (w *trackedWatch) ResultChan() <-chan watch.Event { return w.events }
func (w *trackedWatch) Stop()                          { w.stop() }

// The reflector stops the old watch before opening its replacement.
// A streaming LIST reuses its watch after the initial-events-end bookmark.
// HasSynced stays true across relists, so check that bookmark on every retry.
func trackWatch(w watch.Interface, streaming bool, setActive func(bool)) watch.Interface {
	if !streaming {
		setActive(true)
		return &trackedWatch{events: w.ResultChan(), stop: sync.OnceFunc(func() {
			setActive(false)
			w.Stop()
		})}
	}

	events := make(chan watch.Event)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(events)
		defer setActive(false)
		for {
			select {
			case <-stop:
				return
			case event, ok := <-w.ResultChan():
				if !ok {
					return
				}
				if streaming && event.Type == watch.Bookmark {
					if obj, ok := event.Object.(metav1.Object); ok && obj.GetAnnotations()[metav1.InitialEventsAnnotationKey] == "true" {
						streaming = false
						setActive(true)
					}
				}
				select {
				case <-stop:
					return
				case events <- event:
				}
			}
		}
	}()
	return &trackedWatch{events: events, stop: sync.OnceFunc(func() {
		close(stop)
		w.Stop()
		<-done // No late health callbacks after the next watch starts.
	})}
}
