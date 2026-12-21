// Package kubeinformer bounds Kubernetes requests and observes the
// LIST and WATCH calls that feed namespace and CA bundle informers.
package kubeinformer

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// RequestTimeout applies to one LIST page or establishing a WATCH.
// A healthy stream can run for much longer.
const RequestTimeout = 30 * time.Second

// Client is the subset shared by the generated typed resource clients.
type Client[L runtime.Object] interface {
	List(context.Context, metav1.ListOptions) (L, error)
	Watch(context.Context, metav1.ListOptions) (watch.Interface, error)
}

// Recorder may also implement ObserveKubeRequest to report WATCH latency.
type Recorder interface {
	MarkTransportError(sourceName, resource, reason string)
}

type Options struct {
	Source, Resource             string
	Collection                   string // REST collection for request metrics, e.g. "apiservices"
	LabelSelector, FieldSelector string
	ResyncPeriod                 time.Duration
	Identifier                   cache.InformerNameAndResource
	Logger                       *slog.Logger
	SetWatching                  func(bool)
	Recorder                     Recorder
}

func (o Options) record(ctx context.Context, reason string) {
	if o.Recorder != nil && ctx.Err() == nil {
		o.Recorder.MarkTransportError(o.Source, o.Resource, reason)
	}
}

// New preserves client-go WatchList negotiation. Count failures at the
// operation that failed. The reflector error handler cannot distinguish a
// LIST failure from a WATCH failure and can miss in-stream error events.
func New[L runtime.Object](clientset any, resource Client[L], obj runtime.Object, o Options) cache.SharedIndexInformer {
	lw := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
			opts.LabelSelector, opts.FieldSelector = o.LabelSelector, o.FieldSelector
			listCtx, cancel := context.WithTimeout(ctx, RequestTimeout)
			defer cancel()
			list, err := resource.List(listCtx, opts)
			if err != nil {
				o.record(ctx, cert.ReasonListFailed)
			}
			return list, err
		},
		WatchFuncWithContext: func(ctx context.Context, opts metav1.ListOptions) (watch.Interface, error) {
			opts.LabelSelector, opts.FieldSelector = o.LabelSelector, o.FieldSelector
			w, err := OpenWatch(ctx, resource.Watch, opts, o.Recorder, o.Collection)
			if err != nil {
				o.record(ctx, cert.ReasonWatchStartFailed)
				return nil, err
			}
			streaming := opts.SendInitialEvents != nil && *opts.SendInitialEvents
			return trackWatch(w, streaming, o.SetWatching, func() {
				o.record(ctx, cert.ReasonWatchErrorEvent)
			}), nil
		},
	}
	inf := cache.NewSharedIndexInformerWithOptions(cache.ToListWatcherWithWatchListSemantics(lw, clientset), obj,
		cache.SharedIndexInformerOptions{ResyncPeriod: o.ResyncPeriod, Identifier: o.Identifier})
	_ = inf.SetWatchErrorHandler(func(_ *cache.Reflector, err error) {
		o.Logger.Warn("informer failed, will retry", "resource", o.Resource, "err", err)
	})
	return inf
}

type trackedWatch struct {
	events <-chan watch.Event
	stop   func()
}

func (w *trackedWatch) ResultChan() <-chan watch.Event { return w.events }
func (w *trackedWatch) Stop()                          { w.stop() }

// OpenWatch cancels an attempt if the API never responds. The request
// context owns the stream too, so disarm the timer as soon as Watch
// returns and keep the context alive until the caller stops the watch.
func OpenWatch(ctx context.Context, open func(context.Context, metav1.ListOptions) (watch.Interface, error),
	opts metav1.ListOptions, recorder Recorder, collection string,
) (watch.Interface, error) {
	streamCtx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(RequestTimeout, cancel)
	start := time.Now()
	w, err := open(streamCtx, opts)
	stopped := timer.Stop()
	// client-go calls RequestLatency for ordinary requests such as LIST,
	// but Watch bypasses that hook. Count one opening attempt, including
	// failures and streaming LISTs, without timing the stream itself.
	if obs, ok := recorder.(interface {
		ObserveKubeRequest(verb, resource string, d time.Duration)
	}); ok {
		obs.ObserveKubeRequest(http.MethodGet, collection, time.Since(start))
	}
	if !stopped {
		// The timer may have raced with a successful response.
		cancel()
		if w != nil {
			w.Stop()
		}
		return nil, context.DeadlineExceeded
	}
	if err != nil {
		cancel()
		return nil, err
	}
	return &trackedWatch{events: w.ResultChan(), stop: sync.OnceFunc(func() {
		cancel()
		w.Stop()
	})}, nil
}

// The reflector stops the old watch before opening its replacement.
// A streaming LIST reuses its watch after the initial-events-end bookmark.
// HasSynced stays true across relists, so check that bookmark on every retry.
func trackWatch(w watch.Interface, streaming bool, setActive func(bool), onError func()) watch.Interface {
	if !streaming {
		setActive(true)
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
				if event.Type == watch.Error {
					onError()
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
