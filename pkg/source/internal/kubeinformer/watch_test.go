package kubeinformer

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

type watchRecorder struct {
	durations []time.Duration
}

func (*watchRecorder) MarkTransportError(_, _, _ string) {}

func (r *watchRecorder) ObserveKubeRequest(_, _ string, d time.Duration) {
	r.durations = append(r.durations, d)
}

func TestWatchTimeoutEndsWhenStreamOpens(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream := watch.NewRaceFreeFake()
		var request context.Context
		open := func(ctx context.Context, _ metav1.ListOptions) (watch.Interface, error) {
			request = ctx
			time.Sleep(RequestTimeout - time.Second)
			return stream, nil
		}
		rec := &watchRecorder{}
		w, err := OpenWatch(t.Context(), open, metav1.ListOptions{}, rec, "secrets")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		if request.Err() != nil {
			t.Fatal("opening timeout cancelled an established watch")
		}
		w.Stop()
		if len(rec.durations) != 1 || rec.durations[0] != RequestTimeout-time.Second {
			t.Errorf("WATCH latencies = %v, want only the opening duration", rec.durations)
		}
		if !stream.IsStopped() || !errors.Is(request.Err(), context.Canceled) {
			t.Fatal("Stop did not release the stream and its context")
		}
	})
}

func TestLateWatchResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream := watch.NewRaceFreeFake()
		open := func(ctx context.Context, _ metav1.ListOptions) (watch.Interface, error) {
			<-ctx.Done()
			return stream, nil
		}
		rec := &watchRecorder{}
		w, err := OpenWatch(t.Context(), open, metav1.ListOptions{}, rec, "secrets")
		if w != nil || !errors.Is(err, context.DeadlineExceeded) || !stream.IsStopped() {
			t.Fatalf("late response: watch=%v, error=%v, stopped=%t", w, err, stream.IsStopped())
		}
		if len(rec.durations) != 1 || rec.durations[0] != RequestTimeout {
			t.Errorf("WATCH latencies = %v, want one timeout", rec.durations)
		}
	})
}

type stalledResource struct {
	stallList bool
	reasons   chan string
}

func (s stalledResource) List(ctx context.Context, _ metav1.ListOptions) (*admissionv1.ValidatingWebhookConfigurationList, error) {
	if s.stallList {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &admissionv1.ValidatingWebhookConfigurationList{ListMeta: metav1.ListMeta{ResourceVersion: "1"}}, nil
}

func (s stalledResource) Watch(ctx context.Context, _ metav1.ListOptions) (watch.Interface, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (s stalledResource) MarkTransportError(_, _, reason string) { s.reasons <- reason }

func TestInformerStalledRequests(t *testing.T) {
	for _, reason := range []string{cert.ReasonListFailed, cert.ReasonWatchStartFailed} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				resource := stalledResource{stallList: reason == cert.ReasonListFailed, reasons: make(chan string, 2)}
				inf := New(fake.NewSimpleClientset(), resource, &admissionv1.ValidatingWebhookConfiguration{}, Options{
					Logger: slog.New(slog.DiscardHandler), Recorder: resource,
					SetWatching: func(bool) { t.Error("a stalled request cannot open a stream") },
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go inf.RunWithContext(ctx)
				for i := 0; i < 2; i++ {
					select {
					case got := <-resource.reasons:
						if got != reason {
							t.Fatalf("got %s, want %s", got, reason)
						}
					case <-time.After(2 * RequestTimeout):
						t.Fatalf("stalled request %d never timed out", i+1)
					}
				}
			})
		})
	}
}

func TestWatchListStopDuringDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream := watch.NewRaceFreeFake()
		var active bool
		w := trackWatch(stream, true, func(up bool) { active = up }, func() { t.Error("unexpected stream error") })
		stream.Action(watch.Bookmark, &admissionv1.MutatingWebhookConfiguration{
			ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{metav1.InitialEventsAnnotationKey: "true"}},
		})
		if event := <-w.ResultChan(); event.Type != watch.Bookmark || !active {
			t.Fatalf("got %s with active=%t, want active watch after bookmark", event.Type, active)
		}

		// An informer can stop consuming while the next event is in flight.
		stream.Add(&admissionv1.MutatingWebhookConfiguration{})
		synctest.Wait()
		w.Stop()
		w.Stop() // Reflector can call Stop twice on a failed streaming list.
		if _, open := <-w.ResultChan(); open || active || !stream.IsStopped() {
			t.Fatalf("after Stop: open=%t, active=%t, stream stopped=%t", open, active, stream.IsStopped())
		}
	})
}
