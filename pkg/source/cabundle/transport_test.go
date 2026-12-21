package cabundle

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	apiextfake "k8s.io/apiextensions-api/pkg/client/clientset/clientset/fake"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	aggregatorfake "k8s.io/kube-aggregator/pkg/client/clientset_generated/clientset/fake"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

type recordingRecorder struct {
	mu    sync.Mutex
	calls [][3]string // source_name, resource, reason
}

func (r *recordingRecorder) MarkTransportError(sourceName, resource, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, [3]string{sourceName, resource, reason})
}

func (r *recordingRecorder) check(t *testing.T, want ...[3]string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Equal(r.calls, want) {
		t.Fatalf("transport errors = %v, want %v", r.calls, want)
	}
}

type requestRecorder struct {
	recordingRecorder
	requests []string
}

func (r *requestRecorder) ObserveKubeRequest(verb, resource string, _ time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, verb+" "+resource)
}

func TestWatchRequestCollections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &requestRecorder{}
		src := New(Options{
			Name: "all", Recorder: rec,
			Client:              fake.NewSimpleClientset(),
			AggregatorClient:    aggregatorfake.NewSimpleClientset(),
			APIExtensionsClient: apiextfake.NewSimpleClientset(),
			Resources:           Resources{Mutating: true, Validating: true, APIService: true, CRDConversion: true},
		}, nopLogger())
		ctx, cancel := context.WithCancel(t.Context())
		go func() { _ = src.Run(ctx, &fakeSink{}) }()
		synctest.Wait()
		cancel()
		synctest.Wait()
		// Fake clients bypass client-go's LIST hook. Only the four
		// opening WATCH calls should contribute here.
		slices.Sort(rec.requests)
		want := []string{
			"GET apiservices", "GET customresourcedefinitions",
			"GET mutatingwebhookconfigurations", "GET validatingwebhookconfigurations",
		}
		if !slices.Equal(rec.requests, want) {
			t.Errorf("WATCH requests = %v, want %v", rec.requests, want)
		}
	})
}

func TestInformerTransportErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewSimpleClientset()
		const resource = "validatingwebhookconfigurations"
		var lists, watches int
		client.PrependReactor("list", resource, func(k8stesting.Action) (bool, runtime.Object, error) {
			lists++
			if lists <= 2 {
				return true, nil, errors.New("list unavailable")
			}
			return false, nil, nil
		})
		var stream *watch.RaceFreeFakeWatcher
		client.PrependWatchReactor(resource, func(k8stesting.Action) (bool, watch.Interface, error) {
			watches++
			if watches <= 2 {
				return true, nil, errors.New("watch refused")
			}
			stream = watch.NewRaceFreeFake()
			return true, stream, nil
		})
		rec := &recordingRecorder{}
		// Recording must also work when the caller does not request OnHealth.
		src := New(Options{
			Name: "admission", Client: client, Recorder: rec,
			Resources: Resources{Validating: true},
		}, nopLogger())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- src.Run(ctx, &fakeSink{}) }()
		awaitWatch := func(previous *watch.RaceFreeFakeWatcher) {
			t.Helper()
			time.Sleep(time.Minute) // Advance virtual time past the reflector's jittered retries.
			synctest.Wait()
			if stream == previous {
				t.Fatal("expected a new WATCH")
			}
		}

		awaitWatch(nil)
		list := [3]string{"admission", "ValidatingWebhookConfiguration", cert.ReasonListFailed}
		start := [3]string{"admission", "ValidatingWebhookConfiguration", cert.ReasonWatchStartFailed}
		event := [3]string{"admission", "ValidatingWebhookConfiguration", cert.ReasonWatchErrorEvent}
		rec.check(t, list, list, start, start)

		// The reflector can handle an Error event without invoking its error handler.
		first := stream
		first.Error(&metav1.Status{Code: 500, Reason: metav1.StatusReasonInternalError})
		awaitWatch(first)
		rec.check(t, list, list, start, start, event)

		second := stream
		second.Stop() // Ordinary EOF on a long-lived stream.
		awaitWatch(second)
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		rec.check(t, list, list, start, start, event)
	})
}

func TestCancelledInformerRequest(t *testing.T) {
	for _, verb := range []string{"list", "watch"} {
		t.Run(verb, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				client := fake.NewSimpleClientset()
				if verb == "list" {
					client.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
						cancel()
						return true, nil, ctx.Err()
					})
				} else {
					client.PrependWatchReactor("*", func(k8stesting.Action) (bool, watch.Interface, error) {
						cancel()
						return true, nil, ctx.Err()
					})
				}
				rec := &recordingRecorder{}
				src := New(Options{
					Name: "cancel", Client: client, Recorder: rec,
					Resources: Resources{Mutating: true},
				}, nopLogger())
				if err := src.Run(ctx, &fakeSink{}); err != nil {
					t.Fatal(err)
				}
				if !errors.Is(ctx.Err(), context.Canceled) {
					t.Fatal("request was never cancelled")
				}
				rec.check(t)
			})
		})
	}
}
