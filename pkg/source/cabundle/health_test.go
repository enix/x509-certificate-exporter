package cabundle

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func observeHealth(t *testing.T, opts Options) (context.CancelFunc, func(stage string, wantReadyCalls int, wantUp bool)) {
	t.Helper()
	var up atomic.Bool
	var readyCalls int
	opts.OnHealth = up.Store
	opts.OnReady = func(ok bool) {
		if !ok {
			t.Error("initial informer sync failed")
		}
		readyCalls++
	}
	ctx, cancel := context.WithCancel(t.Context())
	src := New(opts, nopLogger())
	go func() {
		if err := src.Run(ctx, &fakeSink{}); err != nil {
			t.Errorf("Run: %v", err)
		}
	}()
	return cancel, func(stage string, wantReadyCalls int, wantUp bool) {
		t.Helper()
		synctest.Wait()
		if got := up.Load(); got != wantUp || readyCalls != wantReadyCalls {
			t.Fatalf("%s: ready calls = %d, health = %t, want %d and %t", stage, readyCalls, got, wantReadyCalls, wantUp)
		}
	}
}

func TestHealthRequiresEveryConfiguredWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewSimpleClientset()
		var unavailable atomic.Value
		unavailable.Store("validatingwebhookconfigurations")
		var mutating *watch.RaceFreeFakeWatcher
		client.PrependWatchReactor("*", func(a k8stesting.Action) (bool, watch.Interface, error) {
			resource := a.GetResource().Resource
			if resource == unavailable.Load() {
				return true, nil, errors.New("watch unavailable")
			}
			if resource == "mutatingwebhookconfigurations" {
				mutating = watch.NewRaceFreeFake()
				return true, mutating, nil
			}
			return false, nil, nil
		})
		const selector = "app=webhook"
		cancel, check := observeHealth(t, Options{
			Name: "both", Client: client,
			Resources:     Resources{Mutating: true, Validating: true},
			LabelSelector: selector,
		})
		defer cancel()

		time.Sleep(time.Second) // Let WaitForCacheSync observe the two empty LISTs.
		check("validating WATCH unavailable", 1, false)
		if mutating == nil {
			t.Fatal("mutating WATCH was never opened")
		}
		unavailable.Store("")
		time.Sleep(time.Minute) // Advance virtual time past the reflector's jittered retry.
		check("both watches established without any objects", 1, true)

		unavailable.Store("mutatingwebhookconfigurations")
		first := mutating
		first.Stop()
		check("mutating WATCH closed", 1, false)
		unavailable.Store("")
		time.Sleep(time.Minute)
		check("mutating WATCH re-established without any objects", 1, true)
		if mutating == first {
			t.Fatal("expected a replacement mutating WATCH")
		}
		cancel()
		check("shutdown", 1, false)
		if !mutating.IsStopped() {
			t.Error("mutating WATCH still running after shutdown")
		}
		for _, action := range client.Actions() {
			request, ok := action.(interface{ GetListOptions() metav1.ListOptions })
			if !ok || request.GetListOptions().LabelSelector != selector {
				t.Errorf("%s %s missing selector %q", action.GetVerb(), action.GetResource().Resource, selector)
			}
		}
	})
}

func TestHealthWaitsForWatchListBookmarkOnRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewSimpleClientset()
		var stream *watch.RaceFreeFakeWatcher
		client.PrependWatchReactor("mutatingwebhookconfigurations", func(k8stesting.Action) (bool, watch.Interface, error) {
			stream = watch.NewRaceFreeFake()
			return true, stream, nil
		})
		cancel, check := observeHealth(t, Options{
			Name: "streaming",
			// Hide the fake clientset's opt-out so the reflector uses WatchList.
			Client:    struct{ kubernetes.Interface }{client},
			Resources: Resources{Mutating: true},
		})
		defer cancel()

		time.Sleep(time.Second)
		check("initial stream open", 0, false)
		if stream == nil {
			t.Fatal("initial WATCH was never opened")
		}
		bookmark := func(rv string, annotations map[string]string) {
			stream.Action(watch.Bookmark, &admissionv1.MutatingWebhookConfiguration{
				ObjectMeta: metav1.ObjectMeta{ResourceVersion: rv, Annotations: annotations},
			})
		}
		bookmark("1", map[string]string{metav1.InitialEventsAnnotationKey: "true"})
		time.Sleep(time.Second)
		check("initial stream synced", 1, true)

		// Expiring the resource version forces a new streaming LIST. HasSynced
		// remains true even while the replacement snapshot is incomplete.
		first := stream
		first.Error(&metav1.Status{Code: 410, Reason: metav1.StatusReasonExpired})
		check("expired resource version", 1, false)
		time.Sleep(3 * time.Second)
		check("replacement stream open", 1, false)
		if stream == first {
			t.Fatal("expected a replacement WATCH")
		}
		bookmark("2", nil)
		check("ordinary bookmark", 1, false)
		bookmark("3", map[string]string{metav1.InitialEventsAnnotationKey: "true"})
		check("replacement stream synced", 1, true)
	})
}
