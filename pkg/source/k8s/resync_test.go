package k8s

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestResyncWaitsForWatchAfterSlowList(t *testing.T) {
	for _, resource := range []string{"secrets", "configmaps"} {
		for _, tc := range []struct {
			name     string
			opts     Options
			interval time.Duration
		}{
			{"custom", Options{ResyncEvery: 10 * time.Second}, 10 * time.Second},
			{"default", Options{}, time.Hour},
			{"disabled", Options{DisablePeriodicResync: true}, 0},
		} {
			t.Run(resource+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					testResyncAfterSlowList(t, resource, tc.opts, tc.interval)
				})
			})
		}
	}
}

func testResyncAfterSlowList(t *testing.T, resource string, opts Options, interval time.Duration) {
	const listDelay = 20 * time.Second // Longer than the custom interval, within the LIST timeout.
	client := fake.NewSimpleClientset()
	var lists int
	client.PrependReactor("list", resource, func(k8stesting.Action) (bool, runtime.Object, error) {
		lists++
		if lists == 1 {
			time.Sleep(listDelay)
		}
		return false, nil, nil
	})
	var stream *watch.RaceFreeFakeWatcher
	client.PrependWatchReactor(resource, func(k8stesting.Action) (bool, watch.Interface, error) {
		if stream == nil {
			time.Sleep(time.Second) // Opening the first WATCH also takes time.
		}
		stream = watch.NewRaceFreeFake()
		return true, stream, nil
	})
	opts.Client = client
	src := New(opts, nopLogger())
	run, relist := src.runSecretsDirect, src.relistSecrets
	if resource == "configmaps" {
		run, relist = src.runConfigMapsDirect, src.relistConfigMaps
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go run(ctx, &fakeSink{}, make(chan struct{}))
	check := func(stage string, want int) {
		t.Helper()
		synctest.Wait()
		if lists != want || stream == nil || stream.IsStopped() {
			t.Fatalf("%s: got %d LISTs, want %d and an open WATCH", stage, lists, want)
		}
	}
	time.Sleep(listDelay + time.Second)
	want := 1
	check("watch opened", want)
	if interval == 0 {
		time.Sleep(6 * time.Hour)
		check("periodic resync disabled", want)
	} else {
		time.Sleep(interval - time.Millisecond)
		check("before first deadline", want)
		time.Sleep(time.Millisecond)
		want++
		check("scheduled resync", want)
	}

	time.Sleep(WatchFlapThreshold)
	stream.Error(&metav1.Status{Code: 410})
	check("watch error", want+1)
	relist <- struct{}{}
	check("namespace change", want+2)
	if interval == 0 {
		time.Sleep(6 * time.Hour)
		check("periodic resync still disabled after reconnect", want+2)
	}
}
