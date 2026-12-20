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
		t.Run(resource, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testResyncAfterSlowList(t, resource)
			})
		})
	}
}

func testResyncAfterSlowList(t *testing.T, resource string) {
	const interval = 10 * time.Second
	client := fake.NewSimpleClientset()
	var lists int
	client.PrependReactor("list", resource, func(k8stesting.Action) (bool, runtime.Object, error) {
		lists++
		if lists == 1 {
			time.Sleep(2 * interval) // Longer than the resync interval, within the LIST timeout.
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
	src := New(Options{Client: client, ResyncEvery: interval}, nopLogger())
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
	time.Sleep(2*interval + time.Second)
	check("watch opened", 1)
	time.Sleep(interval - time.Millisecond)
	check("before first deadline", 1)
	time.Sleep(time.Millisecond)
	check("scheduled resync", 2)

	time.Sleep(WatchFlapThreshold)
	stream.Error(&metav1.Status{Code: 410})
	check("watch error", 3)
	relist <- struct{}{}
	check("namespace change", 4)
}
