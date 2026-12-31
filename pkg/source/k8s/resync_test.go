package k8s

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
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

func TestListPageSizes(t *testing.T) {
	for _, tc := range []struct {
		configured         int64
		first, last, pages int64
	}{
		{configured: 0, first: 10, last: 50, pages: 286},
		{configured: 200, first: 200, last: 200, pages: 30},
		{configured: 5000, first: MaxListPageSize, last: MaxListPageSize, pages: 6},
	} {
		for _, resource := range []string{"secrets", "configmaps"} {
			t.Run(fmt.Sprintf("%d %s", tc.configured, resource), func(t *testing.T) {
				var sizes []int64
				objects := 0
				client := fake.NewSimpleClientset()
				client.PrependReactor("list", resource, func(a k8stesting.Action) (bool, runtime.Object, error) {
					size := a.(k8stesting.ListActionImpl).ListOptions.Limit
					sizes = append(sizes, size)
					if size < 1 {
						return true, nil, fmt.Errorf("LIST with limit %d", size)
					}
					secrets, configMaps := &corev1.SecretList{}, &corev1.ConfigMapList{}
					for range size {
						objects++
						meta := metav1.ObjectMeta{Name: strconv.Itoa(objects)}
						secrets.Items = append(secrets.Items, corev1.Secret{ObjectMeta: meta})
						configMaps.Items = append(configMaps.Items, corev1.ConfigMap{ObjectMeta: meta})
					}
					if objects < 6000 {
						secrets.Continue, configMaps.Continue = "next", "next"
					}
					if resource == "secrets" {
						return true, secrets, nil
					}
					return true, configMaps, nil
				})
				src := New(Options{Client: client, ListPageSize: tc.configured}, nopLogger())
				list := src.listSecretPages
				if resource == "configmaps" {
					list = src.listConfigMapPages
				}
				if _, err := list(t.Context(), &fakeSink{}); err != nil {
					t.Fatal(err)
				}
				if first, last, pages := sizes[0], sizes[len(sizes)-1], int64(len(sizes)); first != tc.first || last != tc.last || pages != tc.pages {
					t.Errorf("%d pages of %d to %d objects, want %d of %d to %d", pages, first, last, tc.pages, tc.first, tc.last)
				}
			})
		}
	}
}
