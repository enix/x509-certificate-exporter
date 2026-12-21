package k8s

import (
	"context"
	"errors"
	"maps"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"

	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

func TestWatchResyncMetrics(t *testing.T) {
	for _, resource := range []string{"secrets", "configmaps"} {
		t.Run(resource, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testWatchResyncMetrics(t, resource)
			})
		})
	}
}

func TestWatchResyncRecorderIsOptional(t *testing.T) {
	rec := &recordingRecorder{}
	for _, recorder := range []Recorder{nil, rec} {
		src := New(Options{Name: "east", Recorder: recorder}, nopLogger())
		src.recordWatchResync("secrets")
	}
	if len(rec.calls) != 0 {
		t.Errorf("resync emitted transport errors: %v", rec.calls)
	}
}

func testWatchResyncMetrics(t *testing.T, resource string) {
	const source = "east"
	reg := registry.New(registry.Config{}, nopLogger())
	reg.PreInitKubeTransport(source, []string{resource}, false)
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(reg)
	client := fake.NewSimpleClientset()
	var stream *watch.RaceFreeFakeWatcher
	var attempts atomic.Int32
	client.PrependWatchReactor(resource, func(ktesting.Action) (bool, watch.Interface, error) {
		if attempts.Add(1) == 1 {
			return true, nil, errors.New("watch unavailable")
		}
		stream = watch.NewRaceFreeFake()
		return true, stream, nil
	})
	src := New(Options{Name: source, Client: client, Recorder: reg, ResyncEvery: time.Hour}, nopLogger())
	run, relist := src.runSecretsDirect, src.relistSecrets
	if resource == "configmaps" {
		run, relist = src.runConfigMapsDirect, src.relistConfigMaps
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go run(ctx, reg, make(chan struct{}))
	check := func(stage string, wantAttempts int32, wantForced float64) {
		t.Helper()
		synctest.Wait()
		if got := attempts.Load(); got != wantAttempts {
			t.Fatalf("%s: got %d WATCH attempts, want %d", stage, got, wantAttempts)
		}
		checkWatchSeries(t, g, "x509_kube_watch_resyncs_total", resource, map[string]float64{source: wantForced})
		// The alert sums all reasons. One failed watch must not count twice
		// just because the next attempt also needs backoff.
		families, err := g.Gather()
		if err != nil {
			t.Fatal(err)
		}
		var failures float64
		for _, family := range families {
			if family.GetName() == "x509_kube_transport_errors_total" {
				for _, m := range family.Metric {
					failures += m.GetCounter().GetValue()
				}
			}
		}
		if failures != wantForced {
			t.Fatalf("%s: got %.0f transport errors, want %.0f", stage, failures, wantForced)
		}
	}
	check("failed to open", 1, 1)
	// Advance beyond the jittered backoff and flap threshold on each retry.
	const recovered = MaxBackoff + WatchFlapThreshold
	time.Sleep(recovered)
	check("opened", 2, 1)
	stream.Error(&metav1.Status{Code: 410, Reason: metav1.StatusReasonExpired})
	check("expired", 3, 2)
	stream.Error(&metav1.Status{Code: 500})
	check("early error backs off", 3, 3)
	time.Sleep(recovered)
	check("reopened", 4, 3)
	stream.Stop()
	check("normal closure", 5, 3)
	stream.Stop()
	check("premature closure", 5, 4)
	time.Sleep(recovered)
	check("recovered", 6, 4)
	time.Sleep(time.Hour)
	check("scheduled resync", 7, 4)
	relist <- struct{}{}
	check("namespace selection", 8, 4)
	cancel()
	check("shutdown", 8, 4)
}

func TestInformerQueueDepthBySource(t *testing.T) {
	reg := registry.New(registry.Config{ExposeDiagnostics: true}, nopLogger())
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(reg)
	provider := informerMetrics{reg: reg}
	gvr := schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
	for i, source := range []string{"east", "west"} {
		name, err := cache.NewInformerName(source)
		if err != nil {
			t.Fatal(err)
		}
		id := name.WithResource(gvr)
		depth := provider.NewQueuedItemMetric(id)
		depth.Set(float64(i + 1))
		provider.NewQueuedItemMetric(name.WithResource(schema.GroupVersionResource{})).Set(10)
		name.Release()
		depth.Set(10)
		provider.NewQueuedItemMetric(id).Set(10)
	}
	var unregistered *cache.InformerName
	provider.NewQueuedItemMetric(unregistered.WithResource(gvr)).Set(10)
	checkWatchSeries(t, g, "x509_informer_queue_depth", "namespaces", map[string]float64{"east": 1, "west": 2})
}

func checkWatchSeries(t *testing.T, g prometheus.Gatherer, name, resource string, want map[string]float64) {
	t.Helper()
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, m := range family.Metric {
			labels := map[string]string{}
			for _, label := range m.Label {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["resource"] != resource {
				t.Fatalf("%s unexpected labels: %v", name, labels)
			}
			if m.Counter != nil {
				got[labels["source_name"]] = m.Counter.GetValue()
			} else {
				got[labels["source_name"]] = m.GetGauge().GetValue()
			}
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("%s: got %v, want %v", name, got, want)
	}
}
