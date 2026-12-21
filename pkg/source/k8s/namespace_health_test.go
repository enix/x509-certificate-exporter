package k8s

import (
	"context"
	"errors"
	"regexp"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/pem"
)

func TestNamespaceWatchHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewSimpleClientset()
		var unavailable, up atomic.Bool
		var nsWatch *watch.RaceFreeFakeWatcher
		rec := &recordingRecorder{}
		unavailable.Store(true)
		client.PrependWatchReactor("namespaces", func(ktesting.Action) (bool, watch.Interface, error) {
			if unavailable.Load() {
				return true, nil, errors.New("namespace watch unavailable")
			}
			nsWatch = watch.NewRaceFreeFake()
			return true, nsWatch, nil
		})
		ready := 0
		src := New(Options{
			Name: "ns-health", Client: client, Recorder: rec,
			SecretRules:     []SecretTypeRule{{KeyRe: regexp.MustCompile("cert"), Parser: pem.New()}},
			NamespaceFilter: NamespaceFilter{IncludeLabels: []string{"watch"}},
			OnHealth:        up.Store,
			OnReady: func(ok bool) {
				if !ok {
					t.Error("initial LISTs failed")
				}
				ready++
			},
		}, nopLogger())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { _ = src.Run(ctx, &fakeSink{}) }()
		check := func(stage string, want bool) {
			t.Helper()
			synctest.Wait()
			if got := up.Load(); got != want || ready != 1 {
				t.Fatalf("%s: health = %t, ready calls = %d, want %t and 1", stage, got, ready, want)
			}
		}

		time.Sleep(time.Second)
		check("initial LISTs complete but namespace WATCH unavailable", false)
		if len(rec.calls) == 0 || rec.calls[0] != [3]string{"ns-health", "namespaces", cert.ReasonWatchStartFailed} {
			t.Fatalf("transport errors = %v, want namespace WATCH start failure", rec.calls)
		}
		unavailable.Store(false)
		time.Sleep(time.Minute)
		check("all watches active", true)
		unavailable.Store(true)
		first := nsWatch
		first.Stop()
		check("namespace WATCH closed", false)
		unavailable.Store(false)
		time.Sleep(time.Minute)
		check("namespace WATCH reconnected", true)
		if nsWatch == first {
			t.Fatal("expected a replacement namespace WATCH")
		}
		cancel()
		check("shutdown", false)
		if !nsWatch.IsStopped() {
			t.Error("namespace WATCH still running after shutdown")
		}
	})
}

// Go callers can combine a fixed request namespace with a label filter.
// Both the namespace query and the data queries must stay in that scope.
func TestNamespaceLabelsInFixedScope(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team", Labels: map[string]string{"watch": ""}}}
		client := fake.NewSimpleClientset(ns, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "ca"},
			Data:       map[string][]byte{"cert": makeCertPEM(t)},
		})
		src := New(Options{
			Name: "scoped", Client: client, Namespace: ns.Name,
			SecretRules:     []SecretTypeRule{{KeyRe: regexp.MustCompile("cert"), Parser: pem.New()}},
			NamespaceFilter: NamespaceFilter{IncludeLabels: []string{"watch"}},
		}, nopLogger())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sink := &fakeSink{}
		go func() { _ = src.Run(ctx, sink) }()
		time.Sleep(time.Second)
		synctest.Wait()
		if len(sink.upsert) != 1 || len(sink.upsert[0].Items) != 1 {
			t.Fatal("expected a certificate from the selected namespace")
		}
		var requests int
		for _, action := range client.Actions() {
			if action.GetResource().Resource == "namespaces" {
				requests++
				req := action.(interface{ GetListOptions() metav1.ListOptions })
				if got := req.GetListOptions().FieldSelector; got != "metadata.name=team" {
					t.Errorf("namespace %s selector = %q", action.GetVerb(), got)
				}
			} else if action.GetNamespace() != ns.Name {
				t.Errorf("unexpected namespace %q for %s", action.GetNamespace(), action.GetVerb())
			}
		}
		if requests != 2 {
			t.Fatalf("got %d requests for namespaces, want one LIST and one WATCH", requests)
		}
	})
}

func TestNamespaceHealthWaitsForWatchListBookmark(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewSimpleClientset()
		var stream *watch.RaceFreeFakeWatcher
		client.PrependWatchReactor("namespaces", func(ktesting.Action) (bool, watch.Interface, error) {
			stream = watch.NewRaceFreeFake()
			return true, stream, nil
		})
		var up atomic.Bool
		src := New(Options{
			// Hide the fake client's WatchList opt-out.
			Name: "ns-streaming", Client: struct{ kubernetes.Interface }{client},
			ConfigMapRules:  []SecretTypeRule{{KeyRe: regexp.MustCompile("cert"), Parser: pem.New()}},
			NamespaceFilter: NamespaceFilter{ExcludeLabels: []string{"ignore"}},
			OnHealth:        up.Store,
		}, nopLogger())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { _ = src.Run(ctx, &fakeSink{}) }()
		synctest.Wait()
		bookmark := func(rv string) {
			t.Helper()
			if stream == nil {
				t.Fatal("missing namespace WATCH")
			}
			stream.Action(watch.Bookmark, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
				ResourceVersion: rv, Annotations: map[string]string{metav1.InitialEventsAnnotationKey: "true"},
			}})
			time.Sleep(time.Second)
			synctest.Wait()
			if !up.Load() {
				t.Fatal("namespace WATCH never became healthy after the bookmark")
			}
		}
		bookmark("1")
		first := stream
		first.Error(&metav1.Status{Code: 410, Reason: metav1.StatusReasonExpired})
		time.Sleep(time.Minute)
		synctest.Wait()
		if stream == first || up.Load() {
			t.Fatalf("new WATCH = %t, up = %t before replacement bookmark", stream != first, up.Load())
		}
		bookmark("2")
	})
}
