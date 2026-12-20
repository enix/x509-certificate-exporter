package main

import (
	"errors"
	"testing"

	apiextfake "k8s.io/apiextensions-api/pkg/client/clientset/clientset/fake"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	apiregistrationv1 "k8s.io/kube-aggregator/pkg/apis/apiregistration/v1"
	aggregatorfake "k8s.io/kube-aggregator/pkg/client/clientset_generated/clientset/fake"

	"github.com/enix/x509-certificate-exporter/v4/dev/scenarios"
)

func TestSeedCABundlesTwice(t *testing.T) {
	cs := fake.NewSimpleClientset()
	aggregator := aggregatorfake.NewSimpleClientset()
	apiext := apiextfake.NewSimpleClientset()
	clients := []*k8stesting.Fake{&cs.Fake, &aggregator.Fake, &apiext.Fake}

	// The fake tracker doesn't assign or enforce metadata.resourceVersion.
	// Model an API server that does, plus metadata added by another controller.
	created := map[string]string{}
	for _, client := range clients {
		client.PrependReactor("create", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
			obj := a.(k8stesting.CreateAction).GetObject().(metav1.Object)
			created[obj.GetName()] = obj.GetLabels()[managedByLabel]
			obj.SetResourceVersion("17")
			obj.SetLabels(map[string]string{"extra": "keep"})
			obj.SetAnnotations(map[string]string{"owner": "keep"})
			return false, nil, nil
		})
	}
	if err := seedCABundles(t.Context(), cs, aggregator, apiext); err != nil {
		t.Fatal(err)
	}
	if len(created) != len(scenarios.AllCABundles()) {
		t.Fatalf("created %d fixtures, want %d", len(created), len(scenarios.AllCABundles()))
	}
	for _, client := range clients {
		client.PrependReactor("update", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
			obj := a.(k8stesting.UpdateAction).GetObject().(metav1.Object)
			if obj.GetResourceVersion() != "17" {
				t.Errorf("%s: resourceVersion = %q, want 17", obj.GetName(), obj.GetResourceVersion())
			}
			if obj.GetLabels()["extra"] != "keep" || obj.GetAnnotations()["owner"] != "keep" {
				t.Errorf("%s: lost controller metadata", obj.GetName())
			}
			if label, ok := created[obj.GetName()]; !ok || label == "" || obj.GetLabels()[managedByLabel] != label {
				t.Errorf("%s: missing fixture label or unexpected update", obj.GetName())
			}
			delete(created, obj.GetName())
			return false, nil, nil
		})
	}
	if err := seedCABundles(t.Context(), cs, aggregator, apiext); err != nil {
		t.Fatal(err)
	}
	if len(created) != 0 {
		t.Fatalf("fixtures not updated: %v", created)
	}
}

func TestSeedCABundlesRetriesWithLatestAPIService(t *testing.T) {
	service := &apiregistrationv1.APIService{
		ObjectMeta: metav1.ObjectMeta{Name: "v1.x509ce-e2e.example.com", ResourceVersion: "1"},
	}
	aggregator := aggregatorfake.NewSimpleClientset(service)
	attempts := 0
	aggregator.PrependReactor("update", "apiservices", func(a k8stesting.Action) (bool, runtime.Object, error) {
		attempts++
		if attempts == 1 {
			// A status change between GET and PUT invalidates the first write.
			service.ResourceVersion = "2"
			service.Status.Conditions = []apiregistrationv1.APIServiceCondition{{Type: apiregistrationv1.Available}}
			if err := aggregator.Tracker().Update(a.GetResource(), service, ""); err != nil {
				t.Fatal(err)
			}
			return true, nil, apierrors.NewConflict(a.GetResource().GroupResource(), service.Name, errors.New("status changed"))
		}
		return false, nil, nil
	})
	if err := seedCABundles(t.Context(), fake.NewSimpleClientset(), aggregator, apiextfake.NewSimpleClientset()); err != nil {
		t.Fatal(err)
	}
	got, err := aggregator.ApiregistrationV1().APIServices().Get(t.Context(), service.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || got.ResourceVersion != "2" || len(got.Status.Conditions) != 1 || len(got.Spec.CABundle) == 0 {
		t.Fatalf("expected one retry using current state and a fresh CA bundle, got attempts=%d version=%q conditions=%d bundle bytes=%d",
			attempts, got.ResourceVersion, len(got.Status.Conditions), len(got.Spec.CABundle))
	}
}

func TestSeedCABundlesStopsOnReadError(t *testing.T) {
	cs := fake.NewSimpleClientset()
	want := errors.New("GET failed")
	cs.PrependReactor("get", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, want
	})
	err := seedCABundles(t.Context(), cs, aggregatorfake.NewSimpleClientset(), apiextfake.NewSimpleClientset())
	if !errors.Is(err, want) || len(cs.Actions()) != 1 {
		t.Fatalf("expected only the failed GET, got %d calls and error %v", len(cs.Actions()), err)
	}
}
