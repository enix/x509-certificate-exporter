package k8s

import (
	"errors"
	"regexp"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestPassphraseReferenceCrossesSelectors(t *testing.T) {
	ctx := t.Context()
	store := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "store", Labels: map[string]string{"watch": "yes"}},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"keystore": {}},
	}
	vault := store.DeepCopy()
	vault.Name = "vault"
	vault.ResourceVersion = "initial"
	vault.Data = map[string][]byte{"pass": []byte("initial")}
	name := types.NamespacedName{Namespace: vault.Namespace, Name: vault.Name}
	client := fake.NewSimpleClientset(store, vault)
	parser := &recordingParser{}
	src := New(Options{
		Client: client,
		SecretRules: []SecretTypeRule{{
			KeyRe: regexp.MustCompile("^keystore$"), Parser: parser,
			PassphraseSecretRef: &PassphraseSecretRef{Name: name.Name, Key: "pass"},
		}},
		SecretFilter:   SecretFilter{ExcludeNames: []string{name.Name}},
		SecretSelector: Selectors{LabelSelector: "watch=yes", FieldSelector: "type=Opaque"},
	}, nopLogger())
	sink := &fakeSink{}
	q := newReferenceQueue(src)
	check := func(stage, pass string, count int) {
		t.Helper()
		for q.hasWork() {
			q.step(ctx, sink)
		}
		if len(sink.upsert) != count || len(sink.delete) != 0 || parser.lastOpts(t).Pkcs12Passphrase != pass {
			t.Fatalf("%s: unexpected keystore refresh, got %d updates and %d withdrawals", stage, len(sink.upsert), len(sink.delete))
		}
	}
	update := func(version string) {
		t.Helper()
		vault.ResourceVersion = version
		vault.Data["pass"] = []byte(version)
		if _, err := client.CoreV1().Secrets(name.Namespace).Update(ctx, vault, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	src.onSecret(ctx, sink, store, false)
	check("watched", "initial", 1)

	// Dropping the label delivers a DELETED event with the old object,
	// although a GET still returns the current passphrase.
	old := vault.DeepCopy()
	vault.Labels = nil
	update("without-label")
	q.onEvent(ctx, sink, old, true)
	check("outside label selector", "without-label", 2)

	// A replacement with a different type remains outside the WATCH.
	vault.Labels = store.Labels
	vault.Type = corev1.SecretTypeTLS
	update("other-type")
	check("no event outside field selector", "without-label", 2)
	if _, err := src.listSecretPages(ctx, sink); err != nil {
		t.Fatal(err)
	}
	check("full LIST sees the new reference", "other-type", 3)

	fail := true
	client.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, kruntimeObj, error) {
		if fail {
			fail = false
			return true, nil, errors.New("temporary LIST failure")
		}
		return false, nil, nil
	})
	vault.Type = corev1.SecretTypeOpaque
	update("inside")
	q.onEvent(ctx, sink, vault, false)
	check("targeted LIST failed", "other-type", 3)
	q.onEvent(ctx, sink, vault, false)
	check("retry inside WATCH", "inside", 4)
}
