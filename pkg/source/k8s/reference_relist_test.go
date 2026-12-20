package k8s

import (
	"context"
	"regexp"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestReferenceOutsideWatchWaitsForRelist(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = 10 * time.Minute
		store := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "work", Name: "store"},
			Data:       map[string][]byte{"store.p12": {}},
		}
		vault := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "separate", Name: "vault", ResourceVersion: "1"},
			Data:       map[string][]byte{"pass": []byte("initial")},
		}
		client := fake.NewSimpleClientset(store, vault)
		parser := &recordingParser{}
		src := New(Options{
			Name: "relist", Namespace: store.Namespace, Client: client, ResyncEvery: interval,
			SecretRules: []SecretTypeRule{{
				KeyRe: regexp.MustCompile(`\.p12$`), Parser: parser,
				PassphraseSecretRef: &PassphraseSecretRef{Namespace: vault.Namespace, Name: vault.Name, Key: "pass"},
			}},
		}, nopLogger())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sink := &fakeSink{}
		go func() { _ = src.Run(ctx, sink) }()
		check := func(want int, pass string) {
			t.Helper()
			synctest.Wait()
			sink.mu.Lock()
			defer sink.mu.Unlock()
			if len(sink.upsert) != want || len(sink.delete) != 0 || parser.lastOpts(t).Pkcs12Passphrase != pass {
				t.Fatalf("expected %d successful publications and no withdrawals", want)
			}
		}
		check(1, "initial")

		vault.ResourceVersion = "2"
		vault.Data["pass"] = []byte("rotated")
		if _, err := client.CoreV1().Secrets(vault.Namespace).Update(ctx, vault, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		client.ClearActions()
		time.Sleep(interval - time.Second)
		synctest.Wait()
		if actions := client.Actions(); len(actions) != 0 {
			t.Fatalf("unexpected %s before the scheduled LIST", actions[0].GetVerb())
		}
		check(1, "initial")

		time.Sleep(time.Second)
		check(2, "rotated")
		if actions := client.Actions(); len(actions) == 0 || !actions[0].Matches("list", "secrets") || actions[0].GetNamespace() != store.Namespace {
			t.Fatal("expected a scheduled LIST of the keystore namespace")
		}
	})
}
