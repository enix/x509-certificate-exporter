package k8s

import (
	"context"
	"regexp"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

func TestWatchRotationPreservesResultsWhenOtherReferenceFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "store"},
			Data:       map[string][]byte{"a.p12": {}, "b.jks": {}},
		}
		a := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "a", ResourceVersion: "1"},
			Data:       map[string][]byte{"pass": []byte("first")},
		}
		b := a.DeepCopy()
		b.Name = "b"
		b.Data["pass"] = []byte("unchanged")
		client := fake.NewSimpleClientset(store, a, b)
		var failNextB bool
		client.PrependReactor("get", "secrets", func(action k8stesting.Action) (bool, kruntimeObj, error) {
			if failNextB && action.(k8stesting.GetAction).GetName() == b.Name {
				failNextB = false
				return true, nil, apierrors.NewServiceUnavailable("temporary failure")
			}
			return false, nil, nil
		})
		p12, jks := &recordingParser{}, &recordingParser{format: cert.FormatJKS}
		src := New(Options{
			Name: "retry", Client: client, ResyncEvery: time.Hour,
			SecretRules: []SecretTypeRule{{
				KeyRe: regexp.MustCompile(`^a\.p12$`), Parser: p12,
				PassphraseSecretRef: &PassphraseSecretRef{Name: a.Name, Key: "pass"},
			}, {
				KeyRe: regexp.MustCompile(`^b\.jks$`), Parser: jks,
				JksPassphraseSecretRef: &PassphraseSecretRef{Name: b.Name, Key: "pass"},
			}},
		}, nopLogger())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sink := &fakeSink{}
		go func() { _ = src.Run(ctx, sink) }()
		check := func(stage, wantA string) {
			t.Helper()
			synctest.Wait()
			sink.mu.Lock()
			defer sink.mu.Unlock()
			for _, bundle := range sink.upsert {
				if len(bundle.Errors) != 0 {
					t.Fatalf("%s: published errors for %s: %v", stage, bundle.Source.Key, bundle.Errors)
				}
			}
			if len(sink.upsert) != 2 || len(sink.delete) != 0 || sink.upsert[0].Source.Key == sink.upsert[1].Source.Key {
				t.Fatalf("%s: expected both keystores and no withdrawals", stage)
			}
			if p12.lastOpts(t).Pkcs12Passphrase != wantA || jks.lastOpts(t).JksPassphrase != "unchanged" {
				t.Fatalf("%s: stale passphrase", stage)
			}
			sink.upsert = nil
		}
		check("initial", "first")

		// A rotates. The same targeted refresh must also resolve B.
		failNextB = true
		a.ResourceVersion = "2"
		a.Data["pass"] = []byte("rotated")
		if _, err := client.CoreV1().Secrets("ns").Update(ctx, a, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if failNextB {
			t.Fatal("rotation did not attempt to read B")
		}
		sink.mu.Lock()
		updates, withdrawals := len(sink.upsert), len(sink.delete)
		sink.mu.Unlock()
		if updates != 0 || withdrawals != 0 {
			t.Fatalf("transient GET failure replaced prior results with %d upserts and %d withdrawals", updates, withdrawals)
		}

		// Keep the old dependency version so even a replay of the same
		// reference update can recover the keystore.
		if _, err := client.CoreV1().Secrets("ns").Update(ctx, a, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		check("replayed event", "rotated")
	})
}
