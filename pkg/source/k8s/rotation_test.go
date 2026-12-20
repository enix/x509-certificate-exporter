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
	k8stesting "k8s.io/client-go/testing"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

func TestPassphraseSecretRefWatchRotation(t *testing.T) {
	for _, format := range []string{cert.FormatPKCS12, cert.FormatJKS} {
		t.Run(format, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testPassphraseSecretRefWatchRotation(t, format)
			})
		})
	}
}

func testPassphraseSecretRefWatchRotation(t *testing.T, format string) {
	store := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "store", Labels: map[string]string{"watch": "yes"}},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"keystore": []byte("fixture")},
	}
	client := fake.NewSimpleClientset(store)
	parser := &recordingParser{format: format}
	ref := &PassphraseSecretRef{Name: "vault", Key: "pass"}
	rule := SecretTypeRule{Type: "Opaque", KeyRe: regexp.MustCompile("^keystore$"), Parser: parser}
	if format == cert.FormatJKS {
		rule.JksPassphraseSecretRef = ref
	} else {
		rule.PassphraseSecretRef = ref
	}

	// WATCH sees the vault. Even its matching keystore key must stay
	// excluded from the certificate inventory by the name filter.
	var watching bool
	src := New(Options{
		Name: "rotation", Client: client, ResyncEvery: time.Hour,
		SecretRules:    []SecretTypeRule{rule},
		SecretSelector: Selectors{LabelSelector: "watch=yes", FieldSelector: "type=Opaque"},
		SecretFilter:   SecretFilter{ExcludeNames: []string{ref.Name}},
		OnHealth:       func(up bool) { watching = up },
	}, nopLogger())
	sink := &fakeSink{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = src.Run(ctx, sink) }()

	var updates int
	check := func(stage, want string) {
		t.Helper()
		// Drain all runnable workers without advancing the periodic LIST timer.
		synctest.Wait()
		updates++
		if !watching || len(sink.upsert) != updates || len(sink.delete) != 0 {
			t.Fatalf("%s: watching=%t, upserts=%d, deletes=%d, want %d upserts and no deletes", stage, watching, len(sink.upsert), len(sink.delete), updates)
		}
		b := sink.upsert[updates-1]
		if b.Source.Location != "ns/store" || b.Source.Key != "keystore" || b.Source.Format != format {
			t.Fatalf("%s: unexpected bundle source %v", stage, b.Source)
		}
		if want == "" {
			if len(b.Errors) != 1 || !b.HasFatalError() || b.Errors[0].Reason != cert.ReasonBadPassphrase {
				t.Fatalf("%s: want bad_passphrase, got %v", stage, b.Errors)
			}
			return
		}
		opts := parser.lastOpts(t)
		got := opts.Pkcs12Passphrase
		if format == cert.FormatJKS {
			got = opts.JksPassphrase
		}
		if len(b.Errors) != 0 || got != want {
			t.Fatalf("%s: expected a successful parse with the current passphrase", stage)
		}
	}
	check("initially missing", "")
	parser.assertNotCalled(t)
	secrets := client.CoreV1().Secrets("ns")
	vault := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: ref.Name, ResourceVersion: "1", Labels: store.Labels},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{ref.Key: []byte("first"), "keystore": []byte("ignored")},
	}
	if _, err := secrets.Create(ctx, vault, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	check("added", "first")
	vault.ResourceVersion = "2"
	vault.Data[ref.Key] = []byte("second")
	if _, err := secrets.Update(ctx, vault, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	check("modified", "second")
	if err := secrets.Delete(ctx, ref.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	check("deleted", "")
	vault.ResourceVersion = "3"
	vault.Data[ref.Key] = []byte("third")
	if _, err := secrets.Create(ctx, vault, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	check("restored", "third")
	checkRotationReads(t, client.Actions(), updates)

	// Removing the last matching key must also remove the dependency.
	store.Data = nil
	if _, err := secrets.Update(ctx, store, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	if len(sink.delete) != 1 || sink.delete[0].Location != "ns/store" || sink.delete[0].Key != "keystore" {
		t.Fatalf("expected withdrawal of the keystore, got %v", sink.delete)
	}
	client.ClearActions()
	vault.ResourceVersion = "4"
	vault.Data[ref.Key] = []byte("unused")
	if _, err := secrets.Update(ctx, vault, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	for _, action := range client.Actions() {
		if action.Matches("list", "secrets") || action.Matches("get", "secrets") {
			t.Fatalf("rotation without dependents triggered %s", action.GetVerb())
		}
	}
}

// The fake client does not apply field selectors. Inspect the requests
// themselves so an unrestricted LIST cannot pass as a targeted refresh.
func checkRotationReads(t *testing.T, actions []k8stesting.Action, updates int) {
	t.Helper()
	lists := 0
	for _, action := range actions {
		if action.Matches("get", "secrets") && action.(k8stesting.GetAction).GetName() != "vault" {
			t.Fatal("only the referenced Secret may require GET access")
		}
		if !action.Matches("list", "secrets") {
			continue
		}
		sel := action.(k8stesting.ListAction).GetListRestrictions()
		if typ, ok := sel.Fields.RequiresExactMatch("type"); !ok || typ != "Opaque" || sel.Labels.String() != "watch=yes" {
			t.Fatalf("LIST lost selector constraints: %v", sel)
		}
		name, targeted := sel.Fields.RequiresExactMatch("metadata.name")
		if lists == 0 {
			if action.GetNamespace() != "" || targeted {
				t.Fatal("expected an initial cluster-wide LIST")
			}
		} else if action.GetNamespace() != "ns" || !targeted || name != "store" {
			t.Fatalf("expected LIST targeting ns/store, got namespace %q and fields %v", action.GetNamespace(), sel.Fields)
		}
		lists++
	}
	if lists != updates {
		t.Fatalf("got %d Secret LISTs, want one initial and %d targeted", lists, updates-1)
	}
}
