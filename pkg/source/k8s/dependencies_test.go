package k8s

import (
	"regexp"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestSharedPassphraseReference(t *testing.T) {
	ctx := t.Context()
	vault := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "vault", ResourceVersion: "rv-first"},
		Data:       map[string][]byte{"pass": []byte("first")},
	}
	first := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "first"},
		Data:       map[string][]byte{"a.p12": {}, "b.p12": {}},
	}
	second := first.DeepCopy()
	second.Name = "second"
	other := first.DeepCopy()
	other.Namespace = "other"
	client := fake.NewSimpleClientset(vault, first, second, other)
	parser := &recordingParser{}
	src := New(Options{Client: client, SecretRules: []SecretTypeRule{{
		KeyRe: regexp.MustCompile(`\.p12$`), Parser: parser,
		PassphraseSecretRef: &PassphraseSecretRef{Name: "vault", Key: "pass"},
	}}}, nopLogger())
	sink := &fakeSink{}
	rotate := func(version string) {
		t.Helper()
		vault.ResourceVersion = "rv-" + version
		vault.Data["pass"] = []byte(version)
		if _, err := client.CoreV1().Secrets("team").Update(ctx, vault, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	checkEvent := func(want ...string) {
		t.Helper()
		client.ClearActions()
		sink.upsert = nil
		parser.opts = nil
		q := newReferenceQueue(src)
		q.onEvent(ctx, sink, vault, false)
		for q.hasWork() {
			q.step(ctx, sink)
		}
		var got []string
		for _, b := range sink.upsert {
			got = append(got, b.Source.Location+"/"+b.Source.Key)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) || len(parser.opts) != len(want) {
			t.Fatalf("refreshed %v with %d parses, want %v", got, len(parser.opts), want)
		}
		for _, opts := range parser.opts {
			if opts.Pkcs12Passphrase != string(vault.Data["pass"]) {
				t.Fatal("parser did not receive the rotated value")
			}
		}
		gets := 0
		for _, action := range client.Actions() {
			if action.Matches("get", "secrets") {
				gets++
			}
		}
		if gets != 1 {
			t.Fatalf("got %d GETs, want a single read for all matching keys", gets)
		}
	}

	// A rotation during the LIST leaves the two stores at different
	// versions. The same reference in the other namespace is unresolved.
	src.onSecret(ctx, sink, first, false)
	src.onSecret(ctx, sink, other, false)
	rotate("second")
	src.onSecret(ctx, sink, second, false)
	checkEvent("team/first/a.p12", "team/first/b.p12")
	rotate("third")
	checkEvent("team/first/a.p12", "team/first/b.p12", "team/second/a.p12", "team/second/b.p12")
}

func TestPassphraseDependencyCleanup(t *testing.T) {
	for _, stage := range []string{"namespace eviction", "absent on relist", "self reference"} {
		t.Run(stage, func(t *testing.T) {
			vault := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "vault"},
				Data:       map[string][]byte{"pass": []byte("fixture")},
			}
			store := vault.DeepCopy()
			store.Name = "store"
			store.Data["store.p12"] = nil
			if stage == "self reference" {
				vault = store
			}
			src := newSource(t, SecretTypeRule{
				KeyRe: regexp.MustCompile(`\.p12$`), Parser: &recordingParser{},
				PassphraseSecretRef: &PassphraseSecretRef{Name: vault.Name, Key: "pass"},
			}, vault)
			sink := &fakeSink{}
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team"}}
			src.onNamespace(sink, ns, false)
			newReferenceQueue(src).onEvent(t.Context(), sink, store, false)
			if len(sink.upsert) != 1 || len(sink.upsert[0].Errors) != 0 {
				t.Fatal("expected one successful upsert")
			}
			if stage != "self reference" && len(src.dependents) != 1 {
				t.Fatal("missing initial dependency")
			}
			switch stage {
			case "namespace eviction":
				src.onNamespace(sink, ns, true)
			case "absent on relist":
				if _, err := src.listSecretPages(t.Context(), sink); err != nil {
					t.Fatal(err)
				}
			}
			if len(src.dependents) != 0 {
				t.Fatal("unexpected dependency retained")
			}
		})
	}
}

func TestReferenceQueueYieldsToNewerWatchEvents(t *testing.T) {
	ctx := t.Context()
	vault := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "vault", ResourceVersion: "1"},
		Data:       map[string][]byte{"pass": []byte("first")},
	}
	store := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "store"},
		Data:       map[string][]byte{"store.p12": {}},
	}
	other := store.DeepCopy()
	other.Name = "other"
	parser := &recordingParser{}
	src := newSource(t, SecretTypeRule{
		KeyRe: regexp.MustCompile(`\.p12$`), Parser: parser,
		PassphraseSecretRef: &PassphraseSecretRef{Name: vault.Name, Key: "pass"},
	}, vault, store, other)
	sink := &fakeSink{}
	src.onSecret(ctx, sink, store, false)
	src.onSecret(ctx, sink, other, false)
	q := newReferenceQueue(src)
	rotate := func(value string) {
		t.Helper()
		vault.ResourceVersion = value
		vault.Data["pass"] = []byte(value)
		if _, err := src.opts.Client.CoreV1().Secrets("ns").Update(ctx, vault, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		q.onEvent(ctx, sink, vault, false)
	}

	rotate("second")
	q.step(ctx, sink) // GET the reference, leave both keystores queued
	if len(q.owners) != 2 || len(sink.upsert) != 2 {
		t.Fatal("reading a reference must yield before listing its dependents")
	}
	q.step(ctx, sink) // LIST a single owner
	if len(q.owners) != 1 || len(sink.upsert) != 3 {
		t.Fatal("a single step must not block WATCH events for the entire batch")
	}
	rotate("third") // supersede the in-flight value
	q.step(ctx, sink)
	if len(q.owners) != 2 || len(sink.upsert) != 3 {
		t.Fatal("a newer rotation must supersede the remaining reads")
	}
	q.onEvent(ctx, sink, store, true) // stale LIST must not revive this owner
	for q.hasWork() {
		q.step(ctx, sink)
	}
	if len(sink.delete) != 1 || len(sink.upsert) != 4 || sink.upsert[3].Source.Location != "ns/other" ||
		parser.lastOpts(t).Pkcs12Passphrase != "third" || q.read.secret != nil {
		t.Fatal("queued reads ignored a newer WATCH event or retained Secret data")
	}
}
