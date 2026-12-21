package k8s

import (
	"context"
	encpem "encoding/pem"
	"regexp"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/der"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/jks"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/pem"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/pkcs12"
	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
	"github.com/enix/x509-certificate-exporter/v4/pkg/source/internal/parsetest"
)

func TestDeleteExactObject(t *testing.T) {
	rules := []SecretTypeRule{{KeyRe: regexp.MustCompile(`\.crt$`), Parser: pem.New()}}
	src := New(Options{Name: "k", SecretRules: rules, ConfigMapRules: rules}, nopLogger())
	reg := registry.New(registry.Config{}, nopLogger())
	data := makeCertPEM(t)
	for _, name := range []string{"foo", "foobar", "foo-bar"} {
		meta := metav1.ObjectMeta{Namespace: "ns", Name: name}
		src.onSecret(t.Context(), reg, &corev1.Secret{ObjectMeta: meta, Data: map[string][]byte{"a.crt": data}}, false)
		src.onConfigMap(reg, &corev1.ConfigMap{ObjectMeta: meta, Data: map[string]string{"a.crt": string(data)}}, false)
	}
	meta := metav1.ObjectMeta{Namespace: "ns", Name: "foo"}
	src.onSecret(t.Context(), reg, &corev1.Secret{ObjectMeta: meta}, true)
	if got := reg.Stats().TotalItems; got != 5 {
		t.Fatalf("after Secret deletion: %d items, want 5", got)
	}
	src.onConfigMap(reg, &corev1.ConfigMap{ObjectMeta: meta}, true)
	if got := reg.Stats().TotalItems; got != 4 {
		t.Fatalf("after ConfigMap deletion: %d items, want 4", got)
	}
}

func TestParseDuration(t *testing.T) {
	data := makeCertPEM(t)
	block, _ := encpem.Decode(data)
	meta := metav1.ObjectMeta{Namespace: "ns", Name: "bundle"}
	parsetest.Check(t, map[string]uint64{cert.FormatPEM: 2, cert.FormatDER: 1}, func(sink cert.Sink) {
		rule := SecretTypeRule{KeyRe: regexp.MustCompile(`\.crt$`), Parser: pem.New()}
		src := New(Options{
			Name: "k", SecretRules: []SecretTypeRule{rule},
			ConfigMapRules: []SecretTypeRule{rule, {KeyRe: regexp.MustCompile(`\.der$`), Parser: der.New()}},
		}, nopLogger())
		src.onSecret(t.Context(), sink, &corev1.Secret{ObjectMeta: meta, Data: map[string][]byte{"a.crt": data}}, false)
		src.onConfigMap(sink, &corev1.ConfigMap{
			ObjectMeta: meta,
			Data:       map[string]string{"a.crt": string(data)},
			BinaryData: map[string][]byte{"b.der": block.Bytes, "ignored": data},
		}, false)
	})
}

func TestOverlappingKeyPatternsParseEachKeyOnce(t *testing.T) {
	rules := []SecretTypeRule{{
		KeyRe: regexp.MustCompile(`^ca\.`), Parser: pem.New(),
		AdditionalKeyPatterns: []*regexp.Regexp{regexp.MustCompile(`\.crt$`)},
	}}
	src := New(Options{Name: "k", SecretRules: rules, ConfigMapRules: rules}, nopLogger())
	meta := metav1.ObjectMeta{Namespace: "ns", Name: "bundle"}
	exercise := func(sink cert.Sink) {
		src.onSecret(t.Context(), sink, &corev1.Secret{
			ObjectMeta: meta,
			Data:       map[string][]byte{"ca.crt": {}, "skip": {}},
		}, false)
		src.onConfigMap(sink, &corev1.ConfigMap{
			ObjectMeta: meta,
			Data:       map[string]string{"ca.crt": "", "other.crt": ""},
			BinaryData: map[string][]byte{"ca.bin.crt": {}},
		}, false)
	}
	parsetest.Check(t, map[string]uint64{cert.FormatPEM: 4}, exercise)
	sink := &fakeSink{}
	exercise(sink)
	if len(sink.upsert) != 4 {
		t.Fatalf("got %d publications, want 4", len(sink.upsert))
	}
	for _, b := range sink.upsert {
		if len(b.Errors) != 1 || b.Source.Key == "skip" {
			t.Errorf("unexpected publication for %s: %v", b.Source, b.Errors)
		}
	}
}

func TestOverlappingFormatRules(t *testing.T) {
	leaf := makeCertPEM(t)
	bad := []byte("-----BEGIN CERTIFICATE-----\nbroken\n")
	pemRule := SecretTypeRule{KeyRe: regexp.MustCompile(`^ca\.crt$`), Parser: pem.New()}
	derRule := SecretTypeRule{KeyRe: regexp.MustCompile(`\.crt$`), Parser: der.New()}
	for _, tc := range []struct {
		name            string
		rules           []SecretTypeRule
		data            []byte
		items, failures int
		derAttempts     uint64
	}{
		{"first succeeds", []SecretTypeRule{pemRule, derRule}, leaf, 1, 0, 0},
		{"fallback succeeds", []SecretTypeRule{derRule, pemRule}, leaf, 1, 0, 2},
		{"partial success", []SecretTypeRule{pemRule, derRule}, append(slices.Clone(bad), leaf...), 1, 1, 0},
		{"all fail", []SecretTypeRule{pemRule, derRule}, append(slices.Clone(bad), bad...), 0, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(sink cert.Sink) {
				src := New(Options{Name: "k", SecretRules: tc.rules, ConfigMapRules: tc.rules}, nopLogger())
				meta := metav1.ObjectMeta{Namespace: "ns", Name: "bundle"}
				data := map[string][]byte{"ca.crt": tc.data}
				src.onSecret(t.Context(), sink, &corev1.Secret{ObjectMeta: meta, Data: data}, false)
				src.onConfigMap(sink, &corev1.ConfigMap{ObjectMeta: meta, BinaryData: data}, false)
			}
			attempts := map[string]uint64{cert.FormatPEM: 2}
			if tc.derAttempts != 0 {
				attempts[cert.FormatDER] = tc.derAttempts
			}
			parsetest.Check(t, attempts, run)
			sink := &fakeSink{}
			run(sink)
			if len(sink.upsert) != 2 {
				t.Fatalf("got %d publications, want one per object", len(sink.upsert))
			}
			for _, b := range sink.upsert {
				if b.Source.Format != cert.FormatPEM || len(b.Items) != tc.items || len(b.Errors) != tc.failures {
					t.Fatalf("format %q, certs %d, errors %v", b.Source.Format, len(b.Items), b.Errors)
				}
			}
		})
	}
}

func TestOverlappingRulesPreservePassphraseFailure(t *testing.T) {
	key := regexp.MustCompile("^bundle$")
	fallback := SecretTypeRule{KeyRe: key, Parser: pem.New()}
	for _, format := range []string{cert.FormatPKCS12, cert.FormatJKS} {
		t.Run(format, func(t *testing.T) {
			store := SecretTypeRule{KeyRe: key, Parser: &recordingParser{format: format}}
			if format == cert.FormatJKS {
				store.JksPassphraseKey = "missing"
			} else {
				store.PassphraseKey = "missing"
			}
			for _, rules := range [][]SecretTypeRule{{store, fallback}, {fallback, store}} {
				src := New(Options{Name: "k", SecretRules: rules}, nopLogger())
				sec := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "test"},
					Data:       map[string][]byte{"bundle": {}},
				}
				sink := &fakeSink{}
				src.onSecret(t.Context(), sink, sec, false)
				if len(sink.upsert) != 1 || sink.upsert[0].Source.Format != format ||
					len(sink.upsert[0].Errors) != 1 || sink.upsert[0].Errors[0].Reason != cert.ReasonBadPassphrase {
					t.Fatalf("want one %s passphrase failure, got %+v", format, sink.upsert)
				}
				sec.Data["bundle"] = makeCertPEM(t)
				src.onSecret(t.Context(), sink, sec, false)
				if len(sink.upsert) != 2 || len(sink.upsert[1].Items) != 1 || len(sink.upsert[1].Errors) != 0 {
					t.Fatal("valid PEM must win over the missing passphrase")
				}
			}
		})
	}
}

func TestOverlappingRulesPreserveKeystoreDiagnostics(t *testing.T) {
	key := regexp.MustCompile("^bundle$")
	pemRule := SecretTypeRule{KeyRe: key, Parser: pem.New()}
	for _, tc := range []struct {
		parser cert.FormatParser
		reason string
	}{
		{jks.New(), cert.ReasonBadJKS},
		{pkcs12.New(), cert.ReasonBadPKCS12},
	} {
		store := SecretTypeRule{KeyRe: key, Parser: tc.parser}
		for _, rules := range [][]SecretTypeRule{{pemRule, store}, {store, pemRule}} {
			src := New(Options{Name: "k", SecretRules: rules}, nopLogger())
			sec := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "test"},
				Data:       map[string][]byte{"bundle": []byte("truncated")},
			}
			sink := &fakeSink{}
			src.onSecret(t.Context(), sink, sec, false)
			if len(sink.upsert) != 1 || len(sink.upsert[0].Errors) != 1 ||
				sink.upsert[0].Errors[0].Reason != tc.reason {
				t.Errorf("want %s, got %+v", tc.reason, sink.upsert)
			}
		}
		// An empty keystore was successfully decoded. It is distinct
		// from a PEM parser finding no recognized blocks.
		var result keyResult
		result.accept(cert.Bundle{Source: cert.SourceRef{Format: tc.parser.Format()},
			Errors: []cert.ItemError{{Index: -1, Reason: cert.ReasonNoCertificateFound}}})
		result.accept(cert.Bundle{Source: cert.SourceRef{Format: cert.FormatDER},
			Errors: []cert.ItemError{{Index: -1, Reason: cert.ReasonBadDER}}})
		if got := result.bundle.Source.Format; got != tc.parser.Format() {
			t.Errorf("empty %s store lost to %s", tc.parser.Format(), got)
		}
	}
}

func TestKeyResultAcceptsCRL(t *testing.T) {
	var result keyResult
	if !result.accept(cert.Bundle{RevocationItems: []cert.RevocationItem{{}}}) {
		t.Fatal("a CRL alone must stop format fallback")
	}
}

func TestConfigMapBinaryData(t *testing.T) {
	data := makeCertPEM(t)
	block, _ := encpem.Decode(data)
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "bundle"},
		Data:       map[string]string{"a.crt": string(data)},
		BinaryData: map[string][]byte{"b.der": block.Bytes, "ignored": block.Bytes},
	}
	src := New(Options{Name: "k", ConfigMapRules: []SecretTypeRule{
		{KeyRe: regexp.MustCompile(`\.crt$`), Parser: pem.New()},
		{KeyRe: regexp.MustCompile(`\.der$`), Parser: der.New()},
	}}, nopLogger())
	sink := &fakeSink{}
	src.onConfigMap(sink, cm, false)
	if len(sink.upsert) != 2 {
		t.Fatalf("got %d bundles, want both matching keys", len(sink.upsert))
	}
	b := sink.upsert[1]
	if b.Source.Key != "b.der" || b.Source.Format != cert.FormatDER || len(b.Items) != 1 {
		t.Fatalf("expected a parsed DER certificate, got %+v", b)
	}
	delete(cm.BinaryData, "b.der")
	src.onConfigMap(sink, cm, false)
	if len(sink.delete) != 1 || sink.delete[0].Key != "b.der" {
		t.Fatalf("expected withdrawal of b.der only, got %+v", sink.delete)
	}
}

func TestReconcileKeysOnUpdateAndRelist(t *testing.T) {
	ctx := t.Context()
	meta := metav1.ObjectMeta{Namespace: "ns", Name: "bundle"}
	data := makeCertPEM(t)
	sec := &corev1.Secret{ObjectMeta: meta, Type: corev1.SecretTypeOpaque, Data: map[string][]byte{"a.crt": data, "b.crt": data}}
	cm := &corev1.ConfigMap{ObjectMeta: meta, Data: map[string]string{"a.crt": string(data), "b.crt": string(data)}}
	client := fake.NewSimpleClientset(sec, cm)
	rule := SecretTypeRule{KeyRe: regexp.MustCompile(`\.crt$`), Parser: pem.New(), Type: "Opaque"}
	src := New(Options{Name: "k", Client: client, SecretRules: []SecretTypeRule{rule}, ConfigMapRules: []SecretTypeRule{rule}}, nopLogger())
	sink := &fakeSink{}
	list := func() {
		t.Helper()
		if _, err := src.listSecretPages(ctx, sink); err != nil {
			t.Fatal(err)
		}
		if _, err := src.listConfigMapPages(ctx, sink); err != nil {
			t.Fatal(err)
		}
	}
	list()
	delete(sec.Data, "a.crt")
	delete(cm.Data, "a.crt")
	src.onSecret(ctx, sink, sec, false)
	src.onConfigMap(sink, cm, false)
	checkDeletes := func(key string) {
		t.Helper()
		if len(sink.delete) != 2 {
			t.Fatalf("want two deletes for %q, got %v", key, sink.delete)
		}
		for i, kind := range []string{cert.KindKubeSecret, cert.KindKubeConfigMap} {
			ref := sink.delete[i]
			if ref.Kind != kind || ref.Location != "ns/bundle" || ref.Key != key || ref.SourceName != "k" {
				t.Fatalf("unexpected delete: %+v", ref)
			}
		}
		sink.delete = nil
	}
	checkDeletes("a.crt")

	// Miss a modification while disconnected. Neither object disappeared.
	sec.Data = nil
	cm.Data = map[string]string{"new.crt": string(data)}
	if _, err := client.CoreV1().Secrets("ns").Update(ctx, sec, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CoreV1().ConfigMaps("ns").Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	list()
	checkDeletes("b.crt")
	if err := client.CoreV1().ConfigMaps("ns").Delete(ctx, cm.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	list()
	if len(sink.delete) != 1 || sink.delete[0].Key != "new.crt" {
		t.Fatalf("missing object: deletes=%v", sink.delete)
	}
}

func TestNamespaceSelectionReconcilesBothWatches(t *testing.T) {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team", Labels: map[string]string{"watch": ""}}}
	meta := metav1.ObjectMeta{Name: "bundle", Namespace: ns.Name}
	data := makeCertPEM(t)
	client := fake.NewSimpleClientset(ns,
		&corev1.Secret{ObjectMeta: meta, Data: map[string][]byte{"a.crt": data}},
		&corev1.ConfigMap{ObjectMeta: meta, Data: map[string]string{"a.crt": string(data)}})
	rules := []SecretTypeRule{{KeyRe: regexp.MustCompile(`\.crt$`), Parser: pem.New()}}
	reg := registry.New(registry.Config{}, nopLogger())
	initialCount := make(chan int, 1)
	src := New(Options{
		Name: "both", Client: client, SecretRules: rules, ConfigMapRules: rules,
		NamespaceFilter: NamespaceFilter{IncludeLabels: []string{"watch"}},
		OnReady:         func(bool) { initialCount <- reg.Stats().TotalItems },
	}, nopLogger())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = src.Run(ctx, reg)
	}()
	defer func() { cancel(); <-done }()
	waitFor(t, func() bool {
		watches := 0
		for _, action := range client.Actions() {
			if action.GetVerb() == "watch" && action.GetResource().Resource != "namespaces" {
				watches++
			}
		}
		return watches >= 2 && len(initialCount) != 0
	}, "both watches started and initial sync complete")
	if got := <-initialCount; got != 2 {
		t.Fatalf("items at first sync = %d, want 2", got)
	}
	setLabel := func(key string) {
		t.Helper()
		updated := ns.DeepCopy()
		updated.Labels = map[string]string{key: ""}
		if _, err := client.CoreV1().Namespaces().Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	setLabel("other")
	waitFor(t, func() bool { return reg.Stats().TotalItems == 0 }, "both objects evicted")
	setLabel("watch")
	waitFor(t, func() bool { return reg.Stats().TotalItems == 2 }, "both watches relisted")
}

func TestNamespaceNameFiltersPreventUnrelatedRelists(t *testing.T) {
	filter := NamespaceFilter{
		IncludeNames:  []string{"team-*", "shared"},
		ExcludeNames:  []string{"team-skip-*"},
		IncludeLabels: []string{"watch"},
	}
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"team-skip-prod", false},
		{"other", false},
		{"team-prod", true},
		{"shared", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := New(Options{Name: "k", NamespaceFilter: filter}, nopLogger())
			sink := &fakeSink{}
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: tc.name}}
			src.onNamespace(sink, ns, false)
			ns.Labels = map[string]string{"watch": ""}
			src.onNamespace(sink, ns, false)
			if got := src.namespaceAllowed(ns.Name); got != tc.want {
				t.Errorf("namespaceAllowed = %t, want %t", got, tc.want)
			}
			for resource, ch := range map[string]chan struct{}{"secrets": src.relistSecrets, "configmaps": src.relistConfigMaps} {
				if got := len(ch) != 0; got != tc.want {
					t.Errorf("%s relist requested = %t, want %t", resource, got, tc.want)
				}
			}
		})
	}
}

func TestNamespaceExcludedDuringParse(t *testing.T) {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team", Labels: map[string]string{"watch": ""}}}
	src := New(Options{Name: "k", NamespaceFilter: NamespaceFilter{IncludeLabels: []string{"watch"}}}, nopLogger())
	sink := &fakeSink{}
	src.onNamespace(sink, ns, false)
	if !src.namespaceAllowed(ns.Name) {
		t.Fatal("expected namespace to be allowed before parsing")
	}
	ref := cert.SourceRef{Kind: cert.KindKubeSecret, Location: "team/bundle", Key: "a.crt", SourceName: "k"}
	bundle := pem.New().Parse(makeCertPEM(t), ref, cert.ParseOptions{})
	src.onNamespace(sink, ns, true)
	src.reconcile(sink, objectID{kind: ref.Kind, location: ref.Location}, []cert.Bundle{bundle})
	if len(sink.upsert) != 0 {
		t.Fatal("published a certificate after namespace eviction")
	}
}

func TestNamespaceDeletion(t *testing.T) {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team", Labels: map[string]string{"watch": ""}}}
	for _, event := range []any{ns, cache.DeletedFinalStateUnknown{Obj: ns}, cache.DeletedFinalStateUnknown{Key: ns.Name}} {
		src := New(Options{Name: "k", NamespaceFilter: NamespaceFilter{IncludeLabels: []string{"watch"}}}, nopLogger())
		sink := &fakeSink{}
		src.onNamespace(sink, ns, false)
		for _, kind := range []string{cert.KindKubeSecret, cert.KindKubeConfigMap} {
			ref := cert.SourceRef{Kind: kind, Location: ns.Name + "/bundle", Key: "a.crt", SourceName: "k"}
			src.reconcile(sink, objectID{kind: kind, location: ref.Location}, []cert.Bundle{{Source: ref}})
		}
		src.onNamespace(sink, cache.DeletedFinalStateUnknown{Key: ns.Name}, false)
		if !src.namespaceAllowed(ns.Name) || len(sink.upsert) != 2 {
			t.Fatal("expected both objects to be tracked until deletion")
		}
		src.onNamespace(sink, event, true)
		src.onNamespace(sink, event, true)
		if src.namespaceAllowed(ns.Name) || len(sink.delete) != 2 {
			t.Errorf("deleting %+v: expected both objects to be evicted, got %v", event, sink.delete)
		}
	}
}
