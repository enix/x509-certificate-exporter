package k8s

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"regexp"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	kt "k8s.io/client-go/testing"
	pk "software.sslmate.com/src/go-pkcs12"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/pkcs12"
	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

func TestPassphraseGETRecovery(t *testing.T) {
	block, _ := pem.Decode(makeCertPEM(t))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	data, err := pk.Modern.EncodeTrustStore([]*x509.Certificate{leaf}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{
		"initial LIST", "scheduled LIST", "owner WATCH", "reference WATCH", "changed key",
		"deleted owner", "persistent failure", "access revoked", "removed sibling",
	} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testPassphraseGETRecovery(t, event, data)
			})
		})
	}
}

func testPassphraseGETRecovery(t *testing.T, event string, data []byte) {
	store := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "store"},
		Data:       map[string][]byte{"keystore.p12": data},
	}
	if event == "removed sibling" {
		store.Data["sibling.p12"] = data
	}
	vault := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "vault", ResourceVersion: "1"},
		Data:       map[string][]byte{"value": []byte("fixture")},
	}
	store.Labels = map[string]string{"team": "original"}
	client := fake.NewSimpleClientset(store, vault)
	labels := []string{"team"}
	reg := registry.New(registry.Config{EnableStats: true, Pkcs12InUse: true, ExposedSecretLabels: labels}, nopLogger())
	src := New(Options{
		Name: "test", Client: client, Recorder: reg,
		ExposedSecretLabels:   labels,
		DisablePeriodicResync: event != "scheduled LIST",
		SecretRules: []SecretTypeRule{{
			KeyRe: regexp.MustCompile(`\.p12$`), Parser: pkcs12.New(),
			ParseOpts:           cert.ParseOptions{Pkcs12TryEmpty: true},
			PassphraseSecretRef: &PassphraseSecretRef{Name: vault.Name, Key: "value"},
		}},
	}, nopLogger())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var fail atomic.Bool
	fail.Store(event == "initial LIST")
	client.PrependReactor("get", "secrets", func(kt.Action) (bool, kruntimeObj, error) {
		if fail.Swap(false) {
			if event == "access revoked" {
				return true, nil, apierrors.NewForbidden(corev1.Resource("secrets"), vault.Name, nil)
			}
			fail.Store(event == "persistent failure")
			return true, nil, apierrors.NewServiceUnavailable("temporary outage")
		}
		return false, nil, nil
	})
	check := func(items int, failures int64) {
		t.Helper()
		synctest.Wait()
		stats := reg.Stats()
		if stats.TotalItems != items || stats.TransportErrors["test:secrets:get_failed"] != failures ||
			stats.Errors["test:bad_passphrase"] != 0 {
			t.Fatalf("got %d certificates, errors %v, transport errors %v, want %d certificates and %d failed GETs",
				stats.TotalItems, stats.Errors, stats.TransportErrors, items, failures)
		}
	}
	go func() { _ = src.Run(ctx, reg) }()
	secrets := client.CoreV1().Secrets("ns")
	if event != "initial LIST" {
		check(len(store.Data), 0)
		fail.Store(true)
		switch event {
		case "scheduled LIST":
			time.Sleep(DefaultResyncEvery)
		case "reference WATCH", "access revoked":
			vault.ResourceVersion = "2"
			if _, err := secrets.Update(ctx, vault, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		default:
			store.Annotations = map[string]string{"version": "2"}
			store.Labels["team"] = "updated"
			if event == "persistent failure" {
				delete(store.Labels, "team")
			}
			delete(store.Data, "sibling.p12")
			if event == "changed key" {
				store.Data["keystore.p12"] = []byte("replacement")
			}
			if _, err := secrets.Update(ctx, store, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if event == "initial LIST" || event == "changed key" || event == "access revoked" {
		check(0, 1)
		if reg.Stats().Errors["test:read_failed"] != 1 {
			t.Fatal("expected a read error for a keystore without a matching previous result")
		}
	} else {
		check(1, 1)
		checkRetainedLabel(t, reg, store.Labels["team"])
	}
	if event == "deleted owner" || event == "changed key" {
		if err := secrets.Delete(ctx, store.Name, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		check(0, 1)
	}
	client.ClearActions()
	time.Sleep(10 * time.Minute)
	synctest.Wait()
	gets, lists := 0, 0
	for _, action := range client.Actions() {
		switch action.GetVerb() {
		case "get":
			gets++
		case "list":
			lists++
			if name, ok := action.(kt.ListAction).GetListRestrictions().Fields.RequiresExactMatch("metadata.name"); !ok || name != store.Name {
				t.Fatalf("expected a targeted LIST, got %v", action)
			}
		}
	}
	switch event {
	case "deleted owner", "changed key", "access revoked":
		check(0, 1)
		if gets != 0 || lists != 0 {
			t.Fatal("unexpected retry after deletion or access revocation")
		}
	case "persistent failure":
		check(1, 2)
		checkRetainedLabel(t, reg, "")
		if gets != 1 || lists != 0 {
			t.Fatal("expected only one additional GET during a sustained outage")
		}
	default:
		check(1, 1)
		if gets != 1 || lists != 1 {
			t.Fatalf("got %d GETs, %d LISTs, want a single targeted retry", gets, lists)
		}
	}
}

func checkRetainedLabel(t *testing.T, reg *registry.Registry, want string) {
	t.Helper()
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(reg)
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "x509_cert_not_after" {
			continue
		}
		for _, label := range family.Metric[0].Label {
			if label.GetName() == "secret_label_team" {
				if got := label.GetValue(); got != want {
					t.Errorf("retained certificate has team %q, want %q", got, want)
				}
				return
			}
		}
	}
	t.Fatal("missing certificate or exposed team label")
}

// A shared GET should retry only the owner that missed this version.
func TestSharedPassphraseGETRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "first"},
			Data:       map[string][]byte{"store.jks": {}},
		}
		second := first.DeepCopy()
		second.Name = "second"
		vault := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "vault", ResourceVersion: "1"},
			Data:       map[string][]byte{"pass": []byte("fixture")},
		}
		client := fake.NewSimpleClientset(first, second, vault)
		gets := 0
		client.PrependReactor("get", "secrets", func(kt.Action) (bool, kruntimeObj, error) {
			gets++
			if gets == 1 {
				return true, nil, apierrors.NewServiceUnavailable("temporary outage")
			}
			return false, nil, nil
		})
		src := New(Options{
			Name: "shared", Client: client, DisablePeriodicResync: true,
			SecretRules: []SecretTypeRule{{
				KeyRe:                  regexp.MustCompile(`\.jks$`),
				Parser:                 &successfulStoreParser{recordingParser{format: cert.FormatJKS}},
				JksPassphraseSecretRef: &PassphraseSecretRef{Name: vault.Name, Key: "pass"},
			}},
		}, nopLogger())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sink := &fakeSink{}
		go func() { _ = src.Run(ctx, sink) }()
		synctest.Wait()
		time.Sleep(time.Minute)
		synctest.Wait()
		if gets != 3 || len(sink.upsert) != 3 || len(sink.upsert[0].Errors) != 1 ||
			len(sink.upsert[1].Items) != 1 || len(sink.upsert[2].Items) != 1 ||
			sink.upsert[0].Source.Location != sink.upsert[2].Source.Location {
			t.Fatal("expected precisely the failed owner to be refreshed")
		}
		vault.ResourceVersion = "2"
		if _, err := client.CoreV1().Secrets("ns").Update(ctx, vault, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if gets != 4 || len(sink.upsert) != 5 || sink.upsert[3].Source.Location == sink.upsert[4].Source.Location {
			t.Fatal("expected the next rotation to refresh both owners with one GET")
		}
	})
}
