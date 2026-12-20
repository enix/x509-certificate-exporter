package kubeconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	encpem "encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/source/internal/parsetest"
)

func nopLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type fakeSink struct {
	mu     sync.Mutex
	upsert []cert.Bundle
	delete []cert.SourceRef
}

func (s *fakeSink) Upsert(b cert.Bundle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upsert = append(s.upsert, b)
}
func (s *fakeSink) Delete(r cert.SourceRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delete = append(s.delete, r)
}

func makeCert(t *testing.T, cn string) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	return encpem.EncodeToMemory(&encpem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestParseDuration(t *testing.T) {
	data := base64.StdEncoding.EncodeToString(makeCert(t, "ca"))
	parsetest.Check(t, map[string]uint64{cert.FormatPEM: 1}, func(sink cert.Sink) {
		src := New(Options{Name: "kc"}, nopLogger())
		seen := map[entryID]struct{}{}
		src.emit(entryID{"config", "cluster", "valid"}, data, "", sink, seen)
		src.emit(entryID{"config", "user", "invalid"}, "!", "", sink, seen)
	})
}

func TestHealthTracksScansAndReferences(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	var readyCalls int
	var health []bool
	src := New(Options{
		Name: "kc", Paths: []string{path},
		OnReady:  func(bool) { readyCalls++ },
		OnHealth: func(up bool) { health = append(health, up) },
	}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(t.Context(), sink, true) // Missing kubeconfig.
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
		src.runOnce(t.Context(), sink, false)
	}
	write(path, []byte("clusters: []\n"))
	write(path, []byte("clusters: [\n"))
	write(path, []byte("clusters:\n- name: c\n  cluster:\n    certificate-authority: ca.pem\n"))
	write(filepath.Join(dir, "ca.pem"), []byte("bad certificate"))
	write(filepath.Join(dir, "ca.pem"), makeCert(t, "ca"))
	if readyCalls != 1 || !slices.Equal(health, []bool{false, true, false, false, true, true}) {
		t.Fatalf("ready calls = %d, health = %v", readyCalls, health)
	}
}

func TestKubeconfigEmbeddedData(t *testing.T) {
	dir := t.TempDir()
	caPEM := makeCert(t, "ca")
	clientPEM := makeCert(t, "admin")
	yaml := "apiVersion: v1\nkind: Config\nclusters:\n- name: c1\n  cluster:\n    certificate-authority-data: " +
		base64.StdEncoding.EncodeToString(caPEM) +
		"\nusers:\n- name: u1\n  user:\n    client-certificate-data: " +
		base64.StdEncoding.EncodeToString(clientPEM) + "\n"
	p := filepath.Join(dir, "kc.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	src := New(Options{Name: "kc", Paths: []string{p}}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(context.Background(), sink, true)
	if len(sink.upsert) != 2 {
		t.Fatalf("want 2 upserts, got %d", len(sink.upsert))
	}
	gotKinds := map[string]bool{}
	for _, b := range sink.upsert {
		gotKinds[b.Source.Attributes["embedded_kind"]] = true
	}
	if !gotKinds["cluster"] || !gotKinds["user"] {
		t.Fatalf("missing kinds: %v", gotKinds)
	}
}

func TestKubeconfigFileRef(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, makeCert(t, "ca"), 0o600); err != nil {
		t.Fatal(err)
	}
	yaml := "clusters:\n- name: c1\n  cluster:\n    certificate-authority: " + caPath + "\n"
	p := filepath.Join(dir, "kc.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	src := New(Options{Name: "kc", Paths: []string{p}}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(context.Background(), sink, true)
	if len(sink.upsert) != 1 {
		t.Fatalf("want 1 upsert, got %d", len(sink.upsert))
	}
	if sink.upsert[0].HasFatalError() {
		t.Fatalf("unexpected error: %v", sink.upsert[0].Errors)
	}
}

func TestKubeconfigBadPath(t *testing.T) {
	src := New(Options{Name: "kc", Paths: []string{"/nope.yaml"}}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(context.Background(), sink, true)
	if len(sink.upsert) != 1 {
		t.Fatalf("want 1 upsert, got %d", len(sink.upsert))
	}
	if !sink.upsert[0].HasFatalError() {
		t.Fatal("expected fatal")
	}
}

func TestKubeconfigBadYAML(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x")
	if err := os.WriteFile(p, []byte("not-yaml: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	src := New(Options{Name: "kc", Paths: []string{p}}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(context.Background(), sink, true)
	if !sink.upsert[0].HasFatalError() {
		t.Fail()
	}
	if sink.upsert[0].Errors[0].Reason != cert.ReasonDecodeFailed {
		t.Fail()
	}
}

func TestKubeconfigBadBase64(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x")
	if err := os.WriteFile(p, []byte("clusters:\n- name: c1\n  cluster:\n    certificate-authority-data: \"!!!\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := New(Options{Name: "kc", Paths: []string{p}}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(context.Background(), sink, true)
	if !sink.upsert[0].HasFatalError() {
		t.Fatal("expected error")
	}
}

func TestKubeconfigDeleteOnDisappear(t *testing.T) {
	dir := t.TempDir()
	caPEM := makeCert(t, "ca")
	yaml := "clusters:\n- name: c1\n  cluster:\n    certificate-authority-data: " +
		base64.StdEncoding.EncodeToString(caPEM) + "\n"
	p := filepath.Join(dir, "kc.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	src := New(Options{Name: "kc", Paths: []string{p}}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(context.Background(), sink, true)
	// Now point at a different path so the previous one is "stale".
	src.opts.Paths = []string{filepath.Join(dir, "missing")}
	src.runOnce(context.Background(), sink, false)
	if len(sink.delete) == 0 {
		t.Fatalf("expected at least one delete, got %d", len(sink.delete))
	}
}

func TestEmbeddedCertRotationReplacesUpsert(t *testing.T) {
	// kubelet-rotation pattern: certificate-authority-data is
	// rewritten in place between two runOnce passes. The source must
	// emit a fresh Bundle with the SAME SourceRef (path + embedded
	// kind/key) but the new cert content, and NOT emit a Delete —
	// the Key (kc/c1/certificate-authority-data) is unchanged.
	dir := t.TempDir()
	caV1 := makeCert(t, "ca-v1")
	caV2 := makeCert(t, "ca-v2")
	yamlOf := func(b []byte) []byte {
		return []byte("clusters:\n- name: c1\n  cluster:\n    certificate-authority-data: " +
			base64.StdEncoding.EncodeToString(b) + "\n")
	}
	p := filepath.Join(dir, "kc.yaml")
	if err := os.WriteFile(p, yamlOf(caV1), 0o600); err != nil {
		t.Fatal(err)
	}

	src := New(Options{Name: "kc", Paths: []string{p}}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(context.Background(), sink, true)
	if len(sink.upsert) != 1 {
		t.Fatalf("want 1 initial upsert, got %d", len(sink.upsert))
	}
	if cn := sink.upsert[0].Items[0].Cert.Subject.CommonName; cn != "ca-v1" {
		t.Fatalf("initial CN = %q, want ca-v1", cn)
	}
	firstRef := sink.upsert[0].Source

	// Rotate the embedded CA in place.
	if err := os.WriteFile(p, yamlOf(caV2), 0o600); err != nil {
		t.Fatal(err)
	}
	src.runOnce(context.Background(), sink, false)

	if len(sink.upsert) != 2 {
		t.Fatalf("want 2 upserts after rotation, got %d", len(sink.upsert))
	}
	latest := sink.upsert[1]
	if cn := latest.Items[0].Cert.Subject.CommonName; cn != "ca-v2" {
		t.Fatalf("rotated CN = %q, want ca-v2", cn)
	}
	// Same SourceRef → no Delete should have fired.
	if latest.Source.String() != firstRef.String() {
		t.Fatalf("rotation changed SourceRef: %s → %s", firstRef.String(), latest.Source.String())
	}
	if len(sink.delete) != 0 {
		t.Fatalf("rotation must replace, not delete + re-add (got %d deletes)", len(sink.delete))
	}
}

func TestNameAndFirstSyncSignal(t *testing.T) {
	done := make(chan struct{})
	src := New(Options{Name: "kc", FirstSyncDone: done}, nopLogger())
	if src.Name() != "kc" {
		t.Fail()
	}
	src.runOnce(context.Background(), &fakeSink{}, true)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("FirstSyncDone never closed")
	}
}

func TestDeletePreservesKubeconfigIdentity(t *testing.T) {
	for _, name := range []string{"équipe", "east|west"} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			doc := "clusters:\n- name: " + name + "\n  cluster:\n    certificate-authority-data: " +
				base64.StdEncoding.EncodeToString(makeCert(t, "ca")) + "\n"
			if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			src := New(Options{Name: "kc", Paths: []string{p}}, nopLogger())
			sink := &fakeSink{}
			src.runOnce(t.Context(), sink, true)
			if err := os.WriteFile(p, []byte("clusters: []\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			src.runOnce(t.Context(), sink, false)
			if len(sink.upsert) != 1 || len(sink.delete) != 1 ||
				sink.delete[0].Location != p || sink.delete[0].Key != "cluster/"+name ||
				sink.delete[0].String() != sink.upsert[0].Source.String() {
				t.Fatalf("mismatched removal: upserts=%v deletes=%v", sink.upsert, sink.delete)
			}
		})
	}
}
