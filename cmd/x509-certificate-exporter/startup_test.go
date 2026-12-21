package main

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/enix/x509-certificate-exporter/v4/internal/config"
	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

func TestBuildKubernetesSourceDoesNotContactAPI(t *testing.T) {
	// Source construction runs before the HTTP server and before the
	// next configured source. A stalled probe would block both.
	var requests atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		t.Logf("unexpected request to %s", r.URL.Path)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer api.Close()
	kubeconfig := filepath.Join(t.TempDir(), "config")
	data := "current-context: test\ncontexts: [{name: test, context: {cluster: test}}]\nclusters: [{name: test, cluster: {server: " + api.URL + "}}]\n"
	if err := os.WriteFile(kubeconfig, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	s := config.Source{
		Name: "test", Kind: config.KindKubernetes, Kubeconfig: kubeconfig,
		Secrets: &config.SecretsCfg{Types: []config.SecretTypeCfg{{KeyPatterns: []string{"cert"}}}},
	}
	log := slog.New(slog.DiscardHandler)
	reg := registry.New(registry.Config{}, log)
	if _, err := buildSource(s, config.Default(), nil, reg, log); err != nil {
		t.Fatal(err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("made %d requests during source construction, want none", got)
	}
}
