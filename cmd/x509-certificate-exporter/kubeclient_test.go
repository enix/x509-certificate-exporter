package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/rest"

	"github.com/enix/x509-certificate-exporter/v4/internal/config"
	xlog "github.com/enix/x509-certificate-exporter/v4/internal/log"
	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

func TestKubeSourceLogsSourceNameWithoutServerURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kubeconfig")
	const data = `apiVersion: v1
kind: Config
current-context: selected
contexts: [{name: selected, context: {cluster: remote}}]
clusters: [{name: remote, cluster: {server: "https://fixture-user:fixture-password@remote.invalid:6443/fixture-path"}}]
`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []xlog.Format{xlog.FormatText, xlog.FormatJSON} {
		var buf bytes.Buffer
		logger := xlog.New(&buf, slog.LevelDebug, format)
		source := config.Source{Name: "test-source", Kubeconfig: path}
		if _, err := buildKubeSource(source, nil, registry.New(registry.Config{}, logger), logger); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), source.Name) {
			t.Error("missing source name in kubeconfig log")
		}
		for _, field := range []string{"fixture-user", "fixture-password", "fixture-path"} {
			if strings.Contains(buf.String(), field) {
				t.Errorf("server URL field %q appeared in logs", field)
			}
		}
	}
}

func TestKubeClientConfigPrecedence(t *testing.T) {
	write := func(dir, name, data string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	first := write(t.TempDir(), "contexts.yaml", `apiVersion: v1
kind: Config
current-context: selected
contexts:
- name: selected
  context: {cluster: remote}
`)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	dir := filepath.Join(home, ".kube")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A valid home config makes an unintended fallback observable.
	write(dir, "config", `apiVersion: v1
kind: Config
current-context: home
contexts: [{name: home, context: {cluster: home}}]
clusters: [{name: home, cluster: {server: https://home.invalid}}]
`)
	// The first file wins for both current-context and the selected context.
	// The remote cluster and its relative CA path come from the second file.
	ca := write(dir, "ca.pem", "")
	second := write(dir, "clusters.yaml", `apiVersion: v1
kind: Config
current-context: other
contexts:
- name: selected
  context: {cluster: local}
- name: other
  context: {cluster: local}
clusters:
- name: remote
  cluster: {server: https://remote.invalid, certificate-authority: ca.pem}
- name: local
  cluster: {server: https://local.invalid}
`)
	sep := string(os.PathListSeparator)
	missing := filepath.Join(dir, "missing")
	list := strings.Join([]string{first, "", missing, second}, sep)
	broken := write(dir, "broken.yaml", "clusters: [")
	empty := write(dir, "empty.yaml", "")
	for _, tt := range []struct {
		name, explicit, env, host, caFile string
	}{
		{"merge", "", list, "https://remote.invalid", ca},
		{"explicit beats list", second, list, "https://local.invalid", ""},
		{"single file", "", second, "https://local.invalid", ""},
		{"empty variable", "", "", "https://home.invalid", ""},
		{"missing explicit file", missing, list, "", ""},
		{"missing single file", "", missing, "", ""},
		{"only separators", "", sep, "", ""},
		{"all missing", "", missing + sep + missing, "", ""},
		{"empty file", "", empty + sep + missing, "", ""},
		{"missing cluster", "", first + sep + missing, "", ""},
		{"invalid file alongside valid file", "", second + sep + broken, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("KUBECONFIG", tt.env)
			cfg, err := buildKubeClientConfig(tt.explicit, slog.New(slog.DiscardHandler))
			if tt.host == "" {
				if err == nil || cfg != nil {
					t.Fatal("expected an error without falling back to another cluster")
				}
				if (tt.explicit == missing || tt.env == missing) && !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("want missing file error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Host != tt.host || cfg.CAFile != tt.caFile {
				t.Fatalf("host=%q CA=%q, want %q and %q", cfg.Host, cfg.CAFile, tt.host, tt.caFile)
			}
		})
	}
}

func TestLimitRequests(t *testing.T) {
	for name, tc := range map[string]struct {
		limit *config.RateLimit
		qps   float32
		burst int
	}{
		"default":    {qps: 20, burst: 30},
		"configured": {limit: &config.RateLimit{QPS: 2.5, Burst: 7}, qps: 2.5, burst: 7},
	} {
		var cfg rest.Config
		if limitRequests(&cfg, tc.limit); cfg.QPS != tc.qps || cfg.Burst != tc.burst {
			t.Errorf("%s: QPS %v and burst %d, want %v and %d", name, cfg.QPS, cfg.Burst, tc.qps, tc.burst)
		}
	}
}

func TestKubernetesRequests(t *testing.T) {
	for page, limit := range map[string]*config.RateLimit{"10": nil, "50": {QPS: 1000, Burst: 100}} {
		t.Run(page+" per page", func(t *testing.T) {
			lists := 0
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("watch") != "" {
					<-r.Context().Done()
					return
				}
				if got := r.URL.Query().Get("limit"); got != page {
					t.Errorf("limit = %q, want %s", got, page)
				}
				next := "next"
				if lists++; lists == 30 {
					next = ""
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"kind":"SecretList","apiVersion":"v1","metadata":{"resourceVersion":"1","continue":%q},"items":[]}`, next)
			}))
			defer api.Close()
			kubeconfig := filepath.Join(t.TempDir(), "config")
			data := "current-context: test\ncontexts: [{name: test, context: {cluster: test}}]\nclusters: [{name: test, cluster: {server: " + api.URL + "}}]\n"
			if err := os.WriteFile(kubeconfig, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			logger := slog.New(slog.DiscardHandler)
			reg := registry.New(registry.Config{}, logger)
			synced := make(chan bool, 1)
			src, err := buildKubeSource(config.Source{
				Name: "test", Kubeconfig: kubeconfig, RateLimit: limit,
				Secrets: &config.SecretsCfg{Types: []config.SecretTypeCfg{{KeyPatterns: []string{"cert"}}}},
			}, func(ok bool) { synced <- ok }, reg, logger)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			start := time.Now()
			go func() { defer close(done); _ = src.Run(ctx, reg) }()
			if ok := <-synced; !ok {
				t.Error("sync failed")
			}
			// The default limit of the client library needs four seconds.
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("sync took %s", took)
			}
			cancel()
			<-done
		})
	}
}
