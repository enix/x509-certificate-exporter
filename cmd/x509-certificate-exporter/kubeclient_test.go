package main

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
