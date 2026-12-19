package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMissingExplicitConfigWithCLIWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	_, err := loadConfig(CLI{Config: path, WatchFiles: []string{"cert.pem"}})
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), path) {
		t.Fatalf("want missing config error identifying %q, got %v", path, err)
	}
}

func TestDiscoveredConfigWithCLIWatch(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	configDir := filepath.Join(dir, "x509-certificate-exporter")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte("server:\n  listen: ':9999'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(CLI{WatchFiles: []string{"cert.pem"}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != ":9999" || len(cfg.Sources) != 1 || cfg.Sources[0].Name != "cli-files" {
		t.Fatalf("listen = %q, sources = %+v", cfg.Server.Listen, cfg.Sources)
	}
}
