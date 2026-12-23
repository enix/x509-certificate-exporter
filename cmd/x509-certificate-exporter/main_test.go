package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alecthomas/kong"
	"k8s.io/apimachinery/pkg/fields"

	"github.com/enix/x509-certificate-exporter/v4/internal/config"
	k8ssource "github.com/enix/x509-certificate-exporter/v4/pkg/source/k8s"
)

func TestNamespaceRequestScope(t *testing.T) {
	for _, name := range []string{"team", "team-*", "tea?", "[t]eam", `t\eam`} {
		ns, filter := namespaceFilterFromConfig(&config.Namespaces{Include: []string{name}})
		if name == "team" {
			if ns != name || !filter.IsZero() {
				t.Fatalf("literal %q: request namespace = %q, filter = %+v", name, ns, filter)
			}
		} else if ns != "" || !slices.Equal(filter.IncludeNames, []string{name}) {
			t.Fatalf("pattern %q: request namespace = %q, filter = %+v", name, ns, filter)
		}
	}
}

func TestSecretTypeSelector(t *testing.T) {
	for _, typ := range []string{"kubernetes.io/tls", `example.com/worker,zone=blue\west`} {
		got := secretTypeSelector([]k8ssource.SecretTypeRule{{Type: typ}, {Type: typ}})
		selector, err := fields.ParseSelector(got)
		if err != nil {
			t.Fatal(err)
		}
		if !selector.Matches(fields.Set{"type": typ}) || selector.Matches(fields.Set{"type": "Opaque"}) {
			t.Fatalf("selector %q does not filter on the exact type %q", got, typ)
		}
	}
	for _, rules := range [][]k8ssource.SecretTypeRule{nil, {{}}, {{Type: "a"}, {}}, {{Type: "a"}, {Type: "b"}}} {
		if got := secretTypeSelector(rules); got != "" {
			t.Errorf("selector = %q, want no filter for %+v", got, rules)
		}
	}
}

func TestWatchArgumentsPreservePaths(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(configPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		long, short, suffix string
	}{
		{"--watch-file", "-f", ""},
		{"--watch-dir", "-d", "/*"},
		{"--watch-kubeconf", "-k", ""},
	} {
		t.Run(tc.long, func(t *testing.T) {
			parse := func(args ...string) (config.Config, error) {
				t.Helper()
				var cli CLI
				parser, err := kong.New(&cli)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := parser.Parse(append([]string{"--config", configPath}, args...)); err != nil {
					t.Fatal(err)
				}
				return loadConfig(cli)
			}
			cfg, err := parse(tc.long+"=/tmp/issuer,1.pem", tc.short, "/tmp/issuer,2.pem")
			if err != nil {
				t.Fatal(err)
			}
			var paths []string
			for _, s := range cfg.Sources {
				paths = append(paths, s.Paths...)
			}
			want := []string{"/tmp/issuer,1.pem" + tc.suffix, "/tmp/issuer,2.pem" + tc.suffix}
			if !slices.Equal(paths, want) {
				t.Fatalf("paths=%q, want %q", paths, want)
			}
			if _, err := parse(tc.long, ""); err == nil || !strings.Contains(err.Error(), tc.long) {
				t.Errorf("want an empty path error naming %s, got %v", tc.long, err)
			}
		})
	}
}

func TestMissingExplicitConfigWithCLIWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	_, err := loadConfig(CLI{Config: path, WatchFiles: []string{"cert.pem"}})
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), path) {
		t.Fatalf("want missing config error identifying %q, got %v", path, err)
	}
}

func TestInvalidConfigWithCLIWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("sorces: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadConfig(CLI{Config: path, WatchFiles: []string{"cert.pem"}})
	if err == nil || !strings.Contains(err.Error(), "sorces") {
		t.Fatalf("CLI watch must preserve configuration errors, got %v", err)
	}
}

func TestSourceNameLabelSelection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kinds []string
		want  bool
	}{
		{"single cluster", []string{config.KindKubernetes}, false},
		{"chart deployment", []string{config.KindKubernetes, config.KindCABundle}, false},
		{"chart daemonset", []string{config.KindFile, config.KindKubeconfig}, false},
		{"two clusters", []string{config.KindKubernetes, config.KindCABundle, config.KindKubernetes}, true},
		{"two file sources", []string{config.KindFile, config.KindFile}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sources []config.Source
			for _, kind := range tc.kinds {
				sources = append(sources, config.Source{Kind: kind})
			}
			if got := hasRepeatedSourceKind(sources); got != tc.want {
				t.Errorf("hasRepeatedSourceKind = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestSourceNameConflictsAfterCLIOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := "sources:\n  - kind: kubeconfig\n    name: cli-files\n    paths: [/config]\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadConfig(CLI{Config: path, WatchFiles: []string{"cert.pem"}})
	if err == nil || !strings.Contains(err.Error(), "cli-files") {
		t.Fatalf("want conflicting YAML and CLI names, got %v", err)
	}
	cfg, err := loadConfig(CLI{Config: path, WatchDirs: []string{"/a/b", "/a-b"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Sources) != 3 || cfg.Sources[0].Name != "cli-files" || cfg.Sources[1].Name == cfg.Sources[2].Name {
		t.Fatalf("expected the YAML source and two distinct directory sources, got %+v", cfg.Sources)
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
