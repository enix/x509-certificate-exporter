package config

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadFileStrictYAML(t *testing.T) {
	for _, tc := range []struct {
		name, data, wantErr string
	}{
		{"empty", "", ""},
		{"comment only", "# CLI supplies the sources\n", ""},
		{"single document", "---\nserver: {systemdSocket: true}\n...\n# end\n", ""},
		{"unknown key", "sorces: []", "sorces"},
		{"nested typo", "server: {listne: ':9911'}", "listne"},
		{"removed timing", "log: {timing: false}", "timing"},
		{"removed workers", "sources: [{kind: file, name: host, paths: [cert.pem], workers: 4}]", "workers"},
		{"second document", "{}\n---\nsources: []", "single YAML document"},
		{"empty second document", "{}\n---\n", "single YAML document"},
		{"malformed second document", "{}\n---\nsources: [", "yaml:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFile(path)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error identifying %q and %q, got %v", path, tc.wantErr, err)
				}
				return
			}
			if err != nil || cfg.Server.Listen != DefaultListenAddress {
				t.Fatalf("listen = %q, err = %v", cfg.Server.Listen, err)
			}
		})
	}
}

func TestDefaultsApplied(t *testing.T) {
	c := Default()
	if c.Server.Listen != ":9793" {
		t.Fail()
	}
	if c.Metrics.CollisionDiscriminator != "auto" {
		t.Fail()
	}
}

func TestFilePollIntervalOnlyAppliesToPolledSources(t *testing.T) {
	c := Default()
	c.Cache.FilePoll.Interval = 17 * time.Second
	c.Sources = []Source{
		{Kind: KindFile},
		{Kind: KindKubeconfig},
		{Kind: KindKubernetes},
		{Kind: KindCABundle},
		{Kind: KindCABundle, RefreshInterval: new(time.Hour)},
		{Kind: KindFile, RefreshInterval: new(time.Duration)},
		{Kind: KindKubeconfig, RefreshInterval: new(time.Duration)},
		{Kind: KindCABundle, RefreshInterval: new(time.Duration)},
	}
	mergeDefaults(&c)
	fileInterval := c.Cache.FilePoll.Interval
	for i, want := range []time.Duration{fileInterval, fileInterval, 0, 0, time.Hour, fileInterval, fileInterval, 0} {
		if got := c.Sources[i].Interval(); got != want {
			t.Errorf("%s refresh interval = %v, want %v", c.Sources[i].Kind, got, want)
		}
		if c.Sources[i].DisablePeriodicResync() {
			t.Errorf("%s unexpectedly disabled periodic resync", c.Sources[i].Kind)
		}
	}
}

func TestLoadFileIntervals(t *testing.T) {
	const file = "sources: [{kind: file, name: host, paths: [cert.pem]}]"
	for _, tt := range []struct {
		name, data, wantErr string
	}{
		{"zero cache interval", "cache: {filePoll: {interval: 0s}}\n" + file, ""},
		{"negative cache interval", "cache: {filePoll: {interval: -2m}}\n" + file, "cache.filePoll.interval"},
		{
			"negative file interval",
			"sources: [{kind: file, name: host, paths: [cert.pem], refreshInterval: -1s}]",
			"sources[0].refreshInterval",
		},
		{
			"negative kubeconfig interval",
			"sources: [{kind: kubeconfig, name: cluster, paths: [config], refreshInterval: -1s}]",
			"sources[0].refreshInterval",
		},
		{
			"negative cabundle interval",
			"sources: [{kind: cabundle, name: ca, cabundles: {resources: {mutating: true}}, refreshInterval: -1s}]",
			"sources[0].refreshInterval",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tt.data), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFile(path)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || strings.Contains(err.Error(), "disable periodic re-lists") {
					t.Fatalf("want interval error for %s, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Sources[0].Interval(); got != DefaultFilePollInterval {
				t.Fatalf("file interval = %v, want %v", got, DefaultFilePollInterval)
			}
		})
	}
}

func TestKubernetesRefreshInterval(t *testing.T) {
	const base = `sources:
  - kind: kubernetes
    name: test
    configMaps:
      keyPatterns: ["ca.crt"]
`
	for _, tt := range []struct {
		name, setting string
		want          time.Duration
		disabled      bool
	}{
		{"omitted", "", 0, false},
		{"null", "refreshInterval: null", 0, false},
		{"disabled", "refreshInterval: 0s", 0, true},
		{"custom", "refreshInterval: 1h30m", 90 * time.Minute, false},
		{"negative", "refreshInterval: -1s", -time.Second, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(base+"    "+tt.setting+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFile(path)
			if tt.want < 0 {
				if err == nil || !strings.Contains(err.Error(), "sources[0].refreshInterval") ||
					!strings.Contains(err.Error(), "use 0s to disable periodic re-lists") {
					t.Fatalf("want refreshInterval error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			s := cfg.Sources[0]
			if s.Interval() != tt.want || s.DisablePeriodicResync() != tt.disabled {
				t.Fatalf("interval=%v disabled=%t, want %v and %t", s.Interval(), s.DisablePeriodicResync(), tt.want, tt.disabled)
			}
		})
	}
}

func TestSourceNamesMustBeUnique(t *testing.T) {
	for _, kind := range []string{KindFile, KindKubeconfig} {
		t.Run(kind, func(t *testing.T) {
			cfg := Default()
			cfg.Sources = []Source{
				{Kind: KindFile, Name: "shared", Paths: []string{"/a"}},
				{Kind: kind, Name: "shared", Paths: []string{"/b"}},
			}
			err := Validate(cfg)
			if err == nil || !strings.Contains(err.Error(), "shared") ||
				!strings.Contains(err.Error(), "sources[0].name") || !strings.Contains(err.Error(), "sources[1].name") {
				t.Fatalf("want both source indexes and duplicate name, got %v", err)
			}
			cfg.Sources[1].Name = "other"
			if err := Validate(cfg); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(path, []byte(`
server:
  listen: :8080
log:
  level: debug
sources:
  - kind: file
    name: test
    paths: ["/etc/x.pem"]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Listen != ":8080" {
		t.Errorf("listen override: %q", c.Server.Listen)
	}
	if c.Log.Level != "debug" {
		t.Errorf("log level override: %q", c.Log.Level)
	}
	if len(c.Sources) != 1 || c.Sources[0].Kind != "file" {
		t.Errorf("sources: %+v", c.Sources)
	}
	if c.Sources[0].FollowSymlinks == nil || !*c.Sources[0].FollowSymlinks {
		t.Errorf("default followSymlinks should be true")
	}
}

func TestValidateRejectsBadCollision(t *testing.T) {
	c := Default()
	c.Metrics.CollisionDiscriminator = "yolo"
	if err := Validate(c); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateSourceKind(t *testing.T) {
	c := Default()
	c.Sources = []Source{{Kind: "", Name: "x"}}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "kind") {
		t.Fatalf("got %v", err)
	}
	c.Sources = []Source{{Kind: "weird", Name: "x"}}
	if err := Validate(c); err == nil {
		t.Fatal("expected unknown kind error")
	}
}

func TestValidateFilePathsRequired(t *testing.T) {
	c := Default()
	c.Sources = []Source{{Kind: "file", Name: "x"}}
	if err := Validate(c); err == nil {
		t.Fatal("expected paths error")
	}
}

func TestValidateFileFormatChecked(t *testing.T) {
	c := Default()
	c.Sources = []Source{{Kind: "file", Name: "x", Paths: []string{"/x"}, Formats: []string{"weird"}}}
	if err := Validate(c); err == nil {
		t.Fatal("expected format error")
	}
}

func TestValidateKubeconfigPathsRequired(t *testing.T) {
	c := Default()
	c.Sources = []Source{{Kind: "kubeconfig", Name: "x"}}
	if err := Validate(c); err == nil {
		t.Fatal("expected paths error")
	}
}

func TestValidateKubernetesNeedsResources(t *testing.T) {
	noKeys := SecretTypeCfg{Type: "Opaque"}
	tls := SecretTypeCfg{Type: "kubernetes.io/tls", KeyPatterns: []string{`^tls\.crt$`}}
	cm := &ConfigMapsCfg{KeyPatterns: []string{`^ca\.crt$`}}
	for _, tc := range []struct {
		name       string
		secrets    *SecretsCfg
		configMaps *ConfigMapsCfg
		valid      bool
	}{
		{"missing resources", nil, nil, false},
		{"empty secrets", &SecretsCfg{}, nil, false},
		{"empty configmaps", nil, &ConfigMapsCfg{}, false},
		{"no key patterns", &SecretsCfg{Types: []SecretTypeCfg{noKeys}}, &ConfigMapsCfg{}, false},
		{"secrets only", &SecretsCfg{Types: []SecretTypeCfg{tls}}, nil, true},
		{"later secret rule", &SecretsCfg{Types: []SecretTypeCfg{noKeys, tls}}, &ConfigMapsCfg{}, true},
		{"configmaps only", nil, cm, true},
		{"configmaps with empty secrets", &SecretsCfg{}, cm, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A separate source from the CLI cannot supply rules for this one.
			c := ApplyCLI(Default(), CLIOverrides{WatchKubeSecrets: true})
			c.Sources = append(c.Sources, Source{
				Kind: KindKubernetes, Name: "x", Secrets: tc.secrets, ConfigMaps: tc.configMaps,
			})
			err := Validate(c)
			if tc.valid {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "sources[1]") ||
				!strings.Contains(err.Error(), "secrets.types") || !strings.Contains(err.Error(), "configMaps.keyPatterns") {
				t.Fatalf("want source index and both key pattern locations, got %v", err)
			}
		})
	}
}

func TestKubernetesBlankFilters(t *testing.T) {
	const secrets = "secrets: {types: [{type: Opaque, keyPatterns: ['.*']}]}"
	const cm = "configMaps: {keyPatterns: ['.*']}"
	const kube = "kind: kubernetes, name: test, "
	for _, tc := range []struct{ name, source, field string }{
		{"empty namespace", kube + secrets + ", namespaces: {include: ['']}", "namespaces.include[0]"},
		{"blank exclusion", kube + secrets + ", namespaces: {exclude: [team, ' ']}", "namespaces.exclude[1]"},
		{"empty secret name", kube + "secrets: {include: [''], types: [{keyPatterns: [cert]}]}", "secrets.include[0]"},
		{"empty Secret pattern", kube + "secrets: {types: [{keyPatterns: []}, {keyPatterns: [a, '']}]}", "secrets.types[1].keyPatterns[1]"},
		{"blank ConfigMap key", kube + "configMaps: {keyPatterns: ['\u3000']}", "configMaps.keyPatterns[0]"},
		{"blank ConfigMap name", kube + "configMaps: {keyPatterns: ['.*'], exclude: [' ']}", "configMaps.exclude[0]"},
		{"empty caBundle name", "kind: cabundle, name: ca, cabundles: {resources: {mutating: true}, include: ['']}", "cabundles.include[0]"},
		{"inactive Secrets", kube + cm + ", secrets: {include: [''], types: [{keyPatterns: []}]}", ""},
		{"inactive ConfigMaps", kube + secrets + ", configMaps: {exclude: [''], keyPatterns: []}", ""},
		{"empty lists", kube + secrets + ", namespaces: {include: [], exclude: []}", ""},
		{"all explicitly", kube + cm + ", namespaces: {include: ['*']}", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte("sources: [{"+tc.source+"}]"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadFile(path)
			if tc.field == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "sources[0]."+tc.field+": must not be blank") {
				t.Fatalf("want blank entry at %s, got %v", tc.field, err)
			}
		})
	}
}

func TestValidateKubernetesGlobPatterns(t *testing.T) {
	mkConfig := func(s Source) Config {
		c := Default()
		c.Sources = []Source{s}
		return c
	}
	base := Source{Kind: KindKubernetes, Name: "x", Secrets: &SecretsCfg{
		Include: []string{"*"},
		Types:   []SecretTypeCfg{{Type: "Opaque", KeyPatterns: []string{".*"}}},
	}}

	t.Run("namespace include accepts globs", func(t *testing.T) {
		s := base
		s.Namespaces = &Namespaces{Include: []string{"team-*", "shared", "ns-?"}}
		if err := Validate(mkConfig(s)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("namespace exclude rejects malformed pattern", func(t *testing.T) {
		s := base
		s.Namespaces = &Namespaces{Exclude: []string{"team-[ab"}}
		err := Validate(mkConfig(s))
		if err == nil || !strings.Contains(err.Error(), "namespaces.exclude[0]") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("secrets.include rejects malformed pattern", func(t *testing.T) {
		s := base
		s.Secrets = &SecretsCfg{Include: []string{"good", "bad["}, Types: base.Secrets.Types}
		err := Validate(mkConfig(s))
		if err == nil || !strings.Contains(err.Error(), "secrets.include[1]") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("configMaps.exclude rejects malformed pattern", func(t *testing.T) {
		s := base
		s.ConfigMaps = &ConfigMapsCfg{Exclude: []string{"["}}
		err := Validate(mkConfig(s))
		if err == nil || !strings.Contains(err.Error(), "configMaps.exclude[0]") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestValidateCABundleSource(t *testing.T) {
	mkConfig := func(s Source) Config {
		c := Default()
		c.Sources = []Source{s}
		return c
	}
	t.Run("missing cabundles block", func(t *testing.T) {
		s := Source{Kind: "cabundle", Name: "x"}
		err := Validate(mkConfig(s))
		if err == nil || !strings.Contains(err.Error(), "must configure cabundles") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no resource enabled", func(t *testing.T) {
		s := Source{Kind: "cabundle", Name: "x", CABundles: &CABundlesCfg{}}
		err := Validate(mkConfig(s))
		if err == nil || !strings.Contains(err.Error(), "at least one resource kind must be enabled") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("only mutating is valid", func(t *testing.T) {
		s := Source{Kind: "cabundle", Name: "x", CABundles: &CABundlesCfg{
			Resources: CABundleResources{Mutating: true},
		}}
		if err := Validate(mkConfig(s)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("only apiservice is valid", func(t *testing.T) {
		s := Source{Kind: "cabundle", Name: "x", CABundles: &CABundlesCfg{
			Resources: CABundleResources{APIService: true},
		}}
		if err := Validate(mkConfig(s)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("only crdConversion is valid", func(t *testing.T) {
		s := Source{Kind: "cabundle", Name: "x", CABundles: &CABundlesCfg{
			Resources: CABundleResources{CRDConversion: true},
		}}
		if err := Validate(mkConfig(s)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("invalid include glob rejected", func(t *testing.T) {
		s := Source{Kind: "cabundle", Name: "x", CABundles: &CABundlesCfg{
			Resources: CABundleResources{Mutating: true},
			Include:   []string{"bad["},
		}}
		err := Validate(mkConfig(s))
		if err == nil || !strings.Contains(err.Error(), "cabundles.include[0]") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("invalid exclude glob rejected", func(t *testing.T) {
		s := Source{Kind: "cabundle", Name: "x", CABundles: &CABundlesCfg{
			Resources: CABundleResources{Validating: true},
			Exclude:   []string{"good", "["},
		}}
		err := Validate(mkConfig(s))
		if err == nil || !strings.Contains(err.Error(), "cabundles.exclude[1]") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("globs accepted on include/exclude", func(t *testing.T) {
		s := Source{Kind: "cabundle", Name: "x", CABundles: &CABundlesCfg{
			Resources: CABundleResources{Mutating: true},
			Include:   []string{"cert-manager-*", "linkerd-?"},
			Exclude:   []string{"test-*"},
		}}
		if err := Validate(mkConfig(s)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestApplyCLI(t *testing.T) {
	c := ApplyCLI(Default(), CLIOverrides{
		WatchFiles:       []string{"/etc/x.pem"},
		WatchDirs:        []string{"/etc/ssl/certs/"},
		WatchKubeconf:    []string{"/etc/kubernetes/admin.conf"},
		WatchKubeSecrets: true,
		Listen:           ":1234",
		Debug:            true,
		Profile:          true,
	})
	if c.Server.Listen != ":1234" {
		t.Fail()
	}
	if c.Log.Level != "debug" {
		t.Fail()
	}
	if !c.Diagnostics.Pprof.Enabled {
		t.Fail()
	}
	kinds := map[string]int{}
	for _, s := range c.Sources {
		kinds[s.Kind]++
	}
	if kinds["file"] != 2 || kinds["kubeconfig"] != 1 || kinds["kubernetes"] != 1 {
		t.Fatalf("sources: %+v", kinds)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("synthesized config invalid: %v", err)
	}
}

func TestWatchDirSourceNames(t *testing.T) {
	const (
		dash  = "cli-dir-opt-ca-trust_h216b2240"
		dot   = "cli-dir-opt-ca-trust_hce196644"
		slash = "cli-dir-opt-ca-trust_hf042e65d"
	)
	for _, tc := range []struct {
		dirs, paths, names []string
	}{
		{
			[]string{"/opt/ca-trust", "/opt/ca.trust"},
			[]string{"/opt/ca-trust/*", "/opt/ca.trust/*"},
			[]string{dash, dot},
		},
		{
			[]string{"/opt/ca.trust/", "/opt/ca/trust", "/other", "/opt/ca-trust", "/opt/ca.trust"},
			[]string{"/opt/ca.trust/*", "/opt/ca/trust/*", "/other/*", "/opt/ca-trust/*"},
			[]string{dot, slash, "cli-dir-other", dash},
		},
		{
			[]string{"/opt/ca-trust", "/opt/ca-trust/", "/opt/ca-trust"},
			[]string{"/opt/ca-trust/*"},
			[]string{"cli-dir-opt-ca-trust"},
		},
	} {
		cfg := ApplyCLI(Default(), CLIOverrides{WatchDirs: tc.dirs})
		if err := Validate(cfg); err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, source := range cfg.Sources {
			names = append(names, source.Name)
		}
		if !slices.Equal(names, tc.names) || !slices.Equal(SourcePaths(cfg), tc.paths) {
			t.Errorf("dirs %q yielded names %q and paths %q, want %q and %q", tc.dirs, names, SourcePaths(cfg), tc.names, tc.paths)
		}
	}
}

func TestFindAndLoadExplicit(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte("server:\n  listen: \":99\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, gotPath, err := FindAndLoad(p)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != p {
		t.Errorf("path %q want %q", gotPath, p)
	}
	if c.Server.Listen != ":99" {
		t.Errorf("listen %q", c.Server.Listen)
	}
}

func TestFindAndLoadMissing(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	if _, path, err := FindAndLoad(""); path != "" || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("want no candidate and os.ErrNotExist, got %q and %v", path, err)
	}
}

func TestFindAndLoadInvalidConfigDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	// A regular file in place of the directory makes Stat fail even as root.
	dir := filepath.Join(home, "x509-certificate-exporter")
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "config.yaml")
	if _, err := os.Stat(want); errors.Is(err, os.ErrNotExist) {
		t.Skip("platform reports a missing file for a non-directory path component")
	}
	_, path, err := FindAndLoad("")
	var pathErr *os.PathError
	if path != want || !errors.As(err, &pathErr) || pathErr.Path != want || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("want discovery error at %q, got %q and %v", want, path, err)
	}
}

func TestSanitize(t *testing.T) {
	if got := sanitize("/etc/ssl/certs"); got != "etc-ssl-certs" {
		t.Errorf("got %q", got)
	}
	if got := sanitize("///"); got != "anon" {
		t.Errorf("got %q", got)
	}
}

func TestHasSourcesAndPaths(t *testing.T) {
	c := Default()
	if HasSources(c) {
		t.Fail()
	}
	c.Sources = []Source{{Kind: "file", Paths: []string{"/x", "/y"}}}
	if !HasSources(c) {
		t.Fail()
	}
	if got := SourcePaths(c); len(got) != 2 {
		t.Fail()
	}
}
