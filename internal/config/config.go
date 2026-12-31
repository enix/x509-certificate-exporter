// Package config defines the YAML configuration schema, its validation,
// and the legacy-CLI-flag bridge.
//
// The YAML file is the source of truth. CLI flags exist only as ergonomic
// shortcuts for the most common cases (a few -f, -d paths, an override of
// the listen address, --debug, etc.) and are mapped onto the YAML schema
// at parse time. Anything more complex must live in the YAML file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/enix/x509-certificate-exporter/v4/internal/uniquename"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/fileglob"
)

// Canonical values for Source.Kind in the YAML config. These strings are
// part of the user-facing schema (users write `kind: kubernetes` in their
// YAML) — do not change the literal values without a migration story.
//
// Note: these are NOT the same as the cert.Kind* constants used by the
// registry. A single config Source of kind "kubernetes" produces refs of
// either cert.KindKubeSecret or cert.KindKubeConfigMap depending on the
// resource it observes.
const (
	KindFile       = "file"
	KindKubeconfig = "kubeconfig"
	KindKubernetes = "kubernetes"
	KindCABundle   = "cabundle"
)

// Built-in defaults applied by Default() and re-applied by mergeDefaults()
// when a partial YAML omits a field. Centralised so the two functions
// can never disagree and so other packages (e.g. main.go's pprof
// fallback) reference the same values.
const (
	DefaultListenAddress    = ":9793"
	DefaultPprofAddress     = ":6060"
	DefaultLogLevel         = "info"
	DefaultLogFormat        = "text"
	DefaultReadTimeout      = 10 * time.Second
	DefaultWriteTimeout     = 30 * time.Second
	DefaultFilePollInterval = 30 * time.Second
	DefaultCollisionMode    = "auto" // auto|always|never; see registry.CollisionPolicy
	DefaultCollisionLength  = 8
)

// Top-level configuration.
type Web struct {
	EnableStats bool `yaml:"enableStats"`
}

type Config struct {
	Web         Web         `yaml:"web"`
	Server      Server      `yaml:"server"`
	Log         Log         `yaml:"log"`
	Diagnostics Diagnostics `yaml:"diagnostics"`
	Sources     []Source    `yaml:"sources"`
	Metrics     Metrics     `yaml:"metrics"`
	Cache       Cache       `yaml:"cache"`
}

type Server struct {
	Listen        string `yaml:"listen"`
	WebConfigFile string `yaml:"webConfigFile"`
	// ProbeListen, when non-empty, runs a second http.Server on this
	// address serving only /healthz and /readyz over plain HTTP. Lets
	// kubelet probes succeed when the main /metrics port is gated by
	// TLS / mTLS / basic_auth (webConfiguration) or fronted by a
	// kube-rbac-proxy sidecar. Empty disables — probes use the main
	// port.
	ProbeListen   string        `yaml:"probeListen"`
	SystemdSocket bool          `yaml:"systemdSocket"`
	ReadTimeout   time.Duration `yaml:"readTimeout"`
	WriteTimeout  time.Duration `yaml:"writeTimeout"`
}

type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

type Diagnostics struct {
	Pprof Pprof `yaml:"pprof"`
}

type Pprof struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
}

// Source is a tagged union by Kind.
type Source struct {
	Kind              string         `yaml:"kind"`
	Name              string         `yaml:"name"`
	Paths             []string       `yaml:"paths,omitempty"`
	ExcludePaths      []string       `yaml:"excludePaths,omitempty"`
	FollowSymlinks    *bool          `yaml:"followSymlinks,omitempty"`
	FollowSymlinkDirs bool           `yaml:"followSymlinkDirs,omitempty"`
	RefreshInterval   *time.Duration `yaml:"refreshInterval,omitempty"`
	Formats           []string       `yaml:"formats,omitempty"`
	Pkcs12            *Pkcs12        `yaml:"pkcs12,omitempty"`
	Jks               *Jks           `yaml:"jks,omitempty"`

	// PathMappings translates host paths to local mounts. File sources
	// use it to identify overlapping paths and to scope symlink targets.
	// Kubeconfig sources use it to resolve certificate file references.
	PathMappings []fileglob.PathMapping `yaml:"pathMappings,omitempty"`

	// kubernetes-only
	Kubeconfig string         `yaml:"kubeconfig,omitempty"`
	RateLimit  *RateLimit     `yaml:"rateLimit,omitempty"` // 20 qps with a burst of 30 if unset
	Namespaces *Namespaces    `yaml:"namespaces,omitempty"`
	Secrets    *SecretsCfg    `yaml:"secrets,omitempty"`
	ConfigMaps *ConfigMapsCfg `yaml:"configMaps,omitempty"`

	// cabundle-only
	CABundles *CABundlesCfg `yaml:"cabundles,omitempty"`

	// ListPageSize caps the number of objects returned per LIST API call
	// during the initial sync and on resync. The exporter pages through
	// the API and processes each page inline before fetching the next,
	// so peak memory during sync is roughly proportional to this value
	// times the average object size. With zero, a LIST starts with pages
	// of 10 and reaches 50 after 5,000 objects, or uses pages of 50 from
	// the start if RateLimit is set. Larger pages need fewer round-trips
	// at the cost of higher memory peaks.
	ListPageSize int64 `yaml:"listPageSize,omitempty"`
}

// Interval returns the configured duration or zero for the source's
// own default. Only Kubernetes watches distinguish an explicit zero.
func (s Source) Interval() time.Duration {
	if s.RefreshInterval == nil {
		return 0
	}
	return *s.RefreshInterval
}

func (s Source) DisablePeriodicResync() bool {
	return s.Kind == KindKubernetes && s.RefreshInterval != nil && *s.RefreshInterval == 0
}

// WatchesSecrets reports whether this source has any Secret keys to watch.
// Helm can render an empty secrets block for a ConfigMap-only source.
func (s Source) WatchesSecrets() bool {
	if s.Secrets != nil {
		for _, t := range s.Secrets.Types {
			if len(t.KeyPatterns) > 0 {
				return true
			}
		}
	}
	return false
}

// WatchesConfigMaps reports whether this source has any ConfigMap keys to watch.
func (s Source) WatchesConfigMaps() bool {
	return s.ConfigMaps != nil && len(s.ConfigMaps.KeyPatterns) > 0
}

type Pkcs12 struct {
	Passphrase          string     `yaml:"passphrase,omitempty"`
	PassphraseFile      string     `yaml:"passphraseFile,omitempty"`
	PassphraseSecretRef *SecretRef `yaml:"passphraseSecretRef,omitempty"`
	PassphraseKey       string     `yaml:"passphraseKey,omitempty"`
	TryEmptyPassphrase  *bool      `yaml:"tryEmptyPassphrase,omitempty"`
}

type Jks struct {
	Passphrase          string     `yaml:"passphrase,omitempty"`
	PassphraseFile      string     `yaml:"passphraseFile,omitempty"`
	PassphraseSecretRef *SecretRef `yaml:"passphraseSecretRef,omitempty"`
	PassphraseKey       string     `yaml:"passphraseKey,omitempty"`
	TryEmptyPassphrase  *bool      `yaml:"tryEmptyPassphrase,omitempty"`
}

type SecretRef struct {
	Namespace string `yaml:"namespace"`
	Name      string `yaml:"name"`
	Key       string `yaml:"key"`
}

type RateLimit struct {
	QPS   float64 `yaml:"qps"`
	Burst int     `yaml:"burst"`
}

type Namespaces struct {
	Include       []string `yaml:"include,omitempty"`
	Exclude       []string `yaml:"exclude,omitempty"`
	IncludeLabels []string `yaml:"includeLabels,omitempty"`
	ExcludeLabels []string `yaml:"excludeLabels,omitempty"`
}

type SecretsCfg struct {
	Include       []string        `yaml:"include,omitempty"`
	Exclude       []string        `yaml:"exclude,omitempty"`
	IncludeLabels []string        `yaml:"includeLabels,omitempty"`
	ExcludeLabels []string        `yaml:"excludeLabels,omitempty"`
	Types         []SecretTypeCfg `yaml:"types"`
	ExposeLabels  []string        `yaml:"exposeLabels,omitempty"`
}

type SecretTypeCfg struct {
	Type        string   `yaml:"type"`
	KeyPatterns []string `yaml:"keyPatterns"`
	Format      string   `yaml:"format"`
	Pkcs12      *Pkcs12  `yaml:"pkcs12,omitempty"`
	Jks         *Jks     `yaml:"jks,omitempty"`
}

type ConfigMapsCfg struct {
	Include      []string `yaml:"include,omitempty"`
	Exclude      []string `yaml:"exclude,omitempty"`
	KeyPatterns  []string `yaml:"keyPatterns"`
	Format       string   `yaml:"format"`
	ExposeLabels []string `yaml:"exposeLabels,omitempty"`
}

// CABundlesCfg drives the `cabundle` source: it watches cluster-scoped
// admission and API-aggregation resources and extracts inline PEM
// `caBundle` fields. Each Resources flag is an opt-in so the chart can
// scope its ClusterRole to the kinds the user enables.
type CABundlesCfg struct {
	// Resources toggles which K8s resource kinds to watch.
	Resources CABundleResources `yaml:"resources"`
	// Include / Exclude are shell-glob patterns on metadata.name.
	Include []string `yaml:"include,omitempty"`
	Exclude []string `yaml:"exclude,omitempty"`
	// IncludeLabels is forwarded as a server-side LabelSelector. Same
	// shape as SecretsCfg.IncludeLabels: "key" or "key=value".
	IncludeLabels []string `yaml:"includeLabels,omitempty"`
	ExcludeLabels []string `yaml:"excludeLabels,omitempty"`
	// ExposeLabels surfaces K8s labels of matched resources as
	// Prometheus labels (prefix `cabundle_label_`).
	ExposeLabels []string `yaml:"exposeLabels,omitempty"`
}

// CABundleResources is the per-kind opt-in.
type CABundleResources struct {
	Mutating      bool `yaml:"mutating"`
	Validating    bool `yaml:"validating"`
	APIService    bool `yaml:"apiservice"`
	CRDConversion bool `yaml:"crdConversion"`
}

type Metrics struct {
	ExposeRelative     bool `yaml:"exposeRelative"`
	ExposePerCertError bool `yaml:"exposePerCertError"`
	ExposeNotBefore    bool `yaml:"exposeNotBefore"`
	// ExposeExpired controls the per-cert `x509_cert_expired` gauge. It
	// defaults to `true` (the metric is essential for the canonical
	// "is this cert expired" alert); setting it false halves the
	// per-cert series count for users who alert exclusively on
	// `not_after - time()`.
	ExposeExpired bool `yaml:"exposeExpired"`
	// ExposeDiagnostics gates a group of self-introspection metrics
	// (parse latency, kube API latency, source scope, namespace
	// informer queue depth) that help debugging the exporter itself
	// but provide no certificate-side signal. Off by default to keep
	// `/metrics` lean.
	ExposeDiagnostics            bool     `yaml:"exposeDiagnostics"`
	ExposeSubjectFields          []string `yaml:"exposeSubjectFields,omitempty"`
	ExposeIssuerFields           []string `yaml:"exposeIssuerFields,omitempty"`
	TrimPathComponents           int      `yaml:"trimPathComponents,omitempty"`
	CollisionDiscriminator       string   `yaml:"collisionDiscriminator,omitempty"` // auto|always|never
	CollisionDiscriminatorLength int      `yaml:"collisionDiscriminatorLength,omitempty"`
}

type Cache struct {
	FilePoll FilePoll `yaml:"filePoll"`
}

type FilePoll struct {
	Interval      time.Duration `yaml:"interval"`
	SkipUnchanged bool          `yaml:"skipUnchanged"`
}

// Default returns a Config with sensible defaults applied.
func Default() Config {
	return Config{
		Web: Web{
			EnableStats: true,
		},
		Server: Server{
			Listen:       DefaultListenAddress,
			ReadTimeout:  DefaultReadTimeout,
			WriteTimeout: DefaultWriteTimeout,
		},
		Log:         Log{Level: DefaultLogLevel, Format: DefaultLogFormat},
		Diagnostics: Diagnostics{Pprof: Pprof{Listen: DefaultPprofAddress}},
		Metrics: Metrics{
			ExposeExpired:                true,
			CollisionDiscriminator:       DefaultCollisionMode,
			CollisionDiscriminatorLength: DefaultCollisionLength,
		},
		Cache: Cache{FilePoll: FilePoll{Interval: DefaultFilePollInterval, SkipUnchanged: true}},
	}
}

// LoadFile reads at most one YAML document. An empty file keeps the
// defaults so that CLI flags can still supply the sources.
func LoadFile(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	cfg := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return Config{}, fmt.Errorf("parse config %s: %w", path, err)
		}
		return Config{}, fmt.Errorf("parse config %s: expected a single YAML document", path)
	}
	mergeDefaults(&cfg)
	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// FindAndLoad locates the config file using the documented search order.
// Returns (cfg, path, error). If path is set on input, only that path is
// considered. If empty, try default locations, skipping only missing files.
func FindAndLoad(path string) (Config, string, error) {
	if path != "" {
		c, err := LoadFile(path)
		return c, path, err
	}
	candidates := []string{}
	if home, ok := os.LookupEnv("XDG_CONFIG_HOME"); ok && home != "" {
		candidates = append(candidates, filepath.Join(home, "x509-certificate-exporter", "config.yaml"))
	} else if home, ok := os.LookupEnv("HOME"); ok && home != "" {
		candidates = append(candidates, filepath.Join(home, ".config", "x509-certificate-exporter", "config.yaml"))
	}
	candidates = append(candidates, "/etc/x509-certificate-exporter/config.yaml")
	for _, p := range candidates {
		if _, err := os.Stat(p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return Config{}, p, err
		}
		c, err := LoadFile(p)
		return c, p, err
	}
	return Config{}, "", os.ErrNotExist
}

func mergeDefaults(c *Config) {
	if c.Metrics.CollisionDiscriminator == "" {
		c.Metrics.CollisionDiscriminator = DefaultCollisionMode
	}
	if c.Metrics.CollisionDiscriminatorLength == 0 {
		c.Metrics.CollisionDiscriminatorLength = DefaultCollisionLength
	}
	if c.Server.Listen == "" {
		c.Server.Listen = DefaultListenAddress
	}
	if c.Cache.FilePoll.Interval == 0 {
		c.Cache.FilePoll.Interval = DefaultFilePollInterval
	}
	if c.Log.Level == "" {
		c.Log.Level = DefaultLogLevel
	}
	if c.Log.Format == "" {
		c.Log.Format = DefaultLogFormat
	}
	for i := range c.Sources {
		s := &c.Sources[i]
		if s.FollowSymlinks == nil && s.Kind != KindKubernetes {
			tr := true
			s.FollowSymlinks = &tr
		}
		// Kubernetes watches and CA bundle informers have their own resync
		// defaults. Only local pollers inherit cache.filePoll.interval.
		if s.Interval() == 0 && (s.Kind == KindFile || s.Kind == KindKubeconfig) {
			s.RefreshInterval = new(c.Cache.FilePoll.Interval)
		}
		if len(s.Formats) == 0 && s.Kind == KindFile {
			s.Formats = []string{cert.FormatPEM}
		}
	}
}

// Validate runs structural checks and returns the first error. Field paths
// are reported with json-pointer-like locations.
func Validate(c Config) error {
	if c.Cache.FilePoll.Interval < 0 {
		return errors.New("cache.filePoll.interval: must be non-negative")
	}
	switch c.Metrics.CollisionDiscriminator {
	case "auto", "always", "never":
	default:
		return fmt.Errorf("metrics.collisionDiscriminator: must be one of auto|always|never (got %q)", c.Metrics.CollisionDiscriminator)
	}
	names := make(map[string]int, len(c.Sources))
	for i, s := range c.Sources {
		if err := validateSource(i, s); err != nil {
			return err
		}
		if first, found := names[s.Name]; found {
			return fmt.Errorf("sources[%d].name: %q duplicates sources[%d].name (source names must be unique across all kinds)", i, s.Name, first)
		}
		names[s.Name] = i
	}
	return nil
}

func validateSource(i int, s Source) error {
	prefix := fmt.Sprintf("sources[%d]", i)
	if s.Name == "" {
		return fmt.Errorf("%s.name: required", prefix)
	}
	if s.Interval() < 0 {
		if s.Kind == KindKubernetes {
			return fmt.Errorf("%s.refreshInterval: must be non-negative (use 0s to disable periodic re-lists)", prefix)
		}
		return fmt.Errorf("%s.refreshInterval: must be non-negative", prefix)
	}
	switch s.Kind {
	case KindFile:
		if len(s.Paths) == 0 {
			return fmt.Errorf("%s.paths: required for file sources", prefix)
		}
		for _, f := range s.Formats {
			switch f {
			case cert.FormatPEM, cert.FormatPKCS12, cert.FormatDER, cert.FormatJKS:
			default:
				return fmt.Errorf("%s.formats: unsupported format %q (must be pem|pkcs12|der|jks)", prefix, f)
			}
		}
	case KindKubeconfig:
		if len(s.Paths) == 0 {
			return fmt.Errorf("%s.paths: required for kubeconfig sources", prefix)
		}
	case KindKubernetes:
		if s.Namespaces != nil {
			if err := validateNameFilters(prefix+".namespaces", s.Namespaces.Include, s.Namespaces.Exclude, true); err != nil {
				return err
			}
			if err := validateNamespaceLabels(prefix+".namespaces.includeLabels", s.Namespaces.IncludeLabels); err != nil {
				return err
			}
			if err := validateNamespaceLabels(prefix+".namespaces.excludeLabels", s.Namespaces.ExcludeLabels); err != nil {
				return err
			}
		}
		if s.Secrets != nil {
			if err := validateNameFilters(prefix+".secrets", s.Secrets.Include, s.Secrets.Exclude, s.WatchesSecrets()); err != nil {
				return err
			}
			if s.WatchesSecrets() {
				if err := validateLabelSelector(prefix+".secrets", s.Secrets.IncludeLabels, s.Secrets.ExcludeLabels); err != nil {
					return err
				}
			}
			for j, rule := range s.Secrets.Types {
				field := fmt.Sprintf("%s.secrets.types[%d].keyPatterns", prefix, j)
				if err := validateNonBlank(field, rule.KeyPatterns); err != nil {
					return err
				}
			}
		}
		if s.ConfigMaps != nil {
			if err := validateNameFilters(prefix+".configMaps", s.ConfigMaps.Include, s.ConfigMaps.Exclude, s.WatchesConfigMaps()); err != nil {
				return err
			}
			if err := validateNonBlank(prefix+".configMaps.keyPatterns", s.ConfigMaps.KeyPatterns); err != nil {
				return err
			}
		}
		if !s.WatchesSecrets() && !s.WatchesConfigMaps() {
			return fmt.Errorf("%s: kubernetes source requires at least one key pattern in secrets.types[].keyPatterns or configMaps.keyPatterns", prefix)
		}
	case KindCABundle:
		if s.CABundles == nil {
			return fmt.Errorf("%s: cabundle source must configure cabundles", prefix)
		}
		r := s.CABundles.Resources
		if !r.Mutating && !r.Validating && !r.APIService && !r.CRDConversion {
			return fmt.Errorf("%s.cabundles.resources: at least one resource kind must be enabled", prefix)
		}
		if err := validateNameFilters(prefix+".cabundles", s.CABundles.Include, s.CABundles.Exclude, true); err != nil {
			return err
		}
		return validateLabelSelector(prefix+".cabundles", s.CABundles.IncludeLabels, s.CABundles.ExcludeLabels)
	case "":
		return fmt.Errorf("%s.kind: required", prefix)
	default:
		return fmt.Errorf("%s.kind: unknown kind %q", prefix, s.Kind)
	}
	return nil
}

// An empty namespace can select the entire cluster and an empty regexp
// matches every data key. Empty lists still have their original defaults.
func validateNonBlank(field string, entries []string) error {
	for i, entry := range entries {
		if strings.TrimSpace(entry) == "" {
			return fmt.Errorf("%s[%d]: must not be blank", field, i)
		}
	}
	return nil
}

// Keep checking glob syntax even for configured filters with no keys to
// watch. Only active filters require non-blank entries.
func validateNameFilters(field string, include, exclude []string, active bool) error {
	check := func(name string, patterns []string) error {
		if active {
			if err := validateNonBlank(name, patterns); err != nil {
				return err
			}
		}
		for i, p := range patterns {
			if _, err := path.Match(p, ""); err != nil {
				return fmt.Errorf("%s[%d]: invalid shell-glob pattern %q: %w", name, i, p, err)
			}
		}
		return nil
	}
	if err := check(field+".include", include); err != nil {
		return err
	}
	return check(field+".exclude", exclude)
}

// CLIOverrides describes the legacy CLI flags. The fields are pointers/
// slices so that "unset" is distinguishable from "set to zero value".
type CLIOverrides struct {
	WatchFiles       []string
	WatchDirs        []string
	WatchKubeconf    []string
	WatchKubeSecrets bool
	Listen           string
	WebConfigFile    string
	SystemdSocket    *bool
	ProbeListen      string
	Debug            bool
	Profile          bool
}

// ApplyCLI merges legacy CLI flags into a base config. If base is empty
// (no YAML), a fresh config is synthesized.
func ApplyCLI(base Config, ov CLIOverrides) Config {
	if base.Server.Listen == "" {
		base = Default()
	}
	mergeDefaults(&base)
	if ov.Listen != "" {
		base.Server.Listen = ov.Listen
	}
	if ov.WebConfigFile != "" {
		base.Server.WebConfigFile = ov.WebConfigFile
	}
	if ov.SystemdSocket != nil {
		base.Server.SystemdSocket = *ov.SystemdSocket
	}
	if ov.ProbeListen != "" {
		base.Server.ProbeListen = ov.ProbeListen
	}
	if ov.Debug {
		base.Log.Level = "debug"
	}
	if ov.Profile {
		base.Diagnostics.Pprof.Enabled = true
	}
	if len(ov.WatchFiles) > 0 {
		base.Sources = append(base.Sources, Source{
			Kind:    KindFile,
			Name:    "cli-files",
			Paths:   ov.WatchFiles,
			Formats: []string{cert.FormatPEM},
		})
	}
	base.Sources = appendWatchDirs(base.Sources, ov.WatchDirs)
	if len(ov.WatchKubeconf) > 0 {
		base.Sources = append(base.Sources, Source{
			Kind:  KindKubeconfig,
			Name:  "cli-kubeconf",
			Paths: ov.WatchKubeconf,
		})
	}
	if ov.WatchKubeSecrets {
		base.Sources = append(base.Sources, Source{
			Kind: KindKubernetes,
			Name: "cli-kube",
			Secrets: &SecretsCfg{
				Types: []SecretTypeCfg{
					{Type: "kubernetes.io/tls", KeyPatterns: []string{`^tls\.crt$`}, Format: cert.FormatPEM},
				},
			},
		})
	}
	mergeDefaults(&base)
	return base
}

func appendWatchDirs(sources []Source, dirs []string) []Source {
	index := make(map[string]int, len(dirs))
	counts := make(map[string]int, len(dirs))
	for _, dir := range dirs {
		dir = strings.TrimRight(dir, "/")
		if _, seen := index[dir]; seen {
			continue
		}
		index[dir] = len(sources)
		name := "cli-dir-" + sanitize(dir)
		counts[name]++
		sources = append(sources, Source{
			Kind:    KindFile,
			Name:    name,
			Paths:   []string{dir + "/*"},
			Formats: []string{cert.FormatPEM},
		})
	}
	// Resolve ties deterministically while keeping sources in CLI order.
	// Validate still rejects conflicts with explicit YAML names.
	for _, dir := range slices.Sorted(maps.Keys(index)) {
		s := &sources[index[dir]]
		if counts[s.Name] > 1 {
			s.Name = uniquename.Disambiguate(s.Name, dir, counts)
			counts[s.Name] = 1
		}
	}
	return sources
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('-')
	}
	out := b.String()
	out = strings.Trim(out, "-")
	if out == "" {
		out = "anon"
	}
	return out
}

// HasSources is a convenience for the startup check.
func HasSources(c Config) bool { return len(c.Sources) > 0 }

// SourcePaths returns all paths from all file/kubeconfig sources, useful
// for logs and tests.
func SourcePaths(c Config) []string {
	var out []string
	for _, s := range c.Sources {
		out = append(out, s.Paths...)
	}
	return out
}

// ErrNoSources is returned when neither YAML nor CLI configures any source.
var ErrNoSources = errors.New("no sources configured (use --config or one of -f/-d/-k/--watch-kube-secrets)")
