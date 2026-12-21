// Package kubeconfig implements a Source that extracts certificates
// embedded in kubeconfig files (or referenced via certificate-authority/
// client-certificate file paths). Mirrors the existing exporter's
// behaviour: only the four canonical JSONPath-like locations are read.
//
// EXPERIMENTAL: this package was promoted from internal/ to enable external
// reuse but its API surface may still change without notice in v5.
package kubeconfig

import (
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/pem"
	"github.com/enix/x509-certificate-exporter/v4/pkg/fileglob"
	"github.com/enix/x509-certificate-exporter/v4/pkg/source/internal/parse"
)

// DefaultRefreshInterval is how often the source re-reads its
// configured kubeconfig paths when Options.RefreshInterval is zero.
const DefaultRefreshInterval = 30 * time.Second

// Options configure a kubeconfig Source.
type Options struct {
	Name  string
	Paths []string
	// PathMappings translates certificate references from host directories
	// to their mounts. With mappings, referenced certificates
	// must be under a declared mount. Paths are already container-local.
	PathMappings    []fileglob.PathMapping
	RefreshInterval time.Duration
	FirstSyncDone   chan struct{}
	OnReady         func(success bool)
	// OnHealth reports kubeconfig and referenced-file access after every scan.
	OnHealth func(up bool)
}

// Paths and kubeconfig names may contain arbitrary delimiters and UTF-8.
// Keep their components intact for both publication and withdrawal.
type entryID struct {
	path, kind, name string
}

func (id entryID) ref(sourceName string) cert.SourceRef {
	ref := cert.SourceRef{Kind: cert.KindKubeconfig, Location: id.path, Format: cert.FormatPEM, SourceName: sourceName}
	if id.kind != "" {
		ref.Key = id.kind + "/" + id.name
		ref.Attributes = map[string]string{"embedded_kind": id.kind, "embedded_key": id.name}
	}
	return ref
}

// Source implements cert.Source.
type Source struct {
	opts   Options
	log    *slog.Logger
	parser cert.FormatParser

	mu    sync.Mutex
	known map[entryID]struct{} // refs we last produced; for delete on disappearance
}

func New(opts Options, logger *slog.Logger) *Source {
	if logger == nil {
		logger = slog.Default()
	}
	if opts.RefreshInterval <= 0 {
		opts.RefreshInterval = DefaultRefreshInterval
	}
	// Each path is a source label. Scan an exact repeat just once so
	// it cannot double-count errors, but keep distinct aliases intact.
	if len(opts.Paths) > 1 {
		seen := make(map[string]bool, len(opts.Paths))
		paths := make([]string, 0, len(opts.Paths))
		for _, path := range opts.Paths {
			if !seen[path] {
				seen[path] = true
				paths = append(paths, path)
			}
		}
		opts.Paths = paths
	}
	return &Source{
		opts:   opts,
		log:    logger.With("source_kind", cert.KindKubeconfig, "source_name", opts.Name),
		parser: pem.New(),
		known:  map[entryID]struct{}{},
	}
}

func (s *Source) Name() string { return s.opts.Name }

// Run scans each path in opts.Paths and emits one bundle per cert found.
func (s *Source) Run(ctx context.Context, sink cert.Sink) error {
	s.runOnce(ctx, sink, true)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.opts.RefreshInterval):
		}
		s.runOnce(ctx, sink, false)
	}
}

func (s *Source) runOnce(ctx context.Context, sink cert.Sink, isFirst bool) {
	seen := map[entryID]struct{}{}
	configsOK, refsOK := true, true
	for _, p := range s.opts.Paths {
		if err := ctx.Err(); err != nil {
			return
		}
		valid, readable := s.scan(p, sink, seen)
		configsOK = configsOK && valid
		refsOK = refsOK && readable
	}
	// Delete anything that disappeared since last cycle.
	s.mu.Lock()
	previous := s.known
	s.known = seen
	s.mu.Unlock()
	for id := range previous {
		if _, ok := seen[id]; !ok {
			sink.Delete(id.ref(s.opts.Name))
		}
	}
	if s.opts.OnHealth != nil {
		s.opts.OnHealth(configsOK && refsOK)
	}
	if isFirst {
		if s.opts.OnReady != nil {
			s.opts.OnReady(configsOK)
		}
		if s.opts.FirstSyncDone != nil {
			select {
			case <-s.opts.FirstSyncDone:
			default:
				close(s.opts.FirstSyncDone)
			}
		}
	}
}

// kubeconfigDoc is the minimal subset of kubeconfig we care about.
type kubeconfigDoc struct {
	Clusters []namedCluster `yaml:"clusters"`
	Users    []namedUser    `yaml:"users"`
}
type namedCluster struct {
	Name    string  `yaml:"name"`
	Cluster cluster `yaml:"cluster"`
}
type cluster struct {
	CAData string `yaml:"certificate-authority-data"`
	CAPath string `yaml:"certificate-authority"`
}
type namedUser struct {
	Name string `yaml:"name"`
	User user   `yaml:"user"`
}
type user struct {
	CertData string `yaml:"client-certificate-data"`
	CertPath string `yaml:"client-certificate"`
}

func (s *Source) scan(path string, sink cert.Sink, seen map[entryID]struct{}) (validConfig, readableRefs bool) {
	t0 := time.Now()
	defer func() {
		s.log.Debug("kubeconfig scanned",
			"path", path, "duration_ms", time.Since(t0).Milliseconds())
	}()
	data, err := os.ReadFile(path)
	if err != nil {
		s.log.Warn("read kubeconfig", "path", path, "error", err)
		id := entryID{path: path}
		sink.Upsert(cert.Bundle{
			Source: id.ref(s.opts.Name),
			Errors: []cert.ItemError{{Index: -1, Reason: cert.ReasonReadFailed, Err: err}},
		})
		seen[id] = struct{}{}
		return false, false
	}
	var doc kubeconfigDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		id := entryID{path: path}
		sink.Upsert(cert.Bundle{
			Source: id.ref(s.opts.Name),
			Errors: []cert.ItemError{{Index: -1, Reason: cert.ReasonDecodeFailed, Err: err}},
		})
		seen[id] = struct{}{}
		return false, false
	}
	readableRefs = true
	for _, c := range doc.Clusters {
		if !s.emit(entryID{path, "cluster", c.Name}, c.Cluster.CAData, c.Cluster.CAPath, sink, seen) {
			readableRefs = false
		}
	}
	for _, u := range doc.Users {
		if !s.emit(entryID{path, "user", u.Name}, u.User.CertData, u.User.CertPath, sink, seen) {
			readableRefs = false
		}
	}
	return true, readableRefs
}

// emit returns false only for an unreadable referenced file. Errors in the
// certificate data itself are reported against the individual entry.
func (s *Source) emit(id entryID, b64Data, refPath string, sink cert.Sink, seen map[entryID]struct{}) bool {
	var data []byte
	var err error
	var reason string
	switch {
	case b64Data != "":
		data, err = base64.StdEncoding.DecodeString(b64Data)
		reason = cert.ReasonDecodeFailed
	case refPath != "":
		data, err = s.readReference(id.path, refPath)
		reason = cert.ReasonReadFailed
	default:
		return true
	}
	seen[id] = struct{}{}
	ref := id.ref(s.opts.Name)
	if err != nil {
		sink.Upsert(cert.Bundle{
			Source: ref,
			Errors: []cert.ItemError{{Index: -1, Reason: reason, Err: err}},
		})
		return reason != cert.ReasonReadFailed
	}
	sink.Upsert(parse.Bundle(sink, s.parser, data, ref, cert.ParseOptions{}))
	return true
}

func (s *Source) readReference(configPath, ref string) ([]byte, error) {
	// Compare against absolute mounts without changing the source label.
	if len(s.opts.PathMappings) > 0 && !filepath.IsAbs(configPath) {
		abs, err := filepath.Abs(configPath)
		if err != nil {
			return nil, err
		}
		configPath = abs
	}
	absolute := filepath.IsAbs(ref)
	mappedRelative := false
	if !absolute {
		// Adjacent host directories can be mounted at unrelated local
		// paths. Resolve relative names on the host before translating
		// them, using the kubeconfig's most specific local mapping.
		base := filepath.Dir(configPath)
		var own string
		for _, m := range s.opts.PathMappings {
			if !filepath.IsAbs(m.To) || !filepath.IsAbs(m.From) {
				continue
			}
			to := filepath.Clean(m.To)
			if rel, ok := relativeTo(to, configPath); ok && len(to) > len(own) {
				own = to
				base = filepath.Dir(filepath.Join(m.From, rel))
				mappedRelative = true
			}
		}
		ref = filepath.Join(base, ref)
	}
	if len(s.opts.PathMappings) == 0 {
		return os.ReadFile(ref)
	}

	var host, mount, name string
	for _, m := range s.opts.PathMappings {
		if !filepath.IsAbs(m.To) {
			continue
		}
		to := filepath.Clean(m.To)
		// Choose the most specific host directory. For aliases of the
		// same directory, prefer the mount containing this kubeconfig.
		if (absolute || mappedRelative) && filepath.IsAbs(m.From) {
			from := filepath.Clean(m.From)
			if rel, ok := relativeTo(from, ref); ok {
				_, own := relativeTo(to, configPath)
				if len(from) > len(host) || (from == host && own) {
					host, mount, name = from, to, rel
				}
			}
		}
		// Do not reinterpret a reconstructed host path as a local name.
		if !mappedRelative && host == "" && len(to) > len(mount) {
			if rel, ok := relativeTo(to, ref); ok {
				mount, name = to, rel
			}
		}
	}
	if mount == "" {
		return nil, fmt.Errorf("certificate reference %q is outside the configured mounts", ref)
	}
	if absolute && ref != filepath.Clean(ref) {
		name = originalSuffix(cmp.Or(host, mount), ref, name)
	}
	root, err := os.OpenRoot(mount)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(name)
}

// Mount selection is lexical, so an absolute reference can still cross
// between declared host directories via "..". Once inside the chosen
// mount, let os.Root resolve links, parent components and trailing slashes.
func originalSuffix(dir, ref, fallback string) string {
	// relativeTo already established that the cleaned path is under dir.
	// The last descent to its depth enters that mount. Count components
	// once, keeping the raw suffix even if it includes "link/../".
	base := filepath.ToSlash(dir[len(filepath.VolumeName(dir)):])
	mountDepth := strings.Count(strings.TrimSuffix(base, "/"), "/")
	pos := len(filepath.VolumeName(ref))
	start, depth := pos, 0
	for part := range strings.SplitSeq(filepath.ToSlash(ref[pos:]), "/") {
		pos += len(part) + 1
		switch part {
		case "", ".":
			continue
		case "..":
			if depth > 0 {
				depth--
				continue
			}
			// A parent above the filesystem root stays at root.
		default:
			depth++
		}
		if depth == mountDepth {
			start = pos
		}
	}
	for start < len(ref) && os.IsPathSeparator(ref[start]) {
		start++
	}
	if start < len(ref) && filepath.IsLocal(ref[start:]) {
		return ref[start:]
	}
	return fallback
}

func relativeTo(dir, path string) (string, bool) {
	rel, err := filepath.Rel(dir, path)
	return rel, err == nil && filepath.IsLocal(rel)
}
