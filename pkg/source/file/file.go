// Package file implements a Source that scans local files using the
// custom fileglob engine and caches parse results between walks.
//
// EXPERIMENTAL: this package was promoted from internal/ to enable external
// reuse but its API surface may still change without notice in v5.
package file

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"os"
	"sync"
	"time"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/fileglob"
	"github.com/enix/x509-certificate-exporter/v4/pkg/source/internal/parse"
)

// Reader fetches the bytes of one path. The default implementation reads
// from the real filesystem.
type Reader interface {
	Read(path string) ([]byte, error)
}

type osReader struct {
	mounts fileglob.Mounts
}

func (r osReader) Read(p string) ([]byte, error) {
	f, err := r.mounts.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// Built-in defaults applied by New() when an Option field is left unset.
const (
	// DefaultRefreshInterval is how often the source re-walks its
	// configured patterns when Options.RefreshInterval is zero.
	DefaultRefreshInterval = 30 * time.Second
	// DefaultJitter is the fraction of RefreshInterval added as random
	// jitter so multiple replicas don't poll in lockstep.
	DefaultJitter = 0.25
)

// Options configure a file Source.
type Options struct {
	Name              string
	Patterns          []fileglob.Pattern
	Excludes          []fileglob.Pattern
	Formats           []cert.FormatParser
	FollowSymlinks    bool
	FollowSymlinkDirs bool
	RefreshInterval   time.Duration
	Jitter            float64 // 0..1, fraction of RefreshInterval used as random jitter
	SkipUnchanged     bool
	MaxDepth          int
	Reader            Reader
	WalkFS            fileglob.WalkFS
	ParseOpts         cert.ParseOptions
	// PathMappings is forwarded to fileglob.Options for symlink target
	// translation and scope containment. See fileglob.PathMapping.
	PathMappings []fileglob.PathMapping
	// FirstSyncDone is closed after the first walk completes (success or
	// error). Used to drive /readyz.
	FirstSyncDone chan struct{}
	// OnReady is invoked once the first sync completes (boolean = success).
	OnReady func(success bool)
	// OnHealth reports walk and read success after every scan.
	OnHealth func(up bool)
}

// Source implements cert.Source.
type Source struct {
	opts Options
	log  *slog.Logger

	mu    sync.Mutex
	cache map[string]cacheEntry // key: path
}

type cacheEntry struct {
	entry  fileStamp // the walked path itself (the link, for a symlink)
	target fileStamp // a followed symlink's final target; zero otherwise
	// readFailed marks a path whose last walk or read failed. It keeps the
	// path tracked, so its error bundle is deleted when the path goes away,
	// but never lets a poll skip the read.
	readFailed bool
	bundle     cert.Bundle
}

// fileStamp is what SkipUnchanged compares between polls. The zero value
// stands for "no file".
type fileStamp struct {
	mtime time.Time
	size  int64
	id    fileID
}

// fileID identifies a file on its device. It tells apart a file replaced by
// another one with the same mtime and size, which a coarse mtime resolution
// allows. The zero value means the platform or filesystem exposes none, and
// the comparison then rests on mtime and size.
type fileID struct {
	dev, ino uint64
}

func stampOf(fi fs.FileInfo) fileStamp {
	if fi == nil {
		return fileStamp{}
	}
	return fileStamp{mtime: fi.ModTime(), size: fi.Size(), id: fileIDOf(fi)}
}

func (a fileStamp) equal(b fileStamp) bool {
	return a.mtime.Equal(b.mtime) && a.size == b.size && a.id == b.id
}

// New creates a file source.
func New(opts Options, logger *slog.Logger) *Source {
	if opts.Reader == nil {
		opts.Reader = osReader{mounts: fileglob.NewMounts(opts.PathMappings)}
	}
	if opts.RefreshInterval <= 0 {
		opts.RefreshInterval = DefaultRefreshInterval
	}
	if opts.Jitter < 0 || opts.Jitter > 1 {
		opts.Jitter = DefaultJitter
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Source{
		opts:  opts,
		log:   logger.With("source_kind", cert.KindFile, "source_name", opts.Name),
		cache: map[string]cacheEntry{},
	}
}

// Name implements cert.Source.
func (s *Source) Name() string { return s.opts.Name }

// Run implements cert.Source. It performs an initial walk synchronously
// (so /readyz can become ready), then enters a refresh loop until ctx
// is cancelled.
func (s *Source) Run(ctx context.Context, sink cert.Sink) error {
	s.runOnce(ctx, sink, true)
	if s.opts.RefreshInterval == 0 {
		<-ctx.Done()
		return ctx.Err()
	}
	for {
		d := s.opts.RefreshInterval
		if s.opts.Jitter > 0 {
			j := float64(d) * s.opts.Jitter
			delta := (rand.Float64()*2 - 1) * j
			d += time.Duration(delta)
			if d <= 0 {
				d = s.opts.RefreshInterval
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
		s.runOnce(ctx, sink, false)
	}
}

// runOnce performs a single walk + parse, syncs the cache against the result,
// and emits Upsert/Delete to the sink.
func (s *Source) runOnce(ctx context.Context, sink cert.Sink, isFirst bool) {
	start := time.Now()
	wopts := fileglob.Options{
		Includes:          s.opts.Patterns,
		Excludes:          s.opts.Excludes,
		FollowSymlinks:    s.opts.FollowSymlinks,
		FollowSymlinkDirs: s.opts.FollowSymlinkDirs,
		MaxDepth:          s.opts.MaxDepth,
		FS:                s.opts.WalkFS,
		PathMappings:      s.opts.PathMappings,
	}
	results := fileglob.Walk(ctx, wopts)

	seen := map[string]struct{}{}
	walkOK, readsOK := true, true
	for r := range results {
		if r.Err != nil {
			walkOK = false
			s.log.Warn("walk error",
				"path", r.Err.Path, "reason", r.Err.Reason, "error", r.Err.Err)
			seen[r.Err.Path] = struct{}{}
			s.publishFailure(sink, r.Err.Path, r.Err.Reason, r.Err.Err)
			continue
		}
		path := r.Entry.Path
		seen[path] = struct{}{}
		if !s.processEntry(ctx, sink, r.Entry) {
			readsOK = false
		}
	}

	// A cancelled walk closes its results early. Missing entries in that
	// partial inventory are not deletions or a successful sync.
	if ctx.Err() != nil {
		return
	}
	// Emit Delete for paths that disappeared since last walk.
	s.mu.Lock()
	var stale []cert.SourceRef
	for p, cached := range s.cache {
		if _, ok := seen[p]; !ok {
			stale = append(stale, cached.bundle.Source)
			delete(s.cache, p)
		}
	}
	s.mu.Unlock()
	for _, ref := range stale {
		sink.Delete(ref)
		s.log.Debug("file disappeared", "path", ref.Location)
	}

	s.log.Debug("walk completed",
		"duration_ms", time.Since(start).Milliseconds(),
		"seen", len(seen), "stale", len(stale))
	if s.opts.OnHealth != nil {
		s.opts.OnHealth(walkOK && readsOK)
	}
	if isFirst {
		if s.opts.OnReady != nil {
			s.opts.OnReady(walkOK)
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

// processEntry reports whether the entry could be read. An invalid
// certificate is still a successful read and has its own error metrics.
func (s *Source) processEntry(ctx context.Context, sink cert.Sink, e fileglob.Entry) bool {
	path := e.Path
	// The entry's own stamp catches a change to the watched path, including
	// a swap of the watched link; the target's stamp catches a swap further
	// down the chain or an in-place rewrite of the target.
	entry, target := stampOf(e.Info), stampOf(e.Target)

	if s.opts.SkipUnchanged {
		s.mu.Lock()
		ce, ok := s.cache[path]
		s.mu.Unlock()
		if ok && !ce.readFailed && ce.entry.equal(entry) && ce.target.equal(target) {
			return true
		}
	}

	// The walker translates links on the file or a parent directory.
	// Read the local target and keep the watched path for labels and cache.
	readPath := path
	if e.LinkTo != "" {
		readPath = e.LinkTo
	}
	data, err := s.opts.Reader.Read(readPath)
	if err != nil {
		reason := classifyReadError(err)
		s.log.Warn("read error", "path", path, "error", err)
		s.publishFailure(sink, path, reason, err)
		return false
	}

	// Try formats in order until one produces a certificate or CRL.
	var indexedFailure cert.Bundle
	for i, p := range s.opts.Formats {
		ref := cert.SourceRef{
			Kind: cert.KindFile, Format: p.Format(),
			Location: path, SourceName: s.opts.Name,
		}
		if e.Pattern != "" {
			if ref.Attributes == nil {
				ref.Attributes = map[string]string{}
			}
			ref.Attributes["pattern"] = e.Pattern
		}
		b := parse.Bundle(sink, p, data, ref, s.opts.ParseOpts)
		if len(b.Items) == 0 && len(b.RevocationItems) == 0 {
			// A recognised but malformed block is more informative than a
			// generic failure from a later parser. Keep it if all formats fail.
			if len(b.Errors) > 0 && !b.HasFatalError() {
				indexedFailure = b
			}
			if i+1 < len(s.opts.Formats) {
				continue
			}
			if len(indexedFailure.Errors) > 0 {
				b = indexedFailure
			}
		}
		s.mu.Lock()
		s.cache[path] = cacheEntry{entry: entry, target: target, bundle: b}
		s.mu.Unlock()
		sink.Upsert(b)
		break
	}
	return true
}

func (s *Source) publishFailure(sink cert.Sink, path, reason string, err error) {
	b := cert.Bundle{
		Source: cert.SourceRef{
			Kind: cert.KindFile, Format: cert.FormatPEM,
			Location: path, SourceName: s.opts.Name,
		},
		Errors: []cert.ItemError{{Index: -1, Reason: reason, Err: err}},
	}
	// Replace the stamps of the last good read, or a return to that
	// target would match them and the error bundle would never be
	// replaced.
	s.mu.Lock()
	s.cache[path] = cacheEntry{readFailed: true, bundle: b}
	s.mu.Unlock()
	sink.Upsert(b)
}

func classifyReadError(err error) string {
	if errors.Is(err, fileglob.ErrOutsideMounts) {
		return cert.ReasonOutOfScopeSymlink
	}
	if errors.Is(err, os.ErrNotExist) {
		return cert.ReasonNotFound
	}
	if errors.Is(err, os.ErrPermission) {
		return cert.ReasonPermissionDenied
	}
	return cert.ReasonReadFailed
}
