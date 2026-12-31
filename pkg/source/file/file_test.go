package file

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	encpem "encoding/pem"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/enix/x509-certificate-exporter/v4/dev/scenarios"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/der"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/jks"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/pem"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/pkcs12"
	"github.com/enix/x509-certificate-exporter/v4/pkg/fileglob"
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

func writePEM(t *testing.T, path string, cn string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	out := encpem.EncodeToMemory(&encpem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHealthIgnoresUnwatchedLinks(t *testing.T) {
	dir := t.TempDir()
	writePEM(t, filepath.Join(dir, "leaf.pem"), "active")
	if err := os.Symlink("missing", filepath.Join(dir, "old.link")); err != nil {
		t.Fatal(err)
	}
	var health []bool
	src := New(Options{
		Name: "test", Patterns: []fileglob.Pattern{fileglob.MustCompile(filepath.Join(dir, "*.pem"))},
		Formats: []cert.FormatParser{pem.New()}, FollowSymlinks: true,
		OnHealth: func(up bool) { health = append(health, up) },
	}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(t.Context(), sink, true)
	if err := os.Rename(filepath.Join(dir, "old.link"), filepath.Join(dir, "old.pem")); err != nil {
		t.Fatal(err)
	}
	src.runOnce(t.Context(), sink, false)
	src.opts.FollowSymlinks = false
	src.runOnce(t.Context(), sink, false)
	if !slices.Equal(health, []bool{true, false, true}) {
		t.Fatalf("health = %v, want healthy, failed, healthy", health)
	}
}

func TestCancelledWalkKeepsLastInventory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.pem")
	writePEM(t, path, "a")
	var health []bool
	src := New(Options{
		Name: "test", Patterns: []fileglob.Pattern{fileglob.MustCompile(path)},
		Formats:  []cert.FormatParser{pem.New()},
		OnHealth: func(up bool) { health = append(health, up) },
	}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(t.Context(), sink, true)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	src.runOnce(ctx, sink, false)
	if len(sink.upsert) != 1 || len(sink.delete) != 0 || !slices.Equal(health, []bool{true}) {
		t.Fatalf("upserts=%d deletes=%v health=%v", len(sink.upsert), sink.delete, health)
	}
}

func TestRunOnceDiscoversAndDeletes(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.pem")
	b := filepath.Join(dir, "b.pem")
	writePEM(t, a, "a")
	writePEM(t, b, "b")
	pat, _ := fileglob.Compile(filepath.Join(dir, "*.pem"))
	sink := &fakeSink{}
	src := New(Options{
		Name:           "test",
		Patterns:       []fileglob.Pattern{pat},
		Formats:        []cert.FormatParser{pem.New()},
		FollowSymlinks: true,
		Jitter:         0,
	}, nopLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = src.Run(ctx, sink) }()
	// give it a beat to do the initial sync
	time.Sleep(50 * time.Millisecond)
	cancel()

	sink.mu.Lock()
	upserts := append([]cert.Bundle{}, sink.upsert...)
	sink.mu.Unlock()
	if len(upserts) < 2 {
		t.Fatalf("want >=2 upserts, got %d", len(upserts))
	}
	for _, b := range upserts {
		if len(b.Items) == 0 || b.Items[0].Cert == nil {
			t.Fatalf("bad bundle: %+v", b)
		}
	}
}

func TestRunOnceReadError(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(bad, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	pat, _ := fileglob.Compile(filepath.Join(dir, "*.pem"))
	sink := &fakeSink{}
	src := New(Options{
		Name: "test", Patterns: []fileglob.Pattern{pat},
		Formats: []cert.FormatParser{pem.New()},
		Jitter:  0, FollowSymlinks: true,
	}, nopLogger())
	src.runOnce(context.Background(), sink, true)
	if len(sink.upsert) == 0 {
		t.Fatal("expected an upsert")
	}
	if !sink.upsert[0].HasFatalError() {
		t.Fatal("expected fatal error in bundle")
	}
}

type errReader struct{ err error }

func (e errReader) Read(p string) ([]byte, error) { return nil, e.err }

func TestProcessEntryReadFailureReason(t *testing.T) {
	src := New(Options{Name: "x", Formats: []cert.FormatParser{der.New()}}, nopLogger())
	src.opts.Reader = errReader{err: os.ErrPermission}
	sink := &fakeSink{}
	src.processEntry(context.Background(), sink, fileglob.Entry{Path: "/a"})
	if len(sink.upsert) != 1 || sink.upsert[0].Errors[0].Reason != cert.ReasonPermissionDenied {
		t.Fatalf("got %v", sink.upsert)
	}
	if format := sink.upsert[0].Source.Format; format != "" {
		t.Errorf("reported format %q before parsing any data", format)
	}
	src.opts.Reader = errReader{err: os.ErrNotExist}
	sink.upsert = nil
	src.processEntry(context.Background(), sink, fileglob.Entry{Path: "/a"})
	if sink.upsert[0].Errors[0].Reason != cert.ReasonNotFound {
		t.Fail()
	}
	src.opts.Reader = errReader{err: fileglob.ErrOutsideMounts}
	sink.upsert = nil
	src.processEntry(context.Background(), sink, fileglob.Entry{Path: "/a"})
	if sink.upsert[0].Errors[0].Reason != cert.ReasonOutOfScopeSymlink {
		t.Fatalf("unexpected mapped read error: %v", sink.upsert)
	}
	src.opts.Reader = errReader{err: errors.New("io broke")}
	sink.upsert = nil
	src.processEntry(context.Background(), sink, fileglob.Entry{Path: "/a"})
	if sink.upsert[0].Errors[0].Reason != cert.ReasonReadFailed {
		t.Fail()
	}
}

func TestSkipUnchanged(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.pem")
	writePEM(t, a, "a")
	pat, _ := fileglob.Compile(filepath.Join(dir, "*.pem"))
	src := New(Options{
		Name: "x", Patterns: []fileglob.Pattern{pat},
		Formats:        []cert.FormatParser{pem.New()},
		FollowSymlinks: true,
		SkipUnchanged:  true,
		Jitter:         0,
	}, nopLogger())
	sink1 := &fakeSink{}
	src.runOnce(context.Background(), sink1, true)
	if len(sink1.upsert) != 1 {
		t.Fatalf("first run should upsert once: %d", len(sink1.upsert))
	}
	sink2 := &fakeSink{}
	src.runOnce(context.Background(), sink2, false)
	if len(sink2.upsert) != 0 {
		t.Fatalf("second run with no change should skip: %d", len(sink2.upsert))
	}

	// Rewrite the file with a fresh certificate; the (mtime, size) cache key
	// must invalidate and the bundle must be re-emitted. On filesystems that
	// round mtime to 1 s the back-to-back rewrite can collide with the stamp
	// captured during sink1 — sleep past the second boundary to guarantee a
	// distinct mtime there. Size may or may not differ across two random
	// ECDSA-P256 PEMs, so mtime is the only branch we can rely on here.
	if !fsHasSubSecondMtime(t, dir) {
		time.Sleep(1100 * time.Millisecond)
	}
	writePEM(t, a, "a2")
	sink3 := &fakeSink{}
	src.runOnce(context.Background(), sink3, false)
	if len(sink3.upsert) != 1 {
		t.Fatalf("third run after edit should re-parse: %d", len(sink3.upsert))
	}
	if cn := sink3.upsert[0].Items[0].Cert.Subject.CommonName; cn != "a2" {
		t.Fatalf("re-parsed CN = %q, want a2", cn)
	}
}

// The sink decides what stays in memory. The source needs only references.
func TestParsedFilesAreReleased(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.pem")
	writePEM(t, path, "a")
	src := New(Options{
		Name: "x", Patterns: []fileglob.Pattern{fileglob.MustCompile(path)},
		Formats: []cert.FormatParser{pem.New()}, SkipUnchanged: true,
	}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(t.Context(), sink, true)
	parsed := weak.Make(sink.upsert[0].Items[0].Cert)
	sink.upsert = nil
	runtime.GC()
	if parsed.Value() != nil {
		t.Error("the source keeps the parsed certificate in memory")
	}
	src.runOnce(t.Context(), sink, false)
	if len(sink.upsert) != 0 {
		t.Error("the unchanged file was read again")
	}
}

func TestFirstSyncSignal(t *testing.T) {
	dir := t.TempDir()
	pat, _ := fileglob.Compile(filepath.Join(dir, "*.pem"))
	done := make(chan struct{})
	src := New(Options{
		Name: "x", Patterns: []fileglob.Pattern{pat},
		Formats: []cert.FormatParser{pem.New()}, FirstSyncDone: done,
	}, nopLogger())
	src.runOnce(context.Background(), &fakeSink{}, true)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("FirstSyncDone never closed")
	}
}

func TestNameAndDefaults(t *testing.T) {
	src := New(Options{Name: "x"}, nopLogger())
	if src.Name() != "x" {
		t.Fail()
	}
}

// swapSymlinkAtomic mirrors what certbot/kubelet do on cert renewal:
// create a fresh symlink under a temp name pointing at `target`, then
// rename it over `dst`. The visible inode at `dst` is brand new and
// carries a fresh mtime stamped at creation time.
func swapSymlinkAtomic(t *testing.T, dst, target string) {
	t.Helper()
	tmp := dst + ".tmp"
	if err := os.Symlink(target, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		t.Fatal(err)
	}
}

// fsHasSubSecondMtime probes whether the filesystem backing `dir` stores
// sub-second mtime values. Linux ext4/tmpfs/btrfs/zfs/xfs do; HFS+ on
// older macOS and some FAT-family filesystems don't (1s granularity).
// When sub-second resolution is missing, two same-second operations
// produce identical mtimes — meaningful only for the test below, which
// needs a guaranteed mtime delta between two successive symlink swaps.
func fsHasSubSecondMtime(t *testing.T, dir string) bool {
	t.Helper()
	probe := filepath.Join(dir, ".mtime-probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(probe) }()
	want := time.Unix(0, 123456789) // arbitrary non-zero sub-second value
	if err := os.Chtimes(probe, want, want); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(probe)
	if err != nil {
		t.Fatal(err)
	}
	return info.ModTime().Nanosecond() == want.Nanosecond()
}

// TestSkipUnchangedSymlinkTargetSwap covers the certbot renewal pattern: a
// watched path is a symlink whose target is atomically swapped onto a new
// file. The kubelet pattern, which swaps a link further down the chain, is
// TestSkipUnchangedIntermediateSymlinkSwap. The (mtime, size) cache key must invalidate via either
// branch independently. We exercise both:
//
//  1. size branch — swap to a target with a different path-string length
//     so the symlink's stored size differs. Mtime may or may not collide
//     under coarse-resolution filesystems; size alone must invalidate.
//  2. mtime branch — swap back to a target with the SAME path string, so
//     size is identical. Only mtime can differ. Probe the filesystem
//     mtime resolution; sleep past 1 s when sub-second support is absent
//     so two consecutive swaps are guaranteed to produce distinct mtimes.
func TestSkipUnchangedSymlinkTargetSwap(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o755); err != nil {
		t.Fatal(err)
	}

	// Three real PEMs. `long` and `short` have different path-string
	// lengths so the symlink's size differs across branch 1; `replaced`
	// has the same path as `short` but holds a fresh certificate so we
	// can assert the bundle was actually re-parsed in branch 2.
	long := filepath.Join(archive, "fullchain-renewed-1.pem")
	short := filepath.Join(archive, "f.pem")
	if len(long) == len(short) {
		t.Fatalf("test bug: long and short paths must differ in length")
	}
	writePEM(t, long, "v1")
	writePEM(t, short, "v2")

	live := filepath.Join(dir, "fullchain.pem")
	if err := os.Symlink(long, live); err != nil {
		t.Fatal(err)
	}

	pat, _ := fileglob.Compile(live)
	src := New(Options{
		Name:           "x",
		Patterns:       []fileglob.Pattern{pat},
		Formats:        []cert.FormatParser{pem.New()},
		FollowSymlinks: true,
		SkipUnchanged:  true,
		Jitter:         0,
	}, nopLogger())

	// Initial sync: one bundle for `live` parsed from `long`.
	sink1 := &fakeSink{}
	src.runOnce(context.Background(), sink1, true)
	if len(sink1.upsert) != 1 {
		t.Fatalf("first run: want 1 upsert, got %d", len(sink1.upsert))
	}

	// === Branch 1: size differs ===
	// Swap onto `short` (different path length → different symlink size).
	swapSymlinkAtomic(t, live, short)
	sink2 := &fakeSink{}
	src.runOnce(context.Background(), sink2, false)
	if len(sink2.upsert) != 1 {
		t.Fatalf("size branch: swap to shorter target should re-parse, got %d upserts", len(sink2.upsert))
	}

	// === Branch 2: only mtime differs ===
	// Re-swap onto `short` again. Symlink string length is identical, so
	// size is unchanged; only mtime can differ. Force a >1 s gap when the
	// filesystem rounds mtime to second granularity so the new symlink's
	// mtime is guaranteed to differ from the one cached above.
	if !fsHasSubSecondMtime(t, dir) {
		time.Sleep(1100 * time.Millisecond)
	}
	swapSymlinkAtomic(t, live, short)
	sink3 := &fakeSink{}
	src.runOnce(context.Background(), sink3, false)
	if len(sink3.upsert) != 1 {
		t.Fatalf("mtime branch: same-target swap should re-parse, got %d upserts", len(sink3.upsert))
	}
}

// TestSkipUnchangedIntermediateSymlinkSwap covers the kubelet atomic writer
// used for ConfigMap, Secret and projected volumes:
//
//	ca.pem -> ..data/ca.pem
//	..data -> ..2026_01_01_v1
//
// An update writes a new timestamped directory and swaps "..data". The
// watched link ca.pem is never touched, so its own (mtime, size) stays the
// same; only the final target changes.
func TestSkipUnchangedIntermediateSymlinkSwap(t *testing.T) {
	t.Run("direct", func(t *testing.T) { testIntermediateSymlinkSwap(t, false) })
	t.Run("mapped", func(t *testing.T) { testIntermediateSymlinkSwap(t, true) })
}

func testIntermediateSymlinkSwap(t *testing.T, mapped bool) {
	t.Helper()
	dir := t.TempDir()
	for _, v := range []string{"..2026_01_01_v1", "..2026_01_01_v2"} {
		if err := os.Mkdir(filepath.Join(dir, v), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writePEM(t, filepath.Join(dir, "..2026_01_01_v1", "ca.pem"), "v1")
	if err := os.Symlink("..2026_01_01_v1", filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "ca.pem")
	if err := os.Symlink(filepath.Join("..data", "ca.pem"), live); err != nil {
		t.Fatal(err)
	}

	pat, _ := fileglob.Compile(live)
	var mappings []fileglob.PathMapping
	if mapped {
		mappings = []fileglob.PathMapping{{From: "/host", To: dir}}
	}
	src := New(Options{
		Name:           "x",
		Patterns:       []fileglob.Pattern{pat},
		PathMappings:   mappings,
		Formats:        []cert.FormatParser{pem.New()},
		FollowSymlinks: true,
		SkipUnchanged:  true,
		Jitter:         0,
	}, nopLogger())

	sink1 := &fakeSink{}
	src.runOnce(context.Background(), sink1, true)
	if len(sink1.upsert) != 1 {
		t.Fatalf("first run: want 1 upsert, got %d", len(sink1.upsert))
	}

	sink2 := &fakeSink{}
	src.runOnce(context.Background(), sink2, false)
	if len(sink2.upsert) != 0 {
		t.Fatalf("second run with no change should skip: %d", len(sink2.upsert))
	}

	// The new file must get a distinct mtime even where mtime has 1 s
	// resolution; its size may match the old one.
	if !fsHasSubSecondMtime(t, dir) {
		time.Sleep(1100 * time.Millisecond)
	}
	writePEM(t, filepath.Join(dir, "..2026_01_01_v2", "ca.pem"), "v2")
	swapSymlinkAtomic(t, filepath.Join(dir, "..data"), "..2026_01_01_v2")

	sink3 := &fakeSink{}
	src.runOnce(context.Background(), sink3, false)
	if len(sink3.upsert) != 1 {
		t.Fatalf("after swapping ..data: want 1 upsert, got %d", len(sink3.upsert))
	}
	if cn := sink3.upsert[0].Items[0].Cert.Subject.CommonName; cn != "v2" {
		t.Fatalf("re-parsed CN = %q, want v2", cn)
	}
}

// TestSkipUnchangedTargetRewrittenInPlace covers a watched link whose target
// is rewritten in place: no link moves and the target keeps its path, so
// only the target's own (mtime, size) changes.
func TestSkipUnchangedTargetRewrittenInPlace(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "cert.pem")
	writePEM(t, target, "v1")
	live := filepath.Join(dir, "live.pem")
	if err := os.Symlink("cert.pem", live); err != nil {
		t.Fatal(err)
	}

	pat, _ := fileglob.Compile(live)
	src := New(Options{
		Name:           "x",
		Patterns:       []fileglob.Pattern{pat},
		Formats:        []cert.FormatParser{pem.New()},
		FollowSymlinks: true,
		SkipUnchanged:  true,
		Jitter:         0,
	}, nopLogger())

	sink1 := &fakeSink{}
	src.runOnce(context.Background(), sink1, true)
	if len(sink1.upsert) != 1 {
		t.Fatalf("first run: want 1 upsert, got %d", len(sink1.upsert))
	}

	sink2 := &fakeSink{}
	src.runOnce(context.Background(), sink2, false)
	if len(sink2.upsert) != 0 {
		t.Fatalf("second run with no change should skip: %d", len(sink2.upsert))
	}

	if !fsHasSubSecondMtime(t, dir) {
		time.Sleep(1100 * time.Millisecond)
	}
	writePEM(t, target, "v2") // truncates and rewrites the same inode

	sink3 := &fakeSink{}
	src.runOnce(context.Background(), sink3, false)
	if len(sink3.upsert) != 1 {
		t.Fatalf("after rewriting the target: want 1 upsert, got %d", len(sink3.upsert))
	}
	if cn := sink3.upsert[0].Items[0].Cert.Subject.CommonName; cn != "v2" {
		t.Fatalf("re-parsed CN = %q, want v2", cn)
	}
}

// pemPairSameSize returns two certificates, CN v1 and v2, padded with
// trailing newlines to the same length.
func pemPairSameSize(t *testing.T) (v1, v2 []byte) {
	t.Helper()
	dir := t.TempDir()
	read := func(cn string) []byte {
		p := filepath.Join(dir, cn)
		writePEM(t, p, cn)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	v1, v2 = read("v1"), read("v2")
	for len(v1) < len(v2) {
		v1 = append(v1, '\n')
	}
	for len(v2) < len(v1) {
		v2 = append(v2, '\n')
	}
	return v1, v2
}

func writeFileAt(t *testing.T, path string, data []byte, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

// TestSkipUnchangedReplacedWithSameStamp covers a file replaced by another
// one with the same mtime and size, which a coarse mtime resolution allows:
// only the file identity tells them apart.
func TestSkipUnchangedReplacedWithSameStamp(t *testing.T) {
	v1, v2 := pemPairSameSize(t)
	mtime := time.Now().Add(-time.Hour).Truncate(time.Second)

	cases := []struct {
		name    string
		setup   func(t *testing.T, dir string) (watched string)
		replace func(t *testing.T, dir string)
	}{
		{
			name: "regular file renamed over",
			setup: func(t *testing.T, dir string) string {
				p := filepath.Join(dir, "ca.pem")
				writeFileAt(t, p, v1, mtime)
				return p
			},
			replace: func(t *testing.T, dir string) {
				tmp := filepath.Join(dir, ".ca.pem.tmp")
				writeFileAt(t, tmp, v2, mtime)
				if err := os.Rename(tmp, filepath.Join(dir, "ca.pem")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "kubelet ..data swap",
			setup: func(t *testing.T, dir string) string {
				if err := os.Mkdir(filepath.Join(dir, "..2026_01_01_v1"), 0o755); err != nil {
					t.Fatal(err)
				}
				writeFileAt(t, filepath.Join(dir, "..2026_01_01_v1", "ca.pem"), v1, mtime)
				if err := os.Symlink("..2026_01_01_v1", filepath.Join(dir, "..data")); err != nil {
					t.Fatal(err)
				}
				p := filepath.Join(dir, "ca.pem")
				if err := os.Symlink(filepath.Join("..data", "ca.pem"), p); err != nil {
					t.Fatal(err)
				}
				return p
			},
			replace: func(t *testing.T, dir string) {
				if err := os.Mkdir(filepath.Join(dir, "..2026_01_01_v2"), 0o755); err != nil {
					t.Fatal(err)
				}
				writeFileAt(t, filepath.Join(dir, "..2026_01_01_v2", "ca.pem"), v2, mtime)
				swapSymlinkAtomic(t, filepath.Join(dir, "..data"), "..2026_01_01_v2")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			watched := tc.setup(t, dir)
			before, err := os.Stat(watched)
			if err != nil {
				t.Fatal(err)
			}
			if fileIDOf(before) == (fileID{}) {
				t.Skip("no file identity on this platform")
			}

			pat, _ := fileglob.Compile(watched)
			src := New(Options{
				Name:           "x",
				Patterns:       []fileglob.Pattern{pat},
				Formats:        []cert.FormatParser{pem.New()},
				FollowSymlinks: true,
				SkipUnchanged:  true,
				Jitter:         0,
			}, nopLogger())

			sink1 := &fakeSink{}
			src.runOnce(context.Background(), sink1, true)
			if len(sink1.upsert) != 1 {
				t.Fatalf("first run: want 1 upsert, got %d", len(sink1.upsert))
			}

			tc.replace(t, dir)
			after, err := os.Stat(watched)
			if err != nil {
				t.Fatal(err)
			}
			if !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
				t.Fatalf("replacement must keep (mtime, size): before (%v, %d), after (%v, %d)",
					before.ModTime(), before.Size(), after.ModTime(), after.Size())
			}

			sink2 := &fakeSink{}
			src.runOnce(context.Background(), sink2, false)
			if len(sink2.upsert) != 1 {
				t.Fatalf("after replacement: want 1 upsert, got %d", len(sink2.upsert))
			}
			if cn := sink2.upsert[0].Items[0].Cert.Subject.CommonName; cn != "v2" {
				t.Fatalf("re-parsed CN = %q, want v2", cn)
			}
		})
	}
}

// TestPathMappingResolvesAbsoluteSymlink covers the kubelet-PKI-via-DaemonSet
// scenario: the watched symlink records an absolute path in the host's
// namespace; the file source must rewrite it through the configured
// PathMapping to find the file under the in-pod mount.
func TestPathMappingResolvesAbsoluteSymlink(t *testing.T) {
	root := t.TempDir()
	// Mimics the chart layout: the host dir /var/lib/kubelet/pki is bind-
	// mounted at $TMPDIR/watch/file-X/var/lib/kubelet/pki inside the pod.
	const hostPrefix = "/var/lib/kubelet/pki"
	podPrefix := filepath.Join(root, "watch/file-X/var/lib/kubelet/pki")
	if err := os.MkdirAll(podPrefix, 0o755); err != nil {
		t.Fatal(err)
	}
	dated := filepath.Join(podPrefix, "kubelet-client-2024.pem")
	writePEM(t, dated, "kubelet-client")
	current := filepath.Join(podPrefix, "kubelet-client-current.pem")
	// Symlink target as kubelet records it: an absolute host-namespace path.
	if err := os.Symlink(hostPrefix+"/kubelet-client-2024.pem", current); err != nil {
		t.Fatal(err)
	}

	pat, _ := fileglob.Compile(current)
	src := New(Options{
		Name:           "x",
		Patterns:       []fileglob.Pattern{pat},
		Formats:        []cert.FormatParser{pem.New()},
		FollowSymlinks: true,
		Jitter:         0,
		PathMappings: []fileglob.PathMapping{
			{From: hostPrefix, To: podPrefix},
		},
	}, nopLogger())

	sink := &fakeSink{}
	src.runOnce(context.Background(), sink, true)

	if len(sink.upsert) != 1 {
		t.Fatalf("want 1 upsert, got %d: %+v", len(sink.upsert), sink.upsert)
	}
	b := sink.upsert[0]
	if len(b.Errors) != 0 {
		t.Fatalf("unexpected errors in bundle: %+v", b.Errors)
	}
	if len(b.Items) == 0 || b.Items[0].Cert == nil {
		t.Fatalf("expected one parsed certificate, got %+v", b)
	}
	if cn := b.Items[0].Cert.Subject.CommonName; cn != "kubelet-client" {
		t.Errorf("CN: want kubelet-client, got %q", cn)
	}
}

func TestMappedDirectoryRotation(t *testing.T) {
	root := filepath.ToSlash(t.TempDir())
	host, mount := root+"/host", root+"/mounted"
	current := root + "/current"
	sink := &fakeSink{}
	src := New(Options{
		Name: "files", Patterns: []fileglob.Pattern{fileglob.MustCompile(root + "/cur*/*.pem")},
		Formats: []cert.FormatParser{pem.New()}, FollowSymlinkDirs: true, SkipUnchanged: true,
		PathMappings: []fileglob.PathMapping{{From: host, To: mount}},
	}, nopLogger())
	for i, revision := range []string{"first", "second"} {
		if err := os.MkdirAll(mount+"/"+revision, 0o700); err != nil {
			t.Fatal(err)
		}
		writePEM(t, mount+"/"+revision+"/leaf.pem", revision)
		if err := os.Symlink(host+"/"+revision, current+".next"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(current+".next", current); err != nil {
			t.Fatal(err)
		}
		src.runOnce(t.Context(), sink, i == 0)
		src.runOnce(t.Context(), sink, false)
		if len(sink.upsert) != i+1 {
			t.Fatalf("want one update per target, got %+v", sink.upsert)
		}
		b := sink.upsert[i]
		if b.Source.Location != current+"/leaf.pem" || len(b.Items) != 1 || b.Items[0].Cert.Subject.CommonName != revision {
			t.Fatalf("revision %s: unexpected bundle %+v", revision, b)
		}
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	src.runOnce(t.Context(), sink, false)
	if len(sink.delete) != 1 || sink.delete[0].Location != current+"/leaf.pem" {
		t.Fatalf("expected the alias to be withdrawn, got %v", sink.delete)
	}
}

// TestRelativeSymlinkEscapeRejected verifies that a relative symlink with
// enough dot-dot segments to escape the configured scope is reported as
// out_of_scope_symlink and never reaches the parser.
func TestRelativeSymlinkEscapeRejected(t *testing.T) {
	root := t.TempDir()
	podPrefix := filepath.Join(root, "watch/file-X/var/lib/kubelet/pki")
	if err := os.MkdirAll(podPrefix, 0o755); err != nil {
		t.Fatal(err)
	}
	// Place a real (private-but-not-cert) file outside the scope so the
	// test fails loudly if the walker were to read it.
	outsideDir := filepath.Join(root, "outside")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(outsideDir, "secret")
	if err := os.WriteFile(outside, []byte("must-not-be-read"), 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(podPrefix, "current.pem")
	// "../../../" + ... + "/outside/secret" — enough levels to exit podPrefix
	// regardless of root's depth, since filepath.Clean caps at /.
	rel := strings.Repeat("../", 32) + strings.TrimPrefix(outside, "/")
	if err := os.Symlink(rel, link); err != nil {
		t.Fatal(err)
	}

	pat, _ := fileglob.Compile(link)
	src := New(Options{
		Name:           "x",
		Patterns:       []fileglob.Pattern{pat},
		Formats:        []cert.FormatParser{pem.New()},
		FollowSymlinks: true,
		Jitter:         0,
		PathMappings: []fileglob.PathMapping{
			{From: "/var/lib/kubelet/pki", To: podPrefix},
		},
	}, nopLogger())

	sink := &fakeSink{}
	src.runOnce(context.Background(), sink, true)

	if len(sink.upsert) != 1 {
		t.Fatalf("want exactly 1 (error) bundle, got %d: %+v", len(sink.upsert), sink.upsert)
	}
	b := sink.upsert[0]
	if len(b.Items) != 0 {
		t.Fatalf("escaping symlink must not yield parsed items: %+v", b)
	}
	if len(b.Errors) != 1 || b.Errors[0].Reason != "out_of_scope_symlink" {
		t.Fatalf("want one out_of_scope_symlink error, got %+v", b.Errors)
	}
}

// failUnderReader fails every read whose resolved path is under prefix and
// reads the rest from disk.
type failUnderReader struct{ prefix string }

func (f failUnderReader) Read(p string) ([]byte, error) {
	if r, err := filepath.EvalSymlinks(p); err == nil && strings.HasPrefix(r, f.prefix) {
		return nil, errors.New("simulated read failure")
	}
	return os.ReadFile(p)
}

// TestSkipUnchangedRecoversAfterReadError covers a swap from a readable
// target A to a target B whose Stat succeeds but whose read fails, then
// back to the unchanged A. The read error must not leave A's stamps in the
// cache, or the return to A would be skipped and the error bundle kept.
func TestSkipUnchangedRecoversAfterReadError(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"..2026_01_01_a", "..2026_01_01_b"} {
		if err := os.Mkdir(filepath.Join(dir, v), 0o755); err != nil {
			t.Fatal(err)
		}
		writePEM(t, filepath.Join(dir, v, "ca.pem"), v)
	}
	data := filepath.Join(dir, "..data")
	if err := os.Symlink("..2026_01_01_a", data); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "ca.pem")
	if err := os.Symlink(filepath.Join("..data", "ca.pem"), live); err != nil {
		t.Fatal(err)
	}
	unreadable, err := filepath.EvalSymlinks(filepath.Join(dir, "..2026_01_01_b"))
	if err != nil {
		t.Fatal(err)
	}

	pat, _ := fileglob.Compile(live)
	src := New(Options{
		Name:           "x",
		Patterns:       []fileglob.Pattern{pat},
		Formats:        []cert.FormatParser{pem.New()},
		FollowSymlinks: true,
		SkipUnchanged:  true,
		Jitter:         0,
		Reader:         failUnderReader{prefix: unreadable},
	}, nopLogger())

	sink1 := &fakeSink{}
	src.runOnce(context.Background(), sink1, true)
	if len(sink1.upsert) != 1 || sink1.upsert[0].HasFatalError() {
		t.Fatalf("A: want 1 good upsert, got %v", sink1.upsert)
	}

	swapSymlinkAtomic(t, data, "..2026_01_01_b")
	sink2 := &fakeSink{}
	src.runOnce(context.Background(), sink2, false)
	if len(sink2.upsert) != 1 || !sink2.upsert[0].HasFatalError() {
		t.Fatalf("B: want 1 error upsert, got %v", sink2.upsert)
	}

	swapSymlinkAtomic(t, data, "..2026_01_01_a")
	sink3 := &fakeSink{}
	src.runOnce(context.Background(), sink3, false)
	if len(sink3.upsert) != 1 || sink3.upsert[0].HasFatalError() {
		t.Fatalf("back to A: want 1 good upsert, got %d", len(sink3.upsert))
	}
}

// toggleReader reads from disk unless fail is set, in which case every read
// fails with a permission error while Stat still succeeds.
type toggleReader struct{ fail bool }

func (r *toggleReader) Read(p string) ([]byte, error) {
	if r.fail {
		return nil, fs.ErrPermission
	}
	return os.ReadFile(p)
}

func TestHealthTracksReadsAcrossWalks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cert.pem")
	writePEM(t, p, "test")
	reader := &toggleReader{fail: true}
	var ready []bool
	var health []bool
	src := New(Options{
		Name: "files", Patterns: []fileglob.Pattern{fileglob.MustCompile(p)},
		Formats: []cert.FormatParser{pem.New()}, Reader: reader, SkipUnchanged: true,
		OnReady:  func(ok bool) { ready = append(ready, ok) },
		OnHealth: func(up bool) { health = append(health, up) },
	}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(t.Context(), sink, true)
	reader.fail = false
	src.runOnce(t.Context(), sink, false)
	src.runOnce(t.Context(), sink, false) // Cache hit.
	if err := os.WriteFile(p, []byte("bad certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	src.runOnce(t.Context(), sink, false)
	if !sink.upsert[len(sink.upsert)-1].HasFatalError() {
		t.Fatal("expected a certificate parse error")
	}
	reader.fail = true
	src.opts.SkipUnchanged = false
	src.runOnce(t.Context(), sink, false)
	if !slices.Equal(ready, []bool{true}) || !slices.Equal(health, []bool{false, true, true, true, false}) {
		t.Fatalf("ready = %v, health = %v", ready, health)
	}
}

// TestReadErrorBundleDeletedWithPath covers a path whose last read failed:
// its error bundle must be deleted once the path disappears, like any
// parsed bundle, whether or not an earlier read succeeded.
func TestReadErrorBundleDeletedWithPath(t *testing.T) {
	cases := []struct {
		name         string
		readableOnce bool
	}{
		{name: "never readable"},
		{name: "readable, then unreadable", readableOnce: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "ca.pem")
			writePEM(t, p, "v1")

			reader := &toggleReader{fail: !tc.readableOnce}
			pat, _ := fileglob.Compile(p)
			src := New(Options{
				Name:          "x",
				Patterns:      []fileglob.Pattern{pat},
				Formats:       []cert.FormatParser{pem.New()},
				Reader:        reader,
				SkipUnchanged: true,
				Jitter:        0,
			}, nopLogger())

			src.runOnce(context.Background(), &fakeSink{}, true)
			if tc.readableOnce {
				// Rewrite so the next poll reads again, and fail that read.
				if !fsHasSubSecondMtime(t, dir) {
					time.Sleep(1100 * time.Millisecond)
				}
				writePEM(t, p, "v2")
				reader.fail = true
				sink := &fakeSink{}
				src.runOnce(context.Background(), sink, false)
				if len(sink.upsert) != 1 || len(sink.upsert[0].Errors) != 1 {
					t.Fatalf("unreadable file: want 1 error bundle, got %+v", sink.upsert)
				}
			}

			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			sink := &fakeSink{}
			src.runOnce(context.Background(), sink, false)
			if len(sink.delete) != 1 || sink.delete[0].Location != p {
				t.Fatalf("after removal: want 1 delete for %s, got %+v", p, sink.delete)
			}
		})
	}
}

func TestParseDuration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cert.pem")
	writePEM(t, path, "leaf")
	want := map[string]uint64{cert.FormatDER: 1, cert.FormatJKS: 1, cert.FormatPKCS12: 1, cert.FormatPEM: 1}
	parsetest.Check(t, want, func(sink cert.Sink) {
		src := New(Options{
			Name: "files", Patterns: []fileglob.Pattern{fileglob.MustCompile(path)},
			Formats:       []cert.FormatParser{der.New(), jks.New(), pkcs12.New(), pem.New()},
			SkipUnchanged: true,
		}, nopLogger())
		src.runOnce(t.Context(), sink, true)  // Three failed attempts, then valid PEM.
		src.runOnce(t.Context(), sink, false) // Cache hit.
		src.opts.Reader = errReader{err: os.ErrPermission}
		src.opts.SkipUnchanged = false
		src.runOnce(t.Context(), sink, false) // Read error before parsing.
	})
}

func TestOverlappingPatternsReadOncePerPoll(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(sub, "leaf.pem")
	writePEM(t, path, "leaf")
	patterns := []fileglob.Pattern{fileglob.MustCompile(dir + "/**/*.pem"), fileglob.MustCompile(sub + "/*.pem")}
	for _, skip := range []bool{false, true} {
		reader := &toggleReader{fail: true}
		src := New(Options{
			Name: "files", Patterns: patterns, Formats: []cert.FormatParser{pem.New()},
			Reader: reader, SkipUnchanged: skip,
		}, nopLogger())
		sink := &fakeSink{}
		src.runOnce(t.Context(), sink, true)
		if len(sink.upsert) != 1 || !sink.upsert[0].HasFatalError() {
			t.Fatalf("skipUnchanged=%v: want one read failure, got %+v", skip, sink.upsert)
		}
		reader.fail = false
		src.runOnce(t.Context(), sink, false)
		if len(sink.upsert) != 2 || len(sink.upsert[1].Items) != 1 {
			t.Fatalf("skipUnchanged=%v: want one recovered file, got %+v", skip, sink.upsert)
		}
	}
}

func TestMultiFormatKeystorePassphrase(t *testing.T) {
	ca, _, err := scenarios.Selfsigned(scenarios.CertSpec{CN: "test CA", Algo: scenarios.AlgoECDSAP256, IsCA: true})
	if err != nil {
		t.Fatal(err)
	}
	const phrase = "test fixture"
	store, err := scenarios.EncodeJKSTrustStore([]*x509.Certificate{ca}, phrase)
	if err != nil {
		t.Fatal(err)
	}
	p12, err := scenarios.EncodePKCS12TrustStore([]*x509.Certificate{ca}, phrase)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		data    []byte
		want    string
		formats []cert.FormatParser
	}{
		{"JKS first", store, cert.FormatJKS, []cert.FormatParser{jks.New(), pem.New()}},
		{"JKS middle", store, cert.FormatJKS, []cert.FormatParser{der.New(), jks.New(), pkcs12.New()}},
		{"JKS last", store, cert.FormatJKS, []cert.FormatParser{pem.New(), jks.New()}},
		{"PKCS12 first", p12, cert.FormatPKCS12, []cert.FormatParser{pkcs12.New(), jks.New()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "store")
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			opts := Options{
				Name: "files", Patterns: []fileglob.Pattern{fileglob.MustCompile(p)},
				Formats: tc.formats,
				ParseOpts: cert.ParseOptions{
					JksPassphrase: "incorrect", JksTryEmpty: true,
					Pkcs12Passphrase: "incorrect", Pkcs12TryEmpty: true,
				},
			}
			sink := &fakeSink{}
			New(opts, nopLogger()).runOnce(t.Context(), sink, true)
			// The registry needs both the format and the reason to increment the alert counter.
			if len(sink.upsert) != 1 || sink.upsert[0].Source.Format != tc.want ||
				len(sink.upsert[0].Errors) != 1 || sink.upsert[0].Errors[0].Reason != cert.ReasonBadPassphrase {
				t.Fatalf("expected one %s passphrase failure", tc.want)
			}
			opts.ParseOpts.JksPassphrase = phrase
			opts.ParseOpts.Pkcs12Passphrase = phrase
			New(opts, nopLogger()).runOnce(t.Context(), sink, true)
			if len(sink.upsert) != 2 || len(sink.upsert[1].Items) != 1 ||
				!sink.upsert[1].Items[0].Cert.Equal(ca) || len(sink.upsert[1].Errors) != 0 {
				t.Fatal("expected the test CA with the correct passphrase")
			}
		})
	}
}

func TestMultiFormatCRL(t *testing.T) {
	now := time.Now()
	crl, err := scenarios.MakeCRL(scenarios.CRLSpec{IssuerCN: "test CA", Number: 1, ThisUpdate: now, NextUpdate: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "test.crl")
	if err := os.WriteFile(p, crl.Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := Options{
		Name: "files", Patterns: []fileglob.Pattern{fileglob.MustCompile(p)},
		Formats: []cert.FormatParser{pem.New(), der.New(), jks.New()},
	}
	parsetest.Check(t, map[string]uint64{cert.FormatPEM: 1, cert.FormatDER: 1}, func(sink cert.Sink) {
		New(opts, nopLogger()).runOnce(t.Context(), sink, true)
	})
	sink := &fakeSink{}
	New(opts, nopLogger()).runOnce(t.Context(), sink, true)
	if len(sink.upsert) != 1 || len(sink.upsert[0].RevocationItems) != 1 || len(sink.upsert[0].Errors) != 0 {
		t.Fatal("expected one CRL without fallback errors")
	}
}

func TestMultiFormatMalformedPEM(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cert.pem")
	writePEM(t, p, "leaf")
	good, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	bad := []byte("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n")
	for _, tc := range []struct {
		name       string
		data       []byte
		wantItems  int
		wantErrors int
	}{
		{"invalid block only", bad, 0, 1},
		{"two invalid blocks", append(bad, bad...), 0, 2},
		{"valid leaf after invalid block", append(bad, good...), 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			opts := Options{
				Name: "files", Patterns: []fileglob.Pattern{fileglob.MustCompile(p)},
				Formats: []cert.FormatParser{pem.New(), der.New()},
			}
			want := map[string]uint64{cert.FormatPEM: 1}
			if tc.wantItems == 0 {
				want[cert.FormatDER] = 1
			}
			parsetest.Check(t, want, func(sink cert.Sink) {
				New(opts, nopLogger()).runOnce(t.Context(), sink, true)
			})
			sink := &fakeSink{}
			New(opts, nopLogger()).runOnce(t.Context(), sink, true)
			if len(sink.upsert) != 1 {
				t.Fatalf("got %d published bundles", len(sink.upsert))
			}
			b := sink.upsert[0]
			if b.Source.Format != cert.FormatPEM || len(b.Items) != tc.wantItems || len(b.Errors) != tc.wantErrors {
				t.Fatalf("expected the PEM diagnosis, got %+v", b)
			}
			for i, e := range b.Errors {
				if e.Index != i || e.Reason != cert.ReasonBadPEM {
					t.Fatalf("expected malformed PEM block %d, got %+v", i, e)
				}
			}
		})
	}
}

func TestMultiFormatReplacement(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cert")
	writePEM(t, p, "original")
	src := New(Options{
		Name: "files", Patterns: []fileglob.Pattern{fileglob.MustCompile(p)},
		Formats: []cert.FormatParser{pem.New(), der.New()}, SkipUnchanged: true,
	}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(t.Context(), sink, true)
	if len(sink.upsert) != 1 || len(sink.upsert[0].Items) != 1 {
		t.Fatal("expected the original certificate")
	}
	certDER := sink.upsert[0].Items[0].Cert.Raw
	if err := os.WriteFile(p, []byte("unparseable"), 0o600); err != nil {
		t.Fatal(err)
	}
	src.runOnce(t.Context(), sink, false)
	if len(sink.upsert) != 2 || !sink.upsert[1].HasFatalError() || sink.upsert[1].Source.Location != p {
		t.Fatal("all formats failed without replacing the old certificate")
	}
	if err := os.WriteFile(p, certDER, 0o600); err != nil {
		t.Fatal(err)
	}
	src.runOnce(t.Context(), sink, false)
	if len(sink.upsert) != 3 || len(sink.upsert[2].Items) != 1 || sink.upsert[2].Source.Format != cert.FormatDER {
		t.Fatal("expected a successful fallback to DER")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	src.runOnce(t.Context(), sink, false)
	if len(sink.delete) != 1 || sink.delete[0].Format != cert.FormatDER {
		t.Fatalf("unexpected deletes: %v", sink.delete)
	}
}

func TestWalkFailureTrackedUntilDisappearance(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	writePEM(t, target, "original")
	link := filepath.Join(dir, "cert.pem")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	src := New(Options{
		Name: "files", Patterns: []fileglob.Pattern{fileglob.MustCompile(link)},
		Formats: []cert.FormatParser{pem.New()}, FollowSymlinks: true, SkipUnchanged: true,
	}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(t.Context(), sink, true)
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	src.runOnce(t.Context(), sink, false)
	if len(sink.upsert) != 2 || !sink.upsert[1].HasFatalError() || len(sink.delete) != 0 {
		t.Fatalf("broken link: upserts=%d deletes=%v", len(sink.upsert), sink.delete)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	src.runOnce(t.Context(), sink, false)
	if len(sink.delete) != 1 || sink.delete[0].Location != link {
		t.Fatalf("expected deletion of broken link, got %v", sink.delete)
	}
}
