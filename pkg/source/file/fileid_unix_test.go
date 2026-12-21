//go:build unix

package file

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert/pem"
	"github.com/enix/x509-certificate-exporter/v4/pkg/fileglob"
)

func TestSkipUnchangedPermissionChange(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "link.pem")
	writePEM(t, path, "ca")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, watched := range []string{path, link} {
		t.Run(filepath.Base(watched), func(t *testing.T) {
			// Simulate a non-privileged read even when the test runs as root.
			reader := &toggleReader{}
			var health []bool
			src := New(Options{
				Name: "files", Patterns: []fileglob.Pattern{fileglob.MustCompile(watched)},
				Formats: []cert.FormatParser{pem.New()}, Reader: reader,
				SkipUnchanged: true, FollowSymlinks: true,
				OnHealth: func(up bool) { health = append(health, up) },
			}, nopLogger())
			sink := &fakeSink{}
			src.runOnce(t.Context(), sink, true)
			for _, mode := range []os.FileMode{0, 0o600} {
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
				reader.fail = mode == 0
				src.runOnce(t.Context(), sink, false)
			}
			src.runOnce(t.Context(), sink, false) // Unchanged after recovery.
			if !slices.Equal(health, []bool{true, false, true, true}) || len(sink.upsert) != 3 {
				t.Fatalf("health %v, got %d upserts", health, len(sink.upsert))
			}
			if errs := sink.upsert[1].Errors; len(errs) != 1 || errs[0].Reason != cert.ReasonPermissionDenied {
				t.Errorf("expected permission_denied, got %v", errs)
			}
			if len(sink.upsert[2].Items) != 1 {
				t.Error("certificate missing after restoring access")
			}
		})
	}
}

func TestSkipUnchangedInPlaceWithPreservedMtime(t *testing.T) {
	v1, v2 := pemPairSameSize(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	mtime := time.Now().Add(-time.Hour).Truncate(time.Second)
	writeFileAt(t, path, v1, mtime)
	src := New(Options{
		Name: "files", Patterns: []fileglob.Pattern{fileglob.MustCompile(path)},
		Formats: []cert.FormatParser{pem.New()}, SkipUnchanged: true,
	}, nopLogger())
	sink := &fakeSink{}
	src.runOnce(t.Context(), sink, true)
	// Some filesystems give adjacent writes the same change timestamp.
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); ; {
		writeFileAt(t, path, v2, mtime)
		after, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fileIDOf(before).ctime != fileIDOf(after).ctime {
			break
		}
		if time.Now().After(deadline) {
			t.Skip("filesystem does not expose a distinct change timestamp")
		}
		time.Sleep(10 * time.Millisecond)
	}
	src.runOnce(t.Context(), sink, false)
	if len(sink.upsert) != 2 || sink.upsert[1].Items[0].Cert.Subject.CommonName != "v2" {
		t.Fatal("still serving the old certificate after a same-size in-place rewrite")
	}
}
