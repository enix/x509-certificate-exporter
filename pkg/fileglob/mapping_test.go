package fileglob

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestSymlinkRootMappings(t *testing.T) {
	root := PathMapping{From: "/", To: "/mnt/host"}
	pki := PathMapping{From: "/var/pki/", To: "/mnt/pki/"}
	for _, tc := range []struct {
		name     string
		mappings []PathMapping
		target   string
		want     string
	}{
		{"host root", []PathMapping{root}, "/var/ca.pem", "/mnt/host/var/ca.pem"},
		{"local root", []PathMapping{{From: "/host", To: "/"}}, "/host/var/ca.pem", "/var/ca.pem"},
		{"specific mount", []PathMapping{root, pki}, "/var/pki/ca.pem", "/mnt/pki/ca.pem"},
		{"component boundary", []PathMapping{pki, root}, "/var/pki-old/ca.pem", "/mnt/host/var/pki-old/ca.pem"},
		{"clean before choosing", []PathMapping{root, pki}, "/var/./pki/ca.pem", "/mnt/pki/ca.pem"},
		{"projected host path", []PathMapping{root, pki}, "/var/./pki//..data/ca.pem", "/mnt/pki/..data/ca.pem"},
		{"projected local path", []PathMapping{pki}, "/mnt/./pki//..data/ca.pem", "/mnt/pki/..data/ca.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const link = "/mnt/current.pem"
			fsys := &fakeFS{
				tree: fstest.MapFS{
					"mnt/current.pem":                {},
					strings.TrimPrefix(tc.want, "/"): {},
				},
				symlink: map[string]string{link: tc.target},
			}
			entries, errs := collect(Walk(t.Context(), Options{
				Includes:       compileMany(t, link),
				FollowSymlinks: true,
				FS:             fsys,
				PathMappings:   tc.mappings,
			}))
			if len(errs) != 0 || len(entries) != 1 || entries[0].Path != link || entries[0].LinkTo != tc.want {
				t.Fatalf("want %s -> %s, got %+v and errors %v", link, tc.want, entries, errs)
			}
		})
	}
}

func TestMappedLinkChains(t *testing.T) {
	const watched = "/watch/current.pem"
	for _, tc := range []struct {
		name, first, second, wantPath, wantReason string
	}{
		{"relative file", "/host/next", "leaf.pem", "/mnt/leaf.pem", ""},
		{"second mount", "/host/next", "/other/leaf.pem", "/mnt2/leaf.pem", ""},
		{"directory component", "/host/next/leaf.pem", "v2", "/mnt/v2/leaf.pem", ""},
		{"directory alias", "/host/next", "v2", "/mnt/v2/leaf.pem", ""},
		{"unmapped target", "/host/next", "/unmapped", "", "out_of_scope_symlink"},
		{"unmapped directory", "/host/next/leaf.pem", "/unmapped", "", "out_of_scope_symlink"},
		{"missing target", "/host/next", "missing.pem", "", "broken_symlink"},
		{"trailing slash", "/host/next", "leaf.pem/", "", "broken_symlink"},
		{"absolute trailing slash", "/host/next", "/other/leaf.pem/", "", "broken_symlink"},
		{"directory required through link", "/host/next/", "leaf.pem", "", "broken_symlink"},
		{"trailing dot", "/host/next", "leaf.pem/.", "", "broken_symlink"},
		{"link cycle", "/host/next", "next", "", "broken_symlink"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := &fakeFS{
				tree: fstest.MapFS{
					"watch/current.pem": {},
					"mnt/next":          {},
					"mnt/leaf.pem":      {},
					"mnt2/leaf.pem":     {},
					"mnt/v2/leaf.pem":   {},
				},
				symlink: map[string]string{watched: tc.first, "/mnt/next": tc.second},
			}
			entries, errs := collect(Walk(t.Context(), Options{
				Includes: compileMany(t, "/watch/**/*.pem"), FS: fsys,
				FollowSymlinks: true, FollowSymlinkDirs: true,
				PathMappings: []PathMapping{{From: "/host", To: "/mnt"}, {From: "/other", To: "/mnt2"}},
			}))
			if tc.wantReason != "" {
				if len(entries) != 0 || len(errs) != 1 || errs[0].Path != watched || errs[0].Reason != tc.wantReason {
					t.Fatalf("want %s for %s, got %+v and errors %v", tc.wantReason, watched, entries, errs)
				}
				return
			}
			want := watched
			if tc.name == "directory alias" {
				want += "/leaf.pem"
			}
			if len(errs) != 0 || len(entries) != 1 || entries[0].Path != want || entries[0].LinkTo != tc.wantPath {
				t.Fatalf("want %s -> %s, got %+v and errors %v", want, tc.wantPath, entries, errs)
			}
		})
	}
}

func TestRelativeMountRoot(t *testing.T) {
	dir := filepath.ToSlash(t.TempDir())
	t.Chdir(dir)
	if err := os.WriteFile("ca.pem", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/host/ca.pem", "current.pem"); err != nil {
		t.Fatal(err)
	}
	mappings := []PathMapping{{From: "/host", To: "."}}
	entries, errs := collect(Walk(t.Context(), Options{
		Includes: compileMany(t, "current.pem"), FollowSymlinks: true, PathMappings: mappings,
	}))
	if len(errs) != 0 || len(entries) != 1 || entries[0].Path != "current.pem" || entries[0].LinkTo != dir+"/ca.pem" {
		t.Fatalf("want relative label and absolute read path, got %+v and errors %v", entries, errs)
	}
	mounts := NewMounts(mappings)
	f, err := mounts.Open(entries[0].LinkTo)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// A changed link may be rejected by the anchored open itself.
	if err := os.Symlink(dir+"/ca.pem", "changed"); err != nil {
		t.Fatal(err)
	}
	_, err = (osFS{mounts: mounts}).ReadDir("changed")
	if !errors.Is(err, ErrOutsideMounts) || walkFailure("changed", err, false).Err.Reason != "out_of_scope_symlink" {
		t.Fatalf("unexpected anchored read error: %v", err)
	}
}

func TestRelativePatternWithAbsoluteMount(t *testing.T) {
	dir := filepath.ToSlash(t.TempDir())
	t.Chdir(dir)
	if err := os.MkdirAll("pki/release", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("pki/release/leaf.pem", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("release/leaf.pem", "pki/link.pem"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/host/release", "pki/current"); err != nil {
		t.Fatal(err)
	}
	mappings := []PathMapping{{From: "/host", To: dir + "/pki"}}
	entries, errs := collect(Walk(t.Context(), Options{
		Includes: compileMany(t, "pki/link.pem", "pki/current/*.pem"), FollowSymlinks: true, PathMappings: mappings,
	}))
	if len(entries) != 2 || len(errs) != 0 {
		t.Fatalf("want two paths, got %+v and errors %v", entries, errs)
	}
	for i, watched := range []string{"pki/link.pem", "pki/current/leaf.pem"} {
		if entries[i].Path != watched || entries[i].LinkTo != dir+"/pki/release/leaf.pem" {
			t.Errorf("want %s through the mount, got %+v", watched, entries[i])
		}
	}
}

type countingWalkFS struct {
	*fakeFS
	stats int
}

func (f *countingWalkFS) Lstat(name string) (fs.FileInfo, error) {
	f.stats++
	return f.fakeFS.Lstat(name)
}

func TestMappedParentKeepsResolvedPrefix(t *testing.T) {
	const depth = 200
	prefix := "mnt/" + strings.Repeat("d/", depth)
	target := "/" + prefix + strings.Repeat("x/../", depth) + "leaf.pem"
	fsys := &countingWalkFS{fakeFS: &fakeFS{tree: fstest.MapFS{
		prefix + "x/file":   {},
		prefix + "leaf.pem": {},
	}}}
	mappings := []PathMapping{{From: "/host", To: "/mnt"}, {From: "/host/nested", To: "/another"}}
	for n := 1; n <= len(mappings); n++ {
		fsys.stats = 0
		w := walker{fsys: fsys, mounts: NewMounts(mappings[:n])}
		got, _, err := w.resolveMapped(target)
		if err != nil || got != "/"+prefix+"leaf.pem" {
			t.Fatalf("resolved to %q, err=%v", got, err)
		}
		// Each d and x must be checked once, followed by the leaf.
		if want := depth*2 + 1; fsys.stats != want {
			t.Fatalf("%d mounts: got %d Lstat calls, want %d", n, fsys.stats, want)
		}
	}
}

func TestRelativeLinksAcrossMounts(t *testing.T) {
	const watched = "/mnt/live/example/link.pem"
	for _, tc := range []struct {
		target, want, reason string
	}{
		{"../../archive/example/leaf.pem", "/other/archive/example/leaf.pem", ""},
		{"../../archive/example/current/../leaf.pem", "/other/archive/example/rev/leaf.pem", ""},
		{"sub/../../../archive/example/leaf.pem", "/other/archive/example/leaf.pem", ""},
		{"../../live/example/own.pem", "/mnt/live/example/own.pem", ""},
		{"../../archive/example/leaf.pem/", "", "broken_symlink"},
		{"../../archive/example/missing/../leaf.pem", "", "broken_symlink"},
		// Neither a local sibling nor a nested mount supplies a file
		// from an unrelated host directory.
		{"../../neighbor/leaf.pem", "", "out_of_scope_symlink"},
		{"sub/../../../neighbor/leaf.pem", "", "out_of_scope_symlink"},
		{"nested/leaf.pem", "", "out_of_scope_symlink"},
		{"sub/../nested/leaf.pem", "", "out_of_scope_symlink"},
		{"here/nested/leaf.pem", "", "out_of_scope_symlink"},
	} {
		t.Run(tc.target, func(t *testing.T) {
			fsys := &fakeFS{
				tree: fstest.MapFS{
					"mnt/live/example/link.pem":          {},
					"mnt/live/example/here":              {},
					"mnt/live/example/sub/file":          {},
					"mnt/live/example/own.pem":           {},
					"mnt/live/example/nested/leaf.pem":   {},
					"mnt/neighbor/leaf.pem":              {},
					"other/archive/example/leaf.pem":     {},
					"other/archive/example/current":      {},
					"other/archive/example/rev/v2/file":  {},
					"other/archive/example/rev/leaf.pem": {},
				},
				symlink: map[string]string{watched: tc.target, "/other/archive/example/current": "rev/v2", "/mnt/live/example/here": "."},
			}
			entries, errs := collect(Walk(t.Context(), Options{
				Includes: compileMany(t, watched), FollowSymlinks: true, FS: fsys,
				PathMappings: []PathMapping{
					{From: "/pki/live", To: "/first/live"},
					{From: "/pki/live", To: "/mnt/live"},
					{From: "/pki/archive", To: "/other/archive"},
					{From: "/elsewhere", To: "/mnt/neighbor"},
					{From: "/different", To: "/mnt/live/example/nested"},
				},
			}))
			if tc.reason != "" {
				if len(entries) != 0 || len(errs) != 1 || errs[0].Reason != tc.reason {
					t.Fatalf("want %s, got %+v and errors %v", tc.reason, entries, errs)
				}
				return
			}
			if len(errs) != 0 || len(entries) != 1 || entries[0].Path != watched || entries[0].LinkTo != tc.want {
				t.Fatalf("want %s -> %s, got %+v and errors %v", watched, tc.want, entries, errs)
			}
		})
	}
}

func TestMappedTargetPermissionError(t *testing.T) {
	fsys := &fakeFS{fail: map[string]error{"lstat": fs.ErrPermission}}
	mappings := []PathMapping{{From: "/host", To: "/mnt"}}
	w := walker{fsys: fsys, opts: Options{PathMappings: mappings}, mounts: NewMounts(mappings)}
	_, _, err := w.resolveTarget("/watch/current.pem", "/host/ca.pem")
	if err == nil || walkFailure("/watch/current.pem", err, true).Err.Reason != "permission_denied" {
		t.Fatalf("expected permission_denied, got %v", err)
	}
}

func TestMappingScopeBoundaries(t *testing.T) {
	mounts := NewMounts([]PathMapping{{From: "/host", To: "/mnt/pki"}, {}})
	for _, name := range []string{"/mnt/pki", "/mnt/pki-old/ca.pem", "/ca.pem"} {
		if dir, _ := mounts.local.lookup(name); (dir != "") != (name == "/mnt/pki") {
			t.Errorf("unexpected mount %q for %q", dir, name)
		}
	}
}

func TestMappedDirectoryInStaticPrefix(t *testing.T) {
	const watched = "/mnt/current/leaf.pem"
	fsys := &fakeFS{
		tree: fstest.MapFS{
			"mnt/current":               {},
			"mnt/by-name":               {},
			"mnt/revisions/v1/next.pem": {},
			"mnt/revisions/leaf.pem":    {},
		},
		symlink: map[string]string{
			"/mnt/current": "/host/by-name/..",
			"/mnt/by-name": "revisions/v1",
		},
	}
	entries, errs := collect(Walk(t.Context(), Options{
		Includes: compileMany(t, "/mnt/current/*.pem"), FS: fsys,
		PathMappings: []PathMapping{{From: "/host", To: "/mnt"}},
	}))
	if len(errs) != 0 || len(entries) != 1 || entries[0].Path != watched || entries[0].LinkTo != "/mnt/revisions/leaf.pem" {
		t.Fatalf("want %s through the mapped prefix, got %+v and errors %v", watched, entries, errs)
	}
}
