package fileglob

import (
	"io/fs"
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
