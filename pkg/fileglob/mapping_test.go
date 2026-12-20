package fileglob

import (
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

func TestMappingScopeBoundaries(t *testing.T) {
	w := walker{opts: Options{PathMappings: []PathMapping{{From: "/host", To: "/mnt/pki"}, {}}}}
	if !w.inAllowedScope("/mnt/pki") || w.inAllowedScope("/mnt/pki-old/ca.pem") || w.inAllowedScope("/ca.pem") {
		t.Fatal("only the configured mount and its descendants should be in scope")
	}
}
