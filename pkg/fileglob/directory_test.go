package fileglob

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestDirectoryAliases(t *testing.T) {
	root := filepath.ToSlash(t.TempDir())
	if err := os.Mkdir(root+"/real", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/real/leaf.pem", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The alias sorts before the real directory. Its target also has a
	// link back to the static prefix under a different name. Detecting
	// this cycle requires comparing directory identities.
	if err := os.Symlink("real", root+"/alias"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", root+"/start"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../start", root+"/real/back"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		pattern string
		follow  bool
		want    []string
	}{
		{"/**/real/*.pem", true, []string{"/real/leaf.pem"}},
		{"/**/alias/*.pem", true, []string{"/alias/leaf.pem"}},
		{"/**/*.pem", true, []string{"/alias/leaf.pem", "/real/leaf.pem"}},
		{"/**/*.pem", false, []string{"/real/leaf.pem"}},
	} {
		entries, errs := collect(Walk(t.Context(), Options{
			Includes: compileMany(t, root+tc.pattern), FollowSymlinkDirs: tc.follow,
		}))
		var got []string
		for _, entry := range entries {
			got = append(got, strings.TrimPrefix(entry.Path, root))
		}
		if len(errs) != 0 || !slices.Equal(got, tc.want) {
			t.Errorf("%s follow=%t: got %v, errors %v, want %v", tc.pattern, tc.follow, got, errs, tc.want)
		}
	}
}

func TestUnmappedLinkTargets(t *testing.T) {
	root := filepath.ToSlash(t.TempDir())
	for _, dir := range []string{"versions/v2", "versions/store", "store"} {
		if err := os.MkdirAll(root+"/"+dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Lexically cancelling current/.. would pick a different, readable file.
	for _, dir := range []string{"versions/store", "store"} {
		if err := os.WriteFile(root+"/"+dir+"/leaf.pem", []byte(dir), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("leaf.pem", root+"/"+dir+"/alias.pem"); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"current":       "versions/v2",
		"picked":        "current/../store",
		"relative.link": "current/../store/leaf.pem",
		"absolute.link": root + "/current/../store/leaf.pem",
	} {
		if err := os.Symlink(target, root+"/"+link); err != nil {
			t.Fatal(err)
		}
	}
	entries, errs := collect(Walk(t.Context(), Options{
		Includes:       compileMany(t, root+"/*.link", root+"/pick*/*.pem"),
		FollowSymlinks: true, FollowSymlinkDirs: true,
	}))
	if len(errs) != 0 || len(entries) != 4 {
		t.Fatalf("want four paths, got %+v and errors %v", entries, errs)
	}
	for _, entry := range entries {
		info, err := os.Stat(entry.Path)
		if err != nil || !os.SameFile(info, entry.Target) {
			t.Errorf("%s: wrong file identity for %s, error %v", entry.Path, entry.LinkTo, err)
		}
		data, err := os.ReadFile(entry.LinkTo)
		if err != nil || string(data) != "versions/store" {
			t.Errorf("%s: read %q from %s, error %v", entry.Path, data, entry.LinkTo, err)
		}
	}
}

func TestUnmappedBrokenLinkTargets(t *testing.T) {
	for _, target := range []string{"leaf.pem/", "leaf.pem/.", "missing/../leaf.pem", "leaf.pem/../leaf.pem"} {
		root := filepath.ToSlash(t.TempDir())
		if err := os.WriteFile(root+"/leaf.pem", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		link := root + "/broken"
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		entries, errs := collect(Walk(t.Context(), Options{
			Includes: compileMany(t, link), FollowSymlinks: true,
		}))
		if len(entries) != 0 || len(errs) != 1 || errs[0].Path != link || errs[0].Reason != "broken_symlink" {
			t.Errorf("target %q: want broken_symlink, got %+v and errors %v", target, entries, errs)
		}
	}
}

type cycleFS struct {
	*fakeFS
	reads int
}

func (f *cycleFS) ReadDir(name string) ([]fs.DirEntry, error) {
	f.reads++
	if f.reads > 2 {
		return nil, errors.New("walk revisited an ancestor")
	}
	return f.fakeFS.ReadDir(name)
}

func TestDirectoryCycleWithoutInodes(t *testing.T) {
	// Bound the fixture's reads so a regression fails even at MaxDepth=0.
	fsys := &cycleFS{fakeFS: &fakeFS{
		tree:    fstest.MapFS{"watch/sub/back": {}, "watch/sub/leaf.pem": {}},
		symlink: map[string]string{"/watch/sub/back": ".."},
	}}
	entries, errs := collect(Walk(t.Context(), Options{
		Includes: compileMany(t, "/watch/**/*.pem"), FS: fsys, FollowSymlinkDirs: true,
	}))
	if len(errs) != 0 || len(entries) != 1 || entries[0].Path != "/watch/sub/leaf.pem" {
		t.Fatalf("want only the original file, got %+v and errors %v", entries, errs)
	}
}

func TestMappedDirectoryAlias(t *testing.T) {
	fsys := &fakeFS{
		tree: fstest.MapFS{
			"watch/current":                {},
			"mnt/pki/sub/leaf.pem":         {},
			"mnt/pki/sub/deeper/other.pem": {},
			"mnt/pki/sub/ignore.pem":       {},
			"mnt/pki/sub/link.pem":         {},
		},
		symlink: map[string]string{
			"/watch/current":        "/host/pki/sub",
			"/mnt/pki/sub/link.pem": "leaf.pem",
		},
	}
	opts := Options{
		Includes: compileMany(t, "/watch/**/*.pem"), Excludes: compileMany(t, "/watch/current/ignore.pem"),
		FS: fsys, FollowSymlinkDirs: true, FollowSymlinks: true, MaxDepth: 1,
		PathMappings: []PathMapping{{From: "/host", To: "/mnt"}},
	}
	entries, errs := collect(Walk(t.Context(), opts))
	if len(errs) != 0 || len(entries) != 2 {
		t.Fatalf("want two files through the mapped directory, got %+v and errors %v", entries, errs)
	}
	for i, name := range []string{"leaf.pem", "link.pem"} {
		e := entries[i]
		if e.Path != "/watch/current/"+name || e.LinkTo != "/mnt/pki/sub/leaf.pem" {
			t.Errorf("unexpected entry for %s: %+v", name, e)
		}
	}
}
