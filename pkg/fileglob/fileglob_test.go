package fileglob

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// fakeFS adapts a fstest.MapFS into our WalkFS, with optional symlink support.
type fakeFS struct {
	tree    fstest.MapFS
	symlink map[string]string // path -> target
	fail    map[string]error  // operation -> injected error
}

func (f *fakeFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if err := f.fail["readdir"]; err != nil {
		return nil, err
	}
	clean := strings.TrimPrefix(name, "/")
	if clean == "" {
		clean = "."
	}
	entries, err := f.tree.ReadDir(clean)
	if err != nil {
		return nil, err
	}
	// Patch symlink entries: report them as ModeSymlink.
	out := make([]fs.DirEntry, 0, len(entries))
	for _, e := range entries {
		full := path.Join(name, e.Name())
		if _, ok := f.symlink[full]; ok {
			out = append(out, &symlinkEntry{name: e.Name()})
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (f *fakeFS) Lstat(name string) (fs.FileInfo, error) {
	if err := f.fail["lstat"]; err != nil {
		return nil, err
	}
	if _, ok := f.symlink[name]; ok {
		return &linkInfo{name: path.Base(name)}, nil
	}
	clean := strings.TrimPrefix(name, "/")
	if clean == "" {
		clean = "."
	}
	st, err := f.tree.Stat(clean)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (f *fakeFS) Readlink(name string) (string, error) {
	if err := f.fail["readlink"]; err != nil {
		return "", err
	}
	if t, ok := f.symlink[name]; ok {
		return t, nil
	}
	return "", errors.New("not a symlink")
}

func (f *fakeFS) Stat(name string) (fs.FileInfo, error) {
	if err := f.fail["stat"]; err != nil {
		return nil, err
	}
	clean := strings.TrimPrefix(name, "/")
	if clean == "" {
		clean = "."
	}
	return f.tree.Stat(clean)
}

type symlinkEntry struct{ name string }

func (s *symlinkEntry) Name() string               { return s.name }
func (s *symlinkEntry) IsDir() bool                { return false }
func (s *symlinkEntry) Type() fs.FileMode          { return fs.ModeSymlink }
func (s *symlinkEntry) Info() (fs.FileInfo, error) { return &linkInfo{name: s.name}, nil }

type linkInfo struct{ name string }

func (l *linkInfo) Name() string       { return l.name }
func (l *linkInfo) Size() int64        { return 0 }
func (l *linkInfo) Mode() fs.FileMode  { return 0o777 | fs.ModeSymlink }
func (l *linkInfo) ModTime() time.Time { return time.Time{} }
func (l *linkInfo) IsDir() bool        { return false }
func (l *linkInfo) Sys() any           { return nil }

func compileMany(t *testing.T, pats ...string) []Pattern {
	t.Helper()
	out := make([]Pattern, 0, len(pats))
	for _, p := range pats {
		c, err := Compile(p)
		if err != nil {
			t.Fatalf("compile %q: %v", p, err)
		}
		out = append(out, c)
	}
	return out
}

func collect(ch <-chan Result) (entries []Entry, errs []*Error) {
	for r := range ch {
		if r.Err != nil {
			errs = append(errs, r.Err)
		} else {
			entries = append(entries, r.Entry)
		}
	}
	return
}

func TestCompileErrors(t *testing.T) {
	cases := []string{
		"",
		"foo/{a,b}",
		`foo\bar`,
		"foo/[abc",      // unterminated class
		"foo/[]",        // empty class
		"foo/[z-a]",     // inverted range
		"foo/[ê-è]",     // inverted multibyte range
		"foo/**bar/baz", // ** not whole segment
		"foo/bar**",     // ** not whole segment
	}
	for _, p := range cases {
		if _, err := Compile(p); err == nil {
			t.Errorf("expected error for %q", p)
		}
	}
}

func TestCompileSuccess(t *testing.T) {
	for _, p := range []string{
		"/etc/x.pem",
		"/etc/**/*.pem",
		"/etc/?.pem",
		"/etc/[a-z].pem",
		"/etc/[!0-9].pem",
		"relative/*",
	} {
		if _, err := Compile(p); err != nil {
			t.Errorf("unexpected err for %q: %v", p, err)
		}
	}
}

func TestPatternMatch(t *testing.T) {
	cases := []struct {
		pat  string
		path string
		want bool
	}{
		{"/etc/x.pem", "/etc/x.pem", true},
		{"/etc/x.pem", "/etc/y.pem", false},
		{"/etc/*.pem", "/etc/x.pem", true},
		{"/etc/*.pem", "/etc/sub/x.pem", false},
		{"/etc/**/*.pem", "/etc/x.pem", true},
		{"/etc/**/*.pem", "/etc/a/b/x.pem", true},
		{"/etc/**/*.pem", "/etc/a/b/x.crt", false},
		{"/etc/?.pem", "/etc/a.pem", true},
		{"/etc/?.pem", "/etc/ab.pem", false},
		{"/etc/[a-c].pem", "/etc/b.pem", true},
		{"/etc/[a-c].pem", "/etc/d.pem", false},
		{"/etc/[!a-c].pem", "/etc/d.pem", true},
		{"/etc/[!a-c].pem", "/etc/a.pem", false},
		{"/etc/?.pem", "/etc/é.pem", true},
		{"/etc/??.pem", "/etc/é.pem", false},
		{"/etc/[é].pem", "/etc/é.pem", true},
		{"/etc/[è-ê].pem", "/etc/é.pem", true},
		{"/etc/[!è-ê].pem", "/etc/é.pem", false},
		{"/etc/[!a].pem", "/etc/é.pem", true},
		{"/etc/*[α-ω]?.pem", "/etc/cléλ🔑.pem", true},
		{"/etc/*??.pem", "/etc/🔑.pem", false},
		// A non-UTF-8 byte is one character, distinct from other invalid
		// bytes and from the actual Unicode replacement character.
		{"/etc/?.pem", "/etc/\xff.pem", true},
		{"/etc/[\xff].pem", "/etc/\xff.pem", true},
		{"/etc/[\xff].pem", "/etc/\xfe.pem", false},
		{"/etc/[\xff].pem", "/etc/\uFFFD.pem", false},
		{"/etc/*[\xa9].pem", "/etc/é.pem", false},
		{"/etc/\xc3?.pem", "/etc/é.pem", false},
		{"/etc/\xc3?.pem", "/etc/\xc3x.pem", true},
		{"/a/b", "/a/b/", true},
		{"/a/**", "/a", true},
		{"/a/**", "/a/x/y", true},
		// The static prefix must end on a segment boundary.
		{"/etc/ssl/*/*.pem", "/etc/sslfoo/x.pem", false},
		{"/etc/ssl/certs/**", "/etc/ssl/certsold/x.pem", false},
		{"/etc/ssl/certs/*.pem", "/etc/ssl/certs.pem", false},
		{"/**/*.pem", "/etc/x.pem", true},
		{"/*.pem", "/x.pem", true},
		{"/*.pem", "x.pem", false},
		{"/**/*.pem", "etc/x.pem", false},
		{"/**", "/", true},
		{"/**", "", false},
		{"**/archive/**", "/etc/archive/x.pem", true},
		// Same boundary for a pattern with no glob at all, and for a
		// relative one.
		{"/a/b", "/ab", false},
		{"certs/**", "certsold/x.pem", false},
		{"certs/**", "certs/x.pem", true},
	}
	for _, c := range cases {
		t.Run(c.pat+"#"+c.path, func(t *testing.T) {
			p := MustCompile(c.pat)
			if got := p.Match(c.path); got != c.want {
				t.Errorf("Match(%q) on %q: got %v want %v", c.path, c.pat, got, c.want)
			}
		})
	}
}

func TestWalkBasic(t *testing.T) {
	tree := fstest.MapFS{
		"etc/kubernetes/pki/ca.crt":        {Data: []byte("ca")},
		"etc/kubernetes/pki/apiserver.crt": {Data: []byte("apiserver")},
		"etc/kubernetes/pki/apiserver.key": {Data: []byte("k")},
		"etc/kubernetes/pki/etcd/peer.crt": {Data: []byte("peer")},
		"etc/other/junk.txt":               {Data: []byte("x")},
	}
	fsys := &fakeFS{tree: tree, symlink: map[string]string{}}
	pats := compileMany(t, "/etc/kubernetes/pki/**/*.crt")
	res := Walk(context.Background(), Options{Includes: pats, FS: fsys})
	entries, errs := collect(res)
	if len(errs) != 0 {
		t.Fatalf("unexpected errs: %v", errs)
	}
	if len(entries) != 3 {
		t.Fatalf("want 3 entries, got %d: %+v", len(entries), entries)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Path, ".crt") {
			t.Errorf("non-.crt leaked: %s", e.Path)
		}
	}
}

func TestWalkOverlappingIncludes(t *testing.T) {
	opts := Options{
		Includes: compileMany(t, "/a/**/*.pem", "/a/sub/*.pem", "/a/sub/x.pem"),
		FS:       &fakeFS{tree: fstest.MapFS{"a/sub/x.pem": {}, "a/sub/y.pem": {}}},
	}
	for range 2 {
		entries, errs := collect(Walk(t.Context(), opts))
		if len(errs) != 0 || len(entries) != 2 || entries[0].Path != "/a/sub/x.pem" || entries[1].Path != "/a/sub/y.pem" {
			t.Fatalf("want each path once per walk, got %+v and errors %v", entries, errs)
		}
	}
}

func TestWalkOverlappingMounts(t *testing.T) {
	// The same host file is visible under two distinct mount points.
	// Other files may have the same contents or even share an inode.
	same := &fstest.MapFile{Data: []byte("same")}
	tree := fstest.MapFS{
		"mnt/dir/a/sub/x.pem":  same,
		"mnt/file/a/sub/x.pem": same,
		"mnt/file/a/sub/y.pem": same,
		"mnt/dir2/a/sub/x.pem": same,
		"a/sub/x.pem":          same,
	}
	opts := Options{
		Includes: compileMany(t, "/mnt/dir/a/**/*.pem", "/mnt/file/a/sub/*.pem",
			"/mnt/dir2/a/**/*.pem", "/a/sub/*.pem"),
		FS: &fakeFS{tree: tree},
		PathMappings: []PathMapping{
			{From: "/a", To: "/mnt/dir/a"},
			{From: "/other", To: "/mnt/file"},
			{From: "/a/sub/", To: "/mnt/file/a/sub/"},
		},
	}
	want := []string{"/a/sub/x.pem", "/mnt/dir/a/sub/x.pem", "/mnt/dir2/a/sub/x.pem", "/mnt/file/a/sub/y.pem"}
	// A single recursive rule can also cover both mount points.
	for _, patterns := range [][]Pattern{opts.Includes, compileMany(t, "/**/*.pem")} {
		opts.Includes = patterns
		entries, errs := collect(Walk(t.Context(), opts))
		if len(errs) != 0 || len(entries) != len(want) {
			t.Fatalf("patterns=%d: want %v, got %+v and errors %v", len(patterns), want, entries, errs)
		}
		for i, entry := range entries {
			if entry.Path != want[i] {
				t.Errorf("entry %d: got %s, want %s", i, entry.Path, want[i])
			}
		}
	}
}

func TestWalkOverlappingErrors(t *testing.T) {
	opts := Options{
		Includes: compileMany(t, "/a/**/*.pem", "/a/sub/*.pem"),
		FS: &fakeFS{
			tree:    fstest.MapFS{"a/sub/x.pem": {}},
			symlink: map[string]string{"/a/sub/x.pem": "missing"},
		},
		FollowSymlinks: true,
	}
	entries, errs := collect(Walk(t.Context(), opts))
	if len(entries) != 0 || len(errs) != 1 || errs[0].Path != "/a/sub/x.pem" || errs[0].Reason != "broken_symlink" {
		t.Fatalf("want one failed target, got %+v and errors %v", entries, errs)
	}
}

func TestWalkStaticPrefix(t *testing.T) {
	tree := fstest.MapFS{"a/sub/x.pem": {}, "a/sub/y.pem": {}}
	for _, raw := range []string{
		"/a/./sub/*.pem", "/a//sub/*.pem", "/a/tmp/../sub/*.pem",
		"/a//sub/./x.pem", "./a/sub/*.pem", "a/tmp/../sub/*.pem",
	} {
		t.Run(raw, func(t *testing.T) {
			p := MustCompile(raw)
			want := "a/sub/x.pem"
			if path.IsAbs(raw) {
				want = "/" + want
			}
			if p.Raw() != raw || !p.Match(want) || !p.Match(path.Dir(want)+"/./x.pem") {
				t.Fatalf("pattern %q should match %q and retain its original spelling", p.Raw(), want)
			}
			entries, errs := collect(Walk(t.Context(), Options{
				Includes: []Pattern{p},
				Excludes: compileMany(t, path.Dir(want)+"/./y.pem"),
				FS:       &fakeFS{tree: tree},
			}))
			if len(errs) != 0 || len(entries) != 1 || entries[0].Path != want || entries[0].Pattern != raw {
				t.Fatalf("want only %s, got %+v and errors %v", want, entries, errs)
			}
		})
	}
}

func TestCompilePreservesWildcardBeforeParent(t *testing.T) {
	for _, raw := range []string{"/a/./*/../x.pem", "/a//**/../x.pem"} {
		p := MustCompile(raw)
		if p.prefix != "/a" || p.Match("/a/x.pem") {
			t.Errorf("cleaning %q must not remove a wildcard with '..'", raw)
		}
	}
}

func TestWalkExcludes(t *testing.T) {
	tree := fstest.MapFS{
		"a/x.pem":     {Data: []byte("x")},
		"a/sub/y.pem": {Data: []byte("y")},
		"a/sub/z.pem": {Data: []byte("z")},
	}
	pats := compileMany(t, "/a/**/*.pem")
	excludes := compileMany(t, "/a/sub/**")
	res := Walk(context.Background(), Options{
		Includes: pats, Excludes: excludes, FS: &fakeFS{tree: tree, symlink: map[string]string{}},
	})
	entries, _ := collect(res)
	if len(entries) != 1 || !strings.HasSuffix(entries[0].Path, "/a/x.pem") {
		t.Fatalf("excludes should hide /a/sub/**: got %+v", entries)
	}
}

func TestWalkExcludesSegmentBoundary(t *testing.T) {
	tree := fstest.MapFS{
		"a/sub/y.pem":    {Data: []byte("y")},
		"a/subway/z.pem": {Data: []byte("z")},
	}
	pats := compileMany(t, "/a/**/*.pem")
	excludes := compileMany(t, "/a/sub/**")
	res := Walk(context.Background(), Options{
		Includes: pats, Excludes: excludes, FS: &fakeFS{tree: tree, symlink: map[string]string{}},
	})
	entries, _ := collect(res)
	if len(entries) != 1 || !strings.HasSuffix(entries[0].Path, "/a/subway/z.pem") {
		t.Fatalf("/a/sub/** must not exclude /a/subway: got %+v", entries)
	}
}

func TestWalkExcludedStaticDirectories(t *testing.T) {
	fsys := &fakeFS{tree: fstest.MapFS{
		"pki/archive/old.pem":     {},
		"pki/archive/sub/old.pem": {},
		"pki/active/new.pem":      {},
	}}
	for _, exclude := range []string{"/pki/archive", "/pki/arch*", "**/archive/**"} {
		entries, errs := collect(Walk(t.Context(), Options{
			Includes: compileMany(t, "/pki/**/*.pem", "/pki/archive/*.pem", "/pki/archive/sub/old.pem", "/pki/archive/missing/*.pem"),
			Excludes: compileMany(t, exclude), FS: fsys,
		}))
		if len(errs) != 0 || len(entries) != 1 || entries[0].Path != "/pki/active/new.pem" {
			t.Errorf("exclude %q: entries=%v errors=%v", exclude, entries, errs)
		}
	}
}

func TestWalkAbsoluteExcludesOnRelativePaths(t *testing.T) {
	entries, errs := collect(Walk(t.Context(), Options{
		Includes: compileMany(t, "**/*.pem", "sub/*.pem"),
		Excludes: compileMany(t, "/*.pem", "/**/leaf.pem", "/s*"),
		FS:       &fakeFS{tree: fstest.MapFS{"leaf.pem": {}, "sub/leaf.pem": {}}},
	}))
	if len(errs) != 0 || len(entries) != 2 || entries[0].Path != "leaf.pem" || entries[1].Path != "sub/leaf.pem" {
		t.Fatalf("want both relative paths, got %+v and errors %v", entries, errs)
	}
}

func TestWalkIgnoresIrrelevantErrors(t *testing.T) {
	for _, tc := range []struct {
		name, pattern string
		files, dirs   bool
	}{
		{"unrelated link", "/pki/leaf.pem", true, false},
		{"skipped link", "/pki/*", false, false},
		{"recursive files only", "/pki/**/*.pem", true, false},
		{"no more segments", "/pki/*", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := &fakeFS{
				tree:    fstest.MapFS{"pki/leaf.pem": {}, "pki/old.link": {}},
				symlink: map[string]string{"/pki/old.link": "missing"},
			}
			entries, errs := collect(Walk(t.Context(), Options{
				Includes: compileMany(t, tc.pattern), FS: fsys,
				FollowSymlinks: tc.files, FollowSymlinkDirs: tc.dirs,
			}))
			if len(errs) != 0 || len(entries) != 1 || entries[0].Path != "/pki/leaf.pem" {
				t.Fatalf("entries=%v errors=%v", entries, errs)
			}
		})
	}
}

func TestWalkSymlinkFile(t *testing.T) {
	tree := fstest.MapFS{
		"real/x.pem": {Data: []byte("x")},
		"link":       {Data: []byte("placeholder")}, // existence so MapFS knows the dir entry
	}
	fsys := &fakeFS{tree: tree, symlink: map[string]string{"/link": "real/x.pem"}}
	pats := compileMany(t, "/*")
	res := Walk(context.Background(), Options{Includes: pats, FollowSymlinks: true, FS: fsys})
	entries, _ := collect(res)
	found := false
	for _, e := range entries {
		if e.Path == "/link" && e.LinkTo == "/real/x.pem" {
			found = true
		}
	}
	if !found {
		t.Fatalf("symlink entry not produced: %+v", entries)
	}
}

func TestWalkSymlinkDirIgnored(t *testing.T) {
	tree := fstest.MapFS{
		"real/x.pem": {Data: []byte("x")},
		"realDir":    {Mode: fs.ModeDir | 0o755},
		"link":       {Data: []byte("placeholder")},
	}
	// Symlink "/link" -> "real" (a directory). We expect NO entry produced
	// even though FollowSymlinks=true (because target is a dir).
	fsys := &fakeFS{tree: tree, symlink: map[string]string{"/link": "real"}}
	pats := compileMany(t, "/l*/*.pem")
	res := Walk(context.Background(), Options{Includes: pats, FollowSymlinks: true, FollowSymlinkDirs: false, FS: fsys})
	entries, errs := collect(res)
	if len(entries) != 0 || len(errs) != 0 {
		t.Errorf("expected directory symlink to be ignored, got %+v and errors %v", entries, errs)
	}
}

func TestWalkBrokenSymlink(t *testing.T) {
	tree := fstest.MapFS{
		"link": {Data: []byte("p")},
	}
	fsys := &fakeFS{tree: tree, symlink: map[string]string{"/link": "/nonexistent"}}
	pats := compileMany(t, "/*")
	res := Walk(context.Background(), Options{Includes: pats, FollowSymlinks: true, FS: fsys})
	entries, errs := collect(res)
	if len(entries) != 0 {
		t.Fatalf("want no entries for broken symlink, got %+v", entries)
	}
	if len(errs) == 0 || errs[0].Reason != "broken_symlink" {
		t.Fatalf("want broken_symlink error, got %+v", errs)
	}
}

func TestWalkMissingDir(t *testing.T) {
	pats := compileMany(t, "/nope/**/*.pem")
	res := Walk(context.Background(), Options{Includes: pats, FS: &fakeFS{tree: fstest.MapFS{}, symlink: map[string]string{}}})
	_, errs := collect(res)
	if len(errs) == 0 {
		t.Fatalf("want error for missing dir")
	}
}

func TestWalkErrorReasons(t *testing.T) {
	for _, tc := range []struct {
		op     string
		cause  error
		reason string
	}{
		{"readdir", fs.ErrPermission, "permission_denied"},
		{"lstat", fs.ErrPermission, "permission_denied"},
		{"readlink", fs.ErrPermission, "permission_denied"},
		{"stat", fs.ErrPermission, "permission_denied"},
		{"readdir", fs.ErrNotExist, "not_found"},
		{"lstat", fs.ErrNotExist, "not_found"},
		{"readlink", fs.ErrNotExist, "not_found"},
		{"stat", fs.ErrNotExist, "broken_symlink"},
		{"stat", errors.New("unresolvable link target"), "broken_symlink"},
		{"lstat", errors.New("I/O failure"), "walk_error"},
	} {
		t.Run(tc.op+"/"+tc.reason, func(t *testing.T) {
			reported, failed := "/a/link", "/a/link"
			switch tc.op {
			case "readdir":
				reported, failed = "/a", "/a"
			case "stat":
				failed = "/a/target"
			}
			err := fmt.Errorf("wrapped: %w", &fs.PathError{Op: tc.op, Path: failed, Err: tc.cause})
			fsys := &fakeFS{
				tree:    fstest.MapFS{"a/link": {}},
				symlink: map[string]string{"/a/link": "target"},
				fail:    map[string]error{tc.op: err},
			}
			entries, errs := collect(Walk(t.Context(), Options{
				Includes: compileMany(t, "/a/*"), FollowSymlinks: true, FS: fsys,
			}))
			if len(entries) != 0 || len(errs) != 1 {
				t.Fatalf("want one walk error, got %+v and %v", entries, errs)
			}
			got := errs[0]
			if got.Path != reported || got.Reason != tc.reason || !errors.Is(got.Err, tc.cause) {
				t.Errorf("want %s on %q wrapping %v, got %v", tc.reason, reported, tc.cause, got)
			}
		})
	}
}

func TestWalkContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tree := fstest.MapFS{"a/x": {Data: []byte("x")}}
	pats := compileMany(t, "/a/*")
	res := Walk(ctx, Options{Includes: pats, FS: &fakeFS{tree: tree, symlink: map[string]string{}}})
	_, _ = collect(res)
	// We just check the channel closes cleanly.
}

func TestWalkLiteralPattern(t *testing.T) {
	tree := fstest.MapFS{
		"etc/x.pem": {Data: []byte("x")},
	}
	pats := compileMany(t, "/etc/x.pem")
	res := Walk(context.Background(), Options{Includes: pats, FS: &fakeFS{tree: tree, symlink: map[string]string{}}})
	entries, _ := collect(res)
	if len(entries) != 1 || entries[0].Path != "/etc/x.pem" {
		t.Fatalf("literal pattern should match exactly that path: %+v", entries)
	}
}

func TestWalkDoublestarOnly(t *testing.T) {
	tree := fstest.MapFS{
		"a/b/c.pem": {Data: []byte("x")},
		"a/d.pem":   {Data: []byte("y")},
	}
	pats := compileMany(t, "/a/**")
	res := Walk(context.Background(), Options{Includes: pats, FS: &fakeFS{tree: tree, symlink: map[string]string{}}})
	entries, _ := collect(res)
	if len(entries) < 2 {
		t.Fatalf("** should match all descendants, got %+v", entries)
	}
}

func TestWalkMaxDepth(t *testing.T) {
	tree := fstest.MapFS{
		"a/b/c/d/e/leaf.pem": {Data: []byte("x")},
	}
	pats := compileMany(t, "/a/**/*.pem")
	res := Walk(context.Background(), Options{Includes: pats, FS: &fakeFS{tree: tree, symlink: map[string]string{}}, MaxDepth: 2})
	entries, _ := collect(res)
	for _, e := range entries {
		if strings.Count(e.Path, "/") > 4 { // /a/b/c is depth 2 from /a
			t.Errorf("MaxDepth violated: %s", e.Path)
		}
	}
}

func TestErrorString(t *testing.T) {
	e := &Error{Path: "/x", Reason: "broken_symlink", Err: errors.New("boom")}
	if got := e.Error(); got != "broken_symlink on /x: boom" {
		t.Errorf("with cause: %q", got)
	}
	e.Err = nil
	if got := e.Error(); got != "broken_symlink on /x" {
		t.Errorf("without cause: %q", got)
	}
	var nilErr *Error
	if nilErr.Error() != "<nil>" {
		t.Fail()
	}
}

// TestSymlinkAbsoluteTargetRemap covers the kubelet-PKI-via-DaemonSet
// scenario: the symlink records an absolute path in the host's namespace
// which only resolves once it has been rewritten to start with the in-pod
// mount path.
func TestSymlinkAbsoluteTargetRemap(t *testing.T) {
	tree := fstest.MapFS{
		"mnt/watch/file-X/var/lib/kubelet/pki/kubelet-client-current.pem": {Data: []byte("placeholder")},
		"mnt/watch/file-X/var/lib/kubelet/pki/kubelet-client-2024.pem":    {Data: []byte("real")},
	}
	fsys := &fakeFS{tree: tree, symlink: map[string]string{
		"/mnt/watch/file-X/var/lib/kubelet/pki/kubelet-client-current.pem": "/var/lib/kubelet/pki/kubelet-client-2024.pem",
	}}
	pats := compileMany(t, "/mnt/watch/file-X/var/lib/kubelet/pki/kubelet-client-current.pem")
	res := Walk(context.Background(), Options{
		Includes:       pats,
		FollowSymlinks: true,
		FS:             fsys,
		PathMappings: []PathMapping{
			{From: "/var/lib/kubelet/pki", To: "/mnt/watch/file-X/var/lib/kubelet/pki"},
		},
	})
	entries, errs := collect(res)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %+v", entries)
	}
	want := "/mnt/watch/file-X/var/lib/kubelet/pki/kubelet-client-2024.pem"
	if entries[0].LinkTo != want {
		t.Errorf("LinkTo: want %q, got %q", want, entries[0].LinkTo)
	}
}

// TestSymlinkAbsoluteTargetNoMapping confirms that without PathMappings the
// legacy behaviour is preserved: an absolute target unreachable from the
// walker's view remains a broken_symlink.
func TestSymlinkAbsoluteTargetNoMapping(t *testing.T) {
	tree := fstest.MapFS{
		"mnt/watch/file-X/var/lib/kubelet/pki/kubelet-client-current.pem": {Data: []byte("placeholder")},
	}
	fsys := &fakeFS{tree: tree, symlink: map[string]string{
		"/mnt/watch/file-X/var/lib/kubelet/pki/kubelet-client-current.pem": "/var/lib/kubelet/pki/kubelet-client-2024.pem",
	}}
	pats := compileMany(t, "/mnt/watch/file-X/var/lib/kubelet/pki/kubelet-client-current.pem")
	res := Walk(context.Background(), Options{
		Includes:       pats,
		FollowSymlinks: true,
		FS:             fsys,
	})
	entries, errs := collect(res)
	if len(entries) != 0 {
		t.Fatalf("want no entries, got %+v", entries)
	}
	if len(errs) != 1 || errs[0].Reason != "broken_symlink" {
		t.Fatalf("want one broken_symlink, got %+v", errs)
	}
}

// TestSymlinkLongestPrefixWins ensures overlapping PathMappings select the
// most specific one.
func TestSymlinkLongestPrefixWins(t *testing.T) {
	tree := fstest.MapFS{
		"mnt/X/foo.pem":            {Data: []byte("placeholder")},
		"altB/kubelet/pki/foo.pem": {Data: []byte("real")},
	}
	fsys := &fakeFS{tree: tree, symlink: map[string]string{
		"/mnt/X/foo.pem": "/var/lib/kubelet/pki/foo.pem",
	}}
	pats := compileMany(t, "/mnt/X/foo.pem")
	res := Walk(context.Background(), Options{
		Includes:       pats,
		FollowSymlinks: true,
		FS:             fsys,
		PathMappings: []PathMapping{
			{From: "/var", To: "/altA"},                     // shorter, less specific
			{From: "/var/lib/kubelet", To: "/altB/kubelet"}, // longer, must win
		},
	})
	entries, errs := collect(res)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(entries) != 1 || entries[0].LinkTo != "/altB/kubelet/pki/foo.pem" {
		t.Fatalf("longest-prefix mapping not applied: %+v", entries)
	}
}

// TestSymlinkContainmentAbsoluteOutOfScope rejects an absolute target that
// no PathMapping covers.
func TestSymlinkContainmentAbsoluteOutOfScope(t *testing.T) {
	tree := fstest.MapFS{
		"mnt/X/var/lib/kubelet/pki/foo.pem": {Data: []byte("placeholder")},
		"etc/passwd":                        {Data: []byte("root:x:0:0:")},
	}
	fsys := &fakeFS{tree: tree, symlink: map[string]string{
		"/mnt/X/var/lib/kubelet/pki/foo.pem": "/etc/passwd",
	}}
	pats := compileMany(t, "/mnt/X/var/lib/kubelet/pki/foo.pem")
	res := Walk(context.Background(), Options{
		Includes:       pats,
		FollowSymlinks: true,
		FS:             fsys,
		PathMappings: []PathMapping{
			{From: "/var/lib/kubelet/pki", To: "/mnt/X/var/lib/kubelet/pki"},
		},
	})
	entries, errs := collect(res)
	if len(entries) != 0 {
		t.Fatalf("symlink to /etc/passwd must not be emitted: %+v", entries)
	}
	if len(errs) != 1 || errs[0].Reason != "out_of_scope_symlink" {
		t.Fatalf("want one out_of_scope_symlink error, got %+v", errs)
	}
}

// TestSymlinkContainmentRelativeEscape rejects a relative target whose
// dot-dot components escape the configured scope.
func TestSymlinkContainmentRelativeEscape(t *testing.T) {
	tree := fstest.MapFS{
		"mnt/X/var/lib/kubelet/pki/current.pem": {Data: []byte("placeholder")},
		"etc/passwd":                            {Data: []byte("root:x:0:0:")},
	}
	fsys := &fakeFS{tree: tree, symlink: map[string]string{
		"/mnt/X/var/lib/kubelet/pki/current.pem": "../../../../../../etc/passwd",
	}}
	pats := compileMany(t, "/mnt/X/var/lib/kubelet/pki/current.pem")
	res := Walk(context.Background(), Options{
		Includes:       pats,
		FollowSymlinks: true,
		FS:             fsys,
		PathMappings: []PathMapping{
			{From: "/var/lib/kubelet/pki", To: "/mnt/X/var/lib/kubelet/pki"},
		},
	})
	entries, errs := collect(res)
	if len(entries) != 0 {
		t.Fatalf("escaping relative symlink must not be emitted: %+v", entries)
	}
	if len(errs) != 1 || errs[0].Reason != "out_of_scope_symlink" {
		t.Fatalf("want one out_of_scope_symlink error, got %+v", errs)
	}
}
