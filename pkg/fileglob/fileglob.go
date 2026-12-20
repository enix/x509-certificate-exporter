// Package fileglob implements a small, dedicated glob/walk engine for
// certificate discovery. It is NOT a general-purpose glob library.
//
// EXPERIMENTAL: this package was promoted from internal/ to enable external
// reuse but its API surface may still change without notice in v5.
//
// Supported pattern tokens
//
//	"*"                      match any characters within a segment
//	"?"                      match exactly one character within a segment
//	"[abc]" "[a-z]" "[!a-z]" character class
//	"**"                     match zero or more whole segments (recursive)
//
// A character is one Unicode code point. Each invalid UTF-8 byte in a
// filename or pattern counts as a distinct single character.
//
// Anything else (notably braces and backslash escapes) is rejected at
// pattern compile time. This is deliberate: certificate paths in the wild
// never use those, and rejecting them keeps the matcher simple and safe.
//
// The walker descends only into directories that can still match the
// remaining segments (short-circuit). Symlinks are inspected via Lstat;
// the policy for following them is configurable per-walk.
package fileglob

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// Pattern is a compiled glob pattern.
type Pattern struct {
	raw      string
	prefix   string    // longest static prefix without meta tokens
	segments []segment // remaining segments after the prefix
}

// Raw returns the source pattern.
func (p Pattern) Raw() string { return p.raw }

// segment is a compiled match unit for one path segment.
type segment struct {
	literal     string    // when kind == segLiteral
	parts       []segPart // when kind == segGlob: ordered parts for matching
	kind        segKind
	hasWildcard bool
}

type segKind int

const (
	segLiteral segKind = iota
	segGlob
	segDoublestar
)

// segPart represents a piece of a glob segment between wildcards.
// kind: 0=literal, 1=any('?'), 2=class
type segPart struct {
	kind  int
	lit   string
	class charClass
}

type charClass struct {
	negate bool
	ranges []charRange
}

type charRange struct {
	lo, hi rune
}

// Compile parses an absolute pattern or one relative to the working
// directory. It cleans the static directory prefix lexically with path.Clean.
// Once a wildcard appears, later segments are preserved verbatim. In
// particular, ".." after a wildcard does not cancel it or traverse upwards.
// Raw retains the original pattern for diagnostics.
func Compile(pattern string) (Pattern, error) {
	if pattern == "" {
		return Pattern{}, fmt.Errorf("empty pattern")
	}
	if strings.ContainsAny(pattern, "{}\\") {
		return Pattern{}, fmt.Errorf("unsupported meta-character in pattern %q (braces and backslash escapes are not allowed)", pattern)
	}
	// Split into segments. We preserve absoluteness by tracking the leading
	// slash as part of the prefix.
	abs := strings.HasPrefix(pattern, "/")
	parts := strings.Split(strings.Trim(pattern, "/"), "/")
	if len(parts) == 0 || (len(parts) == 1 && parts[0] == "") {
		return Pattern{}, fmt.Errorf("empty pattern after trimming")
	}

	// Find the longest static prefix.
	prefixEnd := 0
	for i, p := range parts {
		if hasMeta(p) || p == "**" {
			break
		}
		prefixEnd = i + 1
	}
	prefixSegs := parts[:prefixEnd]
	tailSegs := parts[prefixEnd:]

	// If the pattern is purely static (no glob segments at all), move the
	// last static component into the tail so that the walker descends into
	// the parent directory and matches the leaf as a literal segment.
	if len(tailSegs) == 0 && len(prefixSegs) > 0 {
		last := prefixSegs[len(prefixSegs)-1]
		prefixSegs = prefixSegs[:len(prefixSegs)-1]
		tailSegs = []string{last}
	}

	pref := strings.Join(prefixSegs, "/")
	if abs {
		pref = "/" + pref
	}
	pref = path.Clean(pref)

	segs := make([]segment, 0, len(tailSegs))
	for _, s := range tailSegs {
		seg, err := compileSegment(s)
		if err != nil {
			return Pattern{}, fmt.Errorf("bad segment %q in pattern %q: %w", s, pattern, err)
		}
		segs = append(segs, seg)
	}

	return Pattern{raw: pattern, prefix: pref, segments: segs}, nil
}

// MustCompile is the test-friendly variant.
func MustCompile(pattern string) Pattern {
	p, err := Compile(pattern)
	if err != nil {
		panic(err)
	}
	return p
}

func hasMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

func compileSegment(s string) (segment, error) {
	if s == "**" {
		return segment{kind: segDoublestar}, nil
	}
	if !hasMeta(s) {
		return segment{kind: segLiteral, literal: s}, nil
	}
	if strings.Contains(s, "**") {
		return segment{}, fmt.Errorf("** must be a whole segment")
	}
	parts, err := compileGlobSegment(s)
	if err != nil {
		return segment{}, err
	}
	return segment{kind: segGlob, parts: parts, hasWildcard: true}, nil
}

// nextChar maps malformed bytes above the Unicode range so a class can
// distinguish them from one another and from a literal U+FFFD.
func nextChar(s string) (rune, int) {
	r, n := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError && n == 1 {
		return utf8.MaxRune + 1 + rune(s[0]), 1
	}
	return r, n
}

func compileGlobSegment(s string) ([]segPart, error) {
	var parts []segPart
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, segPart{kind: 0, lit: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); {
		ch := s[i]
		switch ch {
		case '*':
			flush()
			parts = append(parts, segPart{kind: 100}) // marker for *
			i++
		case '?':
			flush()
			parts = append(parts, segPart{kind: 1})
			i++
		case '[':
			flush()
			cls, n, err := parseClass(s[i:])
			if err != nil {
				return nil, err
			}
			parts = append(parts, segPart{kind: 2, class: cls})
			i += n
		default:
			r, n := nextChar(s[i:])
			if r > utf8.MaxRune {
				// A malformed literal must never consume part of a valid rune.
				flush()
				cls := charClass{ranges: []charRange{{r, r}}}
				parts = append(parts, segPart{kind: 2, class: cls})
			} else {
				lit.WriteString(s[i : i+n])
			}
			i += n
		}
	}
	flush()
	return parts, nil
}

func parseClass(s string) (charClass, int, error) {
	if len(s) < 2 || s[0] != '[' {
		return charClass{}, 0, fmt.Errorf("bad class")
	}
	i := 1
	negate := false
	if i < len(s) && s[i] == '!' {
		negate = true
		i++
	}
	var ranges []charRange
	for i < len(s) && s[i] != ']' {
		lo, n := nextChar(s[i:])
		i += n
		hi := lo
		if i+1 < len(s) && s[i] == '-' && s[i+1] != ']' {
			hi, n = nextChar(s[i+1:])
			if hi < lo {
				return charClass{}, 0, fmt.Errorf("inverted range %c-%c", lo, hi)
			}
			i += 1 + n
		}
		ranges = append(ranges, charRange{lo: lo, hi: hi})
	}
	if i >= len(s) {
		return charClass{}, 0, fmt.Errorf("unterminated class")
	}
	if len(ranges) == 0 {
		return charClass{}, 0, fmt.Errorf("empty class")
	}
	return charClass{negate: negate, ranges: ranges}, i + 1, nil
}

// matchSegment evaluates one segment against a path component.
func matchSegment(seg segment, name string) bool {
	switch seg.kind {
	case segLiteral:
		return seg.literal == name
	case segGlob:
		return matchGlob(seg.parts, name)
	case segDoublestar:
		return true
	}
	return false
}

// matchGlob is the core single-segment matcher with backtracking on '*'.
// Keep byte offsets for literal comparisons, advancing wildcards by whole
// characters even when backtracking.
func matchGlob(parts []segPart, s string) bool {
	type frame struct{ pi, si int }
	var stack []frame
	pi, si := 0, 0
	for {
		if pi == len(parts) {
			if si == len(s) {
				return true
			}
		} else {
			p := parts[pi]
			switch p.kind {
			case 0: // literal
				if strings.HasPrefix(s[si:], p.lit) {
					si += len(p.lit)
					pi++
					continue
				}
			case 1, 2: // ? or class
				r, n := nextChar(s[si:])
				if n > 0 && (p.kind == 1 || p.class.match(r)) {
					si += n
					pi++
					continue
				}
			case 100: // *
				// push a backtrack frame: try matching '*' with one more
				// char on next failure.
				if _, n := nextChar(s[si:]); n > 0 {
					stack = append(stack, frame{pi: pi, si: si + n})
				}
				pi++
				continue
			}
		}
		// failure: pop a backtrack frame
		if len(stack) == 0 {
			return false
		}
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		pi, si = top.pi, top.si
	}
}

func (c charClass) match(r rune) bool {
	hit := false
	for _, rng := range c.ranges {
		if r >= rng.lo && r <= rng.hi {
			hit = true
			break
		}
	}
	if c.negate {
		return !hit
	}
	return hit
}

func matchAll(segs []segment, parts []string) bool {
	match, _ := matchTail(segs, parts)
	return match
}

// Match compares a concrete path with the compiled pattern, using the
// same lexical cleaning as Walk's path.Join.
func (p Pattern) Match(target string) bool {
	if target != "" {
		target = path.Clean(target)
	}
	target = strings.TrimRight(target, "/")
	prefix := strings.TrimRight(p.prefix, "/")
	if prefix != "." {
		rest, ok := strings.CutPrefix(target, prefix)
		// The prefix must end on a segment boundary: "/etc/ssl" is a
		// prefix of "/etc/ssl/x" but not of "/etc/sslfoo/x".
		if !ok || (prefix != "" && rest != "" && rest[0] != '/') {
			return false
		}
		target = strings.TrimPrefix(rest, "/")
	}
	if target == "" {
		// No tail: must match an empty segment list.
		return matchAll(p.segments, nil)
	}
	parts := strings.Split(target, "/")
	return matchAll(p.segments, parts)
}

// Entry is one walked filesystem entry.
type Entry struct {
	Path    string      // path as a caller would see it (Lstat-ed)
	Pattern string      // pattern that matched, for debug/labels
	Info    fs.FileInfo // result of Lstat — Mode().Type() distinguishes
	LinkTo  string      // local read path through a followed file or directory link, otherwise ""
	// Target is the Stat of LinkTo, following every remaining link (nil when
	// LinkTo is ""). It changes when a link further down the chain is swapped,
	// as kubelet does with "..data" on ConfigMap, Secret and projected volumes,
	// while Info, the Lstat of the watched link, stays the same.
	Target fs.FileInfo
}

// Result is one item produced on the walk channel. Either Entry or Err is
// set, not both.
type Result struct {
	Entry Entry
	Err   *Error
}

// Error wraps a walk-time error with the path it concerns. The walk does
// not abort on errors; it produces an Error result and continues.
type Error struct {
	Path   string
	Reason string // canonical reason from cert.Reason* (broken_symlink, walk_error, permission_denied, ...)
	Err    error
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	msg := e.Reason + " on " + e.Path
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// PathMapping rewrites an absolute path-prefix encountered while resolving
// symlinks. It is used when a foreign filesystem (typically a host's view,
// reachable through a bind-mount) is mounted at a different path inside the
// walker's local view: a symlink may then point at the foreign path it sees,
// which the walker cannot reach directly.
//
// Walk also uses the inverse mapping to recognise overlapping mounts.
// In handleSymlink the mappings drive two operations:
//
//   - Translation: when a Readlink result is absolute and starts with `From`,
//     that prefix is rewritten to `To` before Stat.
//   - Containment: when at least one mapping is configured, every resolved
//     symlink target (after translation, or the join of dir(symlink)+target
//     for relative targets) must end up under at least one mapping's `To`
//     prefix; otherwise an "out_of_scope_symlink" error is emitted.
//
// An empty PathMappings slice disables both behaviours (no translation, no
// containment) — preserving the legacy behaviour for non-bind-mounted
// deployments.
type PathMapping struct {
	From string `yaml:"from"`
	To   string `yaml:"to"`
}

// Options drive a single Walk.
type Options struct {
	// Includes is the list of inclusion patterns. At least one is required.
	Includes []Pattern
	// Excludes is the list of exclusion patterns. An entry matched by any
	// exclude is not produced; a directory matched by an exclude is not
	// descended into (short-circuit).
	Excludes []Pattern
	// FollowSymlinks: if true, symlinks pointing to regular files are
	// produced as entries. The Path remains the symlink path; LinkTo is the
	// resolved target.
	FollowSymlinks bool
	// FollowSymlinkDirs: if true, descend through symlinks pointing to
	// directories. Disabled by default (#469: K8s ..data trick).
	FollowSymlinkDirs bool
	// MaxDepth bounds recursion below the static prefix. Zero means unlimited.
	MaxDepth int
	// FS lets tests inject a fake filesystem; nil means real os.
	FS WalkFS
	// PathMappings declares foreign↔local path-prefix translations and the
	// scope within which symlink targets must remain. See PathMapping for
	// the exact behaviour.
	PathMappings []PathMapping
}

// WalkFS lets tests substitute a fake filesystem.
type WalkFS interface {
	ReadDir(name string) ([]fs.DirEntry, error)
	Lstat(name string) (fs.FileInfo, error)
	Readlink(name string) (string, error)
	Stat(name string) (fs.FileInfo, error)
}

type osFS struct{}

func (osFS) ReadDir(name string) ([]fs.DirEntry, error) { return os.ReadDir(name) }
func (osFS) Lstat(name string) (fs.FileInfo, error)     { return os.Lstat(name) }
func (osFS) Readlink(name string) (string, error)       { return os.Readlink(name) }
func (osFS) Stat(name string) (fs.FileInfo, error)      { return os.Stat(name) }

// Walk emits each matching path once, even when multiple include patterns
// or mounts cover the same host path. It retains the first matching local
// path for reads. The channel closes on completion or cancellation.
func Walk(ctx context.Context, opts Options) <-chan Result {
	out := make(chan Result)
	go func() {
		defer close(out)
		fsys := opts.FS
		if fsys == nil {
			fsys = osFS{}
		}
		emit := func(r Result) bool {
			select {
			case <-ctx.Done():
				return false
			case out <- r:
				return true
			}
		}
		// Group includes by their static prefix to avoid descending the
		// same prefix multiple times.
		byPrefix := map[string][]Pattern{}
		var prefixes []string
		for _, p := range opts.Includes {
			if _, ok := byPrefix[p.prefix]; !ok {
				prefixes = append(prefixes, p.prefix)
			}
			byPrefix[p.prefix] = append(byPrefix[p.prefix], p)
		}
		sort.Strings(prefixes)
		// One recursive prefix can span several aliases of a host path.
		if len(prefixes) > 1 || len(opts.PathMappings) > 1 {
			emit = uniqueResults(opts.PathMappings, emit)
		}
		for _, pref := range prefixes {
			pats := byPrefix[pref]
			w := &walker{
				fsys: fsys, opts: opts, includes: pats, emit: emit,
			}
			root := walkNode{watched: pref, local: pref}
			if opts.FollowSymlinkDirs {
				// Stat is optional identity information. ReadDir below
				// reports any failure to read the starting directory.
				root.info, _ = fsys.Stat(pref)
			}
			w.descend(ctx, root, nil)
		}
	}()
	return out
}

// Deduplicate within this walk only. Identify a file by its watched name,
// never its contents, symlink target or inode. A walk error must not hide a
// successful match from another traversal (or vice versa).
func uniqueResults(mappings []PathMapping, emit func(Result) bool) func(Result) bool {
	mounts := make(map[string]string, len(mappings))
	for _, m := range mappings {
		if path.IsAbs(m.From) && path.IsAbs(m.To) {
			mounts[path.Clean(m.To)] = path.Clean(m.From)
		}
	}
	type key struct {
		name, reason string
		mapped       bool
	}
	seen := make(map[key]struct{})
	return func(r Result) bool {
		k := key{name: r.Entry.Path}
		if r.Err != nil {
			k.name, k.reason = r.Err.Path, r.Err.Reason
		}
		if len(mounts) != 0 {
			// Walking up by component picks the most specific mount. Keep
			// unmapped local paths distinct from identically named host paths.
			for dir := k.name; ; dir = path.Dir(dir) {
				if host, ok := mounts[dir]; ok {
					k.name, k.mapped = path.Join(host, k.name[len(dir):]), true
					break
				}
				if dir == "/" || dir == "." {
					break
				}
			}
		}
		if _, ok := seen[k]; ok {
			return true
		}
		seen[k] = struct{}{}
		return emit(r)
	}
}

type walker struct {
	fsys     WalkFS
	opts     Options
	includes []Pattern
	emit     func(Result) bool
}

// A link can disappear between Lstat and Readlink. Only a failure
// resolving the target of an existing link means broken_symlink.
func walkFailure(name string, err error, target bool) Result {
	reason := cert.ReasonWalkError
	switch {
	case errors.Is(err, fs.ErrPermission):
		reason = cert.ReasonPermissionDenied
	case target:
		reason = cert.ReasonBrokenSymlink
	case errors.Is(err, fs.ErrNotExist):
		reason = cert.ReasonNotFound
	}
	return Result{Err: &Error{Path: name, Reason: reason, Err: err}}
}

// A directory alias changes the path used for filesystem operations.
// Matching, exclusions, diagnostics and labels retain the watched name.
type walkNode struct {
	watched, local string
	info           fs.FileInfo
}

func (w *walker) descend(ctx context.Context, dir walkNode, ancestors []walkNode) {
	if w.opts.MaxDepth > 0 && len(ancestors) > w.opts.MaxDepth {
		return
	}
	// Only ancestors form a cycle. A sibling alias can be the only path
	// matching the pattern. SameFile compares the full filesystem identity
	// where available, while the local path also works for virtual filesystems.
	for _, parent := range ancestors {
		if dir.local == parent.local || os.SameFile(dir.info, parent.info) {
			return
		}
	}
	ancestors = append(ancestors, dir)
	entries, err := w.fsys.ReadDir(dir.local)
	if err != nil {
		w.emit(walkFailure(dir.watched, err, false))
		return
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, e := range entries {
		select {
		case <-ctx.Done():
			return
		default:
		}
		full := path.Join(dir.watched, e.Name())
		if w.excluded(full) {
			continue
		}
		local := full
		if dir.local != dir.watched {
			local = path.Join(dir.local, e.Name())
		}
		info, err := w.fsys.Lstat(local)
		if err != nil {
			w.emit(walkFailure(full, err, false))
			continue
		}
		// Determine whether this entry can match any include (file or dir).
		// We classify per-include and act accordingly.
		var fileMatchedPattern *Pattern
		canDescend := false
		for i := range w.includes {
			pat := &w.includes[i]
			leafMatch, dirOK := matchClassify(pat, full)
			if leafMatch && fileMatchedPattern == nil {
				fileMatchedPattern = pat
			}
			if dirOK {
				canDescend = true
			}
		}

		child := walkNode{watched: full, local: local, info: info}
		mode := info.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			w.handleSymlink(ctx, child, fileMatchedPattern, canDescend, ancestors)
		case mode.IsDir():
			if canDescend {
				w.descend(ctx, child, ancestors)
			}
		case mode.IsRegular():
			if fileMatchedPattern != nil {
				entry := Entry{Path: full, Pattern: fileMatchedPattern.raw, Info: info}
				if local != full {
					entry.LinkTo, entry.Target = local, info
				}
				w.emit(Result{Entry: entry})
			}
		}
	}
}

func (w *walker) handleSymlink(ctx context.Context, link walkNode, fileMatched *Pattern, canDescend bool, ancestors []walkNode) {
	target, err := w.fsys.Readlink(link.local)
	if err != nil {
		w.emit(walkFailure(link.watched, err, false))
		return
	}
	resolved := target
	if filepath.IsAbs(resolved) {
		// Absolute target: translate through PathMappings if any prefix matches.
		// Otherwise the path is left as-is and the containment check below decides.
		resolved = w.translateAbsoluteTarget(resolved)
	} else {
		// Relative target: anchor at the symlink's parent directory.
		resolved = filepath.Join(filepath.Dir(link.local), target)
	}
	resolved = filepath.ToSlash(filepath.Clean(resolved))

	if !w.inAllowedScope(resolved) {
		w.emit(Result{Err: &Error{
			Path:   link.watched,
			Reason: cert.ReasonOutOfScopeSymlink,
			Err:    fmt.Errorf("resolved target %q is outside any configured scope", resolved),
		}})
		return
	}

	tinfo, err := w.fsys.Stat(resolved)
	if err != nil {
		w.emit(walkFailure(link.watched, err, true))
		return
	}
	if tinfo.IsDir() {
		// We never read a symlink-to-dir as a file (fix #469).
		if w.opts.FollowSymlinkDirs && canDescend {
			w.descend(ctx, walkNode{watched: link.watched, local: resolved, info: tinfo}, ancestors)
		}
		return
	}
	if tinfo.Mode().IsRegular() && fileMatched != nil && w.opts.FollowSymlinks {
		w.emit(Result{Entry: Entry{
			Path: link.watched, Pattern: fileMatched.raw, Info: link.info, LinkTo: resolved, Target: tinfo,
		}})
	}
}

// translateAbsoluteTarget rewrites an absolute path through the longest
// matching PathMapping.From prefix, replacing it with the corresponding
// PathMapping.To. The prefix match is segment-aware: a mapping with
// From="/var" does not match "/var2/foo".
//
// When no mapping matches (or PathMappings is empty), the input is
// returned unchanged. The containment check applied immediately after
// will then decide whether the resulting path is acceptable.
func (w *walker) translateAbsoluteTarget(target string) string {
	if len(w.opts.PathMappings) == 0 {
		return target
	}
	clean := path.Clean(target)
	var bestFrom, bestTo string
	for _, m := range w.opts.PathMappings {
		if m.From == "" || m.To == "" {
			continue
		}
		from := path.Clean(m.From)
		if len(from) > len(bestFrom) && hasPathPrefix(clean, from) {
			bestFrom, bestTo = from, m.To
		}
	}
	if bestFrom == "" {
		return target
	}
	return path.Join(bestTo, clean[len(bestFrom):])
}

// For clean paths, the root already includes the component separator.
func hasPathPrefix(name, dir string) bool {
	rest, ok := strings.CutPrefix(name, dir)
	return ok && (dir == "/" || rest == "" || rest[0] == '/')
}

// inAllowedScope returns true iff p (already Clean'd, absolute) is equal to
// or a descendant of one of PathMappings.To prefixes. When PathMappings is
// empty, the scope is unbounded (legacy behaviour).
func (w *walker) inAllowedScope(p string) bool {
	if len(w.opts.PathMappings) == 0 {
		return true
	}
	for _, m := range w.opts.PathMappings {
		if m.To != "" && hasPathPrefix(p, path.Clean(m.To)) {
			return true
		}
	}
	return false
}

// matchClassify returns (leafMatch, descendOK). A leafMatch means the path
// matches the pattern as-is; descendOK means the path is a viable directory
// prefix from which a descendant could still match. Internal: the receiver
// must already be inside the pattern's static prefix.
func matchClassify(p *Pattern, full string) (bool, bool) {
	prefix := strings.TrimRight(p.prefix, "/")
	if prefix == "." || prefix == "" {
		// no static prefix -> consider both modes
		return matchTail(p.segments, splitNonEmpty(full))
	}
	if !strings.HasPrefix(full, prefix) {
		// The walker is responsible for descending only into the prefix;
		// during the descent, all paths share the prefix. If we are
		// outside, neither condition holds.
		// However for sub-entries the path always begins with prefix,
		// so this branch is mostly unreachable defensively.
		return false, strings.HasPrefix(prefix, full+"/")
	}
	tail := strings.TrimPrefix(full, prefix)
	tail = strings.TrimPrefix(tail, "/")
	return matchTail(p.segments, splitNonEmpty(tail))
}

func splitNonEmpty(s string) []string {
	s = strings.Trim(s, "/")
	if s == "" {
		return nil
	}
	return strings.Split(s, "/")
}

// matchTail reports a full match and whether the walker should keep the
// path as a possible prefix (including an exact match).
func matchTail(segs []segment, parts []string) (leaf bool, descend bool) {
	si, pi := 0, 0
	star, end := -1, 0
	for pi < len(parts) {
		switch {
		case si < len(segs) && segs[si].kind == segDoublestar:
			// Start with an empty match. Once we reach another ** it can
			// absorb any extra components that earlier ones could take.
			star, end = si, pi
			si++
		case si < len(segs) && matchSegment(segs[si], parts[pi]):
			si++
			pi++
		case star >= 0:
			// Give the last ** one more component and retry its suffix.
			end++
			si, pi = star+1, end
		default:
			return false, false
		}
	}
	// The path is a viable prefix. Only trailing ** segments can match
	// without consuming another component.
	for si < len(segs) && segs[si].kind == segDoublestar {
		si++
	}
	return si == len(segs), true
}

func (w *walker) excluded(full string) bool {
	for _, p := range w.opts.Excludes {
		if p.Match(full) {
			return true
		}
	}
	return false
}
