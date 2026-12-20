package fileglob

import (
	"strings"
	"testing"
)

func TestMatchRecursiveSegments(t *testing.T) {
	for _, tc := range []struct {
		pattern, target string
		match, descend  bool
	}{
		{"/pki/*/tls/**/leaf.pem", "/pki/team", false, true},
		{"/pki/*/tls/**/leaf.pem", "/pki/team/other", false, false},
		{"/pki/*/*.pem", "/pki/team/leaf.pem", true, false},
		{"/pki/**/*.pem", "/pki/team/leaf.pem", true, true},
		{"/pki/*/*.pem", "/pki/team/leaf.pem/other", false, false},
		{"/pki/**/tls/**", "/pki/tls", true, true},
		{"/pki/**/tls/**/ca.pem", "/pki/tls/ca.pem", true, true},
		{"/pki/**/tls/**/ca.pem", "/pki/team/tls/sub/ca.pem", true, true},
		{"/pki/**/tls/**/ca.pem", "/pki/team/tls/sub/ca.crt", false, true},
		{"/pki/**/a/b/**/c/?.pem", "/pki/a/a/b/c/d/c/é.pem", true, true},
		{"/pki/**/a/b/**/c/?.pem", "/pki/a/a/b/c/d/c/ab.pem", false, true},
	} {
		p := MustCompile(tc.pattern)
		if got := p.Match(tc.target); got != tc.match {
			t.Errorf("%s.Match(%q) = %t, want %t", tc.pattern, tc.target, got, tc.match)
		}
		match, descend := matchClassify(&p, tc.target)
		if match != tc.match || descend != tc.descend {
			t.Errorf("classify %s against %q = (%t, %t), want (%t, %t)",
				tc.pattern, tc.target, match, descend, tc.match, tc.descend)
		}
	}
}

func TestMatchManyRecursiveSegments(t *testing.T) {
	// A missing suffix used to try every partition of the path across
	// the ** segments, even when they were separated by literal names.
	for _, prefix := range []string{strings.Repeat("**/", 24), strings.Repeat("**/a/", 12)} {
		p := MustCompile("/pki/" + prefix + "leaf.pem")
		dir := "/pki/" + strings.Repeat("a/", 24)
		if p.Match(dir+"other.pem") || !p.Match(dir+"leaf.pem") {
			t.Errorf("incorrect suffix match for %s", p.Raw())
		}
		if match, descend := matchClassify(&p, dir+"other.pem"); match || !descend {
			t.Errorf("classify %s = (%t, %t), want (false, true)", p.Raw(), match, descend)
		}
	}
}

func TestMatchManyStarsWithinSegment(t *testing.T) {
	p := MustCompile("/pki/" + strings.Repeat("*é", 16) + "*[ab]?.pem")
	prefix := "/pki/" + strings.Repeat("é", 32)
	if !p.Match(prefix+"a界.pem") || p.Match(prefix+"c界.pem") {
		t.Fatal("expected a matching character class followed by one code point")
	}
}
