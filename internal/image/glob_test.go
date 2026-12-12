package image

import (
	"strings"
	"testing"
	"time"
)

func TestGlob(t *testing.T) {
	for _, tc := range []struct {
		pattern, s string
		want       bool
	}{
		{"", "", true},
		{"", "a", false},
		{"*", "", true},
		{"*", "anything", true},
		{"a*", "a", true},
		{"a*", "ab", true},
		{"a*", "ba", false},
		{"*a", "ba", true},
		{"*a", "ab", false},
		{"a*b*c", "abc", true},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXcYYb", false},
		{"**", "x", true},
		{"build-*", "build-1", true},
		{"build-*", "build", false},
		{"1.*", "1.2.3", true},
		{"*.*", "a.b", true},
		{"*.*", "ab", false},
		{"abc", "abc", true},
		{"abc", "abd", false},
	} {
		if got := glob(tc.pattern, tc.s); got != tc.want {
			t.Errorf("glob(%q, %q) = %v, want %v", tc.pattern, tc.s, got, tc.want)
		}
	}
}

// A member picks the text and the operator the pattern: a pattern with many
// stars against a long text must not take long, whatever the text is.
func TestGlobTakesBoundedTime(t *testing.T) {
	pattern := strings.Repeat("*a", 40) + "b"
	text := strings.Repeat("a", 255)
	start := time.Now()
	if glob(pattern, text) {
		t.Error("matched")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("one match took %v", d)
	}
}
