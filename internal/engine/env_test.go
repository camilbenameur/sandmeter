package engine

import (
	"slices"
	"testing"
)

// An image whose config sets no HOME still gives its commands one, and a HOME
// that the image or the session set is the only one.
func TestWithHome(t *testing.T) {
	got := withHome(imageEnv(nil))
	if !slices.Contains(got, "HOME=/root") {
		t.Errorf("an image with no environment: %q", got)
	}
	for _, env := range [][]string{{"HOME=/srv"}, {"PATH=/bin", "HOME="}} {
		if got := withHome(env); !slices.Equal(got, env) {
			t.Errorf("withHome(%q) = %q", env, got)
		}
	}
}
