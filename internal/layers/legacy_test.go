//go:build linux

package layers

import (
	"slices"
	"strings"
	"testing"
)

// The mount of the first engine names the options its diff relies on.
func TestStackMountOptionsDoNotFollowTheKernelDefaults(t *testing.T) {
	s := &Stack{dir: "/state/x", image: []string{"/store/layer"}}
	opts, err := s.options()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"index=off", "metacopy=off", "redirect_dir=nofollow"} {
		if !slices.Contains(strings.Split(opts, ","), want) {
			t.Errorf("%q is not in %q", want, opts)
		}
	}
}
