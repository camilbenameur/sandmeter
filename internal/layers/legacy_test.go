//go:build linux

package layers

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The mount of the first engine names the options its diff relies on.
func TestStackMountOptionsDoNotFollowTheKernelDefaults(t *testing.T) {
	s := &Stack{dir: "/state/x", image: []string{"/store/layer"}}
	opts, err := s.options(s.lowers())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"index=off", "metacopy=off", "redirect_dir=nofollow"} {
		if !slices.Contains(strings.Split(opts, ","), want) {
			t.Errorf("%q is not in %q", want, opts)
		}
	}
}

// A snapshot whose chain would not fit in the options of a mount is refused
// while the session is still as it was.
func TestStackSnapshotRefusesAChainTooLongToMount(t *testing.T) {
	s := &Stack{dir: t.TempDir(), image: []string{"/"}, snaps: map[string]snapshot{}}
	opts, err := s.options(s.lowers())
	if err != nil {
		t.Fatal(err)
	}
	// The longest image path that still mounts.
	s.image[0] += strings.Repeat("l", unix.Getpagesize()-1-len(opts))
	for _, d := range []string{s.path("snap"), s.path("upper")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	kept := filepath.Join(s.path("upper"), "work-of-the-session")
	if err := os.WriteFile(kept, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot(); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("Snapshot: %v, want a refusal", err)
	}
	if s.parent != "" || len(s.snaps) != 0 {
		t.Errorf("the chain changed: parent %q, %d snapshots", s.parent, len(s.snaps))
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the writable layer moved: %v", err)
	}
}
