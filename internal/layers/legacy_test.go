//go:build linux

package layers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A snapshot that cannot be mounted is refused before anything is touched.
// Nothing is mounted here, so no privilege is needed.
func TestSnapshotPastTheMountOptionsChangesNothing(t *testing.T) {
	dir := t.TempDir()
	s := &Stack{dir: dir, image: []string{"/"}, snaps: map[string]snapshot{}}
	// An image layer long enough that the options fill the page exactly.
	opts, err := mountOptions(dir, s.lowers())
	if err != nil {
		t.Fatal(err)
	}
	s.image[0] = "/" + strings.Repeat("a", unix.Getpagesize()-1-len(opts))
	if _, err := mountOptions(dir, s.lowers()); err != nil {
		t.Fatalf("the stack is meant to fit before the snapshot: %v", err)
	}
	written := filepath.Join(dir, "upper", "written")
	for _, d := range []string{"upper", "work", "snap"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(written, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot(); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("Snapshot: %v, want the options to be too long", err)
	}
	if _, err := os.Stat(written); err != nil {
		t.Errorf("the writable layer was moved: %v", err)
	}
	if s.parent != "" || len(s.snaps) != 0 {
		t.Errorf("parent %q with %d snapshots, want the stack as it was", s.parent, len(s.snaps))
	}
}
