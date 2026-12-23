//go:build linux

package layers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unmountedStack is a Stack over n image layers that was never mounted, with
// a change in its upper directory. No test here reaches the kernel as root.
func unmountedStack(t *testing.T, n int) *Stack {
	t.Helper()
	s := &Stack{dir: t.TempDir(), snaps: map[string]snapshot{}}
	for range n {
		s.image = append(s.image, "/var/lib/sandmeter/images/"+strings.Repeat("a", 100))
	}
	for _, d := range []string{"upper", "work", "snap", "merged"} {
		if err := os.Mkdir(filepath.Join(s.dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.dir, "upper", "work-of-the-session"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	return s
}

func checkUntouched(t *testing.T, s *Stack, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("want an error")
	}
	if _, statErr := os.Stat(filepath.Join(s.dir, "upper", "work-of-the-session")); statErr != nil {
		t.Errorf("the work of the session left the upper directory after %v", err)
	}
}

func TestARefusedSnapshotChangesNothing(t *testing.T) {
	s := unmountedStack(t, 40)
	_, err := s.Snapshot()
	checkUntouched(t, s, err)
	if s.parent != "" || len(s.snaps) != 0 {
		t.Errorf("parent %q, %d snapshots", s.parent, len(s.snaps))
	}
}

func TestAFailedMountIsRolledBack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a mount that is refused, which root's are not")
	}
	s := unmountedStack(t, 1)
	_, err := s.Snapshot()
	checkUntouched(t, s, err)
	if s.parent != "" || len(s.snaps) != 0 {
		t.Errorf("snapshot: parent %q, %d snapshots", s.parent, len(s.snaps))
	}

	s.snaps["s1"] = snapshot{dir: s.path("snap", "s1")}
	checkUntouched(t, s, s.Restore("s1"))
	if s.parent != "" {
		t.Errorf("restore: parent %q", s.parent)
	}
}
