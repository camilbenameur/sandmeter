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

// Root in a gVisor sandbox writes files that belong to root on the host, so a
// set-id file that it planted must give nothing to a user of the host, through
// the overlay or through the upper directory behind it.
func TestStackKeepsSetIDFilesFromTheHost(t *testing.T) {
	var flags uintptr
	real := sysMount
	sysMount = func(_, _, _ string, f uintptr, _ string) error {
		flags = f
		return nil
	}
	t.Cleanup(func() { sysMount = real })

	dir := filepath.Join(t.TempDir(), "stack")
	s, err := New(dir, []string{t.TempDir()}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := uintptr(unix.MS_NODEV | unix.MS_NOSUID); flags != want {
		t.Errorf("overlay mounted with flags %#x, want %#x", flags, want)
	}
	upper, _ := s.Layers()
	closed := false
	for p := filepath.Dir(upper); p != dir && p != filepath.Dir(p); p = filepath.Dir(p) {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		closed = closed || st.Mode().Perm()&0o011 == 0
	}
	if !closed {
		t.Errorf("another user can reach the upper directory %s", upper)
	}
}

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
	written := filepath.Join(dir, "rw", "upper", "written")
	for _, d := range []string{"rw", "rw/upper", "rw/work", "snap"} {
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

// The mount of the first engine names the options its diff relies on.
func TestStackMountOptionsDoNotFollowTheKernelDefaults(t *testing.T) {
	s := &Stack{dir: "/state/x", image: []string{"/store/layer"}}
	opts, err := mountOptions(s.dir, s.lowers())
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
	opts, err := mountOptions(s.dir, s.lowers())
	if err != nil {
		t.Fatal(err)
	}
	// The longest image path that still mounts.
	s.image[0] += strings.Repeat("l", unix.Getpagesize()-1-len(opts))
	for _, d := range []string{s.path("snap"), s.path("rw"), s.upper()} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	kept := filepath.Join(s.upper(), "work-of-the-session")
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

// unmountedStack is a Stack over n image layers that was never mounted, with
// a change in its upper directory. No test here reaches the kernel as root.
func unmountedStack(t *testing.T, n int) *Stack {
	t.Helper()
	s := &Stack{dir: t.TempDir(), snaps: map[string]snapshot{}}
	for range n {
		s.image = append(s.image, "/var/lib/sandmeter/images/"+strings.Repeat("a", 100))
	}
	for _, d := range []string{"rw", "rw/upper", "rw/work", "snap", "merged"} {
		if err := os.Mkdir(filepath.Join(s.dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.upper(), "work-of-the-session"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	return s
}

func checkUntouched(t *testing.T, s *Stack, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("want an error")
	}
	if _, statErr := os.Stat(filepath.Join(s.upper(), "work-of-the-session")); statErr != nil {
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
