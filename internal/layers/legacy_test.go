//go:build linux

package layers

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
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

// RemoveTree moves what lies too deep to the top of the tree it removes. Close
// keeps that top inside rw and snap, which no other user may enter, also when
// the removal stops half-way.
func TestAHalfDoneCloseMovesNothingOfTheSandboxIntoTheSessionDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a removal that is refused, which root's are not")
	}
	s := unmountedStack(t, 1)
	// The upper layer and a snapshot, each deeper than RemoveTree holds open,
	// with at the end a directory that it cannot empty.
	for _, root := range []string{s.upper(), s.path("snap", "s1")} {
		locked := filepath.Join(root, strings.Repeat("d/", 40), "locked")
		if err := os.MkdirAll(locked, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(locked, "tool"), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0o555); err != nil {
			t.Fatal(err)
		}
	}
	unlock := func() {
		_ = filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, _ error) error {
			if d != nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	}
	t.Cleanup(unlock)

	if err := s.Close(); err == nil {
		t.Fatal("want an error")
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !slices.Contains([]string{"base", "rw", "snap", "merged"}, e.Name()) {
			t.Errorf("%s was moved into the session directory", e.Name())
		}
	}

	unlock()
	if err := s.Close(); err != nil {
		t.Errorf("the next call: %v", err)
	}
	if _, err := os.Lstat(s.dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the session directory is still there: %v", err)
	}
}

// A Stack that was never created owns no rw or snap of the current directory.
func TestCloseOfAZeroStackRemovesNothing(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, d := range []string{"rw", "snap"} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := (&Stack{}).Close(); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"rw", "snap"} {
		if _, err := os.Stat(d); err != nil {
			t.Errorf("Close removed it: %v", err)
		}
	}
}

// deepTreeEnv makes the test below the helper process that it starts: its
// value is the directory to work in.
const deepTreeEnv = "SANDMETER_LAYERS_TEST_DEEP_TREE"

// A command chooses how deep its directories go. A removal that holds one
// descriptor for every level never gets through a tree deeper than the limit
// on open files, and the session could then neither be restored nor stopped.
// The limit is lowered in a process of its own.
func TestStackRemovesATreeDeeperThanTheLimitOnOpenFiles(t *testing.T) {
	if dir := os.Getenv(deepTreeEnv); dir != "" {
		removeDeepTrees(t, filepath.Join(dir, "stack"))
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), deepTreeEnv+"="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

func removeDeepTrees(t *testing.T, dir string) {
	sysMount = func(_, _, _ string, _ uintptr, _ string) error { return nil }
	s, err := New(dir, []string{"/"}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 64, Max: 64}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name string
		do   func() error
		gone string
	}{
		{"Restore", func() error { return s.Restore("image") }, s.path("rw", "discarded")},
		{"Close", s.Close, dir},
	} {
		if err := os.MkdirAll(filepath.Join(s.upper(), strings.Repeat("d/", 500)), 0o755); err != nil {
			t.Fatal(err)
		}
		s.mounted = false // nothing was: the mount above is a stand-in
		if err := step.do(); err != nil {
			t.Errorf("%s: %v", step.name, err)
		}
		if _, err := os.Lstat(step.gone); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left %s behind: %v", step.name, step.gone, err)
		}
	}
}
