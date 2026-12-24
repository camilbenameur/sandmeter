//go:build linux

package native

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/layers"
)

// The init runs in a user namespace, where the kernel locks the flags of the
// overlay it inherits: a remount that leaves one out fails with EPERM, and no
// sandbox with a read-only root starts.
func TestRemountOfTheRootKeepsTheFlagsOfTheOverlay(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"proc", "dev"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var remount uintptr
	real := sysMount
	sysMount = func(_, target, _ string, flags uintptr, _ string) error {
		if target == root && flags&unix.MS_REMOUNT != 0 {
			remount = flags
		}
		return nil
	}
	t.Cleanup(func() { sysMount = real })

	if err := setupRoot(initConfig{Root: root, ReadOnlyRoot: true}); err != nil {
		t.Fatal(err)
	}
	if remount&layers.OverlayFlags != layers.OverlayFlags {
		t.Errorf("the root is remounted with flags %#x: they leave out some of %#x", remount, layers.OverlayFlags)
	}
}

// A launcher may hold a directory or a writable file open without
// close-on-exec: the command must not get it.
func TestCloseOnExecFrom(t *testing.T) {
	// unix.Open, unlike os.Open, does not set close-on-exec.
	fd, err := unix.Open(t.TempDir(), unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	for name, mark := range map[string]func(int) error{"close_range": closeOnExecFrom, "/proc/self/fd": closeOnExecListed} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
			t.Fatal(err)
		}
		if err := mark(3); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil {
			t.Fatal(err)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("%s: descriptor %d would pass to the command", name, fd)
		}
	}
	if flags, err := unix.FcntlInt(os.Stderr.Fd(), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC != 0 {
		t.Errorf("standard error was marked: %v", err)
	}
}
