//go:build linux

package native

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// A link to /proc/self/fd/N leads the init to whatever descriptor N is, before
// the execve closes it: a directory of the host must not be there at all.
func TestTheInitInheritsNothingFromTheLauncher(t *testing.T) {
	dir := t.TempDir()
	leftOpen := filepath.Join(dir, "left-open")
	if err := os.Mkdir(leftOpen, 0o755); err != nil {
		t.Fatal(err)
	}
	// unix.Open, unlike os.Open, does not set close-on-exec.
	fd, err := unix.Open(leftOpen, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	handedOver, err := os.Create(filepath.Join(dir, "handed-over"))
	if err != nil {
		t.Fatal(err)
	}
	defer handedOver.Close()

	var out strings.Builder
	cmd := exec.Command("ls", "-l", "/proc/self/fd")
	cmd.Stdout = &out
	cmd.ExtraFiles = []*os.File{handedOver}
	if err := startInit(cmd); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "/handed-over") {
		t.Errorf("a file of ExtraFiles did not reach the child:\n%s", out.String())
	}
	if strings.Contains(out.String(), "/left-open") {
		t.Errorf("the child holds a directory that nobody handed to it:\n%s", out.String())
	}
}

// It takes root to hold a directory from outside of one's own root. A removed
// directory is the same case for the kernel: a link of /proc still enters it,
// and it has no path to give for it.
func TestTheWorkingDirectoryMustBeInTheSandbox(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir) // back at the end of the test
	gone := filepath.Join(dir, "gone")
	inside := filepath.Join(dir, "inside")
	for _, d := range []string{gone, inside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(gone, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink("inside", link); err != nil {
		t.Fatal(err)
	}

	if err := enterWorkdir(link); err != nil {
		t.Errorf("a link to a directory of the same root: %v", err)
	}
	if err := enterWorkdir(fmt.Sprintf("/proc/self/fd/%d", fd)); err == nil {
		t.Error("a directory without a path was accepted")
	}
}
