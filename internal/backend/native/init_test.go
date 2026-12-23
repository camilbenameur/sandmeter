//go:build linux

package native

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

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
