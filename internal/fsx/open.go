//go:build linux

package fsx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
)

// ErrKernelTooOld is wrapped by the error of OpenInRoot and OpenBeneath when
// the kernel does not have the system call they rest on.
var ErrKernelTooOld = errors.New("the kernel is older than the supported floor: it has no openat2")

// openRetries bounds how often an open is tried again when the kernel says
// that the tree moved under the resolution (EAGAIN) and that it could not
// tell whether the path still stayed inside.
const openRetries = 32

// OpenInRoot opens rel as if root were the root directory of the process:
// a leading slash and every ".." are resolved against root and cannot lead
// above it. A symbolic link anywhere in rel, the last component included, is
// refused (ELOOP), and so is a /proc magic link. This is how a directory is
// opened inside a tree that a sandbox wrote, before something is mounted on
// it: whatever was planted in the tree, the descriptor is of a real
// directory entry inside root, or the open fails.
//
// flags are open(2) flags; O_CLOEXEC is always set. O_CREAT and O_TMPFILE are
// refused: these functions open what exists.
func OpenInRoot(root *os.File, rel string, flags int) (*os.File, error) {
	return openat2(root, rel, flags, unix.RESOLVE_IN_ROOT)
}

// OpenBeneath is OpenInRoot with one difference: a path that would leave
// root, through a leading slash or a "..", is refused (EXDEV) and not
// brought back inside.
func OpenBeneath(root *os.File, rel string, flags int) (*os.File, error) {
	return openat2(root, rel, flags, unix.RESOLVE_BENEATH)
}

func openat2(root *os.File, rel string, flags int, scope uint64) (*os.File, error) {
	// O_TMPFILE includes the bit of O_DIRECTORY: it is asked for only when
	// all of its bits are set.
	if flags&unix.O_CREAT != 0 || flags&unix.O_TMPFILE == unix.O_TMPFILE {
		return nil, fmt.Errorf("open %s under %s: creating a file is not what this function is for", strconv.Quote(rel), strconv.Quote(root.Name()))
	}
	// Invariant: no component of the path is a link, and the resolution
	// never leaves root. The kernel enforces both during the one resolution
	// that yields the descriptor, so there is no window between a check and
	// the open.
	how := unix.OpenHow{
		Flags:   uint64(flags) | unix.O_CLOEXEC,
		Resolve: scope | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	defer runtime.KeepAlive(root)
	var err error
	for try := 0; try < openRetries; try++ {
		var fd int
		fd, err = unix.Openat2(int(root.Fd()), rel, &how)
		if err == nil {
			return os.NewFile(uintptr(fd), filepath.Join(root.Name(), rel)), nil
		}
		if errors.Is(err, unix.ENOSYS) {
			return nil, fmt.Errorf("open %s under %s: %w", strconv.Quote(rel), strconv.Quote(root.Name()), ErrKernelTooOld)
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			break
		}
	}
	return nil, fmt.Errorf("open %s under %s without following a link: %w", strconv.Quote(rel), strconv.Quote(root.Name()), err)
}
