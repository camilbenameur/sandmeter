//go:build linux

package layers

import (
	"os"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/fsx"
)

// host is everything a Tree asks of the kernel and of the filesystem that
// can fail half-way through an operation: mounts, and the few changes it
// makes to its own directories. The tests replace it with one that mounts
// nothing and fails where it is told to, so that every step of every
// operation is exercised without root.
type host interface {
	// private reports whether a mount made by this process stays out of the
	// mount table of the host.
	private() (bool, error)
	// mount is mount(2).
	mount(source, target, fstype string, flags uintptr, data string) error
	// unmount is umount2(2).
	unmount(target string, flags int) error
	// mountinfo returns the mount table of this process.
	mountinfo() ([]byte, error)
	// openTree returns a detached copy of the mount at path.
	openTree(path string) (*os.File, error)
	// mkdir creates a directory with exactly this mode and owner; -1 leaves
	// an id as it is.
	mkdir(path string, perm os.FileMode, uid, gid int) error
	// chown gives a file of the tree's own making to uid and gid, without
	// following a link.
	chown(path string, uid, gid int) error
	symlink(target, link string) error
	rename(from, to string) error
	// pageSize is the size of a page, which is the most mount(2) takes as
	// options.
	pageSize() int
}

// linux is the host that does what it says.
type linux struct{}

func (linux) private() (bool, error) { return fsx.InPrivateMountNS() }

func (linux) mount(source, target, fstype string, flags uintptr, data string) error {
	return unix.Mount(source, target, fstype, flags, data)
}

func (linux) unmount(target string, flags int) error { return unix.Unmount(target, flags) }

func (linux) mountinfo() ([]byte, error) { return os.ReadFile("/proc/self/mountinfo") }

func (linux) openTree(path string) (*os.File, error) {
	fd, err := unix.OpenTree(unix.AT_FDCWD, path, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func (linux) mkdir(path string, perm os.FileMode, uid, gid int) error {
	return fsx.Mkdir(path, perm, uid, gid)
}

func (linux) chown(path string, uid, gid int) error { return os.Lchown(path, uid, gid) }

func (linux) symlink(target, link string) error { return os.Symlink(target, link) }

func (linux) rename(from, to string) error { return os.Rename(from, to) }

func (linux) pageSize() int { return os.Getpagesize() }
