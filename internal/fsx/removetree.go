//go:build linux

package fsx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// maxOpenDirs is how many directories of a tree RemoveTree holds open at
	// once: the tree's own directory and at most this many minus one below
	// it. It bounds the descriptors of a removal, whatever the tree.
	maxOpenDirs = 32
	// dirBatch is how many names are read from a directory at a time, and
	// the longest stretch of work between two looks at the context.
	dirBatch = 256
	// entryRetries bounds how often one name is tried again after it changed
	// kind under the removal. Nothing writes to a tree being removed, so
	// more than a few means that something does.
	entryRetries = 8
	// movedPrefix starts the names under which directories that lie too
	// deep are moved to the top of the tree. A tree that already holds such
	// names is handled like any other: a taken name is skipped.
	movedPrefix = ".fsx-moved-"
)

// ErrOtherFilesystem is wrapped by the error of RemoveTree when the tree
// holds the root of another filesystem.
var ErrOtherFilesystem = errors.New("on another filesystem")

// RemoveTree removes the entry name of the directory parent and everything
// under it. A name that does not exist is success, so that a removal that
// was interrupted, by an error, by the context or by a crash, is finished by
// calling RemoveTree again.
//
// It is written for trees that a hostile program shaped:
//
//   - It holds at most maxOpenDirs directories of the tree open, however
//     deep the tree is. A directory that lies deeper is first moved, with
//     rename, to the top of the tree being removed, and removed from there
//     on a later pass. Nothing is created for this, so a tree on a full
//     filesystem can still be removed, and a removal that stops half-way
//     leaves everything it touched inside the tree.
//   - It reads directories dirBatch names at a time, never a whole
//     directory at once, and looks at ctx between two batches.
//   - It works relative to directory descriptors and follows no link: a
//     symbolic link in the tree is removed, and what it points to is not
//     touched. No path of the tree is ever resolved from the top again.
//   - It does not leave the filesystem of parent: a directory that is the
//     root of another filesystem is not entered, and the error, which wraps
//     ErrOtherFilesystem, names it. The kernel refuses to remove a mount
//     point with EBUSY before RemoveTree could look inside, so it is that
//     refusal that is looked at: the directory's device number is compared
//     with the tree's. A mount point of the same filesystem (a bind mount)
//     has no other device number; it is reported as busy, and nothing under
//     it is touched either.
//
// name is a single file name. The caller needs the right to read and to
// write every directory of the tree, which root has.
func RemoveTree(ctx context.Context, parent *os.File, name string) error {
	return removeTree(ctx, parent, name, nil)
}

// removeTree is RemoveTree. beforeOpen, which the tests set, is called with
// the directory and the name of an entry that was found to be a directory
// with something in it, just before the removal opens it.
func removeTree(ctx context.Context, parent *os.File, name string, beforeOpen func(dirfd int, name string)) error {
	if err := checkName(name); err != nil {
		return fmt.Errorf("remove tree: %w", err)
	}
	defer runtime.KeepAlive(parent)
	pfd := int(parent.Fd())
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil {
		return fmt.Errorf("remove tree: stat %s: %w", strconv.Quote(parent.Name()), err)
	}
	r := &remover{ctx: ctx, dev: st.Dev, prefix: parent.Name(), top: -1, beforeOpen: beforeOpen}
	return r.entry(pfd, name, 0)
}

// checkName refuses anything but a plain file name.
func checkName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("%s is not a file name", strconv.Quote(name))
	}
	return nil
}

// remover is the state of one RemoveTree call.
type remover struct {
	ctx context.Context
	// dev is the filesystem of the parent directory, which the removal
	// never leaves.
	dev uint64
	// prefix and stack name where the removal is, for error messages only:
	// no path is ever built from them to be resolved.
	prefix string
	stack  []string
	// top is the descriptor of the tree's own directory while it is open,
	// and moved counts the names tried for directories moved there.
	top   int
	moved uint64
	// beforeOpen is a hook of the tests: see removeTree.
	beforeOpen func(dirfd int, name string)
}

// where names an entry of the directory the removal is in.
func (r *remover) where(name string) string {
	return strconv.Quote(filepath.Join(append(append([]string{r.prefix}, r.stack...), name)...))
}

// entry removes the entry name of the open directory dirfd. open is how many
// directories of the tree are open at this point.
//
// Invariant: an entry is unlinked, or opened with O_NOFOLLOW|O_DIRECTORY, by
// its name relative to the descriptor of its directory. Whatever the entry
// is replaced with while the removal runs, the removal acts on what is in
// that directory under that name, and never on anything outside the tree.
func (r *remover) entry(dirfd int, name string, open int) error {
	for try := 0; try < entryRetries; try++ {
		// Without AT_REMOVEDIR the kernel removes anything but a directory:
		// a file, a link (not its target), a device, a socket.
		err := unix.Unlinkat(dirfd, name, 0)
		if err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		if !errors.Is(err, unix.EISDIR) {
			return fmt.Errorf("remove %s: %w", r.where(name), err)
		}
		err = unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR)
		switch {
		case err == nil || errors.Is(err, unix.ENOENT):
			return nil
		case errors.Is(err, unix.ENOTDIR):
			continue // it stopped being a directory: unlink it
		case errors.Is(err, unix.EBUSY):
			return r.busy(dirfd, name, err)
		case !errors.Is(err, unix.ENOTEMPTY) && !errors.Is(err, unix.EEXIST):
			return fmt.Errorf("remove the directory %s: %w", r.where(name), err)
		}
		if open >= maxOpenDirs {
			return r.moveUp(dirfd, name)
		}
		if r.beforeOpen != nil {
			r.beforeOpen(dirfd, name)
		}
		fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		switch {
		case errors.Is(err, unix.ENOENT):
			return nil
		case errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR):
			continue // it stopped being a directory: unlink it
		case err != nil:
			return fmt.Errorf("open the directory %s: %w", r.where(name), err)
		}
		err = r.directory(fd, name, open+1)
		if err != nil {
			return err
		}
		err = unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR)
		switch {
		case err == nil || errors.Is(err, unix.ENOENT):
			return nil
		case errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) || errors.Is(err, unix.ENOTDIR):
			continue // something appeared in it, or took its place
		default:
			return fmt.Errorf("remove the directory %s: %w", r.where(name), err)
		}
	}
	return fmt.Errorf("remove %s: the entry kept changing while it was removed: something still writes to the tree", r.where(name))
}

// busy explains the EBUSY of the removal of a directory: the kernel gives
// it for a mount point, whatever is mounted there, before it looks at what
// the directory holds. A directory whose device number is not the tree's is
// the root of another filesystem.
func (r *remover) busy(dirfd int, name string, busy error) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil && st.Dev != r.dev {
		return fmt.Errorf("%s is %w than the tree it is in: a filesystem is mounted there, and what it holds is not removed", r.where(name), ErrOtherFilesystem)
	}
	return fmt.Errorf("remove the directory %s: %w: it is a mount point, or something is using it", r.where(name), busy)
}

// directory empties the directory behind fd, which entry opened under name,
// and closes it. open counts it.
func (r *remover) directory(fd int, name string, open int) error {
	d := os.NewFile(uintptr(fd), name)
	defer d.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat the directory %s: %w", r.where(name), err)
	}
	// Invariant: the removal stays on the filesystem of the parent. A
	// directory with another device number is the root of another
	// filesystem, mounted inside the tree: what it holds is not the tree's.
	if st.Dev != r.dev {
		return fmt.Errorf("%s is %w than the tree it is in: a filesystem is mounted there, and what it holds is not removed", r.where(name), ErrOtherFilesystem)
	}
	r.stack = append(r.stack, name)
	defer func() { r.stack = r.stack[:len(r.stack)-1] }()
	if open == 1 {
		r.top = fd
		defer func() { r.top = -1 }()
	}
	// A pass reads the directory to its end and removes what it reads.
	// Directories moved to the top of the tree land in the directory that
	// the outermost call is reading, where the pass under way may or may
	// not see them: the directory is read again until a pass finds nothing.
	for {
		seen := 0
		for {
			if err := r.ctx.Err(); err != nil {
				return fmt.Errorf("remove %s: %w", r.where(""), err)
			}
			names, err := d.Readdirnames(dirBatch)
			for _, n := range names {
				seen++
				if err := r.entry(fd, n, open); err != nil {
					return err
				}
			}
			if errors.Is(err, io.EOF) || (err == nil && len(names) == 0) {
				break
			}
			if err != nil {
				return fmt.Errorf("read the directory %s: %w", r.where(""), err)
			}
		}
		if seen == 0 {
			return nil
		}
		if _, err := d.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("read the directory %s again: %w", r.where(""), err)
		}
	}
}

// moveUp moves the directory name of dirfd, which lies too deep to be
// opened within the bound, to the top of the tree. The pass over the top
// directory removes it from there.
//
// A plain rename is enough to claim a free name: onto a file or a directory
// that holds something it fails, and the next name is tried; onto an empty
// directory it succeeds and replaces it, which removes one entry of the tree
// and is what the removal is for.
func (r *remover) moveUp(dirfd int, name string) error {
	for {
		if r.moved%dirBatch == 0 {
			if err := r.ctx.Err(); err != nil {
				return fmt.Errorf("remove %s: %w", r.where(name), err)
			}
		}
		to := movedPrefix + strconv.FormatUint(r.moved, 10)
		r.moved++
		err := unix.Renameat(dirfd, name, r.top, to)
		switch {
		case err == nil || errors.Is(err, unix.ENOENT):
			return nil
		case errors.Is(err, unix.ENOTEMPTY), errors.Is(err, unix.EEXIST), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.EISDIR):
			continue // the name is taken
		default:
			return fmt.Errorf("move the directory %s to the top of the tree being removed: %w", r.where(name), err)
		}
	}
}
