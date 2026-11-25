//go:build linux

package fsx

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
)

// WriteFileAtomic makes name, in the directory dir, a regular file that
// holds data and has exactly the permission bits of perm, whatever the
// umask. Readers see the previous file or the new one, never a part: the
// data is written under a temporary name in the same directory, synced, and
// renamed over name; the directory is then synced, so that after a crash the
// name leads to one complete file or the other.
//
// name is a single file name. An entry of that name is replaced whatever it
// is, a symbolic link included: nothing is ever written through it.
func WriteFileAtomic(dir *os.File, name string, data []byte, perm os.FileMode) error {
	if err := checkName(name); err != nil {
		return fmt.Errorf("write file: %w", err)
	}
	defer runtime.KeepAlive(dir)
	dfd := int(dir.Fd())
	fail := func(err error) error {
		return fmt.Errorf("write %s in %s: %w", strconv.Quote(name), strconv.Quote(dir.Name()), err)
	}

	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fail(err)
	}
	tmp := "." + name + ".tmp-" + hex.EncodeToString(suffix[:])
	// O_EXCL|O_NOFOLLOW: the temporary file is a new file of ours, never
	// something that was waiting under that name.
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fail(err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	err = func() error {
		// The mode is set on the descriptor: the one given to open is
		// subject to the umask.
		if err := unix.Fchmod(fd, uint32(perm.Perm())); err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			return err
		}
		return f.Sync()
	}()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = unix.Renameat(dfd, tmp, dfd, name)
	}
	if err != nil {
		if uerr := unix.Unlinkat(dfd, tmp, 0); uerr != nil && !errors.Is(uerr, unix.ENOENT) {
			err = errors.Join(err, fmt.Errorf("remove the temporary file %s: %w", strconv.Quote(tmp), uerr))
		}
		return fail(err)
	}
	if err := unix.Fsync(dfd); err != nil {
		return fail(fmt.Errorf("sync the directory: %w", err))
	}
	return nil
}

// Mkdir creates the directory path with exactly the mode perm, which may
// carry the sticky and set-id bits, and gives it to uid and gid; -1 leaves
// that id as it is. The mode and the owner are set on a descriptor of the
// new directory, opened without following a link, so that they depend
// neither on the umask nor on what the name leads to a moment later.
//
// The directory must not exist. When a later step fails, the directory is
// removed again.
func Mkdir(path string, perm os.FileMode, uid, gid int) (err error) {
	fail := func(err error) error {
		return fmt.Errorf("create the directory %s: %w", strconv.Quote(path), err)
	}
	if err := unix.Mkdir(path, 0o700); err != nil {
		return fail(err)
	}
	defer func() {
		if err != nil {
			if rerr := unix.Rmdir(path); rerr != nil && !errors.Is(rerr, unix.ENOENT) {
				err = errors.Join(err, fmt.Errorf("remove it again: %w", rerr))
			}
		}
	}()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	defer unix.Close(fd)
	// The owner first: changing it clears the set-id bits.
	if uid != -1 || gid != -1 {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return fail(fmt.Errorf("give it to %d:%d: %w", uid, gid, err))
		}
	}
	if err := unix.Fchmod(fd, unixMode(perm)); err != nil {
		return fail(fmt.Errorf("set its mode to %04o: %w", unixMode(perm), err))
	}
	return nil
}

// unixMode turns the permission, sticky and set-id bits of an os.FileMode
// into the bits chmod(2) takes.
func unixMode(m os.FileMode) uint32 {
	bits := uint32(m.Perm())
	if m&os.ModeSticky != 0 {
		bits |= unix.S_ISVTX
	}
	if m&os.ModeSetgid != 0 {
		bits |= unix.S_ISGID
	}
	if m&os.ModeSetuid != 0 {
		bits |= unix.S_ISUID
	}
	return bits
}
