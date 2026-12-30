//go:build linux

// Package claim records on disk that a process owns something of the host
// that would outlive it (a mount, a cgroup, a network link), so that another
// process can tell what a dead owner left from what a live one uses.
//
// A claim is a file under a lock. The owner holds the lock for as long as it
// lives and the kernel lets go of it when the owner ends, however it ends: a
// claim that nobody holds is the claim of an owner that is gone. There is no
// process id to trust, which another process may have by the time it is read.
//
// Invariant, kept by the callers: a claim is taken before the first thing it
// stands for is made and released after the last one is removed. Whatever a
// killed owner left then has a claim that says so.
package claim

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// content is what a claim holds. It tells a claim from any other file of the
// same name: earlier builds from source kept the process id of the owner of a
// network index, without a lock, in the file that is now the claim on that
// index.
const content = "claimed for as long as this file is locked\n"

var (
	// ErrHeld is returned by Abandoned when the owner is alive.
	ErrHeld = errors.New("its owner is alive")
	// ErrNotAClaim is returned by Abandoned for a file that Take did not make.
	ErrNotAClaim = errors.New("not a claim: nothing says whether its owner is alive")
)

// Claim is a claim held by this process. A nil Claim holds nothing, and its
// methods do nothing.
//
// The lock goes with the open file, which the garbage collector closes: a
// Claim must stay reachable for as long as it has to hold.
type Claim struct {
	path string
	file *os.File
}

// Take makes the claim path and holds it. The error wraps fs.ErrExist when
// there is a file of that name, whoever holds it.
//
// The file gets its name last, already locked: nobody ever sees a claim
// without its lock whose owner is only about to take it.
func Take(path string) (*Claim, error) {
	f, err := os.OpenFile(filepath.Dir(path), unix.O_TMPFILE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("claim %s: %w", path, err)
	}
	_, err = f.WriteString(content)
	if err == nil {
		err = lock(f)
	}
	if err == nil {
		err = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", f.Fd()), unix.AT_FDCWD, path, unix.AT_SYMLINK_FOLLOW)
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("claim %s: %w", path, err)
	}
	return &Claim{path: path, file: f}, nil
}

// Abandoned takes over the claim path from an owner that is gone. The caller
// then removes what the claim stands for and releases it; two callers never
// hold the same one. The error is ErrHeld when the owner, or another caller,
// is alive, ErrNotAClaim when the file is something else, and wraps
// fs.ErrNotExist when there is none.
func Abandoned(path string) (*Claim, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := takeOver(f, path); err != nil {
		f.Close()
		return nil, err
	}
	return &Claim{path: path, file: f}, nil
}

func takeOver(f *os.File, path string) error {
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() {
		return ErrNotAClaim
	}
	got, err := io.ReadAll(io.LimitReader(f, int64(len(content))+1))
	if err != nil {
		return err
	}
	if string(got) != content {
		return ErrNotAClaim
	}
	if err := lock(f); err != nil {
		return err
	}
	// Its owner may have released it since it was opened, and the name may
	// stand for the claim of another owner by now.
	named, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(opened, named) {
		return fmt.Errorf("%s was released: %w", path, fs.ErrNotExist)
	}
	return nil
}

func lock(f *os.File) error {
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EWOULDBLOCK):
			return ErrHeld
		}
		return err
	}
}

// Release removes the claim: what it stood for is gone. The name goes before
// the lock, so that the file is never there without its owner.
func (c *Claim) Release() error {
	if c == nil {
		return nil
	}
	err := os.Remove(c.path)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return errors.Join(err, c.file.Close())
}

// Close lets go of the claim and leaves it there, for Abandoned to find.
func (c *Claim) Close() error {
	if c == nil {
		return nil
	}
	return c.file.Close()
}

// Collect takes over, one after the other, the claims among paths whose owner
// is gone, calls remove with the path, and releases the claim once remove has
// removed everything it stands for. When remove fails the claim stays, for
// the next call. Claims of live owners are passed over. It returns the paths
// it is done with, and those that are not claims.
func Collect(paths []string, remove func(path string) error) (collected, unknown []string, err error) {
	var errs []error
	for _, path := range paths {
		c, err := Abandoned(path)
		switch {
		case errors.Is(err, ErrHeld), errors.Is(err, fs.ErrNotExist):
			continue
		case errors.Is(err, ErrNotAClaim):
			unknown = append(unknown, path)
			continue
		case err != nil:
			errs = append(errs, err)
			continue
		}
		if err := remove(path); err != nil {
			errs = append(errs, err, c.Close())
			continue
		}
		if err := c.Release(); err != nil {
			errs = append(errs, err)
			continue
		}
		collected = append(collected, path)
	}
	return collected, unknown, errors.Join(errs...)
}
