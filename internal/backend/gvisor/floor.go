//go:build linux

package gvisor

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// errBelowFloor is wrapped by the error of a check that finds the filesystem
// under the floor. The package does not import the state registry: the
// program that still carries the first backend must not link it.
var errBelowFloor = errors.New("the state filesystem is under its free-space floor")

// spaceFloor is the free-space guard of the filesystem that holds a session:
// an amount of bytes and a number of inodes that must stay free on it. It is
// a guard for the host and not a quota for the sandbox.
//
// It reads the filesystem of the session's directory and opens nothing else.
// The registry of the state package would do the same, but opening a registry
// applies the format rule to the state directory, which closes it to every
// user but its owner: a backend that opened it would undo, under a running
// session, the group access that the user namespace mapping needs on the way
// to the session.
type spaceFloor struct {
	dir                 string
	minBytes, minInodes int64
	statfs              func(path string, st *unix.Statfs_t) error
}

func newSpaceFloor(dir string, minBytes, minInodes int64) (floorGuard, error) {
	if minBytes <= 0 || minInodes <= 0 {
		return nil, fmt.Errorf("the free-space floor is %d bytes and %d inodes: both must be positive, the guard is always on", minBytes, minInodes)
	}
	return &spaceFloor{dir: dir, minBytes: minBytes, minInodes: minInodes, statfs: unix.Statfs}, nil
}

// Check returns nil when the filesystem is at or above the floor, and
// otherwise an error that wraps errBelowFloor. Free space is measured
// with Bavail, what a process without the privilege to use the reserved
// blocks sees; a filesystem that cannot be read is an error: a guard that
// cannot tell does not say "fine". A filesystem that reports no inode total
// has no inode floor.
func (f *spaceFloor) Check() error {
	var st unix.Statfs_t
	for {
		err := f.statfs(f.dir, &st)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("read the free space of the filesystem of %s: %w", strconv.Quote(f.dir), err)
		}
	}
	unit := uint64(st.Frsize)
	if st.Frsize <= 0 {
		unit = uint64(st.Bsize)
	}
	free := st.Bavail * unit
	if st.Bavail != 0 && free/st.Bavail != unit {
		free = ^uint64(0) // more than can be counted is enough
	}
	if free < uint64(f.minBytes) {
		return fmt.Errorf("%w: the filesystem of %s holds %d bytes free and the floor is %d bytes. Free space on it, or run \"sandmeterd gc\" to remove what ended sessions left",
			errBelowFloor, strconv.Quote(f.dir), free, f.minBytes)
	}
	if st.Files != 0 && st.Ffree < uint64(f.minInodes) {
		return fmt.Errorf("%w: the filesystem of %s has %d inodes free of %d and the floor is %d. Remove files on it, or run \"sandmeterd gc\" to remove what ended sessions left",
			errBelowFloor, strconv.Quote(f.dir), st.Ffree, st.Files, f.minInodes)
	}
	return nil
}

// Watch checks the floor every interval until ctx ends or a check fails, and
// then calls onCross once with the error of that check. A command that is
// already over is not reported as stopped by the guard.
func (f *spaceFloor) Watch(ctx context.Context, interval time.Duration, onCross func(error)) {
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := f.Check(); err != nil {
			if ctx.Err() == nil {
				onCross(err)
			}
			return
		}
	}
}

// Close implements floorGuard: nothing is held open.
func (f *spaceFloor) Close() error { return nil }
