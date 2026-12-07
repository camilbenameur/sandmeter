//go:build linux

package native

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/state"
)

// floorGuard is the free-space guard of the filesystem that holds a session's
// directory: bytes and inodes that must stay free on it. The Spec carries the
// two amounts and the directory, which is enough to read the filesystem, so
// the backend needs nothing of the state registry for it.
//
// It is a guard for the host, not a quota for the sandbox: it bounds what is
// left for everybody else. It measures like state.Floor does, with the blocks
// an unprivileged process could use (Bavail), so that the floor is reached
// earlier than the filesystem is full and never later.
type floorGuard struct {
	dir                 string
	minBytes, minInodes int64
	statfs              func(path string, st *unix.Statfs_t) error
}

func newFloorGuard(dir string, minBytes, minInodes int64) *floorGuard {
	return &floorGuard{dir: dir, minBytes: minBytes, minInodes: minInodes, statfs: unix.Statfs}
}

// check returns nil at or above the floor. Under it the error wraps
// state.ErrBelowFloor and names the floor. A filesystem that cannot be read
// is an error too: a guard that cannot tell does not say "fine".
func (f *floorGuard) check() error {
	if f.minBytes <= 0 || f.minInodes <= 0 {
		return fmt.Errorf("the free-space floor is %d bytes and %d inodes: both must be positive, the guard is always on", f.minBytes, f.minInodes)
	}
	var st unix.Statfs_t
	for {
		err := f.statfs(f.dir, &st)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("read the free space under the free-space floor at %s: %w", strconv.Quote(f.dir), err)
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
		return fmt.Errorf("%w: %s holds %d bytes free and the free-space floor is %d bytes", state.ErrBelowFloor, strconv.Quote(f.dir), free, f.minBytes)
	}
	if st.Files != 0 && st.Ffree < uint64(f.minInodes) {
		return fmt.Errorf("%w: %s has %d inodes free of %d and the free-space floor is %d", state.ErrBelowFloor, strconv.Quote(f.dir), st.Ffree, st.Files, f.minInodes)
	}
	return nil
}

// floorInterval is how often a running command's floor is read.
const floorInterval = 250 * time.Millisecond

// watch checks the floor every interval until ctx ends or a check fails, and
// calls onCross once with the first failure. It blocks.
func (f *floorGuard) watch(ctx context.Context, interval time.Duration, onCross func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := f.check(); err != nil {
			if ctx.Err() == nil {
				onCross(err)
			}
			return
		}
	}
}
