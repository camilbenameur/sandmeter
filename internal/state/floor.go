//go:build linux

package state

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// ErrBelowFloor is wrapped by the error of Floor.Check when the state
// filesystem has less free space, or fewer free inodes, than the floor.
var ErrBelowFloor = errors.New("the state filesystem is under its free-space floor")

// Floor is the free-space guard of the state filesystem: an amount of bytes
// and a number of inodes that must stay free on it.
//
// It is a guard for the host, not a quota for a sandbox. It bounds what is
// left for everybody, not what one session may write: a session can use
// everything above the floor, other sessions' share included, and what it
// wrote stays written when the floor is reached. What the guard gives is
// that a sandbox cannot fill the filesystem to the last block: commands are
// refused under the floor, and a running command is killed when it is
// crossed.
type Floor struct {
	root                string
	minBytes, minInodes int64
	statfs              func(path string, st *unix.Statfs_t) error
}

// Floor returns the guard of the filesystem that holds the state directory.
// Both amounts must be positive: the guard has no "off".
func (r *Registry) Floor(minBytes, minInodes int64) *Floor {
	return &Floor{root: r.root, minBytes: minBytes, minInodes: minInodes, statfs: r.statfs}
}

// Check reads the filesystem and returns nil when it is at or above the
// floor. Under it, the error wraps ErrBelowFloor and says how much is free,
// what the floor is and what to do. Free space is measured with Bavail, the
// figure that a process without the privilege to use the reserved blocks
// sees. The writes of an overlay run with the credentials of whoever mounted
// it and may use those blocks, so Bavail is a lower bound for what is left
// to them: the floor is reached earlier than the filesystem is full, never
// later.
//
// A filesystem that reports no inode total, as some do, has no inode floor:
// there is nothing to compare with.
//
// A floor that is not positive, and a filesystem that cannot be read, are
// errors too: a guard that cannot tell does not say "fine".
func (f *Floor) Check() error {
	if f.minBytes <= 0 || f.minInodes <= 0 {
		return fmt.Errorf("the free-space floor is %d bytes and %d inodes: both must be positive, the guard is always on", f.minBytes, f.minInodes)
	}
	var st unix.Statfs_t
	for {
		err := f.statfs(f.root, &st)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("read the free space of the state filesystem at %s: %w", strconv.Quote(f.root), err)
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
		return fmt.Errorf("%w: %s holds %d bytes free (%s) and the floor is %d bytes (%s). Free space on that filesystem, or run \"sandmeterd gc\" to remove what ended sessions left",
			ErrBelowFloor, strconv.Quote(f.root), free, human(free), f.minBytes, human(uint64(f.minBytes)))
	}
	if st.Files != 0 && st.Ffree < uint64(f.minInodes) {
		return fmt.Errorf("%w: %s has %d inodes free of %d and the floor is %d. Remove files on that filesystem, or run \"sandmeterd gc\" to remove what ended sessions left",
			ErrBelowFloor, strconv.Quote(f.root), st.Ffree, st.Files, f.minInodes)
	}
	return nil
}

// Watch checks the floor every interval until ctx ends or a check fails. On
// the first check that fails it calls onCross once, with the error of that
// check, and returns: it is how a running command is stopped when the floor
// is crossed. Watch blocks; run it in a goroutine of its own. An interval
// that is not positive is taken as one second.
func (f *Floor) Watch(ctx context.Context, interval time.Duration, onCross func(error)) {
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
			// The context may have ended while the filesystem was read: a
			// command that is over is not reported as stopped by the guard.
			if ctx.Err() == nil {
				onCross(err)
			}
			return
		}
	}
}

// human prints a number of bytes with a binary unit, for the reader of an
// error message; the exact number is always printed beside it.
func human(n uint64) string {
	const units = "KMGTPE"
	if n < 1024 {
		return strconv.FormatUint(n, 10) + " B"
	}
	div, exp := uint64(1024), 0
	for m := n / 1024; m >= 1024 && exp < len(units)-1; m /= 1024 {
		div *= 1024
		exp++
	}
	return strconv.FormatFloat(float64(n)/float64(div), 'f', 1, 64) + " " + string(units[exp]) + "iB"
}
