package cgroup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// Leaf is a group that holds processes: one command of a session, a helper
// of a session, a worker of the service. It is a name and is safe for
// concurrent use.
type Leaf struct {
	path string
	k    *kernel
}

// Path returns the directory of the group.
func (l *Leaf) Path() string { return l.path }

// Open returns a descriptor of the leaf for
// SysProcAttr{UseCgroupFD: true, CgroupFD: int(f.Fd())}: the child is then
// created inside the leaf and never runs outside its limits. The caller
// closes the file once the child has started.
func (l *Leaf) Open() (*os.File, error) {
	fd, err := unix.Open(l.path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open the cgroup %s: %w", l.path, err)
	}
	return os.NewFile(uintptr(fd), l.path), nil
}

// Procs returns the ids of the processes in the leaf, as cgroup.procs lists
// them now. They are for reports and for reading /proc: by the time an id is
// used the process may be gone and the id given to another, so nothing is
// ever signalled by it. Kill ends the processes of a leaf.
func (l *Leaf) Procs() ([]int, error) {
	return procs(l.path)
}

// Kill ends every process of the leaf with cgroup.kill and waits until none
// is left or ctx ends. A leaf that no longer exists is success.
func (l *Leaf) Kill(ctx context.Context) error {
	return l.k.kill(ctx, l.path)
}

// Remove ends the processes of the leaf as Kill does and removes the group.
// It is idempotent, and a Remove that gave up because ctx ended can be
// called again.
func (l *Leaf) Remove(ctx context.Context) error {
	return l.k.destroy(ctx, l.path)
}

// Counters reads the resource counters of the leaf: what the command that
// ran in it used, since the leaf was created.
//
//	MemoryPeakBytes  memory.peak
//	PIDsPeak         pids.peak
//	OOMKills         memory.events, key oom_kill
//	CPUUsageUsec     cpu.stat, key usage_usec
//	PIDsMaxHits      pids.events, key max
//
// A counter whose file, or whose key in the file, the kernel does not
// provide is nil: absent, not zero. A file that exists and cannot be read,
// or that does not parse, is an error: the counters that depend on it are
// nil, the others are still returned, and the Err field of the result says
// the same as the error. Scope is left empty: the caller knows what ran in
// the leaf.
//
// Invariant: no counter is ever a number the kernel did not print. A zero
// stands for a measured zero, and a record built from these counters cannot
// claim "no out-of-memory kill" on a host that could not have counted one.
func (l *Leaf) Counters() (sandbox.Counters, error) {
	var c sandbox.Counters
	var errs []error
	single := func(name string) *int64 {
		v, err := readInt(l.path, name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		return &v
	}
	keyed := func(name, key string) *int64 {
		m, err := readFlat(l.path, name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		v, ok := m[key]
		if !ok {
			return nil
		}
		return &v
	}
	c.MemoryPeakBytes = single("memory.peak")
	c.PIDsPeak = single("pids.peak")
	c.OOMKills = keyed("memory.events", "oom_kill")
	c.CPUUsageUsec = keyed("cpu.stat", "usage_usec")
	c.PIDsMaxHits = keyed("pids.events", "max")
	if err := errors.Join(errs...); err != nil {
		c.Err = strings.ReplaceAll(err.Error(), "\n", "; ")
		return c, fmt.Errorf("read the counters of the cgroup %s: %w", l.path, err)
	}
	return c, nil
}
