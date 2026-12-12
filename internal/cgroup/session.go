package cgroup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// Session is the group of one sandbox. It carries the limits of the session
// and never holds a process: every command runs in a leaf below it. Like a
// Parent it is a name and is safe for concurrent use.
type Session struct {
	path string
	k    *kernel
	// pids is the text written to pids.max of the session, which every
	// command leaf gets too.
	pids string
}

// values are the texts written to the limit files of a group. An empty cpu
// leaves cpu.max as the kernel made it.
type values struct {
	cpu, memory, pids string
}

// limitValues turns limits into what the kernel is told. Each limit must be
// an amount or explicitly none: the zero Limit is refused, so that a field
// nobody filled never becomes "no limit". reserve is added to a task limit.
func limitValues(cpu, memory, pids sandbox.Limit, reserve int64) (values, error) {
	var v values
	for _, l := range []struct {
		what string
		l    sandbox.Limit
	}{{"processor", cpu}, {"memory", memory}, {"task", pids}} {
		if !l.l.Valid() {
			return v, fmt.Errorf("the %s limit is %+v: a limit is a positive amount or explicitly none", l.what, l.l)
		}
	}
	if reserve < 0 {
		return v, fmt.Errorf("the task reserve is %d: it cannot be negative", reserve)
	}
	var err error
	if v.cpu, err = cpuQuota(cpu); err != nil {
		return v, err
	}
	v.memory = "max"
	if n, limited := memory.Get(); limited {
		v.memory = strconv.FormatInt(n, 10)
	}
	v.pids = "max"
	if n, limited := pids.Get(); limited {
		if n > math.MaxInt64-reserve {
			return v, fmt.Errorf("the task limit %d plus the reserve %d is more than the kernel can count", n, reserve)
		}
		v.pids = strconv.FormatInt(n+reserve, 10)
	}
	return v, nil
}

// cpuQuota formats cpu.max for a limit in thousandths of a core.
func cpuQuota(l sandbox.Limit) (string, error) {
	millis, limited := l.Get()
	if !limited {
		return "max " + strconv.Itoa(periodUsec), nil
	}
	if millis < MinCPUMillis {
		return "", fmt.Errorf("the processor limit of %d thousandths of a core is under the smallest the kernel takes, %d", millis, MinCPUMillis)
	}
	if millis > maxQuotaUsec/quotaPerMilli {
		return "", fmt.Errorf("the processor limit of %d thousandths of a core is more than the kernel takes (%d microseconds of quota per period)", millis, int64(maxQuotaUsec))
	}
	return strconv.FormatInt(millis*quotaPerMilli, 10) + " " + strconv.Itoa(periodUsec), nil
}

// apply writes the limits to the group dir. Swap is refused to the group
// whatever its memory limit: a process must never trade a memory limit for
// disk. A kernel without swap support has no memory.swap.max: nothing is
// written then, and ReadBack reports it (Applied.SwapUnavailable).
func (k *kernel) apply(dir string, v values) error {
	if v.cpu != "" {
		if err := k.write(dir, "cpu.max", v.cpu); err != nil {
			return err
		}
	}
	if err := k.write(dir, "memory.max", v.memory); err != nil {
		return err
	}
	if err := k.write(dir, "memory.swap.max", "0"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// One victim of the memory limit would leave the rest of a half-dead
	// sandbox running: the kernel kills the whole group instead.
	if err := k.write(dir, "memory.oom.group", "1"); err != nil {
		return err
	}
	return k.write(dir, "pids.max", v.pids)
}

// NewSession creates the group of the session id under p and writes its
// limits: cpu.max, memory.max, memory.swap.max (always 0), memory.oom.group
// (always 1) and pids.max. It then enables cpu, memory and pids for the
// leaves below it. It fails when the group exists, so that two sessions
// never share one, and leaves nothing behind when it fails.
//
// Of limits it reads CPUMillis, MemoryBytes and PIDs; each must be an amount
// or explicitly none. pidsReserve is added to the task limit: it is what the
// backend needs for its own processes inside the sandbox, which share the
// leaf of the command.
func (p *Parent) NewSession(id ids.ID, limits sandbox.Limits, pidsReserve int64) (*Session, error) {
	if id.IsZero() {
		return nil, errors.New("create a session cgroup: the zero identifier names no session")
	}
	v, err := limitValues(limits.CPUMillis, limits.MemoryBytes, limits.PIDs, pidsReserve)
	if err != nil {
		return nil, fmt.Errorf("session cgroup %s: %w", id, err)
	}
	s := &Session{path: filepath.Join(p.path, id.String()), k: p.k, pids: v.pids}
	err = p.k.make(s.path, func() error {
		if err := p.k.apply(s.path, v); err != nil {
			return err
		}
		return p.k.enable(s.path)
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Path returns the directory of the group.
func (s *Session) Path() string { return s.path }

// Applied is what the kernel says is in force on a session group: the
// content of its limit files, trimmed, as the kernel prints them. It is what
// a record of the command should carry, in place of what was asked for.
type Applied struct {
	// CPUMax is cpu.max: a quota and a period in microseconds, or "max" and
	// the period.
	CPUMax string
	// MemoryMax is memory.max in bytes, or "max". The kernel counts memory
	// in pages: a limit that is not a multiple of the page size reads back
	// rounded down to one.
	MemoryMax string
	// MemorySwapMax is memory.swap.max, which sandmeter sets to 0. It is
	// empty when SwapUnavailable is set.
	MemorySwapMax string
	// SwapUnavailable says that the kernel has no memory.swap.max file for
	// the group: it was built without swap support, or does not account
	// swap per group. If the host has swap all the same, the sandbox's use
	// of it is not limited, and the memory limit can be evaded through it.
	SwapUnavailable bool
	// MemoryOOMGroup is memory.oom.group, which sandmeter sets to 1.
	MemoryOOMGroup string
	// PIDsMax is pids.max: the task limit, the backend's reserve included,
	// or "max".
	PIDsMax string
}

// ReadBack reads the limit files of the session again and returns what they
// hold now. A missing memory.swap.max is not an error: it is reported in
// Applied.SwapUnavailable. Any other file that cannot be read is an error;
// the fields that could be read are filled all the same.
func (s *Session) ReadBack() (Applied, error) {
	var a Applied
	var errs []error
	read := func(name string) string {
		v, err := readFile(s.path, name)
		if err != nil {
			errs = append(errs, err)
			return ""
		}
		return strings.TrimSpace(v)
	}
	a.CPUMax = read("cpu.max")
	a.MemoryMax = read("memory.max")
	if v, err := readFile(s.path, "memory.swap.max"); errors.Is(err, fs.ErrNotExist) {
		a.SwapUnavailable = true
	} else if err != nil {
		errs = append(errs, err)
	} else {
		a.MemorySwapMax = strings.TrimSpace(v)
	}
	a.MemoryOOMGroup = read("memory.oom.group")
	a.PIDsMax = read("pids.max")
	return a, errors.Join(errs...)
}

// NewLeaf creates the leaf name of the session, for one command. The task
// limit of the session is written on the leaf as well: a fork it refuses is
// then counted in the leaf's own pids.events on every kernel, where the
// count of a fork refused by the session's limit lands in different groups
// on different kernels. Memory and processor limits stay on the session.
func (s *Session) NewLeaf(name string) (*Leaf, error) {
	if !leafName.MatchString(name) {
		return nil, fmt.Errorf("invalid cgroup leaf name %s: want a lower-case letter, then at most 30 letters, digits and hyphens", strconv.Quote(name))
	}
	l := &Leaf{path: filepath.Join(s.path, name), k: s.k}
	if err := s.k.make(l.path, func() error { return s.k.write(l.path, "pids.max", s.pids) }); err != nil {
		return nil, err
	}
	return l, nil
}

// NewHelperLeaf creates the leaf name of the session for a helper process of
// the session that is not the command, such as its egress proxy, with a
// memory and a task limit of its own. The leaf sits under the session group:
// what the helper uses counts against the session's limits too, and the leaf
// is removed with the session. Swap is refused to it, and when the kernel
// kills for the leaf's memory limit it kills everything in the leaf.
func (s *Session) NewHelperLeaf(name string, memory, pids sandbox.Limit) (*Leaf, error) {
	if !leafName.MatchString(name) {
		return nil, fmt.Errorf("invalid cgroup leaf name %s: want a lower-case letter, then at most 30 letters, digits and hyphens", strconv.Quote(name))
	}
	v, err := limitValues(sandbox.NoLimit(), memory, pids, 0)
	if err != nil {
		return nil, fmt.Errorf("cgroup leaf %s: %w", name, err)
	}
	v.cpu = "" // the processor limit is the session's
	l := &Leaf{path: filepath.Join(s.path, name), k: s.k}
	if err := s.k.make(l.path, func() error { return s.k.apply(l.path, v) }); err != nil {
		return nil, err
	}
	return l, nil
}

// Remove ends every process of the session with cgroup.kill, waits until
// none is left, and removes the leaves and then the group. Every error is
// returned. ctx bounds the wait; a Remove that gave up can be called again,
// and a group that is gone already is success.
func (s *Session) Remove(ctx context.Context) error {
	return s.k.destroy(ctx, s.path)
}
