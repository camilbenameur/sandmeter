package cgroup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// Root is where the unified hierarchy is mounted.
	Root = "/sys/fs/cgroup"
	// DirectParent is the parent group of a sandmeter that was started
	// directly as root, outside any unit that delegates a subtree to it.
	// Opening it changes cgroup.subtree_control of the root group: see
	// OpenParent.
	DirectParent = Root + "/sandmeter"

	// MinCPUMillis is the smallest processor limit the package can set, in
	// thousandths of a core: the kernel takes no quota under one millisecond
	// per period, and the period used here is 100 milliseconds.
	MinCPUMillis = 10
)

const (
	// periodUsec is the period written to cpu.max, quotaPerMilli the quota
	// that one thousandth of a core is worth in it, and maxQuotaUsec the
	// largest quota the kernel takes (2^44 - 1 microseconds).
	periodUsec    = 100000
	quotaPerMilli = periodUsec / 1000
	maxQuotaUsec  = 1<<44 - 1

	// treeDepth bounds how deep below a group the removal of a subtree
	// looks. The deepest tree this package builds has three levels below a
	// worker group; a sandbox has no cgroup filesystem and can add none.
	treeDepth = 8
)

// needed are the controllers a sandbox needs, in the order they are written.
var needed = []string{"cpu", "memory", "pids"}

var (
	// leafName is what a leaf may be called. A name of this form is at most
	// 31 bytes long: it can be neither a session identifier (32 hexadecimal
	// digits) nor the name of a worker group, so that a leaf is never taken
	// for either by the code that reclaims them.
	leafName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	// groupName is the name of a worker group.
	groupName = regexp.MustCompile(`^w-[0-9a-f]{32}$`)
)

// workerLeaf is the leaf of a worker group that holds the worker itself. A
// worker group whose worker leaf holds no process has lost its owner.
const workerLeaf = "worker"

// ErrBusyParent is wrapped by the error of OpenParent, NewGroup and
// NewSession when a group that must hand controllers down holds processes
// itself, which the kernel forbids.
var ErrBusyParent = errors.New("the group holds processes")

// kernel is everything the package does to the cgroup tree besides reading
// files, and the delays it waits between two looks. The tests replace it
// with one that works on a plain directory tree.
type kernel struct {
	mkdir func(path string) error
	rmdir func(path string) error
	// write writes val to the interface file name of the group dir in one
	// write, and never creates the file.
	write func(dir, name, val string) error
	// cgroup2 reports whether dir is on a cgroup v2 filesystem.
	cgroup2 func(dir string) (bool, error)
	// poll is how often a group is looked at while it empties, retry how
	// long to wait before removing again a group the kernel still calls
	// busy, and grace how long a worker group must stay without an owner
	// before ReclaimGroups removes it.
	poll, retry, grace time.Duration
	// young is how old a worker group must be before ReclaimGroups may take
	// it for abandoned, counted from the creation of its directory: a group
	// that is being set up has no process in its worker leaf yet. It is the
	// longest time a worker may take to enter its leaf.
	young time.Duration
}

var linux = &kernel{
	mkdir: func(path string) error { return unix.Mkdir(path, 0o755) },
	rmdir: unix.Rmdir,
	write: writeFile,
	cgroup2: func(dir string) (bool, error) {
		var st unix.Statfs_t
		if err := unix.Statfs(dir, &st); err != nil {
			return false, err
		}
		return st.Type == unix.CGROUP2_SUPER_MAGIC, nil
	},
	poll:  5 * time.Millisecond,
	retry: 10 * time.Millisecond,
	grace: 200 * time.Millisecond,
	young: 30 * time.Second,
}

// enable makes the group dir hand the needed controllers down to its
// children. It checks first that the group has them to give, and writes only
// what is missing.
func (k *kernel) enable(dir string) error {
	avail, err := readFile(dir, "cgroup.controllers")
	if err != nil {
		return err
	}
	have := strings.Fields(avail)
	var missing []string
	for _, c := range needed {
		if !slices.Contains(have, c) {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("the cgroup %s does not have the controllers %s (its cgroup.controllers reads %q): they must be enabled in cgroup.subtree_control of the group above it, which a unit with Delegate=yes gets from the service manager",
			dir, strings.Join(missing, ", "), strings.TrimSpace(avail))
	}
	cur, err := readFile(dir, "cgroup.subtree_control")
	if err != nil {
		return err
	}
	enabled := strings.Fields(cur)
	var add []string
	for _, c := range needed {
		if !slices.Contains(enabled, c) {
			add = append(add, "+"+c)
		}
	}
	if len(add) == 0 {
		return nil
	}
	err = k.write(dir, "cgroup.subtree_control", strings.Join(add, " "))
	if errors.Is(err, unix.EBUSY) {
		// A group that holds processes cannot hand controllers down: the
		// kernel answers EBUSY, which says nothing to an operator.
		return fmt.Errorf("%s holds processes: move them into a leaf (the packaged unit does) or pass a parent inside a delegated subtree: %w (%w)",
			dir, ErrBusyParent, err)
	}
	if err != nil {
		return fmt.Errorf("enable the controllers %s for the groups below %s: %w", strings.Join(needed, ", "), dir, err)
	}
	return nil
}

// make creates the group path and runs setup on it. When setup fails the
// group is removed again, and the error says so if that fails too.
func (k *kernel) make(path string, setup func() error) error {
	if err := k.mkdir(path); err != nil {
		return fmt.Errorf("create the cgroup %s: %w", path, err)
	}
	if err := setup(); err != nil {
		if rerr := k.rmdir(path); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("remove the cgroup %s again: %w", path, rerr))
		}
		return err
	}
	return nil
}

// kill ends every process of the group dir and of the groups below it, and
// waits until none is left or ctx ends. A group that does not exist has no
// process.
//
// Invariant: processes are ended by the kernel, through cgroup.kill, and
// never by a signal sent to a process id read from a file. A process id can
// name another process by the time it is used; cgroup.kill cannot miss, and
// nothing can fork away from it.
func (k *kernel) kill(ctx context.Context, dir string) error {
	err := k.write(dir, "cgroup.kill", "1")
	if errors.Is(err, fs.ErrNotExist) {
		if _, serr := os.Stat(dir); errors.Is(serr, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("the cgroup %s has no cgroup.kill file: its processes are not signalled one by one instead: %w", dir, err)
	}
	if err != nil {
		return fmt.Errorf("kill the processes of the cgroup %s: %w", dir, err)
	}
	return k.waitEmpty(ctx, dir)
}

// waitEmpty reads cgroup.events until it says that the group and the groups
// below it hold no process.
func (k *kernel) waitEmpty(ctx context.Context, dir string) error {
	t := time.NewTicker(k.poll)
	defer t.Stop()
	for {
		ev, err := readFlat(dir, "cgroup.events")
		if errors.Is(err, fs.ErrNotExist) {
			return nil // removed meanwhile
		}
		if err != nil {
			return err
		}
		v, ok := ev["populated"]
		if !ok {
			return fmt.Errorf("cgroup.events of %s has no \"populated\" line", dir)
		}
		if v == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for the processes of the cgroup %s to end: %w", dir, ctx.Err())
		case <-t.C:
		}
	}
}

// remove removes the empty group dir. The kernel may call a group busy for
// a moment after its last process ended: the removal is tried again until it
// succeeds or ctx ends. A group that is gone already is removed.
func (k *kernel) remove(ctx context.Context, dir string) error {
	for {
		err := k.rmdir(dir)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if !errors.Is(err, unix.EBUSY) {
			return fmt.Errorf("remove the cgroup %s: %w", dir, err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("remove the cgroup %s: %w (gave up: %w)", dir, err, ctx.Err())
		case <-time.After(k.retry):
		}
	}
}

// destroy ends every process of the group dir and of the groups below it,
// then removes those groups, deepest first, and dir itself. Every error is
// returned; a group that could not be removed keeps the groups above it, and
// calling destroy again goes on from there.
func (k *kernel) destroy(ctx context.Context, dir string) error {
	if err := k.kill(ctx, dir); err != nil {
		return err
	}
	return k.removeTree(ctx, dir, 0)
}

func (k *kernel) removeTree(ctx context.Context, dir string, depth int) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list the cgroups below %s: %w", dir, err)
	}
	var errs []error
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		child := filepath.Join(dir, e.Name())
		if depth+1 >= treeDepth {
			errs = append(errs, fmt.Errorf("the cgroup %s lies deeper than anything sandmeter creates: it is left alone", child))
			continue
		}
		if err := k.removeTree(ctx, child, depth+1); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		// The group still has children: the kernel would call it busy until
		// the context ends, and the cause is already known.
		return errors.Join(errs...)
	}
	return k.remove(ctx, dir)
}

// procs returns the process ids listed in cgroup.procs of the group dir.
func procs(dir string) ([]int, error) {
	s, err := readFile(dir, "cgroup.procs")
	if err != nil {
		return nil, err
	}
	var out []int
	for _, f := range strings.Fields(s) {
		pid, err := strconv.Atoi(f)
		if err != nil || pid <= 0 {
			return nil, fmt.Errorf("cgroup.procs of %s holds %q, which is not a process id", dir, f)
		}
		out = append(out, pid)
	}
	return out, nil
}
