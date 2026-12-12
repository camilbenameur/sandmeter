package cgroup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// Parent is a group under which session groups, worker groups and helper
// leaves are created. It holds no process itself. A Parent is a name and
// keeps nothing open: it is safe for concurrent use.
type Parent struct {
	path string
	k    *kernel
}

// OpenParent returns the parent group at path, an absolute path below the
// cgroup v2 mount, after making sure that sandboxes can be created under it:
// the group exists (it is created when only its last component is missing),
// and cpu, memory and pids are enabled in cgroup.subtree_control of the
// group above it and of the group itself. What OpenParent created it removes
// again when a later step fails.
//
// The kernel lets a group hand controllers down only while it holds no
// process. A process that sits in the very group it wants as parent, as a
// service does in the group of its unit and a program does in a container,
// first moves itself into a leaf with MoveSelfToLeaf. When a group in the
// way still holds processes the error wraps ErrBusyParent and says what to
// do.
//
// Enabling controllers changes the group above path for good, and for
// everything else below it. With DirectParent that group is the root of the
// hierarchy: its cgroup.subtree_control gains cpu, memory and pids if it
// lacked them, and nothing puts it back. A parent inside a subtree delegated
// to sandmeter changes nothing outside that subtree.
func OpenParent(path string) (*Parent, error) {
	return openParent(linux, path)
}

func openParent(k *kernel, path string) (p *Parent, err error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, fmt.Errorf("cgroup parent %s: want an absolute, clean path", strconv.Quote(path))
	}
	above := filepath.Dir(path)
	v2, err := k.cgroup2(above)
	if err != nil {
		return nil, fmt.Errorf("cgroup parent %s: the group above it cannot be examined: %w", path, err)
	}
	if !v2 {
		return nil, fmt.Errorf("cgroup parent %s: %s is not on a cgroup v2 filesystem: sandmeter needs the unified hierarchy, mounted at %s", path, above, Root)
	}
	merr := k.mkdir(path)
	if merr != nil && !errors.Is(merr, fs.ErrExist) {
		return nil, fmt.Errorf("create the cgroup parent %s: %w", path, merr)
	}
	if merr == nil {
		defer func() {
			if err != nil {
				if rerr := k.rmdir(path); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
					err = errors.Join(err, fmt.Errorf("remove the cgroup %s again: %w", path, rerr))
				}
			}
		}()
	}
	// The group above must hand the controllers to path before path can
	// hand them on.
	if err := k.enable(above); err != nil {
		return nil, err
	}
	if err := k.enable(path); err != nil {
		return nil, err
	}
	return &Parent{path: path, k: k}, nil
}

// Path returns the directory of the group.
func (p *Parent) Path() string { return p.path }

// Current returns the directory of the cgroup this process is in, as
// /proc/self/cgroup names it below Root.
func Current() (string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", fmt.Errorf("find the cgroup of this process: %w", err)
	}
	return currentFrom(string(b))
}

// currentFrom reads the text of /proc/<pid>/cgroup. On the unified hierarchy
// it holds one line "0::<path>"; lines of other hierarchies, which a host in
// hybrid mode has, are skipped.
func currentFrom(text string) (string, error) {
	for _, line := range strings.Split(text, "\n") {
		rel, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		// A group that was removed under its processes is printed with this
		// suffix.
		if strings.HasSuffix(rel, " (deleted)") {
			return "", fmt.Errorf("the cgroup of this process, %s, was removed", strconv.Quote(rel))
		}
		if !strings.HasPrefix(rel, "/") || filepath.Clean(rel) != rel {
			return "", fmt.Errorf("the cgroup of this process reads %s, which is not a path below the cgroup root", strconv.Quote(rel))
		}
		return filepath.Join(Root, rel), nil
	}
	return "", errors.New("this process is in no cgroup of the unified hierarchy: /proc/self/cgroup has no \"0::\" line; sandmeter needs cgroup v2")
}

// MoveSelfToLeaf creates the group dir/name if it does not exist and moves
// this process, with all its threads, into it. It is for a process that sits
// in the group it wants to use as parent: once it has moved to a leaf, and
// if nothing else is left in dir, OpenParent can enable controllers there.
// dir is usually what Current returns.
func MoveSelfToLeaf(dir, name string) error {
	return moveToLeaf(linux, dir, name, os.Getpid())
}

func moveToLeaf(k *kernel, dir, name string, pid int) error {
	if !leafName.MatchString(name) {
		return fmt.Errorf("invalid cgroup leaf name %s: want a lower-case letter, then at most 30 letters, digits and hyphens", strconv.Quote(name))
	}
	leaf := filepath.Join(dir, name)
	merr := k.mkdir(leaf)
	if merr != nil && !errors.Is(merr, fs.ErrExist) {
		return fmt.Errorf("create the cgroup %s: %w", leaf, merr)
	}
	if err := k.write(leaf, "cgroup.procs", strconv.Itoa(pid)); err != nil {
		err = fmt.Errorf("move process %d into the cgroup %s: %w", pid, leaf, err)
		if merr == nil {
			if rerr := k.rmdir(leaf); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
				err = errors.Join(err, fmt.Errorf("remove the cgroup %s again: %w", leaf, rerr))
			}
		}
		return err
	}
	return nil
}

// NewGroup creates the worker group name under p and returns it as a Parent
// of its own: cpu, memory and pids are enabled for the groups below it. The
// service gives each connection such a group, with the worker in a leaf
// called "worker" (NewHelperLeaf) and that worker's sessions beside the
// leaf.
//
// name must be "w-" followed by 32 lower-case hexadecimal digits, the text
// of an identifier of package ids: ReclaimGroups removes groups of that form
// and no other.
func (p *Parent) NewGroup(name string) (*Parent, error) {
	if !groupName.MatchString(name) {
		return nil, fmt.Errorf("invalid worker group name %s: want \"w-\" and 32 lower-case hexadecimal digits", strconv.Quote(name))
	}
	g := &Parent{path: filepath.Join(p.path, name), k: p.k}
	if err := p.k.make(g.path, func() error { return p.k.enable(g.path) }); err != nil {
		return nil, err
	}
	return g, nil
}

// NewHelperLeaf creates the leaf name directly under p, with limits of its
// own: the leaf of a worker of the service, the leaf of the process that
// fetches an image. Each limit is an amount or explicitly none. Swap is
// refused to the leaf, and when the kernel kills for its memory limit it
// kills everything in the leaf.
func (p *Parent) NewHelperLeaf(name string, cpu, memory, pids sandbox.Limit) (*Leaf, error) {
	if !leafName.MatchString(name) {
		return nil, fmt.Errorf("invalid cgroup leaf name %s: want a lower-case letter, then at most 30 letters, digits and hyphens", strconv.Quote(name))
	}
	w, err := limitValues(cpu, memory, pids, 0)
	if err != nil {
		return nil, fmt.Errorf("cgroup leaf %s: %w", name, err)
	}
	l := &Leaf{path: filepath.Join(p.path, name), k: p.k}
	if err := p.k.make(l.path, func() error { return p.k.apply(l.path, w) }); err != nil {
		return nil, err
	}
	return l, nil
}

// Reclaim removes the session group of id with everything below it, after
// ending its processes with cgroup.kill. It is for the sweep that collects
// what a dead owner left: the group is found by the identifier alone, and a
// group that does not exist is success. ctx bounds the wait for the
// processes to end and for the kernel to let go of the groups.
//
// A session group is either directly under p (a sandmeter started as root
// without a service) or under the worker group of the connection that
// created it, <p>/w-<id>/<session id>. Both places are looked at, and only
// those: the worker groups are found by the one name pattern that NewGroup
// gives them. A session whose worker died is therefore reclaimed whether or
// not ReclaimGroups has removed the worker's group yet, and the sweep never
// reports "no process left" for a session whose command still runs.
//
// The worker group itself stays: it belongs to ReclaimGroups, which decides
// by the worker's own leaf.
func (p *Parent) Reclaim(ctx context.Context, id ids.ID) error {
	if id.IsZero() {
		return errors.New("reclaim a session cgroup: the zero identifier names no session")
	}
	where := []string{filepath.Join(p.path, id.String())}
	entries, err := os.ReadDir(p.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("list the cgroups under %s: %w", p.path, err)
	}
	for _, e := range entries {
		// Invariant: only a name of the form NewGroup gives is looked into.
		if e.IsDir() && groupName.MatchString(e.Name()) {
			where = append(where, filepath.Join(p.path, e.Name(), id.String()))
		}
	}
	var errs []error
	for _, dir := range where {
		if err := p.k.destroy(ctx, dir); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Destroy ends every process below p with cgroup.kill, waits for them to be
// gone, and removes every group below p, then p itself. Every error is
// returned, and calling Destroy again goes on where it stopped. A group that
// does not exist is success.
func (p *Parent) Destroy(ctx context.Context) error {
	return p.k.destroy(ctx, p.path)
}

// ReclaimGroups destroys the worker groups under p that lost their owner,
// and returns their names. A worker group is a group named "w-" and 32
// hexadecimal digits; its owner is the process in its "worker" leaf, so a
// group whose worker leaf is missing or holds no process has none. Whatever
// else such a group holds, sessions with processes included, is killed and
// removed with it. Groups of any other name are never touched.
//
// A group is created before its worker is started in it, and for that
// moment it looks like a group without an owner. How long that moment lasts
// depends on the load of the host, so no look can tell it from a death. Two
// rules together keep it from being taken for one. A group whose directory
// was made less than half a minute ago is never considered: the age is read
// from the directory's modification time, which the kernel sets when it
// makes the directory. The kernel may or may not set it again when a group
// is made below, so nothing here depends on that: the rule bounds the time
// a worker may take to enter its leaf, counted from the creation of its
// group, and a worker that takes longer is taken for dead. And
// ReclaimGroups looks twice, some hundred milliseconds apart, and removes
// only what had no owner both times.
func (p *Parent) ReclaimGroups(ctx context.Context) (reclaimed []string, err error) {
	first, err := p.ownerless()
	if err != nil || len(first) == 0 {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("reclaim worker cgroups under %s: %w", p.path, ctx.Err())
	case <-time.After(p.k.grace):
	}
	second, err := p.ownerless()
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, name := range first {
		if !slices.Contains(second, name) {
			continue
		}
		if err := p.k.destroy(ctx, filepath.Join(p.path, name)); err != nil {
			errs = append(errs, err)
			continue
		}
		reclaimed = append(reclaimed, name)
	}
	return reclaimed, errors.Join(errs...)
}

// ownerless lists, sorted, the worker groups under p whose worker leaf is
// missing or holds no process.
func (p *Parent) ownerless() ([]string, error) {
	entries, err := os.ReadDir(p.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list the cgroups under %s: %w", p.path, err)
	}
	var names []string
	for _, e := range entries {
		// Invariant: only a name of the form this package gives a worker
		// group is ever considered. Everything else under the parent is
		// somebody else's, or a session, which the sweep of the state
		// directory reclaims by its lock.
		if !e.IsDir() || !groupName.MatchString(e.Name()) {
			continue
		}
		if p.k.young > 0 {
			fi, err := os.Stat(filepath.Join(p.path, e.Name()))
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("examine the cgroup %s: %w", filepath.Join(p.path, e.Name()), err)
			}
			if time.Since(fi.ModTime()) < p.k.young {
				continue
			}
		}
		pids, err := procs(filepath.Join(p.path, e.Name(), workerLeaf))
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, err
		case len(pids) > 0:
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}
