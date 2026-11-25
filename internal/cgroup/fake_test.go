package cgroup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeFS stands in for the cgroup filesystem on a plain directory tree. It
// follows the rules of the kernel that this package relies on, and no
// others:
//
//   - a new group gets the interface files of the controllers that the group
//     above it hands down;
//   - cgroup.subtree_control takes "+name" for a controller the group has,
//     and refuses with EBUSY while the group holds processes;
//   - cgroup.kill empties the group and the groups below it;
//   - a group with a group below it, or with a process, cannot be removed.
type fakeFS struct {
	t    *testing.T
	root string
	// noSwap makes new groups come without memory.swap.max, as on a kernel
	// built without swap support.
	noSwap bool
	// fail maps "group/file", relative to the root, to the error that a
	// write to it returns.
	fail map[string]error
	// busy counts down the EBUSY answers still to give to the removal of a
	// group, by its path relative to the root.
	busy map[string]int
	// writes logs every write as "group/file=value".
	writes []string
	// killed logs the groups cgroup.kill was written to.
	killed []string
}

// newFakeFS returns a fake whose root group has the given controllers and
// already hands down those listed in enabled.
func newFakeFS(t *testing.T, controllers, enabled string) *fakeFS {
	t.Helper()
	f := &fakeFS{t: t, root: t.TempDir(), fail: map[string]error{}, busy: map[string]int{}}
	f.put(f.root, "cgroup.controllers", controllers+"\n")
	f.put(f.root, "cgroup.subtree_control", enabled+"\n")
	f.put(f.root, "cgroup.procs", "")
	f.put(f.root, "cgroup.events", "populated 0\nfrozen 0\n")
	return f
}

func (f *fakeFS) kernel() *kernel {
	return &kernel{
		mkdir: f.mkdir, rmdir: f.rmdir, write: f.write,
		cgroup2: func(dir string) (bool, error) {
			_, err := os.Stat(filepath.Join(dir, "cgroup.controllers"))
			if errors.Is(err, fs.ErrNotExist) {
				return false, nil
			}
			return err == nil, err
		},
		poll: time.Millisecond, retry: time.Millisecond, grace: time.Millisecond,
	}
}

func (f *fakeFS) rel(path string) string {
	rel, err := filepath.Rel(f.root, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		f.t.Fatalf("the package touched %s, outside the cgroup tree at %s", path, f.root)
	}
	return rel
}

func (f *fakeFS) put(dir, name, content string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// get returns the content of an interface file, trimmed.
func (f *fakeFS) get(elem ...string) string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{f.root}, elem...)...))
	if err != nil {
		f.t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func (f *fakeFS) exists(elem ...string) bool {
	_, err := os.Lstat(filepath.Join(append([]string{f.root}, elem...)...))
	return err == nil
}

func (f *fakeFS) mkdir(path string) error {
	f.rel(path)
	parent := filepath.Dir(path)
	handed, err := os.ReadFile(filepath.Join(parent, "cgroup.subtree_control"))
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: unix.ENOENT}
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		return err
	}
	f.put(path, "cgroup.subtree_control", "\n")
	f.put(path, "cgroup.procs", "")
	f.put(path, "cgroup.events", "populated 0\nfrozen 0\n")
	f.put(path, "cgroup.kill", "")
	f.put(path, "cpu.stat", "usage_usec 0\nuser_usec 0\nsystem_usec 0\n")
	f.handDown(path, strings.Fields(string(handed)))
	return nil
}

// handDown gives the group path the controllers that the group above it
// hands down, with their interface files.
func (f *fakeFS) handDown(path string, have []string) {
	f.t.Helper()
	f.put(path, "cgroup.controllers", strings.Join(have, " ")+"\n")
	fresh := func(name, content string) {
		if _, err := os.Stat(filepath.Join(path, name)); errors.Is(err, fs.ErrNotExist) {
			f.put(path, name, content)
		}
	}
	if slices.Contains(have, "cpu") {
		fresh("cpu.max", "max 100000\n")
	}
	if slices.Contains(have, "memory") {
		fresh("memory.max", "max\n")
		fresh("memory.oom.group", "0\n")
		fresh("memory.events", "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n")
		fresh("memory.peak", "0\n")
		if !f.noSwap {
			fresh("memory.swap.max", "max\n")
		}
	}
	if slices.Contains(have, "pids") {
		fresh("pids.max", "max\n")
		fresh("pids.events", "max 0\n")
		fresh("pids.peak", "0\n")
	}
}

func (f *fakeFS) rmdir(path string) error {
	rel := f.rel(path)
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	if f.busy[rel] > 0 {
		f.busy[rel]--
		return &os.PathError{Op: "rmdir", Path: path, Err: unix.EBUSY}
	}
	for _, e := range entries {
		if e.IsDir() {
			return &os.PathError{Op: "rmdir", Path: path, Err: unix.EBUSY}
		}
	}
	if b, _ := os.ReadFile(filepath.Join(path, "cgroup.procs")); strings.TrimSpace(string(b)) != "" {
		return &os.PathError{Op: "rmdir", Path: path, Err: unix.EBUSY}
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(path, e.Name())); err != nil {
			return err
		}
	}
	return os.Remove(path)
}

func (f *fakeFS) write(dir, name, val string) error {
	rel := filepath.Join(f.rel(dir), name)
	f.writes = append(f.writes, rel+"="+val)
	if err, ok := f.fail[rel]; ok {
		return &os.PathError{Op: "write", Path: filepath.Join(dir, name), Err: err}
	}
	p := filepath.Join(dir, name)
	if _, err := os.Stat(p); err != nil {
		return fmt.Errorf("write cgroup file: %w", err)
	}
	switch name {
	case "cgroup.subtree_control":
		if f.populatedHere(dir) && dir != f.root {
			return &os.PathError{Op: "write", Path: p, Err: unix.EBUSY}
		}
		have := strings.Fields(f.get(f.rel(dir), "cgroup.controllers"))
		on := strings.Fields(f.get(f.rel(dir), name))
		for _, tok := range strings.Fields(val) {
			c, add := strings.CutPrefix(tok, "+")
			if !add || !slices.Contains(have, c) {
				return &os.PathError{Op: "write", Path: p, Err: unix.ENOENT}
			}
			if !slices.Contains(on, c) {
				on = append(on, c)
			}
		}
		f.put(dir, name, strings.Join(on, " ")+"\n")
		children, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, c := range children {
			if c.IsDir() {
				f.handDown(filepath.Join(dir, c.Name()), on)
			}
		}
	case "cgroup.kill":
		if val != "1" {
			return &os.PathError{Op: "write", Path: p, Err: unix.EINVAL}
		}
		f.killed = append(f.killed, f.rel(dir))
		f.empty(dir)
	case "cgroup.procs":
		f.populate(dir, val)
	default:
		f.put(dir, name, val+"\n")
	}
	return nil
}

func (f *fakeFS) populatedHere(dir string) bool {
	b, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	return strings.TrimSpace(string(b)) != ""
}

// populate puts a process in the group dir, as a write to cgroup.procs and
// a clone into the group do.
func (f *fakeFS) populate(dir, pid string) {
	f.t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	f.put(dir, "cgroup.procs", string(b)+pid+"\n")
	for d := dir; ; d = filepath.Dir(d) {
		f.put(d, "cgroup.events", "populated 1\nfrozen 0\n")
		if d == f.root {
			break
		}
	}
}

// empty removes every process from the group dir and the groups below it.
func (f *fakeFS) empty(dir string) {
	f.t.Helper()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		f.put(p, "cgroup.procs", "")
		f.put(p, "cgroup.events", "populated 0\nfrozen 0\n")
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

// groups lists the groups below the root, sorted, as relative paths.
func (f *fakeFS) groups() []string {
	f.t.Helper()
	var out []string
	err := filepath.WalkDir(f.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p != f.root {
			out = append(out, f.rel(p))
		}
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

// parent opens the parent group "sandmeter" of a fake with every controller.
func fakeParent(t *testing.T) (*fakeFS, *Parent) {
	t.Helper()
	f := newFakeFS(t, "cpuset cpu io memory pids", "cpuset cpu io memory pids")
	p, err := openParent(f.kernel(), filepath.Join(f.root, "sandmeter"))
	if err != nil {
		t.Fatal(err)
	}
	return f, p
}
