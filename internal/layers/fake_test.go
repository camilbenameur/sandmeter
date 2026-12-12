//go:build linux

package layers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/fsx"
)

// errInjected is the error of a step the test told the fake to fail.
var errInjected = errors.New("injected failure")

// idBase is the id base the tests give a Tree. The fake does not change
// owners, which only root can: it records who a directory was asked for.
const idBase = 1879048192

// fakeMount is one mount the fake holds.
type fakeMount struct {
	fstype string
	flags  uintptr
	data   string
}

// mkdirCall is one directory the Tree asked for.
type mkdirCall struct {
	path     string
	perm     os.FileMode
	uid, gid int
}

// fakeHost stands in for the kernel: it keeps a table of mounts instead of
// mounting, changes real directories under the test's temporary directory,
// and fails the n-th call of an operation when told to.
type fakeHost struct {
	t *testing.T
	// inHost says that the process is in the mount namespace of the host,
	// and privateErr that it cannot tell.
	inHost     bool
	privateErr error
	// sharedRoot says that the mounts of the namespace are still shared with
	// the host's, as after a clone that did not make them slaves.
	sharedRoot bool
	// noProc1 says that process 1 cannot be looked at, as in the packaged
	// unit without CAP_SYS_PTRACE: its namespace link and its mount table
	// answer EACCES. proc1Reads counts the attempts.
	noProc1    bool
	proc1Reads int
	// extraLines are lines added to the mount table of this process.
	extraLines []string
	page       int
	// failAt maps an operation ("mount", "unmount", "mountinfo", "openTree",
	// "mkdir", "chown", "symlink", "rename") to the number of the call that
	// fails, counted from the moment the entry was set.
	failAt map[string]int
	calls  map[string]int
	// busy is how many times an unmount without MNT_DETACH still answers
	// EBUSY, and stuck makes every unmount fail with EPERM.
	busy  int
	stuck bool
	// interrupted is how many unmount calls answer EINTR first.
	interrupted int
	// report replaces what the mount table says for an overlay; it gets the
	// flags and the data the mount was made with.
	report func(flags uintptr, data string) (mountFlags, super string)

	mounts   map[string]fakeMount
	mkdirs   []mkdirCall
	chowns   []string
	unmounts []string
}

func newFakeHost(t *testing.T) *fakeHost {
	return &fakeHost{t: t, page: 4096, failAt: map[string]int{}, calls: map[string]int{}, mounts: map[string]fakeMount{}}
}

// fail arms the n-th next call of op to fail.
func (f *fakeHost) fail(op string, n int) {
	f.failAt[op] = n
	f.calls[op] = 0
}

// step counts a call of op and returns the injected error when it is the
// one that was armed.
func (f *fakeHost) step(op string) error {
	f.calls[op]++
	if n, ok := f.failAt[op]; ok && f.calls[op] == n {
		delete(f.failAt, op)
		return fmt.Errorf("%s: %w", op, errInjected)
	}
	return nil
}

func (f *fakeHost) private() (bool, error) {
	f.proc1Reads++
	if f.noProc1 {
		return false, fmt.Errorf("read the mount namespace of process 1: %w", unix.EACCES)
	}
	return !f.inHost, f.privateErr
}

func (f *fakeHost) pageSize() int { return f.page }

func (f *fakeHost) mount(source, target, fstype string, flags uintptr, data string) error {
	if err := f.step("mount"); err != nil {
		return err
	}
	if fi, err := os.Stat(target); err != nil || !fi.IsDir() {
		return unix.ENOENT
	}
	if _, ok := f.mounts[target]; ok {
		return unix.EBUSY
	}
	if fstype == "overlay" {
		// As the kernel does: every directory the options name must exist,
		// and a lower layer must not be named twice.
		seen := map[string]bool{}
		for _, o := range strings.Split(data, ",") {
			key, value, _ := strings.Cut(o, "=")
			var dirs []string
			switch key {
			case "lowerdir":
				dirs = strings.Split(value, ":")
			case "upperdir", "workdir":
				dirs = []string{value}
			}
			for _, d := range dirs {
				real, err := filepath.EvalSymlinks(d)
				if err != nil {
					return unix.ENOENT
				}
				if fi, err := os.Stat(real); err != nil || !fi.IsDir() {
					return unix.ENOTDIR
				}
				if seen[real] {
					return unix.ELOOP
				}
				seen[real] = true
			}
		}
	}
	f.mounts[target] = fakeMount{fstype: fstype, flags: flags, data: data}
	return nil
}

func (f *fakeHost) unmount(target string, flags int) error {
	f.unmounts = append(f.unmounts, fmt.Sprintf("%s %d", filepath.Base(target), flags))
	if err := f.step("unmount"); err != nil {
		return err
	}
	if _, ok := f.mounts[target]; !ok {
		return unix.EINVAL
	}
	if f.interrupted > 0 {
		f.interrupted--
		return unix.EINTR
	}
	if f.stuck {
		return unix.EPERM
	}
	if flags&unix.MNT_DETACH == 0 && f.busy > 0 {
		f.busy--
		return unix.EBUSY
	}
	delete(f.mounts, target)
	return nil
}

// mountinfo prints the table as the kernel does: the flags of each mount,
// and for an overlay the options that are not the kernel's defaults, which
// are those of the kernels the product is tested on (index and metacopy off,
// redirects followed).
func (f *fakeHost) mountinfo() ([]byte, error) {
	if err := f.step("mountinfo"); err != nil {
		return nil, err
	}
	var b strings.Builder
	propagation := "master:1"
	if f.sharedRoot {
		propagation = "shared:1"
	}
	b.WriteString("22 1 8:1 / / rw,relatime " + propagation + " - ext4 /dev/sda1 rw\n")
	var targets []string
	for target := range f.mounts {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	for i, target := range targets {
		m := f.mounts[target]
		flags, super := mountFlags(m.flags), "rw"
		if m.fstype == "overlay" {
			var dirs []string
			for _, o := range strings.Split(m.data, ",") {
				if key, _, _ := strings.Cut(o, "="); key == "lowerdir" || key == "upperdir" || key == "workdir" {
					dirs = append(dirs, o)
				}
			}
			super = "rw," + strings.Join(dirs, ",") + ",redirect_dir=nofollow,uuid=on,nouserxattr"
			if f.report != nil {
				flags, super = f.report(m.flags, m.data)
			}
		}
		// The kernel prints the real path of a mount point.
		real, err := filepath.EvalSymlinks(target)
		if err != nil {
			real = target
		}
		fmt.Fprintf(&b, "%d 22 0:%d / %s %s master:1 - %s %s %s\n", 100+i, 50+i, strings.ReplaceAll(real, " ", `\040`), flags, m.fstype, m.fstype, super)
	}
	for _, l := range f.extraLines {
		b.WriteString(l + "\n")
	}
	return []byte(b.String()), nil
}

// hostMountinfo is the table of process 1: the root of the host is shared.
func (f *fakeHost) hostMountinfo() ([]byte, error) {
	f.proc1Reads++
	if f.noProc1 {
		return nil, unix.EACCES
	}
	if err := f.step("hostMountinfo"); err != nil {
		return nil, err
	}
	return []byte("22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"), nil
}

func mountFlags(flags uintptr) string {
	out := "rw"
	if flags&unix.MS_NOSUID != 0 {
		out += ",nosuid"
	}
	if flags&unix.MS_NODEV != 0 {
		out += ",nodev"
	}
	return out + ",relatime"
}

func (f *fakeHost) openTree(path string) (*os.File, error) {
	if err := f.step("openTree"); err != nil {
		return nil, err
	}
	if _, ok := f.mounts[path]; !ok {
		return nil, unix.EINVAL
	}
	return os.Open(path)
}

func (f *fakeHost) mkdir(path string, perm os.FileMode, uid, gid int) error {
	if err := f.step("mkdir"); err != nil {
		return err
	}
	f.mkdirs = append(f.mkdirs, mkdirCall{path, perm, uid, gid})
	return fsx.Mkdir(path, perm, -1, -1)
}

func (f *fakeHost) chown(path string, uid, gid int) error {
	if err := f.step("chown"); err != nil {
		return err
	}
	f.chowns = append(f.chowns, fmt.Sprintf("%s %d:%d", path, uid, gid))
	return nil
}

func (f *fakeHost) symlink(target, link string) error {
	if err := f.step("symlink"); err != nil {
		return err
	}
	return os.Symlink(target, link)
}

func (f *fakeHost) rename(from, to string) error {
	if err := f.step("rename"); err != nil {
		return err
	}
	return os.Rename(from, to)
}

// asked returns the last request for the directory at path.
func (f *fakeHost) asked(path string) mkdirCall {
	f.t.Helper()
	for i := len(f.mkdirs) - 1; i >= 0; i-- {
		if f.mkdirs[i].path == path {
			return f.mkdirs[i]
		}
	}
	f.t.Fatalf("no directory was asked for at %s", path)
	return mkdirCall{}
}

// imageLayers creates n layer directories, each with a file named after it,
// and returns them bottom first.
func imageLayers(t *testing.T, n int) []string {
	t.Helper()
	base := t.TempDir()
	out := make([]string, n)
	for i := range out {
		out[i] = filepath.Join(base, fmt.Sprintf("layer%d", i))
		if err := os.Mkdir(out[i], 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// newTree creates a Tree on a fake host, with an image of two layers and a
// workspace layer.
func newTree(t *testing.T) (*Tree, *fakeHost) {
	t.Helper()
	h := newFakeHost(t)
	layers := imageLayers(t, 3)
	tree, err := create(h, filepath.Join(t.TempDir(), "session"), Config{
		Image: layers[:2], Workspace: layers[2], IDBase: idBase, Hostname: "box",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tree.Close(context.Background()) })
	return tree, h
}

// listTree lists every path under dir with its type, as a snapshot of what
// is on disk. What lies in the trash of a tree is left out: it is being
// removed in the background, and is there or not from one look to the next.
func listTree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		rel, _ := filepath.Rel(dir, p)
		if strings.HasPrefix(rel, filepath.Join("rw", "trash")+string(filepath.Separator)) {
			if fi != nil && fi.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err != nil {
			return err
		}
		line := rel + " " + fi.Mode().String()
		if fi.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(p)
			line += " -> " + target
		}
		out = append(out, line)
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}
