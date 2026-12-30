//go:build linux

package fsx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// helperEnv turns the test binary into the helper of
// TestRemoveTreeDeeperThanTheDescriptorLimit: its value is the directory to
// work in.
const helperEnv = "FSX_TEST_DEEP_CHAIN_DIR"

func TestMain(m *testing.M) {
	if dir := os.Getenv(helperEnv); dir != "" {
		os.Exit(deepChainHelper(dir))
	}
	if mode := os.Getenv(againEnv); mode != "" {
		os.Exit(runAgainHelper(mode))
	}
	os.Exit(m.Run())
}

// makeChain creates, under the directory at root, a chain of depth nested
// directories named "d", each holding a file "f" when files is set. It walks
// down by descriptor: the path of a deep chain is longer than a path may be.
func makeChain(root string, depth int, files bool) error {
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { unix.Close(fd) }()
	for i := 0; i < depth; i++ {
		if err := unix.Mkdirat(fd, "d", 0o755); err != nil {
			return fmt.Errorf("level %d: %w", i, err)
		}
		next, err := unix.Openat(fd, "d", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("level %d: %w", i, err)
		}
		unix.Close(fd)
		fd = next
		if files {
			f, err := unix.Openat(fd, "f", unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
			if err != nil {
				return fmt.Errorf("level %d: %w", i, err)
			}
			unix.Close(f)
		}
	}
	return nil
}

// openDir opens a directory for use as the parent of RemoveTree.
func openDir(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// newTree creates an empty directory "tree" in a fresh parent that also
// holds a file the removal must leave alone, and returns the open parent and
// the path of the tree.
func newTree(t *testing.T) (parent *os.File, tree string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sibling"), []byte("stays"), 0o644); err != nil {
		t.Fatal(err)
	}
	tree = filepath.Join(dir, "tree")
	if err := os.Mkdir(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	return openDir(t, dir), tree
}

// assertGone fails unless the tree is gone and its sibling is not.
func assertGone(t *testing.T, tree string) {
	t.Helper()
	if _, err := os.Lstat(tree); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the tree is still there: lstat says %v", err)
	}
	names, err := os.ReadDir(filepath.Dir(tree))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0].Name() != "sibling" {
		var got []string
		for _, n := range names {
			got = append(got, n.Name())
		}
		t.Errorf("the parent directory holds %q, want only the sibling file: nothing may be left beside the tree, and nothing else removed", got)
	}
}

func TestRemoveTreeRemovesAnOrdinaryTree(t *testing.T) {
	parent, tree := newTree(t)
	for _, d := range []string{"a/b/c", "a/x", "e"} {
		if err := os.MkdirAll(filepath.Join(tree, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"top", "a/b/c/deep", "a/x/one", "e/with\nnewline", "e/ space ", "e/-rf"} {
		if err := os.WriteFile(filepath.Join(tree, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mkfifo(filepath.Join(tree, "a/fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTree(context.Background(), parent, "tree"); err != nil {
		t.Fatal(err)
	}
	assertGone(t, tree)
}

// TestRemoveTreeDeeperThanTheDescriptorLimit is the case the function exists
// for: a chain of directories deeper than the process may have descriptors.
// It runs in a helper process, whose limit is lowered to 64.
func TestRemoveTreeDeeperThanTheDescriptorLimit(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the helper failed: %v\n%s", err, out)
	}
	t.Logf("helper: %s", strings.TrimSpace(string(out)))
	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range left {
		// The control tree is what the standard library could not remove.
		if e.Name() != "control" {
			t.Errorf("%s was left in the directory", e.Name())
		}
	}
}

// deepChainHelper is the body of that helper process.
func deepChainHelper(dir string) int {
	const limit, depth = 64, 200
	for _, name := range []string{"tree", "control"} {
		p := filepath.Join(dir, name)
		if err := os.Mkdir(p, 0o755); err != nil {
			fmt.Println("prepare:", err)
			return 1
		}
		if err := makeChain(p, depth, true); err != nil {
			fmt.Println("prepare:", err)
			return 1
		}
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: limit, Max: limit}); err != nil {
		fmt.Println("lower the descriptor limit:", err)
		return 1
	}
	parent, err := os.Open(dir)
	if err != nil {
		fmt.Println(err)
		return 1
	}
	defer parent.Close()
	if err := RemoveTree(context.Background(), parent, "tree"); err != nil {
		fmt.Printf("RemoveTree failed on a chain of %d directories with %d descriptors: %v\n", depth, limit, err)
		return 1
	}
	if _, err := os.Lstat(filepath.Join(dir, "tree")); !errors.Is(err, os.ErrNotExist) {
		fmt.Println("RemoveTree returned nil and the tree is still there:", err)
		return 1
	}
	// For the record, what the standard library does with the same tree
	// under the same limit. Not asserted: it is not this package's to fix.
	fmt.Printf("removed a chain of %d directories with at most %d descriptors; os.RemoveAll on the same: %v\n",
		depth, limit, os.RemoveAll(filepath.Join(dir, "control")))
	return 0
}

func TestRemoveTreeVeryDeepChain(t *testing.T) {
	parent, tree := newTree(t)
	if err := makeChain(tree, 5000, false); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTree(context.Background(), parent, "tree"); err != nil {
		t.Fatal(err)
	}
	assertGone(t, tree)
}

// TestRemoveTreeDeepChainAmongTakenNames: the names used for directories
// moved to the top of the tree are not reserved. A tree that holds them
// already, as files and as directories with something in them, is removed
// all the same.
func TestRemoveTreeDeepChainAmongTakenNames(t *testing.T) {
	parent, tree := newTree(t)
	if err := os.WriteFile(filepath.Join(tree, movedPrefix+"0"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tree, movedPrefix+"1", "kept"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(tree, movedPrefix+"2"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, branch := range []string{"one", "two"} {
		p := filepath.Join(tree, branch)
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := makeChain(p, 3*maxOpenDirs+5, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveTree(context.Background(), parent, "tree"); err != nil {
		t.Fatal(err)
	}
	assertGone(t, tree)
}

func TestRemoveTreeLargeDirectory(t *testing.T) {
	parent, tree := newTree(t)
	const entries = 10000
	for i := 0; i < entries; i++ {
		name := filepath.Join(tree, "f"+strconv.Itoa(i))
		// Every tenth entry is a directory with a file in it.
		if i%10 == 0 {
			if err := os.Mkdir(name, 0o755); err != nil {
				t.Fatal(err)
			}
			name = filepath.Join(name, "inner")
		}
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveTree(context.Background(), parent, "tree"); err != nil {
		t.Fatal(err)
	}
	assertGone(t, tree)
}

// TestRemoveTreeDoesNotFollowLinks: a link inside the tree, and a link given
// as the tree itself, are removed; what they point to is not.
func TestRemoveTreeDoesNotFollowLinks(t *testing.T) {
	outside := t.TempDir()
	precious := filepath.Join(outside, "precious")
	if err := os.WriteFile(precious, []byte("survives"), 0o644); err != nil {
		t.Fatal(err)
	}
	parent, tree := newTree(t)
	if err := os.Mkdir(filepath.Join(tree, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"to-dir":      outside,
		"sub/to-file": precious,
		"sub/dangle":  "/nonexistent/target",
		"sub/up":      "../..",
	} {
		if err := os.Symlink(target, filepath.Join(tree, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveTree(context.Background(), parent, "tree"); err != nil {
		t.Fatal(err)
	}
	assertGone(t, tree)

	// The tree itself is a link to a directory.
	if err := os.Symlink(outside, tree); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTree(context.Background(), parent, "tree"); err != nil {
		t.Fatal(err)
	}
	assertGone(t, tree)

	if b, err := os.ReadFile(precious); err != nil || string(b) != "survives" {
		t.Errorf("the file outside the tree: %q, %v; a link to it, or to its directory, was followed", b, err)
	}
}

func TestRemoveTreeMissingNameIsSuccess(t *testing.T) {
	parent, tree := newTree(t)
	if err := os.WriteFile(filepath.Join(tree, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := RemoveTree(context.Background(), parent, "tree"); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	assertGone(t, tree)
	if err := RemoveTree(context.Background(), parent, "never-existed"); err != nil {
		t.Errorf("a name that never existed: %v", err)
	}
}

func TestRemoveTreeOfAFile(t *testing.T) {
	parent, tree := newTree(t)
	if err := os.Remove(tree); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tree, []byte("a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTree(context.Background(), parent, "tree"); err != nil {
		t.Fatal(err)
	}
	assertGone(t, tree)
}

func TestRemoveTreeRefusesWhatIsNotAName(t *testing.T) {
	parent, tree := newTree(t)
	for _, name := range []string{"", ".", "..", "tree/", "tree/sub", "/tree", "../x", "a\x00b"} {
		if err := RemoveTree(context.Background(), parent, name); err == nil {
			t.Errorf("RemoveTree accepted the name %q", name)
		}
	}
	if _, err := os.Stat(tree); err != nil {
		t.Errorf("the tree was touched: %v", err)
	}
}

// stopAfter is a context that reports cancellation from its n-th look on.
type stopAfter struct {
	context.Context
	looks, n int
}

func (c *stopAfter) Err() error {
	c.looks++
	if c.looks >= c.n {
		return context.Canceled
	}
	return nil
}

// TestRemoveTreeStopsWhenCancelledAndResumes: a cancelled removal returns
// the context's error and leaves the rest of the tree, and a second call
// finishes the work.
func TestRemoveTreeStopsWhenCancelledAndResumes(t *testing.T) {
	parent, tree := newTree(t)
	const entries = 4 * dirBatch
	for i := 0; i < entries; i++ {
		if err := os.WriteFile(filepath.Join(tree, "f"+strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RemoveTree(cancelled, parent, "tree"); !errors.Is(err, context.Canceled) {
		t.Fatalf("with a cancelled context: %v, want context.Canceled", err)
	}
	if left, _ := os.ReadDir(tree); len(left) != entries {
		t.Errorf("a cancelled removal removed %d entries", entries-len(left))
	}

	// Cancelled at the third look: after two batches.
	err := RemoveTree(&stopAfter{Context: context.Background(), n: 3}, parent, "tree")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled half-way: %v, want context.Canceled", err)
	}
	left, rerr := os.ReadDir(tree)
	if rerr != nil {
		t.Fatalf("the tree after a removal cancelled half-way: %v", rerr)
	}
	if len(left) == 0 || len(left) > entries-dirBatch {
		t.Errorf("%d of %d entries left after a removal cancelled after two batches of %d", len(left), entries, dirBatch)
	}

	if err := RemoveTree(context.Background(), parent, "tree"); err != nil {
		t.Fatal(err)
	}
	assertGone(t, tree)
}

// TestRemoveTreeStaysOnItsFilesystem: a directory whose device number is not
// the parent's is the root of another filesystem. It is not entered, nothing
// under it is removed, and the error names it. This is the check made when
// the directory is opened, which a mount point does not reach: the kernel
// refuses its removal first (see the test of the busy answer, and the root
// test with a real mount).
func TestRemoveTreeStaysOnItsFilesystem(t *testing.T) {
	parent, tree := newTree(t)
	inner := filepath.Join(tree, "mounted", "file")
	if err := os.MkdirAll(filepath.Dir(inner), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inner, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(parent.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	// No filesystem can be mounted here without privilege, so the removal is
	// told that the parent is on another device than it is: every directory
	// of the tree then looks like the root of a foreign filesystem.
	r := &remover{ctx: context.Background(), dev: st.Dev + 1, prefix: parent.Name(), top: -1}
	err := r.entry(int(parent.Fd()), "tree", 0)
	if !errors.Is(err, ErrOtherFilesystem) {
		t.Fatalf("error %v, want one that wraps ErrOtherFilesystem", err)
	}
	if !strings.Contains(err.Error(), tree) {
		t.Errorf("the error %q does not name the directory %s", err, tree)
	}
	if _, err := os.Stat(inner); err != nil {
		t.Errorf("a file under the foreign directory was removed: %v", err)
	}
}

// TestRemoveTreeReportsWhatItCannotRemove: an error names the entry, and the
// rest of the tree is not silently skipped.
func TestRemoveTreeReportsWhatItCannotRemove(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes entries from a read-only directory")
	}
	parent, tree := newTree(t)
	locked := filepath.Join(tree, "locked")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	err := RemoveTree(context.Background(), parent, "tree")
	if !errors.Is(err, unix.EACCES) {
		t.Fatalf("error %v, want EACCES", err)
	}
	if want := filepath.Join(locked, "f"); !strings.Contains(err.Error(), want) {
		t.Errorf("the error %q does not name %s", err, want)
	}
}
