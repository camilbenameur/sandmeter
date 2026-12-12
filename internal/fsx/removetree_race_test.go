//go:build linux

package fsx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestRemoveTreeNeverFollowsALinkSwappedInForADirectory is the race that
// the O_NOFOLLOW of the removal exists for: between the moment it finds a
// directory with something in it and the moment it opens it, the sandbox
// replaces the directory with a link to a directory outside the tree. The
// removal must remove the link and leave what it pointed to alone.
func TestRemoveTreeNeverFollowsALinkSwappedInForADirectory(t *testing.T) {
	outside := t.TempDir()
	precious := filepath.Join(outside, "precious")
	if err := os.WriteFile(precious, []byte("survives"), 0o644); err != nil {
		t.Fatal(err)
	}
	parent, tree := newTree(t)
	if err := os.MkdirAll(filepath.Join(tree, "a", "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "a", "inner", "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	swapped := 0
	swap := func(dirfd int, name string) {
		if name != "a" || swapped > 0 {
			return
		}
		swapped++
		if err := unix.Renameat(dirfd, "a", dirfd, "a.moved"); err != nil {
			t.Error(err)
			return
		}
		if err := unix.Symlinkat(outside, dirfd, "a"); err != nil {
			t.Error(err)
		}
	}
	if err := removeTree(context.Background(), parent, "tree", swap); err != nil {
		t.Fatalf("RemoveTree: %v", err)
	}
	if swapped != 1 {
		t.Fatalf("the directory was swapped %d times, want once: the test did not reach the race", swapped)
	}
	assertGone(t, tree)
	if b, err := os.ReadFile(precious); err != nil || string(b) != "survives" {
		t.Errorf("the file outside the tree: %q, %v; the link that took the directory's place was followed", b, err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("the directory outside the tree: %v", err)
	}
}

// TestRemoveTreeExplainsTheBusyAnswerForAMountPoint: the kernel answers
// EBUSY to the removal of a mount point, before the removal looks inside.
// A directory with another device number is reported as another
// filesystem, and one with the tree's own, such as a bind mount, as busy.
// The root test of the state package does it with a real mount.
func TestRemoveTreeExplainsTheBusyAnswerForAMountPoint(t *testing.T) {
	parent, tree := newTree(t)
	var st unix.Stat_t
	if err := unix.Fstat(int(parent.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	r := &remover{ctx: context.Background(), dev: st.Dev + 1, prefix: parent.Name(), top: -1}
	err := r.busy(int(parent.Fd()), "tree", unix.EBUSY)
	if !errors.Is(err, ErrOtherFilesystem) || !strings.Contains(err.Error(), tree) {
		t.Errorf("a directory on another device: %v, want ErrOtherFilesystem naming %s", err, tree)
	}
	r.dev = st.Dev
	err = r.busy(int(parent.Fd()), "tree", unix.EBUSY)
	if errors.Is(err, ErrOtherFilesystem) || !errors.Is(err, unix.EBUSY) || !strings.Contains(err.Error(), tree) {
		t.Errorf("a busy directory of the tree's own filesystem: %v, want EBUSY naming %s and not ErrOtherFilesystem", err, tree)
	}
}
