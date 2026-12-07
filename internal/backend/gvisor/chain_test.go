//go:build linux

package gvisor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// openTempDir returns a temporary directory that anybody can search: the one
// of the testing package is closed to everybody but the user running the test.
func openTempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "gvisor-chain-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// chainTree makes a/b/c under a temporary directory with the given modes for
// a and b, and returns the directories and the id of somebody else.
func chainTree(t *testing.T, modeA, modeB os.FileMode) (a, b, c string, other uint32) {
	t.Helper()
	root := openTempDir(t)
	a, b, c = filepath.Join(root, "a"), filepath.Join(root, "a", "b"), filepath.Join(root, "a", "b", "c")
	for _, d := range []string{a, b, c} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(b, modeB); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(a, modeA); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(a, 0o755); _ = os.Chmod(b, 0o755) })
	return a, b, c, uint32(os.Getuid()) + 5000
}

func TestFirstUnsearchableByClass(t *testing.T) {
	gid := uint32(os.Getgid())
	// The directories above the test's own must let anybody in, or the
	// answers below say nothing about the directories made here.
	probe := openTempDir(t)
	if blk, err := firstUnsearchable(probe, uint32(os.Getuid())+5000, gid+5000); err != nil || blk != nil {
		t.Skipf("the temporary directory %s is not searchable by others: %+v, %v", probe, blk, err)
	}

	t.Run("others", func(t *testing.T) {
		a, _, c, other := chainTree(t, 0o755, 0o755)
		if blk, err := firstUnsearchable(c, other, gid+5000); err != nil || blk != nil {
			t.Fatalf("open directories: %+v, %v", blk, err)
		}
		if err := os.Chmod(a, 0o750); err != nil {
			t.Fatal(err)
		}
		blk, err := firstUnsearchable(c, other, gid+5000)
		if err != nil || blk == nil || blk.Path != a || blk.Mode.Perm() != 0o750 {
			t.Fatalf("a closed to others: %+v, %v", blk, err)
		}
	})
	t.Run("the group", func(t *testing.T) {
		a, _, c, other := chainTree(t, 0o710, 0o710)
		if blk, err := firstUnsearchable(c, other, gid); err != nil || blk != nil {
			t.Fatalf("a group that can search: %+v, %v", blk, err)
		}
		if err := os.Chmod(a, 0o700); err != nil {
			t.Fatal(err)
		}
		if blk, err := firstUnsearchable(c, other, gid); err != nil || blk == nil || blk.Path != a {
			t.Fatalf("a group that cannot: %+v, %v", blk, err)
		}
	})
	t.Run("the owner", func(t *testing.T) {
		_, _, c, _ := chainTree(t, 0o700, 0o700)
		uid := uint32(os.Getuid())
		if blk, err := firstUnsearchable(c, uid, gid); err != nil || blk != nil {
			t.Fatalf("the owner of 0700 directories: %+v, %v", blk, err)
		}
		// The last directory is the one that can be closed to its owner
		// without the walk itself being locked out, when the test is not root.
		if err := os.Chmod(c, 0o677); err != nil {
			t.Fatal(err)
		}
		if blk, err := firstUnsearchable(c, uid, gid); err != nil || blk == nil || blk.Path != c {
			t.Fatalf("the owner of a directory without x for the owner: %+v, %v", blk, err)
		}
	})
	t.Run("the one nearest to the root is named", func(t *testing.T) {
		a, _, c, other := chainTree(t, 0o700, 0o700)
		blk, err := firstUnsearchable(c, other, gid+5000)
		if err != nil || blk == nil || blk.Path != a {
			t.Fatalf("%+v, %v", blk, err)
		}
	})
	t.Run("links are followed and nothing is changed", func(t *testing.T) {
		a, b, c, other := chainTree(t, 0o700, 0o755)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(c, link); err != nil {
			t.Fatal(err)
		}
		before, _ := os.Stat(a)
		blk, err := firstUnsearchable(link, other, gid+5000)
		if err != nil || blk == nil || blk.Path != a {
			t.Fatalf("%+v, %v", blk, err)
		}
		after, _ := os.Stat(a)
		infoB, _ := os.Stat(b)
		if before.Mode() != after.Mode() || infoB.Mode().Perm() != 0o755 {
			t.Error("a mode was changed to make the answer yes")
		}
	})
	t.Run("a directory that is not there", func(t *testing.T) {
		if _, err := firstUnsearchable(filepath.Join(t.TempDir(), "missing"), 1, 1); err == nil {
			t.Error("no error")
		}
	})
}

func TestBlockerNamesTheDirectoryAndItsMode(t *testing.T) {
	got := blocker{Path: "/home/x", Mode: os.ModeDir | 0o700}.describe(65536)
	for _, want := range []string{`"/home/x"`, "0700", "owner 0:0", "65536"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q lacks %q", got, want)
		}
	}
}
