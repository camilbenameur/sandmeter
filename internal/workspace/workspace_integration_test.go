//go:build integration

package workspace

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// TestImportOwnsEverythingByTheSandboxRoot runs as root: after Import with an
// id base, every entry of the layer, the project directory included, belongs
// to the id the sandbox sees as its root, whatever owner the sender gave.
func TestImportOwnsEverythingByTheSandboxRoot(t *testing.T) {
	testhost.Require(t, "root")
	defer testhost.AssertClean(t)

	p, archive := mustPack(t, sample(t), Options{})
	_ = p
	layer := t.TempDir()
	if _, err := Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{IDBase: idBase}); err != nil {
		t.Fatalf("Import: %v", err)
	}
	seen := 0
	err := filepath.WalkDir(filepath.Join(layer, Dir), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		if st.Uid != idBase || st.Gid != idBase {
			t.Errorf("%s is owned by %d:%d, want %d:%d", path, st.Uid, st.Gid, idBase, idBase)
		}
		if fi.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
			t.Errorf("%s has the mode %v", path, fi.Mode())
		}
		seen++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 8 {
		t.Errorf("walked %d entries", seen)
	}
	if fi, err := os.Lstat(filepath.Join(layer, Dir)); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("the project directory: %v %v", fi, err)
	}
}

// TestSupersedeFindsRealWhiteoutsAndOpaqueMarks makes the entries overlayfs
// makes, with mknod and the trusted attribute, and checks that Supersede finds
// and drops them.
func TestSupersedeFindsRealWhiteoutsAndOpaqueMarks(t *testing.T) {
	testhost.Require(t, "root")
	defer testhost.AssertClean(t)

	upper := t.TempDir()
	ws := filepath.Join(upper, Dir)
	write(t, ws, "keep/untouched.txt", "stays", 0o644)
	write(t, ws, "opq/sub/file.txt", "sandbox", 0o644)
	write(t, ws, "opq/sibling.txt", "sandbox", 0o644)
	mknodWhiteout(t, filepath.Join(ws, "deleted.txt"))
	mknodWhiteout(t, filepath.Join(ws, "wh"))
	if err := unix.Setxattr(filepath.Join(ws, "opq"), opaqueMark, []byte("y"), 0); err != nil {
		t.Skipf("this filesystem keeps no trusted attribute: %v", err)
	}

	res, err := Supersede(context.Background(), []Layer{{Name: "upper", Dir: upper}}, files("deleted.txt", "wh/a/b.txt", "opq/sub/file.txt"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := itemsOf(res)
	want := map[string]string{
		"deleted.txt@upper":      "whiteout ",
		"wh@upper":               "whiteout ",
		"opq@upper":              "opaque ",
		"opq/sub/file.txt@upper": "file " + hashOf("sandbox"),
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	checkOrder(t, res)
	if _, err := unix.Getxattr(filepath.Join(ws, "opq"), opaqueMark, make([]byte, 1)); err == nil {
		t.Error("the opaque mark is still set")
	}
	for _, p := range []string{"deleted.txt", "wh"} {
		if _, err := os.Lstat(filepath.Join(ws, p)); err == nil {
			t.Errorf("%s is still there", p)
		}
	}
	for _, p := range []string{"keep/untouched.txt", "opq/sibling.txt"} {
		if _, err := os.Lstat(filepath.Join(ws, p)); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}
}
