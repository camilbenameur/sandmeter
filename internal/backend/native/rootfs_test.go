//go:build linux

package native

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A mount point that became a link, or that sits behind one, is a set-up
// error that names it, and nothing outside the root is opened: this is what
// keeps a second command from mounting onto what an earlier one planted.
func TestMountPointsThatAreLinksAreRefusedByName(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"real", "proc"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc", filepath.Join(dir, "tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(dir, "via")); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r := &newRoot{dir: root}

	f, err := r.open("proc", unix.O_DIRECTORY)
	if err != nil {
		t.Fatalf("a real directory: %v", err)
	}
	f.Close()

	for _, rel := range []string{"tmp", "via/x", "via"} {
		f, err := r.open(rel, unix.O_DIRECTORY)
		if err == nil {
			f.Close()
			t.Errorf("%s is or goes through a link and was opened", rel)
			continue
		}
		if !strings.Contains(err.Error(), strings.Split(rel, "/")[0]) || !strings.Contains(err.Error(), "symbolic link") {
			t.Errorf("%s: the error %q does not name the path and say why", rel, err)
		}
	}
	if _, err := r.open("absent", unix.O_DIRECTORY); !errors.Is(err, unix.ENOENT) {
		t.Errorf("a missing directory: %v, want ENOENT", err)
	}
}
