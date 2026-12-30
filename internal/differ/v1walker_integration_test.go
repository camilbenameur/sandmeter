//go:build integration

package differ

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

func TestDiffUpperWhiteout(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a character device")
	}
	testhost.AssertClean(t)
	lower, upper := t.TempDir(), t.TempDir()
	write(t, lower, "gone", "x")
	// An overlayfs whiteout is a character device with device number 0:0.
	if err := unix.Mknod(filepath.Join(upper, "gone"), unix.S_IFCHR|0o600, 0); err != nil {
		t.Fatal(err)
	}
	d, err := DiffUpper(t.Context(), upper, []string{lower}, 0)
	if err != nil {
		t.Fatal(err)
	}
	e := byPath(d)["gone|delete"]
	if e.Path != "gone" || e.Type != "file" {
		t.Errorf("whiteout entry = %+v (all: %+v)", e, d.Entries)
	}
}

func TestDiffUpperOpaque(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to set a trusted.* xattr")
	}
	testhost.AssertClean(t)
	lower, upper := t.TempDir(), t.TempDir()
	write(t, lower, "dir/old", "x")
	write(t, upper, "dir/new", "y")
	err := unix.Setxattr(filepath.Join(upper, "dir"), "trusted.overlay.opaque", []byte("y"), 0)
	if errors.Is(err, unix.ENOTSUP) {
		t.Skip("filesystem of the temp dir has no trusted xattr support")
	}
	if err != nil {
		t.Fatal(err)
	}
	d, err := DiffUpper(t.Context(), upper, []string{lower}, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := byPath(d)
	if e, ok := m["dir|opaque"]; !ok || e.Type != "dir" {
		t.Errorf("no opaque entry: %+v", d.Entries)
	}
	if _, ok := m["dir/new|add"]; !ok {
		t.Errorf("dir/new missing: %+v", d.Entries)
	}
}

// A new owner is a change of a directory even when its mode stays.
func TestDiffUpperDirectoryOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give a directory away")
	}
	testhost.AssertClean(t)
	lower, upper := t.TempDir(), t.TempDir()
	for _, name := range []string{"same", "user", "group"} {
		mkdir(t, lower, name, 0o755)
		mkdir(t, upper, name, 0o755)
	}
	must(t, os.Chown(filepath.Join(upper, "user"), 1, 0))
	must(t, os.Chown(filepath.Join(upper, "group"), 0, 1))
	d, err := DiffUpper(t.Context(), upper, []string{lower}, 0)
	must(t, err)
	m := byPath(d)
	if len(d.Entries) != 2 || m["user|modify"].Mode != 0o755 || m["group|modify"].Mode != 0o755 {
		t.Errorf("entries = %+v, want user and group", d.Entries)
	}
}
