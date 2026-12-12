//go:build integration

package differ

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// As the host's root, on a filesystem that keeps trusted attributes, the
// check passes with the kernel's own reader and leaves nothing behind. The
// walk also reads a real opaque mark as a mark, which is what the check
// stands for.
func TestCheckTrustedXattrsAsRoot(t *testing.T) {
	testhost.Require(t, testhost.Root)
	testhost.AssertClean(t)

	dir := t.TempDir()
	if err := CheckTrustedXattrs(dir, nil); err != nil {
		t.Fatalf("CheckTrustedXattrs(%s) as root: %v; run the integration tests with a TMPDIR on a filesystem that stores trusted attributes (not an overlay or a FUSE mount)", dir, err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("the check left %d entries in %s (error %v)", len(left), dir, err)
	}

	mark := filepath.Join(dir, "marked")
	if err := os.Mkdir(mark, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(mark, opaqueMark, []byte("y"), 0); err != nil {
		t.Fatalf("set %s on %s: %v", opaqueMark, mark, err)
	}
	fd, err := openRoot(mark)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	w := &walker{xattrs: kernelXattrs{}}
	if opaque, err := w.opaque(fd); err != nil || !opaque {
		t.Errorf("opaque(%s) = %v, %v; want true: the walk does not read the mark it was meant to", mark, opaque, err)
	}
}
