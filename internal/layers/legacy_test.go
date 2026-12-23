//go:build linux

package layers

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Root in a gVisor sandbox writes files that belong to root on the host, so a
// set-id file that it planted must give nothing to a user of the host, through
// the overlay or through the upper directory behind it.
func TestStackKeepsSetIDFilesFromTheHost(t *testing.T) {
	var flags uintptr
	real := sysMount
	sysMount = func(_, _, _ string, f uintptr, _ string) error {
		flags = f
		return nil
	}
	t.Cleanup(func() { sysMount = real })

	dir := filepath.Join(t.TempDir(), "stack")
	s, err := New(dir, []string{t.TempDir()}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := uintptr(unix.MS_NODEV | unix.MS_NOSUID); flags != want {
		t.Errorf("overlay mounted with flags %#x, want %#x", flags, want)
	}
	upper, _ := s.Layers()
	closed := false
	for p := filepath.Dir(upper); p != dir && p != filepath.Dir(p); p = filepath.Dir(p) {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		closed = closed || st.Mode().Perm()&0o011 == 0
	}
	if !closed {
		t.Errorf("another user can reach the upper directory %s", upper)
	}
}
