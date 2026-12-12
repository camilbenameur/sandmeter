package image

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// octalField writes v into field as tar does: zero-padded octal,
// NUL-terminated.
func octalField(field []byte, v int64) {
	copy(field, fmt.Sprintf("%0*o", len(field)-1, v))
}

// sparseTar is an archive of one entry in the old GNU sparse form, which
// archive/tar reads and does not write: a file of realSize bytes whose only
// data is one byte at offset 0. It is two kilobytes long whatever realSize
// is.
func sparseTar(name string, realSize int64) []byte {
	var h [512]byte
	copy(h[0:100], name)
	octalField(h[100:108], 0o644)
	octalField(h[108:116], 0)
	octalField(h[116:124], 0)
	octalField(h[124:136], 1)
	octalField(h[136:148], 0)
	h[156] = tar.TypeGNUSparse
	copy(h[257:265], "ustar  \x00")
	octalField(h[386:398], 0)
	octalField(h[398:410], 1)
	octalField(h[483:495], realSize)
	copy(h[148:156], "        ")
	sum := 0
	for _, c := range h {
		sum += int(c)
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))

	var buf bytes.Buffer
	buf.Write(h[:])
	buf.WriteString("x")
	buf.Write(make([]byte, 511))
	buf.Write(make([]byte, 1024))
	return buf.Bytes()
}

// A filesystem that shows room at first and then less: what the free space
// looks like to a pull while the files of a layer fill the disk. free is the
// space that is left once the pull has started, in bytes, and files the
// inodes.
func shrinking(calls *atomic.Int32, free int64, files uint64) func(string, *unix.Statfs_t) error {
	return func(path string, st *unix.Statfs_t) error {
		st.Bsize = 4096
		st.Files = 10_000_000
		if calls.Add(1) == 1 {
			st.Bavail = 1 << 30
			st.Ffree = 10_000_000
		} else {
			st.Bavail = uint64(free / 4096)
			st.Ffree = files
		}
		return nil
	}
}

// A sparse entry costs nothing in the stream and its full size on the disk.
// A floor that is looked at every so many bytes of stream never sees it: the
// size a header announces is checked before the file is written.
func TestASparseFileThatDoesNotFitAboveTheFloorIsNotWritten(t *testing.T) {
	d := craft(t, [][]byte{sparseTar("holes", 200<<20)}, nil)
	skipAsRoot(t)
	var calls atomic.Int32
	s := &Store{
		Root:    t.TempDir() + "/store",
		Spawner: &scripted{d: d, run: serveAll},
		Limits:  Limits{MinFreeBytes: 8 << 20},
		// 100 MiB are free and 8 MiB must stay free: 200 MiB do not fit.
		statfs: shrinking(&calls, 100<<20, 10_000_000),
	}
	start := time.Now()
	_, err := s.Pull(context.Background(), pullRef)
	if err == nil || !strings.Contains(err.Error(), "not enough free space") || !strings.Contains(err.Error(), "the next file takes 209715200") {
		t.Fatalf("Pull = %v", err)
	}
	// Nothing of the file was written: the pull stopped before the holes
	// were filled.
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the pull took %v", d)
	}
	if left := tempTrees(t, s); len(left) != 0 {
		t.Errorf("temporary trees left: %v", left)
	}
	if m, _ := filepath.Glob(filepath.Join(s.Root, "layers", "*", "sha256", "*.complete")); len(m) != 0 {
		t.Errorf("a layer was installed: %v", m)
	}
}

// The same entry, when it fits, is extracted: the guard is not a ban on
// sparse files.
func TestASparseFileThatFitsAboveTheFloorIsWritten(t *testing.T) {
	d := craft(t, [][]byte{sparseTar("holes", 80<<20)}, nil)
	skipAsRoot(t)
	var calls atomic.Int32
	s := &Store{
		Root:    t.TempDir() + "/store",
		Spawner: &scripted{d: d, run: serveAll},
		Limits:  Limits{MinFreeBytes: 8 << 20},
		// 80 MiB are over the interval, so the size is checked: it fits.
		statfs: shrinking(&calls, 100<<20, 10_000_000),
	}
	img, err := s.Pull(context.Background(), pullRef)
	if err != nil {
		t.Fatal(err)
	}
	if len(img.Layers) != 1 || img.Extracted[0].Bytes != 80<<20 {
		t.Fatalf("image = %+v", img)
	}
}

// An entry without content costs an inode and 512 bytes of stream, so
// counting the stream lets a hundred times the inodes of the floor through.
// The inodes that are announced are what is counted.
func TestTheInodeFloorIsKeptByTheEntriesOfALayer(t *testing.T) {
	var ents []ent
	for i := range 3000 {
		ents = append(ents, fileE(fmt.Sprintf("d/f%05d", i), "", 0o644))
	}
	d := craft(t, [][]byte{buildTar(t, ents...)}, nil)
	skipAsRoot(t)
	var calls atomic.Int32
	s := &Store{
		Root:       t.TempDir() + "/store",
		Spawner:    &scripted{d: d, run: serveAll},
		Limits:     Limits{MinFreeInodes: 1000},
		inodeEvery: 256,
		// Plenty of room, and 900 inodes once the pull has started: under
		// the 1000 that must stay free.
		statfs: shrinking(&calls, 1<<40, 900),
	}
	_, err := s.Pull(context.Background(), pullRef)
	if err == nil || !strings.Contains(err.Error(), "not enough free inodes") {
		t.Fatalf("Pull = %v", err)
	}
	if left := tempTrees(t, s); len(left) != 0 {
		t.Errorf("temporary trees left: %v", left)
	}
	if _, err := os.Stat(filepath.Join(s.Root, "layers")); err != nil {
		t.Fatal(err)
	}
}

func TestAPullHasADefaultDeadline(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   time.Duration
		want time.Duration
	}{
		{"zero", 0, DefaultTimeout},
		{"set", 90 * time.Second, 90 * time.Second},
		{"none", -1, -1},
	} {
		if got := (&Store{Timeout: tc.in}).timeout(); got != tc.want {
			t.Errorf("%s: timeout = %v, want %v", tc.name, got, tc.want)
		}
	}
	if DefaultTimeout != time.Hour {
		t.Errorf("DefaultTimeout = %v", DefaultTimeout)
	}
}
