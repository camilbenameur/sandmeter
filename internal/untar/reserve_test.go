package untar

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The caller hears of what is about to be written before it is written, and
// a sparse entry, which has no bytes in the stream to speak of, is heard of
// at the size it expands to.
func TestReserveIsToldBeforeASparseFileIsExpanded(t *testing.T) {
	dst, _ := sandboxDirs(t)
	errFull := errors.New("the disk is full")
	var bytesSeen int64
	var inodes int
	_, err := Extract(context.Background(), bytes.NewReader(gnuSparse("holes", 1<<30, 0, "x")), dst, Options{
		Whiteouts: WhiteoutRecord,
		Reserve: func(b int64, n int) error {
			bytesSeen += b
			inodes += n
			if b > 1<<20 {
				return errFull
			}
			return nil
		},
	})
	if !errors.Is(err, errFull) {
		t.Fatalf("err = %v, want the caller's error", err)
	}
	if bytesSeen != 1<<30 || inodes != 1 {
		t.Errorf("told of %d bytes and %d inodes, want 1 GiB and 1", bytesSeen, inodes)
	}
	if _, err := os.Lstat(filepath.Join(dst, "holes")); !os.IsNotExist(err) {
		t.Errorf("the file was created before the caller agreed: %v", err)
	}
}

// Every kind of thing that takes an inode is counted, the directories that
// nobody listed too.
func TestReserveCountsEveryInode(t *testing.T) {
	dst, _ := sandboxDirs(t)
	var bytesSeen int64
	var inodes int
	stats, err := Extract(context.Background(), buildTar(t,
		dirE("d", 0o755),
		fileE("d/f", "hello", 0o644),
		linkE("d/l", "f"),
		fileE("x/y/z", "abc", 0o644),
	), dst, Options{
		Whiteouts: WhiteoutRecord,
		Reserve: func(b int64, n int) error {
			bytesSeen += b
			inodes += n
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// A directory, two files, a link, and the two directories above z.
	if want := stats.Dirs + stats.Files + stats.Symlinks + stats.ImplicitDirs; inodes != want || inodes != 6 {
		t.Errorf("told of %d inodes, want %d (stats %+v)", inodes, want, stats)
	}
	if bytesSeen != 8 {
		t.Errorf("told of %d bytes, want 8", bytesSeen)
	}
}
