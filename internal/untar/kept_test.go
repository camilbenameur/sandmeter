package untar

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A directory that is kept open for the next entry must not outlive the
// directory: when the archive replaces a tree, an entry under the same name
// goes into the new tree, not into the removed one the descriptor still
// points at.
func TestAKeptDirectoryDoesNotOutliveItsReplacement(t *testing.T) {
	dst, _ := sandboxDirs(t)
	_, err := Extract(context.Background(), buildTar(t,
		fileE("a/b/f1", "one", 0o644),
		fileE("other/x", "x", 0o644),
		fileE("a", "now a file", 0o644),
		fileE("a/b/f2", "two", 0o644),
	), dst, Options{Whiteouts: WhiteoutRecord, Replace: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "a", "b", "f2"))
	if err != nil || string(got) != "two" {
		t.Fatalf("a/b/f2 = %q, %v: the entry went into a directory that was removed", got, err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "a", "b", "f1")); !os.IsNotExist(err) {
		t.Errorf("a/b/f1 survived the replacement of its tree: %v", err)
	}
}
