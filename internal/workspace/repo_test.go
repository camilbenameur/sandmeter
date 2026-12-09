package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// repoPackLimit bounds what the test packs: a checkout that holds more than
// this (build output, the worktrees of other work) is not the project the
// test means to measure, and packing it would only cost memory and time.
const repoPackLimit = 256 << 20

// TestPackAndImportThisRepository packs the module this package lives in,
// imports it into a temporary layer and compares what the layer holds with
// the manifest both sides computed. The time and the size are logged.
//
// The version control data is left out, as a user would leave it out, and the
// archive goes to a file and is read back from it, so that the memory the
// test needs does not grow with the checkout. A checkout that holds more than
// a bound (the worktrees of other work kept inside it, build output) is
// skipped: the pack stops at the bound before it reads any content.
func TestPackAndImportThisRepository(t *testing.T) {
	if testing.Short() {
		t.Skip("packs the whole repository")
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Skip("no go.mod above the test directory")
		}
		dir = parent
	}
	archive, err := os.Create(filepath.Join(t.TempDir(), "repo.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	start := time.Now()
	p, err := Pack(context.Background(), dir, Options{Exclude: []string{".git/"}, MaxBytes: repoPackLimit}, archive)
	if errors.Is(err, ErrLimit) {
		t.Skipf("the checkout holds more than %d MiB once .git is left out: %v", repoPackLimit>>20, err)
	}
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	packed := time.Since(start)
	size, err := archive.Seek(0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	layer := t.TempDir()
	start = time.Now()
	imp, err := Import(context.Background(), archive, layer, ImportOptions{noSync: true, IDBase: idBase})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	imported := time.Since(start)
	if imp.ManifestSHA256 != p.ManifestSHA256 {
		t.Fatalf("the manifest hashes differ: %s %s", imp.ManifestSHA256, p.ManifestSHA256)
	}
	t.Logf("%d entries, %d bytes of content, archive %d bytes; pack %v, import %v",
		imp.Entries, imp.Bytes, size, packed.Round(time.Millisecond), imported.Round(time.Millisecond))
	equalTrees(t, layerTree(t, layer), manifestSnapshot(imp.Manifest))
}
