package workspace

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestPackAndImportThisRepository packs the module this package lives in,
// imports it into a temporary layer and compares what the layer holds with
// the manifest both sides computed. The time and the size are logged.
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
	var buf bytes.Buffer
	start := time.Now()
	p, err := Pack(context.Background(), dir, Options{}, &buf)
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	packed := time.Since(start)
	layer := t.TempDir()
	start = time.Now()
	imp, err := Import(context.Background(), bytes.NewReader(buf.Bytes()), layer, ImportOptions{noSync: true, IDBase: idBase})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	imported := time.Since(start)
	if imp.ManifestSHA256 != p.ManifestSHA256 {
		t.Fatalf("the manifest hashes differ: %s %s", imp.ManifestSHA256, p.ManifestSHA256)
	}
	t.Logf("%d entries, %d bytes of content, archive %d bytes; pack %v, import %v",
		imp.Entries, imp.Bytes, buf.Len(), packed.Round(time.Millisecond), imported.Round(time.Millisecond))
	equalTrees(t, layerTree(t, layer), manifestSnapshot(imp.Manifest))
}
