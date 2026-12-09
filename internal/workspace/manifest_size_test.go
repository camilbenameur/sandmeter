package workspace

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// manifestTree builds a project whose entries have long names, a link and
// names that the encoding spells out at length.
func manifestTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	long := strings.Repeat("d", 100)
	for i := 0; i < 20; i++ {
		write(t, dir, long+string(rune('a'+i))+"/f.txt", "content", 0o644)
	}
	write(t, dir, "ctl\x01\x02<&>.txt", "x", 0o644)
	write(t, dir, "empty.txt", "", 0o600)
	symlink(t, dir, "link", strings.Repeat("t", 300))
	return dir
}

// The size the walk counts is the size of the canonical bytes, to the byte:
// a limit one byte short of it stops the pack, and nothing is sent.
func TestPackStopsEarlyWhenTheManifestWillNotFit(t *testing.T) {
	dir := manifestTree(t)
	p, _ := mustPack(t, dir, Options{})
	canonical, err := p.Manifest.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	exact := int64(len(canonical)) + manifestSlack

	var out bytes.Buffer
	if _, err := Pack(context.Background(), dir, Options{maxManifest: exact}, &out); err != nil {
		t.Fatalf("a limit equal to the manifest and its slack: %v", err)
	}
	out.Reset()
	_, err = Pack(context.Background(), dir, Options{maxManifest: exact - 1}, &out)
	var le *LimitError
	if !errors.As(err, &le) || !errors.Is(err, ErrLimit) {
		t.Fatalf("want a *LimitError, got %v", err)
	}
	if !strings.Contains(err.Error(), "--exclude") || !strings.Contains(err.Error(), "manifest") {
		t.Errorf("the message must name the limit and --exclude: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("%d bytes of the archive were sent before the limit was found", out.Len())
	}

	// Refresh meets the same wall, before it writes anything.
	cache := p.Cache
	write(t, dir, "new.txt", "new", 0o644)
	out.Reset()
	_, err = Refresh(context.Background(), dir, Options{maxManifest: exact - 1}, cache, &out)
	if !errors.Is(err, ErrLimit) || out.Len() != 0 {
		t.Errorf("refresh: %v, %d bytes sent", err, out.Len())
	}
}

// A stream whose manifest would not fit is stopped as it is read, with a
// limit error, and leaves no partial layer.
func TestImportStopsWhenTheManifestWillNotFit(t *testing.T) {
	p, archive := mustPack(t, manifestTree(t), Options{})
	canonical, err := p.Manifest.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	exact := int64(len(canonical)) + manifestSlack

	layer := t.TempDir()
	if _, err := Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{noSync: true, IDBase: idBase, maxManifest: exact}); err != nil {
		t.Fatalf("a limit equal to the manifest and its slack: %v", err)
	}
	layer = t.TempDir()
	_, err = Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{noSync: true, IDBase: idBase, maxManifest: exact - 1})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("want ErrLimit, got %v", err)
	}
	if left, _ := os.ReadDir(layer); len(left) != 0 {
		t.Errorf("the layer holds %d entries after the failure", len(left))
	}
}
