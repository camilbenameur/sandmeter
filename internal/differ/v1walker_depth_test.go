package differ

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A chain of directories far deeper than any real tree is listed down to the
// depth bound, and the diff says it is incomplete.
func TestDiffUpperDeepChain(t *testing.T) {
	upper := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(upper, strings.Repeat("d/", 200)), 0o755))
	d, err := DiffUpper(t.Context(), upper, nil, 0)
	must(t, err)
	if !d.Truncated || len(d.Entries) != 129 {
		t.Fatalf("truncated %v, %d entries, want 129", d.Truncated, len(d.Entries))
	}
	if last := d.Entries[128]; last.Skipped != "too_large" || strings.Count(last.Path, "/") != 128 {
		t.Errorf("deepest entry = %+v", last)
	}
}
