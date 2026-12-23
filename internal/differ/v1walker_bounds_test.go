package differ

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/receipt"
)

// A program can nest directories as deep as its disk allows. The diff stops at
// a depth, keeps what is beside the deep tree, and says that it stopped.
func TestDiffUpperDepthBound(t *testing.T) {
	upper := t.TempDir()
	write(t, upper, strings.Repeat("d/", 200)+"f", "x")
	write(t, upper, "z", "beside")

	d, err := DiffUpper(t.Context(), upper, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Truncated {
		t.Error("a tree 200 levels deep is not reported as truncated")
	}
	deepest := 0
	for _, e := range d.Entries {
		deepest = max(deepest, strings.Count(e.Path, "/")+1)
	}
	if deepest != 129 {
		t.Errorf("the deepest entry is at level %d, want 129: listed, not entered", deepest)
	}
	if _, ok := byPath(d)["z|add"]; !ok {
		t.Error("the file beside the deep tree is not listed")
	}
}

// What the entries take once encoded is bounded, because a receipt that is too
// large is one that no verifier reads.
func TestDiffUpperEntryBytesBound(t *testing.T) {
	old := maxEntryBytes
	maxEntryBytes = 2000
	defer func() { maxEntryBytes = old }()

	upper := t.TempDir()
	for i := range 100 {
		write(t, upper, fmt.Sprintf("file-%03d", i), "x")
	}
	d, err := DiffUpper(t.Context(), upper, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Truncated || len(d.Entries) == 0 || d.Entries[0].Path != "file-000" {
		t.Fatalf("truncated %v with %d entries, want the first entries in name order and the flag", d.Truncated, len(d.Entries))
	}
	size := 0
	for _, e := range d.Entries {
		b, err := json.Marshal(receipt.EntryV1(e))
		if err != nil {
			t.Fatal(err)
		}
		size += len(b)
	}
	if int64(size) > maxEntryBytes {
		t.Errorf("the entries take %d bytes, the bound is %d", size, maxEntryBytes)
	}
}
