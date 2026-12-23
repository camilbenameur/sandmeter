package differ

import (
	"context"
	"testing"
)

func TestDiffUpperPathBytesBound(t *testing.T) {
	old := maxPathBytes
	t.Cleanup(func() { maxPathBytes = old })
	maxPathBytes = 5

	upper := t.TempDir()
	write(t, upper, "aaa", "1")
	write(t, upper, "bbb", "2")
	d, err := DiffUpper(upper, nil, 0)
	must(t, err)
	if !d.Truncated || len(d.Entries) != 1 || d.Entries[0].Path != "aaa" {
		t.Errorf("diff = %+v", d)
	}
}

func TestDiffUpperCancelled(t *testing.T) {
	upper := t.TempDir()
	write(t, upper, "a", "1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d, err := DiffUpperContext(ctx, upper, nil, 0)
	must(t, err)
	if !d.Truncated || len(d.Entries) != 0 {
		t.Errorf("diff = %+v", d)
	}
}
