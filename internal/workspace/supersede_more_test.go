package workspace

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/receipt"
)

// The hashing budget is for the call, not for each file: several files that
// each fit, and together do not, leave the later ones unhashed.
func TestSupersedeHashBudgetIsSharedByTheFiles(t *testing.T) {
	upper := t.TempDir()
	ws := filepath.Join(upper, Dir)
	for _, name := range []string{"a", "b", "c"} {
		write(t, ws, name, strings.Repeat(name, 30), 0o644)
	}
	res := supersedeOK(t, []Layer{{"upper", upper}}, []string{"a", "b", "c"}, supersedeHooks{hashLimit: 50})
	got := itemsOf(res)
	if got["a@upper"] != "file "+hashOf(strings.Repeat("a", 30)) || got["b@upper"] != "file " || got["c@upper"] != "file " {
		t.Errorf("got %v", got)
	}
	if res.Unhashed != 2 {
		t.Errorf("unhashed %d, want 2", res.Unhashed)
	}
}

// failingAttrs answers every read of the opaque mark with one error.
type failingAttrs struct{ err error }

func (f failingAttrs) Get(int, string, []byte) (int, error) { return 0, f.err }
func (f failingAttrs) Remove(int, string) error             { return f.err }

// A file system that keeps no trusted attribute, or answers that the value
// does not fit, has no mark to clear: the call goes on. Any other error is
// reported, and the call stops.
func TestSupersedeOpaqueMarkErrors(t *testing.T) {
	for name, err := range map[string]error{"not supported": unix.ENOTSUP, "range": unix.ERANGE, "no such attribute": unix.ENODATA} {
		t.Run(name, func(t *testing.T) {
			upper := t.TempDir()
			write(t, filepath.Join(upper, Dir), "d/f", "x", 0o644)
			res := supersedeOK(t, []Layer{{"upper", upper}}, []string{"d/f"}, supersedeHooks{attrs: failingAttrs{err}})
			if got := itemsOf(res); len(got) != 1 || got["d/f@upper"] == "" {
				t.Errorf("got %v", got)
			}
		})
	}
	upper := t.TempDir()
	write(t, filepath.Join(upper, Dir), "d/f", "x", 0o644)
	_, err := supersede(context.Background(), []Layer{{"upper", upper}}, files("d/f"), nil, supersedeHooks{attrs: failingAttrs{unix.EIO}})
	if !errors.Is(err, unix.EIO) {
		t.Errorf("want the I/O error, got %v", err)
	}
	if !exists(filepath.Join(upper, Dir, "d/f")) {
		t.Error("something was removed under an attribute that could not be read")
	}
}

// Only the smallest items can ever be listed, so the list is cut as it grows
// and its memory is bounded; the count stays exact.
func TestSupersedeAddKeepsTheListBounded(t *testing.T) {
	const keep = 3
	s := &superseder{hk: supersedeHooks{keep: keep}, res: &SupersedeResult{Items: []receipt.SupersededV2{}}, name: "upper"}
	most := 0
	for i := 99; i >= 0; i-- {
		s.add(filepath.ToSlash(filepath.Join("d", strings.Repeat("x", 1)+string(rune('a'+i/26))+string(rune('a'+i%26)))), receipt.TypeFile, "")
		most = max(most, len(s.res.Items))
	}
	if most >= 2*keep {
		t.Errorf("the list held %d items at its largest, want fewer than %d", most, 2*keep)
	}
	s.finish()
	if s.res.Total != 100 || len(s.res.Items) != keep || !s.res.Truncated {
		t.Fatalf("total %d, items %d, truncated %v", s.res.Total, len(s.res.Items), s.res.Truncated)
	}
	if s.res.Items[0].Path != "d/xaa" || s.res.Items[2].Path != "d/xac" {
		t.Errorf("kept %v", s.res.Items)
	}
}
