package differ

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/receipt"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func byPath(d receipt.Diff) map[string]receipt.Entry {
	m := map[string]receipt.Entry{}
	for _, e := range d.Entries {
		m[e.Path+"|"+e.Op] = e
	}
	return m
}

func TestDiffUpperAddModify(t *testing.T) {
	lower, upper := t.TempDir(), t.TempDir()
	write(t, lower, "etc/conf", "old")
	write(t, lower, "keep/x", "x")
	write(t, upper, "etc/conf", "new!")
	write(t, upper, "new/deep/file", "hello")
	write(t, upper, "keep/added", "a")

	d, err := DiffUpper(t.Context(), upper, []string{t.TempDir(), lower}, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := byPath(d)
	if e := m["etc/conf|modify"]; e.Type != "file" || e.Size != 4 || e.SHA256 == "" {
		t.Errorf("etc/conf = %+v", e)
	}
	if e := m["new/deep/file|add"]; e.Size != 5 {
		t.Errorf("new/deep/file = %+v", e)
	}
	if _, ok := m["new|add"]; !ok {
		t.Error("new dir not listed")
	}
	if _, ok := m["new/deep|add"]; !ok {
		t.Error("new/deep dir not listed")
	}
	if _, ok := m["etc|add"]; ok {
		t.Error("etc exists in a lower and must not be listed")
	}
	if _, ok := m["keep/added|add"]; !ok {
		t.Error("keep/added missing")
	}
	for i := 1; i < len(d.Entries); i++ {
		if d.Entries[i-1].Path > d.Entries[i].Path {
			t.Fatal("entries not sorted")
		}
	}
}

func TestDiffUpperSymlinkNotFollowed(t *testing.T) {
	upper := t.TempDir()
	host := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(host, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	must(t, os.Symlink(host, filepath.Join(upper, "abs")))
	must(t, os.Symlink("/nonexistent/path", filepath.Join(upper, "dangling")))
	must(t, os.Symlink("loop2", filepath.Join(upper, "loop1")))
	must(t, os.Symlink("loop1", filepath.Join(upper, "loop2")))
	must(t, os.Symlink("../..", filepath.Join(upper, "dirlink")))

	d, err := DiffUpper(t.Context(), upper, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := byPath(d)
	cases := map[string]string{"abs": host, "dangling": "/nonexistent/path", "loop1": "loop2", "loop2": "loop1", "dirlink": "../.."}
	for name, target := range cases {
		e, ok := m[name+"|add"]
		if !ok || e.Type != "symlink" || e.Target != target {
			t.Errorf("%s = %+v", name, e)
		}
		// A followed link would have produced a size or a hash.
		if e.SHA256 != "" || e.Size != 0 {
			t.Errorf("%s was read: %+v", name, e)
		}
	}
	if len(d.Entries) != len(cases) {
		t.Errorf("dirlink was walked: %d entries", len(d.Entries))
	}
}

func TestDiffUpperFIFODoesNotBlock(t *testing.T) {
	upper := t.TempDir()
	must(t, syscall.Mkfifo(filepath.Join(upper, "pipe"), 0o600))

	done := make(chan struct{})
	var d receipt.Diff
	var err error
	go func() {
		d, err = DiffUpper(t.Context(), upper, nil, 0)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("DiffUpper blocked on a FIFO")
	}
	if err != nil {
		t.Fatal(err)
	}
	e := byPath(d)["pipe|add"]
	if e.Type != "other" || e.SHA256 != "" {
		t.Errorf("pipe = %+v", e)
	}
}

func TestDiffUpperLimit(t *testing.T) {
	upper := t.TempDir()
	for _, n := range []string{"a", "b", "c", "d"} {
		write(t, upper, n, n)
	}
	d, err := DiffUpper(t.Context(), upper, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Truncated || len(d.Entries) != 2 || d.Entries[0].Path != "a" || d.Entries[1].Path != "b" {
		t.Errorf("diff = %+v", d)
	}
	d, err = DiffUpper(t.Context(), upper, nil, 4)
	if err != nil || d.Truncated || len(d.Entries) != 4 {
		t.Errorf("exact limit: %+v, %v", d, err)
	}
}

func TestDiffUpperDeterministic(t *testing.T) {
	upper := t.TempDir()
	write(t, upper, "z/a", "1")
	write(t, upper, "b", "2")
	d1, err := DiffUpper(t.Context(), upper, nil, 0)
	must(t, err)
	d2, err := DiffUpper(t.Context(), upper, nil, 0)
	must(t, err)
	if d1.SHA256 == "" || d1.SHA256 != d2.SHA256 {
		t.Errorf("hash differs: %q %q", d1.SHA256, d2.SHA256)
	}
	write(t, upper, "b", "3")
	d3, err := DiffUpper(t.Context(), upper, nil, 0)
	must(t, err)
	if d3.SHA256 == d1.SHA256 {
		t.Error("hash ignores content")
	}
}

func TestDiffUpperEmpty(t *testing.T) {
	d, err := DiffUpper(t.Context(), t.TempDir(), nil, 0)
	if err != nil || d.Entries == nil || len(d.Entries) != 0 || d.SHA256 == "" {
		t.Errorf("empty diff = %+v, %v", d, err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestDiffUpperLowerIntermediateSymlink(t *testing.T) {
	lower, upper := t.TempDir(), t.TempDir()
	write(t, lower, "usr/run/real", "x")
	must(t, os.Symlink("/usr/run", filepath.Join(lower, "run"))) // absolute
	must(t, os.Symlink("usr/run", filepath.Join(lower, "rel")))  // relative
	write(t, upper, "run/file", "a")
	write(t, upper, "rel/real", "b")

	d, err := DiffUpper(t.Context(), upper, []string{lower}, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := byPath(d)
	// overlayfs does not merge through a lower symlink: the upper directory
	// shadows it, so everything below is new.
	for _, k := range []string{"run/file|add", "rel/real|add", "run|modify", "rel|modify"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %s in %+v", k, d.Entries)
		}
	}
}

// Any command can set an attribute of the user namespace, and overlayfs reads
// none of them in these layers: it must not write an entry into a receipt.
func TestDiffUpperUserOpaqueXattr(t *testing.T) {
	lower, upper := t.TempDir(), t.TempDir()
	mkdir(t, lower, "d", 0o755)
	userXattr(t, mkdir(t, upper, "d", 0o755), "user.overlay.opaque", "y")
	d, err := DiffUpper(t.Context(), upper, []string{lower}, 0)
	must(t, err)
	if len(d.Entries) != 0 {
		t.Errorf("entries = %+v, want none", d.Entries)
	}
}

// The mode of a directory of the image is a change like any other, compared
// with the lower that overlayfs would take it from.
func TestDiffUpperDirectoryModes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		upper  os.FileMode
		lowers []os.FileMode // topmost first; 0 for a lower without the directory
		opaque bool
		want   string
	}{
		{"the same", 0o750, []os.FileMode{0o750}, false, ""},
		{"changed", 0o777, []os.FileMode{0o755}, false, "modify dir 777"},
		{"only the sticky bit", 0o777, []os.FileMode{0o777 | os.ModeSticky}, false, "modify dir 777"},
		{"changed and opaque", 0o700, []os.FileMode{0o755}, true, "opaque dir 700"},
		{"the same as the topmost lower", 0o700, []os.FileMode{0, 0o700, 0o755}, false, ""},
		{"the same as a lower further down", 0o755, []os.FileMode{0, 0o700, 0o755}, false, "modify dir 755"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newFakeXattrs()
			upper := t.TempDir()
			dir := mkdir(t, upper, "d", tc.upper)
			if tc.opaque {
				x.markOpaque(t, dir)
			}
			var lowers []string
			for _, mode := range tc.lowers {
				l := t.TempDir()
				if mode != 0 {
					mkdir(t, l, "d", mode)
				}
				lowers = append(lowers, l)
			}
			d, err := DiffUpperWith(t.Context(), upper, lowers, 0, x)
			must(t, err)
			var got []string
			for _, e := range d.Entries {
				got = append(got, fmt.Sprintf("%s %s %o", e.Op, e.Type, e.Mode&0o777))
			}
			if strings.Join(got, ", ") != tc.want {
				t.Errorf("entries %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDiffUpperTrustedOpaqueXattr(t *testing.T) {
	lower, upper := t.TempDir(), t.TempDir()
	mkdir(t, lower, "d", 0o755)
	x := newFakeXattrs()
	x.markOpaque(t, mkdir(t, upper, "d", 0o755))
	d, err := DiffUpperWith(t.Context(), upper, []string{lower}, 0, x)
	must(t, err)
	if _, ok := byPath(d)["d|opaque"]; !ok || len(d.Entries) != 1 {
		t.Errorf("entries = %+v, want one opaque entry", d.Entries)
	}
}

func TestDiffUpperUnreadableDoesNotAbort(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores mode 000")
	}
	upper := t.TempDir()
	write(t, upper, "ok", "fine")
	write(t, upper, "secret", "s")
	must(t, os.Chmod(filepath.Join(upper, "secret"), 0))
	must(t, os.Mkdir(filepath.Join(upper, "locked"), 0o755))
	must(t, os.Chmod(filepath.Join(upper, "locked"), 0))
	t.Cleanup(func() { os.Chmod(filepath.Join(upper, "locked"), 0o755) })

	d, err := DiffUpper(t.Context(), upper, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := byPath(d)
	if m["secret|add"].Skipped != "unreadable" || m["locked|add"].Skipped != "unreadable" {
		t.Errorf("entries = %+v", d.Entries)
	}
	if m["ok|add"].SHA256 == "" {
		t.Error("readable file lost")
	}
}

func TestDiffUpperInvalidUTF8(t *testing.T) {
	upper := t.TempDir()
	write(t, upper, "a\xff", "1")
	write(t, upper, "a\xfe", "2")
	must(t, os.Symlink("t\xff", filepath.Join(upper, "l")))
	d, err := DiffUpper(t.Context(), upper, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range d.Entries {
		seen[e.Path] = true
		if e.Path == "l" && (!e.TargetEscaped || e.Target != `"t\xff"`) {
			t.Errorf("link = %+v", e)
		}
	}
	if len(d.Entries) != 3 || !seen[`"a\xff"`] || !seen[`"a\xfe"`] {
		t.Errorf("entries = %+v", d.Entries)
	}
}

func TestDiffUpperHashBudget(t *testing.T) {
	oldF, oldT := maxFileBytes, maxTotalBytes
	t.Cleanup(func() { maxFileBytes, maxTotalBytes = oldF, oldT })
	maxFileBytes, maxTotalBytes = 10, 15

	upper := t.TempDir()
	write(t, upper, "a", "12345678")      // 8, fits
	write(t, upper, "b", "12345678")      // 8 more: total budget 15 exceeded
	write(t, upper, "c", "0123456789ABC") // over the per-file cap
	d, err := DiffUpper(t.Context(), upper, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := byPath(d)
	if m["a|add"].SHA256 == "" || m["b|add"].Skipped != "too_large" || m["c|add"].Skipped != "too_large" {
		t.Errorf("entries = %+v", d.Entries)
	}
	if m["c|add"].Size != 13 || !d.Truncated {
		t.Errorf("size/truncated: %+v", d)
	}
}

// A sandbox builds a chain of directories in a moment, and every level costs
// the walk its whole path again. The walk enters no directory past the depth
// and path bounds of DefaultBudget.
func TestDiffUpperNestedDirectories(t *testing.T) {
	for _, tc := range []struct {
		name    string
		dir     string
		depth   int
		entries int
		skipped string
	}{
		{"depth", "d", 200, DefaultBudget().Depth + 1, receipt.SkipTooLarge},
		// 16 names of 250 bytes fit in 4,096 bytes, the 17th does not.
		{"path", strings.Repeat("d", 250), 40, 17, receipt.SkipTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upper := t.TempDir()
			nest(t, upper, tc.dir, tc.depth)
			d, err := DiffUpper(t.Context(), upper, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			if !d.Truncated || len(d.Entries) != tc.entries {
				t.Fatalf("truncated %v with %d entries, want true with %d", d.Truncated, len(d.Entries), tc.entries)
			}
			if got := d.Entries[tc.entries-1].Skipped; got != tc.skipped {
				t.Errorf("deepest entry: skipped %q, want %q", got, tc.skipped)
			}
		})
	}
}

func TestDiffUpperCancelled(t *testing.T) {
	upper := t.TempDir()
	write(t, upper, "a", "x")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	d, err := DiffUpper(ctx, upper, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Truncated || len(d.Entries) != 0 {
		t.Errorf("truncated %v with %d entries, want true with none", d.Truncated, len(d.Entries))
	}
}

// The number of entries does not bound a receipt: their names do the rest.
func TestDiffUpperByteBudget(t *testing.T) {
	upper := t.TempDir()
	for i := range 50 {
		write(t, upper, fmt.Sprintf("%02d%s", i, strings.Repeat("n", 200)), "x")
	}
	defer func(v int64) { maxEntryBytes = v }(maxEntryBytes)
	maxEntryBytes = 2000
	d, err := DiffUpper(t.Context(), upper, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(d.Entries)
	must(t, err)
	if !d.Truncated || len(d.Entries) == 0 || int64(len(encoded)) > maxEntryBytes {
		t.Errorf("truncated %v, %d entries, %d bytes encoded, want truncated within %d bytes", d.Truncated, len(d.Entries), len(encoded), maxEntryBytes)
	}
}

// The sandbox chooses the names, so the list is also bounded by the size it
// has in the receipt: what is kept is a prefix in name order, and says that it
// is one.
func TestDiffUpperEncodedSizeBudget(t *testing.T) {
	upper := t.TempDir()
	for _, n := range []string{"a", "b", "c", "d"} {
		// A control character takes six bytes once encoded.
		write(t, upper, n+strings.Repeat("\x01", 100), n)
	}
	full, err := DiffUpper(t.Context(), upper, nil, 0)
	must(t, err)
	one, err := json.Marshal(receipt.EntryV1(full.Entries[0]))
	must(t, err)
	defer func(old int64) { maxEntryBytes = old }(maxEntryBytes)
	maxEntryBytes = int64(2*(len(one)+1) + 1)

	d, err := DiffUpper(t.Context(), upper, nil, 0)
	must(t, err)
	if !d.Truncated || len(d.Entries) != 2 || d.Entries[0].Path != full.Entries[0].Path || d.Entries[1].Path != full.Entries[1].Path {
		t.Errorf("truncated=%v, %d entries, want the first 2", d.Truncated, len(d.Entries))
	}
}
