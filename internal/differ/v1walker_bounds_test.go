package differ

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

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

// A name costs the same at any depth and in any layer. When each was looked up
// from the root again, one level after the other, these few directories kept
// the walk busy for minutes, and a layer of a few megabytes for an hour.
func TestDiffUpperCostDoesNotGrowWithDepth(t *testing.T) {
	lower, upper := t.TempDir(), t.TempDir()
	for _, root := range []string{lower, upper} {
		deep := mkdir(t, root, strings.Repeat("d/", 119), 0o755)
		for i := range 2000 {
			must(t, os.Mkdir(filepath.Join(deep, fmt.Sprintf("%04d", i)), 0o755))
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := time.Now()
	d, err := DiffUpper(ctx, upper, []string{lower}, 0)
	must(t, err)
	if d.Truncated || len(d.Entries) != 0 {
		t.Errorf("truncated %v with %d entries after %v, want a complete walk that finds nothing", d.Truncated, len(d.Entries), time.Since(start))
	}
}

// A directory that a lower holds makes no entry, so the bound on the entries
// does not stop a walk over any number of them.
func TestDiffUpperNameBound(t *testing.T) {
	defer func(old int64) { maxNames = old }(maxNames)
	maxNames = 5

	lower, upper := t.TempDir(), t.TempDir()
	for i := range 6 {
		mkdir(t, lower, fmt.Sprint(i), 0o755)
		mkdir(t, upper, fmt.Sprint(i), 0o755)
	}
	d, err := DiffUpper(t.Context(), upper, []string{lower}, 0)
	must(t, err)
	if !d.Truncated || len(d.Entries) != 0 {
		t.Errorf("6 names under a bound of 5: truncated %v, entries %+v", d.Truncated, d.Entries)
	}
	must(t, os.Remove(filepath.Join(upper, "5")))
	if d, err = DiffUpper(t.Context(), upper, []string{lower}, 0); err != nil || d.Truncated {
		t.Errorf("5 names under a bound of 5: truncated %v, error %v", d.Truncated, err)
	}
}

// The walk holds one descriptor per level and per layer that has the
// directory. Past the bound it does not enter a directory, says so, and goes
// on beside it.
func TestDiffUpperDescriptorBound(t *testing.T) {
	defer func(old int64) { maxDescriptors = old }(maxDescriptors)
	// Two for the roots, two for each level, one for a file being read.
	maxDescriptors = 2 + 3*2 + 1

	lower, upper := t.TempDir(), t.TempDir()
	mkdir(t, lower, "a/b/c/d", 0o755)
	write(t, upper, "a/b/c/d/unseen", "x")
	want := []string{"a/b/c/d"}
	for i := range 10 {
		mkdir(t, lower, fmt.Sprintf("n%d/n", i), 0o755)
		write(t, upper, fmt.Sprintf("n%d/n/f", i), "x")
		want = append(want, fmt.Sprintf("n%d/n/f", i))
	}
	d, err := DiffUpper(t.Context(), upper, []string{lower}, 0)
	must(t, err)
	var got []string
	for _, e := range d.Entries {
		got = append(got, e.Path)
	}
	if !d.Truncated || strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("truncated %v, entries %v, want %v", d.Truncated, got, want)
	}
	if e := d.Entries[0]; e.Skipped != receipt.SkipTooLarge || e.Op != "modify" {
		t.Errorf("the directory past the bound is %+v", e)
	}
}

// takeDescriptors lowers the limit on open files and takes every descriptor
// under it but left, until the test ends.
func takeDescriptors(t *testing.T, left int) {
	t.Helper()
	var old unix.Rlimit
	must(t, unix.Getrlimit(unix.RLIMIT_NOFILE, &old))
	var taken []int
	t.Cleanup(func() {
		for _, fd := range taken {
			_ = unix.Close(fd)
		}
		must(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &old))
	})
	must(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 64, Max: old.Max}))
	for {
		fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.EMFILE) {
			break
		}
		must(t, err)
		taken = append(taken, fd)
	}
	for range left {
		must(t, unix.Close(taken[len(taken)-1]))
		taken = taken[:len(taken)-1]
	}
}

// The process may run out of descriptors before the walk reaches its own
// bound. What is left out then makes the diff incomplete, and it says so.
func TestDiffUpperWithNoDescriptorLeft(t *testing.T) {
	for _, tc := range []struct {
		name, path, skipped string
	}{
		{"a directory is not entered", "d/f", receipt.SkipTooLarge},
		{"a file is not hashed", "d", receipt.SkipUnreadable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upper := t.TempDir()
			write(t, upper, tc.path, "x")
			takeDescriptors(t, 1) // for the root of the upper
			d, err := DiffUpper(t.Context(), upper, nil, 0)
			must(t, err)
			if !d.Truncated || len(d.Entries) != 1 || d.Entries[0].Skipped != tc.skipped {
				t.Errorf("truncated %v, entries %+v, want one entry %q in a truncated diff", d.Truncated, d.Entries, tc.skipped)
			}
		})
	}
}

// onGet is an XattrReader that calls a function each time the walk asks for a
// mark, which it does once in every directory it enters.
type onGet func()

func (f onGet) Get(int, string, []byte) (int, error) { f(); return 0, unix.ENODATA }
func (onGet) List(int, []byte) (int, error)          { return 0, nil }

// The walks of a process share its limit on open files. A walk that runs while
// another holds most of it stops sooner and says so, and has the whole of it
// again once the other has ended.
func TestDiffUpperWalksShareTheDescriptors(t *testing.T) {
	var old unix.Rlimit
	must(t, unix.Getrlimit(unix.RLIMIT_NOFILE, &old))
	t.Cleanup(func() { must(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &old)) })
	// Under a limit of 64 open files, the walks have 32 between them.
	must(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 64, Max: old.Max}))

	first, second := t.TempDir(), t.TempDir()
	mkdir(t, first, strings.Repeat("d/", 25), 0o755)
	mkdir(t, second, strings.Repeat("d/", 10), 0o755)

	entered := 0
	var during receipt.Diff
	d, err := DiffUpperWith(t.Context(), first, nil, 0, onGet(func() {
		if entered++; entered == 25 {
			var err error
			during, err = DiffUpper(t.Context(), second, nil, 0)
			must(t, err)
		}
	}))
	must(t, err)
	if d.Truncated || len(d.Entries) != 25 {
		t.Errorf("the first walk: truncated %v with %d entries, want 25 in a complete diff", d.Truncated, len(d.Entries))
	}
	if !during.Truncated {
		t.Errorf("the walk beside it, with %d entries, is not truncated", len(during.Entries))
	}
	after, err := DiffUpper(t.Context(), second, nil, 0)
	must(t, err)
	if after.Truncated || len(after.Entries) != 10 {
		t.Errorf("the same walk alone: truncated %v with %d entries, want 10 in a complete diff", after.Truncated, len(after.Entries))
	}
}
