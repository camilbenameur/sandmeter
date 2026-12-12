package differ

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/receipt"
)

// roomy is a budget none of whose bounds a test tree reaches; a test lowers
// the one it is about.
func roomy() Budget {
	return Budget{Entries: 1 << 20, Bytes: 1 << 30, Depth: 1 << 10, Descriptors: 1 << 20, PathBytes: 1 << 20, FileBytes: 1 << 30, HashBytes: 1 << 40, Scan: 1 << 30}
}

func hasReason(res Result, reason string) bool {
	for _, r := range res.Diff.Reasons {
		if r == reason {
			return true
		}
	}
	return false
}

// onlyReason fails the test unless the diff is truncated for that reason
// and no other.
func onlyReason(t *testing.T, res Result, reason string) {
	t.Helper()
	if res.Diff.Status != receipt.DiffTruncated || !reflect.DeepEqual(res.Diff.Reasons, []string{reason}) {
		t.Errorf("status %q with reasons %v, want truncated for %q alone", res.Diff.Status, res.Diff.Reasons, reason)
	}
}

// nest creates a chain of depth directories of the same name under root,
// one inside the other, without ever naming a path longer than one name: the
// chain may be far longer than PATH_MAX. It is removed with the test.
func nest(t *testing.T, root, name string, depth int) {
	t.Helper()
	down := func(n int) int {
		fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		check(t, err)
		for range n {
			next, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if errors.Is(err, unix.ENOENT) {
				check(t, unix.Mkdirat(fd, name, 0o755))
				next, err = unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			}
			check(t, err)
			check(t, unix.Close(fd))
			fd = next
		}
		return fd
	}
	check(t, unix.Close(down(depth)))
	t.Cleanup(func() {
		// From the bottom up, through "..", with two descriptors.
		fd := down(depth)
		for range depth {
			parent, err := unix.Openat(fd, "..", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Errorf("remove the chain of directories: %v", err)
				break
			}
			if err := unix.Unlinkat(parent, name, unix.AT_REMOVEDIR); err != nil {
				t.Errorf("remove the chain of directories: %v", err)
			}
			_ = unix.Close(fd)
			fd = parent
		}
		_ = unix.Close(fd)
	})
}

// TestNestedDirectories walks a thousand directories with names of 250
// bytes, one inside the other, which a sandbox builds in a moment and a few
// megabytes. DiffUpper, given the same tree on the development host, took
// 24 seconds and allocated 1.7 GiB. The walk must cost a bounded amount
// whatever the budget that stops it.
func TestNestedDirectories(t *testing.T) {
	upper := t.TempDir()
	name := strings.Repeat("d", 250)
	nest(t, upper, name, 1000)

	run := func(t *testing.T, b Budget) Result {
		t.Helper()
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		res := walk(t, Input{Upper: upper}, b)
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc

		encoded, err := json.Marshal(res.Diff)
		check(t, err)
		t.Logf("1,000 nested directories with 250-byte names: %v, %.2f MiB allocated, %d entries listed, %d bytes encoded, at most %d descriptors, reasons %v",
			took, float64(allocated)/(1<<20), len(res.Diff.Entries), len(encoded), res.Stats.PeakDescriptors, res.Diff.Reasons)
		// The memory and the descriptors are the bounds that hold on any
		// machine. The time is bounded only where it can be measured: the
		// race detector slows the walk several times over, and a loaded
		// two-core runner more.
		if took > time.Second && !raceEnabled {
			t.Errorf("the walk took %v, over one second", took)
		}
		if allocated > 64<<20 {
			t.Errorf("the walk allocated %d bytes, over 64 MiB", allocated)
		}
		if res.Diff.Counts.Exact {
			t.Error("the counts are said to be exact although most of the chain was not walked")
		}
		return res
	}

	t.Run("under the default budget", func(t *testing.T) {
		// 16 names of 250 bytes and their separators fit in 4,096 bytes; the
		// 17th directory does not, and it is the last entry.
		res := run(t, DefaultBudget())
		onlyReason(t, res, receipt.DiffReasonPath)
		if n := len(res.Diff.Entries); n != 17 {
			t.Fatalf("%d entries, want 17", n)
		}
		last := res.Diff.Entries[16]
		if last.Skipped != receipt.SkipPathTooLong || last.Op != receipt.OpAdd || last.Type != receipt.TypeDir || len(last.Path) != 17*251-1 {
			t.Errorf("deepest entry: %s %s %q, path of %d bytes", last.Op, last.Type, last.Skipped, len(last.Path))
		}
	})

	t.Run("with the depth budget alone", func(t *testing.T) {
		b := DefaultBudget()
		b.PathBytes = math.MaxInt32
		res := run(t, b)
		onlyReason(t, res, receipt.DiffReasonDepth)
		// Levels 1 to 128 are entered; the directory at level 129 is listed
		// and not entered.
		if n := len(res.Diff.Entries); n != 129 {
			t.Fatalf("%d entries, want 129", n)
		}
		for i, e := range res.Diff.Entries {
			want := ""
			if i == 128 {
				want = receipt.SkipTooDeep
			}
			if e.Skipped != want || e.Op != receipt.OpAdd || e.Type != receipt.TypeDir || len(e.Path) != (i+1)*251-1 {
				t.Fatalf("entry %d: %s %s %q, path of %d bytes", i, e.Op, e.Type, e.Skipped, len(e.Path))
			}
		}
		if res.Stats.PeakDescriptors > 130 {
			t.Errorf("at most %d descriptors were open, want no more than one per level walked", res.Stats.PeakDescriptors)
		}
	})
}

// A sandbox that snapshots a deep tree gives every layer beneath the upper
// one the same deep directory, and the walk holds a descriptor for each
// layer at each level. The depth budget alone does not bound that product:
// the descriptor budget does, by not entering a directory whose descent
// would pass it, and the walk is not a failure for it.
func TestDescriptorBudget(t *testing.T) {
	chain := func(t *testing.T, layers, depth int) (upper string, lowers []string) {
		t.Helper()
		upper = t.TempDir()
		nest(t, upper, "d", depth)
		for range layers {
			lower := t.TempDir()
			nest(t, lower, "d", depth)
			lowers = append(lowers, lower)
		}
		return upper, lowers
	}
	// check walks the chain and reports what must hold of every walk that
	// the descriptor budget cut.
	check := func(t *testing.T, in Input, b Budget, limit int) Result {
		t.Helper()
		res, err := Diff(context.Background(), in, b)
		if err != nil {
			t.Fatalf("Diff: %v; the budget must end the descent, not the walk", err)
		}
		wellFormed(t, res)
		onlyReason(t, res, receipt.DiffReasonDepth)
		if res.Stats.PeakDescriptors > limit {
			t.Errorf("%d descriptors were open at once, want no more than %d", res.Stats.PeakDescriptors, limit)
		}
		if res.Diff.Counts.Exact {
			t.Error("the counts are said to be exact although the chain was not entered to its end")
		}
		entries := res.Diff.Entries
		if last := entries[len(entries)-1]; last.Skipped != receipt.SkipTooDeep || last.Type != receipt.TypeDir || last.Op != receipt.OpModify {
			t.Errorf("deepest entry: %s %s %q, want a directory of the lower layers listed as too deep", last.Op, last.Type, last.Skipped)
		}
		return res
	}

	t.Run("20 layers 100 levels deep", func(t *testing.T) {
		upper, lowers := chain(t, 20, 100)
		in := Input{Upper: upper, Lowers: lowers}
		b := roomy()
		// Without a descriptor budget the walk holds 21 per level: 2,121.
		unbounded := walk(t, in, b)
		if unbounded.Stats.PeakDescriptors < 2000 || unbounded.Diff.Status != receipt.DiffComplete {
			t.Fatalf("status %q with %d descriptors at most; the tree is meant to need over 2,000", unbounded.Diff.Status, unbounded.Stats.PeakDescriptors)
		}
		b.Descriptors = 600
		res := check(t, in, b, 600)
		// 21 for the root and its layers, 21 more for each level entered, and
		// room for a file: the 28th level is the first not entered. The
		// directories entered are unchanged and have no entry.
		if n := len(res.Diff.Entries); n != 1 {
			t.Fatalf("%d entries, want the one directory that was not entered", n)
		}
		if p := res.Diff.Entries[0].Path; len(p) != 28*2-1 {
			t.Errorf("the directory that was not entered is %q, want level 28", p)
		}
	})

	t.Run("60 layers 128 levels deep under the default budget", func(t *testing.T) {
		upper, lowers := chain(t, 60, 128)
		check(t, Input{Upper: upper, Lowers: lowers}, DefaultBudget(), DefaultBudget().Descriptors)
	})

	t.Run("under the limit of the process", func(t *testing.T) {
		upper, lowers := chain(t, 20, 100)
		// A process that may open 300 files leaves 44 to the walk.
		in := Input{Upper: upper, Lowers: lowers, openFiles: func() (uint64, error) { return 300, nil }}
		check(t, in, roomy(), 300-descriptorReserve)

		// An unlimited process is left to the budget.
		in.openFiles = func() (uint64, error) { return unix.RLIM_INFINITY, nil }
		res := walk(t, in, roomy())
		if res.Diff.Status != receipt.DiffComplete {
			t.Errorf("status %q under an unlimited process", res.Diff.Status)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		upper, lowers := chain(t, 20, 3)
		// The root, 20 layers and a file: 22.
		for name, tc := range map[string]struct {
			in   Input
			b    Budget
			want string
		}{
			"a budget below the layers": {Input{Upper: upper, Lowers: lowers}, func() Budget { b := roomy(); b.Descriptors = 22; return b }(), "raise the budget"},
			"a limit below the layers":  {Input{Upper: upper, Lowers: lowers, openFiles: func() (uint64, error) { return 270, nil }}, roomy(), "limit of 270 open files"},
			"a limit below the reserve": {Input{Upper: upper, openFiles: func() (uint64, error) { return 100, nil }}, roomy(), "limit of 100 open files"},
			"too many layers":           {Input{Upper: upper, Lowers: make([]string, MaxLowers+1)}, roomy(), "at most 500"},
		} {
			res, err := Diff(context.Background(), tc.in, tc.b)
			if err == nil || !strings.Contains(err.Error(), tc.want) || res.Diff.Status != receipt.DiffError {
				t.Errorf("%s: status %q, error %v; want an error that says %q", name, res.Diff.Status, err, tc.want)
			}
		}
		// The same layers with room for exactly that much are walked.
		b := roomy()
		b.Descriptors = 23
		walk(t, Input{Upper: upper, Lowers: lowers}, b)
	})
}

func TestEntryBudget(t *testing.T) {
	x := newFakeXattrs()
	lower := layer(t, x, "f old=1", "f gone=1")
	upper := layer(t, x, "f old=2", "w gone", "f dir/a=1", "f dir/b=2", "f dir/c=3")
	for _, n := range []string{"e", "f", "g", "h", "i", "j", "k"} {
		mkfile(t, upper, n, n)
	}
	in := Input{Upper: upper, Lowers: []string{lower}, Xattrs: x}
	exact := receipt.DiffCountsV2{Exact: true, Added: 11, Modified: 1, Deleted: 1}

	b := roomy()
	b.Entries = 13
	if res := walk(t, in, b); res.Diff.Status != receipt.DiffComplete || len(res.Diff.Entries) != 13 || res.Diff.Counts != exact {
		t.Errorf("with room for exactly the 13 entries: status %q, %d listed, counts %+v", res.Diff.Status, len(res.Diff.Entries), res.Diff.Counts)
	}

	for _, limit := range []int64{12, 4, 1, 0} {
		b.Entries = limit
		res := walk(t, in, b)
		onlyReason(t, res, receipt.DiffReasonEntries)
		if int64(len(res.Diff.Entries)) != limit {
			t.Errorf("budget of %d entries: %d listed", limit, len(res.Diff.Entries))
		}
		// The walk went on and counted what it no longer lists.
		if res.Diff.Counts != exact {
			t.Errorf("budget of %d entries: counts %+v, want %+v", limit, res.Diff.Counts, exact)
		}
		if res.Stats.Scanned != 13 {
			t.Errorf("budget of %d entries: %d names read, want all 13", limit, res.Stats.Scanned)
		}
		// Past the budget an entry costs no read.
		if res.Stats.FilesHashed > limit {
			t.Errorf("budget of %d entries: %d files hashed", limit, res.Stats.FilesHashed)
		}
		if res.Diff.Budget.Entries != limit {
			t.Errorf("the block records a budget of %d entries, want %d", res.Diff.Budget.Entries, limit)
		}
	}
}

func TestByteBudget(t *testing.T) {
	upper := t.TempDir()
	const links = 50
	for i := range links {
		mklink(t, upper, fmt.Sprintf("link%02d", i), strings.Repeat("t", 200))
	}
	in := Input{Upper: upper}

	all := walk(t, in, roomy())
	full, err := json.Marshal(all.Diff.Entries)
	check(t, err)
	if all.Diff.Status != receipt.DiffComplete || len(all.Diff.Entries) != links {
		t.Fatalf("without a bound: status %q, %d entries", all.Diff.Status, len(all.Diff.Entries))
	}

	previous := links
	for _, limit := range []int64{int64(len(full)) / 2, 2000, 100, 0} {
		b := roomy()
		b.Bytes = limit
		res := walk(t, in, b)
		onlyReason(t, res, receipt.DiffReasonBytes)
		// Whatever sequence number the entries are stamped with later, the
		// encoded list stays within the budget.
		encoded, err := json.Marshal(Stamp(nil, res.Diff.Entries, math.MaxUint64))
		check(t, err)
		if n := len(res.Diff.Entries); n > 0 && int64(len(encoded)) > limit {
			t.Errorf("budget of %d bytes: the %d entries listed encode to %d bytes", limit, n, len(encoded))
		}
		if n := len(res.Diff.Entries); n > previous || n == links {
			t.Errorf("budget of %d bytes: %d entries listed, %d under a larger budget", limit, n, previous)
		}
		previous = len(res.Diff.Entries)
		if want := (receipt.DiffCountsV2{Exact: true, Added: links}); res.Diff.Counts != want {
			t.Errorf("budget of %d bytes: counts %+v, want %+v", limit, res.Diff.Counts, want)
		}
		if res.Diff.Budget.Bytes != limit {
			t.Errorf("the block records a budget of %d bytes, want %d", res.Diff.Budget.Bytes, limit)
		}
	}
	if previous != 0 {
		t.Errorf("%d entries listed in zero bytes", previous)
	}
}

func TestDepthBudget(t *testing.T) {
	lower := layer(t, nil, "d a/b/c/d")
	upper := layer(t, nil, "f a/1=x", "f a/b/2=x", "f a/b/c/3=x", "f a/b/c/d/4=x", "f new/sub/5=x")
	in := Input{Upper: upper, Lowers: []string{lower}}

	b := roomy()
	b.Depth = 4
	if res := walk(t, in, b); res.Diff.Status != receipt.DiffComplete {
		t.Errorf("a tree four levels deep under a depth budget of 4: status %q, reasons %v", res.Diff.Status, res.Diff.Reasons)
	}

	b.Depth = 2
	res := walk(t, in, b)
	onlyReason(t, res, receipt.DiffReasonDepth)
	// The directory at level 3 is listed, although the lower layer holds it
	// and it did not change: what is inside it was not seen.
	sameLabels(t, labels(res), map[string]string{
		"a/1": "add file", "a/b/2": "add file", "a/b/c": "modify dir too_deep",
		"new": "add dir", "new/sub": "add dir", "new/sub/5": "add file",
	})
	if res.Diff.Counts.Exact {
		t.Error("the counts are said to be exact although a directory was not entered")
	}
	if res.Diff.Budget.Depth != 2 {
		t.Errorf("the block records a depth budget of %d, want 2", res.Diff.Budget.Depth)
	}

	b.Depth = 0
	res = walk(t, in, b)
	onlyReason(t, res, receipt.DiffReasonDepth)
	sameLabels(t, labels(res), map[string]string{"a": "modify dir too_deep", "new": "add dir too_deep"})
}

func TestPathBudget(t *testing.T) {
	long := strings.Repeat("n", 30)
	lower := layer(t, nil, "f "+long+"-gone=1")
	upper := layer(t, nil, "f short=x", "f "+long+"-file=content", "l "+long+"-link->target", "w "+long+"-gone", "f dir/"+long+"=content")
	in := Input{Upper: upper, Lowers: []string{lower}}

	b := roomy()
	b.PathBytes = 34
	res := walk(t, in, b)
	onlyReason(t, res, receipt.DiffReasonPath)
	sameLabels(t, labels(res), map[string]string{
		"short": "add file", "dir": "add dir",
		long + "-file": "add file path_too_long",
		long + "-link": "add symlink path_too_long",
		long + "-gone": "delete file path_too_long",
		"dir/" + long:  "add file",
	})
	m := byPathV2(res)
	if e := m[long+"-file"]; e.SHA256 != "" || e.Size != 0 || len(e.Xattrs) != 0 {
		t.Errorf("a file whose path is over the budget was read: %+v", e)
	}
	// The entry is not a small one: it keeps the full path and what stat
	// says, which is what Budget.PathBytes documents; only Bytes bounds it.
	if e := m[long+"-file"]; e.Path != long+"-file" || e.Mode != 0o644 || e.Nlink != 1 {
		t.Errorf("a file whose path is over the budget: path %q, mode %o, %d links; want the full path and its attributes", e.Path, e.Mode, e.Nlink)
	}
	if e := m[long+"-link"]; e.Target != "" {
		t.Errorf("a link whose path is over the budget was read: %+v", e)
	}
	// Nothing was left unwalked: no directory was over the budget.
	if !res.Diff.Counts.Exact {
		t.Error("the counts are not exact although every directory was entered")
	}
	if res.Stats.FilesHashed != 2 {
		t.Errorf("%d files hashed, want the two whose path fits", res.Stats.FilesHashed)
	}

	// A directory over the budget is listed and not entered.
	b.PathBytes = 2
	res = walk(t, in, b)
	onlyReason(t, res, receipt.DiffReasonPath)
	if got := labels(res)["dir"]; got != "add dir path_too_long" {
		t.Errorf("dir: %q, want it listed and not entered", got)
	}
	if _, ok := labels(res)["dir/"+long]; ok {
		t.Error("a directory whose path is over the budget was entered")
	}
	if res.Diff.Counts.Exact {
		t.Error("the counts are said to be exact although a directory was not entered")
	}
}

func TestHashBudgets(t *testing.T) {
	upper := layer(t, nil, "f a=12345678", "f b=12345678", "f c=0123456789ABC", "f d=1234567", "f e=")
	in := Input{Upper: upper}

	b := roomy()
	b.FileBytes, b.HashBytes = 10, 15
	res := walk(t, in, b)
	onlyReason(t, res, receipt.DiffReasonHashBudget)
	// In the order of the names: a takes 8 of the 15 bytes; b would take 8
	// more; c is over the bound on one file; d takes the 7 that are left;
	// e is empty and costs nothing, with the budget spent.
	sameLabels(t, labels(res), map[string]string{
		"a": "add file", "b": "add file hash_budget", "c": "add file too_large", "d": "add file", "e": "add file",
	})
	m := byPathV2(res)
	if m["a"].SHA256 != sum("12345678") || m["d"].SHA256 != sum("1234567") || m["e"].SHA256 != sum("") {
		t.Errorf("hashes: a %q, d %q, e %q", m["a"].SHA256, m["d"].SHA256, m["e"].SHA256)
	}
	// An entry without its hash still has its size.
	if m["b"].Size != 8 || m["c"].Size != 13 || m["b"].SHA256 != "" || m["c"].SHA256 != "" {
		t.Errorf("b = %+v, c = %+v", m["b"], m["c"])
	}
	if res.Stats.BytesHashed != 15 {
		t.Errorf("%d bytes read, want 15", res.Stats.BytesHashed)
	}
	// Every entry is listed and counted: only content is missing.
	if want := (receipt.DiffCountsV2{Exact: true, Added: 5}); res.Diff.Counts != want {
		t.Errorf("counts = %+v, want %+v", res.Diff.Counts, want)
	}

	// With nothing to spend, an empty file is still not "too large".
	b.FileBytes, b.HashBytes = 0, 0
	res = walk(t, in, b)
	if got := labels(res); got["e"] != "add file" || got["a"] != "add file too_large" {
		t.Errorf("under a budget of zero bytes: %v", got)
	}
	if res.Stats.BytesHashed != 0 {
		t.Errorf("%d bytes read under a budget of zero", res.Stats.BytesHashed)
	}
}

// sparse creates a file of the largest apparent size the filesystem takes,
// up to want, without writing a byte.
func sparse(t *testing.T, path string, want int64) int64 {
	t.Helper()
	f, err := os.Create(path)
	check(t, err)
	defer f.Close()
	for size := want; size > 0; size /= 2 {
		err = f.Truncate(size)
		if err == nil {
			return size
		}
		if !errors.Is(err, unix.EFBIG) && !errors.Is(err, unix.EINVAL) {
			break
		}
	}
	t.Fatalf("create a sparse file: %v", err)
	return 0
}

// A file of an exabyte costs the sandbox nothing. It must cost the host
// nothing either: the size decides, before a byte is read.
func TestSparseFileCostsNoRead(t *testing.T) {
	dirs := []string{t.TempDir()}
	// Not every filesystem takes a file this large; a memory filesystem
	// does, where there is one.
	if shm, err := os.MkdirTemp("/dev/shm", "sandmeter-differ-"); err == nil {
		t.Cleanup(func() { _ = os.RemoveAll(shm) })
		dirs = append(dirs, shm)
	}
	largest := int64(0)
	for _, upper := range dirs {
		size := sparse(t, filepath.Join(upper, "huge"), 1<<60)
		largest = max(largest, size)
		start := time.Now()
		res := walk(t, Input{Upper: upper}, DefaultBudget())
		took := time.Since(start)
		onlyReason(t, res, receipt.DiffReasonHashBudget)
		e := byPathV2(res)["huge"]
		if e.Skipped != receipt.SkipTooLarge || e.Size != size || e.SHA256 != "" {
			t.Errorf("a sparse file of %d bytes: %+v", size, e)
		}
		if res.Stats.BytesHashed != 0 || res.Stats.FilesHashed != 0 {
			t.Errorf("a sparse file of %d bytes was read: %+v", size, res.Stats)
		}
		if took > time.Second {
			t.Errorf("a sparse file of %d bytes took %v", size, took)
		}
	}
	t.Logf("largest sparse file tried: %d bytes", largest)
	if largest <= DefaultBudget().HashBytes {
		t.Errorf("no filesystem here takes a file over the walk's hashing budget: the largest was %d bytes", largest)
	}
}

func TestScanBudget(t *testing.T) {
	upper := t.TempDir()
	const files = 20
	for i := range files {
		mkfile(t, upper, fmt.Sprintf("dir%d/file%02d", i%2, i), "x")
	}
	in := Input{Upper: upper}

	b := roomy()
	b.Scan = files + 2 // the files and the two directories
	if res := walk(t, in, b); res.Diff.Status != receipt.DiffComplete || res.Stats.Scanned != files+2 {
		t.Errorf("with room for every name: status %q, reasons %v, %d names read", res.Diff.Status, res.Diff.Reasons, res.Stats.Scanned)
	}

	for _, limit := range []int64{files + 1, 5, 1, 0} {
		b.Scan = limit
		res := walk(t, in, b)
		onlyReason(t, res, receipt.DiffReasonScan)
		if res.Stats.Scanned != limit {
			t.Errorf("scan budget of %d: %d names read", limit, res.Stats.Scanned)
		}
		// The walk stopped: what it counted is a lower bound, and says so.
		c := res.Diff.Counts
		if c.Exact {
			t.Errorf("scan budget of %d: the counts are said to be exact", limit)
		}
		if c.Added != limit || int64(len(res.Diff.Entries)) != limit {
			t.Errorf("scan budget of %d: %d counted, %d listed", limit, c.Added, len(res.Diff.Entries))
		}
	}
}

// TestCountingCostsNoRead: past the budgets of the list the walk only
// counts. It must not hash, read a link or list attributes for an entry it
// will not keep.
func TestCountingCostsNoRead(t *testing.T) {
	x := newFakeXattrs()
	lists := 0
	x.onList = func() { lists++ }
	upper := layer(t, x, "f a=1", "f d/b=2", "l link->a", "f d/e/c=3")
	b := roomy()
	b.Entries = 0
	res := walk(t, Input{Upper: upper, Xattrs: x}, b)
	onlyReason(t, res, receipt.DiffReasonEntries)
	if want := (receipt.DiffCountsV2{Exact: true, Added: 6}); res.Diff.Counts != want {
		t.Errorf("counts = %+v, want %+v", res.Diff.Counts, want)
	}
	if res.Stats.FilesHashed != 0 || res.Stats.BytesHashed != 0 || lists != 0 {
		t.Errorf("counting read something: %+v, %d attribute lists", res.Stats, lists)
	}
}

func TestCancellation(t *testing.T) {
	t.Run("between two entries", func(t *testing.T) {
		x := newFakeXattrs()
		upper := t.TempDir()
		const files = 200
		for i := range files {
			mkfile(t, upper, fmt.Sprintf("file%03d", i), "x")
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var cancelled time.Time
		lists := 0
		x.onList = func() {
			if lists++; lists == 5 {
				cancelled = time.Now()
				cancel()
			}
		}
		res, err := Diff(ctx, Input{Upper: upper, Xattrs: x}, DefaultBudget())
		late := time.Since(cancelled)
		wellFormed(t, res)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v, want the context's", err)
		}
		if late > 100*time.Millisecond {
			t.Errorf("the walk returned %v after the cancellation", late)
		}
		onlyReason(t, res, receipt.DiffReasonCancelled)
		// What was seen is there to be signed, and says it is partial. The
		// fifth file was being read when the cancellation came: nothing is
		// said of it.
		if n := len(res.Diff.Entries); n != 4 || res.Diff.Counts.Added != 4 || res.Diff.Counts.Exact {
			t.Errorf("%d entries, counts %+v; want the 4 that were seen, as a lower bound", n, res.Diff.Counts)
		}
	})

	// The same in a tree where nothing is read: only the look at the context
	// before each entry can stop the walk.
	t.Run("between two entries that hold no content", func(t *testing.T) {
		upper := t.TempDir()
		const dirs = 200
		for i := range dirs {
			mkdir(t, upper, fmt.Sprintf("dir%03d", i), 0o755)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var cancelled time.Time
		opened := 0
		in := Input{Upper: upper, hook: func(what, path string) {
			if opened++; opened == 5 {
				cancelled = time.Now()
				cancel()
			}
		}}
		res, err := Diff(ctx, in, DefaultBudget())
		late := time.Since(cancelled)
		wellFormed(t, res)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v with %d entries listed, want the context's", err, len(res.Diff.Entries))
		}
		if late > 100*time.Millisecond {
			t.Errorf("the walk returned %v after the cancellation", late)
		}
		onlyReason(t, res, receipt.DiffReasonCancelled)
		if n := len(res.Diff.Entries); n != 5 || res.Diff.Counts.Exact {
			t.Errorf("%d entries, counts %+v; want the 5 directories that were seen, as a lower bound", n, res.Diff.Counts)
		}
	})

	t.Run("in the middle of a file", func(t *testing.T) {
		upper := t.TempDir()
		mkfile(t, upper, "a", "first")
		size := sparse(t, filepath.Join(upper, "big"), 1<<30)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// The names of a directory are walked in order, so "a" is listed
		// before "big" is opened. The cancellation comes from the walk
		// itself, once it is about to read "big": a timer started before
		// the walk could fire before "a" was met on a loaded machine.
		// Hashing a gibibyte takes far longer than the 20 ms left, whatever
		// the machine.
		var cancelled time.Time
		var timer *time.Timer
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()
		in := Input{Upper: upper, hook: func(what, path string) {
			if what == "file" && path == "big" {
				timer = time.AfterFunc(20*time.Millisecond, func() {
					cancelled = time.Now()
					cancel()
				})
			}
		}}
		res, err := Diff(ctx, in, DefaultBudget())
		returned := time.Now()
		wellFormed(t, res)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v after hashing %d of %d bytes, want the context's: the file was hashed before the cancellation came", err, res.Stats.BytesHashed, size)
		}
		if late := returned.Sub(cancelled); late > 100*time.Millisecond {
			t.Errorf("the walk returned %v after the cancellation", late)
		}
		onlyReason(t, res, receipt.DiffReasonCancelled)
		sameLabels(t, labels(res), map[string]string{"a": "add file"})
		if res.Stats.BytesHashed >= size {
			t.Errorf("all %d bytes were read", size)
		}
	})

	t.Run("before the walk", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, err := Diff(ctx, Input{Upper: layer(t, nil, "f a=1")}, DefaultBudget())
		wellFormed(t, res)
		if !errors.Is(err, context.Canceled) || len(res.Diff.Entries) != 0 || res.Diff.Counts.Exact {
			t.Errorf("error %v, %d entries, counts %+v", err, len(res.Diff.Entries), res.Diff.Counts)
		}
		onlyReason(t, res, receipt.DiffReasonCancelled)
	})

	t.Run("by a deadline", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		res, err := Diff(ctx, Input{Upper: layer(t, nil, "f a=1")}, DefaultBudget())
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error %v, want the deadline's", err)
		}
		onlyReason(t, res, receipt.DiffReasonCancelled)
	})
}

// Several budgets reached in one walk are all named, in the order the
// record format declares them.
func TestReasonsAreListedInDeclaredOrder(t *testing.T) {
	upper := layer(t, nil, "f a/b/c/deep=x", "f big=0123456789", "f b"+strings.Repeat("n", 40)+"=x")
	for i := range 10 {
		mkfile(t, upper, fmt.Sprintf("more%d", i), "x")
	}
	res := walk(t, Input{Upper: upper}, Budget{Entries: 3, Bytes: 1 << 20, Depth: 1, Descriptors: 100, PathBytes: 30, FileBytes: 5, HashBytes: 100, Scan: 12})
	want := []string{receipt.DiffReasonEntries, receipt.DiffReasonDepth, receipt.DiffReasonPath, receipt.DiffReasonHashBudget, receipt.DiffReasonScan}
	if !reflect.DeepEqual(res.Diff.Reasons, want) {
		t.Errorf("reasons = %v, want %v", res.Diff.Reasons, want)
	}
	if !hasReason(res, receipt.DiffReasonScan) || res.Diff.Counts.Exact {
		t.Errorf("counts %+v after the scan budget stopped the walk", res.Diff.Counts)
	}
}
