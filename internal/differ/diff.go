package differ

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/receipt"
)

// Input says which layers to compare and how to read them.
type Input struct {
	// Upper is the upper directory of the overlay: the writable layer. It
	// is opened once, as a directory and without following a link.
	Upper string
	// Lowers are the lower directories, topmost first: the order of the
	// kernel's lowerdir= option. Each is a real directory, not a link to
	// one. The list may be empty.
	Lowers []string
	// IDBase is the host id that user and group 0 of the sandbox map to.
	// Owners are recorded as the sandbox sees them: the host id minus this,
	// and 65534 for an id that is not one of the 65,536 of the sandbox.
	IDBase uint32
	// Cache, when set, remembers what was read of each file from one walk
	// to the next. It changes what a walk costs and never what it returns.
	// It is the cache of this session and of no other, and it is only sound
	// when no process of the sandbox runs during a walk.
	Cache *HashCache
	// Xattrs reads extended attributes. Nil means the kernel's own calls;
	// tests replace it, because writing a trusted attribute needs privilege.
	Xattrs XattrReader

	// hook, when set, is called before a regular file ("file") or a
	// directory ("dir") of the upper layer is opened, with the path the
	// entry will carry. The tests use it to change the tree between the
	// moment a name is examined and the moment it is opened.
	hook func(what, path string)
}

// Budget bounds what one walk may cost and what its result may hold. Every
// field is a real bound: zero allows nothing of that kind, and there is no
// value that means "no limit". DefaultBudget holds the values of a release.
type Budget struct {
	// Entries is the largest number of entries listed. Past it the walk
	// goes on and only counts.
	Entries int64
	// Bytes is the largest size of the list of entries once encoded as
	// JSON, whatever sequence numbers the entries are later stamped with.
	// Past it the walk goes on and only counts.
	Bytes int64
	// Depth is the deepest directory level that is entered: the root is
	// level 0 and a directory at level Depth+1 is listed, not entered. It
	// also bounds the descriptors of a walk: one per layer for each level
	// from 0 to Depth, and one for the file being read.
	Depth int
	// PathBytes is the longest path, in bytes, whose entry is described in
	// full. An entry with a longer path keeps its type and operation only,
	// and a directory is not entered.
	PathBytes int
	// FileBytes is the largest file that is hashed. A larger one is listed
	// with its size and without a hash.
	FileBytes int64
	// HashBytes is the number of bytes of file content one walk hashes, the
	// files whose hash the cache already held included. A file that no
	// longer fits is listed with its size and without a hash.
	HashBytes int64
	// Scan is the largest number of directory entries read from the upper
	// layer. Past it the walk stops.
	Scan int64
}

// DefaultBudget returns the budget of a session whose operator set none.
func DefaultBudget() Budget {
	return Budget{
		Entries:   100_000,
		Bytes:     16 << 20,
		Depth:     128,
		PathBytes: 4096,
		FileBytes: 1 << 30,
		HashBytes: 8 << 30,
		Scan:      1_000_000,
	}
}

func (b Budget) validate() error {
	for _, f := range []struct {
		name  string
		value int64
	}{
		{"entries", b.Entries}, {"bytes", b.Bytes}, {"depth", int64(b.Depth)}, {"path bytes", int64(b.PathBytes)},
		{"file bytes", b.FileBytes}, {"hash bytes", b.HashBytes}, {"scan", b.Scan},
	} {
		if f.value < 0 {
			return fmt.Errorf("diff budget: %s is %d; a budget is zero or more, and there is no value for \"unlimited\"", f.name, f.value)
		}
	}
	return nil
}

// Result is what one walk found.
type Result struct {
	// Diff is the block a record signs, complete but for two things the
	// caller owns: Base, which this package does not know, and the SinceSeq
	// of each entry, which Stamp sets.
	//
	// Status is "truncated" when a budget was reached (Reasons names each),
	// "error" when the walk failed, and "complete" otherwise: every change
	// is then listed. Counts hold every entry met, listed or not; Counts.Exact
	// is false when some part of the layer was not walked: the walk stopped
	// (scan budget, cancellation, failure) or a directory was not entered
	// (too deep, path too long, impossible to open).
	Diff receipt.DiffV2
	// Stats says what the walk cost. It is not part of any record.
	Stats Stats
}

// Truncated reports whether a budget was reached.
func (r Result) Truncated() bool { return r.Diff.Status == receipt.DiffTruncated }

// Stats is the cost of one walk.
type Stats struct {
	// Scanned is the number of directory entries read from the upper layer.
	Scanned int64
	// FilesHashed and BytesHashed count the files whose content was read
	// and the bytes read from them. CacheHits counts the files whose hash
	// the cache supplied instead.
	FilesHashed, BytesHashed, CacheHits int64
	// PeakDescriptors is the largest number of descriptors the walk held
	// open at one time.
	PeakDescriptors int
}

// idCount is the number of ids of a sandbox: ids 0 to idCount-1 inside are
// ids IDBase to IDBase+idCount-1 on the host.
const idCount = 65536

// overflowID is what an owner outside the ids of the sandbox is recorded
// as: the id the kernel shows a user namespace for an id it does not map.
const overflowID = 65534

// Diff walks the upper directory of in and returns what it changes over the
// lower directories, labelled as overlayfs merges them, within budget. The
// package comment states the rules.
//
// Diff is to be called with nothing mounted over these directories and no
// process of the sandbox alive. The walk itself does not depend on that to
// be safe: it follows no link and blocks on nothing, whatever changes under
// it. The result does, to describe one state of the tree, and so does a
// HashCache, to be sound.
//
// The Result is always usable. When the walk fails, Diff returns it with
// status "error", the entries and counts gathered so far, and the error. A
// directory of the upper layer that cannot be opened is such a failure, but
// not one that ends the walk: the directory is listed as unreadable, the
// rest of the layer is walked, and the error is returned at the end.
// When ctx ends, Diff returns within the time of one system call or one
// chunk of a file, with status "truncated", the reason "cancelled", what
// was gathered, and ctx's error, so that the caller can still sign what was
// seen.
func Diff(ctx context.Context, in Input, b Budget) (Result, error) {
	w := &walker{ctx: ctx, in: in, b: b, xattrs: in.Xattrs, cache: in.Cache}
	if w.xattrs == nil {
		w.xattrs = kernelXattrs{}
	}
	if err := b.validate(); err != nil {
		w.fail(err)
		return w.result()
	}
	if uint64(in.IDBase)+idCount-1 > math.MaxUint32 {
		w.fail(fmt.Errorf("diff: id base %d: the %d ids of a sandbox do not fit under the largest id", in.IDBase, idCount))
		return w.result()
	}
	w.run()
	return w.result()
}

// result builds the block from what the walker gathered.
func (w *walker) result() (Result, error) {
	entries := w.out
	if entries == nil {
		entries = []receipt.DiffEntryV2{}
	}
	sort.Slice(entries, func(i, j int) bool {
		return receipt.NameLess(entries[i].Path, entries[i].PathEscaped, entries[j].Path, entries[j].PathEscaped)
	})
	if w.err == nil && w.unopened > 0 {
		w.err = fmt.Errorf("diff: %d of the directories of the upper layer could not be opened and are listed as unreadable; the first is %w", w.unopened, w.firstUnopened)
	}
	w.counts.Exact = !w.partial
	res := Result{
		Diff: receipt.DiffV2{
			Status:  receipt.DiffComplete,
			Reasons: []string{},
			Counts:  w.counts,
			Budget:  receipt.DiffBudgetV2{Entries: w.b.Entries, Bytes: w.b.Bytes, Depth: int64(w.b.Depth)},
			Entries: entries,
		},
		Stats: w.stats,
	}
	if w.err != nil && !w.cancelled {
		// A failed diff names no budget: nothing it lists is complete.
		res.Diff.Status = receipt.DiffError
		res.Diff.Error = w.err.Error()
		return res, w.err
	}
	for _, r := range reasonOrder {
		if w.reasons[r] {
			res.Diff.Reasons = append(res.Diff.Reasons, r)
		}
	}
	if len(res.Diff.Reasons) > 0 {
		res.Diff.Status = receipt.DiffTruncated
	}
	return res, w.err
}

// reasonOrder is the order in which reasons are listed: the order in which
// the receipt package declares them.
var reasonOrder = []string{
	receipt.DiffReasonEntries, receipt.DiffReasonBytes, receipt.DiffReasonDepth, receipt.DiffReasonPath,
	receipt.DiffReasonHashBudget, receipt.DiffReasonScan, receipt.DiffReasonCancelled,
}

// openRoot opens the root of a layer by the path the caller gave: the only
// place a path of more than one component reaches the kernel. The last
// component is not followed if it is a link.
func openRoot(path string) (int, error) {
	for {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if !errors.Is(err, unix.EINTR) {
			return fd, err
		}
	}
}
