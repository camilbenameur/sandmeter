package differ

import (
	"slices"

	"github.com/camilbenameur/sandmeter/receipt"
)

// Stamp returns the entries of current with their SinceSeq set: an entry
// that previous holds for the same name and that is equal in every other
// field keeps the sequence number it has there; every other entry gets seq,
// the sequence number of the record being built. It changes neither list.
//
// previous is the stamped list of the record before, relative to the same
// base. After the base changed (a snapshot, a restore) there is no such
// list: pass nil, and every entry gets seq.
//
// The answer is as good as the two lists: an entry that a budget kept out
// of previous and that current lists reads as new. A truncated list is an
// arbitrary subset of the changes (see Result), not a prefix of the sorted
// order, so an entry that one walk kept and the next one dropped, or the
// other way round, is stamped as new even though it did not change; across
// walks that are truncated, a sequence number says "since the last time this
// entry was listed", and nothing more.
func Stamp(previous, current []receipt.DiffEntryV2, seq uint64) []receipt.DiffEntryV2 {
	type name struct {
		path    string
		escaped bool
	}
	before := make(map[name]*receipt.DiffEntryV2, len(previous))
	for i := range previous {
		before[name{previous[i].Path, previous[i].PathEscaped}] = &previous[i]
	}
	out := make([]receipt.DiffEntryV2, len(current))
	for i, e := range current {
		e.SinceSeq = seq
		if old, ok := before[name{e.Path, e.PathEscaped}]; ok && sameButSeq(*old, e) {
			e.SinceSeq = old.SinceSeq
		}
		out[i] = e
	}
	return out
}

// sameButSeq reports whether two entries are equal in every field but
// SinceSeq. The entry holds a list, so it cannot be compared as a whole;
// the fields are named one by one, and a test fails when the entry has a
// field this function does not compare.
func sameButSeq(a, b receipt.DiffEntryV2) bool {
	return a.Path == b.Path && a.PathEscaped == b.PathEscaped && a.TargetEscaped == b.TargetEscaped &&
		a.Op == b.Op && a.Type == b.Type && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID &&
		a.Nlink == b.Nlink && slices.Equal(a.Xattrs, b.Xattrs) && a.XattrsTruncated == b.XattrsTruncated &&
		a.XattrsEscaped == b.XattrsEscaped && a.Size == b.Size && a.SHA256 == b.SHA256 &&
		a.Target == b.Target && a.Skipped == b.Skipped
}
