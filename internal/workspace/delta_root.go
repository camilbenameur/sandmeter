package workspace

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/internal/untar"
)

// ErrLayerInconsistent is wrapped by the error of an ApplyDelta that failed
// after it had changed the layer. The layer then holds a mixture of the old
// project and the new one, and nothing says which. The engine ends the
// session; it does not try again.
var ErrLayerInconsistent = errors.New("the workspace layer is inconsistent")

// Applied is the result of a delta.
type Applied struct {
	// Manifest describes the layer after the delta and ManifestSHA256 is its
	// hash, equal to the one the delta's header announced.
	Manifest       changeset.Import
	ManifestSHA256 string
	// Entries and Bytes are the totals of the manifest.
	Entries, Bytes int64
	// Changes lists, ascending, the paths the delta wrote, with what the
	// host has at each now: files whose content or mode changed, links,
	// paths that changed type, new directories, and directories that stayed
	// directories and changed their mode. Changed is the same paths without
	// the types. Deleted lists the paths the delta removed, ascending; a
	// removed directory stands for everything below it.
	//
	// Changes and Deleted are what Supersede takes: they are the paths on
	// which the host's version has to win over what the sandbox wrote. A
	// directory that stayed a directory is in Changes so that its mode is
	// given to the sandbox's copy of it, and Supersede keeps what the sandbox
	// wrote inside it.
	Changes []Change
	Changed []string
	Deleted []string
}

// ApplyDelta brings the layer layerDir/workspace, which holds the project
// that manifest describes, up to date with the delta that r carries (see
// Refresh for its form).
//
// The engine guarantees that no overlay of the session is mounted and that no
// sandbox process is alive. The delta is applied in place, and not by building
// a new layer directory out of hard links to the old one, because the kernel
// was measured to see a lower tree that changed while it was unmounted, at the
// next mount: a replaced file, a deleted file, and a deleted directory with a
// counterpart in the upper layer, with the upper on disk and on tmpfs, on
// kernels 6.8 and 7.0, with the options the product mounts with
// (index=off, metacopy=off, redirect_dir=nofollow).
//
// Before anything is changed it reads and checks the header: every deleted
// path is clean, relative, present in manifest and not below another, and the
// totals the header announces are within the budget. Then it removes the
// deleted paths (a subtree goes through fsx.RemoveTree, which holds a bounded
// number of descriptors whatever the depth), and extracts the archive in
// replace mode: an entry always makes a new inode and never writes into an
// existing one, so a file a mount of an older state still holds open is not
// changed under it. It then recomputes the manifest from what it wrote and
// requires its hash and totals to equal the header's.
//
// The extractor follows a link that is already in the layer when it replaces
// what lies below it, so the stream is checked against the manifest as it is
// read: an entry below a path the layer holds as a link or a file, and that
// the delta does not itself replace by a directory, is refused. The check
// happens when the entry is reached; what was written before it stays, and
// the error then wraps ErrLayerInconsistent like any failure after a change.
//
// An entry that replaces a directory by a file or a link is removed by the
// extractor, which holds one descriptor for each level of the directory it
// removes (a project is at most 256 levels deep): the process needs that many
// free descriptors, beyond the ones it uses, and an error from running out is
// an error after a change.
//
// An error before the first change leaves the layer as it was. An error after
// it wraps ErrLayerInconsistent. The errors do not carry the path of
// layerDir, so that their text may be shown to the client; errors.Is and
// errors.As still see through them.
//
// r is read until the stream ends, and the context is checked before every
// read. A read that is already blocked is woken by the end of the context
// only when r has a SetReadDeadline method (a net.Conn does): ApplyDelta then
// sets a deadline in the past on it. A reader without one, whose peer can
// stall, must be given a deadline or be closed by the caller when the context
// ends.
func ApplyDelta(ctx context.Context, r io.Reader, layerDir string, manifest changeset.Import, opt ImportOptions) (*Applied, error) {
	ap, err := applyDelta(ctx, r, layerDir, manifest, opt)
	return ap, withoutPath(err, layerDir)
}

func applyDelta(ctx context.Context, r io.Reader, layerDir string, manifest changeset.Import, opt ImportOptions) (*Applied, error) {
	if err := opt.check(); err != nil {
		return nil, err
	}
	if err := manifest.Validate(); err != nil {
		return nil, fmt.Errorf("apply the delta: the manifest it applies to is not valid: %w", err)
	}
	// Invariant: nothing reads the client's stream without the context
	// being checked and without a bound on what a header chain may take.
	g := newGuarded(ctx, r)
	defer g.release()
	g.allow(4 + MaxDeltaHeaderBytes)
	h, err := ReadDeltaHeader(g)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			// A header cut short by the abort is the abort, not a bad delta.
			return nil, cerr
		}
		return nil, err
	}
	for _, p := range h.Deleted {
		if _, ok := manifest.Lookup(p); !ok {
			return nil, fmt.Errorf("%w: it deletes %s, which the project does not hold", ErrBadDelta, quoted(p))
		}
	}
	entries, maxBytes := opt.budget()
	if h.Entries > int64(entries) || h.Bytes > maxBytes {
		return nil, fmt.Errorf("apply the delta: the project would hold %d entries and %d bytes, over the budget of %d and %d", h.Entries, h.Bytes, entries, maxBytes)
	}
	lf, err := os.Open(layerDir)
	if err != nil {
		return nil, fmt.Errorf("apply the delta: open the layer directory: %w", err)
	}
	defer lf.Close()
	ws, err := fsx.OpenBeneath(lf, Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW)
	if err != nil {
		return nil, fmt.Errorf("apply the delta: open the workspace of the layer: %w", err)
	}
	defer ws.Close()

	mutated := false
	fail := func(err error) (*Applied, error) {
		if mutated {
			return nil, fmt.Errorf("%w: %w", ErrLayerInconsistent, err)
		}
		return nil, err
	}
	for _, p := range h.Deleted {
		mutated = true
		if err := removeAt(ctx, ws, p); err != nil {
			return fail(fmt.Errorf("apply the delta: remove %s: %w", quoted(p), err))
		}
	}
	col := opt.newCollector()
	// The archive holds at most one entry per entry of the new manifest, and
	// at most its bytes: the header is held to the budget above, and what
	// the archive holds is held to the header.
	stats, err := extractDelta(ctx, g, filepath.Join(layerDir, Dir), manifest, opt, max(h.Entries, 1), max(h.Bytes, 1), col)
	if stats.Entries > 0 {
		mutated = true
	}
	if err != nil {
		return fail(fmt.Errorf("apply the delta: %w", err))
	}
	if n := stats.SkippedTotal(); n > 0 {
		return fail(fmt.Errorf("apply the delta: %w: the extractor skipped %d entries", ErrBadStream, n))
	}
	merged, changed := mergeManifest(manifest, h.Deleted, col.entries)
	hash, err := merged.Hash()
	if err != nil {
		return fail(fmt.Errorf("apply the delta: %w", err))
	}
	n, b := merged.Totals()
	if hash != h.ManifestSHA256 || n != h.Entries || b != h.Bytes {
		return fail(fmt.Errorf("apply the delta: the layer holds %d entries and %d bytes with the manifest hash %s; the delta announced %d, %d and %s", n, b, hash, h.Entries, h.Bytes, h.ManifestSHA256))
	}
	deleted := h.Deleted
	if deleted == nil {
		deleted = []string{}
	}
	paths := make([]string, len(changed))
	for i, c := range changed {
		paths[i] = c.Path
	}
	if changed == nil {
		changed = []Change{}
	}
	return &Applied{Manifest: merged, ManifestSHA256: hash, Entries: n, Bytes: b, Changes: changed, Changed: paths, Deleted: deleted}, nil
}

// removeAt removes the path rel of the open directory ws, with everything
// below it. The directory that holds it is opened without following a link.
func removeAt(ctx context.Context, ws *os.File, rel string) error {
	parent, base := ws, rel
	if dir := parentOf(rel); dir != "" {
		var err error
		parent, err = fsx.OpenInRoot(ws, dir, unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		defer parent.Close()
		base = rel[len(dir)+1:]
	}
	return fsx.RemoveTree(ctx, parent, base)
}

// mergeManifest returns the manifest that results from removing the deleted
// paths from old and writing the reported entries, and the entries that
// changed what the layer held.
//
// reports are in ascending order of paths, each once, and every directory
// above one of them is a directory of the new project (the collector refuses
// anything else). A report of something that is not a directory at the path
// of a directory takes its whole subtree with it, as the extractor removed
// it.
func mergeManifest(old changeset.Import, deleted []string, reports []changeset.ImportEntry) (changeset.Import, []Change) {
	es := old.Entries
	gone := make([]bool, len(es))
	index := func(p string) int {
		i := sort.Search(len(es), func(i int) bool { return es[i].Path >= p })
		if i < len(es) && es[i].Path == p {
			return i
		}
		return -1
	}
	// Paths below p, in a list sorted as bytes, are the ones between "p/" and
	// "p0": "0" is the byte after "/".
	subtree := func(p string) {
		lo := sort.Search(len(es), func(i int) bool { return es[i].Path >= p+"/" })
		hi := sort.Search(len(es), func(i int) bool { return es[i].Path >= p+"0" })
		for i := lo; i < hi; i++ {
			gone[i] = true
		}
	}
	for _, d := range deleted {
		if i := index(d); i >= 0 {
			gone[i] = true
		}
		subtree(d)
	}
	var changed []Change
	for _, e := range reports {
		i := index(e.Path)
		existed := i >= 0 && !gone[i]
		if i >= 0 {
			if e.Type != changeset.TypeDir && es[i].Type == changeset.TypeDir {
				subtree(e.Path)
			}
			gone[i] = true
		}
		// An entry that is what the layer held is no change. A directory
		// that stayed one and changed its mode is: the sandbox's copy of
		// it carries the old mode.
		if !(existed && es[i] == e) {
			changed = append(changed, Change{Path: e.Path, Type: e.Type, Mode: e.Mode})
		}
	}
	out := make([]changeset.ImportEntry, 0, len(es)+len(reports))
	j := 0
	for i := range es {
		if gone[i] {
			continue
		}
		for j < len(reports) && reports[j].Path < es[i].Path {
			out = append(out, reports[j])
			j++
		}
		out = append(out, es[i])
	}
	out = append(out, reports[j:]...)
	return changeset.Import{Format: changeset.ImportFormat, Entries: out}, changed
}

// extractDelta extracts the archive of a delta over the layer in replace mode,
// with the caps the header announced.
func extractDelta(ctx context.Context, g *guarded, dst string, manifest changeset.Import, opt ImportOptions, entries, bytes int64, col *collector) (untar.Stats, error) {
	v := newVetted(g)
	v.layer = func(p string) (string, bool) {
		e, ok := manifest.Lookup(p)
		return e.Type, ok
	}
	return untar.Extract(ctx, v, dst, projectOptions(opt, true, int(entries), bytes, col))
}
