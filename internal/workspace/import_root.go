package workspace

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/internal/untar"
)

// MinIDBase is the lowest id base root accepts for an import: below it the
// project would be given to an account of the host.
const MinIDBase = 65536

// ImportOptions tunes Import and ApplyDelta.
type ImportOptions struct {
	// IDBase is the host id that root of the sandbox maps to. Every file of
	// the project is given to it, whatever the archive says. When the
	// process runs as root, a base below MinIDBase is refused. Without root
	// no owner is applied.
	IDBase uint32
	// MaxEntries and MaxBytes are the budget of the project: the number of
	// entries and the sum of the sizes of its regular files, after the
	// import and after every delta. Zero means DefaultMaxEntries and
	// DefaultMaxBytes. MaxEntries is never more than the entries a manifest
	// holds.
	MaxEntries int
	MaxBytes   int64
	// Reserve, when it is set, is called before anything is created, with
	// the bytes and the inodes that are about to be taken (see
	// untar.Options.Reserve): it is how the engine keeps its floor of free
	// space.
	Reserve func(bytes int64, inodes int) error

	// maxManifest is the largest encoded manifest. Zero means
	// changeset.MaxManifestBytes. For tests.
	maxManifest int64
	// onEntry sees every entry the extractor reports. For tests.
	onEntry func(untar.Entry)
	// noSync leaves out the syncfs at the end: a test on a throwaway tree
	// has nothing to make durable, and syncfs flushes the whole filesystem.
	noSync bool
}

func (o ImportOptions) budget() (entries int, bytes int64) {
	entries, bytes = o.MaxEntries, o.MaxBytes
	if entries <= 0 || entries > DefaultMaxEntries {
		entries = DefaultMaxEntries
	}
	if bytes <= 0 {
		bytes = DefaultMaxBytes
	}
	return entries, bytes
}

func (o ImportOptions) newCollector() *collector {
	limit := o.maxManifest
	if limit <= 0 || limit > changeset.MaxManifestBytes {
		limit = changeset.MaxManifestBytes
	}
	return &collector{id: o.IDBase, hook: o.onEntry, size: manifestOverhead, limit: limit - manifestSlack}
}

func (o ImportOptions) check() error {
	if os.Geteuid() == 0 && o.IDBase < MinIDBase {
		return fmt.Errorf("the sandbox's id base is %d, below %d: the project would be given to an account of the host", o.IDBase, MinIDBase)
	}
	return nil
}

// Imported is the result of an import.
type Imported struct {
	// Manifest describes what was written, and ManifestSHA256 is its hash:
	// the one the engine signs, and the one the client compares with its
	// own.
	Manifest       changeset.Import
	ManifestSHA256 string
	// Entries and Bytes are the totals of the manifest.
	Entries, Bytes int64
	// Stats is what the extractor reports.
	Stats untar.Stats
}

// Import extracts the project that r carries under layerDir/workspace.
//
// layerDir is a directory the engine made for this layer, and it must be
// empty: the layer holds nothing but workspace/, which Import creates, owned
// by the sandbox's root id with mode 0755. The engine guarantees that no
// overlay of the session is mounted and that no sandbox process is alive.
//
// The stream is hostile input. It goes through the shared safe extractor with
// the options of a project: every owner squashed to the sandbox's root id,
// modes masked with 0777, names that start with ".wh." kept as ordinary
// names, hard links, special files and sparse entries refused, the entry and
// byte caps of the budget, the depth and name caps of a manifest, a bound on
// the work of walking paths, and a final syncfs. Before it reaches the
// extractor each header is checked and re-encoded (see vetted): names must be
// clean, relative and in order, and nothing but files, directories and
// symbolic links passes. A symbolic link is stored as text and is never
// followed.
//
// The manifest is computed from what the extractor reports it wrote, not from
// anything the client said. When Import fails, the partial tree is removed
// with fsx.RemoveTree, and the error says why. The error does not carry the
// path of layerDir, so that its text may be shown to the client; errors.Is
// and errors.As still see through it.
//
// r is read until the stream ends, and the context is checked before every
// read. A read that is already blocked is woken by the end of the context
// only when r has a SetReadDeadline method (a net.Conn does): Import then sets
// a deadline in the past on it. A reader without one, whose peer can stall,
// must be given a deadline or be closed by the caller when the context ends.
func Import(ctx context.Context, r io.Reader, layerDir string, opt ImportOptions) (*Imported, error) {
	imp, err := importLayer(ctx, r, layerDir, opt)
	return imp, withoutPath(err, layerDir)
}

func importLayer(ctx context.Context, r io.Reader, layerDir string, opt ImportOptions) (*Imported, error) {
	if err := opt.check(); err != nil {
		return nil, err
	}
	lf, err := os.Open(layerDir)
	if err != nil {
		return nil, fmt.Errorf("open the layer directory: %w", err)
	}
	defer lf.Close()
	names, err := lf.Readdirnames(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read the layer directory: %w", err)
	}
	if len(names) > 0 {
		return nil, fmt.Errorf("the layer directory is not empty: a layer holds nothing but %s/", Dir)
	}
	uid := -1
	if os.Geteuid() == 0 {
		uid = int(opt.IDBase)
	}
	dst := filepath.Join(layerDir, Dir)
	if err := fsx.Mkdir(dst, 0o755, uid, uid); err != nil {
		return nil, err
	}
	imp, err := importInto(ctx, r, dst, opt)
	if err != nil {
		if rerr := fsx.RemoveTree(context.WithoutCancel(ctx), lf, Dir); rerr != nil {
			err = errors.Join(err, fmt.Errorf("remove the partial import: %w", rerr))
		}
		return nil, err
	}
	return imp, nil
}

func importInto(ctx context.Context, r io.Reader, dst string, opt ImportOptions) (*Imported, error) {
	entries, maxBytes := opt.budget()
	col := opt.newCollector()
	g := newGuarded(ctx, r)
	defer g.release()
	stats, err := untar.Extract(ctx, newVetted(g), dst, projectOptions(opt, false, entries, maxBytes, col))
	if err != nil {
		return nil, fmt.Errorf("import the project: %w", err)
	}
	if n := stats.SkippedTotal(); n > 0 {
		return nil, fmt.Errorf("import the project: %w: the extractor skipped %d entries", ErrBadStream, n)
	}
	m := changeset.Import{Format: changeset.ImportFormat, Entries: col.entries}
	if m.Entries == nil {
		m.Entries = []changeset.ImportEntry{}
	}
	hash, err := m.Hash()
	if err != nil {
		return nil, fmt.Errorf("import the project: %w", err)
	}
	n, b := m.Totals()
	if n > int64(entries) || b > maxBytes {
		return nil, fmt.Errorf("import the project: %d entries and %d bytes, over the budget of %d and %d", n, b, entries, maxBytes)
	}
	return &Imported{Manifest: m, ManifestSHA256: hash, Entries: n, Bytes: b, Stats: stats}, nil
}

// projectOptions returns the extractor's options for a project.
func projectOptions(opt ImportOptions, replace bool, maxEntries int, maxBytes int64, col *collector) untar.Options {
	return untar.Options{
		IDShift:         opt.IDBase,
		Squash:          true,
		ModeMask:        0o777,
		Whiteouts:       untar.WhiteoutLiteral,
		Replace:         replace,
		RefuseHardlinks: true,
		RefuseSparse:    true,
		RefuseSpecial:   true,
		Sync:            !opt.noSync,
		MaxBytes:        maxBytes,
		MaxEntries:      maxEntries,
		MaxDepth:        changeset.MaxDepth,
		MaxNameLen:      changeset.MaxNameBytes,
		MaxPathLen:      changeset.MaxPathBytes,
		// A walk of the paths costs a few steps an entry; the cap leaves
		// the deepest honest project room and a hostile one little.
		MaxWork: min(int64(maxEntries)*changeset.MaxDepth, untar.DefaultMaxWork),
		Reserve: opt.Reserve,
		OnEntry: col.onEntry,
	}
}

// collector builds the entries of a manifest from what the extractor
// reports. A stream that lists the project in order, once, with every
// directory listed before what is in it, is the only one it accepts.
type collector struct {
	id      uint32
	hook    func(untar.Entry)
	entries []changeset.ImportEntry
	last    string
	// size is the size the manifest of the entries so far takes once
	// encoded, and limit the largest it may take. The hash of a manifest is
	// refused above changeset.MaxManifestBytes; a stream that would get
	// there is stopped as it is read and not once it was written whole.
	size, limit int64
}

func (c *collector) onEntry(e untar.Entry) error {
	if c.hook != nil {
		c.hook(e)
	}
	if e.Implicit {
		return badStream("%s was made because something lies in it, and no entry lists it", quoted(e.Path))
	}
	if e.Path == "." {
		return badStream("the stream describes the project directory itself, which a manifest does not carry")
	}
	if err := changeset.CheckPath(e.Path); err != nil {
		return badStream("%s: %v", quoted(e.Path), err)
	}
	if len(c.entries) > 0 && e.Path <= c.last {
		return badStream("%s was reported after %s: an entry is written once, after its directory", quoted(e.Path), quoted(c.last))
	}
	// Invariant: what the extractor wrote belongs to root of the sandbox and
	// has no mode bit above 0777. The options ask for it; this is the check
	// that they were obeyed.
	if e.UID != c.id || e.GID != c.id {
		return fmt.Errorf("%s was given to %d:%d, not to the sandbox's root %d", quoted(e.Path), e.UID, e.GID, c.id)
	}
	if e.Mode&^0o777 != 0 {
		return fmt.Errorf("%s has the mode %#o, with a bit above 0777", quoted(e.Path), e.Mode)
	}
	ie := changeset.ImportEntry{Path: e.Path, Mode: e.Mode}
	switch e.Type {
	case untar.TypeFile:
		ie.Type, ie.Size, ie.SHA256 = changeset.TypeFile, e.Size, hex.EncodeToString(e.SHA256[:])
	case untar.TypeDir:
		ie.Type = changeset.TypeDir
	case untar.TypeSymlink:
		ie.Type, ie.Mode = changeset.TypeSymlink, 0o777
		if e.Target == "" || len(e.Target) > changeset.MaxPathBytes || !utf8.ValidString(e.Target) || strings.IndexByte(e.Target, 0) >= 0 {
			return badStream("the target of %s is not text a manifest can carry", quoted(e.Path))
		}
		ie.Target = e.Target
	default:
		return badStream("%s is neither a file, a directory nor a symbolic link", quoted(e.Path))
	}
	enc, err := json.Marshal(ie)
	if err != nil {
		return badStream("%s cannot be encoded in a manifest: %v", quoted(e.Path), err)
	}
	c.size += int64(len(enc)) + 1
	if c.size > c.limit {
		return fmt.Errorf("%w: the manifest of the project would take more than %d bytes once encoded (%d entries so far, at %s): leave out what the sandbox does not need", ErrLimit, c.limit+manifestSlack, len(c.entries), quoted(e.Path))
	}
	c.last = e.Path
	c.entries = append(c.entries, ie)
	return nil
}
