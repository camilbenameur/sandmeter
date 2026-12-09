package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/receipt"
)

// ExportSink receives an export: the manifest first, then the body of every
// regular file the manifest exports, then the end. It is implemented by the
// stream writer of the change set; the methods are called in this order from
// one goroutine.
type ExportSink interface {
	// Begin is called once, with the manifest, before any body.
	Begin(manifest changeset.Export) error
	// Body is called once for each entry of the manifest that has a body
	// (ExportEntry.HasBody), in the order of the manifest. path is the
	// entry's path and size the size the manifest gives it. r yields exactly
	// size bytes whose SHA-256 is the entry's; the sink reads all of them.
	// The hash is checked after Body returns: a mismatch fails the export, and
	// whatever the sink wrote for the file must then be discarded.
	Body(path string, size int64, r io.Reader) error
	// End is called once, after the last body, when the export succeeded. It
	// is not called after an error.
	End() error
}

// ExportInput is what Export is given.
type ExportInput struct {
	// Session is the text form of the session's identifier.
	Session string
	// Upper is the upper directory of the session. The project is
	// Upper/workspace. Nothing is mounted on it and nothing runs in it.
	Upper string
	// Diff is the differ's result for the session. Its paths are relative to
	// the sandbox root, so the project is under "workspace/".
	Diff receipt.DiffV2
	// Imported is the import manifest the session last saw.
	Imported changeset.Import
	// MaxEntries is the largest number of entries of the manifest, and
	// MaxBytes the largest sum of the sizes of the bodies, apparent sizes
	// counted. Zero means changeset.MaxEntries and DefaultMaxBytes.
	MaxEntries int
	MaxBytes   int64
}

// Exported is what Export built.
type Exported struct {
	Manifest changeset.Export
	// ManifestSHA256 is the hash of the manifest, which the engine binds into
	// the signed export record.
	ManifestSHA256 string
}

// Export builds the export manifest of what the session changed under the
// project directory and streams it to sink, with the bodies of the files it
// exports. Nothing leaves as a path: a body is read from the upper layer by
// descriptor, without following a link, and checked against the hash the
// diff signed.
//
// What it lists:
//
//   - an added or modified regular file or symbolic link, unless it equals
//     what the import manifest holds (a file copied up and not changed);
//   - a directory the session added, or whose mode changed;
//   - a deletion, only for a path of the import manifest and with that
//     manifest's hash as base. A deleted directory, an opaque directory and a
//     directory replaced by something else stand for the import-manifest
//     paths below them that the upper does not re-create;
//   - listed and never exported, with the reason: special files, files the
//     diff holds no hash for, names that are not valid paths, link targets
//     that cannot be carried, and what is beyond the budget.
//
// The diff's path "." and the entry "workspace" itself name the sandbox root
// and the project directory, not a file of the project: they are not entries.
// A project directory that was replaced by something that is not a directory
// is an error.
//
// A manifest that lists less than the session changed says so: Status,
// Reasons and Omitted follow the diff's own, and the entry and size bounds.
// Omitted counts the paths the diff knew and did not list; the diff counts
// the whole sandbox, so it is an upper bound for the project when the diff
// itself was cut.
func Export(ctx context.Context, in ExportInput, sink ExportSink) (*Exported, error) {
	if sink == nil {
		return nil, errors.New("export: no sink")
	}
	if err := in.Imported.Validate(); err != nil {
		return nil, fmt.Errorf("export: the import manifest is not valid: %w", err)
	}
	importHash, err := in.Imported.Hash()
	if err != nil {
		return nil, fmt.Errorf("export: %w", err)
	}
	if in.Diff.Status == receipt.DiffError {
		return nil, fmt.Errorf("export: the diff could not be computed: %s", clip(in.Diff.Error))
	}
	maxEntries := in.MaxEntries
	if maxEntries <= 0 || maxEntries > changeset.MaxEntries {
		maxEntries = changeset.MaxEntries
	}
	maxBytes := in.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	lf, err := os.Open(in.Upper)
	if err != nil {
		return nil, fmt.Errorf("export: open the upper directory: %w", withoutPath(err, in.Upper))
	}
	defer lf.Close()
	ws, err := fsx.OpenBeneath(lf, Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW)
	switch {
	case err == nil:
		defer ws.Close()
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
		ws = nil
	default:
		return nil, fmt.Errorf("export: open the project directory of the upper layer: %w", withoutPath(err, in.Upper))
	}

	b := &exporter{ctx: ctx, in: in, ws: ws, explicit: map[string]changeset.ExportEntry{}, derived: map[string]changeset.ExportEntry{}}
	for _, e := range in.Diff.Entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := b.diffEntry(e); err != nil {
			return nil, err
		}
	}
	manifest := b.build(importHash, maxEntries, maxBytes)
	hash, err := manifest.Hash()
	if err != nil {
		return nil, fmt.Errorf("export: %w", err)
	}
	if err := sink.Begin(manifest); err != nil {
		return nil, fmt.Errorf("export: %w", err)
	}
	for _, e := range manifest.Entries {
		if !e.HasBody() {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := b.body(e, sink); err != nil {
			return nil, err
		}
	}
	if err := sink.End(); err != nil {
		return nil, fmt.Errorf("export: %w", err)
	}
	return &Exported{Manifest: manifest, ManifestSHA256: hash}, nil
}

type exporter struct {
	ctx context.Context
	in  ExportInput
	ws  *os.File
	// explicit are the entries of the diff; derived those that stand for the
	// import-manifest paths below a directory that is gone. An explicit entry
	// wins over a derived one for the same name.
	explicit, derived map[string]changeset.ExportEntry
}

func perm(mode uint32) uint32 { return mode & 0o777 }

// key identifies a name: the text and how it is carried.
func key(e changeset.ExportEntry) string {
	switch {
	case e.PathSHA256 != "" || e.Skipped == changeset.SkippedPathTooLong:
		return fmt.Sprintf("l:%s:%d", e.PathSHA256, e.PathBytes)
	case e.PathEscaped:
		return "e:" + e.Path
	}
	return "p:" + e.Path
}

func (b *exporter) put(e changeset.ExportEntry) {
	if _, ok := b.explicit[key(e)]; !ok {
		b.explicit[key(e)] = e
	}
}

// diffEntry turns one entry of the diff into entries of the manifest.
func (b *exporter) diffEntry(e receipt.DiffEntryV2) error {
	raw, err := receipt.UnescapeName(e.Path, e.PathEscaped)
	if err != nil {
		return fmt.Errorf("export: the diff holds a name that is not recorded as names are: %w", err)
	}
	switch {
	case raw == "." || raw == "":
		return nil // the sandbox root: not a file of the project
	case raw == Dir:
		return b.projectDir(e)
	case !strings.HasPrefix(raw, Dir+"/"):
		return nil
	}
	rel := raw[len(Dir)+1:]
	if rel == "" {
		return nil
	}
	typ := e.Type
	switch typ {
	case receipt.TypeFile, receipt.TypeDir, receipt.TypeSymlink:
	default:
		typ = changeset.TypeOther
	}

	// A name that the manifest cannot carry as a path is listed with what it
	// is and never exported. It is not in the import manifest, so it is an
	// addition, and a deletion of it says nothing.
	if skip := unrepresentable(rel); skip != "" {
		if e.Op == receipt.OpDelete {
			return nil
		}
		en := changeset.ExportEntry{Op: changeset.OpAdd, Type: typ, Mode: perm(e.Mode), Skipped: skip}
		switch skip {
		case changeset.SkippedPathTooLong:
			en.PathBytes, en.PathSHA256 = changeset.LongName(rel)
		default:
			en.Path, en.PathEscaped = receipt.EscapeName(rel)
		}
		b.put(en)
		return nil
	}

	m, inManifest := b.in.Imported.Lookup(rel)
	if e.Op == receipt.OpDelete {
		if inManifest {
			b.deletion(rel, m)
			if m.Type == changeset.TypeDir {
				return b.deleteBelow(rel, false)
			}
		}
		return nil
	}
	// A directory of the project that is now something else, or that is
	// opaque, takes the paths below it with it.
	if inManifest && m.Type == changeset.TypeDir {
		switch {
		case typ != changeset.TypeDir:
			if err := b.deleteBelow(rel, false); err != nil {
				return err
			}
		case e.Op == receipt.OpOpaque:
			if err := b.deleteBelow(rel, true); err != nil {
				return err
			}
		}
	}
	en := changeset.ExportEntry{Path: rel, Op: changeset.OpAdd, Type: typ, Mode: perm(e.Mode)}
	if inManifest {
		en.Op = changeset.OpModify
		if m.Type == changeset.TypeFile {
			en.BaseSHA256 = m.SHA256
		}
	}
	switch typ {
	case changeset.TypeDir:
		if inManifest && m.Type == changeset.TypeDir && m.Mode == en.Mode {
			return nil // a directory whose mode did not change
		}
	case changeset.TypeFile:
		en.Size = e.Size
		if e.Skipped != "" || e.SHA256 == "" {
			en.Skipped = changeset.SkippedUnhashed
			break
		}
		en.SHA256 = e.SHA256
		if inManifest && m.Type == changeset.TypeFile && m.SHA256 == e.SHA256 && m.Mode == en.Mode {
			return nil // copied up and not changed
		}
	case changeset.TypeSymlink:
		en.Mode = 0o777
		if e.Skipped != "" || e.TargetEscaped || e.Target == "" || len(e.Target) > changeset.MaxPathBytes ||
			!utf8.ValidString(e.Target) || strings.ContainsRune(e.Target, 0) {
			en.Skipped = changeset.SkippedTarget
			break
		}
		en.Target = e.Target
		if inManifest && m.Type == changeset.TypeSymlink && m.Target == e.Target {
			return nil
		}
	default:
		en.Skipped = changeset.SkippedSpecial
	}
	b.put(en)
	return nil
}

// unrepresentable returns the reason a project-relative name cannot be an
// entry of the manifest under its own path, or "".
func unrepresentable(rel string) string {
	switch {
	case len(rel) > changeset.MaxPathBytes:
		return changeset.SkippedPathTooLong
	case !utf8.ValidString(rel), strings.ContainsRune(rel, 0), changeset.CheckPath(rel) != nil:
		return changeset.SkippedName
	}
	return ""
}

// projectDir handles the diff entry of the project directory itself.
func (b *exporter) projectDir(e receipt.DiffEntryV2) error {
	switch {
	case e.Op == receipt.OpDelete:
		return b.deleteBelow("", false)
	case e.Type != receipt.TypeDir:
		return errors.New("export: the project directory of the session was replaced by something that is not a directory")
	case e.Op == receipt.OpOpaque:
		return b.deleteBelow("", true)
	}
	return nil // its mode or owner changed: nothing of the project
}

func (b *exporter) deletion(rel string, m changeset.ImportEntry) {
	en := changeset.ExportEntry{Path: rel, Op: changeset.OpDelete, Type: m.Type, Mode: m.Mode}
	if m.Type == changeset.TypeFile {
		en.BaseSHA256 = m.SHA256
	}
	if _, ok := b.derived[key(en)]; !ok {
		b.derived[key(en)] = en
	}
}

// deleteBelow lists a deletion for each import-manifest path below dir ("" is
// the project directory): all of them, or those the upper does not hold.
func (b *exporter) deleteBelow(dir string, onlyMissing bool) error {
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	ents := b.in.Imported.Entries
	i := sort.Search(len(ents), func(i int) bool { return ents[i].Path >= prefix })
	absent := "" // a directory known to be missing: nothing below it exists
	for ; i < len(ents) && strings.HasPrefix(ents[i].Path, prefix); i++ {
		if i%256 == 0 {
			if err := b.ctx.Err(); err != nil {
				return err
			}
		}
		m := ents[i]
		if onlyMissing {
			if absent != "" && strings.HasPrefix(m.Path, absent) {
				// Missing with its parent.
			} else {
				ok, err := b.upperHolds(m.Path)
				if err != nil {
					return fmt.Errorf("export: look for %s in the upper layer: %w", quoted(m.Path), err)
				}
				if ok {
					continue
				}
				if m.Type == changeset.TypeDir {
					absent = m.Path + "/"
				}
			}
		}
		b.deletion(m.Path, m)
	}
	return nil
}

// upperHolds reports whether the upper layer has an entry at the project
// path rel, without following a link at any component.
func (b *exporter) upperHolds(rel string) (bool, error) {
	if b.ws == nil {
		return false, nil
	}
	f, err := fsx.OpenBeneath(b.ws, rel, unix.O_PATH|unix.O_NOFOLLOW)
	switch {
	case err == nil:
		f.Close()
		return true, nil
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
		return false, nil
	}
	return false, err
}

// build sorts the entries, applies the budgets and sets the status.
func (b *exporter) build(importHash string, maxEntries int, maxBytes int64) changeset.Export {
	all := make([]changeset.ExportEntry, 0, len(b.explicit)+len(b.derived))
	for _, e := range b.explicit {
		all = append(all, e)
	}
	for k, e := range b.derived {
		if _, ok := b.explicit[k]; !ok {
			all = append(all, e)
		}
	}
	sort.Slice(all, func(i, j int) bool { return changeset.ExportLess(all[i], all[j]) })

	// The bytes: a body that does not fit is listed and not exported.
	var used int64
	for i := range all {
		if all[i].HasBody() {
			if all[i].Size > maxBytes-used {
				all[i].Skipped = changeset.SkippedBudget
			} else {
				used += all[i].Size
			}
		}
	}

	reasons := map[string]bool{}
	for _, r := range b.in.Diff.Reasons {
		for _, known := range changeset.Reasons {
			if r == known {
				reasons[r] = true
			}
		}
	}
	var omitted int64
	if len(reasons) > 0 {
		c := b.in.Diff.Counts
		if unlisted := c.Added + c.Modified + c.Deleted + c.Opaque - int64(len(b.in.Diff.Entries)); unlisted > 0 {
			omitted = unlisted
		}
	}

	// The entries, and the size of the encoded manifest, are bounded.
	cut := len(all)
	if cut > maxEntries {
		cut = maxEntries
		reasons[receipt.DiffReasonEntries] = true
	}
	const slack = 64 << 10
	size := 0
	for i := 0; i < cut; i++ {
		enc, err := json.Marshal(all[i])
		if err != nil {
			cut = i
			break
		}
		size += len(enc) + 1
		if size > changeset.MaxManifestBytes-slack {
			cut = i
			reasons[receipt.DiffReasonBytes] = true
			break
		}
	}
	omitted += int64(len(all) - cut)
	all = all[:cut]

	m := changeset.Export{
		Format:                  changeset.ExportFormat,
		Session:                 b.in.Session,
		WorkspaceManifestSHA256: importHash,
		Status:                  changeset.StatusComplete,
		Reasons:                 []string{},
		Entries:                 all,
	}
	if len(reasons) > 0 {
		m.Status = changeset.StatusTruncated
		m.Omitted = omitted
		for _, r := range changeset.Reasons {
			if reasons[r] {
				m.Reasons = append(m.Reasons, r)
			}
		}
	}
	return m
}

// body streams the file of an entry to the sink and checks it against the
// hash of the entry.
func (b *exporter) body(e changeset.ExportEntry, sink ExportSink) error {
	if b.ws == nil {
		return fmt.Errorf("export: the upper layer has no project directory to read %s from", quoted(e.Path))
	}
	f, err := fsx.OpenBeneath(b.ws, e.Path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK)
	if err != nil {
		return fmt.Errorf("export: open %s: %w", quoted(e.Path), err)
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return fmt.Errorf("export: stat %s: %w", quoted(e.Path), err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("export: %s is no longer a regular file", quoted(e.Path))
	}
	if st.Size != e.Size {
		return fmt.Errorf("export: %s is %d bytes and the diff says %d", quoted(e.Path), st.Size, e.Size)
	}
	hr := &hashReader{r: io.LimitReader(f, e.Size), h: sha256.New()}
	if err := sink.Body(e.Path, e.Size, hr); err != nil {
		return fmt.Errorf("export: %w", err)
	}
	if hr.n != e.Size {
		return fmt.Errorf("export: the sink read %d of the %d bytes of %s", hr.n, e.Size, quoted(e.Path))
	}
	if got := hex.EncodeToString(hr.h.Sum(nil)); got != e.SHA256 {
		return fmt.Errorf("export: the content of %s has the hash %s and the diff signed %s", quoted(e.Path), got, e.SHA256)
	}
	return nil
}

type hashReader struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (r *hashReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.h.Write(p[:n])
	r.n += int64(n)
	return n, err
}
