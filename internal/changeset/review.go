package changeset

// This file is what a person or a tool reads before deciding to apply: the
// listing of a change set against the project, the body of a small text file,
// a safe way to show a name that a program in a sandbox chose, and a copy of
// the after-image for an external diff tool.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

// QuoteName returns a name in double quotes, as a Go string literal, with
// every control character, every C1 control and every character that changes
// the direction or the order of text written as an escape. A name chosen by a
// program in a sandbox is shown through it in every listing, so that a name
// cannot redraw the terminal ("\x1b[2K"), hide itself with a direction mark
// or pass for another name.
//
// It is for display only. Names that go into a signed manifest are written
// with receipt.EscapeName.
func QuoteName(s string) string {
	q := strconv.Quote(s)
	var b strings.Builder
	b.Grow(len(q))
	for _, r := range q {
		if r >= utf8.RuneSelf && hiddenRune(r) {
			if r > 0xffff {
				fmt.Fprintf(&b, `\U%08x`, r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// hiddenRune reports whether a character is one that must never reach a
// terminal as it is: the C1 controls, the marks and isolates that change the
// direction of text, and the other characters that are not displayed.
func hiddenRune(r rune) bool {
	switch {
	case r >= 0x80 && r <= 0x9f: // C1 controls
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f: // Arabic letter mark, left-to-right and right-to-left marks
		return true
	case r >= 0x202a && r <= 0x202e: // embeddings and overrides
		return true
	case r >= 0x2066 && r <= 0x2069: // isolates
		return true
	}
	return hasIgnorable(string(r)) || !strconv.IsPrint(r)
}

// DisplayName returns how to show the name of an entry: its quoted form, or,
// for a name that could not be carried, what the manifest holds in its place.
func DisplayName(e ExportEntry) string {
	switch {
	case e.PathEscaped:
		// Already in the quoted ASCII form that receipt.EscapeName writes.
		return e.Path
	case e.PathSHA256 != "" || e.Skipped == SkippedPathTooLong:
		return fmt.Sprintf("<a name of %d bytes, sha256 %s>", e.PathBytes, e.PathSHA256)
	}
	return QuoteName(e.Path)
}

// States of an entry against the project, in a Summary.
const (
	// StateApplicable: applying the entry would change the project.
	StateApplicable = "applicable"
	// StateApplied: the project already has it.
	StateApplied = "already-applied"
	// StateConflict: the project changed since the import.
	StateConflict = "conflict"
	// StateSkipped: the entry cannot or will not be applied.
	StateSkipped = "skipped"
	// StateUnknown: no project was given to compare with.
	StateUnknown = "unknown"
)

// Summary is one line of a listing of a change set.
type Summary struct {
	// Path is the path as the manifest has it; Name the way to show it.
	Path string
	Name string
	Op   string
	Type string
	Size int64
	// SHA256 is the content hash of a regular file.
	SHA256 string
	Mode   uint32
	// Tier is the sensitivity of the path and Why what runs or obeys it.
	Tier Tier
	Why  string
	// State says how the entry stands against the project, and Reason why.
	State  string
	Reason Reason
	// Target is the text of a link, for display with QuoteName.
	Target string
}

// Summarize lists the entries of a verified change set with their state
// against the project as it is now. Sensitive paths are listed with their
// tier and judged like any other: the tier is a column of its own. With an
// empty project directory every state is StateUnknown.
func (v *Verified) Summarize(project string) ([]Summary, error) {
	var items []Item
	if project != "" {
		plan, err := v.plan(project, PlanOptions{}, true)
		if err != nil {
			return nil, err
		}
		items = plan.Items
	}
	out := make([]Summary, len(v.Export.Entries))
	for i, e := range v.Export.Entries {
		var tier Tier
		var why string
		if !e.PathEscaped && e.PathSHA256 == "" {
			tier, why = tierOf(e)
		}
		s := Summary{Path: e.Path, Name: DisplayName(e), Op: e.Op, Type: e.Type, Size: e.Size, SHA256: e.SHA256, Mode: e.Mode, Tier: tier, Why: why, State: StateUnknown, Target: e.Target}
		if items != nil {
			it := items[i]
			s.Reason = it.Reason
			switch it.Action {
			case ActionSkip:
				s.State = StateSkipped
				if it.Reason == ReasonAlreadyApplied || it.Reason == ReasonAlreadyAbsent {
					s.State = StateApplied
				}
			case ActionConflict:
				s.State = StateConflict
			default:
				s.State = StateApplicable
			}
		}
		out[i] = s
	}
	return out, nil
}

// Errors of ReadBody.
var (
	// ErrNoBody: the entry has no body in the stream: it is not a regular
	// file, or was only listed.
	ErrNoBody = errors.New("the entry has no body")
	// ErrTooLarge: the body is larger than the limit.
	ErrTooLarge = errors.New("the body is larger than the limit")
	// ErrNotText: the body is not valid UTF-8, or holds a NUL byte.
	ErrNotText = errors.New("the body is not text")
)

// DefaultBodyLimit is the size ReadBody allows when it is given none.
const DefaultBodyLimit = 64 << 10

// ReadBody returns the body of the regular file at path, only when it is at
// most max bytes (DefaultBodyLimit if max is not positive) and is valid UTF-8
// without a NUL byte. The bytes were chosen by a program in a sandbox: a
// caller that passes them on says so. The body is hashed as it is read and
// must match the manifest.
func (v *Verified) ReadBody(path string, max int64) ([]byte, error) {
	if max <= 0 {
		max = DefaultBodyLimit
	}
	idx := -1
	for i, e := range v.Export.Entries {
		if !e.PathEscaped && e.Path == path {
			idx = i
			break
		}
	}
	if idx < 0 || !v.Export.Entries[idx].HasBody() {
		return nil, fmt.Errorf("%w: %s", ErrNoBody, QuoteName(path))
	}
	if size := v.Export.Entries[idx].Size; size > max {
		return nil, fmt.Errorf("%w: %s is %d bytes, the limit is %d", ErrTooLarge, QuoteName(path), size, max)
	}
	r, err := v.Set.open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	sr, err := NewStreamReader(r, v.Record.V2.Export.ManifestSHA256)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSpoolChanged, err)
	}
	for {
		mem, err := sr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("%w: %s", ErrNoBody, QuoteName(path))
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSpoolChanged, err)
		}
		if mem.Index != idx {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(mem.Body, max+1))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSpoolChanged, err)
		}
		sum := sha256.Sum256(b)
		if int64(len(b)) != mem.Entry.Size || hex.EncodeToString(sum[:]) != mem.Entry.SHA256 {
			return nil, fmt.Errorf("%w: the body of %s does not match the manifest", ErrSpoolChanged, QuoteName(path))
		}
		if !utf8.Valid(b) || strings.IndexByte(string(b), 0) >= 0 {
			return nil, fmt.Errorf("%w: %s", ErrNotText, QuoteName(path))
		}
		return b, nil
	}
}

// Materialize writes the after-image of the added and modified regular files
// of the change set under dir, which must be an empty directory, so that an
// external diff tool can compare it with the project. Files are written like
// Apply writes them, through os.Root with no link followed, as new files of
// mode 0644 or 0755; directories are created as needed. Entries that are not
// regular files, and those whose names cannot be written, are left out. It
// returns the number of files written.
//
// It is a review aid: it ignores the sensitivity of paths, because it writes
// into a directory of its own, not into the project.
func (v *Verified) Materialize(dir string) (int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, fmt.Errorf("materialize: %w", err)
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return 0, fmt.Errorf("materialize: %w", err)
	}
	names, err := d.Readdirnames(1)
	d.Close()
	if err != nil && err != io.EOF {
		return 0, fmt.Errorf("materialize: %w", err)
	}
	if len(names) > 0 {
		return 0, fmt.Errorf("materialize: %s is not empty", QuoteName(dir))
	}
	r, err := v.Set.open()
	if err != nil {
		return 0, err
	}
	defer r.Close()
	sr, err := NewStreamReader(r, v.Record.V2.Export.ManifestSHA256)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrSpoolChanged, err)
	}
	n := 0
	for {
		mem, err := sr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("%w: %w", ErrSpoolChanged, err)
		}
		if mem.Body == nil || mem.Entry.PathEscaped || CheckPath(mem.Entry.Path) != nil {
			continue
		}
		if err := mkdirAllNoFollow(root, mem.Entry.Path); err != nil {
			return n, err
		}
		if err := writeNew(root, mem.Entry, mem.Body); err != nil {
			return n, err
		}
		n++
	}
}

// mkdirAllNoFollow creates the directories above rel inside root, entering
// each with the checks of enterParent.
func mkdirAllNoFollow(root *os.Root, rel string) error {
	parts := strings.Split(rel, "/")
	cur := root
	var opened []*os.Root
	defer func() {
		for _, o := range opened {
			o.Close()
		}
	}()
	for _, c := range parts[:len(parts)-1] {
		if err := cur.Mkdir(c, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("materialize: %w", err)
		}
		fi, err := cur.Lstat(c)
		if err != nil || !fi.IsDir() {
			return fmt.Errorf("materialize: %s is not a directory", QuoteName(c))
		}
		next, err := cur.OpenRoot(c)
		if err != nil {
			return fmt.Errorf("materialize: %w", err)
		}
		opened = append(opened, next)
		cur = next
	}
	return nil
}

// writeNew writes one file into root as a new file: created with O_EXCL,
// never truncated, hashed as it is copied.
func writeNew(root *os.Root, e ExportEntry, body io.Reader) error {
	dir, name, closeAll, err := enterParent(root, e.Path)
	if err != nil {
		return fmt.Errorf("materialize: %s: %w", QuoteName(e.Path), err)
	}
	defer closeAll()
	mode := fs.FileMode(0o644)
	if e.Mode&0o111 != 0 {
		mode = 0o755
	}
	f, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("materialize: %s: %w", QuoteName(e.Path), err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), body)
	if err == nil && (n != e.Size || hex.EncodeToString(h.Sum(nil)) != e.SHA256) {
		err = fmt.Errorf("the body does not match the manifest: %w", ErrSpoolChanged)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		dir.Remove(name)
		return fmt.Errorf("materialize: %s: %w", QuoteName(e.Path), err)
	}
	return nil
}
