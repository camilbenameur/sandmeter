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

// safeText returns s with every character that must not reach a terminal
// written as an escape: controls, C1 controls, direction marks and other
// characters that are not displayed, and bytes that are not UTF-8. It does
// not add quotes and leaves everything else as it is. It is for text that
// may hold a name the sandbox chose, such as an operating-system error.
func safeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r >= utf8.RuneSelf && hiddenRune(r):
			if r > 0xffff {
				fmt.Fprintf(&b, `\U%08x`, r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// safeError is an error whose text is safe to print and which still unwraps
// to the error it was made from.
type safeError struct {
	msg string
	err error
}

func (e *safeError) Error() string { return e.msg }
func (e *safeError) Unwrap() error { return e.err }

// cleanErr returns err with its text made safe by safeText: the errors of the
// operating system hold the names of the files they are about.
func cleanErr(err error) error {
	if err == nil {
		return nil
	}
	return &safeError{msg: safeText(err.Error()), err: err}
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
//
// The states are read from the project, and for every path the sandbox names
// they say whether the host has it and whether its content is the sandbox's.
// A program that may pass them on to an agent must not use this form: the
// sandbox can name a path that the import left out (an environment file, a
// key) and read the answer. It must use SummarizeImported.
func (v *Verified) Summarize(project string) ([]Summary, error) {
	return v.summarize(project, false)
}

// SummarizeImported is Summarize for a reader that is not the person at the
// terminal, such as a tool that an agent drives. The project is looked at
// only for the paths that the import manifest names, which the sandbox was
// given and so already knows. Every other entry is listed with StateUnknown
// and no reason: nothing is learned about what the project holds at a path
// that was not imported, whether the path exists, what kind of thing it is,
// or whether its content is equal to a given one.
func (v *Verified) SummarizeImported(project string) ([]Summary, error) {
	return v.summarize(project, true)
}

func (v *Verified) summarize(project string, importedOnly bool) ([]Summary, error) {
	var imported map[string]bool
	if importedOnly {
		imported = make(map[string]bool, len(v.Import.Entries))
		for _, e := range v.Import.Entries {
			imported[e.Path] = true
		}
	}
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
		// Invariant: with importedOnly, nothing the project holds at a path
		// the import did not name reaches the summary.
		if items != nil && (!importedOnly || !e.PathEscaped && imported[e.Path]) {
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

// MaxBodyLimit is the most ReadBody ever reads, whatever it is asked for. The
// caller of ReadBody may be driven by a program that was told what to ask
// for, and the body is held in memory.
const MaxBodyLimit = 1 << 20

// ReadBody returns the body of the regular file at path, only when it is at
// most max bytes (DefaultBodyLimit if max is not positive, and never more than
// MaxBodyLimit: a body above that is refused with ErrTooLarge whatever max
// says) and is valid UTF-8 without a NUL byte. The bytes were chosen by a program in a sandbox: a
// caller that passes them on says so. The body is hashed as it is read and
// must match the manifest.
func (v *Verified) ReadBody(path string, max int64) ([]byte, error) {
	if max <= 0 {
		max = DefaultBodyLimit
	}
	// Invariant: the memory held for one body is bounded by this package, not
	// by the caller's number.
	if max > MaxBodyLimit {
		max = MaxBodyLimit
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
// regular files, and those whose names cannot be written, are left out.
//
// The result is a tree to compare with the project, never one to open, enter
// or run anything in: a file the sandbox chose can be configuration that a
// tool obeys as soon as it looks at the directory (a version-control
// directory, a hook, an agent, editor or CI file). So the paths the apply
// would refuse unless named (tier one: see Classify) are not written either,
// unless the person names them, as for Plan, and are returned in skipped, with
// the reason ReasonSensitive. It returns the number of files written.
func (v *Verified) Materialize(dir string, named []string) (written int, skipped []Outcome, err error) {
	for _, p := range named {
		if err := CheckPath(p); err != nil {
			return 0, nil, fmt.Errorf("materialize: the path %s: %w", QuoteName(p), err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, nil, fmt.Errorf("materialize: %w", cleanErr(err))
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return 0, nil, fmt.Errorf("materialize: %w", cleanErr(err))
	}
	names, err := d.Readdirnames(1)
	d.Close()
	if err != nil && err != io.EOF {
		return 0, nil, fmt.Errorf("materialize: %w", cleanErr(err))
	}
	if len(names) > 0 {
		return 0, nil, fmt.Errorf("materialize: %s is not empty", QuoteName(dir))
	}
	r, err := v.Set.open()
	if err != nil {
		return 0, nil, err
	}
	defer r.Close()
	sr, err := NewStreamReader(r, v.Record.V2.Export.ManifestSHA256)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrSpoolChanged, err)
	}
	pl := &planner{opts: PlanOptions{Named: named}}
	for {
		mem, err := sr.Next()
		if err == io.EOF {
			return written, skipped, nil
		}
		if err != nil {
			return written, skipped, fmt.Errorf("%w: %w", ErrSpoolChanged, err)
		}
		if mem.Body == nil || mem.Entry.PathEscaped || CheckPath(mem.Entry.Path) != nil {
			continue
		}
		// Invariant: nothing that is run or obeyed without being asked is
		// written, unless it is named.
		if tier, _ := tierOf(mem.Entry); tier == TierRefused && !pl.named(mem.Index, mem.Entry) {
			skipped = append(skipped, Outcome{Path: mem.Entry.Path, Name: DisplayName(mem.Entry), Action: ActionSkip, Reason: ReasonSensitive})
			continue
		}
		if err := mkdirAllNoFollow(root, mem.Entry.Path); err != nil {
			return written, skipped, err
		}
		if err := writeNew(root, mem.Entry, mem.Body); err != nil {
			return written, skipped, err
		}
		written++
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
			return fmt.Errorf("materialize: %w", cleanErr(err))
		}
		fi, err := cur.Lstat(c)
		if err != nil || !fi.IsDir() {
			return fmt.Errorf("materialize: %s is not a directory", QuoteName(c))
		}
		next, err := cur.OpenRoot(c)
		if err != nil {
			return fmt.Errorf("materialize: %w", cleanErr(err))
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
		return fmt.Errorf("materialize: %s: %w", QuoteName(e.Path), cleanErr(err))
	}
	defer closeAll()
	mode := fs.FileMode(0o644)
	if e.Mode&0o111 != 0 {
		mode = 0o755
	}
	f, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("materialize: %s: %w", QuoteName(e.Path), cleanErr(err))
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
		return fmt.Errorf("materialize: %s: %w", QuoteName(e.Path), cleanErr(err))
	}
	return nil
}
