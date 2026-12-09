package changeset

// This file writes a plan into the project. It is the one place of the
// client that changes the developer's files with the developer's privileges,
// on the word of a program that ran in a sandbox, so it is written to trust
// nothing of what it is handed except the bytes the signed manifest vouches
// for.
//
// The rules, each stated again at the line that enforces it:
//
//   - nothing is written through a link: every directory above a path is
//     checked with Lstat to be a directory and entered with os.Root.OpenRoot,
//     one component at a time, and the directory entered is the one checked;
//   - a file is always a new inode: created under a temporary name with
//     O_CREATE|O_EXCL in its directory, filled while hashed, compared with the
//     manifest again, chmod to 0644 or 0755 (less when the process umask, or
//     the file it replaces, allows less), then renamed onto its name. There
//     is no O_TRUNC and no write into an inode that exists, so a hard link to a
//     file elsewhere is left as it was;
//   - an addition never replaces: it is linked into place, and fails if
//     something is there; a modification or a deletion checks, immediately
//     before it acts, that the project still holds what the import held;
//   - a symbolic link is made only when its target text cannot lead out of
//     the project whatever is created later (the plan decides this); the links
//     are created last, then resolved inside the project with Root.Stat: one
//     that leads out anyway (through a link the project already had) is
//     removed and reported, one that leads nowhere is kept;
//   - directories the sandbox deleted are removed last, deepest first, with
//     rmdir only, and kept and reported when they are not empty.
//
// The order is: directories, regular files, deletions, symbolic links,
// removal of directories.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// ErrRoot is the error of an apply that was asked to run as root.
var ErrRoot = errors.New("refusing to apply as root")

// ErrSpoolChanged is the error of an apply that found the change set
// different from the one that was verified.
var ErrSpoolChanged = errors.New("the change set changed after it was verified")

// ApplyOptions are the choices of the caller of Apply.
type ApplyOptions struct {
	// AllowRoot lets Apply run with effective user id 0. A change set is
	// meant to be applied by the owner of the project, with that user's
	// privileges and no more.
	AllowRoot bool

	geteuid func() int
	// noSync skips the flush of each file before its rename, for tests that
	// write thousands of files on a slow disk.
	noSync bool
	// tempName, when set, replaces the random name of the temporary file,
	// and between is called between the look at a directory and its
	// entering: both let a test arrange what an attacker could only hope
	// for.
	tempName func(prefix string) (string, error)
	between  func(dir *os.Root, name string)
	// umask, when set, replaces the process umask, and dest wraps the
	// destination of each file body, to let a test make a write fail.
	umask func() fs.FileMode
	dest  func(io.Writer) io.Writer
	// link replaces Root.Link, to let a test play a filesystem that has no
	// hard links, and beforeRename is called on that path just before the
	// rename of a new file, to let a test play a program that creates the
	// name at the worst moment.
	link         func(dir *os.Root, oldname, newname string) error
	beforeRename func(dir *os.Root, name string)
}

// Outcome is what happened to one entry.
type Outcome struct {
	// Path is the path as the manifest has it and Name the way to show it
	// (see DisplayName).
	Path string
	Name string
	// Action is what was done, or planned and not done.
	Action Action
	// Reason is set for everything that is not a plain success.
	Reason Reason
	// Detail adds what the reason does not say: an error, a link target. It
	// is safe to print: every control, direction and invisible character in
	// it, which may come from a name the sandbox chose, is written as an
	// escape.
	Detail string
}

// Result says exactly what Apply did and left out.
type Result struct {
	// Applied lists what was written, created or removed.
	Applied []Outcome
	// Skipped lists what the plan left out, with the reason.
	Skipped []Outcome
	// Conflicts lists what the project had changed: nothing was overwritten.
	Conflicts []Outcome
	// Removed lists links that were created and removed again because they
	// lead outside the project.
	Removed []Outcome
	// Kept lists directories that were not removed because they are not
	// empty.
	Kept []Outcome
	// Failed lists operations that failed.
	Failed []Outcome
	// Truncated says that the change set itself does not list every path the
	// session changed (its manifest is signed as truncated), and Omitted how
	// many such paths it knows of and left out, 0 when it never counted
	// them. Nothing in Skipped says so, because those paths are not in the
	// manifest at all.
	Truncated bool
	Omitted   int64
}

// Complete reports whether the project now matches the sandbox as far as the
// change set goes: the change set is not truncated, nothing is skipped for a
// reason that is not benign, and nothing is in conflict, removed, kept or
// failed.
func (r Result) Complete() bool {
	if r.Truncated {
		return false
	}
	for _, o := range r.Skipped {
		if !o.Reason.Benign() {
			return false
		}
	}
	return len(r.Conflicts)+len(r.Removed)+len(r.Kept)+len(r.Failed) == 0
}

// errParent is the error of a directory above a path that cannot be entered.
type errParent struct {
	reason Reason
	err    error
}

func (e *errParent) Error() string { return string(e.reason) + ": " + safeText(e.err.Error()) }
func (e *errParent) Unwrap() error { return e.err }

// enterParent opens the directory that holds rel, one component at a time,
// and returns it with the name of the last component. close releases every
// descriptor that was opened on the way.
//
// Invariant: no component is ever followed as a link. Each directory is
// looked at with Lstat and must be a directory, not a link; it is entered
// with OpenRoot, and the directory entered must be the one that was looked
// at, so that a swap between the two is seen.
func enterParent(root *os.Root, rel string) (dir *os.Root, name string, closeAll func(), err error) {
	return enterParentHook(root, rel, nil)
}

// enterParentHook is enterParent with a function that a test calls between
// the look at a directory and its entering, to swap the directory in that
// window. It is nil outside tests.
func enterParentHook(root *os.Root, rel string, between func(dir *os.Root, name string)) (dir *os.Root, name string, closeAll func(), err error) {
	parts := strings.Split(rel, "/")
	cur := root
	var opened []*os.Root
	closeAll = func() {
		for i := len(opened) - 1; i >= 0; i-- {
			opened[i].Close()
		}
	}
	for _, c := range parts[:len(parts)-1] {
		fi, err := cur.Lstat(c)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			closeAll()
			return nil, "", nil, &errParent{ReasonParentMissing, err}
		case err != nil:
			closeAll()
			return nil, "", nil, &errParent{ReasonFailed, err}
		case fi.Mode()&fs.ModeSymlink != 0:
			closeAll()
			return nil, "", nil, &errParent{ReasonParentLink, fmt.Errorf("%s is a link", QuoteName(c))}
		case !fi.IsDir():
			closeAll()
			return nil, "", nil, &errParent{ReasonParentNotDir, fmt.Errorf("%s is not a directory", QuoteName(c))}
		}
		if between != nil {
			between(cur, c)
		}
		next, err := cur.OpenRoot(c)
		if err != nil {
			closeAll()
			return nil, "", nil, &errParent{ReasonFailed, err}
		}
		opened = append(opened, next)
		if st, err := next.Stat("."); err != nil || !os.SameFile(fi, st) {
			closeAll()
			return nil, "", nil, &errParent{ReasonParentLink, fmt.Errorf("%s was replaced while it was entered", QuoteName(c))}
		}
		cur = next
	}
	return cur, parts[len(parts)-1], closeAll, nil
}

type applier struct {
	ctx    context.Context
	root   *os.Root
	plan   *Plan
	noSync bool
	// tempName and between are the test seams of ApplyOptions.
	tempName func(prefix string) (string, error)
	between  func(dir *os.Root, name string)
	umask    fs.FileMode
	dest     func(io.Writer) io.Writer
	// link and beforeRename are the test seams of ApplyOptions.
	link         func(dir *os.Root, oldname, newname string) error
	beforeRename func(dir *os.Root, name string)
	res          Result
	links        []Item // the links that were created
}

// Apply writes the plan into the project directory and says what it did.
//
// It refuses to run with effective user id 0 unless the options allow it. It
// stops, with the result so far, when the context ends, and with
// ErrSpoolChanged when a body no longer matches the manifest: that is a
// stream that was altered after Verify.
func Apply(ctx context.Context, plan *Plan, opts ApplyOptions) (Result, error) {
	geteuid := opts.geteuid
	if geteuid == nil {
		geteuid = os.Geteuid
	}
	if geteuid() == 0 && !opts.AllowRoot {
		return Result{}, fmt.Errorf("%w: a change set is applied with your own privileges, not root's: run it as the user who owns the project, or allow root explicitly", ErrRoot)
	}
	root, err := os.OpenRoot(plan.Project)
	if err != nil {
		return Result{}, fmt.Errorf("apply: open the project: %w", err)
	}
	defer root.Close()
	a := &applier{ctx: ctx, root: root, plan: plan, noSync: opts.noSync, tempName: opts.tempName, between: opts.between, dest: opts.dest, link: opts.link, beforeRename: opts.beforeRename}
	if a.tempName == nil {
		a.tempName = tempName
	}
	if opts.umask != nil {
		a.umask = opts.umask()
	} else {
		a.umask = processUmask()
	}
	a.res.Truncated, a.res.Omitted = plan.Truncated, plan.Omitted
	for _, it := range plan.Items {
		switch it.Action {
		case ActionSkip:
			a.res.Skipped = append(a.res.Skipped, a.outcome(it, it.Reason, ""))
		case ActionConflict:
			a.res.Conflicts = append(a.res.Conflicts, a.outcome(it, it.Reason, ""))
		}
	}
	steps := []func() error{a.mkdirs, a.writeFiles, a.deleteFiles, a.createLinks, a.sweepLinks, a.removeDirs}
	for _, step := range steps {
		if err := a.ctx.Err(); err != nil {
			return a.res, err
		}
		if err := step(); err != nil {
			return a.res, err
		}
	}
	return a.res, nil
}

// outcome builds the outcome of an item. It is the one place where a Detail
// is made, and so the one place that makes it safe to print: the text may
// hold an operating-system error, and that holds the name the sandbox chose.
func (a *applier) outcome(it Item, r Reason, detail string) Outcome {
	return Outcome{Path: it.Entry.Path, Name: DisplayName(it.Entry), Action: it.Action, Reason: r, Detail: safeText(detail)}
}

var umaskMu sync.Mutex

// processUmask returns the umask of the process.
//
// Linux 4.7 and later report it in /proc/self/status, which changes nothing.
// Reading it any other way means setting it, which changes the state of the
// whole process for a moment: a file that another thread creates in that
// moment gets the wrong mode. So the report is used, and the set-and-restore
// is the fallback for a kernel or a /proc that does not give it.
func processUmask() fs.FileMode {
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		if m, ok := parseUmask(b); ok {
			return m
		}
	}
	return umaskBySetting()
}

// parseUmask finds the "Umask:" line of a /proc status file.
func parseUmask(status []byte) (fs.FileMode, bool) {
	for _, line := range strings.Split(string(status), "\n") {
		v, ok := strings.CutPrefix(line, "Umask:")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(v), 8, 32)
		if err != nil || n > 0o777 {
			return 0, false
		}
		return fs.FileMode(n), true
	}
	return 0, false
}

// umaskBySetting reads the umask by setting it to the strictest value that
// matters, never to a looser one, and putting it back at once.
func umaskBySetting() fs.FileMode {
	umaskMu.Lock()
	defer umaskMu.Unlock()
	old := syscall.Umask(0o077)
	syscall.Umask(old)
	return fs.FileMode(old) & 0o777
}

// enter opens the directory above rel; see enterParent.
func (a *applier) enter(rel string) (*os.Root, string, func(), error) {
	return enterParentHook(a.root, rel, a.between)
}

// parentFailure records why the directory above an item could not be entered.
func (a *applier) parentFailure(it Item, err error) {
	var pe *errParent
	if !errors.As(err, &pe) {
		a.res.Failed = append(a.res.Failed, a.outcome(it, ReasonFailed, err.Error()))
		return
	}
	switch pe.reason {
	case ReasonParentLink:
		a.res.Skipped = append(a.res.Skipped, a.outcome(it, pe.reason, pe.err.Error()))
	case ReasonParentMissing, ReasonParentNotDir:
		a.res.Conflicts = append(a.res.Conflicts, a.outcome(it, pe.reason, pe.err.Error()))
	default:
		a.res.Failed = append(a.res.Failed, a.outcome(it, ReasonFailed, pe.err.Error()))
	}
}

func (a *applier) applied(it Item, detail string) {
	a.res.Applied = append(a.res.Applied, a.outcome(it, "", detail))
}

func (a *applier) conflict(it Item, r Reason, detail string) {
	a.res.Conflicts = append(a.res.Conflicts, a.outcome(it, r, detail))
}

func (a *applier) failed(it Item, err error) {
	a.res.Failed = append(a.res.Failed, a.outcome(it, ReasonFailed, err.Error()))
}

// mkdirs creates the directories, parents first.
func (a *applier) mkdirs() error {
	for _, it := range a.plan.Items {
		if it.Action != ActionMkdir {
			continue
		}
		if err := a.ctx.Err(); err != nil {
			return err
		}
		dir, name, closeAll, err := a.enter(it.Entry.Path)
		if err != nil {
			a.parentFailure(it, err)
			continue
		}
		err = dir.Mkdir(name, 0o755)
		switch {
		case err == nil:
			a.applied(it, "")
		case errors.Is(err, fs.ErrExist):
			if fi, lerr := dir.Lstat(name); lerr == nil && fi.IsDir() {
				a.res.Skipped = append(a.res.Skipped, a.outcome(it, ReasonAlreadyApplied, ""))
			} else {
				a.conflict(it, ReasonExists, "")
			}
		default:
			a.failed(it, err)
		}
		closeAll()
	}
	return nil
}

// writeFiles reads the stream again, in the order of the manifest, and writes
// the bodies of the items that are to be written.
func (a *applier) writeFiles() error {
	if a.plan.Count(ActionWrite) == 0 {
		return nil
	}
	v := a.plan.Verified
	r, err := v.Set.open()
	if err != nil {
		return fmt.Errorf("apply: open the stream: %w", err)
	}
	defer r.Close()
	// The manifest hash is checked against the signed record again: a stream
	// swapped after Verify is stopped here, before a file is written from it.
	sr, err := NewStreamReader(r, v.Record.V2.Export.ManifestSHA256)
	if err != nil {
		return fmt.Errorf("apply: %w: %w", ErrSpoolChanged, err)
	}
	for {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		mem, err := sr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("apply: %w: %w", ErrSpoolChanged, err)
		}
		it := a.plan.Items[mem.Index]
		if mem.Body == nil || it.Action != ActionWrite {
			continue
		}
		if err := a.writeFile(it, mem.Body); err != nil {
			return err
		}
	}
}

// writeFile writes one regular file from its body. A non-nil error stops the
// whole apply; a problem of this file alone is recorded in the result.
func (a *applier) writeFile(it Item, body io.Reader) error {
	e := it.Entry
	dir, name, closeAll, err := a.enter(e.Path)
	if err != nil {
		a.parentFailure(it, err)
		return nil
	}
	defer closeAll()
	tmp, err := a.tempName(".sandmeter-apply-")
	if err != nil {
		a.failed(it, err)
		return nil
	}
	// Invariant: a file is a new inode. The temporary name is created with
	// O_EXCL (it fails if anything is there, and a link there is not
	// followed), never opened with O_TRUNC, and nothing is written into an
	// inode that exists.
	f, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		a.failed(it, err)
		return nil
	}
	cleanup := true
	defer func() {
		if cleanup {
			f.Close()
			dir.Remove(tmp)
		}
	}()
	h := sha256.New()
	var dst io.Writer = f
	if a.dest != nil {
		dst = a.dest(f)
	}
	out := &errWriter{w: dst}
	n, err := io.Copy(io.MultiWriter(out, h), &ctxReader{ctx: a.ctx, r: body})
	if err != nil {
		switch {
		case a.ctx.Err() != nil:
			return a.ctx.Err()
		case out.err != nil:
			// Invariant: a failure to write is the project's disk, not the
			// change set: it is that file's failure (the disk is full, the
			// quota is spent), reported as such, and the next file is tried.
			// Only a failure to read the body, or a body that does not
			// hash, says the stream changed after it was verified.
			a.failed(it, out.err)
			return nil
		}
		return fmt.Errorf("apply: reading the body of %s: %w: %w", QuoteName(e.Path), ErrSpoolChanged, err)
	}
	// Invariant: the bytes written are the bytes the signed manifest names.
	// The hash was checked by Verify; it is checked again as the bytes are
	// copied, because the stream is a file that could have been changed since.
	if got := hex.EncodeToString(h.Sum(nil)); n != e.Size || got != e.SHA256 {
		return fmt.Errorf("apply: the body of %s hashes to %s (%d bytes) and the manifest says %s (%d bytes): %w; nothing more was written", QuoteName(e.Path), got, n, e.SHA256, e.Size, ErrSpoolChanged)
	}
	// Invariant: a mode is 0644 or 0755 or less, and nothing else: no
	// setuid, setgid or sticky bit, no write bit for group or others, and
	// never more access than the user gave. A new file gets the plan's mode
	// less the umask of the process; a file that replaces another gets no
	// group or other bit that the file it replaces lacks, so that a change
	// the sandbox chose cannot make a private file readable by others.
	mode := it.Mode
	if e.Op == OpAdd {
		mode &^= a.umask
	} else if fi, err := dir.Lstat(name); err == nil {
		mode = modeOver(mode, fi.Mode())
	}
	if err := f.Chmod(mode); err != nil {
		a.failed(it, err)
		return nil
	}
	if !a.noSync {
		if err := f.Sync(); err != nil {
			a.failed(it, err)
			return nil
		}
	}
	if err := f.Close(); err != nil {
		a.failed(it, err)
		return nil
	}
	var claimed os.FileInfo
	if e.Op == OpAdd {
		// Invariant: an addition never replaces. Link fails if the name is
		// taken, atomically; the temporary name is then dropped.
		link := a.link
		if link == nil {
			link = func(dir *os.Root, oldname, newname string) error { return dir.Link(oldname, newname) }
		}
		err := link(dir, tmp, name)
		switch {
		case err == nil:
			dir.Remove(tmp)
			cleanup = false
			a.applied(it, "")
			return nil
		case errors.Is(err, fs.ErrExist):
			a.conflict(it, ReasonExists, "")
			return nil
		}
		// A filesystem without hard links (some network and removable
		// filesystems, or a kernel that restricts them). Rename replaces
		// silently, so the name is claimed first with O_EXCL, which fails
		// if anything is there, and the file is renamed onto the claim: a
		// file that a program of the developer creates at that name in the
		// meantime is seen as taken, not overwritten.
		claim, cerr := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		switch {
		case errors.Is(cerr, fs.ErrExist):
			a.conflict(it, ReasonExists, "")
			return nil
		case cerr != nil:
			a.failed(it, cerr)
			return nil
		}
		claimed, _ = claim.Stat()
		claim.Close()
	} else if why := recheck(dir, name, it.base); why != "" {
		// Invariant: a modification replaces only what the import held: this
		// is checked again immediately before the rename, not trusted from
		// the plan.
		a.conflict(it, ReasonChanged, why)
		return nil
	}
	if a.beforeRename != nil {
		a.beforeRename(dir, name)
	}
	if err := dir.Rename(tmp, name); err != nil {
		if claimed != nil {
			// Take back the empty claim, but only if it is still ours.
			if fi, lerr := dir.Lstat(name); lerr == nil && os.SameFile(claimed, fi) {
				dir.Remove(name)
			}
		}
		a.failed(it, err)
		return nil
	}
	cleanup = false
	a.applied(it, "")
	return nil
}

// errWriter remembers the first error of the writer it wraps, so that a
// failure to write can be told from a failure to read the other side of a
// copy.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	n, err := e.w.Write(p)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	if err != nil && e.err == nil {
		e.err = err
	}
	return n, err
}

// recheck compares what is at name with what the import held, and returns ""
// when they agree and a sentence when they do not.
func recheck(dir *os.Root, name string, base baseState) string {
	fi, err := dir.Lstat(name)
	if err != nil {
		return "it is gone: " + err.Error()
	}
	switch base.kind {
	case TypeFile:
		if !fi.Mode().IsRegular() {
			return "it is no longer a regular file"
		}
		sum, err := hashFileAt(dir, name)
		if err != nil {
			return "it cannot be read: " + err.Error()
		}
		if sum != base.sha256 {
			return "its content changed since the import"
		}
	case TypeSymlink:
		if fi.Mode()&fs.ModeSymlink == 0 {
			return "it is no longer a link"
		}
		t, err := dir.Readlink(name)
		if err != nil || t != base.target {
			return "the link was changed since the import"
		}
	case TypeDir:
		if !fi.IsDir() {
			return "it is no longer a directory"
		}
	default:
		return "no base to compare with"
	}
	return ""
}

// deleteFiles removes the files and links the sandbox deleted. Directories
// wait for removeDirs.
func (a *applier) deleteFiles() error {
	for _, it := range a.plan.Items {
		if it.Action != ActionDelete || it.base.kind == TypeDir {
			continue
		}
		if err := a.ctx.Err(); err != nil {
			return err
		}
		dir, name, closeAll, err := a.enter(it.Entry.Path)
		if err != nil {
			a.parentFailure(it, err)
			continue
		}
		// Invariant: a deletion removes only what the import held. The hash
		// is read again immediately before the unlink.
		if why := recheck(dir, name, it.base); why != "" {
			a.conflict(it, ReasonChanged, why)
		} else if err := dir.Remove(name); err != nil {
			a.failed(it, err)
		} else {
			a.applied(it, "")
		}
		closeAll()
	}
	return nil
}

// createLinks creates the symbolic links, last of the things that are
// created, and checks each one.
func (a *applier) createLinks() error {
	for _, it := range a.plan.Items {
		if it.Action != ActionLink {
			continue
		}
		if err := a.ctx.Err(); err != nil {
			return err
		}
		a.createLink(it)
	}
	return nil
}

func (a *applier) createLink(it Item) {
	e := it.Entry
	dir, name, closeAll, err := a.enter(e.Path)
	if err != nil {
		a.parentFailure(it, err)
		return
	}
	defer closeAll()
	if e.Op == OpAdd {
		if err := dir.Symlink(e.Target, name); err != nil {
			if errors.Is(err, fs.ErrExist) {
				a.conflict(it, ReasonExists, "")
			} else {
				a.failed(it, err)
			}
			return
		}
		a.checkLink(it, dir, name, e.Path)
		return
	}
	// A link that replaces another file or link: made under a temporary name,
	// checked there, and renamed over the old one, so that a link that must
	// be refused leaves the old one in place.
	tmp, err := a.tempName(".sandmeter-apply-")
	if err != nil {
		a.failed(it, err)
		return
	}
	if err := dir.Symlink(e.Target, tmp); err != nil {
		a.failed(it, err)
		return
	}
	tmpRel := path.Join(path.Dir(e.Path), tmp)
	if escapes(a.root, tmpRel) {
		dir.Remove(tmp)
		a.res.Removed = append(a.res.Removed, a.outcome(it, ReasonLinkEscapes, "target "+quoteTarget(e.Target)))
		return
	}
	if why := recheck(dir, name, it.base); why != "" {
		dir.Remove(tmp)
		a.conflict(it, ReasonChanged, why)
		return
	}
	if err := dir.Rename(tmp, name); err != nil {
		dir.Remove(tmp)
		a.failed(it, err)
		return
	}
	a.links = append(a.links, it)
	a.applied(it, "")
}

// checkLink resolves a link that was just created, inside the project.
//
// Invariant: a link that leads outside the project does not stay. Root.Stat
// follows the link and refuses to leave the root, so a link that escapes
// (directly, or through another link) makes it fail, and the link is
// removed. A link that leads nowhere (dangling, or a loop) stays.
func (a *applier) checkLink(it Item, dir *os.Root, name, rel string) {
	if escapes(a.root, rel) {
		if err := dir.Remove(name); err != nil {
			a.failed(it, fmt.Errorf("the link leads outside the project and could not be removed: %w", err))
			return
		}
		a.res.Removed = append(a.res.Removed, a.outcome(it, ReasonLinkEscapes, "target "+quoteTarget(it.Entry.Target)))
		return
	}
	a.links = append(a.links, it)
	a.applied(it, "")
}

// escapes reports whether the link at rel, resolved inside the root, leads
// out of it or cannot be checked. A target that does not exist, is not a
// directory where one is needed, or is a loop does not count: those are
// kept. That is safe because the plan only lets through a link whose text
// cannot lead out whatever its names become (linkStaysInside); this check
// catches what the text cannot show: a link the project already had.
func escapes(root *os.Root, rel string) bool {
	_, err := root.Stat(rel)
	switch {
	case err == nil:
		return false
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.ELOOP):
		return false
	}
	return true
}

func quoteTarget(t string) string { return QuoteName(t) }

// sweepLinks resolves every link that was created once more, now that all of
// them exist: a link that looked dangling when it was made may lead through
// another one that was created after it.
//
// Invariant: a link that is found to lead outside the project is either
// removed and reported, or reported as failed when it could not be removed
// (the directory above it cannot be entered, or is not writable). In both
// cases it leaves the applied list, so that the result is never complete
// while such a link is in the project.
//
// A link that replaced another one is not put back: the old link is gone
// when the new one is removed, and the outcome says so.
func (a *applier) sweepLinks() error {
	dropped := map[string]bool{}
	for _, it := range a.links {
		rel := it.Entry.Path
		if !escapes(a.root, rel) {
			continue
		}
		dropped[rel] = true
		if why := a.removeEscaping(it); why != nil {
			a.failed(it, fmt.Errorf("the link leads outside the project and is still there: %w", why))
			continue
		}
		detail := "target " + quoteTarget(it.Entry.Target)
		if it.Entry.Op == OpModify {
			detail = "replaced link removed: the link that was there before is gone too; " + detail
		}
		a.res.Removed = append(a.res.Removed, a.outcome(it, ReasonLinkEscapes, detail))
	}
	if len(dropped) == 0 {
		return nil
	}
	// One pass over the applied list, however many links were removed.
	kept := a.res.Applied[:0]
	for _, o := range a.res.Applied {
		if !dropped[o.Path] {
			kept = append(kept, o)
		}
	}
	a.res.Applied = kept
	return nil
}

// removeEscaping removes the link of an item that leads outside the project.
// It returns the reason when the link could not be removed.
func (a *applier) removeEscaping(it Item) error {
	dir, name, closeAll, err := a.enter(it.Entry.Path)
	if err != nil {
		return err
	}
	defer closeAll()
	fi, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink == 0 {
		return errors.New("it is no longer a link")
	}
	return dir.Remove(name)
}

// removeDirs removes the directories the sandbox deleted, deepest first.
//
// Invariant: a directory is removed with rmdir and nothing else, never with
// a recursive removal: one that still holds something is kept and reported.
func (a *applier) removeDirs() error {
	var dirs []Item
	for _, it := range a.plan.Items {
		if it.Action == ActionDelete && it.base.kind == TypeDir {
			dirs = append(dirs, it)
		}
	}
	sort.Slice(dirs, func(i, j int) bool {
		di, dj := strings.Count(dirs[i].Entry.Path, "/"), strings.Count(dirs[j].Entry.Path, "/")
		if di != dj {
			return di > dj
		}
		return dirs[i].Entry.Path > dirs[j].Entry.Path
	})
	for _, it := range dirs {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		dir, name, closeAll, err := a.enter(it.Entry.Path)
		if err != nil {
			a.parentFailure(it, err)
			continue
		}
		fi, err := dir.Lstat(name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			a.res.Skipped = append(a.res.Skipped, a.outcome(it, ReasonAlreadyAbsent, ""))
		case err != nil:
			a.failed(it, err)
		case !fi.IsDir():
			a.conflict(it, ReasonChanged, "it is no longer a directory")
		default:
			err := dir.Remove(name)
			switch {
			case err == nil:
				a.applied(it, "")
			case errors.Is(err, syscall.ENOTEMPTY), errors.Is(err, syscall.EEXIST):
				a.res.Kept = append(a.res.Kept, a.outcome(it, ReasonNotEmpty, ""))
			default:
				a.failed(it, err)
			}
		}
		closeAll()
	}
	return nil
}

// ctxReader stops a copy when the context ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// ExportDigestMatches reports whether a digest typed by a person ("apply
// --expect") is the one of a verified set.
func (v *Verified) ExportDigestMatches(expect string) bool {
	return receiptDigest(expect) == v.Digest
}

func receiptDigest(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
