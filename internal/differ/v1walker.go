package differ

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/camilbenameur/sandmeter/receipt"
)

// Hashing budgets. They bound the I/O a hostile upper layer can cost the host
// (for example a sparse multi-exabyte file). Variables so tests can lower them.
var (
	maxFileBytes  int64 = 1 << 30
	maxTotalBytes int64 = 8 << 30
)

// maxEntryBytes bounds the entries of a diff once encoded as JSON. A receipt
// holds them in base64, so this keeps its envelope under
// receipt.MaxEnvelopeBytes. A variable so tests can lower it.
var maxEntryBytes int64 = 32 << 20

var errLimit = errors.New("walk limit reached")

type differ struct {
	ctx    context.Context
	upper  *os.Root
	lowers []*os.Root
	xattrs XattrReader
	limit  int
	out    []receipt.Entry

	hashed    int64 // bytes read so far, against maxTotalBytes
	encoded   int64 // size of the entries in out, against maxEntryBytes
	truncated bool  // set when a bound left something out
}

// DiffUpper lists what an overlayfs upper directory changes over its lowers.
//
// The upper directory is controlled by the sandboxed program, so nothing here
// follows a symlink: all access goes through os.Root, entries are inspected
// with Lstat, symlinks are recorded with their target text and never opened,
// and only regular files are opened (O_NOFOLLOW, O_NONBLOCK, then checked
// again with fstat), so a FIFO cannot block the host.
//
// Rules, kept simple on purpose:
//   - A whiteout (character device 0:0) is a "delete" of that name.
//   - A non-directory is "modify" if its path exists in any lower, else "add".
//   - A directory is an entry only if it does not exist in any lower ("add"),
//     or replaces a non-directory ("modify"). Directories that exist in a
//     lower are walked but not listed.
//   - A directory with trusted.overlay.opaque=y gets an extra "opaque" entry.
//     An unreadable xattr counts as not opaque. user.overlay.opaque means
//     nothing: the layers are never mounted with userxattr, and any command
//     can set it. Paths below an opaque directory are still compared
//     with the lowers by name, so they can read "modify" although overlayfs
//     hides the lower content; the opaque entry is the signal for that.
//   - Existence in a lower is checked one path component at a time with
//     Lstat. Like overlayfs, a lower symlink or file in the middle of a path
//     means "not present" (an upper directory shadows it); no symlink is ever
//     followed, so none can point outside the lower.
//   - Per-entry failures (unreadable, type swapped, over the hashing budget)
//     produce an entry with Skipped set; only failing to open the roots is an
//     error. Names or targets that are not valid UTF-8 are stored quoted, with
//     PathEscaped/TargetEscaped set.
//   - A directory deeper than DefaultBudget().Depth, or whose path is longer
//     than DefaultBudget().PathBytes, is listed with Skipped set and is not
//     entered: every level costs its whole path again, in time and in memory.
//     Truncated is set. Such an entry is marked "too_large": schema v1 is
//     frozen and takes no value of its own for this.
//
// Walking also stops when ctx is done, and sets Truncated.
//
// Entries are sorted by Path (then Op). Walking stops after limit entries, or
// before the encoded entries pass 32 MiB, and sets Truncated; the kept set is
// the first entries in name order, so it is deterministic. A limit <= 0 means
// no limit on their number.
func DiffUpper(ctx context.Context, upper string, lowers []string, limit int) (receipt.Diff, error) {
	return DiffUpperWith(ctx, upper, lowers, limit, nil)
}

// DiffUpperWith is DiffUpper with a reader of the opaque marks. Nil means the
// kernel's own calls; tests replace it, because writing a trusted attribute
// needs privilege.
func DiffUpperWith(ctx context.Context, upper string, lowers []string, limit int, xattrs XattrReader) (receipt.Diff, error) {
	if xattrs == nil {
		xattrs = kernelXattrs{}
	}
	u, err := os.OpenRoot(upper)
	if err != nil {
		return receipt.Diff{}, fmt.Errorf("open upper %q: %w", upper, err)
	}
	defer u.Close()

	d := &differ{ctx: ctx, upper: u, xattrs: xattrs, limit: limit}
	for _, l := range lowers {
		r, err := os.OpenRoot(l)
		if err != nil {
			return receipt.Diff{}, fmt.Errorf("open lower %q: %w", l, err)
		}
		defer r.Close()
		d.lowers = append(d.lowers, r)
	}

	truncated := false
	if err := d.walkRoot(); err != nil {
		if !errors.Is(err, errLimit) {
			return receipt.Diff{}, fmt.Errorf("walk upper %q: %w", upper, err)
		}
		truncated = true
	}

	entries := d.out
	if entries == nil {
		entries = []receipt.Entry{}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Path != entries[j].Path {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Op < entries[j].Op
	})
	sum, err := entriesHash(entries)
	if err != nil {
		return receipt.Diff{}, err
	}
	return receipt.Diff{SHA256: sum, Truncated: truncated || d.truncated, Entries: entries}, nil
}

// entriesHash is the diff hash a receipt signs. It is taken over the entries
// in their frozen v1 form, not over receipt.Entry as it stands: a replay
// compares this hash with the one in a receipt signed earlier, so it has to
// stay the same function of the entries whatever receipt.Entry becomes.
func entriesHash(entries []receipt.Entry) (string, error) {
	frozen := make([]receipt.EntryV1, len(entries))
	for i, e := range entries {
		frozen[i] = receipt.EntryV1(e)
	}
	b, err := json.Marshal(frozen)
	if err != nil {
		return "", fmt.Errorf("encode diff entries: %w", err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func (d *differ) emit(e receipt.Entry) error {
	if d.limit > 0 && len(d.out) >= d.limit {
		return errLimit
	}
	if !utf8.ValidString(e.Path) {
		e.Path, e.PathEscaped = strconv.Quote(e.Path), true
	}
	if !utf8.ValidString(e.Target) {
		e.Target, e.TargetEscaped = strconv.Quote(e.Target), true
	}
	b, err := json.Marshal(receipt.EntryV1(e))
	if err != nil {
		return fmt.Errorf("encode diff entry: %w", err)
	}
	size := int64(len(b)) + 1 // the comma between two entries
	if d.encoded+size > maxEntryBytes {
		return errLimit
	}
	d.encoded += size
	d.out = append(d.out, e)
	return nil
}

// walkRoot is the only place a directory failure is fatal.
func (d *differ) walkRoot() error {
	names, err := d.readDir(".")
	if err != nil {
		return err
	}
	return d.walk(".", names)
}

func (d *differ) walk(dir string, names []string) error {
	for _, name := range names {
		p := name
		if dir != "." {
			p = path.Join(dir, name)
		}
		if err := d.visit(p); err != nil {
			return err
		}
	}
	return nil
}

// readDir lists names in a directory of the upper, sorted. The directory is
// opened with O_NOFOLLOW|O_DIRECTORY so a racing swap for a symlink fails.
func (d *differ) readDir(dir string) ([]string, error) {
	f, err := d.upper.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, fmt.Errorf("open dir %q: %w", dir, err)
	}
	defer f.Close()
	ents, err := f.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("read dir %q: %w", dir, err)
	}
	names := make([]string, len(ents))
	for i, e := range ents {
		names[i] = e.Name()
	}
	sort.Strings(names)
	return names, nil
}

func (d *differ) visit(p string) error {
	if d.ctx.Err() != nil {
		return errLimit
	}
	info, err := d.upper.Lstat(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // removed while walking
		}
		return d.emit(receipt.Entry{Path: p, Op: "add", Type: "other", Skipped: "unreadable"})
	}
	st, _ := info.Sys().(*syscall.Stat_t)
	mode := uint32(info.Mode().Perm())
	if st != nil {
		mode = st.Mode & 0o7777
	}

	if info.Mode()&fs.ModeCharDevice != 0 && st != nil && st.Rdev == 0 {
		return d.visitWhiteout(p, mode)
	}

	lowerInfo, err := d.inLowers(p)
	if err != nil {
		return err
	}
	e := receipt.Entry{Path: p, Mode: mode, Type: typeOf(info.Mode()), Op: "add"}
	if lowerInfo != nil {
		e.Op = "modify"
	}

	switch e.Type {
	case "dir":
		return d.visitDir(p, e, lowerInfo)
	case "symlink":
		t, err := d.upper.Readlink(p)
		if err != nil {
			e.Skipped = "unreadable"
		}
		e.Target = t
	case "file":
		e.Size, e.SHA256, e.Skipped = d.hashFile(p)
		if d.ctx.Err() != nil {
			return errLimit // stopped in the middle of the file
		}
	}
	return d.emit(e)
}

func (d *differ) visitWhiteout(p string, mode uint32) error {
	t := "other"
	if li, err := d.inLowers(p); err == nil && li != nil {
		t = typeOf(li.Mode())
	}
	return d.emit(receipt.Entry{Path: p, Op: "delete", Type: t, Mode: mode})
}

// outOfBounds returns the skip mark of a directory at p that is not entered,
// or "".
func outOfBounds(p string) string {
	b := DefaultBudget()
	switch {
	case len(p) > b.PathBytes:
		return receipt.SkipTooLarge
	case strings.Count(p, "/")+1 > b.Depth:
		return receipt.SkipTooLarge
	}
	return ""
}

func (d *differ) visitDir(p string, e receipt.Entry, lowerInfo fs.FileInfo) error {
	if reason := outOfBounds(p); reason != "" {
		// Listed even when a lower holds it: what is inside was not seen.
		e.Skipped = reason
		d.truncated = true
		return d.emit(e)
	}
	names, rerr := d.readDir(p)
	if rerr != nil {
		// Always list a directory we could not enter, even one that exists
		// in a lower, so its unseen content is not silently omitted.
		e.Skipped = "unreadable"
		return d.emit(e)
	}
	if lowerInfo == nil || !lowerInfo.IsDir() {
		if err := d.emit(e); err != nil {
			return err
		}
	}
	if d.isOpaque(p) {
		op := e
		op.Op = "opaque"
		if err := d.emit(op); err != nil {
			return err
		}
	}
	return d.walk(p, names)
}

// isOpaque reads the opaque mark through an fd, so no path is resolved again.
func (d *differ) isOpaque(p string) bool {
	f, err := d.upper.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	var value [1]byte
	n, err := d.xattrs.Get(int(f.Fd()), opaqueMark, value[:])
	// ENODATA, EPERM, ENOTSUP, ERANGE and the like all mean "not opaque".
	return err == nil && n == 1 && value[0] == 'y'
}

// inLowers returns the Lstat result from the first lower holding p, or nil.
func (d *differ) inLowers(p string) (fs.FileInfo, error) {
	for _, l := range d.lowers {
		info, err := lowerLstat(l, p)
		if err == nil {
			return info, nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		return nil, fmt.Errorf("lstat lower %q: %w", p, err)
	}
	return nil, nil
}

// lowerLstat is Lstat that treats a non-directory parent as "not present".
// Lstat on every prefix means no symlink is ever traversed: a lower holding
// an absolute link such as var/run -> /run would otherwise make os.Root fail
// with "path escapes from parent", and a relative one would be followed,
// both giving the wrong add/modify answer.
func lowerLstat(l *os.Root, p string) (fs.FileInfo, error) {
	parts := strings.Split(p, "/")
	var info fs.FileInfo
	for i := range parts {
		var err error
		info, err = l.Lstat(strings.Join(parts[:i+1], "/"))
		if err != nil {
			if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
				return nil, fs.ErrNotExist
			}
			return nil, err
		}
		if i < len(parts)-1 && !info.IsDir() {
			return nil, fs.ErrNotExist
		}
	}
	return info, nil
}

// hashFile streams a regular file through sha256 and counts its bytes.
// O_NONBLOCK keeps a FIFO swapped in after the Lstat from blocking open; the
// fstat check then refuses anything that is not a regular file. It never
// fails the diff: the last result is "" on success, else the Skipped marker.
// The size is checked against the budgets before reading, so a sparse file
// of absurd length costs nothing.
func (d *differ) hashFile(p string) (int64, string, string) {
	f, err := d.upper.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, "", "unreadable"
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return 0, "", "unreadable"
	}
	room := min(maxFileBytes, maxTotalBytes-d.hashed)
	if fi.Size() > room {
		d.truncated = true
		return fi.Size(), "", "too_large"
	}
	h := sha256.New()
	// One extra byte detects a file that grew past the budget while reading.
	n, err := io.Copy(h, io.LimitReader(ctxReader{d.ctx, f}, room+1))
	d.hashed += n
	if err != nil {
		return 0, "", "unreadable"
	}
	if n > room {
		d.truncated = true
		return fi.Size(), "", "too_large"
	}
	return n, hex.EncodeToString(h.Sum(nil)), ""
}

// ctxReader stops a long read once the context ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func typeOf(m fs.FileMode) string {
	switch {
	case m.IsRegular():
		return "file"
	case m.IsDir():
		return "dir"
	case m&fs.ModeSymlink != 0:
		return "symlink"
	}
	return "other"
}
