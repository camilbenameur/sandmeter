package differ

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"golang.org/x/sys/unix"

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

// Bounds on the walk itself. A directory that a lower holds makes no entry,
// so nothing above counts it. Variables so tests can lower them.
var (
	// maxNames is the number of names of the upper that are examined.
	maxNames = DefaultBudget().Scan
	// maxDescriptors is the number of directories one walk holds open, over
	// every layer. It has room for DefaultBudget().Depth levels of as many
	// layers as the options of an overlay mount can name.
	maxDescriptors int64 = 16384
)

// openDirs is the number of directories that the walks under way in this
// process hold open between them. They share its limit on open files, so a
// bound for each walk alone would let a few of them take every descriptor.
var openDirs atomic.Int64

var errLimit = errors.New("walk limit reached")

type differ struct {
	ctx    context.Context
	xattrs XattrReader
	limit  int
	out    []receipt.Entry

	dirents   []byte // buffer for one read of a directory
	hashed    int64  // bytes read so far, against maxTotalBytes
	encoded   int64  // size of the entries in out, against maxEntryBytes
	names     int64  // names examined so far, against maxNames
	open      int64  // descriptors held by the levels of the walk
	room      int64  // what openDirs may reach, over every walk
	truncated bool   // set when a bound left something out
}

// v1dir is one level of the walk: a directory of the upper, and that same
// directory in each lower that has it, topmost first.
type v1dir struct {
	path   string // empty for the root
	fd     int
	lowers []int
}

// DiffUpper lists what an overlayfs upper directory changes over its lowers.
//
// The upper directory is controlled by the sandboxed program, so nothing here
// follows a symlink: a name is only ever resolved relative to the descriptor
// of its directory, symlinks are recorded with their target text and never
// opened, and only regular files are opened (O_NOFOLLOW, O_NONBLOCK, then
// checked again with fstat), so a FIFO cannot block the host. Every level
// keeps its directories open, so a name costs the same at any depth.
//
// Rules, kept simple on purpose:
//   - A whiteout (character device 0:0) is a "delete" of that name.
//   - A non-directory is "modify" if its path exists in any lower, else "add".
//   - A directory is an entry only if it does not exist in any lower ("add"),
//     replaces a non-directory ("modify"), or has another mode or owner than
//     in the topmost lower that has it ("modify"). An entry holds no owner, so
//     one that lists a new owner shows the mode the directory had. Other
//     directories are walked but not listed, and the root never is.
//   - A directory with trusted.overlay.opaque=y gets an "opaque" entry: after
//     the entry above when no lower has the directory, instead of it when one
//     does. An unreadable xattr counts as not opaque. user.overlay.opaque
//     means nothing: the layers are never mounted with userxattr, and any
//     command can set it. Paths below an opaque directory are still compared
//     with the lowers by name, so they can read "modify" although overlayfs
//     hides the lower content; the opaque entry is the signal for that.
//   - Existence in a lower is checked one path component at a time. Like
//     overlayfs, a lower symlink or file in the middle of a path means "not
//     present" (an upper directory shadows it); no symlink is ever followed,
//     so none can point outside the lower.
//   - Per-entry failures (unreadable, type swapped, over the hashing budget)
//     produce an entry with Skipped set; only failing to open the roots is an
//     error. Names or targets that are not valid UTF-8 are stored quoted, with
//     PathEscaped/TargetEscaped set.
//   - A directory deeper than DefaultBudget().Depth, or whose path is longer
//     than DefaultBudget().PathBytes, is listed with Skipped set and is not
//     entered: every entry in it would hold its whole path again. The same
//     goes for a directory that the walk has no descriptor left for: it holds
//     at most 16,384, and the walks under way in one process share what its
//     limit on open files leaves them, so a low limit cuts them sooner.
//     Truncated is set. Such an entry is marked "too_large": schema v1 is
//     frozen and takes no value of its own for this. A file that cannot be
//     opened because no descriptor is left is "unreadable", and sets
//     Truncated too.
//
// Walking also stops when ctx is done or after DefaultBudget().Scan names,
// and sets Truncated.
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
	fd, err := openV1Root(upper, unix.O_RDONLY)
	if err != nil {
		return receipt.Diff{}, fmt.Errorf("open upper %q: %w", upper, err)
	}
	defer unix.Close(fd)

	root := &v1dir{fd: fd}
	for _, l := range lowers {
		fd, err := openV1Root(l, unix.O_PATH)
		if err != nil {
			return receipt.Diff{}, fmt.Errorf("open lower %q: %w", l, err)
		}
		defer unix.Close(fd)
		root.lowers = append(root.lowers, fd)
	}
	d := &differ{
		ctx: ctx, xattrs: xattrs, limit: limit,
		dirents: make([]byte, direntBatch),
		open:    int64(1 + len(lowers)),
		room:    descriptorRoom(),
	}
	// The roots are open whatever is left; the levels below leave room for them.
	roots := d.open
	openDirs.Add(roots)
	defer openDirs.Add(-roots)

	truncated := false
	if err := d.walkRoot(root); err != nil {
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

// openV1Root opens the root of a layer by the path the caller gave, which may
// be a link.
func openV1Root(path string, mode int) (int, error) {
	return openat(unix.AT_FDCWD, path, mode|unix.O_DIRECTORY)
}

// descriptorRoom is how many directories the walks of the process may hold
// open between them: what it may open, less what it needs for something else.
func descriptorRoom() int64 {
	soft, err := softOpenFiles()
	if err != nil {
		return maxDescriptors
	}
	files := int64(min(soft, math.MaxInt64))
	return max(files/2, files-descriptorReserve)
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
func (d *differ) walkRoot(root *v1dir) error {
	names, err := d.readDir(root.fd)
	if err != nil {
		return err
	}
	return d.walk(root, names)
}

func (d *differ) walk(dir *v1dir, names []string) error {
	for _, name := range names {
		if err := d.visit(dir, name); err != nil {
			return err
		}
	}
	return nil
}

// readDir lists the names in an open directory, sorted.
func (d *differ) readDir(fd int) ([]string, error) {
	var names []string
	for {
		n, err := readDirent(fd, d.dirents)
		if err != nil {
			return nil, fmt.Errorf("read dir: %w", err)
		}
		if n == 0 {
			sort.Strings(names)
			return names, nil
		}
		_, _, names = unix.ParseDirent(d.dirents[:n], -1, names)
	}
}

func (d *differ) visit(dir *v1dir, name string) error {
	if d.ctx.Err() != nil || d.names >= maxNames {
		return errLimit
	}
	d.names++
	p := name
	if dir.path != "" {
		p = dir.path + "/" + name
	}
	var st unix.Stat_t
	if err := unix.Fstatat(dir.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil // removed while walking
		}
		return d.emit(receipt.Entry{Path: p, Op: "add", Type: "other", Skipped: "unreadable"})
	}
	mode := st.Mode & 0o7777
	low, err := inLowers(dir, name)

	if isWhiteout(&st) {
		t := "other"
		if err == nil && low != nil {
			t = kindOf(low.Mode)
		}
		return d.emit(receipt.Entry{Path: p, Op: "delete", Type: t, Mode: mode})
	}

	if err != nil {
		return fmt.Errorf("lstat lower %q: %w", p, err)
	}
	e := receipt.Entry{Path: p, Mode: mode, Type: kindOf(st.Mode), Op: "add"}
	if low != nil {
		e.Op = "modify"
	}

	switch e.Type {
	case "dir":
		return d.visitDir(dir, name, &st, e, low)
	case "symlink":
		var target [unix.PathMax + 1]byte
		n, err := unix.Readlinkat(dir.fd, name, target[:])
		if err != nil || n == len(target) {
			e.Skipped = "unreadable"
			break
		}
		e.Target = string(target[:n])
	case "file":
		e.Size, e.SHA256, e.Skipped = d.hashFile(dir, name)
		if d.ctx.Err() != nil {
			return errLimit // stopped in the middle of the file
		}
	}
	return d.emit(e)
}

// outOfBounds reports whether the directory at p is deeper, or its path
// longer, than the walk goes.
func outOfBounds(p string) bool {
	b := DefaultBudget()
	return len(p) > b.PathBytes || strings.Count(p, "/")+1 > b.Depth
}

// claim takes n descriptors for a level of the walk, and leaves one for a file
// read in it. It takes nothing when the walk, or the walks of the process
// together, have no such room.
func (d *differ) claim(n int64) bool {
	if d.open+n+1 > maxDescriptors {
		return false
	}
	if openDirs.Add(n)+1 > d.room {
		openDirs.Add(-n)
		return false
	}
	d.open += n
	return true
}

// release gives back descriptors that claim took.
func (d *differ) release(n int64) {
	d.open -= n
	openDirs.Add(-n)
}

// notEntered lists a directory past a bound, even when a lower holds it: what
// is inside was not seen.
func (d *differ) notEntered(e receipt.Entry) error {
	e.Skipped = "too_large"
	d.truncated = true
	return d.emit(e)
}

func (d *differ) visitDir(dir *v1dir, name string, st *unix.Stat_t, e receipt.Entry, low *unix.Stat_t) error {
	// The directory, and each lower that may have it.
	held := int64(1)
	if low != nil {
		held += int64(len(dir.lowers))
	}
	if outOfBounds(e.Path) || !d.claim(held) {
		return d.notEntered(e)
	}
	defer func() { d.release(held) }()
	// O_NOFOLLOW: a link swapped in since the name was examined is refused.
	fd, err := openat(dir.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK)
	if noDescriptor(err) {
		return d.notEntered(e)
	}
	var names []string
	if err == nil {
		defer unix.Close(fd)
		names, err = d.readDir(fd)
	}
	if err != nil {
		// Always list a directory we could not enter, even one that exists
		// in a lower, so its unseen content is not silently omitted.
		e.Skipped = "unreadable"
		return d.emit(e)
	}
	child := &v1dir{path: e.Path, fd: fd}
	for _, l := range dir.lowers {
		lfd, err := openat(l, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW)
		switch {
		case err == nil:
			defer unix.Close(lfd)
			child.lowers = append(child.lowers, lfd)
		case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
			// This lower has no such directory.
		case noDescriptor(err):
			return d.notEntered(e)
		default:
			return fmt.Errorf("open lower dir %q: %w", e.Path, err)
		}
	}
	// Give back what was claimed for the lowers that lack the directory.
	opened := int64(1 + len(child.lowers))
	d.release(held - opened)
	held = opened
	opaque := d.isOpaque(fd)
	merged := low != nil && low.Mode&unix.S_IFMT == unix.S_IFDIR
	if !merged || (!opaque && dirChanged(st, low)) {
		if err := d.emit(e); err != nil {
			return err
		}
	}
	if opaque {
		op := e
		op.Op = "opaque"
		if err := d.emit(op); err != nil {
			return err
		}
	}
	return d.walk(child, names)
}

// noDescriptor reports whether err says that the process, or the system, has
// no descriptor left.
func noDescriptor(err error) bool {
	return errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE)
}

// isOpaque reports whether the open directory carries the opaque mark.
func (d *differ) isOpaque(fd int) bool {
	var value [1]byte
	n, err := d.xattrs.Get(fd, opaqueMark, value[:])
	// ENODATA, EPERM, ENOTSUP, ERANGE and the like all mean "not opaque".
	return err == nil && n == 1 && value[0] == 'y'
}

// inLowers returns what the first lower holding name in dir has there, or nil.
func inLowers(dir *v1dir, name string) (*unix.Stat_t, error) {
	for _, l := range dir.lowers {
		var st unix.Stat_t
		err := unix.Fstatat(l, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			return &st, nil
		}
		if !errors.Is(err, unix.ENOENT) {
			return nil, err
		}
	}
	return nil, nil
}

// hashFile streams a regular file through sha256 and counts its bytes.
// O_NONBLOCK keeps a FIFO swapped in after the lstat from blocking open; the
// fstat check then refuses anything that is not a regular file. It never
// fails the diff: the last result is "" on success, else the Skipped marker.
// The size is checked against the budgets before reading, so a sparse file
// of absurd length costs nothing.
func (d *differ) hashFile(dir *v1dir, name string) (int64, string, string) {
	fd, err := openat(dir.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK)
	if err != nil {
		// With no descriptor left, a bound keeps the content out of the
		// diff, not the file: the diff is not complete.
		d.truncated = d.truncated || noDescriptor(err)
		return 0, "", "unreadable"
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, "", "unreadable"
	}
	room := min(maxFileBytes, maxTotalBytes-d.hashed)
	if st.Size > room {
		d.truncated = true
		return st.Size, "", "too_large"
	}
	h := sha256.New()
	// One extra byte detects a file that grew past the budget while reading.
	n, err := io.Copy(h, io.LimitReader(ctxReader{d.ctx, fd}, room+1))
	d.hashed += n
	if err != nil {
		return 0, "", "unreadable"
	}
	if n > room {
		d.truncated = true
		return st.Size, "", "too_large"
	}
	return n, hex.EncodeToString(h.Sum(nil)), ""
}

// ctxReader reads a descriptor, and stops a long read once the context ends.
type ctxReader struct {
	ctx context.Context
	fd  int
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := read(c.fd, p)
	if n == 0 && err == nil {
		err = io.EOF
	}
	return n, err
}
