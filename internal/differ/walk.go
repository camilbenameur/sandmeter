package differ

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/receipt"
)

const (
	// direntBatch is the size of the buffer one read of a directory fills.
	// A directory entry takes at least 24 bytes, so one batch never holds
	// more than 1,024 names, whatever the directory holds.
	direntBatch = 1024 * 24
	// hashChunk is how much of a file is read between two looks at the
	// context.
	hashChunk = 128 << 10
	// stampRoom is what an entry can grow by when its sequence number is
	// set after it was measured: the 20 digits of the largest one, less
	// the "0" that was counted.
	stampRoom = 19
)

// walker is the state of one walk.
type walker struct {
	ctx    context.Context
	in     Input
	b      Budget
	xattrs XattrReader
	cache  *HashCache

	out []receipt.DiffEntryV2
	// encoded is the size of out as JSON, against b.Bytes.
	encoded int64
	// countOnly is set once a budget of the list was reached: entries are
	// counted from then on, and nothing is read or kept for them.
	countOnly bool
	counts    receipt.DiffCountsV2
	reasons   map[string]bool
	// hashed is the number of bytes of content that carry a hash so far,
	// against b.HashBytes.
	hashed int64
	// partial is set when some part of the layer was not walked.
	partial bool
	// stopped ends the walk: the scan budget, the context or a failure.
	stopped   bool
	cancelled bool
	err       error

	// unopened counts the directories of the upper layer that could not be
	// opened, and firstUnopened says which was the first and why.
	unopened      int
	firstUnopened error

	stats Stats
	open  int
	// fdLimit is the most descriptors the walk may hold (Budget.Descriptors,
	// lowered to what the process may open).
	fdLimit int

	dirents []byte // one batch of directory entries
	chunk   []byte // one chunk of a file
	attrs   []byte // the attribute names of one file
	link    []byte // the target of one link
}

// level is one directory of the walk: the directory of the upper layer and
// the directories of the same path that show through from the lower layers.
type level struct {
	fd    int    // the directory of the upper layer
	path  string // relative to the root; empty for the root
	depth int    // 0 for the root
	// lowers holds a descriptor of this directory in each lower layer that
	// overlayfs merges into it, topmost first. A layer that is hidden here,
	// or does not have the directory, is not in the list.
	lowers []int
}

func (d *level) join(name string) string {
	if d.path == "" {
		return name
	}
	return d.path + "/" + name
}

func (d *level) joinedLen(name string) int {
	if d.path == "" {
		return len(name)
	}
	return len(d.path) + 1 + len(name)
}

// lowerHit is what the lower layers show for one name.
type lowerHit struct {
	present bool
	st      unix.Stat_t // of the topmost layer that has the name
}

func (w *walker) reason(r string) {
	if w.reasons == nil {
		w.reasons = map[string]bool{}
	}
	w.reasons[r] = true
}

// fail ends the walk on an error that is not the sandbox's doing: a layer
// that cannot be opened, a lower layer that cannot be read.
func (w *walker) fail(err error) {
	if w.err == nil {
		w.err = err
	}
	w.stopped, w.partial = true, true
}

// unopenable notes a directory that could not be read: one of the upper
// layer, or one of the lower layers that shows through under a directory of
// the upper one. The walk goes on, so that one such directory does not keep
// the rest of the layer out of the record, or hide the changes of the
// commands that follow it behind one failure the sandbox provoked, and
// ends as a failure: what the directory holds, or what it hides, was not
// seen, and a diff that says "complete" would say it holds nothing.
func (w *walker) unopenable(path string, err error) {
	if w.unopened == 0 {
		w.firstUnopened = fmt.Errorf("%q: %w", path, err)
	}
	w.unopened++
}

func (w *walker) cancel(err error) {
	if w.err == nil {
		w.err = err
		w.cancelled = true
		w.reason(receipt.DiffReasonCancelled)
	}
	w.stopped, w.partial = true, true
}

func (w *walker) opened() {
	w.open++
	w.stats.PeakDescriptors = max(w.stats.PeakDescriptors, w.open)
}

func (w *walker) close(fd int) {
	_ = unix.Close(fd)
	w.open--
}

func (w *walker) hook(what, path string) {
	if w.in.hook != nil {
		w.in.hook(what, path)
	}
}

func (w *walker) run() {
	if err := w.ctx.Err(); err != nil {
		w.cancel(err)
		return
	}
	root, err := openRoot(w.in.Upper)
	if err != nil {
		w.fail(fmt.Errorf("diff: open the upper directory: %w", err))
		return
	}
	w.opened()
	defer w.close(root)

	// The root of an overlay is always merged with the root of every lower
	// layer: overlayfs reads no opaque mark there.
	top := &level{fd: root}
	defer func() {
		for _, fd := range top.lowers {
			w.close(fd)
		}
	}()
	for i, path := range w.in.Lowers {
		fd, err := openRoot(path)
		if err != nil {
			w.fail(fmt.Errorf("diff: open lower directory %d of %d: %w", i+1, len(w.in.Lowers), err))
			return
		}
		w.opened()
		top.lowers = append(top.lowers, fd)
	}

	w.dirents = make([]byte, direntBatch)
	w.visitRoot(top)
	w.walkDir(top)
}

// visitRoot lists the root of the tree when the upper layer changes its
// mode or owner over the topmost lower layer.
func (w *walker) visitRoot(top *level) {
	if len(top.lowers) == 0 {
		return
	}
	var up, low unix.Stat_t
	if err := unix.Fstat(top.fd, &up); err != nil {
		w.fail(fmt.Errorf("diff: read the upper directory: %w", err))
		return
	}
	if err := unix.Fstat(top.lowers[0], &low); err != nil {
		w.fail(fmt.Errorf("diff: read the topmost lower directory: %w", err))
		return
	}
	if !dirChanged(&up, &low) {
		return
	}
	w.count(receipt.OpModify)
	if w.listing() {
		e := w.entry(".", receipt.OpModify, receipt.TypeDir, &up)
		w.setXattrs(&e, top.fd)
		w.list(e)
	}
}

// walkDir visits every name of one directory of the upper layer, a batch at
// a time, so that a directory of any size costs the memory of one batch.
func (w *walker) walkDir(d *level) {
	var names []string
	for !w.stopped {
		n, err := readDirent(d.fd, w.dirents)
		if err != nil {
			w.fail(fmt.Errorf("diff: read directory %q of the upper layer: %w", d.path, err))
			return
		}
		if n == 0 {
			return
		}
		// The batch is copied out before the first name is visited: a
		// directory further down fills the same buffer.
		_, _, names = unix.ParseDirent(w.dirents[:n], -1, names[:0])
		sort.Strings(names)
		for _, name := range names {
			if w.stopped {
				return
			}
			w.visit(d, name)
		}
	}
}

// visit examines one name of a directory of the upper layer.
func (w *walker) visit(d *level, name string) {
	if err := w.ctx.Err(); err != nil {
		w.cancel(err)
		return
	}
	if w.stats.Scanned >= w.b.Scan {
		w.reason(receipt.DiffReasonScan)
		w.stopped, w.partial = true, true
		return
	}
	w.stats.Scanned++

	// Invariant: a name is one path component. Every call below resolves it
	// relative to the descriptor of its directory, so it leads nowhere but
	// into that directory, as long as it holds no separator. The kernel
	// hands out no such name for the filesystems the layers live on, and
	// ParseDirent has dropped "." and ".."; a name with a separator would
	// come from a filesystem that cannot be trusted with anything, and
	// ends the walk.
	if strings.IndexByte(name, '/') >= 0 {
		w.fail(fmt.Errorf("diff: directory %q of the upper layer lists the name %q, which is not one path component", d.path, name))
		return
	}

	long := d.joinedLen(name) > w.b.PathBytes
	if long {
		w.reason(receipt.DiffReasonPath)
	}

	var st unix.Stat_t
	statErr := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(statErr, unix.ENOENT) {
		return // gone since the directory was read
	}
	low, ok := w.lookup(d, name)
	if !ok {
		return
	}
	op := receipt.OpAdd
	if low.present {
		op = receipt.OpModify
	}

	switch {
	case statErr != nil:
		// The name is there and cannot be examined. It is listed, so that
		// one entry that is hard to read does not hide itself, and the walk
		// goes on. It may be a directory that nobody entered, or a
		// deletion: the diff ends as a failure, whose counts are not exact.
		w.partial = true
		if w.err == nil {
			w.err = fmt.Errorf("diff: examine %q of the upper layer: %w", d.join(name), statErr)
		}
		w.count(op)
		if w.listing() {
			e := w.entry(d.join(name), op, receipt.TypeOther, nil)
			e.Skipped = receipt.SkipUnreadable
			w.list(e)
		}
	case isWhiteout(&st):
		w.count(receipt.OpDelete)
		if w.listing() {
			// The type is that of what the whiteout hides, found by the
			// lookup every other entry uses; the whiteout's own mode and
			// owner are the kernel's and say nothing.
			typ := receipt.TypeOther
			if low.present {
				typ = kindOf(low.st.Mode)
			}
			e := w.entry(d.join(name), receipt.OpDelete, typ, nil)
			if long {
				e.Skipped = receipt.SkipPathTooLong
			}
			w.list(e)
		}
	case st.Mode&unix.S_IFMT == unix.S_IFDIR:
		w.visitDir(d, name, &st, low, long)
	default:
		if !w.listing() {
			w.count(op)
			return
		}
		p := d.join(name)
		e := w.entry(p, op, kindOf(st.Mode), &st)
		switch {
		case long:
			e.Skipped = receipt.SkipPathTooLong
		case st.Mode&unix.S_IFMT == unix.S_IFLNK:
			w.readLink(d, name, &e)
		case st.Mode&unix.S_IFMT == unix.S_IFREG:
			e.Size = st.Size
			if !w.fromCache(&e, &st) {
				w.readFile(d, name, p, &e)
			}
		}
		if w.stopped {
			return // cancelled in the middle of the file: nothing to say of it
		}
		w.count(op)
		w.list(e)
	}
}

// visitDir handles a directory of the upper layer: its own entry, if it has
// one, and what it holds.
func (w *walker) visitDir(d *level, name string, st *unix.Stat_t, low lowerHit, long bool) {
	p := d.join(name)
	op := receipt.OpAdd
	if low.present {
		op = receipt.OpModify
	}

	skipped := ""
	fd := -1
	switch {
	case long:
		skipped = receipt.SkipPathTooLong
	case d.depth+1 > w.b.Depth:
		skipped = receipt.SkipTooDeep
		w.reason(receipt.DiffReasonDepth)
	case w.open+1+len(d.lowers)+1 > w.fdLimit:
		// Invariant: the descriptors of a walk never exceed fdLimit. Below
		// this directory the walk holds at most one descriptor for the
		// directory and one for each lower layer that shows through now
		// (a layer that shows through below is one that shows through
		// here), and one more for a file read under it. A tree that is deep
		// in every layer would otherwise use up the descriptors of the
		// process, and the walk would end as a failure, with the changes
		// that followed it unseen, for whatever a sandbox chose to build.
		skipped = receipt.SkipTooDeep
		w.reason(receipt.DiffReasonDepth)
	default:
		w.hook("dir", p)
		// O_NOFOLLOW with O_DIRECTORY: a link put there since the name was
		// examined is refused, not followed.
		var err error
		fd, err = openat(d.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK)
		if err != nil {
			skipped = receipt.SkipUnreadable
			w.unopenable(p, err)
			break
		}
		w.opened()
		defer w.close(fd)
		// The entry describes the directory that was opened.
		var opened unix.Stat_t
		if err := unix.Fstat(fd, &opened); err != nil {
			skipped = receipt.SkipUnreadable
			w.unopenable(p, err)
			break
		}
		st = &opened
	}

	child := &level{fd: fd, path: p, depth: d.depth + 1}
	listed := true
	if skipped == "" {
		switch {
		case !low.present || low.st.Mode&unix.S_IFMT != unix.S_IFDIR:
			// New, or in the place of something that was not a directory:
			// nothing of the lower layers shows through, whatever marks the
			// directory carries.
		default:
			opaque, err := w.opaque(fd)
			if err != nil {
				w.fail(fmt.Errorf("diff: read the opaque mark of directory %q of the upper layer: %w", p, err))
				return
			}
			if opaque {
				op = receipt.OpOpaque
				break
			}
			lowers, err := w.descend(d, name)
			defer func() {
				for _, lfd := range lowers {
					w.close(lfd)
				}
			}()
			if err != nil {
				// The lower layers cannot be read here: the label of what is
				// inside cannot be told. The directory is listed as it is,
				// and the walk goes on beside it.
				skipped = receipt.SkipUnreadable
				w.unopenable(p, err)
				break
			}
			child.lowers = lowers
			listed = dirChanged(st, &low.st)
		}
	}
	if skipped != "" {
		// A directory that is not entered is always listed, also one the
		// lower layers hold: what is inside it was not seen, and that must
		// not go unsaid.
		w.partial = true
		w.count(op)
		if w.listing() {
			e := w.entry(p, op, receipt.TypeDir, st)
			e.Skipped = skipped
			w.list(e)
		}
		return
	}
	if listed {
		w.count(op)
		if w.listing() {
			e := w.entry(p, op, receipt.TypeDir, st)
			w.setXattrs(&e, fd)
			w.list(e)
		}
	}
	w.walkDir(child)
}

// lookup asks the lower layers that show through in d for one name, the way
// overlayfs does: from the top, the first layer that has the name answers.
// A whiteout there means the name is absent, whatever the layers beneath
// hold. It returns false when the walk had to stop.
func (w *walker) lookup(d *level, name string) (lowerHit, bool) {
	for _, lfd := range d.lowers {
		var st unix.Stat_t
		err := unix.Fstatat(lfd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		switch {
		case err == nil && isWhiteout(&st):
			return lowerHit{}, true
		case err == nil:
			return lowerHit{present: true, st: st}, true
		case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENAMETOOLONG):
			continue
		default:
			w.fail(fmt.Errorf("diff: look up %q in a lower layer: %w", d.join(name), err))
			return lowerHit{}, false
		}
	}
	return lowerHit{}, true
}

// descend opens directory name in each lower layer of d that overlayfs
// merges into it. From the top: a layer without the name is passed over; a
// layer where the name is a directory joins the list; a layer where it is a
// whiteout or anything else that is not a directory hides every layer
// beneath it, and so does a directory marked opaque, which is the last to
// join. The caller closes what is returned, also when the error is not nil.
//
// An error means a lower layer holds the directory and it cannot be read
// (no permission, no descriptor, a failing disk) or its opaque mark cannot.
// It is not the sandbox's to cause by the layers' content alone, but a
// sandbox that can pick a path that the upper layer and a lower layer share
// can make this happen again at every command while the layer stays below,
// so the caller does not end the walk on it: see unopenable.
func (w *walker) descend(d *level, name string) ([]int, error) {
	var lowers []int
	for _, lfd := range d.lowers {
		fd, err := openat(lfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK)
		switch {
		case err == nil:
		case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENAMETOOLONG):
			continue
		case errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
			return lowers, nil
		default:
			return lowers, fmt.Errorf("open it in a lower layer: %w", err)
		}
		w.opened()
		lowers = append(lowers, fd)
		opaque, err := w.opaque(fd)
		if err != nil {
			return lowers, fmt.Errorf("read its opaque mark in a lower layer: %w", err)
		}
		if opaque {
			return lowers, nil
		}
	}
	return lowers, nil
}

// opaque reports whether the open directory carries the mark that makes
// overlayfs ignore the lower layers beneath it. Like the kernel, it reads
// one byte and takes "y" for yes and any other value, one that does not fit
// the byte included, for no. Unlike the kernel, which reads the mark with
// the privilege of the mount, it also takes an error for an answer: a
// directory that cannot be asked is not one that has no mark, and a guess
// would be signed. Only "no such attribute" and "no attributes here" are
// the answer "no".
//
// Invariant: only the trusted namespace is read. The layers are never
// mounted with userxattr, so overlayfs does not look at user.overlay.opaque,
// and a program in the sandbox can set that attribute on any directory it
// owns; it cannot set a trusted one. Reading the user namespace here would
// let the sandbox write an "opaque" entry into a signed record.
//
// The reader must hold CAP_SYS_ADMIN: without it the kernel does not say
// that the trusted namespace is closed, it says that the attribute does not
// exist, and every opaque directory would read as an ordinary one. No code
// here can tell the two apart, so the caller proves the privilege once, with
// CheckTrustedXattrs, before it relies on a diff.
func (w *walker) opaque(fd int) (bool, error) {
	var value [1]byte
	n, err := w.xattrs.Get(fd, opaqueMark, value[:])
	switch {
	case err == nil:
		return n == 1 && value[0] == 'y', nil
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.ERANGE):
		return false, nil
	}
	return false, err
}

// dirChanged reports whether an upper directory shows another mode or owner
// than the lower directory overlayfs would otherwise take them from.
func dirChanged(upper, lower *unix.Stat_t) bool {
	return upper.Mode&0o7777 != lower.Mode&0o7777 || upper.Uid != lower.Uid || upper.Gid != lower.Gid
}

// isWhiteout reports whether st is how overlayfs records a deletion: a
// character device with device number 0:0.
func isWhiteout(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFCHR && st.Rdev == 0
}

// kindOf names the type of a file from its mode.
func kindOf(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return receipt.TypeFile
	case unix.S_IFDIR:
		return receipt.TypeDir
	case unix.S_IFLNK:
		return receipt.TypeSymlink
	}
	return receipt.TypeOther
}

// owner maps an id of the host to the id the sandbox sees.
//
// Invariant: an id outside the range of the sandbox is never shifted into
// it. It is recorded as the overflow id, which is what a process in the
// sandbox is shown for it; a file of the host's root that turned up in the
// layer must not read as a file of the sandbox's root.
func owner(base, host uint32) uint32 {
	if host < base || host-base >= idCount {
		return overflowID
	}
	return host - base
}

// entry builds the part of an entry that every kind shares. A nil st leaves
// the attributes at zero: nothing is known of them, or, for a deletion,
// there are none.
func (w *walker) entry(path, op, typ string, st *unix.Stat_t) receipt.DiffEntryV2 {
	e := receipt.DiffEntryV2{Op: op, Type: typ, Xattrs: []string{}}
	e.Path, e.PathEscaped = receipt.EscapeName(path)
	if st != nil {
		w.describe(&e, st)
	}
	return e
}

func (w *walker) describe(e *receipt.DiffEntryV2, st *unix.Stat_t) {
	e.Mode = st.Mode & 0o7777
	e.UID = owner(w.in.IDBase, st.Uid)
	e.GID = owner(w.in.IDBase, st.Gid)
	e.Nlink = 0
	if e.Type != receipt.TypeDir {
		e.Nlink = uint32(min(uint64(st.Nlink), math.MaxUint32)) //nolint:unconvert // st.Nlink is a uint32 on arm64 and a uint64 on amd64
	}
}

// count records one entry, listed or not.
func (w *walker) count(op string) {
	switch op {
	case receipt.OpAdd:
		w.counts.Added++
	case receipt.OpModify:
		w.counts.Modified++
	case receipt.OpDelete:
		w.counts.Deleted++
	case receipt.OpOpaque:
		w.counts.Opaque++
	}
}

// listing reports whether one more entry may be listed. It is asked before
// anything is read for the entry, so that past the budget an entry costs a
// stat and no more.
func (w *walker) listing() bool {
	if w.countOnly {
		return false
	}
	if int64(len(w.out)) >= w.b.Entries {
		w.reason(receipt.DiffReasonEntries)
		w.countOnly = true
		return false
	}
	return true
}

// list appends an entry, unless the list would outgrow its size budget.
func (w *walker) list(e receipt.DiffEntryV2) {
	size := encodedSize(e)
	if w.encoded == 0 {
		size += 2 // the brackets of the list
	}
	if w.encoded+size > w.b.Bytes {
		w.reason(receipt.DiffReasonBytes)
		w.countOnly = true
		return
	}
	w.encoded += size
	w.out = append(w.out, e)
}

// encodedSize is what an entry adds to the encoded list: its JSON form, the
// comma, and room for the sequence number it is stamped with later.
func encodedSize(e receipt.DiffEntryV2) int64 {
	b, err := json.Marshal(e)
	if err != nil {
		// Cannot happen for this struct; an entry that could not be
		// encoded is one that fits no budget.
		return math.MaxInt32
	}
	return int64(len(b)) + 1 + stampRoom
}

// readLink records the target of a link as it is written. The target is
// never resolved.
func (w *walker) readLink(d *level, name string, e *receipt.DiffEntryV2) {
	if w.link == nil {
		w.link = make([]byte, unix.PathMax+1)
	}
	n, err := unix.Readlinkat(d.fd, name, w.link)
	if err != nil || n >= len(w.link) {
		e.Skipped = receipt.SkipUnreadable
		return
	}
	e.Target, e.TargetEscaped = receipt.EscapeName(string(w.link[:n]))
}

// fromCache completes the entry of a regular file from what an earlier walk
// read of it, without opening the file, and reports whether it could. st is
// the file as the walk just found it; HashCache.lookup says why an equal
// key means equal content.
//
// A file over a hashing budget is not looked up: its entry is the same
// whatever the cache holds, and the result of a walk never depends on what
// earlier walks happened to remember. For the same reason a hash from the
// cache is charged to the budget like one that was computed.
func (w *walker) fromCache(e *receipt.DiffEntryV2, st *unix.Stat_t) bool {
	if st.Size > w.b.FileBytes || st.Size > max(w.b.HashBytes-w.hashed, 0) {
		return false
	}
	c, ok := w.cache.lookup(keyOf(st))
	if !ok {
		return false
	}
	w.hashed += st.Size
	w.stats.CacheHits++
	e.SHA256 = hex.EncodeToString(c.sum[:])
	if c.attrs != "" {
		e.Xattrs = strings.Split(strings.TrimSuffix(c.attrs, "\x00"), "\x00")
		e.XattrsEscaped = c.attrsEscaped
	}
	return true
}

// readFile opens a regular file and records its hash, within the hashing
// budgets.
//
// The name was a regular file when it was examined. O_NOFOLLOW refuses a
// link put there since, O_NONBLOCK keeps a FIFO from blocking the open, and
// the descriptor is checked again before anything is read: only a regular
// file is ever read. The size is compared with the budgets before the first
// read, so that a sparse file of any apparent size costs nothing.
func (w *walker) readFile(d *level, name, path string, e *receipt.DiffEntryV2) {
	w.hook("file", path)
	fd, err := openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		e.Skipped = receipt.SkipUnreadable
		return
	}
	w.opened()
	defer w.close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		e.Skipped = receipt.SkipUnreadable
		return
	}
	// From here the entry describes the file that was opened.
	w.describe(e, &st)
	e.Size = st.Size
	attrsWhole := w.setXattrs(e, fd)

	if st.Size > w.b.FileBytes {
		e.Skipped = receipt.SkipTooLarge
		w.reason(receipt.DiffReasonHashBudget)
		return
	}
	// Clamped at zero: a budget that was overrun must not make an empty
	// file look too large.
	room := max(w.b.HashBytes-w.hashed, 0)
	if st.Size > room {
		e.Skipped = receipt.SkipHashBudget
		w.reason(receipt.DiffReasonHashBudget)
		return
	}

	key := keyOf(&st)
	if w.chunk == nil {
		w.chunk = make([]byte, hashChunk)
	}
	began := w.cache.clock()
	limit := min(w.b.FileBytes, room)
	h := sha256.New()
	var n int64
	w.stats.FilesHashed++
	for {
		if err := w.ctx.Err(); err != nil {
			w.cancel(err)
			return
		}
		m, err := read(fd, w.chunk)
		if err != nil {
			w.hashed += n
			e.Skipped = receipt.SkipUnreadable
			return
		}
		if m == 0 {
			break
		}
		n += int64(m)
		w.stats.BytesHashed += int64(m)
		if n > limit {
			// The file grew past a budget while it was read.
			w.hashed += limit
			e.Skipped = receipt.SkipHashBudget
			if n > w.b.FileBytes {
				e.Skipped = receipt.SkipTooLarge
			}
			w.reason(receipt.DiffReasonHashBudget)
			return
		}
		h.Write(w.chunk[:m])
	}
	w.hashed += n
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	e.Size = n
	e.SHA256 = hex.EncodeToString(sum[:])

	// Remembered only if the file is still, by every field of the key, the
	// one that was opened: what was read, content and attribute names, is
	// then what the key names.
	var after unix.Stat_t
	if attrsWhole && n == st.Size && unix.Fstat(fd, &after) == nil && keyOf(&after) == key {
		v := cached{sum: sum, attrsEscaped: e.XattrsEscaped}
		for _, name := range e.Xattrs {
			v.attrs += name + "\x00"
		}
		w.cache.store(key, v, began)
	}
}

func openat(dirfd int, name string, flags int) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, name, flags|unix.O_CLOEXEC, 0)
		if !errors.Is(err, unix.EINTR) {
			return fd, err
		}
	}
}

func read(fd int, p []byte) (int, error) {
	for {
		n, err := unix.Read(fd, p)
		if !errors.Is(err, unix.EINTR) {
			return max(n, 0), err
		}
	}
}

func readDirent(fd int, buf []byte) (int, error) {
	for {
		n, err := unix.ReadDirent(fd, buf)
		if !errors.Is(err, unix.EINTR) {
			return max(n, 0), err
		}
	}
}
