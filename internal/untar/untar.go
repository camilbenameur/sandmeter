// Package untar unpacks a tar archive that nobody vouches for into a
// directory: the layer of an image that a registry sent, and the tree of a
// project that a client packed.
//
// The archive is untrusted input. Every write goes through an os.Root opened
// on the destination, so a name or a symlink inside the archive cannot make
// the extractor touch anything outside it.
//
// # What an archive can cost
//
// An extraction is bounded in what it writes and in what it remembers. The
// bytes of file content, the number of entries, the depth of a path and the
// length of a name each have a cap, and going over one is an error
// (ErrLimit), never a silent truncation. Every header counts as an entry,
// whether or not it creates anything: an archive of a million empty files
// costs a million inodes and no bytes.
//
// What the extractor keeps in memory does not grow with the archive either,
// apart from one record per directory, which it needs because a directory
// takes its final mode and time only once everything inside it is written.
// The names of those records are bounded as a whole. The lists of names in
// Stats keep the first MaxNames of each kind and exact counts.
//
// The caps bound what is written, not what is read: a caller that reads from
// a stranger bounds the stream itself.
package untar

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// WhiteoutMode selects what extraction does with OCI whiteout entries.
type WhiteoutMode int

const (
	// WhiteoutOverlay creates what overlayfs expects: a character device 0:0
	// for a deleted name and the trusted.overlay.opaque xattr for an opaque
	// directory. Both need root (CAP_MKNOD, CAP_SYS_ADMIN).
	WhiteoutOverlay WhiteoutMode = iota
	// WhiteoutRecord creates nothing and counts the whiteouts in the returned
	// stats. It works without privileges and is meant for tests and callers
	// that apply the deletions another way.
	WhiteoutRecord
)

// The caps that apply when the matching field of Options is zero.
const (
	// DefaultMaxBytes caps the bytes of file content of one archive.
	DefaultMaxBytes int64 = 8 << 30
	// DefaultMaxEntries caps the number of entries of one archive.
	DefaultMaxEntries = 1_000_000
	// DefaultMaxDepth caps the number of components of a path.
	DefaultMaxDepth = 256
	// DefaultMaxNameLen caps the length of one component of a path, in bytes.
	DefaultMaxNameLen = 255
	// DefaultMaxPathLen caps the length of a whole path, in bytes.
	DefaultMaxPathLen = 4096
)

// MaxNames is how many names each list of Stats keeps. The counts beside the
// lists are exact.
const MaxNames = 100

// maxKeptNameBytes bounds the names the extractor remembers until the end of
// an archive: those of the directories whose mode and time it still has to
// set, and of the directories the archive removed again. An archive within
// the entry cap whose names are of ordinary length stays far below it; one
// made of a million directories with four-kilobyte names does not get to
// hold four gigabytes of memory.
const maxKeptNameBytes = 64 << 20

const (
	opaqueMarker   = ".wh..wh..opq"
	whiteoutPrefix = ".wh."
	// aufsPrefix covers aufs bookkeeping entries such as .wh..wh.plnk.
	aufsPrefix  = ".wh..wh."
	opaqueXattr = "trusted.overlay.opaque"
	keptModes   = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky
)

// ErrLimit is the error of an archive that goes over one of the caps,
// wrapped with the cap and its value.
var ErrLimit = errors.New("limit exceeded")

// errNUL is returned for tar names that contain a NUL byte.
var errNUL = errors.New("name contains NUL")

// The reasons an entry is skipped: the keys of Stats.Skipped.
const (
	// SkipEscape: the name climbs above the destination.
	SkipEscape = "escapes"
	// SkipRoot: an entry that is not a directory names the destination
	// itself.
	SkipRoot = "root"
	// SkipSpecial: a device or a FIFO. A sandbox gets a /dev of its own.
	SkipSpecial = "special"
	// SkipType: a type of entry that tar defines and nothing extracts.
	SkipType = "type"
	// SkipAufs: a bookkeeping entry of the aufs storage driver.
	SkipAufs = "aufs"
	// SkipWhiteout: a whiteout whose name designates no entry.
	SkipWhiteout = "whiteout"
	// SkipLinkTarget: a hard link whose target climbs above the destination.
	SkipLinkTarget = "link-target"
)

// Options tunes Extract.
type Options struct {
	// IDShift is added to every uid and gid. It is applied only when the
	// process runs as root; otherwise ownership is left alone.
	IDShift uint32
	// Whiteouts selects how whiteouts are materialized.
	Whiteouts WhiteoutMode
	// MaxBytes caps the total size of regular file content. Zero means
	// DefaultMaxBytes.
	MaxBytes int64
	// MaxEntries caps the number of entries: every header of the archive
	// counts, whatever its type and whether or not it is extracted. Zero
	// means DefaultMaxEntries.
	MaxEntries int
	// MaxDepth caps the number of components of a path. Zero means
	// DefaultMaxDepth.
	MaxDepth int
	// MaxNameLen and MaxPathLen cap the length in bytes of one component of
	// a path and of the whole path. Zero means DefaultMaxNameLen and
	// DefaultMaxPathLen.
	MaxNameLen int
	MaxPathLen int
}

// Skip counts the entries skipped for one reason.
type Skip struct {
	// Count is the number of entries.
	Count int
	// Names holds the first MaxNames of them, each cut to a length fit for a
	// message.
	Names []string
}

// Stats counts what one extraction did.
type Stats struct {
	// Entries is the number of headers read.
	Entries   int
	Files     int
	Dirs      int
	Symlinks  int
	Hardlinks int
	Whiteouts int
	Opaques   int
	// Skipped holds the entries that were not extracted, by reason: one of
	// the Skip constants.
	Skipped map[string]Skip
	// WhiteoutPaths and OpaquePaths list, relative to the destination, the
	// first MaxNames deleted names and opaque directories seen. They are
	// filled in both modes.
	WhiteoutPaths []string
	OpaquePaths   []string
	// Sparse counts the entries stored as sparse files. They are extracted
	// as ordinary files, holes filled, and count for their full size.
	Sparse int
	// Xattrs counts the extended attributes the archive carried. None is
	// applied: see Extract.
	Xattrs int
	// OwnershipSkipped is true when ownership was not applied because the
	// process is not root.
	OwnershipSkipped bool
	// Bytes is the total regular file content written.
	Bytes int64
}

// SkippedTotal returns the number of entries that were not extracted.
func (s Stats) SkippedTotal() int {
	n := 0
	for _, sk := range s.Skipped {
		n += sk.Count
	}
	return n
}

// dirMeta is what a directory entry asked for, kept until the end.
type dirMeta struct {
	mode  os.FileMode
	uid   int
	gid   int
	mtime time.Time
	// seq orders the record against the removals of the archive.
	seq uint64
}

type extractor struct {
	ctx      context.Context
	root     *os.Root
	opt      Options
	maxBytes int64
	maxEntry int
	maxDepth int
	maxName  int
	maxPath  int
	isRoot   bool
	stats    Stats
	// dirs holds one record per directory entry, by path. removed holds, for
	// each directory the archive removed again, when it last did: a record
	// older than the removal of its directory, or of a directory above it,
	// describes something that is gone. kept is the length of all the names
	// in both maps.
	dirs    map[string]dirMeta
	removed map[string]uint64
	kept    int
	maxKept int
	seq     uint64
	buf     []byte
}

// Extract unpacks the uncompressed tar r into the existing directory dst.
// It stops at the first error and when ctx is done; what was written by
// then stays, and is the caller's to remove.
//
// The destination must be the extractor's alone for the duration: nothing
// else creates, renames or removes anything in it.
//
// Entries that tar can carry and Extract never creates are skipped and
// counted by reason in Stats.Skipped: devices and FIFOs, names that climb
// above the destination, bookkeeping of other storage drivers.
//
// Extended attributes are never applied, and Stats.Xattrs says how many the
// archive carried. That includes file capabilities (security.capability),
// on purpose: every command of a sandbox runs with no_new_privs, under which
// the kernel ignores them, so keeping them would store a privilege that can
// never take effect. It also keeps an archive from planting an attribute of
// the overlay filesystem's own namespace.
func Extract(ctx context.Context, r io.Reader, dst string, opt Options) (Stats, error) {
	return extract(ctx, r, dst, opt, maxKeptNameBytes)
}

// extract is Extract with the bound on remembered names as a parameter, for
// the tests.
func extract(ctx context.Context, r io.Reader, dst string, opt Options, maxKept int) (Stats, error) {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return Stats{}, fmt.Errorf("open the destination: %w", err)
	}
	defer root.Close()

	e := &extractor{
		ctx:      ctx,
		root:     root,
		opt:      opt,
		maxBytes: opt.MaxBytes,
		maxEntry: opt.MaxEntries,
		maxDepth: opt.MaxDepth,
		maxName:  opt.MaxNameLen,
		maxPath:  opt.MaxPathLen,
		isRoot:   os.Geteuid() == 0,
		dirs:     map[string]dirMeta{},
		removed:  map[string]uint64{},
		maxKept:  maxKept,
		buf:      make([]byte, 64<<10),
	}
	if e.maxBytes <= 0 {
		e.maxBytes = DefaultMaxBytes
	}
	if e.maxEntry <= 0 {
		e.maxEntry = DefaultMaxEntries
	}
	if e.maxDepth <= 0 {
		e.maxDepth = DefaultMaxDepth
	}
	if e.maxName <= 0 {
		e.maxName = DefaultMaxNameLen
	}
	if e.maxPath <= 0 {
		e.maxPath = DefaultMaxPathLen
	}
	e.stats.OwnershipSkipped = !e.isRoot

	// The destination is often a 0700 temp dir; the layer root must be
	// traversable by the container's non-root users.
	if err := root.Chmod(".", 0o755); err != nil {
		return e.stats, fmt.Errorf("chmod the destination: %w", err)
	}

	tr := tar.NewReader(r)
	for {
		// Invariant: a cancelled extraction stops at the next entry, and
		// inside a file at the next block (see copyBody).
		if err := ctx.Err(); err != nil {
			return e.stats, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return e.stats, fmt.Errorf("read tar: %w", err)
		}
		// Invariant: every header counts against the cap, before anything
		// is done with it. An entry that is skipped, or that replaces an
		// earlier one, costs the archive as much as one that adds a file.
		e.stats.Entries++
		if e.stats.Entries > e.maxEntry {
			return e.stats, fmt.Errorf("the archive holds more than %d entries: %w", e.maxEntry, ErrLimit)
		}
		if err := e.entry(hdr, tr); err != nil {
			return e.stats, fmt.Errorf("extract %s: %w", quote(hdr.Name), err)
		}
	}
	if err := e.finish(); err != nil {
		return e.stats, err
	}
	return e.stats, nil
}

// quote returns name as it goes into a message or a list: quoted when it
// holds anything but printable ASCII, and cut when it is long. A name comes
// from the archive and can be a megabyte of anything.
func quote(name string) string {
	const max = 256
	cut := ""
	if len(name) > max {
		name, cut = name[:max], "..."
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return fmt.Sprintf("%q", name) + cut
		}
	}
	return name + cut
}

func (e *extractor) skip(name, reason string) {
	if e.stats.Skipped == nil {
		e.stats.Skipped = map[string]Skip{}
	}
	sk := e.stats.Skipped[reason]
	sk.Count++
	if len(sk.Names) < MaxNames {
		sk.Names = append(sk.Names, quote(name))
	}
	e.stats.Skipped[reason] = sk
}

// cleanName turns a tar name into a path relative to the destination.
// Absolute names become relative; names that climb above the destination
// are rejected.
func cleanName(name string) (string, error) {
	if strings.IndexByte(name, 0) >= 0 {
		return "", errNUL
	}
	c := path.Clean(strings.TrimLeft(name, "/"))
	if c == ".." || strings.HasPrefix(c, "../") {
		return "", errors.New("path escapes the destination")
	}
	return c, nil
}

// checkName holds a cleaned name to the caps on depth and length.
func (e *extractor) checkName(name string) error {
	if len(name) > e.maxPath {
		return fmt.Errorf("the path is %d bytes long, more than %d: %w", len(name), e.maxPath, ErrLimit)
	}
	depth := 0
	for rest := name; rest != ""; {
		c, tail, _ := strings.Cut(rest, "/")
		rest = tail
		depth++
		if len(c) > e.maxName {
			return fmt.Errorf("a component of the path is %d bytes long, more than %d: %w", len(c), e.maxName, ErrLimit)
		}
	}
	if depth > e.maxDepth {
		return fmt.Errorf("the path has %d components, more than %d: %w", depth, e.maxDepth, ErrLimit)
	}
	return nil
}

// isSparse reports whether the entry was stored as a sparse file, in the old
// GNU form or in the PAX one. archive/tar expands both while reading: the
// body it hands over has the holes filled and the header the full size.
func isSparse(hdr *tar.Header) bool {
	if hdr.Typeflag == tar.TypeGNUSparse {
		return true
	}
	for k := range hdr.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return true
		}
	}
	return false
}

// xattrs counts the extended attributes a header carries.
func xattrs(hdr *tar.Header) int {
	n := 0
	for k := range hdr.PAXRecords {
		if strings.HasPrefix(k, "SCHILY.xattr.") || strings.HasPrefix(k, "LIBARCHIVE.xattr.") {
			n++
		}
	}
	return n
}

func (e *extractor) entry(hdr *tar.Header, body io.Reader) error {
	if strings.IndexByte(hdr.Linkname, 0) >= 0 {
		return errNUL
	}
	if hdr.Typeflag == tar.TypeXGlobalHeader {
		return nil
	}
	name, err := cleanName(hdr.Name)
	if errors.Is(err, errNUL) {
		return err
	}
	if err != nil {
		e.skip(hdr.Name, SkipEscape)
		return nil
	}
	if err := e.checkName(name); err != nil {
		return err
	}
	if name == "." && hdr.Typeflag != tar.TypeDir {
		// Replacing the destination itself is meaningless and would make
		// RemoveAll fail on ".".
		e.skip(hdr.Name, SkipRoot)
		return nil
	}
	e.stats.Xattrs += xattrs(hdr)
	if name != "." {
		if handled, err := e.whiteout(name, hdr); handled || err != nil {
			return err
		}
		if err := e.root.MkdirAll(path.Dir(name), 0o755); err != nil {
			return fmt.Errorf("create parents: %w", err)
		}
	}

	switch hdr.Typeflag {
	case tar.TypeDir:
		return e.dir(name, hdr)
	case tar.TypeReg, tar.TypeCont, tar.TypeGNUSparse:
		if isSparse(hdr) {
			e.stats.Sparse++
		}
		return e.file(name, hdr, body)
	case tar.TypeSymlink:
		return e.symlink(name, hdr)
	case tar.TypeLink:
		return e.hardlink(name, hdr)
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		e.skip(name, SkipSpecial)
	default:
		e.skip(name, SkipType)
	}
	return nil
}

// whiteout handles ".wh." entries and reports whether hdr was one.
func (e *extractor) whiteout(name string, hdr *tar.Header) (bool, error) {
	dir, base := path.Dir(name), path.Base(name)
	if !strings.HasPrefix(base, whiteoutPrefix) {
		return false, nil
	}
	if base == opaqueMarker {
		return true, e.opaque(dir)
	}
	if strings.HasPrefix(base, aufsPrefix) {
		e.skip(name, SkipAufs)
		return true, nil
	}
	victim := strings.TrimPrefix(base, whiteoutPrefix)
	if victim == "" || victim == "." || victim == ".." {
		// Would resolve to the directory itself or its parent.
		e.skip(name, SkipWhiteout)
		return true, nil
	}
	target := path.Join(dir, victim)
	return true, e.whiteoutName(dir, target, hdr)
}

func (e *extractor) opaque(dir string) error {
	if err := e.root.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create opaque dir: %w", err)
	}
	e.stats.Opaques++
	if len(e.stats.OpaquePaths) < MaxNames {
		e.stats.OpaquePaths = append(e.stats.OpaquePaths, dir)
	}
	if e.opt.Whiteouts != WhiteoutOverlay {
		return nil
	}
	// The xattr API has no root-relative form, so go through a descriptor
	// that os.Root resolved for us.
	f, err := e.root.Open(dir)
	if err != nil {
		return fmt.Errorf("open opaque dir: %w", err)
	}
	defer f.Close()
	if err := unix.Fsetxattr(int(f.Fd()), opaqueXattr, []byte("y"), 0); err != nil {
		return fmt.Errorf("set opaque xattr: %w", err)
	}
	return nil
}

func (e *extractor) whiteoutName(dir, target string, hdr *tar.Header) error {
	if err := e.root.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create whiteout parent: %w", err)
	}
	// A whiteout hides lower layers; anything this layer already put there
	// must go as well.
	if err := e.remove(target); err != nil {
		return fmt.Errorf("remove whited-out entry: %w", err)
	}
	e.stats.Whiteouts++
	if len(e.stats.WhiteoutPaths) < MaxNames {
		e.stats.WhiteoutPaths = append(e.stats.WhiteoutPaths, target)
	}
	if e.opt.Whiteouts != WhiteoutOverlay {
		return nil
	}
	parent, err := e.root.Open(dir)
	if err != nil {
		return fmt.Errorf("open whiteout parent: %w", err)
	}
	defer parent.Close()
	if err := unix.Mknodat(int(parent.Fd()), path.Base(target), unix.S_IFCHR, 0); err != nil {
		return fmt.Errorf("create whiteout device: %w", err)
	}
	return e.chown(target, hdr)
}

// replace removes an existing entry that cannot be overwritten in place.
func (e *extractor) replace(name string, keepDir bool) error {
	fi, err := e.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if keepDir && fi.IsDir() {
		return nil
	}
	return e.remove(name)
}

// remove removes name and everything below it, and notes when, so that the
// directory records made before never apply to what takes its place.
func (e *extractor) remove(name string) error {
	fi, err := e.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := e.root.RemoveAll(name); err != nil {
		return err
	}
	if !fi.IsDir() {
		return nil
	}
	if _, known := e.removed[name]; !known {
		if err := e.keep(name); err != nil {
			return err
		}
	}
	e.seq++
	e.removed[name] = e.seq
	return nil
}

// keep charges one remembered name to the bound on what is kept in memory.
func (e *extractor) keep(name string) error {
	e.kept += len(name)
	if e.kept > e.maxKept {
		return fmt.Errorf("the names of the directories of the archive take more than %d bytes: %w", e.maxKept, ErrLimit)
	}
	return nil
}

func (e *extractor) ids(hdr *tar.Header) (uid, gid int, err error) {
	u := int64(hdr.Uid) + int64(e.opt.IDShift)
	g := int64(hdr.Gid) + int64(e.opt.IDShift)
	// 2^32-1 is the "no id" value for chown.
	if hdr.Uid < 0 || hdr.Gid < 0 || u >= 1<<32-1 || g >= 1<<32-1 {
		return 0, 0, fmt.Errorf("uid/gid %d/%d out of range after shift %d", hdr.Uid, hdr.Gid, e.opt.IDShift)
	}
	return int(u), int(g), nil
}

func (e *extractor) chown(name string, hdr *tar.Header) error {
	if !e.isRoot {
		return nil
	}
	uid, gid, err := e.ids(hdr)
	if err != nil {
		return err
	}
	if err := e.root.Lchown(name, uid, gid); err != nil {
		return fmt.Errorf("chown: %w", err)
	}
	return nil
}

func (e *extractor) dir(name string, hdr *tar.Header) error {
	if name != "." {
		if err := e.replace(name, true); err != nil {
			return err
		}
		if err := e.root.MkdirAll(name, 0o755); err != nil {
			return fmt.Errorf("mkdir: %w", err)
		}
	}
	uid, gid, err := e.ids(hdr)
	if err != nil {
		return err
	}
	// Mode, owner and time are applied in finish, children first, so a
	// read-only directory does not block its own contents.
	if _, known := e.dirs[name]; !known {
		if err := e.keep(name); err != nil {
			return err
		}
	}
	e.seq++
	e.dirs[name] = dirMeta{
		mode: hdr.FileInfo().Mode() & keptModes,
		uid:  uid, gid: gid, mtime: hdr.ModTime, seq: e.seq,
	}
	e.stats.Dirs++
	return nil
}

func (e *extractor) file(name string, hdr *tar.Header, body io.Reader) error {
	if hdr.Size < 0 || hdr.Size > e.maxBytes-e.stats.Bytes {
		return fmt.Errorf("the archive holds more than %d bytes of file content: %w", e.maxBytes, ErrLimit)
	}
	if err := e.replace(name, false); err != nil {
		return err
	}
	f, err := e.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	err = e.copyBody(f, body)
	if err == nil {
		err = e.finishFile(f, hdr)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	e.stats.Files++
	return nil
}

// copyBody writes the body of a file, block by block, and stops when the
// context is done or the cap on bytes is passed.
func (e *extractor) copyBody(f *os.File, body io.Reader) error {
	for {
		if err := e.ctx.Err(); err != nil {
			return err
		}
		n, err := body.Read(e.buf)
		if n > 0 {
			// Invariant: the cap is held on the bytes that are written, not
			// on the size a header announced, so a header that understates
			// its size cannot get around it.
			e.stats.Bytes += int64(n)
			if e.stats.Bytes > e.maxBytes {
				return fmt.Errorf("the archive holds more than %d bytes of file content: %w", e.maxBytes, ErrLimit)
			}
			if _, werr := f.Write(e.buf[:n]); werr != nil {
				return werr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (e *extractor) finishFile(f *os.File, hdr *tar.Header) error {
	// Range-check ids even when not root so a bad layer fails the same way
	// for every caller.
	uid, gid, err := e.ids(hdr)
	if err != nil {
		return err
	}
	if e.isRoot {
		// chown clears setuid/setgid, so it must come before chmod.
		if err := f.Chown(uid, gid); err != nil {
			return fmt.Errorf("chown: %w", err)
		}
	}
	if err := f.Chmod(hdr.FileInfo().Mode() & keptModes); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	// The time is set on the descriptor, while the file is open: nothing
	// about a file is kept once it is closed. Best effort: timestamps are
	// not part of the security contract.
	_ = setMtime(f, hdr.ModTime)
	return nil
}

// setMtime sets the access and modification time of an open file, as
// futimens(3) does: utimensat(2) on the descriptor with no path.
func setMtime(f *os.File, t time.Time) error {
	if t.IsZero() {
		return nil
	}
	ts, err := unix.TimeToTimespec(t)
	if err != nil {
		return err
	}
	times := [2]unix.Timespec{ts, ts}
	_, _, errno := unix.Syscall6(unix.SYS_UTIMENSAT, f.Fd(), 0, uintptr(unsafe.Pointer(&times[0])), 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func (e *extractor) symlink(name string, hdr *tar.Header) error {
	if err := e.replace(name, false); err != nil {
		return err
	}
	// The target is stored verbatim and never resolved here. A symlink that
	// points outside is harmless until something follows it, and os.Root
	// refuses to follow it for the rest of this extraction.
	if err := e.root.Symlink(hdr.Linkname, name); err != nil {
		return fmt.Errorf("symlink: %w", err)
	}
	if err := e.chown(name, hdr); err != nil {
		return err
	}
	e.stats.Symlinks++
	return nil
}

func (e *extractor) hardlink(name string, hdr *tar.Header) error {
	target, err := cleanName(hdr.Linkname)
	if err != nil {
		e.skip(name, SkipLinkTarget)
		return nil
	}
	if err := e.replace(name, false); err != nil {
		return err
	}
	if err := e.root.Link(target, name); err != nil {
		return fmt.Errorf("hardlink to %s: %w", quote(target), err)
	}
	e.stats.Hardlinks++
	return nil
}

// stale reports whether the record made at seq for the directory name
// describes something the archive removed afterwards: the directory itself
// or one above it.
func (e *extractor) stale(name string, seq uint64) bool {
	if len(e.removed) == 0 {
		return false
	}
	for p := name; ; p = path.Dir(p) {
		if at, ok := e.removed[p]; ok && at > seq {
			return true
		}
		if p == "." || p == "/" {
			return false
		}
	}
}

// finish applies directory metadata, deepest directories first so that a
// restrictive mode on a parent never blocks a child.
func (e *extractor) finish() error {
	names := make([]string, 0, len(e.dirs))
	for name, d := range e.dirs {
		if !e.stale(name, d.seq) {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		di, dj := depth(names[i]), depth(names[j])
		if di != dj {
			return di > dj
		}
		return names[i] < names[j]
	})
	for i, name := range names {
		if i%1024 == 0 {
			if err := e.ctx.Err(); err != nil {
				return err
			}
		}
		d := e.dirs[name]
		if !d.mtime.IsZero() {
			_ = e.root.Chtimes(name, d.mtime, d.mtime)
		}
		if e.isRoot {
			if err := e.root.Lchown(name, d.uid, d.gid); err != nil {
				return fmt.Errorf("chown dir %s: %w", quote(name), err)
			}
		}
		if err := e.root.Chmod(name, d.mode); err != nil {
			return fmt.Errorf("chmod dir %s: %w", quote(name), err)
		}
	}
	return nil
}

func depth(n string) int {
	if n == "." {
		return 0
	}
	return strings.Count(n, "/") + 1
}
