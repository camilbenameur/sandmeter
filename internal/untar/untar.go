// Package untar unpacks a tar archive that nobody vouches for into a
// directory: the layer of an image that a registry sent, and the tree of a
// project that a client packed.
//
// The archive is untrusted input. Every write goes through an os.Root opened
// on the destination, or through one opened inside it, so a name or a
// symlink inside the archive cannot make the extractor touch anything
// outside it.
//
// # What an archive can cost
//
// An extraction is bounded in what it writes and in what it remembers. The
// bytes of file content, the number of entries, the depth of a path and the
// length of a name each have a cap, and going over one is an error
// (ErrLimit), never a silent truncation. Every header counts as an entry,
// whether or not it creates anything, and so does every directory that had
// to be created because the archive named something inside it: an archive
// of a million empty files costs a million inodes and no bytes.
//
// What the extractor keeps in memory does not grow with the archive either,
// apart from one record per directory, which it needs because a directory
// takes its final mode and time only once everything inside it is written.
// The names of those records are bounded as a whole. The lists of names in
// Stats keep the first MaxNames of each kind and exact counts.
//
// The caps bound what is written, not what is read: a caller that reads from
// a stranger bounds the stream itself.
//
// # Whom the files belong to
//
// The ids of an archive are ids inside a sandbox: IDShift is added to each,
// and only IDRange of them exist. An id at or above the range has no place
// in the sandbox; adding the shift to it would name an account of the host.
// Such an id becomes the "nobody" of the range and the entry loses its
// setuid and setgid bits. Directories that the archive does not list but
// needs belong to root of the sandbox, with mode 0755, whatever the umask
// of the process.
//
// # Two kinds of archive
//
// The zero Options extract the layer of an image: the ids and the modes of
// the archive are kept, within the limits above, and names that start with
// ".wh." are whiteouts. The tree of a project is extracted with the options
// that take all of that away: Squash, a ModeMask of 0777, WhiteoutLiteral,
// and the three refusals. Replace applies an archive of changes to a tree
// that an earlier extraction left.
package untar

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// WhiteoutMode selects what extraction does with OCI whiteout entries.
//
// A whiteout speaks about the layers below the archive, never about the
// archive itself: content the same archive puts under a whited-out name is
// kept, in whatever order the two arrive, and a directory there is made
// opaque so that nothing of the lower layers shows through it.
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
	// WhiteoutRefuse makes a whiteout an error (ErrRefused): the archive is
	// not a layer and has no business deleting anything.
	WhiteoutRefuse
	// WhiteoutLiteral gives a name that starts with ".wh." no meaning: it is
	// an ordinary entry. The tree of a project may hold such a file.
	WhiteoutLiteral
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
	// DefaultIDRange is the number of ids of a sandbox.
	DefaultIDRange = 65536
	// DefaultMaxWork caps the work of walking the paths of one archive, in
	// steps: one step is one directory component that the extractor looked
	// at through the root of the destination. About a hundred nanoseconds
	// each, so the cap is some half a minute of one core. An ordinary tree
	// costs a few steps an entry and stays two orders of magnitude below it.
	DefaultMaxWork int64 = 1 << 28
)

// Nobody is the id that an id outside the range is replaced with, when the
// range holds it: the overflow id of the kernel and the "nobody" of every
// distribution.
const Nobody = 65534

// MaxNames is how many names each list of Stats keeps. The counts beside the
// lists are exact.
const MaxNames = 100

// maxKeptNameBytes bounds the names the extractor remembers until the end of
// an archive: those of the directories whose mode and time it still has to
// set, of the directories the archive removed again, and of the names it
// whited out. An archive within the entry cap whose names are of ordinary
// length stays far below it; one made of a million directories with
// four-kilobyte names does not get to hold four gigabytes of memory.
const maxKeptNameBytes = 64 << 20

// maxWalkedBytes bounds the memory of the directories the extractor has
// verified: the length of their names and of their real paths. When it is
// passed the cache starts again; it holds nothing that cannot be found out
// anew.
const maxWalkedBytes = 16 << 20

// maxLinkHops is how many symbolic links one path may go through, as in the
// kernel.
const maxLinkHops = 40

const (
	opaqueMarker   = ".wh..wh..opq"
	whiteoutPrefix = ".wh."
	// aufsPrefix covers aufs bookkeeping entries such as .wh..wh.plnk.
	aufsPrefix  = ".wh..wh."
	opaqueXattr = "trusted.overlay.opaque"
	// allModeBits are the bits of a mode an archive may set.
	allModeBits = 0o7777
	// idBits are setuid and setgid.
	idBits = 0o6000
)

// ErrLimit is the error of an archive that goes over one of the caps,
// wrapped with the cap and its value.
var ErrLimit = errors.New("limit exceeded")

// ErrRefused is the error of an archive that holds something the options
// refuse: a hard link, a sparse entry, a special file, a whiteout.
var ErrRefused = errors.New("refused by the options of this extraction")

// errNUL is returned for tar names that contain a NUL byte.
var errNUL = errors.New("name contains NUL")

// errEscape is returned for a path that leaves the destination through a
// symbolic link.
var errEscape = errors.New("path escapes the destination through a symbolic link")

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

// EntryType says what an Entry is.
type EntryType int

// The types of entries.
const (
	// TypeFile is a regular file.
	TypeFile EntryType = iota + 1
	// TypeDir is a directory.
	TypeDir
	// TypeSymlink is a symbolic link.
	TypeSymlink
	// TypeHardlink is another name of a file extracted earlier.
	TypeHardlink
	// TypeWhiteout is a name deleted from the layers below, and TypeOpaque a
	// directory that hides what the layers below hold under it. Neither is
	// reported by a caller that does not extract a layer.
	TypeWhiteout
	TypeOpaque
)

// Entry is one thing the extraction put in the destination, as Options.OnEntry
// receives it.
type Entry struct {
	// Path is where it is, relative to the destination: clean, without a
	// leading slash, and without a symbolic link among its directories.
	Path string
	// Type says what it is.
	Type EntryType
	// Mode holds the permission bits it was given, with setuid, setgid and
	// sticky as bits 04000, 02000 and 01000. It is 0 for a link, a whiteout
	// and an opaque mark.
	Mode uint32
	// UID and GID are the owner it was given on the host, the shift
	// included. They are applied only when the process is root.
	UID, GID uint32
	// Size is the length of a regular file's content, and 0 otherwise.
	Size int64
	// SHA256 is the digest of a regular file's content as it was written,
	// and zero otherwise.
	SHA256 [sha256.Size]byte
	// Target is the text of a symbolic link, verbatim, or the path of the
	// file a hard link names. It is empty otherwise.
	Target string
	// Implicit is true for a directory that no entry of the archive lists
	// and that was created because something lies inside it.
	Implicit bool
}

// Options tunes Extract.
type Options struct {
	// IDShift is added to every uid and gid. It is applied only when the
	// process runs as root; otherwise ownership is left alone.
	//
	// With a shift of zero a root caller gives the files of the archive to
	// the accounts of the host, root included: that is for a caller that
	// means it, and never for an archive a stranger sent.
	IDShift uint32
	// IDRange is the number of ids that exist behind the shift: an id of the
	// archive at or above it is replaced by Nobody (or by the last id of a
	// smaller range) and the entry loses setuid and setgid. Zero means
	// DefaultIDRange.
	IDRange uint32
	// Squash gives everything one owner, root of the sandbox (IDShift as
	// uid and as gid), whatever the archive says: the ids of a project are
	// those of the machine it was packed on and mean nothing here.
	Squash bool
	// ModeMask selects the bits of a mode that an entry may have: 0777
	// leaves no setuid, setgid or sticky bit. Zero means all twelve bits,
	// 07777.
	ModeMask uint32
	// Whiteouts selects how whiteouts are materialized.
	Whiteouts WhiteoutMode
	// Replace says that the destination already holds a tree and that the
	// archive is a set of changes to it. In every mode an entry replaces
	// what stands under its name, and a file is always a new one, never a
	// write into an existing one. With Replace, a file or a link that
	// stands where an entry needs a directory is replaced by one as well;
	// without it that is an error, since nothing in a single well-formed
	// archive puts a file above another entry.
	Replace bool
	// RefuseHardlinks, RefuseSparse and RefuseSpecial make an error
	// (ErrRefused) of a hard link, of an entry stored as a sparse file, and
	// of a device or a FIFO, which are otherwise extracted, expanded and
	// skipped. A caller that wants nothing left out at all also checks
	// Stats.SkippedTotal.
	RefuseHardlinks bool
	RefuseSparse    bool
	RefuseSpecial   bool
	// Sync makes Extract call syncfs(2) on the destination once everything
	// is written, so that a caller may then record the tree as complete.
	Sync bool
	// MaxBytes caps the total size of regular file content. Zero means
	// DefaultMaxBytes.
	MaxBytes int64
	// MaxEntries caps the number of entries: every header of the archive
	// counts, whatever its type and whether or not it is extracted, and so
	// does every directory created without an entry of its own. Zero means
	// DefaultMaxEntries.
	MaxEntries int
	// MaxDepth caps the number of components of a path. Zero means
	// DefaultMaxDepth.
	MaxDepth int
	// MaxNameLen and MaxPathLen cap the length in bytes of one component of
	// a path and of the whole path. Zero means DefaultMaxNameLen and
	// DefaultMaxPathLen.
	MaxNameLen int
	MaxPathLen int
	// MaxWork caps the work of walking paths: each component that the
	// extractor looks at through the root of the destination, rather than
	// through a directory it already holds, is a step. An archive that
	// leaves the extractor nothing it can reuse from one entry to the next
	// costs a few hundred steps an entry; one that does it a million times
	// goes over the cap (ErrLimit). Zero means DefaultMaxWork.
	MaxWork int64
	// Reserve, when it is set, is called before the extractor creates
	// anything on disk, with the bytes of file content and the number of
	// inodes that it is about to take: the size the header announces for a
	// regular file, which a sparse entry expands to at no cost in the
	// stream, and one inode for every entry, directory created for an entry
	// and whiteout. An error it returns stops the extraction and is
	// returned, wrapped. It is how a caller keeps a floor of free space and
	// inodes, which no cap of this package can know about.
	Reserve func(bytes int64, inodes int) error
	// OnEntry, when it is set, is called once for everything the extraction
	// puts in the destination, in the order of the archive: each entry that
	// was extracted, after it is complete, and each directory created
	// without an entry of its own. A path the archive lists twice is
	// reported twice, and the later report describes what is there. An
	// entry that was skipped is not reported. An error it returns stops the
	// extraction and is returned.
	//
	// With OnEntry set, the content of every regular file is hashed while
	// it is written.
	OnEntry func(Entry) error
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
	// Entries is the number of headers read plus the number of directories
	// created without an entry of their own: what MaxEntries caps.
	Entries   int
	Files     int
	Dirs      int
	Symlinks  int
	Hardlinks int
	// ImplicitDirs counts the directories created without an entry of their
	// own.
	ImplicitDirs int
	Whiteouts    int
	Opaques      int
	// Skipped holds the entries that were not extracted, by reason: one of
	// the Skip constants.
	Skipped map[string]Skip
	// WhiteoutPaths and OpaquePaths list, relative to the destination, the
	// first MaxNames deleted names and opaque directories. They are filled
	// in both modes; a caller that needs every one of them sets OnEntry.
	WhiteoutPaths []string
	OpaquePaths   []string
	// Squashed counts the entries whose owner or group was outside the id
	// range: they belong to Nobody and lost setuid and setgid.
	Squashed int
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
	mode  uint32
	uid   uint32
	gid   uint32
	mtime time.Time
	// seq orders the record against the removals of the archive.
	seq uint64
}

// place is a directory of the destination that entries are being put in.
type place struct {
	// in is the directory as the archive names it, and real the same
	// directory without any symbolic link on the way.
	in, real string
	// root is opened on the directory. It is the extractor's own root for
	// the destination itself.
	root *os.Root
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
	idRange  uint64
	mask     uint32
	isRoot   bool
	stats    Stats
	// places holds the directories that entries were put in last, open,
	// the one of the entry at hand at the end: an archive that goes back
	// and forth between a few directories does not have each of them opened
	// again from the destination.
	places []*place
	// walked remembers the directories that were reached and verified: for
	// each one, as the archive names it, the real path, without a symbolic
	// link on the way. An archive can go back and forth between two
	// directories as deep as the caps allow, so what is known about a
	// directory is kept, not only what the previous entry used. It is
	// forgotten whenever the archive removes a directory or a link, which
	// are the only things that can make it untrue (a file that goes was
	// never on the way), and when it grows past maxWalkedBytes.
	walked      map[string]string
	walkedBytes int
	// work and maxWork count the steps of walking paths (see MaxWork).
	work    int64
	maxWork int64
	// dirs holds one record per directory entry, by real path. removed
	// holds, for each directory the archive removed again, when it last
	// did: a record older than the removal of its directory, or of a
	// directory above it, describes something that is gone. hidden holds
	// the names whose counterpart in the layers below must not show: those
	// a whiteout names and the directories marked opaque; the value is when
	// a directory there was last made opaque, or 0. kept is the length of
	// all the names in the three maps.
	dirs    map[string]dirMeta
	removed map[string]uint64
	hidden  map[string]uint64
	kept    int
	maxKept int
	seq     uint64
	buf     []byte
	hash    hash.Hash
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
// A symbolic link is stored as the archive wrote it and never resolved when
// it is created. When a later entry names something behind a link, the link
// is read the way a process inside the tree would read it: a relative
// target from the directory of the link, an absolute target from the
// destination. A link that leads above the destination is an error.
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
	e := &extractor{
		ctx:      ctx,
		opt:      opt,
		maxBytes: opt.MaxBytes,
		maxEntry: opt.MaxEntries,
		maxDepth: opt.MaxDepth,
		maxName:  opt.MaxNameLen,
		maxPath:  opt.MaxPathLen,
		idRange:  uint64(opt.IDRange),
		isRoot:   os.Geteuid() == 0,
		walked:   map[string]string{},
		maxWork:  opt.MaxWork,
		dirs:     map[string]dirMeta{},
		removed:  map[string]uint64{},
		hidden:   map[string]uint64{},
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
	if e.maxWork <= 0 {
		e.maxWork = DefaultMaxWork
	}
	if e.idRange == 0 {
		e.idRange = DefaultIDRange
	}
	// Invariant: no id this extraction computes is outside
	// [IDShift, IDShift+IDRange), and none is 2^32-1, which chown reads as
	// "leave it alone".
	if uint64(opt.IDShift)+e.idRange > 1<<32-1 {
		return Stats{}, fmt.Errorf("an id shift of %d leaves no room for %d ids below 2^32-1", opt.IDShift, e.idRange)
	}
	e.mask = opt.ModeMask
	if e.mask == 0 {
		e.mask = allModeBits
	}
	if e.mask&^allModeBits != 0 {
		return Stats{}, fmt.Errorf("a mode mask of %#o holds bits that are not mode bits", opt.ModeMask)
	}
	switch opt.Whiteouts {
	case WhiteoutOverlay, WhiteoutRecord, WhiteoutRefuse, WhiteoutLiteral:
	default:
		return Stats{}, fmt.Errorf("unknown whiteout mode %d", opt.Whiteouts)
	}
	if opt.OnEntry != nil {
		e.hash = sha256.New()
	}
	e.stats.OwnershipSkipped = !e.isRoot

	root, err := os.OpenRoot(dst)
	if err != nil {
		return Stats{}, fmt.Errorf("open the destination: %w", err)
	}
	defer root.Close()
	e.root = root
	defer e.leave()

	// The destination is a directory the archive did not have to list: it
	// gets what every such directory gets, here rather than from whoever
	// created it. It is often a 0700 temporary directory, and the root of a
	// layer must be traversable by the users of the sandbox.
	if err := e.own(root, "."); err != nil {
		return e.stats, fmt.Errorf("prepare the destination: %w", err)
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
		if err := e.count(); err != nil {
			return e.stats, err
		}
		if err := e.entry(hdr, tr); err != nil {
			return e.stats, fmt.Errorf("extract %s: %w", quote(hdr.Name), err)
		}
	}
	if err := e.finish(); err != nil {
		return e.stats, err
	}
	if opt.Sync {
		if err := e.sync(); err != nil {
			return e.stats, err
		}
	}
	return e.stats, nil
}

// sync writes the filesystem of the destination to disk.
func (e *extractor) sync() error {
	f, err := e.root.Open(".")
	if err != nil {
		return fmt.Errorf("sync the destination: %w", err)
	}
	defer f.Close()
	if err := unix.Syncfs(int(f.Fd())); err != nil {
		return fmt.Errorf("sync the destination: %w", err)
	}
	return nil
}

// count charges one entry to the cap.
func (e *extractor) count() error {
	e.stats.Entries++
	if e.stats.Entries > e.maxEntry {
		return fmt.Errorf("the archive holds more than %d entries: %w", e.maxEntry, ErrLimit)
	}
	return nil
}

// charge puts the walk of the path p, through the root of the destination,
// on the account of the extraction.
//
// Invariant: the work an archive makes the extractor do in walking paths has
// a cap of its own. The caps on entries and on depth bound the walk of one
// path, and what stops an archive from making every walk start from the
// destination is the cache of verified directories; an archive that
// defeats the cache, by removing a link between two entries, still pays here.
func (e *extractor) charge(p string) error {
	e.work += int64(depth(p)) + 1
	if e.work > e.maxWork {
		return fmt.Errorf("walking the paths of the archive took more than %d steps: %w", e.maxWork, ErrLimit)
	}
	return nil
}

// reserve tells the caller what is about to be created.
func (e *extractor) reserve(bytes int64, inodes int) error {
	if e.opt.Reserve == nil {
		return nil
	}
	if err := e.opt.Reserve(bytes, inodes); err != nil {
		return fmt.Errorf("reserve space: %w", err)
	}
	return nil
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

func (e *extractor) report(en Entry) error {
	if e.opt.OnEntry == nil {
		return nil
	}
	return e.opt.OnEntry(en)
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
	n := 0
	for rest := name; rest != ""; {
		c, tail, _ := strings.Cut(rest, "/")
		rest = tail
		n++
		if len(c) > e.maxName {
			return fmt.Errorf("a component of the path is %d bytes long, more than %d: %w", len(c), e.maxName, ErrLimit)
		}
	}
	if n > e.maxDepth {
		return fmt.Errorf("the path has %d components, more than %d: %w", n, e.maxDepth, ErrLimit)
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

// join joins a directory and a name of the destination, where "." is the
// destination itself.
func join(dir, name string) string {
	if dir == "." {
		return name
	}
	return dir + "/" + name
}

func depth(n string) int {
	if n == "." {
		return 0
	}
	return strings.Count(n, "/") + 1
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
		// A name that escapes the root is not an error of the extraction: the
		// entry is skipped and reported, and the rest of the archive goes on.
		e.skip(hdr.Name, SkipEscape)
		return nil //nolint:nilerr // the refusal is the skip
	}
	if err := e.checkName(name); err != nil {
		return err
	}
	e.stats.Xattrs += xattrs(hdr)
	if name == "." {
		if hdr.Typeflag != tar.TypeDir {
			// Replacing the destination itself is meaningless.
			e.skip(hdr.Name, SkipRoot)
			return nil
		}
		return e.record(".", hdr)
	}

	base := path.Base(name)
	if strings.HasPrefix(base, whiteoutPrefix) && e.opt.Whiteouts != WhiteoutLiteral {
		if e.opt.Whiteouts == WhiteoutRefuse {
			return fmt.Errorf("a whiteout: %w", ErrRefused)
		}
		switch {
		case base == opaqueMarker:
			// The marker stands for the directory it is in.
			p, err := e.enter(path.Dir(name))
			if err != nil {
				return err
			}
			return e.opaque(p.real)
		case strings.HasPrefix(base, aufsPrefix):
			e.skip(name, SkipAufs)
			return nil
		}
		victim := strings.TrimPrefix(base, whiteoutPrefix)
		if victim == "" || victim == "." || victim == ".." {
			// Would resolve to the directory itself or its parent.
			e.skip(name, SkipWhiteout)
			return nil
		}
		p, err := e.enter(path.Dir(name))
		if err != nil {
			return err
		}
		return e.whiteout(p, victim, hdr)
	}

	// Sorted out before anything is created for the entry: an entry that is
	// skipped leaves no directory behind.
	switch hdr.Typeflag {
	case tar.TypeDir, tar.TypeSymlink:
	case tar.TypeReg, tar.TypeCont, tar.TypeGNUSparse:
		if e.opt.RefuseSparse && isSparse(hdr) {
			return fmt.Errorf("a sparse entry: %w", ErrRefused)
		}
	case tar.TypeLink:
		if e.opt.RefuseHardlinks {
			return fmt.Errorf("a hard link: %w", ErrRefused)
		}
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		if e.opt.RefuseSpecial {
			return fmt.Errorf("a device or a FIFO: %w", ErrRefused)
		}
		e.skip(name, SkipSpecial)
		return nil
	default:
		e.skip(name, SkipType)
		return nil
	}

	p, err := e.enter(path.Dir(name))
	if err != nil {
		return err
	}
	full := join(p.real, base)
	// The caps hold on the path that is really created, which a symbolic
	// link on the way can make longer than the name in the archive.
	if full != name {
		if err := e.checkName(full); err != nil {
			return err
		}
	}
	switch hdr.Typeflag {
	case tar.TypeDir:
		return e.dir(p, base, full, hdr)
	case tar.TypeSymlink:
		return e.symlink(p, base, full, hdr)
	case tar.TypeLink:
		return e.hardlink(p, base, full, hdr)
	default:
		if isSparse(hdr) {
			e.stats.Sparse++
		}
		return e.file(p, base, full, hdr, body)
	}
}

// maxPlaces is how many directories the extractor keeps open.
const maxPlaces = 8

// closePlace closes the root of a place, unless it is the destination's.
func (e *extractor) closePlace(p *place) {
	if p.root != e.root {
		p.root.Close()
	}
}

// leave closes the directories that were kept open.
func (e *extractor) leave() {
	for _, p := range e.places {
		e.closePlace(p)
	}
	e.places = nil
}

// enter returns the directory dir of the destination, creating what is
// missing of it, as a place entries can be put in.
//
// Invariant: everything an entry creates, it creates by a name of one
// component in a root opened on its directory, and that directory was
// reached from the root of the destination. Neither step can leave the
// destination, whatever the archive planted on the way.
func (e *extractor) enter(dir string) (*place, error) {
	last := len(e.places) - 1
	for i := last; i >= 0; i-- {
		if p := e.places[i]; p.in == dir {
			copy(e.places[i:], e.places[i+1:])
			e.places[last] = p
			return p, nil
		}
	}
	real, h, err := e.resolve(dir)
	if err != nil {
		return nil, err
	}
	if h == nil {
		h, err = e.open(real)
		if err != nil {
			return nil, err
		}
	}
	p := &place{in: dir, real: real, root: h}
	if len(e.places) >= maxPlaces {
		e.closePlace(e.places[0])
		e.places = append(e.places[:0], e.places[1:]...)
	}
	e.places = append(e.places, p)
	return p, nil
}

// open returns a root on the real directory real, walking it from the
// destination.
func (e *extractor) open(real string) (*os.Root, error) {
	if real == "." {
		return e.root, nil
	}
	if err := e.charge(real); err != nil {
		return nil, err
	}
	h, err := e.root.OpenRoot(real)
	if err != nil {
		return nil, fmt.Errorf("open the directory %s: %w", quote(real), err)
	}
	return h, nil
}

// resolve turns the directory dir, as the archive names it, into the path of
// the same directory without a symbolic link on the way, creating the
// directories that are missing. When it had to walk, it also returns a root
// opened on that directory: the walk goes down one directory handle at a
// time, so that a path costs as many steps as it has components and not the
// square of that.
//
// A link is read as a process whose root is the destination would read it.
// The path that comes out holds no link, so the extractor can use it as the
// one name of the directory: for the records it keeps, and to open it. What
// it opens it still opens through os.Root, which refuses to leave the
// destination whatever this function concluded.
func (e *extractor) resolve(dir string) (string, *os.Root, error) {
	if dir == "." {
		return ".", e.root, nil
	}
	if real, ok := e.walked[dir]; ok {
		return real, nil, nil
	}
	// Start from the longest prefix that was verified before.
	real, pos := ".", 0
	for end := strings.LastIndexByte(dir, '/'); end > 0; end = strings.LastIndexByte(dir[:end], '/') {
		if r, ok := e.walked[dir[:end]]; ok {
			real, pos = r, end+1
			break
		}
	}
	// h is open on real when it is not nil, and is the extractor's own
	// unless it is the root of the destination.
	var h *os.Root
	release := func() {
		if h != nil && h != e.root {
			h.Close()
		}
	}
	for rest := dir[pos:]; rest != ""; {
		c, tail, _ := strings.Cut(rest, "/")
		rest = tail
		if h == nil {
			var err error
			if h, err = e.open(real); err != nil {
				return "", nil, err
			}
		}
		next, nh, err := e.step(real, h, c)
		release()
		if err != nil {
			return "", nil, err
		}
		real, h = next, nh
		pos += len(c)
		e.keepWalked(dir[:pos], real)
		pos++
	}
	return real, h, nil
}

// keepWalked records that the directory the archive calls in is the
// directory real.
func (e *extractor) keepWalked(in, real string) {
	e.walkedBytes += len(in) + len(real)
	if e.walkedBytes > maxWalkedBytes {
		e.forgetWalk()
		e.walkedBytes = len(in) + len(real)
	}
	e.walked[in] = real
}

// forgetWalk drops what was verified about directories and closes the
// directories that were kept open, apart from the one entries are being put
// in: that one is not what the archive removed.
func (e *extractor) forgetWalk() {
	clear(e.walked)
	e.walkedBytes = 0
	if n := len(e.places); n > 1 {
		for _, p := range e.places[:n-1] {
			e.closePlace(p)
		}
		e.places = append(e.places[:0], e.places[n-1])
	}
}

// step goes from the real directory at, of which h is a root, into its entry
// name, which must be, become or lead to a directory. It returns the real
// path of that directory, and a root on it when the way there was a plain
// directory.
func (e *extractor) step(at string, h *os.Root, name string) (string, *os.Root, error) {
	// The common way: a directory that is there, or is made, reached with
	// the handle on its parent and no walk from the destination.
	if name != "" && name != "." && name != ".." {
		if err := e.charge("."); err != nil {
			return "", nil, err
		}
		fi, err := h.Lstat(name)
		p := join(at, name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := e.implicit(h, name, p); err != nil {
				return "", nil, err
			}
		case err == nil && fi.IsDir():
		default:
			p = ""
		}
		if p != "" {
			nh, err := h.OpenRoot(name)
			if err != nil {
				return "", nil, fmt.Errorf("open the directory %s: %w", quote(p), err)
			}
			return p, nh, nil
		}
	}
	real, err := e.stepWalk(at, name)
	return real, nil, err
}

// stepWalk is step for what is not a plain directory: a link, a file that a
// change set replaces, a whiteout. Every path goes through the root of the
// destination.
func (e *extractor) stepWalk(at, name string) (string, error) {
	hops := 0
	// todo holds the components still to walk: one, unless a link is met.
	todo := []string{name}
	for len(todo) > 0 {
		c := todo[0]
		todo = todo[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if at == "." {
				return "", errEscape
			}
			at = path.Dir(at)
			continue
		}
		p := join(at, c)
		if err := e.charge(p); err != nil {
			return "", err
		}
		fi, err := e.root.Lstat(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := e.implicit(e.root, p, p); err != nil {
				return "", err
			}
			at = p
		case err != nil:
			return "", err
		case fi.IsDir():
			at = p
		case fi.Mode()&fs.ModeSymlink != 0:
			if hops++; hops > maxLinkHops {
				return "", fmt.Errorf("%s: too many levels of symbolic links", quote(p))
			}
			if err := e.charge(p); err != nil {
				return "", err
			}
			target, err := e.root.Readlink(p)
			if err != nil {
				return "", err
			}
			if strings.HasPrefix(target, "/") {
				// An absolute link is absolute inside the tree.
				at = "."
			}
			todo = append(strings.Split(target, "/"), todo...)
		case fi.Mode()&fs.ModeCharDevice != 0 && e.isHidden(p):
			// The archive whited the name out and now puts something
			// inside it: what stands there is the whiteout this extraction
			// made (no other device is ever created), and the directory
			// that replaces it hides the lower layers just the same.
			if err := e.remove(e.root, p, p); err != nil {
				return "", err
			}
			if err := e.implicit(e.root, p, p); err != nil {
				return "", err
			}
			at = p
		case e.opt.Replace:
			// A change set that puts something under a name that used to
			// be a file: the file goes.
			if err := e.remove(e.root, p, p); err != nil {
				return "", err
			}
			if err := e.implicit(e.root, p, p); err != nil {
				return "", err
			}
			at = p
		default:
			return "", fmt.Errorf("%s is not a directory", quote(p))
		}
	}
	return at, nil
}

// implicit creates the directory name of root, which the archive needs and
// does not list, and gives it the owner and the mode of such a directory. p
// is its path in the destination.
func (e *extractor) implicit(root *os.Root, name, p string) error {
	// Invariant: a directory nobody listed still costs an inode, so it
	// counts as an entry and falls under the caps.
	if err := e.count(); err != nil {
		return err
	}
	if err := e.checkName(p); err != nil {
		return err
	}
	if root == e.root {
		// Mkdir, chown and chmod each walk the path from the destination.
		for range 3 {
			if err := e.charge(p); err != nil {
				return err
			}
		}
	}
	if err := e.reserve(0, 1); err != nil {
		return err
	}
	if err := root.Mkdir(name, 0o755); err != nil {
		return fmt.Errorf("create the directory %s: %w", quote(p), err)
	}
	if err := e.own(root, name); err != nil {
		return err
	}
	e.stats.ImplicitDirs++
	if e.needsOpaque(p) {
		if err := e.markOpaque(p); err != nil {
			return err
		}
	}
	return e.report(Entry{Path: p, Type: TypeDir, Mode: 0o755, UID: e.opt.IDShift, GID: e.opt.IDShift, Implicit: true})
}

// own gives the directory name, in root, what a directory without an entry
// of its own gets.
//
// Invariant: such a directory belongs to root of the sandbox and has mode
// 0755, set explicitly: neither the id of the process nor its umask decides.
// An entry for the directory, if one comes, has the last word.
func (e *extractor) own(root *os.Root, name string) error {
	if e.isRoot {
		if err := root.Lchown(name, int(e.opt.IDShift), int(e.opt.IDShift)); err != nil {
			return fmt.Errorf("chown the directory %s: %w", quote(name), err)
		}
	}
	if err := root.Chmod(name, 0o755); err != nil {
		return fmt.Errorf("chmod the directory %s: %w", quote(name), err)
	}
	return nil
}

// owner returns the host ids and the mode an entry gets.
//
// Invariant: an id of the archive at or above the range is never added to
// the shift, where it would name an account of the host. It becomes the
// nobody of the range, and the entry cannot be setuid or setgid: a file
// that changes the id of whoever runs it must not change it to an id the
// archive did not really name.
func (e *extractor) owner(hdr *tar.Header) (uid, gid, mode uint32, err error) {
	if hdr.Uid < 0 || hdr.Gid < 0 {
		return 0, 0, 0, fmt.Errorf("negative uid or gid %d/%d", hdr.Uid, hdr.Gid)
	}
	mode = uint32(hdr.Mode) & e.mask
	if e.opt.Squash {
		return e.opt.IDShift, e.opt.IDShift, mode, nil
	}
	nobody := min(uint64(Nobody), e.idRange-1)
	u, g := uint64(hdr.Uid), uint64(hdr.Gid)
	if u >= e.idRange || g >= e.idRange {
		if u >= e.idRange {
			u = nobody
		}
		if g >= e.idRange {
			g = nobody
		}
		mode &^= idBits
		e.stats.Squashed++
	}
	return e.opt.IDShift + uint32(u), e.opt.IDShift + uint32(g), mode, nil
}

// fileMode turns the bits of a tar mode into the mode the os package takes.
func fileMode(bits uint32) os.FileMode {
	m := os.FileMode(bits & 0o777)
	if bits&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	if bits&0o2000 != 0 {
		m |= os.ModeSetgid
	}
	if bits&0o1000 != 0 {
		m |= os.ModeSticky
	}
	return m
}

// remember charges one remembered name to the bound on what is kept in
// memory.
func (e *extractor) remember(name string) error {
	e.kept += len(name)
	if e.kept > e.maxKept {
		return fmt.Errorf("the names of the directories and whiteouts of the archive take more than %d bytes: %w", e.maxKept, ErrLimit)
	}
	return nil
}

// remove removes the entry name of root, whose path in the destination is
// full, with everything below it, and notes when, so that what was recorded
// about a directory never applies to what takes its place.
func (e *extractor) remove(root *os.Root, name, full string) error {
	fi, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		// A link that goes may have been on the way to the directory of the
		// previous entry.
		if fi.Mode()&fs.ModeSymlink != 0 {
			e.forgetWalk()
		}
		return root.Remove(name)
	}
	e.forgetWalk()
	if err := e.charge(full); err != nil {
		return err
	}
	if err := root.RemoveAll(name); err != nil {
		return err
	}
	if _, known := e.removed[full]; !known {
		if err := e.remember(full); err != nil {
			return err
		}
	}
	e.seq++
	e.removed[full] = e.seq
	return nil
}

// stale reports whether something noted at seq about the directory name
// describes a directory the archive removed afterwards: that one or one
// above it.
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

// hide notes that what the lower layers hold under full must not show.
func (e *extractor) hide(full string) error {
	if _, known := e.hidden[full]; known {
		return nil
	}
	if err := e.remember(full); err != nil {
		return err
	}
	e.hidden[full] = 0
	return nil
}

func (e *extractor) isHidden(full string) bool {
	_, ok := e.hidden[full]
	return ok
}

// needsOpaque reports whether a directory at full has to be made opaque: its
// name is hidden and the directory that stands there now was not marked.
func (e *extractor) needsOpaque(full string) bool {
	at, ok := e.hidden[full]
	return ok && (at == 0 || e.stale(full, at))
}

// opaque handles the opaque marker of the directory full.
func (e *extractor) opaque(full string) error {
	if err := e.hide(full); err != nil {
		return err
	}
	if !e.needsOpaque(full) {
		return nil
	}
	return e.markOpaque(full)
}

// markOpaque makes the existing directory full hide what the lower layers
// hold under the same name.
func (e *extractor) markOpaque(full string) error {
	e.seq++
	e.hidden[full] = e.seq
	e.stats.Opaques++
	if len(e.stats.OpaquePaths) < MaxNames {
		e.stats.OpaquePaths = append(e.stats.OpaquePaths, full)
	}
	if e.opt.Whiteouts == WhiteoutOverlay {
		// The xattr API has no root-relative form, so go through a
		// descriptor that os.Root resolved for us.
		if err := e.charge(full); err != nil {
			return err
		}
		f, err := e.root.OpenFile(full, os.O_RDONLY|syscall.O_DIRECTORY, 0)
		if err != nil {
			return fmt.Errorf("open the opaque directory %s: %w", quote(full), err)
		}
		defer f.Close()
		if err := unix.Fsetxattr(int(f.Fd()), opaqueXattr, []byte("y"), 0); err != nil {
			return fmt.Errorf("mark %s opaque: %w", quote(full), err)
		}
	}
	return e.report(Entry{Path: full, Type: TypeOpaque})
}

// whiteout handles the whiteout of the name victim in the directory p.
func (e *extractor) whiteout(p *place, victim string, hdr *tar.Header) error {
	full := join(p.real, victim)
	if err := e.hide(full); err != nil {
		return err
	}
	e.stats.Whiteouts++
	if len(e.stats.WhiteoutPaths) < MaxNames {
		e.stats.WhiteoutPaths = append(e.stats.WhiteoutPaths, full)
	}
	fi, err := p.root.Lstat(victim)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if e.opt.Whiteouts == WhiteoutOverlay {
			if err := e.device(p, victim, hdr); err != nil {
				return err
			}
		}
	case err != nil:
		return err
	case fi.IsDir():
		// Invariant: a whiteout hides the lower layers and nothing of its
		// own archive. The directory the archive put there stays, with its
		// content, and is made opaque: the lower layers are hidden as the
		// whiteout asks.
		if e.needsOpaque(full) {
			if err := e.markOpaque(full); err != nil {
				return err
			}
		}
	default:
		// A file or a link of the same archive: it stays, and by standing
		// there it already hides whatever the lower layers hold.
	}
	return e.report(Entry{Path: full, Type: TypeWhiteout})
}

// device creates the character device 0:0 that overlayfs reads as "this
// name is deleted".
func (e *extractor) device(p *place, victim string, hdr *tar.Header) error {
	if err := e.reserve(0, 1); err != nil {
		return err
	}
	dir, err := p.root.Open(".")
	if err != nil {
		return fmt.Errorf("open the directory of the whiteout: %w", err)
	}
	defer dir.Close()
	if err := unix.Mknodat(int(dir.Fd()), victim, unix.S_IFCHR, 0); err != nil {
		return fmt.Errorf("create the whiteout device: %w", err)
	}
	uid, gid, _, err := e.owner(hdr)
	if err != nil {
		return err
	}
	if e.isRoot {
		if err := p.root.Lchown(victim, int(uid), int(gid)); err != nil {
			return fmt.Errorf("chown: %w", err)
		}
	}
	return nil
}

// record notes what the entry of a directory asks for. Mode, owner and time
// are applied in finish, children first, so that a read-only directory does
// not block its own contents.
func (e *extractor) record(full string, hdr *tar.Header) error {
	uid, gid, mode, err := e.owner(hdr)
	if err != nil {
		return err
	}
	if _, known := e.dirs[full]; !known {
		if err := e.remember(full); err != nil {
			return err
		}
	}
	e.seq++
	e.dirs[full] = dirMeta{mode: mode, uid: uid, gid: gid, mtime: hdr.ModTime, seq: e.seq}
	e.stats.Dirs++
	return e.report(Entry{Path: full, Type: TypeDir, Mode: mode, UID: uid, GID: gid})
}

func (e *extractor) dir(p *place, base, full string, hdr *tar.Header) error {
	if err := e.reserve(0, 1); err != nil {
		return err
	}
	err := p.root.Mkdir(base, 0o755)
	if errors.Is(err, fs.ErrExist) {
		fi, lerr := p.root.Lstat(base)
		if lerr != nil {
			return lerr
		}
		if fi.IsDir() {
			// It keeps what it holds, and takes what this entry says.
			return e.record(full, hdr)
		}
		if err := e.remove(p.root, base, full); err != nil {
			return err
		}
		err = p.root.Mkdir(base, 0o755)
	}
	if err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	// Until finish gives it its own, the directory has the mode of one the
	// archive did not list, so that the umask cannot keep its content out.
	if err := e.own(p.root, base); err != nil {
		return err
	}
	if e.needsOpaque(full) {
		if err := e.markOpaque(full); err != nil {
			return err
		}
	}
	return e.record(full, hdr)
}

func (e *extractor) file(p *place, base, full string, hdr *tar.Header, body io.Reader) error {
	if hdr.Size < 0 || hdr.Size > e.maxBytes-e.stats.Bytes {
		return fmt.Errorf("the archive holds more than %d bytes of file content: %w", e.maxBytes, ErrLimit)
	}
	// The size is the one the header announces, which a sparse entry has no
	// bytes in the stream for: the caller learns of it before a byte is
	// written.
	if err := e.reserve(hdr.Size, 1); err != nil {
		return err
	}
	// O_EXCL: the file is always a new one. What stood under the name is
	// removed, never opened and written into.
	f, err := p.root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		if err := e.remove(p.root, base, full); err != nil {
			return err
		}
		f, err = p.root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	en := Entry{Path: full, Type: TypeFile}
	if e.hash != nil {
		e.hash.Reset()
	}
	en.Size, err = e.copyBody(f, body)
	if err == nil {
		en.UID, en.GID, en.Mode, err = e.finishFile(f, hdr)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if e.hash != nil {
		e.hash.Sum(en.SHA256[:0])
	}
	e.stats.Files++
	return e.report(en)
}

// copyBody writes the body of a file, block by block, and stops when the
// context is done or the cap on bytes is passed. It returns the number of
// bytes written.
func (e *extractor) copyBody(f *os.File, body io.Reader) (int64, error) {
	var written int64
	for {
		if err := e.ctx.Err(); err != nil {
			return written, err
		}
		n, err := body.Read(e.buf)
		if n > 0 {
			// Invariant: the cap is held on the bytes that are written, not
			// on the size a header announced, so a header that understates
			// its size cannot get around it.
			e.stats.Bytes += int64(n)
			if e.stats.Bytes > e.maxBytes {
				return written, fmt.Errorf("the archive holds more than %d bytes of file content: %w", e.maxBytes, ErrLimit)
			}
			if _, werr := f.Write(e.buf[:n]); werr != nil {
				return written, werr
			}
			if e.hash != nil {
				e.hash.Write(e.buf[:n])
			}
			written += int64(n)
		}
		if errors.Is(err, io.EOF) {
			return written, nil
		}
		if err != nil {
			return written, err
		}
	}
}

func (e *extractor) finishFile(f *os.File, hdr *tar.Header) (uid, gid, mode uint32, err error) {
	// The ids are computed even when the process is not root and cannot
	// apply them, so that an archive is judged the same way by every caller.
	uid, gid, mode, err = e.owner(hdr)
	if err != nil {
		return 0, 0, 0, err
	}
	if e.isRoot {
		// chown clears setuid/setgid, so it must come before chmod.
		if err := f.Chown(int(uid), int(gid)); err != nil {
			return 0, 0, 0, fmt.Errorf("chown: %w", err)
		}
	}
	if err := f.Chmod(fileMode(mode)); err != nil {
		return 0, 0, 0, fmt.Errorf("chmod: %w", err)
	}
	// The time is set on the descriptor, while the file is open: nothing
	// about a file is kept once it is closed. Best effort: timestamps are
	// not part of the security contract.
	_ = setMtime(f, hdr.ModTime)
	return uid, gid, mode, nil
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

func (e *extractor) symlink(p *place, base, full string, hdr *tar.Header) error {
	if len(hdr.Linkname) > e.maxPath {
		return fmt.Errorf("the target of the link is %d bytes long, more than %d: %w", len(hdr.Linkname), e.maxPath, ErrLimit)
	}
	if err := e.reserve(0, 1); err != nil {
		return err
	}
	// The target is stored verbatim and never resolved here. A symlink that
	// points outside is harmless until something follows it, and nothing in
	// this package follows one out of the destination.
	err := p.root.Symlink(hdr.Linkname, base)
	if errors.Is(err, fs.ErrExist) {
		if err := e.remove(p.root, base, full); err != nil {
			return err
		}
		err = p.root.Symlink(hdr.Linkname, base)
	}
	if err != nil {
		return fmt.Errorf("symlink: %w", err)
	}
	uid, gid, _, err := e.owner(hdr)
	if err != nil {
		return err
	}
	if e.isRoot {
		if err := p.root.Lchown(base, int(uid), int(gid)); err != nil {
			return fmt.Errorf("chown: %w", err)
		}
	}
	e.stats.Symlinks++
	return e.report(Entry{Path: full, Type: TypeSymlink, UID: uid, GID: gid, Target: hdr.Linkname})
}

func (e *extractor) hardlink(p *place, base, full string, hdr *tar.Header) error {
	target, err := cleanName(hdr.Linkname)
	if err != nil {
		e.skip(full, SkipLinkTarget)
		return nil //nolint:nilerr // a link target that escapes the root is skipped and reported, not an error
	}
	if err := e.checkName(target); err != nil {
		return err
	}
	if err := e.reserve(0, 1); err != nil {
		return err
	}
	if err := e.remove(p.root, base, full); err != nil {
		return err
	}
	if err := e.charge(target); err != nil {
		return err
	}
	if err := e.charge(full); err != nil {
		return err
	}
	// Both names go through the root of the destination: the link is to
	// what the archive itself put there, a symbolic link included, never to
	// what a link points to.
	if err := e.root.Link(target, full); err != nil {
		return fmt.Errorf("hardlink to %s: %w", quote(target), err)
	}
	e.stats.Hardlinks++
	return e.report(Entry{Path: full, Type: TypeHardlink, Target: target})
}

// finish applies directory metadata, deepest directories first so that a
// restrictive mode on a parent never blocks a child.
func (e *extractor) finish() error {
	e.leave()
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
		if err := e.charge(name); err != nil {
			return err
		}
		f, err := e.root.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY, 0)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			// Gone by a way the records do not follow. There is nothing to
			// give a mode to.
			continue
		}
		if err != nil {
			return fmt.Errorf("open the directory %s: %w", quote(name), err)
		}
		_ = setMtime(f, d.mtime)
		if e.isRoot {
			err = f.Chown(int(d.uid), int(d.gid))
		}
		if err == nil {
			err = f.Chmod(fileMode(d.mode))
		}
		f.Close()
		if err != nil {
			return fmt.Errorf("set the owner and mode of the directory %s: %w", quote(name), err)
		}
	}
	return nil
}
