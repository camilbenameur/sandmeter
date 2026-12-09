package workspace

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/internal/fsx"
)

// ErrLimit is wrapped by the error of a pack or a refresh that went over one
// of the limits: entries, bytes, depth, the length of a name or of a path.
var ErrLimit = errors.New("the project is over a limit")

// ErrChanged is wrapped by the error of a file that changed while it was
// being read, twice in a row or in a way that cannot be tried again. The
// message names the file.
var ErrChanged = errors.New("a file changed while it was being read")

// LimitError says which limit a project went over, how far the walk got and
// what to do about it.
type LimitError struct {
	// What names the limit: "entries", "bytes", "depth", "name length",
	// "path length" or "directory entries".
	What string
	// Max is the limit and Reached the count at which the walk stopped.
	Max, Reached int64
	// Path is where the walk was.
	Path string
}

func (e *LimitError) Error() string {
	where := ""
	if e.Path != "" {
		where = " at " + strconv.Quote(clip(e.Path))
	}
	return fmt.Sprintf("the project is over the limit of %d %s (the walk stopped at %d%s): the limit keeps a sandbox from being handed more than it can hold; leave out what the sandbox does not need with --exclude (for example --exclude node_modules/ --exclude build/), or list the patterns under [workspace] exclude in the policy",
		e.Max, e.What, e.Reached, where)
}

// Is makes errors.Is(err, ErrLimit) true.
func (e *LimitError) Is(target error) bool { return target == ErrLimit }

// clip cuts a name that goes into a message.
func clip(s string) string {
	const max = 200
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

// Options tunes Pack and Refresh.
type Options struct {
	// Exclude lists the patterns of the paths to leave out, from
	// workspace.exclude and from the command line. Nothing is left out by
	// default. See the matcher for the rules: a pattern without a slash is
	// matched against base names at any depth, one with a slash against the
	// whole relative path, and a trailing slash restricts it to directories.
	Exclude []string
	// MaxEntries is the largest number of entries (files, directories and
	// links) of the project. Zero means DefaultMaxEntries, which is also the
	// largest value.
	MaxEntries int
	// MaxBytes is the largest sum of the apparent sizes of the regular
	// files: a sparse file counts what it claims to hold. Zero means
	// DefaultMaxBytes.
	MaxBytes int64

	// stageLimit is the largest file read into memory, and the smallest
	// that is streamed. Zero means defaultStageLimit. For tests.
	stageLimit int64
	// spoolMemory is how much of a delta is held in memory before it goes to
	// a file. Zero means the default. For tests.
	spoolMemory int
	// betweenPasses is called by Refresh for a file too large to stage,
	// after its hash was taken and before it is read again to be sent. For
	// tests.
	betweenPasses func(rel string)
	// maxManifest is the largest encoded manifest. Zero means
	// changeset.MaxManifestBytes. For tests.
	maxManifest int64
	// afterOpen is called after a regular file was opened and measured, and
	// before its content is read, with the attempt number. For tests.
	afterOpen func(rel string, attempt int)
}

// defaultStageLimit is the largest file Pack reads into memory before it
// writes it. A file that is read whole can be read again when it changed
// while it was read; a file that is streamed cannot, because its header,
// which holds its size, is already written.
const defaultStageLimit = 4 << 20

type limits struct {
	entries  int
	bytes    int64
	stage    int64
	manifest int64
	spool    int
}

func (o Options) limits() limits {
	l := limits{entries: o.MaxEntries, bytes: o.MaxBytes, stage: o.stageLimit, manifest: o.maxManifest, spool: o.spoolMemory}
	if l.entries <= 0 || l.entries > DefaultMaxEntries {
		l.entries = DefaultMaxEntries
	}
	if l.bytes <= 0 {
		l.bytes = DefaultMaxBytes
	}
	if l.stage <= 0 {
		l.stage = defaultStageLimit
	}
	if l.spool <= 0 {
		l.spool = defaultSpoolMemory
	}
	if l.manifest <= 0 || l.manifest > changeset.MaxManifestBytes {
		l.manifest = changeset.MaxManifestBytes
	}
	return l
}

// Packed is the result of a pack.
type Packed struct {
	// Manifest describes what was packed, and ManifestSHA256 is its hash:
	// the hash the service signs for the same project, when it received the
	// same bytes.
	Manifest       changeset.Import
	ManifestSHA256 string
	// Cache is what the first Refresh starts from.
	Cache *Cache
	// Stats counts what the walk did and lists what it left out.
	Stats Stats
}

// Pack walks the directory dir as the calling user and writes the project to
// w as a PAX tar archive.
//
// The directory is opened as an os.Root, and every directory and file below
// it is opened relative to a descriptor with openat2 under
// RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS: no symbolic link is followed at any
// component, in the walk or when a file is read, so a link in the project can
// never make the pack read anything outside it. A symbolic link is packed as
// its text. Files are opened with O_NOFOLLOW|O_NONBLOCK and must fstat as
// regular, so a FIFO that took a file's name cannot block the pack.
//
// The archive holds regular files, directories and symbolic links only, with
// slash-separated relative names, the parents of a path before it, in the
// order of the bytes of the paths; permission bits masked with 0777; owner 0;
// the modification time; no extended attribute. A file with several hard
// links is packed once for each name, as an independent file. Sockets,
// devices, FIFOs, files that cannot be read, and names or link targets that
// are not valid UTF-8 are left out and listed in Stats.Skipped; the paths
// that match Options.Exclude are left out and counted. A file that looks like
// a secret is packed and listed in Stats.Warnings.
//
// A file whose size changes while it is read is read again once, and then the
// pack fails with an error that wraps ErrChanged and names the file. The
// retry exists for files up to a few megabytes, which are read whole before
// they are written; a larger file is streamed, and one that changes under the
// stream fails the pack at once, because the archive already holds its size.
// Exceeding a limit stops the pack with a *LimitError.
//
// w receives the archive as it is made. When Pack returns an error, what w
// received is not a complete archive and must be discarded.
func Pack(ctx context.Context, dir string, opt Options, w io.Writer) (*Packed, error) {
	m, err := compileExcludes(opt.Exclude)
	if err != nil {
		return nil, err
	}
	lim := opt.limits()
	root, rf, err := openProject(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	defer rf.Close()

	start := time.Now()
	nodes, stats, err := scan(ctx, rf, lim, m)
	if err != nil {
		return nil, err
	}
	rd := &reader{root: rf, lim: lim, hook: opt.afterOpen, between: opt.betweenPasses}
	tw := tar.NewWriter(w)
	kept := make([]node, 0, len(nodes))
	for i := range nodes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n := nodes[i]
		switch n.kind {
		case kindFile:
			ok, err := rd.packFile(ctx, tw, &n, start, &stats)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
		default:
			if err := tw.WriteHeader(tarHeader(&n, 0)); err != nil {
				return nil, fmt.Errorf("write the archive: %w", err)
			}
		}
		kept = append(kept, n)
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("write the archive: %w", err)
	}
	return finishPacked(kept, stats)
}

// finishPacked computes the manifest and the cache of nodes that were packed.
func finishPacked(kept []node, stats Stats) (*Packed, error) {
	mf, err := manifestOf(kept)
	if err != nil {
		return nil, err
	}
	hash, err := mf.Hash()
	if err != nil {
		return nil, err
	}
	stats.Entries, stats.Bytes = mf.Totals()
	return &Packed{Manifest: mf, ManifestSHA256: hash, Cache: &Cache{nodes: kept}, Stats: stats}, nil
}

// openProject opens the project directory as an os.Root and returns the
// directory descriptor every later open is relative to.
func openProject(dir string) (*os.Root, *os.File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("open the project directory: %w", err)
	}
	rf, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, nil, fmt.Errorf("open the project directory: %w", err)
	}
	return root, rf, nil
}

// tarHeader returns the header of n. Everything that does not describe the
// project itself is fixed, so that two packs of one tree give one archive.
func tarHeader(n *node, size int64) *tar.Header {
	h := &tar.Header{
		Name:    n.rel,
		Mode:    int64(n.mode & 0o777),
		ModTime: time.Unix(0, n.mtime).UTC(),
		Format:  tar.FormatPAX,
	}
	switch n.kind {
	case kindDir:
		h.Typeflag = tar.TypeDir
		h.Name += "/"
	case kindSymlink:
		h.Typeflag = tar.TypeSymlink
		h.Linkname = n.target
		h.Mode = 0o777
	default:
		h.Typeflag = tar.TypeReg
		h.Size = size
	}
	return h
}

// scanner is the state of the walk of a project.
type scanner struct {
	ctx     context.Context
	root    *os.File
	lim     limits
	m       *matcher
	stats   Stats
	nodes   []node
	count   int
	visited int
	// encoded is the size the manifest of the entries counted so far will
	// have once it is encoded.
	encoded int64
}

// readBatch is how many names of a directory are read at a time.
const readBatch = 1024

// scan walks the project below root and returns its entries sorted by path.
// It reads directory entries and file metadata only, never content.
//
// Invariant: no link is followed. A directory is opened by its path from the
// root with openat2 under RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS, so a link
// planted at any level, between the listing of a directory and the opening of
// a child, makes the open fail instead of leading outside; the metadata of
// each entry is read with fstatat on the directory descriptor and
// AT_SYMLINK_NOFOLLOW. At most one directory is open at a time.
func scan(ctx context.Context, root *os.File, lim limits, m *matcher) ([]node, Stats, error) {
	s := &scanner{ctx: ctx, root: root, lim: lim, m: m, encoded: manifestOverhead}
	stack := []node{{kind: kindDir}}
	for len(stack) > 0 {
		d := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		more, err := s.list(d)
		if err != nil {
			return nil, Stats{}, err
		}
		stack = append(stack, more...)
	}
	sortNodes(s.nodes)
	return s.nodes, s.stats, nil
}

// list reads the directory d, adds its entries to the walk, and returns the
// directories to read next.
func (s *scanner) list(d node) ([]node, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	open := d.rel
	if open == "" {
		open = "."
	}
	f, err := fsx.OpenBeneath(s.root, open, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		if d.rel == "" {
			return nil, fmt.Errorf("read the project directory: %w", err)
		}
		// A directory that cannot be entered is left out whole: a manifest
		// has no entry that stands for something missing.
		s.count--
		s.encoded -= d.encodedSize()
		s.skipPath(d.rel, err)
		return nil, nil
	}
	defer f.Close()
	if d.rel != "" {
		s.nodes = append(s.nodes, d)
	}
	fd := int(f.Fd())
	var dirs []node
	for {
		names, err := f.Readdirnames(readBatch)
		for _, name := range names {
			more, err := s.entry(f, fd, d.rel, name)
			if err != nil {
				return nil, err
			}
			if more != nil {
				dirs = append(dirs, *more)
			}
		}
		if errors.Is(err, io.EOF) {
			return dirs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read directory %s: %w", strconv.Quote(clip(open)), err)
		}
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}
	}
}

// skipPath records a path that was left out because it could not be read, or
// was gone.
func (s *scanner) skipPath(rel string, err error) {
	reason := SkipUnreadable
	if errors.Is(err, unix.ENOENT) {
		reason = SkipVanished
	}
	s.stats.skip(Skip{Path: displayName(rel), Reason: reason, Detail: errText(err)})
}

// errText returns the errno text of err, without the path the wrapper added.
func errText(err error) string {
	var errno unix.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	return err.Error()
}

// displayName returns a name as the user is shown it: as it is when it is
// valid UTF-8 and every character in it prints, in its quoted ASCII form
// otherwise. A project is not trusted, and its names go to a terminal in
// Stats: a name that holds an escape sequence, a carriage return or a
// character that reorders text must not reach the screen as it is.
func displayName(rel string) string {
	if utf8.ValidString(rel) {
		plain := true
		for _, r := range rel {
			if !strconv.IsPrint(r) {
				plain = false
				break
			}
		}
		if plain {
			return rel
		}
	}
	return strconv.QuoteToASCII(rel)
}

func join(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// entry handles one name of the directory dir, open as f. It returns the
// node of a subdirectory that is to be read.
func (s *scanner) entry(f *os.File, fd int, dir, name string) (*node, error) {
	s.visited++
	if s.visited > s.lim.entries*visitFactor {
		return nil, &LimitError{What: "directory entries examined", Max: int64(s.lim.entries * visitFactor), Reached: int64(s.visited), Path: dir}
	}
	rel := join(dir, name)
	var st unix.Stat_t
	if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		s.skipPath(rel, err)
		return nil, nil
	}
	kind := st.Mode & unix.S_IFMT
	if s.m.excluded(rel, kind == unix.S_IFDIR) {
		s.stats.Excluded++
		return nil, nil
	}
	if len(name) > changeset.MaxNameBytes {
		return nil, &LimitError{What: "bytes in the name of a file", Max: changeset.MaxNameBytes, Reached: int64(len(name)), Path: rel}
	}
	if len(rel) > changeset.MaxPathBytes {
		return nil, &LimitError{What: "bytes in a path", Max: changeset.MaxPathBytes, Reached: int64(len(rel)), Path: rel}
	}
	if levels := strings.Count(rel, "/") + 1; levels > changeset.MaxDepth {
		return nil, &LimitError{What: "levels of directories", Max: changeset.MaxDepth, Reached: int64(levels), Path: rel}
	}
	if !utf8.ValidString(name) {
		s.stats.skip(Skip{Path: displayName(rel), Reason: SkipName, Detail: "the name is not valid UTF-8, and no manifest can carry it exactly"})
		return nil, nil
	}
	n := node{
		rel:   rel,
		mode:  st.Mode & 0o777,
		size:  st.Size,
		mtime: st.Mtim.Nano(),
		ctime: st.Ctim.Nano(),
		dev:   uint64(st.Dev),
		ino:   st.Ino,
	}
	switch kind {
	case unix.S_IFDIR:
		n.kind, n.size = kindDir, 0
		if err := s.charge(&n); err != nil {
			return nil, err
		}
		return &n, nil
	case unix.S_IFREG:
		n.kind = kindFile
		if err := s.charge(&n); err != nil {
			return nil, err
		}
		if err := s.chargeBytes(n.size, rel); err != nil {
			return nil, err
		}
		if why := secretWhy(rel); why != "" {
			s.stats.warn(Warning{Path: displayName(rel), Why: why})
		}
		s.nodes = append(s.nodes, n)
	case unix.S_IFLNK:
		buf := make([]byte, changeset.MaxPathBytes+1)
		k, err := unix.Readlinkat(fd, name, buf)
		if err != nil {
			s.skipPath(rel, err)
			return nil, nil
		}
		target := string(buf[:k])
		if k > changeset.MaxPathBytes || k == 0 || !utf8.ValidString(target) || strings.IndexByte(target, 0) >= 0 {
			s.stats.skip(Skip{Path: displayName(rel), Reason: SkipTarget, Detail: "the target is not valid UTF-8 or is longer than a path may be, and no manifest can carry it exactly"})
			return nil, nil
		}
		n.kind, n.target, n.size, n.mode = kindSymlink, target, 0, 0o777
		if err := s.charge(&n); err != nil {
			return nil, err
		}
		s.nodes = append(s.nodes, n)
	case unix.S_IFSOCK:
		s.stats.skip(Skip{Path: displayName(rel), Reason: SkipSocket, Detail: "a socket cannot be copied"})
	case unix.S_IFIFO:
		s.stats.skip(Skip{Path: displayName(rel), Reason: SkipFIFO, Detail: "a named pipe cannot be copied"})
	default:
		s.stats.skip(Skip{Path: displayName(rel), Reason: SkipDevice, Detail: "a device cannot be copied"})
	}
	return nil, nil
}

// manifestOverhead is the number of bytes of the canonical manifest besides
// its entries and the commas between them. The estimate of the size of a
// manifest is then exact for a manifest of at least one entry.
const manifestOverhead int64 = int64(len(`{"format":"`+changeset.ImportFormat+`","entries":[]}`)) - 1

// manifestSlack is the room left under the limit, for the day the manifest
// grows a field.
const manifestSlack = 1024

// charge counts one entry against the limits of the number of entries and of
// the size of the encoded manifest. The size counted is the size the entry
// will have in the canonical bytes the manifest is hashed over, which is
// bounded by changeset.MaxManifestBytes however few entries there are: a
// project of long names reaches that bound long before the entry limit, and
// would otherwise be sent whole and refused at the end.
func (s *scanner) charge(n *node) error {
	if s.count >= s.lim.entries {
		return &LimitError{What: "entries", Max: int64(s.lim.entries), Reached: int64(s.count) + 1, Path: n.rel}
	}
	s.encoded += n.encodedSize()
	if s.encoded+manifestSlack > s.lim.manifest {
		return &LimitError{What: "bytes of manifest (the encoded list of the entries)", Max: s.lim.manifest, Reached: s.encoded + manifestSlack, Path: n.rel}
	}
	s.count++
	return nil
}

// chargeBytes counts the apparent size of a file against the limit.
func (s *scanner) chargeBytes(size int64, rel string) error {
	s.stats.Bytes += size
	if s.stats.Bytes > s.lim.bytes || s.stats.Bytes < 0 {
		return &LimitError{What: "bytes of file content (apparent size)", Max: s.lim.bytes, Reached: s.stats.Bytes, Path: rel}
	}
	return nil
}

// reader reads the content of the regular files of a project.
type reader struct {
	root    *os.File
	lim     limits
	hook    func(rel string, attempt int)
	between func(rel string)
	scratch []byte
	// used is the number of bytes of file content this pass has admitted so
	// far, against lim.bytes.
	used int64
}

// admit counts size bytes of the file rel against the byte limit of the
// project, before a single byte of it is written. The walk checked the sizes
// it saw; a file that grew, or appeared, between the walk and the open is
// measured again here, from the descriptor it is read from, so that a process
// writing in the project cannot make the client spool or send more than the
// limit.
func (r *reader) admit(rel string, size int64) error {
	if size > r.lim.bytes-r.used {
		return &LimitError{What: "bytes", Max: r.lim.bytes, Reached: r.used + size, Path: rel}
	}
	r.used += size
	return nil
}

// errReplaced is the error of a path that is no longer a regular file.
type errReplaced struct{ rel string }

func (e errReplaced) Error() string {
	return strconv.Quote(clip(e.rel)) + " is no longer a regular file"
}

// open opens the regular file rel. It follows no link, at any component, and
// does not block on a FIFO; what it opens must fstat as a regular file.
func (r *reader) open(rel string) (*os.File, unix.Stat_t, error) {
	var st unix.Stat_t
	f, err := fsx.OpenBeneath(r.root, rel, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOENT):
			return nil, st, err
		case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.EXDEV):
			return nil, st, errReplaced{rel}
		}
		return nil, st, err
	}
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		f.Close()
		return nil, st, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		f.Close()
		return nil, st, errReplaced{rel}
	}
	return f, st, nil
}

// staged is a file that was read for packing.
type staged struct {
	st   unix.Stat_t
	sum  [32]byte
	data []byte
	// f is open and unread when the file is too large to stage; the caller
	// closes it.
	f *os.File
}

func sameStat(a, b *unix.Stat_t) bool {
	return a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim && a.Ino == b.Ino && a.Dev == b.Dev
}

// stage opens rel and, when the file is no larger than the stage limit,
// reads it whole into memory. A file whose size or times changed while it was
// read is read again, once.
func (r *reader) stage(ctx context.Context, rel string) (*staged, error) {
	for attempt := 0; attempt < 2; attempt++ {
		f, st, err := r.open(rel)
		if err != nil {
			return nil, err
		}
		if r.hook != nil {
			r.hook(rel, attempt)
		}
		if st.Size > r.lim.stage {
			return &staged{st: st, f: f}, nil
		}
		need := int(st.Size) + 1
		if cap(r.scratch) < need {
			r.scratch = make([]byte, need, max(need, 64<<10))
		}
		buf := r.scratch[:need]
		n, err := io.ReadFull(f, buf)
		var after unix.Stat_t
		serr := unix.Fstat(int(f.Fd()), &after)
		f.Close()
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if serr != nil {
			return nil, serr
		}
		if int64(n) == st.Size && sameStat(&st, &after) {
			return &staged{st: st, data: buf[:n], sum: sha256.Sum256(buf[:n])}, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: %s changed twice in a row between two reads; run the command again when nothing is writing to it", ErrChanged, strconv.Quote(clip(rel)))
}

// stream reads exactly the size the file had when it was opened, writes it to
// dst and returns its hash. It fails with ErrChanged if the file grew, shrank
// or was touched meanwhile.
func (r *reader) stream(ctx context.Context, rel string, f *os.File, st unix.Stat_t, dst io.Writer) ([32]byte, error) {
	var sum [32]byte
	h := sha256.New()
	if r.scratch == nil {
		r.scratch = make([]byte, 256<<10)
	}
	buf := r.scratch[:cap(r.scratch)]
	if len(buf) > 256<<10 {
		buf = buf[:256<<10]
	}
	changed := func() error {
		return fmt.Errorf("%w: %s changed while it was being packed; run the command again when nothing is writing to it", ErrChanged, strconv.Quote(clip(rel)))
	}
	var done int64
	for done < st.Size {
		if err := ctx.Err(); err != nil {
			return sum, err
		}
		want := int64(len(buf))
		if rest := st.Size - done; rest < want {
			want = rest
		}
		n, err := f.Read(buf[:want])
		if n > 0 {
			h.Write(buf[:n])
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return sum, fmt.Errorf("write the archive: %w", werr)
			}
			done += int64(n)
		}
		if errors.Is(err, io.EOF) {
			return sum, changed()
		}
		if err != nil {
			return sum, err
		}
	}
	var probe [1]byte
	if n, _ := f.Read(probe[:]); n > 0 {
		return sum, changed()
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &after); err != nil {
		return sum, err
	}
	if !sameStat(&st, &after) {
		return sum, changed()
	}
	h.Sum(sum[:0])
	return sum, nil
}

// packFile writes the file n to tw, filling in what was measured while it was
// read. It reports false, and lists the file in stats, when the file cannot
// be packed: it vanished, was replaced or cannot be read.
func (r *reader) packFile(ctx context.Context, tw *tar.Writer, n *node, start time.Time, stats *Stats) (bool, error) {
	sf, err := r.stage(ctx, n.rel)
	if err != nil {
		if skippable(err, n.rel, stats) {
			return false, nil
		}
		return false, err
	}
	n.size, n.mtime, n.ctime, n.ino, n.dev = sf.st.Size, sf.st.Mtim.Nano(), sf.st.Ctim.Nano(), sf.st.Ino, uint64(sf.st.Dev)
	n.mode = sf.st.Mode & 0o777
	n.hashedAt = start
	if sf.f != nil {
		defer sf.f.Close()
	}
	if err := r.admit(n.rel, n.size); err != nil {
		return false, err
	}
	if sf.f == nil {
		n.sum = sf.sum
		if err := tw.WriteHeader(tarHeader(n, n.size)); err != nil {
			return false, fmt.Errorf("write the archive: %w", err)
		}
		if _, err := tw.Write(sf.data); err != nil {
			return false, fmt.Errorf("write the archive: %w", err)
		}
		return true, nil
	}
	if err := tw.WriteHeader(tarHeader(n, n.size)); err != nil {
		return false, fmt.Errorf("write the archive: %w", err)
	}
	sum, err := r.stream(ctx, n.rel, sf.f, sf.st, tw)
	if err != nil {
		return false, err
	}
	n.sum = sum
	return true, nil
}

// skippable lists a file that cannot be packed and reports true when the pack
// goes on without it. A file that is gone, replaced, or not readable by the
// user is not an error of the pack; it is a line in its report.
func skippable(err error, rel string, stats *Stats) bool {
	var replaced errReplaced
	switch {
	case errors.Is(err, unix.ENOENT):
		stats.skip(Skip{Path: displayName(rel), Reason: SkipVanished, Detail: "it was gone when it was read"})
		return true
	case errors.As(err, &replaced):
		stats.skip(Skip{Path: displayName(rel), Reason: SkipVanished, Detail: "it was replaced by something that is not a regular file while the project was packed"})
		return true
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM), errors.Is(err, unix.EIO):
		stats.skip(Skip{Path: displayName(rel), Reason: SkipUnreadable, Detail: errText(err)})
		return true
	}
	return false
}
