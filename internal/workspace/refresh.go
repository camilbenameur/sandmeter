package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/changeset"
)

// RefreshResult is the result of a refresh.
type RefreshResult struct {
	// Manifest, ManifestSHA256 and Cache describe the project as it is now;
	// the cache is what the next Refresh starts from. They are valid
	// whether or not the delta is empty.
	Manifest       changeset.Import
	ManifestSHA256 string
	Cache          *Cache
	// Stats counts what the walk did and lists what it left out.
	Stats Stats
	// Empty is true when nothing the sandbox sees has changed: no path was
	// added, changed or deleted. Nothing was written to the writer then, and
	// the service's manifest is the one it has.
	Empty bool
	// Added, Changed and Deleted count the paths of the delta.
	Added, Changed, Deleted int
}

// Refresh walks the project again and writes to w what changed since the walk
// that cache describes: a delta stream. The stream is, in order, the length
// of a JSON header as four big-endian bytes, the header (DeltaHeader: the
// deleted paths, the hash and the totals of the new manifest), and a PAX tar
// archive of the entries that were added or changed, built under the rules of
// Pack. An entry whose content hash and mode did not change is not sent,
// whatever its times say. When nothing changed at all the delta is empty and
// nothing is written.
//
// The hash of a file is taken again unless its stat tuple (size, modification
// and change time, device, inode, mode) is the one the cache holds, and both
// times were more than two seconds older than the moment the hash was
// computed. Below that margin a second write can leave the times as they
// were: file systems time a write with a coarse clock, so that a change of
// the same size in the same tick is invisible to the tuple. The file is read
// again then, and a change is found by its content.
//
// The delta is held (in memory, then in an unnamed file of the temporary
// directory) until every file has been read and hashed, because its header
// carries the hash of the whole new manifest and comes first. Nothing is
// written to w before the delta is complete and consistent with what was read,
// so a file that changes under the walk costs a second attempt, once, and not
// a half-written stream. If it changes again the error wraps ErrChanged.
//
// A delta whose header would exceed MaxDeltaHeaderBytes is not made: the
// error wraps ErrDeltaTooLarge and the caller imports the project again.
func Refresh(ctx context.Context, dir string, opt Options, cache *Cache, w io.Writer) (*RefreshResult, error) {
	if cache == nil {
		return nil, errors.New("refresh needs the cache of the previous walk: pack the project first")
	}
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

	for attempt := 0; ; attempt++ {
		res, err := refreshOnce(ctx, rf, lim, m, opt, cache, w)
		if errors.Is(err, ErrChanged) && attempt == 0 {
			continue
		}
		return res, err
	}
}

func refreshOnce(ctx context.Context, rf *os.File, lim limits, m *matcher, opt Options, cache *Cache, w io.Writer) (*RefreshResult, error) {
	start := time.Now()
	nodes, stats, err := scan(ctx, rf, lim, m)
	if err != nil {
		return nil, err
	}
	rd := &reader{root: rf, lim: lim, hook: opt.afterOpen, between: opt.betweenPasses}
	sp := &spool{limit: lim.spool, max: lim.bytes + int64(lim.entries)*tarEntryOverhead}
	defer sp.close()
	tw := tar.NewWriter(sp)
	old := cache.nodes
	res := &RefreshResult{}
	kept := make([]node, 0, len(nodes))
	sent := 0
	for i := range nodes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n := nodes[i]
		o := findNode(old, n.rel)
		var send bool
		switch n.kind {
		case kindDir:
			send = o == nil || o.kind != kindDir || o.mode != n.mode
			if send {
				if err := tw.WriteHeader(tarHeader(&n, 0)); err != nil {
					return nil, fmt.Errorf("build the delta: %w", err)
				}
			}
		case kindSymlink:
			send = o == nil || o.kind != kindSymlink || o.target != n.target
			if send {
				if err := tw.WriteHeader(tarHeader(&n, 0)); err != nil {
					return nil, fmt.Errorf("build the delta: %w", err)
				}
			}
		case kindFile:
			if o != nil && o.kind == kindFile && n.sameTuple(o) && o.trusted() {
				n.sum, n.hashedAt = o.sum, o.hashedAt
				// Not read, but part of the project: it counts against
				// the byte limit as it did at the walk.
				if err := rd.admit(n.rel, n.size); err != nil {
					return nil, err
				}
				break
			}
			ok, sendIt, err := rd.refreshFile(ctx, tw, &n, o, start, &stats)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			send = sendIt
		}
		if send {
			sent++
			if o == nil {
				res.Added++
			} else {
				res.Changed++
			}
		}
		kept = append(kept, n)
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("build the delta: %w", err)
	}
	deleted := deletedPaths(old, kept)
	res.Deleted = len(deleted)
	packed, err := finishPacked(kept, stats)
	if err != nil {
		return nil, err
	}
	res.Manifest, res.ManifestSHA256, res.Cache, res.Stats = packed.Manifest, packed.ManifestSHA256, packed.Cache, packed.Stats
	res.Empty = sent == 0 && len(deleted) == 0
	if res.Empty {
		return res, nil
	}
	entries, bytesTotal := res.Manifest.Totals()
	head, err := encodeDeltaHeader(DeltaHeader{Deleted: deleted, ManifestSHA256: res.ManifestSHA256, Entries: entries, Bytes: bytesTotal})
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(head); err != nil {
		return nil, fmt.Errorf("send the delta: %w", err)
	}
	if err := sp.copyTo(w); err != nil {
		return nil, fmt.Errorf("send the delta: %w", err)
	}
	return res, nil
}

// refreshFile reads the file n, whose hash cannot be taken from the cache, and
// writes it to tw when it differs from o. It reports whether the file is part
// of the project, and whether it was written.
func (r *reader) refreshFile(ctx context.Context, tw *tar.Writer, n, o *node, start time.Time, stats *Stats) (ok, sent bool, err error) {
	sf, err := r.stage(ctx, n.rel)
	if err != nil {
		if skippable(err, n.rel, stats) {
			return false, false, nil
		}
		return false, false, err
	}
	n.size, n.mtime, n.ctime, n.ino, n.dev = sf.st.Size, sf.st.Mtim.Nano(), sf.st.Ctim.Nano(), sf.st.Ino, uint64(sf.st.Dev)
	n.mode = sf.st.Mode & 0o777
	n.hashedAt = start
	if err := r.admit(n.rel, n.size); err != nil {
		if sf.f != nil {
			sf.f.Close()
		}
		return false, false, err
	}
	if sf.f == nil {
		n.sum = sf.sum
		if !differs(o, n) {
			return true, false, nil
		}
		if err := tw.WriteHeader(tarHeader(n, n.size)); err != nil {
			return false, false, fmt.Errorf("build the delta: %w", err)
		}
		if _, err := tw.Write(sf.data); err != nil {
			return false, false, fmt.Errorf("build the delta: %w", err)
		}
		return true, true, nil
	}
	// A file too large to stage: one pass to hash it, and a second to send it
	// when it differs. The second must find what the first found.
	sum, err := r.stream(ctx, n.rel, sf.f, sf.st, io.Discard)
	sf.f.Close()
	if err != nil {
		return false, false, err
	}
	n.sum = sum
	if !differs(o, n) {
		return true, false, nil
	}
	if r.between != nil {
		r.between(n.rel)
	}
	f, st, err := r.open(n.rel)
	if err != nil {
		return false, false, fmt.Errorf("%w: %v", ErrChanged, err)
	}
	defer f.Close()
	if !sameStat(&sf.st, &st) {
		return false, false, fmt.Errorf("%w: %s changed between the two reads of the refresh", ErrChanged, strconv.Quote(clip(n.rel)))
	}
	if err := tw.WriteHeader(tarHeader(n, n.size)); err != nil {
		return false, false, fmt.Errorf("build the delta: %w", err)
	}
	again, err := r.stream(ctx, n.rel, f, st, tw)
	if err != nil {
		return false, false, err
	}
	if again != sum {
		return false, false, fmt.Errorf("%w: %s changed between the two reads of the refresh", ErrChanged, strconv.Quote(clip(n.rel)))
	}
	return true, true, nil
}

// differs reports whether the regular file n, hashed, is not what the cache
// held at its path: another type, content or mode.
func differs(o, n *node) bool {
	return o == nil || o.kind != kindFile || o.sum != n.sum || o.mode != n.mode
}

// deletedPaths lists the paths of old that are not in now, without the ones
// that need no entry of their own: a path whose parent is gone, or is no
// longer a directory, goes with it.
func deletedPaths(old, now []node) []string {
	var out []string
	for i := range old {
		o := &old[i]
		if findNode(now, o.rel) != nil {
			continue
		}
		if p := parentOf(o.rel); p != "" {
			pn := findNode(now, p)
			if pn == nil || pn.kind != kindDir {
				continue
			}
		}
		out = append(out, o.rel)
	}
	return out
}

// defaultSpoolMemory is how much of a delta is held in memory before it goes
// to an unnamed file.
const defaultSpoolMemory = 16 << 20

// spool holds the archive of a delta until it can be sent.
type spool struct {
	mem   bytes.Buffer
	f     *os.File
	limit int
	// max bounds everything the spool takes, memory and file together; zero
	// means no bound. Files are admitted against the byte limit before they
	// are written, so this is the second line: the spool can never hold more
	// than the limit plus the headers of the entries of the project.
	max     int64
	written int64
}

// tarEntryOverhead is the most the headers and padding of one archive entry
// take: a header block, a PAX header for a path of 4096 bytes, and the padding
// of the content.
const tarEntryOverhead = 8 << 10

func (s *spool) Write(p []byte) (int, error) {
	if s.max > 0 && s.written+int64(len(p)) > s.max {
		return 0, &LimitError{What: "bytes of delta", Max: s.max, Reached: s.written + int64(len(p))}
	}
	s.written += int64(len(p))
	return s.write(p)
}

func (s *spool) write(p []byte) (int, error) {
	if s.f == nil && s.mem.Len()+len(p) > s.limit {
		f, err := tempFile()
		if err != nil {
			return 0, err
		}
		s.f = f
		if _, err := f.Write(s.mem.Bytes()); err != nil {
			return 0, err
		}
		s.mem = bytes.Buffer{}
	}
	if s.f != nil {
		return s.f.Write(p)
	}
	return s.mem.Write(p)
}

// copyTo writes everything that was spooled to w.
func (s *spool) copyTo(w io.Writer) error {
	if s.f == nil {
		_, err := w.Write(s.mem.Bytes())
		return err
	}
	if _, err := s.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.Copy(w, s.f)
	return err
}

func (s *spool) close() {
	if s.f != nil {
		s.f.Close()
	}
}

// tempFile returns an unnamed file of the temporary directory, mode 0600,
// that goes away when it is closed. On a file system without O_TMPFILE it is
// a named file that is removed at once.
func tempFile() (*os.File, error) {
	dir := os.TempDir()
	fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err == nil {
		return os.NewFile(uintptr(fd), "delta"), nil
	}
	f, cerr := os.CreateTemp(dir, ".sandmeter-delta-")
	if cerr != nil {
		return nil, fmt.Errorf("hold the delta in the temporary directory: %w", cerr)
	}
	os.Remove(f.Name())
	return f, nil
}
