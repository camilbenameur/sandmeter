package image

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/untar"
)

// Pull fetches ref for linux/<runtime.GOARCH> and extracts every layer that
// is not in the store yet.
//
// # What is trusted
//
// Nothing that comes from the fetcher. It is a process that talks to a
// registry, and what it says is checked here:
//
//   - the digest of the image: for a reference that names one, the SHA-256
//     of the manifest bytes (or of the index bytes, when the reference
//     names an index, and then the manifest has to be one the index lists
//     for this platform) equals it;
//   - the SHA-256 of the configuration equals the digest the manifest gives
//     for it, and the configuration is for this platform;
//   - each layer is hashed as it is unpacked and equals the diff id that the
//     configuration lists for it. The store is keyed by that digest, so a
//     registry cannot get content cached under another's name.
//
// A reference without a digest is resolved by the registry: what Pull then
// records is the digest it was given, and a later Pull of the same tag may
// give another.
//
// Whether the caller may pull this reference at all is Access's question and
// is answered before Pull is called, except for one thing that is checked
// here for everybody: a registry reached without TLS is refused.
//
// A root process with no id base does not pull: there would be no account to
// run the fetcher under but root's. A process that is not root runs the
// fetcher under its own id, which owns the store: the fetcher then has the
// reach of its caller, bounded by what it limits itself to and by
// Store.FetchFilter, and no more than that. The package comment says what
// the separation holds and where it stops.
//
// The binary that calls Pull must hand control to the hidden entry points
// before it does anything else (package hidden): the fetcher is that binary,
// run again with an argument that selects it. One that does not is told so,
// in the error, within a few seconds.
//
// A cancelled or expired ctx ends the pull, kills the fetcher and leaves no
// layer behind; the error then wraps ctx.Err(). A pull has a deadline of its
// own: Store.Timeout, or DefaultTimeout when that is zero, whatever the
// context allows. A registry that sends a byte every few seconds satisfies
// every idle timeout for as long as it likes, and the pull holds the lock of
// a layer while it waits: nothing may keep it for ever.
func (s *Store) Pull(ctx context.Context, ref string) (Image, error) {
	r, err := ParseReference(ref)
	if err != nil {
		return Image{}, err
	}
	if err := checkTransport(r, s.Insecure); err != nil {
		return Image{}, err
	}
	cfg, err := s.spawnConfig()
	if err != nil {
		return Image{}, err
	}
	if timeout := s.timeout(); timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	root, err := s.open()
	if err != nil {
		return Image{}, err
	}
	if err := s.sweep(ctx, root); err != nil {
		return Image{}, err
	}
	lim := s.Limits.withDefaults()

	sp := s.Spawner
	if sp == nil {
		sp = ExecSpawner{}
	}
	f, err := sp.Spawn(ctx, cfg)
	if err != nil {
		return Image{}, err
	}
	p := &pull{
		s: s, root: root, ref: r, lim: lim, f: f, dedicated: cfg.SetIDs,
		frames:     newFrameReader(withIdle(f.Output(), s.idle()+30*time.Second)),
		streamLeft: 2*lim.MaxImageBytes + int64(lim.MaxLayers)<<20,
	}
	img, err := p.run(ctx)
	if err != nil {
		f.Kill()
		if werr := f.Wait(); werr != nil {
			err = fmt.Errorf("%w (%w)", err, werr)
		}
		// The context is what ended the pull when it is done, whatever the
		// stream said about it: a killed fetcher leaves a short stream, and
		// "the stream is short" is not what the caller asked to know.
		if cerr := ctx.Err(); cerr != nil {
			err = fmt.Errorf("pull %s: %w (%v)", r, cerr, err)
		}
		return Image{}, err
	}
	img.FetchUnfiltered = len(s.FetchFilter) == 0
	return img, nil
}

func (s *Store) idle() time.Duration {
	if s.IdleTimeout > 0 {
		return s.IdleTimeout
	}
	return 60 * time.Second
}

// DefaultTimeout is the deadline of a pull whose Store.Timeout is zero.
const DefaultTimeout = time.Hour

// timeout is the deadline of a pull: zero or less means none.
func (s *Store) timeout() time.Duration {
	if s.Timeout == 0 {
		return DefaultTimeout
	}
	return s.Timeout
}

// inodeInterval is the number of inodes of an extraction after which the
// free inodes of the filesystem are looked at again.
func (s *Store) inodeInterval() int {
	if s.inodeEvery > 0 {
		return s.inodeEvery
	}
	return 1024
}

// floorInterval is the number of bytes of an extraction after which the free
// space of the filesystem is looked at again: 64 MiB, or what a test set.
func (s *Store) floorInterval() int64 {
	if s.floorEvery > 0 {
		return s.floorEvery
	}
	return 64 << 20
}

func (s *Store) header() time.Duration {
	if s.HeaderTimeout > 0 {
		return s.HeaderTimeout
	}
	return 30 * time.Second
}

// spawnConfig decides the identity of the fetcher.
//
// Invariant: the registry client never runs as root. A root parent starts
// it under the fetch id of the id base, as layout.ServiceIDs gives it (or
// the ids it was given), which no account has and no sandbox maps; with
// neither an id base nor ids there is no such identity and no fallback to
// another, so the pull is refused. A parent that is not root starts it under
// its own ids.
func (s *Store) spawnConfig() (SpawnConfig, error) {
	return s.spawnConfigFor(os.Geteuid())
}

// spawnConfigFor is spawnConfig for a parent whose effective uid is euid.
func (s *Store) spawnConfigFor(euid int) (SpawnConfig, error) {
	cfg := SpawnConfig{Cgroup: s.FetchCgroup}
	if euid != 0 {
		return cfg, nil
	}
	uid, gid := s.FetchUID, s.FetchGID
	if uid == 0 {
		if s.IDShift == 0 {
			return cfg, errors.New("cannot pull an image as root without an id base: the registry client runs under the id base plus 65536, never as root; set id_base in the operator file, or pull as an ordinary user")
		}
		fetch, _, err := layout.ServiceIDs(s.IDShift)
		if err != nil {
			return cfg, fmt.Errorf("cannot pull an image with this id base, the registry client needs an id of its own above the ids of the sandboxes: %w; set a valid id_base in the operator file, or pull as an ordinary user", err)
		}
		uid = fetch
	}
	if gid == 0 {
		gid = uid
	}
	cfg.UID, cfg.GID, cfg.SetIDs = uid, gid, true
	return cfg, nil
}

// pull is one Pull in progress.
type pull struct {
	s      *Store
	root   string
	ref    Reference
	lim    Limits
	f      Fetcher
	frames *frameReader
	// dedicated says that the fetcher runs under an id of its own, which is
	// what makes limits that count the processes of an id apply to it alone.
	dedicated bool
	// streamLeft is how many more bytes of layers this pull accepts from the
	// fetcher, all layers together.
	streamLeft int64
}

// errShort is the error of a fetcher whose stream ended before the pull was
// done.
var errShort = errors.New("the image fetcher stopped before it was done: the stream is short")

// helloTimeout is how long a fetcher has to greet by default.
const helloTimeout = 15 * time.Second

// exitGrace is the time a fetcher that said it was done has to exit.
const exitGrace = 5 * time.Second

// maxTrailer is the most that a layer's stream may carry after the
// end-of-archive blocks of its tar: the padding to a blocking factor that
// tools write, and nothing more. The diff id covers it, so it is hashed,
// but it is not content that anybody asked for.
const maxTrailer = 1 << 20

// greeting waits for the first frame, which a fetcher sends once it has
// narrowed itself and before it reads the request.
//
// A program that was started as the fetcher without handing control to the
// hidden entry points runs its own main with an argument it does not know,
// and what it writes is not a frame, or nothing at all. That is told here,
// in words that say what to fix, instead of as a broken protocol.
func (p *pull) greeting() error {
	var late atomic.Bool
	wait := p.s.helloTimeout
	if wait <= 0 {
		wait = helloTimeout
	}
	t := time.AfterFunc(wait, func() { late.Store(true); p.f.Kill() })
	defer t.Stop()
	_, _, err := p.expect(frameHello)
	if err == nil {
		return nil
	}
	if late.Load() {
		return fmt.Errorf("the image fetcher did not greet within %v: the program run as the fetcher (this binary, with the argument %s) must call hidden.Dispatch first thing in main or TestMain", wait, entry.Fetch)
	}
	if errors.Is(err, errProtocol) || errors.Is(err, errShort) {
		return fmt.Errorf("the program run as the image fetcher did not behave as one (%w): it is this binary run with the argument %s, so its main or TestMain must call hidden.Dispatch before anything else", err, entry.Fetch)
	}
	return err
}

// fetchFailed is the error of a fetcher that reported a failure itself.
func fetchFailed(text []byte) error {
	return fmt.Errorf("the image fetcher failed: %s", strconv.Quote(clip(string(text))))
}

// expect reads the next frame, which has to be one of the types listed. A
// frame that tells the fetcher failed is an error whatever was expected.
func (p *pull) expect(types ...byte) (byte, []byte, error) {
	typ, payload, err := p.frames.next()
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, errShort
		}
		return 0, nil, err
	}
	if typ == frameError {
		return 0, nil, fetchFailed(payload)
	}
	for _, t := range types {
		if typ == t {
			return typ, payload, nil
		}
	}
	return 0, nil, fmt.Errorf("%w: a frame %q where one of %q was due", errProtocol, typ, types)
}

// request is what the fetcher is told to fetch and under which limits.
func (p *pull) request() request {
	req := request{
		Ref:             p.ref.Key(),
		OS:              "linux",
		Architecture:    runtime.GOARCH,
		PlainHTTP:       p.s.Insecure,
		MaxLayers:       p.lim.MaxLayers,
		HeaderTimeoutMS: p.s.header().Milliseconds(),
		IdleTimeoutMS:   p.s.idle().Milliseconds(),
		Filter:          p.s.FetchFilter,
	}
	if p.dedicated {
		req.MaxTasks = fetchMaxTasks
	}
	return req
}

func (p *pull) run(ctx context.Context) (Image, error) {
	if err := p.greeting(); err != nil {
		return Image{}, err
	}
	line, err := json.Marshal(p.request())
	if err != nil {
		return Image{}, err
	}
	if _, err := p.f.Control().Write(append(line, '\n')); err != nil {
		return Image{}, fmt.Errorf("send the request to the image fetcher: %w", err)
	}

	var index, manifest, config []byte
	typ, payload, err := p.expect(frameIndex, frameManifest)
	if err != nil {
		return Image{}, err
	}
	if typ == frameIndex {
		index = bytes.Clone(payload)
		if _, payload, err = p.expect(frameManifest); err != nil {
			return Image{}, err
		}
	}
	manifest = bytes.Clone(payload)
	if _, payload, err = p.expect(frameConfig); err != nil {
		return Image{}, err
	}
	config = bytes.Clone(payload)

	v, err := verifyImage(p.ref, index, manifest, config, p.lim, runtime.GOARCH)
	if err != nil {
		return Image{}, err
	}

	if n, most := len(topmost(v.diffIDs)), p.lim.MaxStackedLayers; most > 0 && n > most {
		return Image{}, fmt.Errorf("the image has %d distinct layers; at most %d can be mounted", n, most)
	}

	diffHex := make([]string, len(v.diffIDs))
	dirs := make([]string, len(v.diffIDs))
	for i, d := range v.diffIDs {
		h, err := digestHex(d)
		if err != nil {
			return Image{}, err
		}
		diffHex[i] = h
		dirs[i] = p.s.layerDir(p.root, h)
	}
	if err := p.checkSpace(v, dirs); err != nil {
		return Image{}, err
	}

	var extracted []LayerStats
	var total int64
	done := map[string]bool{}
	for i := range v.diffIDs {
		if done[v.diffIDs[i]] {
			continue
		}
		done[v.diffIDs[i]] = true
		st, ok, err := p.layer(ctx, i, diffHex[i], dirs[i], p.lim.MaxImageBytes-total)
		if err != nil {
			return Image{}, fmt.Errorf("layer %d (%s): %w", i, v.diffIDs[i], err)
		}
		if ok {
			total += st.Bytes
			extracted = append(extracted, st)
		}
	}

	// Everything is in place: tell the fetcher, and hold it to a clean end.
	if _, err := p.f.Control().Write([]byte(cmdEnd + "\n")); err != nil {
		return Image{}, fmt.Errorf("tell the image fetcher it is done: %w", err)
	}
	if _, _, err := p.expect(frameDone); err != nil {
		return Image{}, err
	}
	p.f.Control().Close()
	if err := waitForExit(p.f, exitGrace); err != nil {
		return Image{}, err
	}

	file := imageFile{Digest: "sha256:" + v.manifestHex, IndexDigest: v.indexDigest, DiffIDs: v.diffIDs, Platform: platform(), Config: v.config}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return Image{}, err
	}
	if err := writeFileAtomic(filepath.Join(p.root, "images", v.manifestHex+".json"), data); err != nil {
		return Image{}, fmt.Errorf("save the image: %w", err)
	}
	if err := p.s.updateRefs(ctx, p.root, p.ref.Key(), file.Digest); err != nil {
		return Image{}, fmt.Errorf("save the reference: %w", err)
	}
	return Image{
		Ref:         p.ref.String(),
		Digest:      file.Digest,
		IndexDigest: file.IndexDigest,
		DiffIDs:     file.DiffIDs,
		Platform:    file.Platform,
		Layers:      topmost(dirs),
		Config:      file.Config,
		IDBase:      p.s.IDShift,
		Extracted:   extracted,
	}, nil
}

// checkSpace refuses a pull that the free space of the store's filesystem
// cannot take, before anything is downloaded: the layers that are not
// in the store, at the size their manifest gives, with the floor that
// must remain.
//
// The sizes are the registry's word, so their sum is taken with a ceiling:
// sizes that add up past what an int64 holds are a sum nobody can pay, not a
// negative number that passes.
func (p *pull) checkSpace(v *verified, dirs []string) error {
	var need int64
	counted := map[string]bool{}
	for i, d := range dirs {
		if counted[d] || p.s.reusable(d) {
			continue
		}
		counted[d] = true
		if size := v.layerSizes[i]; size > math.MaxInt64-need {
			need = math.MaxInt64
		} else {
			need += size
		}
	}
	if len(counted) == 0 {
		return nil
	}
	dir := filepath.Join(p.root, "layers")
	st, err := p.statfs(dir)
	if err != nil {
		return err
	}
	free := int64(st.Bavail) * int64(st.Bsize) //nolint:unconvert // Bsize is not an int64 on every architecture
	// free-floor, not need+floor: need can be as large as an int64.
	if free-p.lim.MinFreeBytes < need {
		return fmt.Errorf("not enough free space for %s in %s: the layers to download are %d bytes, %d bytes are free and %d must stay free; free some space, or move the store to a larger filesystem",
			p.ref, dir, need, free, p.lim.MinFreeBytes)
	}
	return p.checkInodes(dir, st)
}

func (p *pull) statfs(dir string) (unix.Statfs_t, error) {
	var st unix.Statfs_t
	fn := p.s.statfs
	if fn == nil {
		fn = unix.Statfs
	}
	if err := fn(dir, &st); err != nil {
		return st, fmt.Errorf("measure the free space of %s: %w", dir, err)
	}
	return st, nil
}

func (p *pull) checkInodes(dir string, st unix.Statfs_t) error {
	// Some filesystems have no inode count: a total of zero.
	if st.Files > 0 && int64(st.Ffree) < p.lim.MinFreeInodes {
		return fmt.Errorf("not enough free inodes for %s in %s: %d are free and %d must stay free; free some inodes, or move the store to another filesystem",
			p.ref, dir, st.Ffree, p.lim.MinFreeInodes)
	}
	return nil
}

// checkFloor looks again at the free space while a layer is being
// extracted.
//
// Invariant: the state filesystem keeps its floor of free space and inodes
// for the whole of an extraction, not only at its start. What a manifest
// says a layer weighs is the weight of the compressed bytes, and a layer
// that expands a thousand fold passes the first check; this one is what
// stops it, within the bytes of one interval, long before the filesystem is
// full.
//
// pending is what the extractor is about to write and the filesystem does
// not show yet: the size a header announces for the next file.
func (p *pull) checkFloor(layer string, pending int64) error {
	dir := filepath.Join(p.root, "layers")
	st, err := p.statfs(dir)
	if err != nil {
		return err
	}
	// free-pending cannot overflow: free is not negative and pending is.
	if free := int64(st.Bavail) * int64(st.Bsize); free-pending < p.lim.MinFreeBytes { //nolint:unconvert // Bsize is not an int64 on every architecture
		return fmt.Errorf("not enough free space in %s while layer %s of %s is extracted: %d bytes are free, the next file takes %d and %d must stay free; the layer is larger than the manifest says. Free some space, or move the store to a larger filesystem",
			dir, layer, p.ref, free, pending, p.lim.MinFreeBytes)
	}
	return p.checkInodes(dir, st)
}

// floorGuard keeps the floor while one layer is extracted, by what the
// extractor says it is about to create and not by what the stream carried.
//
// Invariant: the state filesystem keeps its floor of free space and inodes
// however small the archive is. A sparse entry fills its holes at no cost in
// the stream, and an entry without content costs an inode for a header of
// 512 bytes, so a floor that is looked at every so many bytes of stream is
// passed by a tar of two kilobytes. This one looks every so many bytes and
// inodes that were announced, and before a file whose size does not fit
// above the floor.
type floorGuard struct {
	p     *pull
	layer string
	bytes int64
	nodes int
}

// reserve is untar's Options.Reserve for a layer.
func (g *floorGuard) reserve(size int64, inodes int) error {
	g.bytes += size
	g.nodes += inodes
	if g.bytes < g.p.s.floorInterval() && g.nodes < g.p.s.inodeInterval() {
		return nil
	}
	g.bytes, g.nodes = 0, 0
	return g.p.checkFloor(g.layer, size)
}

// layer makes the layer at position i usable, under the lock of its
// directory. It returns false when another pull had done it.
//
// The lock is taken before the fetcher is asked for anything: eight pulls of
// one image download each layer once, the others find it done when their
// turn comes. A pull holds one layer's lock at a time, and a lock is never
// waited for while another is held, so two pulls cannot wait for each
// other.
func (p *pull) layer(ctx context.Context, i int, hexID, dir string, budget int64) (LayerStats, bool, error) {
	if err := mkdirPrivate(filepath.Join(p.root, "layers")); err != nil {
		return LayerStats{}, false, err
	}
	base := p.s.baseDir(p.root)
	for _, d := range []string{base, filepath.Join(base, "sha256")} {
		if err := mkdirPrivate(d); err != nil {
			return LayerStats{}, false, err
		}
	}
	unlock, err := lockFile(ctx, dir+".lock")
	if err != nil {
		return LayerStats{}, false, err
	}
	defer unlock()
	if p.s.reusable(dir) {
		return LayerStats{}, false, nil
	}
	if budget <= 0 {
		return LayerStats{}, false, fmt.Errorf("%w: the image is over %d bytes of file content", untar.ErrLimit, p.lim.MaxImageBytes)
	}

	// Same filesystem as the final directory, so that the rename is one.
	// The name says which layer the tree is for: the sweep leaves a tree
	// alone while the lock of that layer, which is held here, is held.
	tmp, err := os.MkdirTemp(base, tempTreePrefix+hexID+"-")
	if err != nil {
		return LayerStats{}, false, fmt.Errorf("create the temporary layer: %w", err)
	}
	defer func() { _ = removeTree(tmp) }()
	// The top of the layer is a directory of the sandbox like the ones that
	// extraction creates for the archive: root of the sandbox, mode 0755,
	// unless the archive has an entry for it, which has the last word.
	if err := os.Chmod(tmp, 0o755); err != nil {
		return LayerStats{}, false, fmt.Errorf("set the mode of the layer: %w", err)
	}
	if os.Geteuid() == 0 {
		if err := os.Lchown(tmp, int(p.s.IDShift), int(p.s.IDShift)); err != nil {
			return LayerStats{}, false, fmt.Errorf("give the layer to the sandbox's root: %w", err)
		}
	}

	stats, err := p.fetchLayer(ctx, i, hexID, tmp, min(budget, p.lim.MaxLayerBytes))
	if err != nil {
		return LayerStats{}, false, err
	}
	if err := p.install(tmp, dir, stats); err != nil {
		return LayerStats{}, false, err
	}
	return layerStats("sha256:"+hexID, stats), true, nil
}

// layerStats summarises an extraction.
func layerStats(diff string, s untar.Stats) LayerStats {
	out := LayerStats{DiffID: diff, Entries: s.Entries, Bytes: s.Bytes, Squashed: s.Squashed, Sparse: s.Sparse, Xattrs: s.Xattrs}
	if len(s.Skipped) > 0 {
		out.Skipped = make(map[string]int, len(s.Skipped))
		for reason, sk := range s.Skipped {
			out.Skipped[reason] = sk.Count
		}
	}
	return out
}

// fetchLayer asks the fetcher for layer i, unpacks it into tmp and checks
// it against its diff id.
func (p *pull) fetchLayer(ctx context.Context, i int, hexID, tmp string, maxBytes int64) (untar.Stats, error) {
	if _, err := p.f.Control().Write(layerCommand(i)); err != nil {
		return untar.Stats{}, fmt.Errorf("ask the image fetcher for the layer: %w", err)
	}
	_, payload, err := p.expect(frameLayerStart)
	if err != nil {
		return untar.Stats{}, err
	}
	if got := binary.BigEndian.Uint32(payload); got != uint32(i) {
		return untar.Stats{}, fmt.Errorf("%w: layer %d came for layer %d", errProtocol, got, i)
	}
	// What the tar reader consumes is more than the content it writes: the
	// headers and the padding. The stream is cut well above that.
	ls := &layerStream{p: p, layer: "sha256:" + hexID, left: 2*maxBytes + 1<<20}
	guard := &floorGuard{p: p, layer: ls.layer}
	h := sha256.New()
	stats, err := untar.Extract(ctx, io.TeeReader(ls, h), tmp, untar.Options{
		IDShift:    p.s.IDShift,
		IDRange:    layout.IDCount,
		Whiteouts:  whiteoutMode(),
		MaxBytes:   maxBytes,
		MaxEntries: p.lim.MaxEntries,
		MaxDepth:   p.lim.MaxDepth,
		Reserve:    guard.reserve,
		Sync:       true,
	})
	if err != nil {
		return stats, fmt.Errorf("extract: %w", err)
	}
	// The tar reader stops at the end-of-archive blocks; what follows is
	// padding that the diff id covers, and it is a few blocks. A stream that
	// goes on is a fetcher or a registry that wants the parent to hash for
	// as long as it likes.
	n, err := io.Copy(h, io.LimitReader(ls, maxTrailer+1))
	if err != nil {
		return stats, err
	}
	if n > maxTrailer {
		return stats, fmt.Errorf("%w: the layer goes on for more than %d bytes after the end of its archive", untar.ErrLimit, maxTrailer)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != hexID {
		return stats, fmt.Errorf("the layer hashes to sha256:%s, not to the diff id %s that the configuration gives", got, "sha256:"+hexID)
	}
	return stats, nil
}

// layerStream is the data frames of one layer as a reader. It ends at the
// end frame, and fails on anything else that is not data.
type layerStream struct {
	p     *pull
	layer string
	buf   []byte
	left  int64
	// sinceFloor counts the bytes since the free space was last looked at.
	sinceFloor int64
	done       bool
	err        error
}

func (l *layerStream) Read(b []byte) (int, error) {
	for len(l.buf) == 0 {
		if l.err != nil {
			return 0, l.err
		}
		if l.done {
			return 0, io.EOF
		}
		typ, payload, err := l.p.expect(frameLayerData, frameLayerEnd)
		if err != nil {
			l.err = err
			return 0, err
		}
		if typ == frameLayerEnd {
			l.done = true
			return 0, io.EOF
		}
		l.left -= int64(len(payload))
		l.p.streamLeft -= int64(len(payload))
		if l.left < 0 || l.p.streamLeft < 0 {
			l.err = fmt.Errorf("%w: the stream of the layer is longer than it can be", untar.ErrLimit)
			return 0, l.err
		}
		l.sinceFloor += int64(len(payload))
		if every := l.p.s.floorInterval(); l.sinceFloor >= every {
			l.sinceFloor = 0
			if err := l.p.checkFloor(l.layer, 0); err != nil {
				l.err = err
				return 0, err
			}
		}
		l.buf = payload
	}
	n := copy(b, l.buf)
	l.buf = l.buf[n:]
	return n, nil
}

// install moves the extracted tree to its place and writes the marker.
//
// The order is what makes it safe to stop at any point: the contents are
// flushed to disk (untar's Sync), the tree is renamed, the directory is
// synced, and only then is the marker written and synced. A layer with no
// marker is never used, and the next pull removes it and begins again.
// The marker lives next to the layer, not in it, because the layer is an
// overlay lower dir and must hold only image content.
func (p *pull) install(tmp, final string, stats untar.Stats) error {
	// What is left of a failed install, or a layer built another way.
	if err := os.Remove(final + ".complete"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear a stale marker: %w", err)
	}
	if err := removeTree(final); err != nil {
		return fmt.Errorf("clear a stale layer: %w", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		return fmt.Errorf("install the layer: %w", err)
	}
	if err := syncDir(filepath.Dir(final)); err != nil {
		return fmt.Errorf("sync the layer directory: %w", err)
	}
	m := layerMarker{
		Format:        markerFormat,
		IDBase:        p.s.IDShift,
		IDRange:       layout.IDCount,
		Overlay:       whiteoutMode() == untar.WhiteoutOverlay,
		Entries:       stats.Entries,
		Bytes:         stats.Bytes,
		Squashed:      stats.Squashed,
		WhiteoutPaths: stats.WhiteoutPaths,
		OpaquePaths:   stats.OpaquePaths,
	}
	if len(stats.Skipped) > 0 {
		m.Skipped = make(map[string]int, len(stats.Skipped))
		for reason, sk := range stats.Skipped {
			m.Skipped[reason] = sk.Count
		}
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(final+".complete", data); err != nil {
		return fmt.Errorf("write the marker: %w", err)
	}
	return nil
}

// descriptor is the part of an OCI descriptor that is read here.
type descriptor struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// verified is an image whose documents were checked against each other and
// against the digest that was asked for.
type verified struct {
	manifestHex string
	indexDigest string
	layerSizes  []int64
	diffIDs     []string
	config      Config
}

// verifyImage is the whole of what the parent believes of an image, as a
// function of the bytes the fetcher sent and nothing else:
//
//   - for a reference with a digest, the hash of the index (when there is
//     one) or of the manifest equals it;
//   - a manifest that came by way of an index is one that the index lists
//     for this platform;
//   - the configuration hashes to the digest the manifest names, has the
//     length it names, and is for linux and this architecture;
//   - the layers of the manifest and the diff ids of the configuration are
//     the same in number, and each digest is a SHA-256.
func verifyImage(ref Reference, index, manifest, config []byte, lim Limits, arch string) (*verified, error) {
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	v := &verified{manifestHex: sum(manifest)}

	if len(index) > 0 {
		ih := sum(index)
		v.indexDigest = "sha256:" + ih
		if ref.Digest != "" && ref.Digest != v.indexDigest {
			return nil, fmt.Errorf("the registry answered %s with an index of digest %s, not the digest %s that was asked for", ref, v.indexDigest, ref.Digest)
		}
		var ix struct {
			Manifests []struct {
				Digest   string `json:"digest"`
				Platform *struct {
					OS           string `json:"os"`
					Architecture string `json:"architecture"`
				} `json:"platform"`
			} `json:"manifests"`
		}
		if err := json.Unmarshal(index, &ix); err != nil {
			return nil, fmt.Errorf("decode the index: %w", err)
		}
		listed := false
		for _, m := range ix.Manifests {
			if m.Digest == "sha256:"+v.manifestHex && m.Platform != nil && m.Platform.OS == "linux" && m.Platform.Architecture == arch {
				listed = true
			}
		}
		if !listed {
			return nil, fmt.Errorf("the manifest sha256:%s that came with the index of %s is not one the index lists for linux/%s", v.manifestHex, ref, arch)
		}
	} else if ref.Digest != "" && ref.Digest != "sha256:"+v.manifestHex {
		return nil, fmt.Errorf("the registry answered %s with a manifest of digest sha256:%s, not the digest %s that was asked for", ref, v.manifestHex, ref.Digest)
	}

	var m struct {
		SchemaVersion int          `json:"schemaVersion"`
		Config        descriptor   `json:"config"`
		Layers        []descriptor `json:"layers"`
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("decode the manifest: %w", err)
	}
	if m.SchemaVersion != 2 {
		return nil, fmt.Errorf("the manifest has schema version %d; only version 2 is supported", m.SchemaVersion)
	}
	if n := len(m.Layers); n == 0 || n > lim.MaxLayers {
		return nil, fmt.Errorf("the image has %d layers; between 1 and %d are allowed", n, lim.MaxLayers)
	}
	cfgHex, err := digestHex(m.Config.Digest)
	if err != nil {
		return nil, fmt.Errorf("manifest, configuration: %w", err)
	}
	if got := sum(config); got != cfgHex {
		return nil, fmt.Errorf("the configuration hashes to sha256:%s, not to the %s that the manifest names", got, m.Config.Digest)
	}
	if m.Config.Size != int64(len(config)) {
		return nil, fmt.Errorf("the configuration is %d bytes, the manifest says %d", len(config), m.Config.Size)
	}
	for i, l := range m.Layers {
		if _, err := digestHex(l.Digest); err != nil {
			return nil, fmt.Errorf("manifest, layer %d: %w", i, err)
		}
		if l.Size < 0 {
			return nil, fmt.Errorf("manifest, layer %d: a negative size", i)
		}
		v.layerSizes = append(v.layerSizes, l.Size)
	}

	var c struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Config       struct {
			Env        []string `json:"Env"`
			Entrypoint []string `json:"Entrypoint"`
			Cmd        []string `json:"Cmd"`
			WorkingDir string   `json:"WorkingDir"`
			User       string   `json:"User"`
		} `json:"config"`
		RootFS struct {
			Type    string   `json:"type"`
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(config, &c); err != nil {
		return nil, fmt.Errorf("decode the configuration: %w", err)
	}
	if c.OS != "linux" || c.Architecture != arch {
		return nil, fmt.Errorf("the image is for %s/%s and this host runs linux/%s", c.OS, c.Architecture, arch)
	}
	if c.RootFS.Type != "layers" {
		return nil, fmt.Errorf("the configuration has a root filesystem of type %q, not \"layers\"", c.RootFS.Type)
	}
	if len(c.RootFS.DiffIDs) != len(m.Layers) {
		return nil, fmt.Errorf("the manifest has %d layers and the configuration lists %d diff ids", len(m.Layers), len(c.RootFS.DiffIDs))
	}
	for i, d := range c.RootFS.DiffIDs {
		if _, err := digestHex(d); err != nil {
			return nil, fmt.Errorf("configuration, diff id %d: %w", i, err)
		}
	}
	v.diffIDs = c.RootFS.DiffIDs
	v.config = Config{Env: c.Config.Env, Entrypoint: c.Config.Entrypoint, Cmd: c.Config.Cmd, WorkingDir: c.Config.WorkingDir, User: c.Config.User}
	return v, nil
}

// waitForExit waits for the fetcher to end, which it does as soon as it has
// said it is done. One that does not within grace is killed: it has nothing
// more to say, and the pull is not to wait for it.
func waitForExit(f Fetcher, grace time.Duration) error {
	ended := make(chan error, 1)
	go func() { ended <- f.Wait() }()
	t := time.NewTimer(grace)
	defer t.Stop()
	select {
	case err := <-ended:
		return err
	case <-t.C:
		f.Kill()
		<-ended //nolint:errcheck // the fetcher was killed: how it ended no longer matters
		return fmt.Errorf("the image fetcher said it was done and did not exit within %v; it was killed", grace)
	}
}
